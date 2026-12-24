import Foundation
import Microsandbox
import SwiftUI

@MainActor
final class SandboxViewModel: ObservableObject {
    enum State: Equatable {
        case idle
        case booting(String)
        case running(String)
        case suspended(String)
        case error(String)

        var label: String {
            switch self {
            case .idle: return "Idle"
            case .booting(let msg): return msg
            case .running(let msg): return msg
            case .suspended(let msg): return msg
            case .error(let msg): return msg
            }
        }
    }

    struct TerminalLine: Identifiable {
        enum Kind { case command, stdout, stderr, system, ok }
        let id: UUID
        let kind: Kind
        let text: String

        init(id: UUID = UUID(), kind: Kind, text: String) {
            self.id = id
            self.kind = kind
            self.text = text
        }
    }

    @Published var state: State = .idle
    @Published var lines: [TerminalLine] = [
        TerminalLine(
            kind: .system,
            text: "Microsandbox Native SwiftUI Demo (sdk/rust v\(RustCore.sdkVersion) + WKWebView + Alpine Linux + agentd)\nTap Boot / Resume to launch Linux on-device."
        )
    ]
    @Published var commandInput: String = ""
    @Published var isBusy: Bool = false
    @Published var isRunningCommand: Bool = false
    var mirrorToStdout: Bool = false
    private(set) var lastExitCode: Int? = nil

    private static let snapshotId = "swiftui-demo-docker-v2"
    private var webViewEngine: WKWebViewEngine?
    private var rustEngine: RustBackedSandboxEngine?
    private var sandbox: Sandbox?

    private func append(_ text: String, kind: TerminalLine.Kind = .stdout) {
        if mirrorToStdout {
            print(text)
            fflush(stdout)
        }
        lines.append(TerminalLine(kind: kind, text: text))
        if lines.count > 400 {
            lines.removeFirst(lines.count - 400)
        }
    }

    /// Stream raw bytes into line-buffered `TerminalLine` rows so partial writes
    /// (e.g. Go `tabwriter` in `docker images`) stay on one line and `\r`
    /// progress updates overwrite the current line cleanly.
    private func appendStreamBytes(
        _ data: Data,
        kind: TerminalLine.Kind,
        pending: inout Data,
        openLineId: inout UUID?
    ) {
        pending.append(data)

        while let nlIdx = pending.firstIndex(of: 0x0A) {
            let lineData = pending.prefix(upTo: nlIdx)
            pending.removeSubrange(...nlIdx)
            let rendered = Self.renderTerminalLine(lineData)
            if let id = openLineId, let idx = lines.lastIndex(where: { $0.id == id }) {
                lines[idx] = TerminalLine(id: id, kind: kind, text: rendered)
                openLineId = nil
                if mirrorToStdout {
                    print(rendered)
                    fflush(stdout)
                }
            } else {
                openLineId = nil
                append(rendered, kind: kind)
            }
        }

        if !pending.isEmpty {
            let partial = Self.renderTerminalLine(pending)
            if let id = openLineId, let idx = lines.lastIndex(where: { $0.id == id }) {
                lines[idx] = TerminalLine(id: id, kind: kind, text: partial)
            } else {
                let line = TerminalLine(kind: kind, text: partial)
                lines.append(line)
                if lines.count > 400 {
                    lines.removeFirst(lines.count - 400)
                }
                openLineId = line.id
            }
        }
    }

    private func flushPendingStream(
        kind: TerminalLine.Kind,
        pending: inout Data,
        openLineId: inout UUID?
    ) {
        guard !pending.isEmpty else {
            openLineId = nil
            return
        }
        let rendered = Self.renderTerminalLine(pending)
        pending.removeAll(keepingCapacity: false)
        if let id = openLineId, let idx = lines.lastIndex(where: { $0.id == id }) {
            lines[idx] = TerminalLine(id: id, kind: kind, text: rendered)
            if mirrorToStdout {
                print(rendered)
                fflush(stdout)
            }
        } else {
            append(rendered, kind: kind)
        }
        openLineId = nil
    }

    private static func renderTerminalLine(_ data: Data) -> String {
        var text = String(decoding: data, as: UTF8.self)
        // Strip basic ANSI CSI escape sequences (e.g. cursor/color codes from docker/apk).
        text = text.replacingOccurrences(
            of: #"\u{001B}\[[0-9;?]*[ -/]*[@-~]"#,
            with: "",
            options: .regularExpression
        )
        // For carriage-return progress updates (e.g. "foo\rbar"), keep the final segment.
        if text.contains("\r") {
            let parts = text.split(separator: "\r", omittingEmptySubsequences: true)
            if let last = parts.last {
                text = String(last)
            } else {
                text = ""
            }
        }
        return text
    }

    private func resolveBundleDirectory() throws -> URL {
        // 1. App bundle resource directory (Xcode iOS / macOS app bundle).
        if let res = Bundle.main.resourceURL?.appendingPathComponent("WebViewBundle"),
           FileManager.default.fileExists(atPath: res.appendingPathComponent("index.html").path) {
            return res
        }
        // 2. Environment override (`MSB_DEMO_BUNDLE_DIR`) or local dev directory next to Package.swift.
        if let envPath = ProcessInfo.processInfo.environment["MSB_DEMO_BUNDLE_DIR"], !envPath.isEmpty {
            let url = URL(fileURLWithPath: envPath)
            if FileManager.default.fileExists(atPath: url.appendingPathComponent("index.html").path) {
                return url
            }
        }
        let cwdBundle = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
            .appendingPathComponent("WebViewBundle")
        if FileManager.default.fileExists(atPath: cwdBundle.appendingPathComponent("index.html").path) {
            return cwdBundle
        }
        throw MicrosandboxError.invalidConfig(
            "WebViewBundle not found. Run `./prepare-bundle.sh` in sdk/swift/Examples/MicrosandboxDemo first."
        )
    }

    private func ensureEngine() async throws -> (WKWebViewEngine, RustBackedSandboxEngine) {
        if let webViewEngine, let rustEngine { return (webViewEngine, rustEngine) }
        let bundleDir = try resolveBundleDirectory()
        let baseDir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let shareDir = baseDir.appendingPathComponent("dev.microsandbox.demo/workspace", isDirectory: true)
        let snapDir = baseDir.appendingPathComponent("dev.microsandbox.demo/snapshots", isDirectory: true)
        try? FileManager.default.createDirectory(at: shareDir, withIntermediateDirectories: true)
        try? FileManager.default.createDirectory(at: snapDir, withIntermediateDirectories: true)

        let readme = shareDir.appendingPathComponent("README.txt")
        if !FileManager.default.fileExists(atPath: readme.path) {
            try? "Mounted natively from iOS/macOS Application Support via 9P2000.L!\n".write(
                to: readme,
                atomically: true,
                encoding: .utf8
            )
        }

        let cfg = WKWebViewEngineConfiguration(
            assetsDirectory: bundleDir,
            shareRootDirectory: shareDir,
            snapshotDirectory: snapDir,
            useNativeNet: true,
            autoSuspendOnBackground: true
        )
        let newWebView = WKWebViewEngine(configuration: cfg)
        try await newWebView.start()
        let wrapped = try newWebView.makeRustBackedEngine()
        Sandbox.setDefaultEngine(wrapped)
        self.webViewEngine = newWebView
        self.rustEngine = wrapped
        return (newWebView, wrapped)
    }

    private func makeBuilder(engine: any SandboxEngine) -> SandboxBuilder {
        let setupDockerScript = """
        #!/bin/sh
        set -e
        if ! command -v dockerd >/dev/null 2>&1 \
          || ! command -v docker >/dev/null 2>&1 \
          || ! command -v containerd >/dev/null 2>&1 \
          || ! command -v crun >/dev/null 2>&1; then
          echo "[docker] Enabling Alpine community repo & installing docker + crun..."
          if ! grep -q '/community' /etc/apk/repositories; then
            REPO_BASE=$(head -n 1 /etc/apk/repositories | sed 's|/main$||')
            echo "${REPO_BASE}/community" >> /etc/apk/repositories
          fi
          apk update
          apk add --no-cache docker-cli docker-engine containerd crun
        fi

        mkdir -p /usr/local/bin /etc/docker /var/lib/docker /run/docker /var/lib/containerd /run/containerd
        cat <<'WRAP' > /usr/local/bin/crun-nocgroup
        #!/bin/sh
        exec /usr/bin/crun --cgroup-manager=disabled "$@"
        WRAP
        chmod +x /usr/local/bin/crun-nocgroup

        cat <<'CFG' > /etc/docker/daemon.json
        {
          "storage-driver": "vfs",
          "iptables": false,
          "ip6tables": false,
          "bridge": "none",
          "default-runtime": "crun",
          "runtimes": {
            "crun": { "path": "/usr/local/bin/crun-nocgroup" }
          }
        }
        CFG

        if docker info >/dev/null 2>&1; then
          echo "[docker] dockerd is already running."
        else
          echo "[docker] Starting dockerd..."
          dockerd --host=unix:///var/run/docker.sock </dev/null >/tmp/dockerd.log 2>&1 &
          i=0
          while [ $i -lt 30 ]; do
            if docker info >/dev/null 2>&1; then
              echo "[docker] Ready! Try: docker run --rm --network=host alpine:3.20 echo hi"
              break
            fi
            i=$((i + 1))
            sleep 1
          done
          if ! docker info >/dev/null 2>&1; then
            echo "[docker] Failed to start dockerd. Tail of /tmp/dockerd.log:"
            tail -n 25 /tmp/dockerd.log
            exit 1
          fi
        fi
        docker version --format 'Client {{.Client.Version}} / Server {{.Server.Version}} ({{.Server.Os}}/{{.Server.Arch}})'
        """

        return Sandbox.builder("swiftui-demo")
            .engine(engine)
            .image("alpine")
            .rootDisk(Size.mib(448))
            .memory(Size.mib(768))
            .cpus(1)
            .workdir("/workspace")
            .script("hello", "#!/bin/sh\necho 'Hello from native Swift Microsandbox SDK!'\n")
            .script("setup-docker", setupDockerScript)
            .patch {
                $0.mkdir("/app")
                  .text("/app/patched.txt", "Injected at boot via Swift SandboxBuilder.patch()!\n")
            }
            .volume("/workspace") { $0.bind("workspace") }
            .replace()
    }

    func bootOrResume() async {
        guard !isBusy else { return }
        isBusy = true
        defer { isBusy = false }

        let start = Date()
        do {
            state = .booting("Starting WKWebView engine...")
            let (_, engine) = try await ensureEngine()
            let builder = makeBuilder(engine: engine)

            let hasSnapshot = (try? await engine.getSnapshot(name: Self.snapshotId)) != nil
            if hasSnapshot {
                state = .booting("Restoring from disk snapshot...")
                append("[msb] Restoring VM from native disk snapshot...", kind: .system)
                sandbox = try await Sandbox.restore(Self.snapshotId, engine: engine)
                    .name("msb-demo")
                    .restore()
                let ms = Int(Date().timeIntervalSince(start) * 1000)
                state = .running("Restored (\(ms)ms)")
                append("[msb] Restored in \(ms)ms", kind: .ok)
            } else {
                state = .booting("Booting Alpine Linux...")
                append("[msb] Booting Linux + agentd inside headless WKWebView...", kind: .system)
                sandbox = try await builder.create()
                let ms = Int(Date().timeIntervalSince(start) * 1000)
                state = .running("Running (\(ms)ms)")
                append("[msb] Ready in \(ms)ms", kind: .ok)
            }
        } catch {
            state = .error("Boot failed")
            append("[error] \(error.localizedDescription)", kind: .stderr)
        }
    }

    @discardableResult
    func runCommand(_ raw: String? = nil) async -> Int? {
        let script = (raw ?? commandInput).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !script.isEmpty else { return nil }
        guard !isRunningCommand else { return nil }
        if raw == nil { commandInput = "" }

        guard let sandbox else {
            append("[msb] Tap Boot / Resume first.", kind: .stderr)
            return nil
        }

        isRunningCommand = true
        lastExitCode = nil
        defer { isRunningCommand = false }

        append("$ \(script)", kind: .command)
        do {
            let handle = try await sandbox.shellStream(script)
            var exitCode: Int?
            var stdoutPending = Data()
            var stderrPending = Data()
            var openStdoutId: UUID?
            var openStderrId: UUID?
            for try await event in handle {
                switch event {
                case .started:
                    break
                case .stdout(let data):
                    if !data.isEmpty {
                        appendStreamBytes(data, kind: .stdout, pending: &stdoutPending, openLineId: &openStdoutId)
                    }
                case .stderr(let data):
                    if !data.isEmpty {
                        appendStreamBytes(data, kind: .stderr, pending: &stderrPending, openLineId: &openStderrId)
                    }
                case .exited(let code):
                    flushPendingStream(kind: .stdout, pending: &stdoutPending, openLineId: &openStdoutId)
                    flushPendingStream(kind: .stderr, pending: &stderrPending, openLineId: &openStderrId)
                    exitCode = code
                    lastExitCode = code
                    if code != 0 { append("[exit \(code)]", kind: .stderr) }
                }
            }
            flushPendingStream(kind: .stdout, pending: &stdoutPending, openLineId: &openStdoutId)
            flushPendingStream(kind: .stderr, pending: &stderrPending, openLineId: &openStderrId)
            return exitCode
        } catch {
            append("[exec error] \(error.localizedDescription)", kind: .stderr)
            return nil
        }
    }

    func suspend() async {
        guard let sandbox, !isBusy else { return }
        isBusy = true
        defer { isBusy = false }

        do {
            state = .booting("Snapshotting...")
            let t0 = Date()
            let result = try await sandbox.snapshot(Self.snapshotId)
            try await sandbox.stop()
            self.sandbox = nil
            let mb = String(format: "%.1f", Double(result.sizeBytes) / (1024.0 * 1024.0))
            let ms = Int(Date().timeIntervalSince(t0) * 1000)
            state = .suspended("Parked (\(mb) MB)")
            append("[msb] Saved \(mb) MB snapshot to native disk in \(ms)ms.", kind: .system)
        } catch {
            state = .error("Suspend failed")
            append("[suspend error] \(error.localizedDescription)", kind: .stderr)
        }
    }

    func showMetrics() async {
        guard let sandbox else {
            append("[msb] Tap Boot / Resume first.", kind: .stderr)
            return
        }
        do {
            let info = try await sandbox.info()
            let metrics = try await sandbox.metrics()
            let ping = try await sandbox.ping()
            let uptime = String(format: "%.1f", Double(metrics.uptimeMs) / 1000.0)
            append(
                "[metrics] \(info.name) (\(info.status.rawValue)) | cpus=\(info.cpus) | mem=\(info.memoryMib) MiB | ping=\(ping.latencyMs)ms | uptime=\(uptime)s",
                kind: .system
            )
        } catch {
            append("[metrics error] \(error.localizedDescription)", kind: .stderr)
        }
    }

    func reset() async {
        guard !isBusy else { return }
        isBusy = true
        defer { isBusy = false }

        if let sandbox {
            try? await sandbox.destroy()
            self.sandbox = nil
        }
        var cleanupError: Error?
        do {
            let (_, engine) = try await ensureEngine()
            let snapshots = try await engine.listSnapshots()
            for snap in snapshots where snap.group == Self.snapshotId || snap.id == Self.snapshotId {
                try await engine.removeSnapshot(name: snap.id)
            }
        } catch {
            cleanupError = error
        }
        if let cleanupError {
            state = .error("Reset incomplete")
            append("[reset error] \(cleanupError.localizedDescription)", kind: .stderr)
        } else {
            state = .idle
            append("[msb] Sandbox destroyed and saved snapshot cleared.", kind: .system)
        }
    }
}
