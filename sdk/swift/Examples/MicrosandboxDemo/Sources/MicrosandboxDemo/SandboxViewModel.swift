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
        let id = UUID()
        let kind: Kind
        let text: String
    }

    @Published var state: State = .idle
    @Published var lines: [TerminalLine] = [
        TerminalLine(
            kind: .system,
            text: "Microsandbox Native SwiftUI Demo (WKWebView + Alpine Linux + agentd)\nTap Boot / Resume to launch Linux on-device."
        )
    ]
    @Published var commandInput: String = ""
    @Published var isBusy: Bool = false

    private static let snapshotId = "swiftui-demo-v1"
    private var engine: WKWebViewEngine?
    private var sandbox: Sandbox?

    private func append(_ text: String, kind: TerminalLine.Kind = .stdout) {
        lines.append(TerminalLine(kind: kind, text: text))
        if lines.count > 400 {
            lines.removeFirst(lines.count - 400)
        }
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

    private func ensureEngine() async throws -> WKWebViewEngine {
        if let engine { return engine }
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
        let newEngine = WKWebViewEngine(configuration: cfg)
        try await newEngine.start()
        Sandbox.setDefaultEngine(newEngine)
        self.engine = newEngine
        return newEngine
    }

    private func makeBuilder(engine: WKWebViewEngine) -> SandboxBuilder {
        Sandbox.builder("swiftui-demo")
            .engine(engine)
            .image("alpine")
            .memory(Size.mib(128))
            .cpus(1)
            .workdir("/workspace")
            .script("hello", "#!/bin/sh\necho 'Hello from native Swift Microsandbox SDK!'\n")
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
            let engine = try await ensureEngine()
            let builder = makeBuilder(engine: engine)

            let hasSnapshot = (try? engine.snapshotStore.load(id: Self.snapshotId)) != nil
            if hasSnapshot {
                state = .booting("Resuming from disk snapshot...")
                append("[msb] Resuming suspended VM from native disk snapshot...", kind: .system)
                sandbox = try await builder.resume(snapshotId: Self.snapshotId)
                let ms = Int(Date().timeIntervalSince(start) * 1000)
                state = .running("Resumed (\(ms)ms)")
                append("[msb] Resumed in \(ms)ms", kind: .ok)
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

    func runCommand(_ raw: String? = nil) async {
        let script = (raw ?? commandInput).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !script.isEmpty else { return }
        if raw == nil { commandInput = "" }

        guard let sandbox else {
            append("[msb] Tap Boot / Resume first.", kind: .stderr)
            return
        }

        append("$ \(script)", kind: .command)
        do {
            let handle = try await sandbox.shellStream(script)
            for try await event in handle {
                switch event {
                case .started:
                    break
                case .stdout(let data):
                    let str = String(decoding: data, as: UTF8.self)
                    if !str.isEmpty { append(str.trimmingCharacters(in: .newlines), kind: .stdout) }
                case .stderr(let data):
                    let str = String(decoding: data, as: UTF8.self)
                    if !str.isEmpty { append(str.trimmingCharacters(in: .newlines), kind: .stderr) }
                case .exited(let code):
                    if code != 0 { append("[exit \(code)]", kind: .stderr) }
                }
            }
        } catch {
            append("[exec error] \(error.localizedDescription)", kind: .stderr)
        }
    }

    func suspend() async {
        guard let sandbox, !isBusy else { return }
        isBusy = true
        defer { isBusy = false }

        do {
            state = .booting("Suspending...")
            let t0 = Date()
            let result = try await sandbox.suspend(snapshotId: Self.snapshotId)
            self.sandbox = nil
            let mb = String(format: "%.1f", Double(result.bytes) / (1024.0 * 1024.0))
            let ms = Int(Date().timeIntervalSince(t0) * 1000)
            state = .suspended("Suspended (\(mb) MB)")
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
        if let engine {
            try? engine.snapshotStore.remove(id: Self.snapshotId)
        } else {
            let baseDir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? FileManager.default.temporaryDirectory
            let snapDir = baseDir.appendingPathComponent("dev.microsandbox.demo/snapshots", isDirectory: true)
            try? DiskSnapshotStore(directory: snapDir).remove(id: Self.snapshotId)
        }
        state = .idle
        append("[msb] Sandbox destroyed and saved snapshot cleared.", kind: .system)
    }
}
