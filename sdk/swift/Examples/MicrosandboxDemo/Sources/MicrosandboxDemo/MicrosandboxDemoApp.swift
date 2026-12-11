import Foundation
import Microsandbox
import SwiftUI

@main
struct MicrosandboxDemoApp: App {
    init() {
        #if os(macOS)
        if ProcessInfo.processInfo.environment["MSB_SMOKE"] == "1" {
            Task { @MainActor in
                let vm = SandboxViewModel()
                await vm.reset()
                await vm.bootOrResume()
                await vm.runCommand("echo survived-wkwebview > /tmp/s.txt && hello && cat /app/patched.txt")
                await vm.suspend()
                await vm.bootOrResume()
                await vm.runCommand("cat /tmp/s.txt")
                await vm.showMetrics()
                for line in vm.lines {
                    print(line.text)
                }
                let ok = vm.lines.contains { $0.text.contains("survived-wkwebview") }
                await vm.reset()
                exit(ok ? 0 : 1)
            }
        } else if ProcessInfo.processInfo.environment["MSB_FULL_SMOKE"] == "1" {
            Task { @MainActor in
                let code = await Self.runFullApiSmoke()
                exit(code)
            }
        }
        #endif
    }

    #if os(macOS)
    @MainActor
    private static func runFullApiSmoke() async -> Int32 {
        func check(_ cond: Bool, _ msg: String) throws {
            if !cond { throw MicrosandboxError.runtime("ASSERT FAILED: \(msg)") }
            print("  ✓ \(msg)")
        }

        let tmpRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("msb-wk-full-\(UUID().uuidString)", isDirectory: true)
        let shareDir = tmpRoot.appendingPathComponent("workspace", isDirectory: true)
        let snapDir = tmpRoot.appendingPathComponent("snapshots", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpRoot) }

        do {
            try FileManager.default.createDirectory(at: shareDir, withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: snapDir, withIntermediateDirectories: true)
            try "HOST_9P_SEED\n".write(
                to: shareDir.appendingPathComponent("seed.txt"),
                atomically: true,
                encoding: .utf8
            )

            let bundlePath = ProcessInfo.processInfo.environment["MSB_DEMO_BUNDLE_DIR"]
                ?? FileManager.default.currentDirectoryPath + "/WebViewBundle"
            let engine = WKWebViewEngine(
                configuration: WKWebViewEngineConfiguration(
                    assetsDirectory: URL(fileURLWithPath: bundlePath),
                    shareRootDirectory: shareDir,
                    snapshotDirectory: snapDir,
                    useNativeNet: true,
                    autoSuspendOnBackground: false
                )
            )
            try await engine.start()
            Sandbox.setDefaultEngine(engine)

            // 1. Volume CRUD
            let vol = try await Volume.builder("wk-vol")
                .kind(.dir)
                .quota(Size.mib(64))
                .label("env", "wk")
                .create()
            try check(vol.name == "wk-vol", "Volume.builder().create()")
            let vols = try await Volume.list()
            try check(vols.contains { $0.name == "wk-vol" }, "Volume.list()")

            // 2. Sandbox.builder full config + live boot
            let t0 = Date()
            var sb = try await Sandbox.builder("wk-full")
                .image("alpine")
                .cpus(1)
                .maxCpus(2)
                .memory(Size.mib(128))
                .maxMemory(Size.mib(256))
                .hostname("wk-host")
                .workdir("/workspace")
                .env("APP_MODE", "swift-wk")
                .label("suite", "full")
                .entrypoint(["/bin/sh"])
                .cmd(["-c", "echo DEF:$APP_MODE"])
                .script("hi", "#!/bin/sh\necho HI_FROM_SWIFT:$1\n")
                .patch {
                    $0.mkdir("/app", mode: 0o755)
                      .text("/app/p.txt", "PATCH1\n", mode: 0o644)
                      .append("/app/p.txt", "PATCH2\n")
                      .symlink(target: "/app/p.txt", link: "/app/link.txt", replace: true)
                }
                .volume("/workspace") { $0.bind("workspace") }
                .volume("/named") { $0.named("wk-vol") }
                .volume("/owned") { $0.owned() }
                .replace()
                .create()
            let bootMs = Int(Date().timeIntervalSince(t0) * 1000)
            try check(sb.name == "wk-full", "Sandbox.create() in real WKWebView (\(bootMs)ms)")

            // 3. Exec default, script, patches, execWith + stdinBytes + timeout
            let defOut = try await sb.execDefault()
            try check(defOut.stdout().trimmingCharacters(in: CharacterSet.whitespacesAndNewlines) == "DEF:swift-wk", "execDefault()")
            let scOut = try await sb.exec("hi", args: ["42"])
            try check(scOut.stdout().trimmingCharacters(in: CharacterSet.whitespacesAndNewlines) == "HI_FROM_SWIFT:42", "script exec")
            let pOut = try await sb.shell("cat /app/p.txt && readlink /app/link.txt")
            try check(pOut.stdout().contains("PATCH1\nPATCH2") && pOut.stdout().contains("/app/p.txt"), "patch mkdir+text+append+symlink")

            let ewOut = try await sb.execWith("/bin/sh") {
                $0.args(["-c", "echo $EXTRA; cat"]).env("EXTRA", "ok-env").stdinBytes(Data("STDIN_OK\n".utf8))
            }
            try check(ewOut.stdout().contains("ok-env") && ewOut.stdout().contains("STDIN_OK"), "execWith(env+stdinBytes)")

            var timedOut = false
            do {
                _ = try await sb.execWith("/bin/sh") {
                    $0.args(["-c", "sleep 5"]).timeoutMilliseconds(250)
                }
            } catch let err as MicrosandboxError {
                if err.code == .execTimeout { timedOut = true }
            }
            try check(timedOut, "ExecTimeoutError typed over msb.v1 bridge")

            // 4. Streaming exec + stdin + close
            let stream = try await sb.execStreamWith("/bin/sh") {
                $0.args(["-c", "read x && echo STREAM:$x"])
            }
            if let sink = await stream.takeStdin() {
                try await sink.write("pong\n")
                try await sink.close()
            }
            var streamText = ""
            var streamCode = -1
            for try await ev in stream {
                if case .stdout(let d) = ev { streamText += String(decoding: d, as: UTF8.self) }
                if case .exited(let c) = ev { streamCode = c }
            }
            try check(streamCode == 0 && streamText.contains("STREAM:pong"), "execStreamWith + takeStdin")

            // 5. Native 9P bind share + named volume + fs() CRUD
            let seed = try await sb.fs().readToString("/workspace/seed.txt")
            try check(seed.contains("HOST_9P_SEED"), "9P host share read")
            try await sb.fs().write("/workspace/from-guest.txt", text: "GUEST_WROTE")
            let hostRead = try String(contentsOf: shareDir.appendingPathComponent("from-guest.txt"), encoding: .utf8)
            try check(hostRead == "GUEST_WROTE", "9P host share write persisted to macOS disk")

            let fs = sb.fs()
            try await fs.mkdir("/named/sub")
            try await fs.write("/named/sub/a.txt", text: "ALPHA")
            try check(try await fs.exists("/named/sub/a.txt"), "fs.exists")
            try check(try await fs.stat("/named/sub/a.txt").size == 5, "fs.stat")
            try await fs.copy(from: "/named/sub/a.txt", to: "/named/sub/b.txt")
            try await fs.rename(from: "/named/sub/b.txt", to: "/named/sub/c.txt")
            let list = try await fs.list("/named/sub")
            try check(list.count == 2, "fs.list (\(list.count) entries)")
            try await fs.remove("/named/sub/c.txt")
            try await fs.remove("/named/sub/a.txt")
            try await fs.removeDir("/named/sub")

            // 6. Live Internet over native Apple NWConnection + DNS (apk update!)
            let netOut = try await sb.shell("cat /etc/resolv.conf && apk update")
            let lastNetLine = netOut.stdout()
                .trimmingCharacters(in: CharacterSet.whitespacesAndNewlines)
                .components(separatedBy: "\n").last ?? ""
            try check(
                netOut.code == 0 && netOut.stdout().contains("distinct packages available"),
                "LIVE apk update over native Apple NWConnection! (\(lastNetLine))"
            )

            // 7. Detached Job
            let job = try await sb.execDetached("/bin/sh", args: ["-c", "echo WK_JOB_OK"])
            let jExit = try await job.wait()
            let jLogs = try await job.logs()
            try check(jExit.success && jLogs.contains { $0.text().contains("WK_JOB_OK") }, "execDetached + wait + logs")
            let jPage = try await sb.listJobsWith { $0.all(true).limit(10) }
            try check(jPage.items.contains { $0.id == job.id }, "listJobsWith")

            // 8. Observability + live memory hotplug
            let info = try await sb.info()
            let metrics = try await sb.metrics()
            let ping = try await sb.ping()
            let touch = try await sb.touch()
            try check(info.status == SandboxStatus.running && metrics.memoryLimitBytes > 0 && ping.latencyMs >= 0 && touch.activitySeq >= 1, "info + metrics + ping + touch")
            let mod = try await sb.modify(ModifyOptions(memory: Size.mib(192)))
            try check(mod.memoryMib == 192, "live memory hotplug modify(192 MiB)")

            // 9. Live snapshot + restoreFrom + fork (parent stays alive!)
            try await fs.write("/tmp/wk-snap.txt", text: "BEFORE_SNAP")
            let snap = try await sb.snapshot("wk-grp")
            try check(snap.sizeBytes > 1024, "live snapshot() (\(snap.sizeBytes / 1024) KiB)")
            let stillAlive = try await sb.shell("echo ALIVE_AFTER_SNAP")
            try check(stillAlive.stdout().contains("ALIVE_AFTER_SNAP"), "parent still running after live snapshot")

            let restored = try await Sandbox.restoreFrom(snap.snapshot).name("wk-restored").restore()
            try check(try await restored.fs().readToString("/tmp/wk-snap.txt") == "BEFORE_SNAP", "Sandbox.restoreFrom(snap)")
            try await restored.destroy()

            let forked = try await sb.fork("wk-forked")
            try check(try await forked.fs().readToString("/tmp/wk-snap.txt") == "BEFORE_SNAP", "Sandbox.fork()")
            try await forked.destroy()
            try await snap.snapshot.destroy()

            // 10. Suspend to native disk + Resume + verify RAM, scripts, and net!
            try await fs.write("/tmp/wk-susp.txt", text: "SURVIVED_DISK")
            let susp = try await sb.suspend(snapshotId: "wk-full-snap")
            try check(susp.snapshotId == "wk-full-snap" && susp.bytes > 1024, "suspend() -> \(susp.bytes / (1024 * 1024)) MB on disk")

            sb = try await Sandbox.builder("wk-full")
                .image("alpine")
                .memory(Size.mib(128))
                .maxMemory(Size.mib(256))
                .script("hi", "#!/bin/sh\necho HI_FROM_SWIFT:$1\n")
                .volume("/workspace") { $0.bind("workspace") }
                .volume("/named") { $0.named("wk-vol") }
                .volume("/owned") { $0.owned() }
                .resume(snapshotId: "wk-full-snap")
            try check(try await sb.fs().readToString("/tmp/wk-susp.txt") == "SURVIVED_DISK", "resume() preserved RAM state")
            try check((try await sb.exec("hi", args: ["resumed"])).stdout().contains("HI_FROM_SWIFT:resumed"), "resume() preserved scripts")

            // 11. Restart + Destroy + Volume cleanup
            sb = try await sb.restart()
            try check(!(try await sb.fs().exists("/tmp/wk-susp.txt")), "restart() fresh guest")
            try await sb.destroy()
            try await Volume.remove("wk-vol")

            print("\nALL LIVE APPLE WKWEBVIEW FULL-SURFACE CHECKS PASSED!")
            return 0
        } catch {
            print("\n❌ WKWEBVIEW FULL-SURFACE SMOKE FAILED: \(error)")
            return 1
        }
    }
    #endif

    var body: some Scene {
        WindowGroup {
            ContentView()
                #if os(macOS)
                .frame(minWidth: 640, minHeight: 480)
                #endif
        }
    }
}
