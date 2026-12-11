import Foundation
import Microsandbox
import SwiftUI

@main
struct MicrosandboxDemoApp: App {
    init() {
        if ProcessInfo.processInfo.environment["MSB_DOCKER_SMOKE"] == "1" {
            Task { @MainActor in
                // Allow UIWindowScene / keyWindow to attach on iOS before loading hidden WKWebView.
                try? await Task.sleep(nanoseconds: 500_000_000)
                let vm = SandboxViewModel()
                vm.mirrorToStdout = true
                await vm.reset()
                await vm.bootOrResume()
                let infoCode = await vm.runCommand("df -h; free -m")
                let setupCode = await vm.runCommand("setup-docker")
                let runCode = await vm.runCommand("docker run --rm --network=host alpine:3.20 sh -c 'printf \"%s_%s %s\\n\" DOCKER WKWEBVIEW_OK \"$(uname -m)\"'")
                let hasStdoutMarker = vm.lines.contains {
                    $0.kind == .stdout && $0.text.contains("DOCKER_WKWEBVIEW_OK")
                }
                let ok = infoCode == 0 && setupCode == 0 && runCode == 0 && hasStdoutMarker
                print("[smoke] result ok=\(ok) infoCode=\(String(describing: infoCode)) setupCode=\(String(describing: setupCode)) runCode=\(String(describing: runCode)) hasStdoutMarker=\(hasStdoutMarker)")
                fflush(stdout)
                await vm.reset()
                exit(ok ? 0 : 1)
            }
        } else if ProcessInfo.processInfo.environment["MSB_FULL_SMOKE"] == "1" {
            Task { @MainActor in
                try? await Task.sleep(nanoseconds: 500_000_000)
                let code = await Self.runFullApiSmoke()
                fflush(stdout)
                exit(code)
            }
        }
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
                let ok = vm.lines.contains { $0.kind == .stdout && $0.text.contains("survived-wkwebview") }
                await vm.reset()
                exit(ok ? 0 : 1)
            }
        }
        #endif
    }

    @MainActor
    private static func runFullApiSmoke() async -> Int32 {
        func check(_ cond: Bool, _ msg: String) throws {
            if !cond {
                print("  ✗ FAIL: \(msg)")
                fflush(stdout)
                throw MicrosandboxError.runtime("ASSERT FAILED: \(msg)")
            }
            print("  ✓ \(msg)")
            fflush(stdout)
        }

        let tmpRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("msb-wk-full-\(UUID().uuidString)", isDirectory: true)
        let shareDir = tmpRoot.appendingPathComponent("workspace", isDirectory: true)
        let roShareDir = tmpRoot.appendingPathComponent("readonly-share", isDirectory: true)
        let snapDir = tmpRoot.appendingPathComponent("snapshots", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpRoot) }

        do {
            try FileManager.default.createDirectory(at: shareDir, withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: roShareDir, withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: snapDir, withIntermediateDirectories: true)
            try "HOST_9P_SEED\n".write(
                to: shareDir.appendingPathComponent("seed.txt"),
                atomically: true,
                encoding: .utf8
            )
            try "HOST_RO_SEED\n".write(
                to: roShareDir.appendingPathComponent("locked.txt"),
                atomically: true,
                encoding: .utf8
            )

            let bundleURL: URL
            if let res = Bundle.main.resourceURL?.appendingPathComponent("WebViewBundle"),
               FileManager.default.fileExists(atPath: res.appendingPathComponent("index.html").path) {
                bundleURL = res
            } else if let envPath = ProcessInfo.processInfo.environment["MSB_DEMO_BUNDLE_DIR"], !envPath.isEmpty {
                bundleURL = URL(fileURLWithPath: envPath)
            } else {
                bundleURL = URL(fileURLWithPath: FileManager.default.currentDirectoryPath + "/WebViewBundle")
            }

            // 0. RustCore UniFFI validation surface
            try check(!RustCore.sdkVersion.isEmpty, "RustCore.sdkVersion (\(RustCore.sdkVersion))")
            try RustCore.validateSandboxName("valid-full-smoke")
            var badNameRejected = false
            do { try RustCore.validateSandboxName("bad/name") } catch { badNameRejected = true }
            try check(badNameRejected, "RustCore.validateSandboxName rejects invalid name")
            let validPolicy = NetworkPolicy.builder()
                .defaultDeny()
                .egress { $0.tcp().port(443).allowDomain("dl-cdn.alpinelinux.org") }
                .build()
            _ = try RustCore.validateNetworkPolicy(validPolicy)
            var badPolicyRejected = false
            do {
                _ = try RustCore.validateNetworkPolicy(
                    NetworkPolicy.builder()
                        .defaultDeny()
                        .egress { $0.tcp().port(443).allowDomain("bad..domain!") }
                        .build()
                )
            } catch { badPolicyRejected = true }
            try check(badPolicyRejected, "RustCore.validateNetworkPolicy rejects RFC 2181 invalid domain")

            // Boot WKWebViewEngine + register RW and RO host 9P shares + wrap in RustBackedSandboxEngine!
            let webViewEngine = WKWebViewEngine(
                configuration: WKWebViewEngineConfiguration(
                    assetsDirectory: bundleURL,
                    shareRootDirectory: shareDir,
                    snapshotDirectory: snapDir,
                    useNativeNet: true,
                    autoSuspendOnBackground: false
                )
            )
            webViewEngine.filesystemBridge.registerShare(id: "workspace", root: shareDir, readonly: false)
            webViewEngine.filesystemBridge.registerShare(id: "ro-host", root: roShareDir, readonly: true)
            try await webViewEngine.start()
            let engine = try webViewEngine.makeRustBackedEngine()
            Sandbox.setDefaultEngine(engine)

            // 1. Volume CRUD (create, list, get, info, remove, missing-error)
            let vol = try await Volume.builder("wk-vol")
                .kind(.dir)
                .quota(Size.mib(64))
                .label("env", "wk")
                .create()
            try check(vol.name == "wk-vol", "Volume.builder().create() via RustBackedSandboxEngine")
            let vols = try await Volume.list()
            try check(vols.contains { $0.name == "wk-vol" }, "Volume.list()")
            let gotVol = try await Volume.get("wk-vol")
            try check(gotVol.name == "wk-vol" && gotVol.kind == .dir, "Volume.get()")

            // 2. Sandbox.builder full config + live boot via RustBackedSandboxEngine
            let t0 = Date()
            var sb = try await Sandbox.builder("wk-full")
                .image("alpine")
                .cpus(1)
                .maxCpus(2)
                .memory(Size.mib(192))
                .maxMemory(Size.mib(256))
                .hostname("wk-host")
                .workdir("/workspace")
                .shell("/bin/sh")
                .env("APP_MODE", "swift-wk")
                .envs(["EXTRA_ENV": "e2"])
                .label("suite", "full")
                .entrypoint(["/bin/sh"])
                .cmd(["-c", "echo DEF:$APP_MODE:$EXTRA_ENV"])
                .script("hi", "#!/bin/sh\necho HI_FROM_SWIFT:$1\n")
                .patch {
                    $0.mkdir("/app", mode: 0o755)
                      .text("/app/p.txt", "PATCH1\n", mode: 0o644)
                      .append("/app/p.txt", "PATCH2\n")
                      .symlink(target: "/app/p.txt", link: "/app/link.txt", replace: true)
                }
                .volume("/workspace") { $0.bind("workspace") }
                .volume("/ro-host") { $0.bind("ro-host").readonly() }
                .volume("/named") { $0.named("wk-vol") }
                .volume("/owned") { $0.owned() }
                .volume("/scratch") { $0.tmpfs().size(Size.mib(16)) }
                .replace()
                .create()
            let bootMs = Int(Date().timeIntervalSince(t0) * 1000)
            try check(sb.name == "wk-full", "Sandbox.create() via RustBackedSandboxEngine (\(bootMs)ms)")

            // 3. Static registry APIs (Sandbox.list, get, getRunning) + config/status/logs
            let sbPage = try await Sandbox.list()
            try check(sbPage.items.contains { $0.name == "wk-full" }, "Sandbox.list()")
            let fetchedSb = try await Sandbox.get("wk-full")
            let runningSb = try await Sandbox.getRunning("wk-full")
            try check(fetchedSb.name == "wk-full" && runningSb.name == "wk-full", "Sandbox.get() & Sandbox.getRunning()")
            let cfg = try await sb.config()
            try check(cfg.hostname == "wk-host" && cfg.workdir == "/workspace", "sb.config()")
            try check(try await sb.status() == .running, "sb.status()")
            _ = try await sb.logs(LogReadOptions(tail: 10))
            try check(true, "sb.logs()")

            // 4. Exec default, defaultWith, defaultStream, script, patches, execWith + stdin + cwd + timeout
            let defOut = try await sb.execDefault()
            try check(defOut.stdout().trimmingCharacters(in: .whitespacesAndNewlines) == "DEF:swift-wk:e2", "execDefault()")
            let defWithOut = try await sb.execDefaultWith { $0.env("EXTRA_ENV", "override") }
            try check(defWithOut.stdout().contains("DEF:swift-wk:override"), "execDefaultWith()")
            let defStream = try await sb.execDefaultStream()
            var defStreamOut = ""
            for try await ev in defStream {
                if case .stdout(let d) = ev { defStreamOut += String(decoding: d, as: UTF8.self) }
            }
            try check(defStreamOut.contains("DEF:swift-wk:e2"), "execDefaultStream()")

            let scOut = try await sb.exec("hi", args: ["42"])
            try check(scOut.stdout().trimmingCharacters(in: .whitespacesAndNewlines) == "HI_FROM_SWIFT:42", "script exec")
            let pOut = try await sb.shell("cat /app/p.txt && readlink /app/link.txt && test -d /scratch && echo TMPFS_OK")
            try check(
                pOut.stdout().contains("PATCH1\nPATCH2") && pOut.stdout().contains("/app/p.txt") && pOut.stdout().contains("TMPFS_OK"),
                "patch mkdir+text+append+symlink & tmpfs volume"
            )

            let ewOut = try await sb.execWith("/bin/sh") {
                $0.args(["-c", "pwd; echo $EXTRA; cat"]).cwd("/app").env("EXTRA", "ok-env").stdinBytes(Data("STDIN_OK\n".utf8))
            }
            try check(ewOut.stdout().contains("/app") && ewOut.stdout().contains("ok-env") && ewOut.stdout().contains("STDIN_OK"), "execWith(cwd+env+stdinBytes)")

            var timedOut = false
            do {
                _ = try await sb.execWith("/bin/sh") {
                    $0.args(["-c", "sleep 5"]).timeoutMilliseconds(250)
                }
            } catch let err as MicrosandboxError {
                if err.code == .execTimeout { timedOut = true }
            }
            try check(timedOut, "ExecTimeoutError typed over msb.v1 bridge")

            // 5. Streaming exec + stdin + close + PTY resize + signal + kill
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

            let ptyStream = try await sb.execStreamWith("/bin/sh") {
                $0.args(["-c", "echo PTY_UP; sleep 30"]).tty(true).ttySize(rows: 24, cols: 80)
            }
            var sawPtyUp = false
            for try await ev in ptyStream {
                if case .stdout(let d) = ev, String(decoding: d, as: UTF8.self).contains("PTY_UP") {
                    sawPtyUp = true
                    try await ptyStream.resize(rows: 40, cols: 120)
                    try await ptyStream.signal(15)
                    try await ptyStream.kill()
                }
            }
            try check(sawPtyUp, "execStreamWith PTY + resize + signal + kill")

            // 6. Native 9P bind share (RW + RO enforcement) + named volume + fs() CRUD + copyFromHost/copyToHost
            let seed = try await sb.fs().readToString("/workspace/seed.txt")
            try check(seed.contains("HOST_9P_SEED"), "9P host RW share read")
            try await sb.fs().write("/workspace/from-guest.txt", text: "GUEST_WROTE")
            let hostRead = try String(contentsOf: shareDir.appendingPathComponent("from-guest.txt"), encoding: .utf8)
            try check(hostRead == "GUEST_WROTE", "9P host RW share write persisted to disk")

            let roCheck = try await sb.shell(
                "cat /ro-host/locked.txt; " +
                "(echo bad > /ro-host/x.txt 2>/dev/null && echo BAD || echo RO_WRITE_BLOCKED); " +
                "(mkdir /ro-host/d 2>/dev/null && echo BAD || echo RO_MKDIR_BLOCKED); " +
                "(rm /ro-host/locked.txt 2>/dev/null && echo BAD || echo RO_UNLINK_BLOCKED)"
            )
            try check(
                roCheck.stdout().contains("HOST_RO_SEED")
                    && roCheck.stdout().contains("RO_WRITE_BLOCKED")
                    && roCheck.stdout().contains("RO_MKDIR_BLOCKED")
                    && roCheck.stdout().contains("RO_UNLINK_BLOCKED"),
                "9P host RO share blocks write/mkdir/unlink (EROFS)"
            )

            let fs = sb.fs()
            try await fs.mkdir("/named/sub")
            try await fs.write("/named/sub/a.txt", text: "ALPHA")
            try check(try await fs.exists("/named/sub/a.txt"), "fs.exists")
            try check(try await fs.stat("/named/sub/a.txt").size == 5, "fs.stat")
            try await fs.copy(from: "/named/sub/a.txt", to: "/named/sub/b.txt")
            try await fs.rename(from: "/named/sub/b.txt", to: "/named/sub/c.txt")
            let list = try await fs.list("/named/sub")
            try check(list.count == 2, "fs.list (\(list.count) entries)")
            let hostSrc = tmpRoot.appendingPathComponent("host-in.bin")
            let hostDst = tmpRoot.appendingPathComponent("host-out.bin")
            let binPayload = Data((0..<8192).map { UInt8($0 & 0xFF) })
            try binPayload.write(to: hostSrc)
            try await fs.copyFromHost(hostPath: hostSrc.path, guestPath: "/named/sub/blob.bin")
            try await fs.copyToHost(guestPath: "/named/sub/blob.bin", hostPath: hostDst.path)
            try check(try Data(contentsOf: hostDst) == binPayload, "fs.copyFromHost & fs.copyToHost (8 KiB binary)")
            try await fs.remove("/named/sub/blob.bin")
            try await fs.remove("/named/sub/c.txt")
            try await fs.remove("/named/sub/a.txt")
            try await fs.removeDir("/named/sub")

            // 7. Live Internet over native POSIX HostNetworkBridge (apk update)
            let netOut = try await sb.shell("apk update")
            let lastNetLine = netOut.stdout()
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .components(separatedBy: "\n").last ?? ""
            try check(
                netOut.code == 0 && netOut.stdout().contains("distinct packages available"),
                "LIVE apk update over native POSIX HostNetworkBridge (\(lastNetLine))"
            )

            // 8. Detached Jobs (execDetached, execDetachedWith, getJob, listJobs, inspect, wait, logs, signal, kill)
            let job = try await sb.execDetached("/bin/sh", args: ["-c", "echo WK_JOB_OK"])
            let jExit = try await job.wait()
            let jLogs = try await job.logs()
            try check(jExit.success && jLogs.contains { $0.text().contains("WK_JOB_OK") }, "execDetached + wait + logs")
            let fetchedJob = try await sb.getJob(job.id)
            try check(try await fetchedJob.inspect().id == job.id, "getJob + inspect")
            let jPage = try await sb.listJobsWith { $0.all(true).limit(10) }
            try check(jPage.items.contains { $0.id == job.id }, "listJobsWith")

            let bgJob = try await sb.execDetachedWith("/bin/sh") { $0.args(["-c", "sleep 30"]) }
            try await bgJob.signal(15)
            try await bgJob.kill()
            _ = try await bgJob.wait()
            try check(true, "execDetachedWith + job.signal + job.kill")

            // 9. Observability + live memory hotplug
            let info = try await sb.info()
            let metrics = try await sb.metrics()
            let ping = try await sb.ping()
            let touch = try await sb.touch()
            try check(info.status == .running && metrics.memoryLimitBytes > 0 && ping.latencyMs >= 0 && touch.activitySeq >= 1, "info + metrics + ping + touch")
            let mod = try await sb.setMemory(Size.mib(224))
            try check(mod.memoryMib == 224, "live memory hotplug setMemory(224 MiB)")

            // 10. Live snapshot + Snapshot.list/get/remove + RestoreBuilder overrides + fork
            try await fs.write("/tmp/wk-snap.txt", text: "BEFORE_SNAP")
            let snap = try await sb.snapshot("wk-grp")
            try check(snap.sizeBytes > 1024, "live snapshot() (\(snap.sizeBytes / 1024) KiB)")
            let allSnaps = try await Snapshot.list()
            try check(allSnaps.contains { $0.name == snap.name }, "Snapshot.list()")
            let fetchedSnap = try await Snapshot.get(snap.name)
            try check(fetchedSnap.name == snap.name, "Snapshot.get()")
            let stillAlive = try await sb.shell("echo ALIVE_AFTER_SNAP")
            try check(stillAlive.stdout().contains("ALIVE_AFTER_SNAP"), "parent still running after live snapshot")

            let restored = try await Sandbox.restoreFrom(fetchedSnap)
                .name("wk-restored")
                .hostname("wk-restored-host")
                .workdir("/tmp")
                .env("RESTORED_FLAG", "yes")
                .disableNetwork()
                .restore()
            let restoredCheck = try await restored.shell("cat /tmp/wk-snap.txt && echo :$RESTORED_FLAG && pwd")
            try check(
                restoredCheck.stdout().contains("BEFORE_SNAP")
                    && restoredCheck.stdout().contains(":yes")
                    && restoredCheck.stdout().contains("/tmp"),
                "Sandbox.restoreFrom(snap) with hostname/workdir/env/disableNetwork overrides"
            )
            try await restored.destroy()

            let forked = try await sb.fork("wk-forked")
            try check(try await forked.fs().readToString("/tmp/wk-snap.txt") == "BEFORE_SNAP", "Sandbox.fork()")
            try await forked.destroy()
            try await Snapshot.remove(snap.name)
            try check(true, "Snapshot.remove()")

            // 11. Suspend to native disk + Resume + verify RAM & scripts
            try await fs.write("/tmp/wk-susp.txt", text: "SURVIVED_DISK")
            let susp = try await sb.suspend(snapshotId: "wk-full-snap")
            try check(susp.snapshotId == "wk-full-snap" && susp.bytes > 1024, "suspend() -> \(susp.bytes / (1024 * 1024)) MB on disk")

            sb = try await Sandbox.builder("wk-full")
                .image("alpine")
                .cpus(1)
                .maxCpus(2)
                .memory(Size.mib(192))
                .maxMemory(Size.mib(256))
                .script("hi", "#!/bin/sh\necho HI_FROM_SWIFT:$1\n")
                .volume("/workspace") { $0.bind("workspace") }
                .volume("/ro-host") { $0.bind("ro-host").readonly() }
                .volume("/named") { $0.named("wk-vol") }
                .volume("/owned") { $0.owned() }
                .resume(snapshotId: "wk-full-snap")
            try check(try await sb.fs().readToString("/tmp/wk-susp.txt") == "SURVIVED_DISK", "resume() preserved RAM state")
            try check((try await sb.exec("hi", args: ["resumed"])).stdout().contains("HI_FROM_SWIFT:resumed"), "resume() preserved scripts")

            // 12. Stop -> Start -> Restart -> Destroy -> Remove + Restricted & NetworkPolicy sandboxes
            try await sb.stop()
            try check(try await sb.status() == .stopped, "sb.stop()")
            sb = try await Sandbox.start("wk-full")
            try check(try await sb.status() == .running, "Sandbox.start()")

            sb = try await sb.restart()
            try check(!(try await sb.fs().exists("/tmp/wk-susp.txt")), "restart() fresh guest")
            try await Sandbox.remove("wk-full")
            var notFoundAfterRemove = false
            do { _ = try await Sandbox.get("wk-full") } catch { notFoundAfterRemove = true }
            try check(notFoundAfterRemove, "Sandbox.remove() + SandboxNotFoundError")
            try await Volume.remove("wk-vol")

            // 13. Restricted security profile + NetworkPolicy egress enforcement
            let restrictedSb = try await Sandbox.builder("wk-restricted")
                .image("alpine")
                .memory(Size.mib(128))
                .security(.restricted)
                .network {
                    $0.policy(
                        NetworkPolicy.builder()
                            .defaultDeny()
                            .egress { $0.tcp().port(443).allowDomain("dl-cdn.alpinelinux.org") }
                    )
                }
                .replace()
                .create()
            let secCfg = try await restrictedSb.config()
            try check(secCfg.security == .restricted, "security(.restricted) boot")
            let blockedNet = try await restrictedSb.shell("wget -q -T 3 -O - http://example.com >/dev/null 2>&1 && echo LEAKED || echo POLICY_BLOCKED")
            try check(blockedNet.stdout().contains("POLICY_BLOCKED"), "NetworkPolicy blocks disallowed egress live")
            try await restrictedSb.destroy()

            await webViewEngine.shutdown()
            print("\nALL EXHAUSTIVE LIVE APPLE WKWEBVIEW + RUST CORE API CHECKS PASSED!")
            return 0
        } catch {
            print("\n❌ WKWEBVIEW FULL-SURFACE SMOKE FAILED: \(error)")
            return 1
        }
    }

    var body: some Scene {
        WindowGroup {
            ContentView()
                #if os(macOS)
                .frame(minWidth: 640, minHeight: 480)
                #endif
        }
    }
}
