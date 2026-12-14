import Foundation
import Testing
@testable import Microsandbox

@Suite("Live Desktop NativeRuntimeEngine E2E")
struct LiveDesktopE2ETests {
    @Test("WKWebViewEngine rejects .vm runtime while SandboxRuntimeName accepts .vm for desktop")
    func wkWebViewRejectsVmRuntime() async throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("msb-wk-vm-guard-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let engine = WKWebViewEngine(
            configuration: WKWebViewEngineConfiguration(
                assetsDirectory: tmpDir,
                shareRootDirectory: tmpDir.appendingPathComponent("shares"),
                snapshotDirectory: tmpDir.appendingPathComponent("snapshots"),
                autoSuspendOnBackground: false
            )
        )

        let cfg = Sandbox.builder("vm-on-mobile")
            .image("alpine")
            .runtime(.vm)
            .build()
        #expect(cfg.runtime == .vm)

        do {
            _ = try await engine.createSandbox(config: cfg)
            Issue.record("Expected WKWebViewEngine to reject .vm runtime")
        } catch let err as MicrosandboxError {
            #expect(err.code == .unsupportedOperation)
        }
    }

    @Test(
        "Desktop LocalContext live HVF microVM E2E: exec, fs, detached jobs, modify, snapshot/restore, fork, suspend/resume",
        .enabled(if: ProcessInfo.processInfo.environment["MSB_LIVE_DESKTOP_E2E"] == "1")
    )
    func desktopLocalContextFullLiveE2E() async throws {
        let shortId = String(UUID().uuidString.prefix(8))
        let tempHome = URL(fileURLWithPath: "/tmp/msb-\(shortId)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempHome, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempHome) }

        let userCache = ProcessInfo.processInfo.environment["MSB_LIVE_CACHE_DIR"]
        let local = try LocalContext(
            LocalContextOptions(
                home: tempHome.path,
                cacheDir: userCache
            )
        )

        let sb = try await local.sandbox("swift-live-e2e")
            .image("alpine")
            .runtime(.vm)
            .cpus(1)
            .maxCpus(2)
            .memory(256.mib)
            .maxMemory(512.mib)
            .metricsSampleIntervalMs(2345)
            .quietLogs()
            .disableNetwork()
            .create()

        var activeSandboxes: [Sandbox] = [sb]
        defer {
            // Best-effort cleanup if an assertion fails mid-test.
            let cleanup = activeSandboxes
            Task {
                for box in cleanup {
                    try? await box.destroy()
                }
            }
        }

        // 1. Exec & guest filesystem.
        let uname = try await sb.exec("uname", args: ["-a"])
        #expect(uname.status.success)
        #expect(uname.stdout().contains("Linux"))

        try await sb.fs().write("/tmp/swift-live.txt", text: "from-swift-live-e2e")
        #expect(try await sb.fs().readToString("/tmp/swift-live.txt") == "from-swift-live-e2e")

        // 1b. Real metadata from info(), config(), and list() (no fabricated defaults).
        let liveInfo = try await sb.info()
        #expect(liveInfo.status == .running)
        #expect(liveInfo.runtime == "vm")
        #expect(liveInfo.cpus == 1)
        #expect(liveInfo.memoryMib == 256)

        let liveCfg = try await sb.config()
        #expect(liveCfg.runtime == .vm)
        #expect(liveCfg.cpus == 1)
        #expect(liveCfg.memoryMib == 256)
        #expect(liveCfg.metricsSampleIntervalMs == 2345)
        #expect(liveCfg.quietLogs == true)
        #expect(liveCfg.network.enabled == false)

        let page = try await Sandbox.list(engine: local.engine)
        let listed = page.items.first { $0.name == "swift-live-e2e" }
        #expect(listed?.status == .running)
        #expect(listed?.cpus == 1)
        #expect(listed?.memoryMib == 256)

        // 2. Detached jobs: start, wait, logs, listJobs, inspect, kill.
        let job = try await sb.execDetached("/bin/sh", args: ["-c", "echo SWIFT_JOB_LIVE_OK"])
        let jobExit = try await job.wait()
        #expect(jobExit.success)
        #expect(jobExit.code == 0)

        let jobInfo = try await job.inspect()
        #expect(jobInfo.id == job.id)
        #expect(jobInfo.state == JobState.exited)

        let logs = try await job.logs()
        let combinedLogs = logs.map { $0.text() }.joined()
        #expect(combinedLogs.contains("SWIFT_JOB_LIVE_OK"))

        let jobPage = try await sb.listJobsWith { $0.all(true).limit(20) }
        #expect(jobPage.items.contains { $0.id == job.id })

        let sleeper = try await sb.execDetached("/bin/sleep", args: ["30"])
        try await sleeper.kill()
        let sleeperExit = try await sleeper.wait()
        #expect(!sleeperExit.success)

        // 3. Live resource modification (cpus 1 -> 2) and strict bounds rejection.
        for invalidCpus in [258, 0, -1] {
            do {
                _ = try await sb.modify(ModifyOptions(cpus: invalidCpus))
                Issue.record("Expected modify(cpus: \(invalidCpus)) to fail validation")
            } catch let err as MicrosandboxError {
                #expect(err.code == .invalidConfig)
            }
        }
        let plan = try await sb.modify(ModifyOptions(cpus: 2))
        #expect(plan.cpus == 2)

        // 4. Snapshot capture, list, get, missing-snapshot error code, restore overrides, remove.
        do {
            _ = try await Snapshot.get("does-not-exist-snap", engine: local.engine)
            Issue.record("Expected Snapshot.get on missing snapshot to throw")
        } catch let err as MicrosandboxError {
            #expect(err.code == .snapshotNotFound)
        }

        let captured = try await sb.snapshot("swift-live-snap")
        #expect(captured.group == "swift-live-snap")
        #expect(captured.snapshot.metadata.config.runtime == .vm)

        let snaps = try await Snapshot.list(engine: local.engine)
        #expect(snaps.contains { $0.group == "swift-live-snap" })

        let fetched = try await Snapshot.get("swift-live-snap", engine: local.engine)
        #expect(fetched.group == "swift-live-snap")

        let restored = try await Sandbox.restoreFrom(fetched)
            .name("swift-live-restored")
            .maxDurationSeconds(120)
            .idleTimeoutSeconds(60)
            .disableNetwork()
            .restore()
        activeSandboxes.append(restored)
        let restoredCfg = try await restored.config()
        #expect(restoredCfg.maxDurationSeconds == 120)
        #expect(restoredCfg.idleTimeoutSeconds == 60)
        #expect(try await restored.fs().readToString("/tmp/swift-live.txt") == "from-swift-live-e2e")
        try await restored.destroy()
        activeSandboxes.removeAll { $0.id == restored.id }

        try await Snapshot.remove("swift-live-snap", engine: local.engine)

        // 5. Live fork into independent sibling sandbox.
        let forked = try await sb.fork("swift-live-forked")
        activeSandboxes.append(forked)
        #expect(try await forked.fs().readToString("/tmp/swift-live.txt") == "from-swift-live-e2e")
        try await forked.fs().write("/tmp/fork-only.txt", text: "child-isolated")
        #expect(try await sb.fs().exists("/tmp/fork-only.txt") == false)
        try await forked.destroy()
        activeSandboxes.removeAll { $0.id == forked.id }

        // 6. Live suspend + resume.
        try await sb.fs().write("/tmp/before-suspend.txt", text: "suspend-state-99")
        let suspended = try await sb.suspend(snapshotId: "swift-suspend-snap")
        #expect(suspended.snapshotId == "swift-suspend-snap")
        #expect(suspended.bytes > 0)
        // Allocated disk blocks should reflect actual usage (~50-200 MiB), not 4 GiB sparse logical size.
        #expect(suspended.bytes < 1024 * 1024 * 1024)

        // Verify checkpoint metadata stays immutable even if the source sandbox name is reused.
        let snapBeforeReuse = try await Snapshot.get("swift-suspend-snap", engine: local.engine)
        let capturedCpus = snapBeforeReuse.metadata.config.cpus
        #expect(capturedCpus >= 1)
        #expect(snapBeforeReuse.metadata.config.memoryMib == 256)

        try await sb.destroy()
        activeSandboxes.removeAll { $0.id == sb.id }

        let replacement = try await local.sandbox("swift-live-e2e")
            .image("alpine")
            .runtime(.vm)
            .cpus(capturedCpus == 1 ? 2 : 1)
            .memory(384.mib)
            .disableNetwork()
            .create()
        activeSandboxes.append(replacement)

        let snapAfterReuse = try await Snapshot.get("swift-suspend-snap", engine: local.engine)
        #expect(snapAfterReuse.metadata.config.cpus == capturedCpus)
        #expect(snapAfterReuse.metadata.config.memoryMib == 256)

        try await replacement.destroy()
        activeSandboxes.removeAll { $0.id == replacement.id }

        let resumed = try await local.sandbox("swift-live-resumed")
            .image("alpine")
            .runtime(.vm)
            .cpus(2)
            .maxCpus(2)
            .memory(256.mib)
            .maxMemory(512.mib)
            .disableNetwork()
            .resume(snapshotId: "swift-suspend-snap")
        activeSandboxes.append(resumed)
        #expect(try await resumed.fs().readToString("/tmp/before-suspend.txt") == "suspend-state-99")

        try await resumed.destroy()
        activeSandboxes.removeAll()
        try await Snapshot.remove("swift-suspend-snap", engine: local.engine)

        // 7. Live DNS + TLS config round-trip through UniFFI + NativeRuntimeEngine.
        let netSb = try await local.sandbox("swift-live-net-cfg")
            .image("alpine")
            .runtime(.vm)
            .cpus(1)
            .memory(256.mib)
            .network { net in
                net.dns { dns in
                    dns.nameservers(["1.1.1.1"]).queryTimeoutMs(3456)
                }
                .tls { tls in
                    tls.bypass("example.com")
                }
            }
            .create()
        activeSandboxes.append(netSb)
        let netCfg = try await netSb.config()
        #expect(netCfg.network.enabled == true)
        #expect(netCfg.network.dns?.nameservers == ["1.1.1.1:53"])
        #expect(netCfg.network.dns?.queryTimeoutMs == 3456)
        #expect(netCfg.network.tls?.enabled == true)
        #expect(netCfg.network.tls?.bypass == ["example.com"])
        try await netSb.destroy()
        activeSandboxes.removeAll()
    }
}
