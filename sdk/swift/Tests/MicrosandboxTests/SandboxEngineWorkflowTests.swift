import Foundation
import Testing
@testable import Microsandbox

@Suite("Sandbox, Exec, Filesystem, Volumes, Snapshots, Jobs & Errors")
struct SandboxEngineWorkflowTests {
    @Test("Sandbox lifecycle, exec, streaming ExecHandle controls, and observability")
    func sandboxLifecycleExecStreamAndControls() async throws {
        let engine = MockSandboxEngine()

        let sb = try await Sandbox.builder("alpha")
            .engine(engine)
            .image("alpine")
            .cpus(2)
            .memory(Size.mib(256))
            .entrypoint(["/bin/sh"])
            .cmd(["-c", "echo hi"])
            .create()

        #expect(sb.name == "alpha")
        #expect(sb.agentVersion == "1.0.0-mock")

        // connectOrCreate returns existing running sandbox.
        let connected = try await Sandbox.builder("alpha")
            .engine(engine)
            .image("alpine")
            .connectOrCreate()
        #expect(connected.id == sb.id)

        // exec, execWith, execDefault, shell
        let out = try await sb.exec("/bin/echo", args: ["hello"])
        #expect(out.success)
        #expect(out.code == 0)
        #expect(out.status == ExitStatus(code: 0, success: true))
        #expect(out.stdout() == "ran:/bin/echo hello\n")

        let outWith = try await sb.execWith("/bin/ls") { $0.arg("-la").cwd("/tmp").env("K", "V") }
        #expect(outWith.stdout() == "ran:/bin/ls -la\n")

        let defOut = try await sb.execDefault()
        #expect(defOut.stdout() == "ran:/bin/sh -c echo hi\n")

        let shellOut = try await sb.shell("uname -a")
        #expect(shellOut.stdout() == "ran:/bin/sh -c uname -a\n")

        // Streaming exec: AsyncSequence, takeStdin, resize, signal, kill
        let handle = try await sb.execStreamWith("/bin/sh") { $0.arg("-i").tty(true).ttySize(rows: 24, cols: 80) }
        let stdin1 = await handle.takeStdin()
        let stdin2 = await handle.takeStdin()
        #expect(stdin1 != nil)
        #expect(stdin2 == nil)

        try await stdin1?.write("hello\n")
        try await stdin1?.write(Data([0x01, 0x02]))
        try await stdin1?.close()
        try await handle.resize(rows: 40, cols: 120)
        try await handle.signal(2)
        try await handle.kill()

        var events: [ExecEvent] = []
        for try await event in handle {
            events.append(event)
        }
        #expect(events.count == 4)
        #expect(events.first == .started(pid: 42))
        #expect(events.last == .exited(code: 0))

        let waitStatus = try await handle.wait()
        #expect(waitStatus.success)

        let record = try #require(await engine.getStreamRecord(handle.streamId))
        #expect(record.stdinChunks == [Data("hello\n".utf8), Data([0x01, 0x02])])
        #expect(record.stdinClosed)
        #expect(record.resizes.count == 1)
        #expect(record.resizes[0].0 == 40)
        #expect(record.resizes[0].1 == 120)
        #expect(record.signals == [2])
        #expect(record.killed)

        // Streaming exec collect()
        let collectHandle = try await sb.shellStream("echo collect")
        let collected = try await collectHandle.collect()
        #expect(collected.success)
        #expect(collected.stdout().contains("echo collect"))
        #expect(collected.stderr() == "err:warn\n")

        // execDefaultStream
        let defStream = try await sb.execDefaultStream()
        let defCollected = try await defStream.collect()
        #expect(defCollected.success)
        #expect(defCollected.stdout().contains("/bin/sh"))

        // Observability & live modify
        let info = try await sb.info()
        #expect(info.cpus == 2)
        #expect(info.memoryMib == 256)
        #expect(try await sb.status() == .running)
        #expect(try await sb.ping().name == "alpha")
        #expect(try await sb.touch().activitySeq == 1)
        #expect(try await sb.metrics().memoryLimitBytes == 256 * 1024 * 1024)
        #expect(try await sb.logs().count == 1)

        let mod = try await sb.modify(ModifyOptions(cpus: 4, memory: Size.mib(512)))
        #expect(mod.cpus == 4)
        #expect(mod.memoryMib == 512)
        let updatedInfo = try await sb.info()
        #expect(updatedInfo.cpus == 4)
        #expect(updatedInfo.memoryMib == 512)

        // Static lookup, list, stop, start, restart, fork, destroy
        #expect(try await Sandbox.get("alpha", engine: engine).id == sb.id)
        #expect(try await Sandbox.getRunning("alpha", engine: engine).id == sb.id)
        #expect(try await Sandbox.list(engine: engine).items.count == 1)

        try await sb.stop()
        do {
            _ = try await Sandbox.getRunning("alpha", engine: engine)
            Issue.record("Expected sandboxNotRunning error")
        } catch let err as MicrosandboxError {
            #expect(err.code == .sandboxNotRunning)
        }

        let started = try await Sandbox.start("alpha", engine: engine)
        #expect(started.id == sb.id)

        let restarted = try await sb.restart()
        #expect(restarted.id != sb.id)

        let forked = try await restarted.fork("alpha-fork")
        #expect(forked.name == "alpha-fork")

        try await forked.destroy()
        try await Sandbox.remove("alpha", engine: engine)
        #expect(try await Sandbox.list(engine: engine).items.isEmpty)
    }

    @Test("SandboxFsOps CRUD and copyFromHost/copyToHost transfers")
    func sandboxFsAndHostTransfers() async throws {
        let engine = MockSandboxEngine()
        let sb = try await Sandbox.builder("fs-test").engine(engine).image("alpine").create()
        let fs = sb.fs()

        try await fs.mkdir("/work")
        try await fs.write("/work/hello.txt", text: "hello guest")
        #expect(try await fs.exists("/work/hello.txt"))
        #expect(try await fs.readToString("/work/hello.txt") == "hello guest")

        try await fs.copy(from: "/work/hello.txt", to: "/work/copied.txt")
        try await fs.rename(from: "/work/copied.txt", to: "/work/moved.txt")
        let stat = try await fs.stat("/work/moved.txt")
        #expect(stat.kind == .file)
        #expect(stat.size == Int64("hello guest".utf8.count))

        let entries = try await fs.list("/work")
        #expect(entries.map(\.path) == ["/work/hello.txt", "/work/moved.txt"])

        // Test copyFromHost and copyToHost for both file and nested directory.
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("msb-swift-fs-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)

        let srcDir = tmpDir.appendingPathComponent("src", isDirectory: true)
        let nestedDir = srcDir.appendingPathComponent("sub", isDirectory: true)
        try FileManager.default.createDirectory(at: nestedDir, withIntermediateDirectories: true)
        try Data("root-file".utf8).write(to: srcDir.appendingPathComponent("a.txt"))
        try Data("nested-file".utf8).write(to: nestedDir.appendingPathComponent("b.txt"))

        try await fs.copyFromHost(hostPath: srcDir, guestPath: "/uploaded")
        #expect(try await fs.readToString("/uploaded/a.txt") == "root-file")
        #expect(try await fs.readToString("/uploaded/sub/b.txt") == "nested-file")

        let dstDir = tmpDir.appendingPathComponent("downloaded", isDirectory: true)
        try await fs.copyToHost(guestPath: "/uploaded", hostPath: dstDir)
        #expect(try String(contentsOf: dstDir.appendingPathComponent("a.txt"), encoding: .utf8) == "root-file")
        #expect(try String(contentsOf: dstDir.appendingPathComponent("sub/b.txt"), encoding: .utf8) == "nested-file")

        try await fs.remove("/work/moved.txt")
        #expect(try await fs.exists("/work/moved.txt") == false)
        try await fs.removeDir("/work")
        #expect(try await fs.exists("/work") == false)
    }

    @Test("Volumes, Snapshots, RestoreBuilder, Jobs, suspend/resume, and typed errors")
    func volumesSnapshotsRestoreJobsSuspendResumeAndErrors() async throws {
        let engine = MockSandboxEngine()

        // Volumes
        let vol = try await Volume.builder("cache-vol")
            .engine(engine)
            .kind(.disk)
            .size(Size.mib(128))
            .quota(Size.mib(256))
            .format("qcow2")
            .fstype("ext4")
            .label("tier", "warm")
            .create()

        #expect(vol.name == "cache-vol")
        let volInfo = try await vol.info()
        #expect(volInfo.labels["tier"] == "warm")
        #expect(volInfo.capacityBytes == Int64(128 * 1024 * 1024))

        #expect(try await Volume.list(engine: engine).count == 1)
        #expect(try await Volume.get("cache-vol", engine: engine).id == vol.id)

        do {
            _ = try await Volume.builder("cache-vol").engine(engine).create()
            Issue.record("Expected volumeAlreadyExists")
        } catch let err as MicrosandboxError {
            #expect(err.code == .volumeAlreadyExists)
        }

        try await vol.destroy()
        #expect(try await Volume.list(engine: engine).isEmpty)

        // Jobs
        let sb = try await Sandbox.builder("worker").engine(engine).image("alpine").create()
        let job = try await sb.execDetachedWith("/bin/sleep") { $0.arg("1").env("JOB", "1") }
        let jobInfo = try await job.inspect()
        #expect(jobInfo.command == ["/bin/sleep", "1"])
        #expect(try await job.wait().success)
        try await job.signal(15)
        try await job.kill()
        #expect(await engine.getJobSignals(job.id) == [15, 9])
        #expect(try await job.logs().first?.text() == "job-output:/bin/sleep\n")

        #expect(try await sb.getJob(job.id).id == job.id)
        #expect(try await sb.listJobsWith { $0.all(true).limit(10) }.items.count == 1)

        // Snapshots & RestoreBuilder
        try await sb.fs().write("/state.txt", text: "checkpointed-v1")
        let snapRes = try await sb.snapshotWith("checkpoints") {
            SnapshotCaptureOptions(name: "v1", full: true, guestFlush: .auto, labels: ["env": "prod"])
        }
        #expect(snapRes.group == "checkpoints")
        #expect(snapRes.name == "v1")

        #expect(try await Snapshot.list(engine: engine).count == 1)
        let fetchedSnap = try await Snapshot.get("checkpoints/v1", engine: engine)
        #expect(fetchedSnap.metadata.labels["env"] == "prod")

        let restored = try await Sandbox.restore(fetchedSnap, engine: engine)
            .name("worker-restored")
            .cpus(4)
            .memory(Size.mib(512))
            .env("RESTORED", "1")
            .disableNetwork()
            .restore()

        #expect(restored.name == "worker-restored")
        #expect(try await restored.fs().readToString("/state.txt") == "checkpointed-v1")
        let restoredCfg = try await restored.config()
        #expect(restoredCfg.cpus == 4)
        #expect(restoredCfg.memoryMib == 512)
        #expect(restoredCfg.env["RESTORED"] == "1")

        try await Snapshot.remove("checkpoints/v1", engine: engine)

        // Resident pause & resume + snapshot restore by ID
        try await sb.pause()
        #expect(try await sb.status() == .paused)
        try await sb.resume()
        #expect(try await sb.status() == .running)

        try await sb.fs().write("/persisted.txt", text: "across-snapshot")
        let bgSnap = try await sb.snapshot("snap-bg-1")
        #expect(bgSnap.sizeBytes > 0)

        let resumed = try await Sandbox.restore(bgSnap.snapshot.id, engine: engine)
            .name("worker-resumed")
            .restore()
        #expect(try await resumed.fs().readToString("/persisted.txt") == "across-snapshot")

        // Typed RPC error decoding for all codes
        for code in MicrosandboxErrorCode.allCases {
            let err = MicrosandboxError.fromRPC(code: code.rawValue, message: "msg-\(code.rawValue)")
            #expect(err.code == code)
            #expect(err.message == "msg-\(code.rawValue)")
        }
        let fallback = MicrosandboxError.fromRPC(code: "unrecognized", message: "boom")
        #expect(fallback.code == .runtime)
    }

    @Test("Sandbox.setDefaultEngine wires default engine into builders and static APIs")
    func defaultEngineDependencyInjection() async throws {
        let engine = MockSandboxEngine()
        Sandbox.setDefaultEngine(engine)
        defer { Sandbox.setDefaultEngine(nil) }

        let sb = try await Sandbox.builder("default-wired").image("alpine").create()
        #expect(try await Sandbox.get("default-wired").id == sb.id)
        #expect(try await Sandbox.list().items.count == 1)
        try await sb.destroy()
    }

    @Test("Sandbox logStream, metricsStream, recordEvents, and eventStream unsupported check")
    func observabilityStreamsAndEvents() async throws {
        let engine = MockSandboxEngine()
        let sb = try await Sandbox.builder("obs-swift")
            .engine(engine)
            .image("alpine")
            .recordEvents([.network])
            .recordEventFilters([
                .category(.network),
                .filter(NetworkEventFilter(kind: .dns, outcomes: [.denied], directions: [.egress])),
            ])
            .create()

        let cfg = try await sb.config()
        #expect(cfg.recordEvents?.count == 2)

        _ = try await sb.exec("echo", args: ["hello-stream"])
        var logEntries: [LogEntry] = []
        for try await entry in try await sb.logStream(LogStreamOptions(follow: false)) {
            logEntries.append(entry)
        }
        #expect(!logEntries.isEmpty)

        var firstMetric: SandboxMetrics?
        for try await sample in try await sb.metricsStream(intervalMs: 10) {
            firstMetric = sample
            break
        }
        #expect(firstMetric != nil)

        do {
            _ = try await sb.eventStream()
            Issue.record("expected unsupportedOperation error for eventStream")
        } catch let err as MicrosandboxError {
            #expect(err.code == .unsupportedOperation)
        }

        try await sb.destroy()
    }
}
