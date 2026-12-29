package dev.microsandbox

import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.test.runTest
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SandboxApiTest {
    @Test
    fun sandboxLifecycleExecStreamingFsJobsVolumesAndSnapshots() = runTest {
        val engine = MockSandboxEngine()
        Microsandbox.setDefaultEngine(engine)

        try {
            // Volumes
            val vol = Volume.builder("app-data")
                .kind(VolumeKind.DIR)
                .quota(128.MiB)
                .label("env", "test")
                .create()
            assertEquals("app-data", vol.name)
            assertEquals(1, Volume.list().size)
            assertEquals("test", Volume.get("app-data").info().labels["env"])

            // Create & connectOrCreate
            val sbx = Sandbox.builder("demo")
                .image("alpine")
                .memory(256.MiB)
                .entrypoint("/bin/sh")
                .cmd("-c", "echo default")
                .volume("/data") { named("app-data") }
                .create()
            assertEquals("demo", sbx.name)
            assertEquals(SandboxStatus.RUNNING, sbx.status())
            assertEquals(sbx.id, Sandbox.builder("demo").connectOrCreate().id)
            assertEquals(sbx.id, Sandbox.get("demo").id)
            assertEquals(sbx.id, Sandbox.getRunning("demo").id)
            assertEquals(1, Sandbox.list().items.size)

            // Exec + execWith + execDefault + shell
            val out = sbx.exec("echo", "hello")
            assertTrue(out.success)
            assertEquals(0, out.code)
            assertEquals("ran:echo hello", out.stdout())

            val outWith = sbx.execWith("env") {
                cwd("/tmp")
                env("FOO", "BAR")
                stdinBytes("abc")
            }
            assertTrue(outWith.success)
            assertEquals("/tmp", engine.lastExecOptions?.cwd)
            assertEquals("BAR", engine.lastExecOptions?.env?.get("FOO"))

            val defOut = sbx.execDefault()
            assertEquals("default-ok", defOut.stdout())

            val shOut = sbx.shell("uname -a")
            assertEquals("ran:/bin/sh -c uname -a", shOut.stdout())

            // Streaming exec with Flow, takeStdin, resize, signal, collect
            val streamHandle = sbx.execStreamWith("cat") { tty(true).ttySize(24, 80) }
            val stdin = streamHandle.takeStdin()
            assertNotNull(stdin)
            assertNull(streamHandle.takeStdin()) // second call returns null
            stdin.write("hello-stdin")
            stdin.closeAsync()
            streamHandle.resize(40, 120)
            streamHandle.signal(2)

            val events = streamHandle.events.toList()
            assertEquals(3, events.size)
            assertIs<ExecEvent.Started>(events[0])
            assertEquals("stream-chunk", (events[1] as ExecEvent.Stdout).text())
            assertEquals(0, (events[2] as ExecEvent.Exited).code)
            assertEquals(listOf("hello-stdin"), engine.writtenStdin)
            assertTrue(engine.stdinClosed)
            assertEquals(40 to 120, engine.lastResize)
            assertEquals(2, engine.lastSignal)

            val collected = sbx.execStream("echo", "collect-me").collect()
            assertTrue(collected.success)
            assertEquals("stream-chunk", collected.stdout())

            // Filesystem + copyFromHost / copyToHost
            val fs = sbx.fs()
            fs.mkdir("/data/sub")
            fs.write("/data/sub/hello.txt", "world")
            assertTrue(fs.exists("/data/sub/hello.txt"))
            assertEquals("world", fs.readToString("/data/sub/hello.txt"))
            assertEquals(FsEntryKind.FILE, fs.stat("/data/sub/hello.txt").kind)
            fs.copy("/data/sub/hello.txt", "/data/sub/copy.txt")
            fs.rename("/data/sub/copy.txt", "/data/sub/moved.txt")
            assertTrue(fs.list("/data/sub").any { it.path == "/data/sub/moved.txt" })

            val tmpDir = Files.createTempDirectory("msb-fs-transfer").toFile()
            try {
                val srcFile = File(tmpDir, "upload.txt").apply { writeText("from-host-disk") }
                fs.copyFromHost(srcFile, "/data/uploaded.txt")
                assertEquals("from-host-disk", fs.readToString("/data/uploaded.txt"))

                val dstFile = File(tmpDir, "nested/download.txt")
                fs.copyToHost("/data/uploaded.txt", dstFile)
                assertEquals("from-host-disk", dstFile.readText())
            } finally {
                tmpDir.deleteRecursively()
            }

            fs.remove("/data/sub/moved.txt")
            fs.removeDir("/data/sub")

            // Detached jobs
            val job = sbx.execDetached("sleep", "1")
            assertEquals(JobState.RUNNING, job.inspect().state)
            assertEquals(1, sbx.listJobs().items.size)
            assertEquals(1, sbx.listJobsWith { all(true).limit(10) }.items.size)
            job.signal(15)
            val jobExit = job.wait()
            assertTrue(jobExit.success)
            assertEquals("job-output", job.logs().single().text())
            assertEquals(job.id, sbx.getJob(job.id).id)

            // Observability & live resize
            assertEquals("demo", sbx.info().name)
            assertEquals("demo", sbx.ping().name)
            assertEquals(1L, sbx.touch().activitySeq)
            assertTrue(sbx.metrics().memoryLimitBytes > 0)
            assertEquals(1, sbx.logs().size)

            val plan = sbx.modify(ModifyOptions(cpus = 4, memory = 512.MiB))
            assertEquals(4, plan.cpus)
            assertEquals(512, plan.memoryMib)
            val plan2 = sbx.modify(ModifyOptions(cpus = 2, memory = 384.MiB))
            assertEquals(2, plan2.cpus)
            assertEquals(384, plan2.memoryMib)

            // Snapshots, RestoreBuilder, Fork, Pause & Resume
            val snapResult = sbx.snapshotWith("release") {
                name("v1")
                label("stage", "qa")
            }
            assertEquals("release", snapResult.group)
            assertEquals("v1", snapResult.name)
            assertEquals(1, Snapshot.list().size)
            assertEquals("release/v1", Snapshot.get("release/v1").id)

            val restored = Sandbox.restore(snapResult.snapshot)
                .name("demo-restored")
                .cpus(2)
                .memory(512.MiB)
                .env("RESTORED", "1")
                .disableNetwork()
                .restore()
            assertEquals("demo-restored", restored.name)

            val forked = sbx.fork("demo-fork")
            assertEquals("demo-fork", forked.name)

            sbx.pause()
            assertEquals(SandboxStatus.PAUSED, sbx.status())
            sbx.resume()
            assertEquals(SandboxStatus.RUNNING, sbx.status())

            val restarted = sbx.restart()
            assertEquals("demo", restarted.name)
            restarted.destroy()
            forked.destroy()
            restored.destroy()
            Snapshot.remove("release/v1")
            vol.destroy()
        } finally {
            Microsandbox.setDefaultEngine(null)
            engine.close()
        }
    }

    @Test
    fun hostFsBridgeEnforcesStrictContainmentAndRejectsSymlinkEscape() {
        val baseDir = Files.createTempDirectory("msb-hostfs-test").toFile()
        val shareDir = File(baseDir, "share").apply { mkdirs() }
        val outsideDir = File(baseDir, "outside").apply { mkdirs() }
        val secretFile = File(outsideDir, "secret.txt").apply { writeText("TOP_SECRET") }

        val bridge = HostFsBridge(defaultRootDir = shareDir)
        try {
            // Normal file round-trip over `fs.*` RPC methods.
            bridge.handleBridgeCall("fs.mkdir", jsonObject { putStringList("parts", listOf("sub")) })
            val openRes = bridge.handleBridgeCall(
                "fs.open",
                jsonObject {
                    putStringList("parts", listOf("sub", "note.txt"))
                    put("opts", jsonObject { put("write", true); put("create", true); put("truncate", true) })
                },
            ) as JsonObject
            val handleId = openRes.int("handleId")!!

            val writeRes = bridge.handleBridgeCall(
                "fs.write",
                jsonObject {
                    put("handleId", handleId)
                    put("offset", 0)
                    put("data", Base64Codec.encodeUtf8("hello-9p"))
                },
            ) as JsonObject
            assertEquals(8, writeRes.int("bytesWritten"))

            val readRes = bridge.handleBridgeCall(
                "fs.read",
                jsonObject {
                    put("handleId", handleId)
                    put("offset", 0)
                    put("length", 64)
                },
            ) as JsonObject
            assertEquals("hello-9p", String(Base64Codec.decode(readRes.requireString("data"))))

            bridge.handleBridgeCall("fs.close", jsonObject { put("handleId", handleId) })

            val dirList = bridge.handleBridgeCall(
                "fs.readdir",
                jsonObject { putStringList("parts", listOf("sub")) },
            ) as JsonArray
            assertEquals(1, dirList.size)
            assertEquals("note.txt", (dirList[0] as JsonObject).string("name"))

            // Reject `..`, `.`, `/`, `\`, NUL path traversal attempts.
            for (badParts in listOf(
                listOf(".."),
                listOf("sub", "..", "..", "outside", "secret.txt"),
                listOf("."),
                listOf("a/b"),
                listOf("a\\b"),
                listOf("bad\u0000name"),
                listOf(""),
            )) {
                val err = assertFailsWith<HostFsErrnoException> {
                    bridge.handleBridgeCall("fs.stat", jsonObject { putStringList("parts", badParts) })
                }
                assertEquals(HostFsErrnoException.EINVAL, err.errno)
            }

            // Reject symlink pointing outside the share root.
            val escapingLink = File(shareDir, "escape-link")
            Files.createSymbolicLink(escapingLink.toPath(), secretFile.toPath())
            val symErr = assertFailsWith<HostFsErrnoException> {
                bridge.handleBridgeCall("fs.stat", jsonObject { putStringList("parts", listOf("escape-link")) })
            }
            assertEquals(HostFsErrnoException.EACCES, symErr.errno)

            // Reject symlink directory traversal (`dir-link/secret.txt`).
            val escapingDirLink = File(shareDir, "escape-dir")
            Files.createSymbolicLink(escapingDirLink.toPath(), outsideDir.toPath())
            val dirSymErr = assertFailsWith<HostFsErrnoException> {
                bridge.handleBridgeCall(
                    "fs.stat",
                    jsonObject { putStringList("parts", listOf("escape-dir", "secret.txt")) },
                )
            }
            assertEquals(HostFsErrnoException.EACCES, dirSymErr.errno)

            // Read-only share rejects writes with EROFS.
            val roDir = File(baseDir, "ro").apply { mkdirs() }
            bridge.registerShare("ro-share", roDir, readonly = true)
            val roErr = assertFailsWith<HostFsErrnoException> {
                bridge.handleBridgeCall(
                    "fs.mkdir",
                    jsonObject {
                        put("shareId", "ro-share")
                        putStringList("parts", listOf("blocked"))
                    },
                )
            }
            assertEquals(HostFsErrnoException.EROFS, roErr.errno)

            // Unregistered non-empty shareId is rejected even on a fresh bridge with no shares yet.
            val bindRoot = File(baseDir, "bind-root").apply { mkdirs() }
            val bindBridge = HostFsBridge(defaultRootDir = bindRoot)
            try {
                val unregErr = assertFailsWith<HostFsErrnoException> {
                    bindBridge.handleBridgeCall(
                        "fs.readdir",
                        jsonObject {
                            put("shareId", "workspace")
                            putStringList("parts", emptyList())
                        },
                    )
                }
                assertEquals(HostFsErrnoException.EACCES, unregErr.errno)

                val cfg = Sandbox.builder("bind-test")
                    .image("alpine")
                    .volume("/workspace") { bind("workspace") }
                    .volume("/assets") { bind("assets").readonly() }
                    .build()
                bindBridge.registerBindMounts(cfg.volumes)

                bindBridge.handleBridgeCall(
                    "fs.mkdir",
                    jsonObject {
                        put("shareId", "workspace")
                        putStringList("parts", listOf("only-in-workspace"))
                    },
                )
                val wsEntries = bindBridge.handleBridgeCall(
                    "fs.readdir",
                    jsonObject {
                        put("shareId", "workspace")
                        putStringList("parts", emptyList())
                    },
                ) as JsonArray
                val assetsEntries = bindBridge.handleBridgeCall(
                    "fs.readdir",
                    jsonObject {
                        put("shareId", "assets")
                        putStringList("parts", emptyList())
                    },
                ) as JsonArray
                assertEquals(1, wsEntries.size)
                assertEquals(0, assetsEntries.size)

                val assetsWriteErr = assertFailsWith<HostFsErrnoException> {
                    bindBridge.handleBridgeCall(
                        "fs.mkdir",
                        jsonObject {
                            put("shareId", "assets")
                            putStringList("parts", listOf("blocked"))
                        },
                    )
                }
                assertEquals(HostFsErrnoException.EROFS, assetsWriteErr.errno)

                assertFailsWith<InvalidConfigException> {
                    bindBridge.registerBindMount("../outside", readonly = false)
                }
                assertFailsWith<InvalidConfigException> {
                    bindBridge.registerBindMount("/etc", readonly = true)
                }
                // Conflicting reuse of an existing share in EITHER direction (rw -> ro or ro -> rw) must fail.
                assertFailsWith<InvalidConfigException> {
                    bindBridge.registerBindMount("workspace", readonly = true)
                }
                assertFailsWith<InvalidConfigException> {
                    bindBridge.registerBindMount("assets", readonly = false)
                }
            } finally {
                bindBridge.close()
            }
        } finally {
            bridge.close()
            baseDir.deleteRecursively()
        }
    }

    @Test
    fun diskSnapshotStorePersistsAtomicallyAndRejectsTraversalIds() {
        val dir = Files.createTempDirectory("msb-snapstore-test").toFile()
        try {
            val store = DiskSnapshotStore(dir)
            val payload = byteArrayOf(10, 20, 30, 40, 50)
            store.save("snap-1", payload)
            assertContentEquals(payload, store.load("snap-1"))
            assertEquals(listOf("snap-1"), store.listIds())

            // Bridge RPC round-trip
            store.handleBridgeCall(
                "store.save",
                jsonObject {
                    put("id", "snap-2")
                    put("data", Base64Codec.encodeUtf8("snapshot-bytes"))
                },
            )
            val loaded = store.handleBridgeCall("store.load", jsonObject { put("id", "snap-2") }) as JsonObject
            assertEquals("snapshot-bytes", String(Base64Codec.decode(loaded.requireString("data"))))

            store.handleBridgeCall("store.remove", jsonObject { put("id", "snap-2") })
            val afterRemove = store.handleBridgeCall("store.load", jsonObject { put("id", "snap-2") }) as JsonObject
            assertEquals(JsonNull, afterRemove.fields["data"])

            // Path traversal IDs must be rejected.
            for (badId in listOf("", ".", "..", "../escape", "a/b", "a\\b", "bad id", "a\u0000b")) {
                assertFailsWith<InvalidConfigException> { store.save(badId, payload) }
                assertFailsWith<InvalidConfigException> { store.load(badId) }
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun errorCodesMapToTypedExceptions() {
        for (code in MicrosandboxErrorCode.entries) {
            val ex = MicrosandboxException.fromWire(code.wireCode, "boom:${code.wireCode}")
            assertEquals(code, ex.code)
            assertEquals("boom:${code.wireCode}", ex.message)
        }
        assertIs<SandboxNotFoundException>(MicrosandboxException.fromWire("sandboxNotFound", "missing"))
        assertIs<ExecTimeoutException>(MicrosandboxException.fromWire("execTimeout", "slow"))
        assertIs<UnsupportedException>(MicrosandboxException.fromWire("unsupported", "no kvm"))
        assertIs<VolumeAlreadyExistsException>(MicrosandboxException.fromWire("volumeAlreadyExists", "dup"))
        assertIs<SnapshotNotFoundException>(MicrosandboxException.fromWire("snapshotNotFound", "gone"))
        assertEquals(MicrosandboxErrorCode.CUSTOM, MicrosandboxException.fromWire("somethingNew", "x").code)
        assertFalse(SandboxNotRunningException("demo").message.isEmpty())
    }

    @Test
    fun observabilityStreamsAndRecordEventsWork() = runTest {
        val engine = MockSandboxEngine()
        val sb = Sandbox.builder("obs-demo")
            .engine(engine)
            .image("alpine")
            .recordEvents(listOf(EventCategory.NETWORK))
            .recordEventFilters(
                listOf(
                    EventRecordingSelector.Category(EventCategory.NETWORK),
                    EventRecordingSelector.Filter(
                        NetworkEventFilter(
                            kind = NetworkEventKind.DNS,
                            outcomes = listOf(NetworkEventOutcome.DENIED),
                            directions = listOf(NetworkEventDirection.EGRESS),
                        ),
                    ),
                ),
            )
            .create()

        val cfgJson = sb.config().toJson()
        val recorded = cfgJson.array("recordEvents")
        assertNotNull(recorded)
        assertEquals(2, recorded.elements.size)

        val logEntries = sb.logStream(LogStreamOptions(follow = false)).toList()
        assertTrue(logEntries.isNotEmpty())

        val firstSample = sb.metricsStream(intervalMs = 10L).first()
        assertTrue(firstSample.memoryLimitBytes >= 0L)
    }

    @Test
    fun eventStreamThrowsUnsupportedOnNonLocalEngine() = runTest {
        val engine = MockSandboxEngine()
        val sb = Sandbox.builder("ev-demo").engine(engine).image("alpine").create()
        assertFailsWith<UnsupportedOperationMicrosandboxException> {
            sb.eventStream().collect {}
        }
        Unit
    }
}

/** In-memory [SandboxEngine] double exercising the full Kotlin SDK API surface. */
private class MockSandboxEngine : SandboxEngine {
    private var seq = 1
    private val sandboxes = linkedMapOf<String, MutableSandboxState>()
    private val volumes = linkedMapOf<String, VolumeInfo>()
    private val snapshots = linkedMapOf<String, SnapshotMetadata>()
    private val jobs = linkedMapOf<String, JobInfo>()
    private var touchSeq = 0L

    var lastExecOptions: BuiltExecOptions? = null
    val writtenStdin = mutableListOf<String>()
    var stdinClosed = false
    var lastResize: Pair<Int, Int>? = null
    var lastSignal: Int? = null

    private data class MutableSandboxState(
        val id: String,
        val name: String,
        var config: SandboxConfig,
        var status: SandboxStatus = SandboxStatus.RUNNING,
        var cpus: Int = config.cpus,
        var memoryMib: Int = config.memoryMib,
        val files: MutableMap<String, ByteArray> = linkedMapOf(),
        val dirs: MutableSet<String> = linkedSetOf("/"),
    )

    override suspend fun hostCapabilities(): HostCapabilities =
        HostCapabilities(protocol = "msb.v1", crossOriginIsolated = true, sharedArrayBuffer = true)

    override suspend fun createSandbox(config: SandboxConfig): SandboxCreateResult {
        val id = "sbx-${seq++}"
        sandboxes[id] = MutableSandboxState(id = id, name = config.name, config = config)
        return SandboxCreateResult(sandboxId = id, name = config.name, agentVersion = "1.0.0", inWorker = false)
    }

    override suspend fun sandboxInfo(sandboxId: String): SandboxInfo {
        val s = requireSbx(sandboxId)
        return SandboxInfo(
            id = s.id,
            name = s.name,
            status = s.status,
            cpus = s.cpus,
            memoryMib = s.memoryMib,
            hostname = s.config.hostname,
            labels = s.config.labels,
        )
    }

    override suspend fun sandboxStatus(sandboxId: String): SandboxStatus = requireSbx(sandboxId).status
    override suspend fun sandboxConfig(sandboxId: String): JsonObject = requireSbx(sandboxId).config.toJson()

    override suspend fun sandboxMetrics(sandboxId: String): SandboxMetrics {
        val s = requireSbx(sandboxId)
        val memBytes = s.memoryMib.toLong() * 1024L * 1024L
        return SandboxMetrics(memoryBytes = memBytes, memoryLimitBytes = memBytes, uptimeMs = 100L)
    }

    override suspend fun sandboxLogs(sandboxId: String, options: LogReadOptions): List<LogEntry> {
        requireSbx(sandboxId)
        return listOf(LogEntry(timestamp = 1L, source = LogSource.CONSOLE, line = "boot ok"))
    }

    override suspend fun sandboxPing(sandboxId: String): SandboxPingResult =
        SandboxPingResult(name = requireSbx(sandboxId).name, latencyMs = 1L)

    override suspend fun sandboxTouch(sandboxId: String): SandboxTouchResult =
        SandboxTouchResult(name = requireSbx(sandboxId).name, activitySeq = ++touchSeq)

    override suspend fun sandboxModify(sandboxId: String, options: ModifyOptions): SandboxModificationPlan {
        val s = requireSbx(sandboxId)
        options.cpus?.let { s.cpus = it }
        options.memory?.let { s.memoryMib = it.value }
        return SandboxModificationPlan(cpus = options.cpus, memoryMib = options.memory?.value)
    }

    override suspend fun sandboxSnapshot(
        sandboxId: String,
        group: String,
        options: SnapshotCaptureOptions,
    ): SnapshotMetadata {
        val s = requireSbx(sandboxId)
        val name = options.name ?: "ckpt-${seq++}"
        val id = "$group/$name"
        val meta = SnapshotMetadata(
            id = id,
            group = group,
            name = name,
            sourceSandbox = s.name,
            sizeBytes = 4096L,
            labels = options.labels.toMap(),
        )
        snapshots[id] = meta
        return meta
    }

    override suspend fun sandboxFork(sandboxId: String, newName: String): SandboxCreateResult {
        val src = requireSbx(sandboxId)
        return createSandbox(src.config.copy(name = newName, hostname = newName))
    }

    override suspend fun sandboxPause(sandboxId: String) {
        requireSbx(sandboxId).status = SandboxStatus.PAUSED
    }

    override suspend fun sandboxResume(sandboxId: String) {
        requireSbx(sandboxId).status = SandboxStatus.RUNNING
    }

    override suspend fun sandboxRestart(sandboxId: String): SandboxCreateResult {
        val old = requireSbx(sandboxId)
        sandboxes.remove(sandboxId)
        return createSandbox(old.config)
    }

    override suspend fun sandboxStop(sandboxId: String, timeoutMs: Long?) {
        requireSbx(sandboxId).status = SandboxStatus.STOPPED
    }

    override suspend fun sandboxKill(sandboxId: String) {
        requireSbx(sandboxId).status = SandboxStatus.STOPPED
    }

    override suspend fun sandboxDestroy(sandboxId: String) {
        sandboxes.remove(sandboxId)
    }

    override suspend fun listSandboxes(): SandboxPage =
        SandboxPage(items = sandboxes.values.map { sandboxInfo(it.id) })

    override suspend fun removeSandbox(name: String) {
        val id = sandboxes.values.firstOrNull { it.name == name }?.id
            ?: throw SandboxNotFoundException(name)
        sandboxes.remove(id)
    }

    override suspend fun execRun(
        sandboxId: String,
        cmd: String,
        args: List<String>,
        options: BuiltExecOptions?,
    ): ExecOutput {
        requireSbx(sandboxId)
        lastExecOptions = options
        val summary = if (args.isEmpty()) "ran:$cmd" else "ran:$cmd ${args.joinToString(" ")}"
        return ExecOutput(0, summary.toByteArray(), ByteArray(0))
    }

    override suspend fun execDefault(sandboxId: String, options: BuiltExecOptions?): ExecOutput {
        requireSbx(sandboxId)
        lastExecOptions = options
        return ExecOutput(0, "default-ok".toByteArray(), ByteArray(0))
    }

    override suspend fun execStreamStart(
        sandboxId: String,
        cmd: String,
        args: List<String>,
        options: BuiltExecOptions?,
    ): ExecStreamSession {
        requireSbx(sandboxId)
        val ch = Channel<ExecEvent>(Channel.UNLIMITED)
        ch.trySend(ExecEvent.Started(pid = 42))
        ch.trySend(ExecEvent.Stdout("stream-chunk".toByteArray()))
        ch.trySend(ExecEvent.Exited(code = 0))
        ch.close()
        return object : ExecStreamSession {
            override val streamId: String = "stream-${seq++}"
            override val channel: Channel<ExecEvent> = ch
            override suspend fun writeStdin(data: ByteArray) { writtenStdin.add(String(data)) }
            override suspend fun closeStdin() { stdinClosed = true }
            override suspend fun resize(rows: Int, cols: Int) { lastResize = rows to cols }
            override suspend fun signal(signal: Int) { lastSignal = signal }
            override suspend fun kill() { lastSignal = 9 }
            override fun closeLocal() { ch.close() }
        }
    }

    override suspend fun startJob(
        sandboxId: String,
        cmd: String,
        args: List<String>,
        options: BuiltExecOptions?,
    ): JobInfo {
        requireSbx(sandboxId)
        val info = JobInfo(id = "job-${seq++}", command = listOf(cmd) + args, state = JobState.RUNNING, pid = 100)
        jobs[info.id] = info
        return info
    }

    override suspend fun listJobs(sandboxId: String, includeAll: Boolean, limit: Int, cursor: String?): JobPage {
        requireSbx(sandboxId)
        return JobPage(items = jobs.values.take(limit))
    }

    override suspend fun inspectJob(jobId: String): JobInfo =
        jobs[jobId] ?: throw JobException("not_found", "job $jobId not found", jobId)

    override suspend fun waitJob(jobId: String): JobExit {
        inspectJob(jobId)
        return JobExit(code = 0, success = true)
    }

    override suspend fun signalJob(jobId: String, signal: Int) {
        inspectJob(jobId)
        lastSignal = signal
    }

    override suspend fun killJob(jobId: String) {
        inspectJob(jobId)
        lastSignal = 9
    }

    override suspend fun jobLogs(jobId: String, options: JobLogOptions): List<JobLogEntry> {
        inspectJob(jobId)
        return listOf(
            JobLogEntry(
                timestamp = 1L,
                source = JobOutputSource.STDOUT,
                data = "job-output".toByteArray(),
                cursor = "1",
            ),
        )
    }

    override suspend fun fsRead(sandboxId: String, path: String): ByteArray =
        requireSbx(sandboxId).files[path]?.copyOf() ?: throw SandboxFsOpsException("ENOENT: $path")

    override suspend fun fsWrite(sandboxId: String, path: String, data: ByteArray) {
        requireSbx(sandboxId).files[path] = data.copyOf()
    }

    override suspend fun fsList(sandboxId: String, path: String): List<FsEntry> {
        val prefix = if (path.endsWith("/")) path else "$path/"
        return requireSbx(sandboxId).files.entries
            .filter { it.key.startsWith(prefix) && !it.key.removePrefix(prefix).contains('/') }
            .map { FsEntry(path = it.key, kind = FsEntryKind.FILE, size = it.value.size.toLong(), mode = 420) }
    }

    override suspend fun fsMkdir(sandboxId: String, path: String) {
        requireSbx(sandboxId).dirs.add(path)
    }

    override suspend fun fsRemove(sandboxId: String, path: String) {
        requireSbx(sandboxId).files.remove(path)
    }

    override suspend fun fsRemoveDir(sandboxId: String, path: String) {
        requireSbx(sandboxId).dirs.remove(path)
    }

    override suspend fun fsCopy(sandboxId: String, from: String, to: String) {
        val s = requireSbx(sandboxId)
        s.files[to] = (s.files[from] ?: throw SandboxFsOpsException("ENOENT: $from")).copyOf()
    }

    override suspend fun fsRename(sandboxId: String, from: String, to: String) {
        val s = requireSbx(sandboxId)
        val data = s.files.remove(from) ?: throw SandboxFsOpsException("ENOENT: $from")
        s.files[to] = data
    }

    override suspend fun fsStat(sandboxId: String, path: String): FsMetadata {
        val s = requireSbx(sandboxId)
        s.files[path]?.let {
            return FsMetadata(kind = FsEntryKind.FILE, size = it.size.toLong(), mode = 420, readonly = false)
        }
        if (s.dirs.contains(path)) {
            return FsMetadata(kind = FsEntryKind.DIRECTORY, size = 0L, mode = 493, readonly = false)
        }
        throw SandboxFsOpsException("ENOENT: $path")
    }

    override suspend fun fsExists(sandboxId: String, path: String): Boolean {
        val s = requireSbx(sandboxId)
        return s.files.containsKey(path) || s.dirs.contains(path)
    }

    override suspend fun createVolume(spec: VolumeCreateSpec): VolumeInfo {
        if (volumes.containsKey(spec.name)) throw VolumeAlreadyExistsException(spec.name)
        val info = VolumeInfo(
            id = "vol-${seq++}",
            name = spec.name,
            kind = spec.kind,
            quotaMib = spec.quotaMib,
            capacityBytes = spec.sizeMib?.let { it.toLong() * 1024L * 1024L },
            diskFormat = spec.format,
            diskFstype = spec.fstype,
            labels = spec.labels,
        )
        volumes[spec.name] = info
        return info
    }

    override suspend fun listVolumes(): List<VolumeInfo> = volumes.values.toList()

    override suspend fun getVolume(name: String): VolumeInfo =
        volumes[name] ?: throw VolumeNotFoundException(name)

    override suspend fun removeVolume(name: String) {
        if (volumes.remove(name) == null) throw VolumeNotFoundException(name)
    }

    override suspend fun listSnapshots(): List<SnapshotMetadata> = snapshots.values.toList()

    override suspend fun getSnapshot(nameOrGroup: String): SnapshotMetadata =
        snapshots[nameOrGroup] ?: throw SnapshotNotFoundException(nameOrGroup)

    override suspend fun removeSnapshot(nameOrGroup: String) {
        if (snapshots.remove(nameOrGroup) == null) throw SnapshotNotFoundException(nameOrGroup)
    }

    override suspend fun restoreSnapshot(snapshotNameOrId: String, overrides: RestoreOverrides): SandboxCreateResult {
        if (!snapshots.containsKey(snapshotNameOrId)) throw SnapshotNotFoundException(snapshotNameOrId)
        val name = overrides.name ?: "restored-${seq++}"
        return createSandbox(SandboxConfig(name = name, cpus = overrides.cpus ?: 1, memoryMib = overrides.memoryMib ?: 256))
    }

    override fun close() {
        sandboxes.clear()
        volumes.clear()
        snapshots.clear()
        jobs.clear()
    }

    private fun requireSbx(id: String): MutableSandboxState =
        sandboxes[id] ?: throw SandboxNotFoundException(id)
}
