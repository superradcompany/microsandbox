package dev.microsandbox

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.runBlocking
import java.io.Closeable

/**
 * Running Microsandbox handle matching the full `@microsandbox/wasm` and
 * `sdk/MOBILE_PARITY.md` API surface with Kotlin coroutines, [ExecHandle]
 * (`Flow<ExecEvent>`), and [Closeable].
 */
class Sandbox internal constructor(
    val id: String,
    val name: String,
    initialConfig: SandboxConfig,
    private val engine: SandboxEngine,
    val agentVersion: String? = null,
    val inWorker: Boolean = false,
) : Closeable {
    private var cachedConfig: SandboxConfig = initialConfig
    internal val handleLease = SandboxHandleLease(id)

    init {
        (engine as? HandleAwareSandboxEngine)?.trackSandboxHandle(handleLease, id)
    }

    // -- Execution -----------------------------------------------------------

    suspend fun exec(cmd: String, args: List<String> = emptyList()): ExecOutput =
        engine.execRun(id, cmd, args, null)

    suspend fun exec(cmd: String, firstArg: String, vararg moreArgs: String): ExecOutput =
        exec(cmd, buildList(1 + moreArgs.size) { add(firstArg); addAll(moreArgs) })

    suspend fun execWith(cmd: String, configure: ExecOptionsBuilder.() -> Unit): ExecOutput {
        val built = ExecOptionsBuilder().apply(configure).build()
        return engine.execRun(id, cmd, built.args, built)
    }

    suspend fun execStream(cmd: String, args: List<String> = emptyList()): ExecHandle {
        val session = engine.execStreamStart(id, cmd, args, null)
        return ExecHandle(session, handleLease)
    }

    suspend fun execStream(cmd: String, firstArg: String, vararg moreArgs: String): ExecHandle =
        execStream(cmd, buildList(1 + moreArgs.size) { add(firstArg); addAll(moreArgs) })

    suspend fun execStreamWith(cmd: String, configure: ExecOptionsBuilder.() -> Unit): ExecHandle {
        val built = ExecOptionsBuilder().apply(configure).build()
        val session = engine.execStreamStart(id, cmd, built.args, built)
        return ExecHandle(session, handleLease)
    }

    suspend fun execDefault(): ExecOutput = engine.execDefault(id, null)

    suspend fun execDefaultWith(configure: ExecOptionsBuilder.() -> Unit): ExecOutput {
        val built = ExecOptionsBuilder().apply(configure).build()
        return engine.execDefault(id, built)
    }

    suspend fun execDefaultStream(): ExecHandle {
        val (cmd, args) = resolveDefaultCommand()
        return execStream(cmd, args)
    }

    suspend fun execDefaultStreamWith(configure: ExecOptionsBuilder.() -> Unit): ExecHandle {
        val (cmd, args) = resolveDefaultCommand()
        return execStreamWith(cmd) {
            args(args)
            configure()
        }
    }

    suspend fun shell(script: String): ExecOutput =
        exec(cachedConfig.shell, listOf("-c", script))

    suspend fun shellStream(script: String): ExecHandle =
        execStream(cachedConfig.shell, listOf("-c", script))

    // -- Detached Jobs -------------------------------------------------------

    suspend fun execDetached(cmd: String, args: List<String> = emptyList()): Job {
        val info = engine.startJob(id, cmd, args, null)
        return Job(info.id, engine, handleLease)
    }

    suspend fun execDetached(cmd: String, firstArg: String, vararg moreArgs: String): Job =
        execDetached(cmd, buildList(1 + moreArgs.size) { add(firstArg); addAll(moreArgs) })

    suspend fun execDetachedWith(cmd: String, configure: ExecOptionsBuilder.() -> Unit): Job {
        val built = ExecOptionsBuilder().apply(configure).build()
        val info = engine.startJob(id, cmd, built.args, built)
        return Job(info.id, engine, handleLease)
    }

    suspend fun getJob(jobId: String): Job {
        // Validate job exists via inspect.
        if (engine is HandleAwareSandboxEngine) {
            engine.inspectJob(handleLease.id, jobId)
        } else {
            engine.inspectJob(jobId)
        }
        return Job(jobId, engine, handleLease)
    }

    suspend fun listJobs(): JobPage = listJobsWith {}

    suspend fun listJobsWith(configure: JobListBuilder.() -> Unit): JobPage {
        val builder = JobListBuilder().apply(configure)
        return engine.listJobs(
            sandboxId = id,
            includeAll = builder.includeAll,
            limit = builder.pageSize,
            cursor = builder.afterCursor,
        )
    }

    // -- Filesystem ----------------------------------------------------------

    fun fs(): SandboxFsOps = SandboxFsOps(id, engine, handleLease)

    // -- Observability -------------------------------------------------------

    suspend fun info(): SandboxInfo = engine.sandboxInfo(id)

    suspend fun status(): SandboxStatus = engine.sandboxStatus(id)

    /** Return the current sandbox configuration as wire [JsonObject]. */
    suspend fun configJson(): JsonObject = engine.sandboxConfig(id)

    /** Return the immutable [SandboxConfig] used to construct this sandbox. */
    fun config(): SandboxConfig = cachedConfig

    suspend fun logs(options: LogReadOptions = LogReadOptions()): List<LogEntry> =
        engine.sandboxLogs(id, options)

    fun logStream(options: LogStreamOptions = LogStreamOptions()): Flow<LogEntry> =
        engine.sandboxLogStream(id, options)

    suspend fun metrics(): SandboxMetrics = engine.sandboxMetrics(id)

    fun metricsStream(intervalMs: Long = 1000L): Flow<SandboxMetrics> =
        engine.sandboxMetricsStream(id, intervalMs)

    fun eventStream(options: EventStreamOptions = EventStreamOptions()): Flow<SandboxEvent> =
        engine.sandboxEventStream(id, options)

    suspend fun ping(): SandboxPingResult = engine.sandboxPing(id)

    suspend fun touch(): SandboxTouchResult = engine.sandboxTouch(id)

    // -- Live Resize, Snapshots, Fork, Pause/Resume & Lifecycle --------------

    suspend fun modify(options: ModifyOptions): SandboxModificationPlan =
        engine.sandboxModify(id, options)

    suspend fun snapshot(group: String): SnapshotCreateResult = snapshotWith(group) {}

    suspend fun snapshotWith(
        group: String,
        configure: SnapshotCaptureOptions.() -> Unit,
    ): SnapshotCreateResult {
        val defaultFull = (engine as? HandleAwareSandboxEngine)?.defaultSnapshotFull ?: true
        val opts = SnapshotCaptureOptions(full = defaultFull).apply(configure)
        val meta = engine.sandboxSnapshot(id, group, opts)
        return SnapshotCreateResult(
            group = meta.group,
            name = meta.name,
            sizeBytes = meta.sizeBytes,
            snapshot = Snapshot(meta, engine),
        )
    }

    suspend fun fork(newName: String): Sandbox {
        val forked = engine.sandboxFork(id, newName)
        return Sandbox(
            id = forked.sandboxId,
            name = forked.name,
            initialConfig = cachedConfig.copy(name = forked.name, hostname = forked.name),
            engine = engine,
            agentVersion = forked.agentVersion,
            inWorker = forked.inWorker,
        )
    }

    /** Pause the running sandbox in memory without destroying its VM state. */
    suspend fun pause() {
        engine.sandboxPause(id)
    }

    /** Resume a paused sandbox in place. */
    suspend fun resume() {
        engine.sandboxResume(id)
    }

    /** Gracefully stop and boot a fresh sandbox with the same configuration. */
    suspend fun restart(): Sandbox {
        val restarted = engine.sandboxRestart(id)
        return Sandbox(
            id = restarted.sandboxId,
            name = restarted.name,
            initialConfig = cachedConfig,
            engine = engine,
            agentVersion = restarted.agentVersion,
            inWorker = restarted.inWorker,
        )
    }

    suspend fun stop(timeoutMs: Long? = null) {
        engine.sandboxStop(id, timeoutMs)
    }

    suspend fun kill() {
        engine.sandboxKill(id)
    }

    suspend fun destroy() {
        engine.sandboxDestroy(id)
    }

    /**
     * Execute a command over a native in-process SSH session (JVM desktop or Cloud).
     * Pass `inactivityTimeoutSecs = 0L` to disable the inactivity timeout.
     */
    suspend fun sshExec(command: String, inactivityTimeoutSecs: Long? = null): ExecOutput =
        engine.sshExec(id, command, inactivityTimeoutSecs)

    override fun close() {
        runBlocking { runCatching { stop() } }
    }

    private fun resolveDefaultCommand(): Pair<String, List<String>> {
        val combined = buildList {
            cachedConfig.entrypoint?.let { addAll(it) }
            cachedConfig.cmd?.let { addAll(it) }
        }
        if (combined.isEmpty()) {
            throw NoDefaultCommandException()
        }
        return combined.first() to combined.drop(1)
    }

    companion object {
        fun builder(name: String = "sandbox", engine: SandboxEngine? = null): SandboxBuilder =
            SandboxBuilder(name = name, _engine = engine)

        suspend fun get(name: String, engine: SandboxEngine? = null): Sandbox {
            val resolved = engine ?: Microsandbox.requireDefaultEngine()
            if (resolved is HandleAwareSandboxEngine) {
                val (handleId, found) = resolved.getSandboxHandle(name)
                    ?: throw SandboxNotFoundException(name)
                return fromInfo(found, resolved, sandboxId = handleId)
            }
            val found = resolved.listSandboxes().items.firstOrNull { it.name == name }
                ?: throw SandboxNotFoundException(name)
            return fromInfo(found, resolved)
        }

        suspend fun getRunning(name: String, engine: SandboxEngine? = null): Sandbox {
            val resolved = engine ?: Microsandbox.requireDefaultEngine()
            if (resolved is HandleAwareSandboxEngine) {
                val (handleId, found) = resolved.getSandboxHandle(name)
                    ?: throw SandboxNotFoundException(name)
                if (found.status != SandboxStatus.RUNNING) {
                    resolved.releaseSandboxHandle(handleId)
                    throw SandboxNotRunningException(name)
                }
                return fromInfo(found, resolved, sandboxId = handleId)
            }
            val found = resolved.listSandboxes().items.firstOrNull { it.name == name }
                ?: throw SandboxNotFoundException(name)
            if (found.status != SandboxStatus.RUNNING) {
                throw SandboxNotRunningException(name)
            }
            return fromInfo(found, resolved)
        }

        suspend fun start(name: String, engine: SandboxEngine? = null): Sandbox {
            val resolved = engine ?: Microsandbox.requireDefaultEngine()
            val started = resolved.startSandbox(name)
            return Sandbox(
                id = started.sandboxId,
                name = started.name,
                initialConfig = SandboxConfig(name = started.name),
                engine = resolved,
                agentVersion = started.agentVersion,
                inWorker = started.inWorker,
            )
        }

        internal suspend fun getRunningOrNull(name: String, engine: SandboxEngine): Sandbox? {
            if (engine is HandleAwareSandboxEngine) {
                val (handleId, found) = engine.getSandboxHandle(name) ?: return null
                if (found.status != SandboxStatus.RUNNING) {
                    engine.releaseSandboxHandle(handleId)
                    return null
                }
                return fromInfo(found, engine, sandboxId = handleId)
            }
            val found = engine.listSandboxes().items.firstOrNull {
                it.name == name && it.status == SandboxStatus.RUNNING
            } ?: return null
            return fromInfo(found, engine)
        }

        suspend fun list(engine: SandboxEngine? = null): SandboxPage {
            val resolved = engine ?: Microsandbox.requireDefaultEngine()
            return resolved.listSandboxes()
        }

        suspend fun remove(name: String, engine: SandboxEngine? = null) {
            val resolved = engine ?: Microsandbox.requireDefaultEngine()
            resolved.removeSandbox(name)
        }

        fun restore(snapshot: Snapshot, engine: SandboxEngine? = null): RestoreBuilder {
            val resolved = engine ?: snapshot.engine
            return RestoreBuilder(snapshot.id, resolved)
        }

        fun restore(snapshotNameOrId: String, engine: SandboxEngine? = null): RestoreBuilder {
            val resolved = engine ?: Microsandbox.requireDefaultEngine()
            return RestoreBuilder(snapshotNameOrId, resolved)
        }

        private fun fromInfo(
            info: SandboxInfo,
            engine: SandboxEngine,
            sandboxId: String = info.id,
        ): Sandbox = Sandbox(
            id = sandboxId,
            name = info.name,
            initialConfig = SandboxConfig(
                name = info.name,
                cpus = info.cpus,
                memoryMib = info.memoryMib,
                hostname = info.hostname,
                labels = info.labels,
            ),
            engine = engine,
            inWorker = info.inWorker,
        )
    }
}
