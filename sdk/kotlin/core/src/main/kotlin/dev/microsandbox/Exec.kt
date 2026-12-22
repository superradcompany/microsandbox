package dev.microsandbox

import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.ClosedReceiveChannelException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.runBlocking
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicBoolean

/** Process exit status matching `microsandbox`. */
data class ExitStatus(
    val code: Int,
    val success: Boolean = code == 0,
)

/** Collected command execution output matching `microsandbox`'s `ExecOutput`. */
class ExecOutput(
    val code: Int,
    stdout: ByteArray,
    stderr: ByteArray,
) {
    private val stdoutBuf: ByteArray = stdout.copyOf()
    private val stderrBuf: ByteArray = stderr.copyOf()

    val success: Boolean
        get() = code == 0

    val status: ExitStatus
        get() = ExitStatus(code = code, success = success)

    /** Decode stdout as UTF-8. */
    fun stdout(): String = String(stdoutBuf, StandardCharsets.UTF_8)

    /** Decode stderr as UTF-8. */
    fun stderr(): String = String(stderrBuf, StandardCharsets.UTF_8)

    /** Defensive copy of raw stdout bytes. */
    fun stdoutBytes(): ByteArray = stdoutBuf.copyOf()

    /** Defensive copy of raw stderr bytes. */
    fun stderrBytes(): ByteArray = stderrBuf.copyOf()

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ExecOutput) return false
        return code == other.code &&
            stdoutBuf.contentEquals(other.stdoutBuf) &&
            stderrBuf.contentEquals(other.stderrBuf)
    }

    override fun hashCode(): Int {
        var result = code
        result = 31 * result + stdoutBuf.contentHashCode()
        result = 31 * result + stderrBuf.contentHashCode()
        return result
    }

    override fun toString(): String =
        "ExecOutput(code=$code, stdoutBytes=${stdoutBuf.size}, stderrBytes=${stderrBuf.size})"
}

/** Streaming execution event emitted by [ExecHandle]. */
sealed interface ExecEvent {
    data class Started(val pid: Int) : ExecEvent

    data class Stdout(val data: ByteArray) : ExecEvent {
        fun text(): String = String(data, StandardCharsets.UTF_8)

        override fun equals(other: Any?): Boolean =
            this === other || (other is Stdout && data.contentEquals(other.data))

        override fun hashCode(): Int = data.contentHashCode()
    }

    data class Stderr(val data: ByteArray) : ExecEvent {
        fun text(): String = String(data, StandardCharsets.UTF_8)

        override fun equals(other: Any?): Boolean =
            this === other || (other is Stderr && data.contentEquals(other.data))

        override fun hashCode(): Int = data.contentHashCode()
    }

    data class Exited(val code: Int) : ExecEvent {
        val success: Boolean get() = code == 0
    }
}

/** Stdin writer returned by [ExecHandle.takeStdin]. */
class ExecSink internal constructor(
    private val onWrite: suspend (ByteArray) -> Unit,
    private val onClose: suspend () -> Unit,
) : Closeable {
    private val closed = AtomicBoolean(false)

    suspend fun write(data: ByteArray) {
        if (closed.get() || data.isEmpty()) return
        onWrite(data)
    }

    suspend fun write(text: String) {
        write(text.toByteArray(StandardCharsets.UTF_8))
    }

    suspend fun closeAsync() {
        if (closed.compareAndSet(false, true)) {
            onClose()
        }
    }

    override fun close() {
        if (closed.compareAndSet(false, true)) {
            runBlocking { runCatching { onClose() } }
        }
    }
}

/** Low-level stream transport returned by [SandboxEngine.execStreamStart]. */
interface ExecStreamSession {
    val streamId: String
    val channel: Channel<ExecEvent>

    suspend fun writeStdin(data: ByteArray)
    suspend fun closeStdin()
    suspend fun resize(rows: Int, cols: Int)
    suspend fun signal(signal: Int)
    suspend fun kill()
    fun closeLocal()
}

/**
 * Streaming execution handle returned by `Sandbox.execStream` and friends.
 *
 * Exposes both Kotlin [Flow] (`handle.events`) and imperative pull (`recv()`),
 * plus `takeStdin()`, `resize()`, `signal()`, `kill()`, `wait()`, and `collect()`.
 */
class ExecHandle internal constructor(
    private val session: ExecStreamSession,
    internal val handleLease: SandboxHandleLease? = null,
) : Closeable {
    private val stdinTaken = AtomicBoolean(false)
    private val ended = AtomicBoolean(false)
    @Volatile
    private var terminalStatus: ExitStatus? = null

    val streamId: String
        get() = session.streamId

    /** Cold [Flow] draining all remaining [ExecEvent]s until process exit. */
    val events: Flow<ExecEvent> = flow {
        while (true) {
            val ev = recv() ?: break
            emit(ev)
        }
    }

    /** Receive the next [ExecEvent], or `null` once the stream finishes. */
    suspend fun recv(): ExecEvent? {
        if (ended.get()) return null
        val ev = try {
            session.channel.receive()
        } catch (_: ClosedReceiveChannelException) {
            finish(null)
            return null
        } catch (t: Throwable) {
            finish(null)
            throw t
        }
        if (ev is ExecEvent.Exited) {
            finish(ExitStatus(ev.code, ev.code == 0))
        }
        return ev
    }

    /** Take ownership of the process's stdin sink; returns `null` after the first call. */
    fun takeStdin(): ExecSink? {
        if (!stdinTaken.compareAndSet(false, true)) return null
        return ExecSink(
            onWrite = { bytes ->
                if (!ended.get()) session.writeStdin(bytes)
            },
            onClose = {
                if (!ended.get()) session.closeStdin()
            },
        )
    }

    /** Drain remaining events and return the terminal [ExitStatus]. */
    suspend fun wait(): ExitStatus {
        terminalStatus?.let { return it }
        while (recv() != null) {
            // drain
        }
        return terminalStatus ?: ExitStatus(code = -1, success = false)
    }

    /** Drain stdout and stderr chunks into a collected [ExecOutput]. */
    suspend fun collect(): ExecOutput {
        val stdout = ByteArrayOutputStream()
        val stderr = ByteArrayOutputStream()
        while (true) {
            val ev = recv() ?: break
            when (ev) {
                is ExecEvent.Stdout -> stdout.write(ev.data)
                is ExecEvent.Stderr -> stderr.write(ev.data)
                is ExecEvent.Started, is ExecEvent.Exited -> Unit
            }
        }
        val code = terminalStatus?.code ?: -1
        return ExecOutput(code = code, stdout = stdout.toByteArray(), stderr = stderr.toByteArray())
    }

    /** Send a POSIX signal (e.g. `2` = SIGINT, `15` = SIGTERM, `9` = SIGKILL). */
    suspend fun signal(signal: Int) {
        if (ended.get()) return
        session.signal(signal)
    }

    /** Send `SIGKILL` to the guest process. */
    suspend fun kill() {
        if (ended.get()) return
        session.kill()
    }

    /** Resize the pseudo-terminal (`rows`, `cols`) for a TTY exec session. */
    suspend fun resize(rows: Int, cols: Int) {
        if (ended.get()) return
        session.resize(rows.coerceIn(1, 65535), cols.coerceIn(1, 65535))
    }

    private fun finish(status: ExitStatus?) {
        if (status != null && terminalStatus == null) {
            terminalStatus = status
        }
        if (ended.compareAndSet(false, true)) {
            session.closeLocal()
        }
    }

    suspend fun closeAsync() {
        if (!ended.get()) {
            runCatching { kill() }
        }
        finish(null)
    }

    override fun close() {
        if (!ended.get()) {
            runBlocking { runCatching { kill() } }
        }
        finish(null)
    }
}

enum class StdinMode {
    NULL,
    PIPE,
    BYTES,
}

data class BuiltExecOptions(
    val args: List<String> = emptyList(),
    val cwd: String? = null,
    val user: String? = null,
    val env: Map<String, String> = emptyMap(),
    val timeoutMs: Long? = null,
    val stdinMode: StdinMode = StdinMode.NULL,
    val stdinBytes: ByteArray? = null,
    val tty: Boolean = false,
    val rows: Int = 24,
    val cols: Int = 80,
    val rlimits: List<ExecRlimit> = emptyList(),
) {
    /** Serialize to the exact `ExecWireOptions` contract in `webview-host.ts`. */
    fun toWireJson(): JsonObject = jsonObject {
        if (args.isNotEmpty()) putStringList("args", args)
        putIfNotNull("cwd", cwd)
        putIfNotNull("user", user)
        if (env.isNotEmpty()) putStringMap("env", env)
        putIfNotNull("timeoutMs", timeoutMs)
        if (stdinMode == StdinMode.BYTES && stdinBytes != null) {
            put("stdinBase64", Base64Codec.encode(stdinBytes))
        }
        if (tty) {
            put("tty", true)
            put("rows", rows)
            put("cols", cols)
        }
        if (rlimits.isNotEmpty()) {
            put("rlimits", JsonArray(rlimits.map { it.toJson() }))
        }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is BuiltExecOptions) return false
        return args == other.args &&
            cwd == other.cwd &&
            user == other.user &&
            env == other.env &&
            timeoutMs == other.timeoutMs &&
            stdinMode == other.stdinMode &&
            (stdinBytes == null && other.stdinBytes == null ||
                stdinBytes != null && other.stdinBytes != null && stdinBytes.contentEquals(other.stdinBytes)) &&
            tty == other.tty &&
            rows == other.rows &&
            cols == other.cols &&
            rlimits == other.rlimits
    }

    override fun hashCode(): Int {
        var result = args.hashCode()
        result = 31 * result + (cwd?.hashCode() ?: 0)
        result = 31 * result + (user?.hashCode() ?: 0)
        result = 31 * result + env.hashCode()
        result = 31 * result + (timeoutMs?.hashCode() ?: 0)
        result = 31 * result + stdinMode.hashCode()
        result = 31 * result + (stdinBytes?.contentHashCode() ?: 0)
        result = 31 * result + tty.hashCode()
        result = 31 * result + rows
        result = 31 * result + cols
        result = 31 * result + rlimits.hashCode()
        return result
    }
}

/** Fluent & DSL execution options builder matching `microsandbox`. */
class ExecOptionsBuilder {
    private val _args = mutableListOf<String>()
    private var _cwd: String? = null
    private var _user: String? = null
    private val _env = linkedMapOf<String, String>()
    private var _timeoutMs: Long? = null
    private var _stdinMode: StdinMode = StdinMode.NULL
    private var _stdinBytes: ByteArray? = null
    private var _tty: Boolean = false
    private var _rows: Int = 24
    private var _cols: Int = 80
    private val _rlimits = mutableListOf<ExecRlimit>()

    fun arg(arg: String): ExecOptionsBuilder = apply { _args.add(arg) }
    fun args(args: List<String>): ExecOptionsBuilder = apply { _args.addAll(args) }
    fun args(vararg args: String): ExecOptionsBuilder = apply { _args.addAll(args) }
    fun cwd(cwd: String): ExecOptionsBuilder = apply { _cwd = cwd }
    fun user(user: String): ExecOptionsBuilder = apply { _user = user }
    fun env(key: String, value: String): ExecOptionsBuilder = apply { _env[key] = value }
    fun envs(vars: Map<String, String>): ExecOptionsBuilder = apply { _env.putAll(vars) }
    fun timeoutMilliseconds(ms: Long): ExecOptionsBuilder = apply { _timeoutMs = ms }

    fun stdinNull(): ExecOptionsBuilder = apply {
        _stdinMode = StdinMode.NULL
        _stdinBytes = null
    }

    fun stdinPipe(): ExecOptionsBuilder = apply {
        _stdinMode = StdinMode.PIPE
        _stdinBytes = null
    }

    fun stdinBytes(data: ByteArray): ExecOptionsBuilder = apply {
        _stdinMode = StdinMode.BYTES
        _stdinBytes = data.copyOf()
    }

    fun stdinBytes(text: String): ExecOptionsBuilder = stdinBytes(text.toByteArray(StandardCharsets.UTF_8))

    fun tty(enabled: Boolean = true): ExecOptionsBuilder = apply { _tty = enabled }

    fun ttySize(rows: Int, cols: Int): ExecOptionsBuilder = apply {
        _rows = rows.coerceIn(1, 65535)
        _cols = cols.coerceIn(1, 65535)
    }

    fun rlimit(resource: String, limit: Long): ExecOptionsBuilder = apply {
        _rlimits.add(ExecRlimit(resource = resource.lowercase(), soft = limit, hard = limit))
    }

    fun rlimitRange(resource: String, soft: Long, hard: Long): ExecOptionsBuilder = apply {
        _rlimits.add(ExecRlimit(resource = resource.lowercase(), soft = soft, hard = hard))
    }

    fun build(): BuiltExecOptions = BuiltExecOptions(
        args = _args.toList(),
        cwd = _cwd,
        user = _user,
        env = LinkedHashMap(_env),
        timeoutMs = _timeoutMs,
        stdinMode = _stdinMode,
        stdinBytes = _stdinBytes?.copyOf(),
        tty = _tty,
        rows = _rows,
        cols = _cols,
        rlimits = _rlimits.toList(),
    )
}
