package dev.microsandbox

import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import java.io.Closeable
import java.io.File
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.SeekableByteChannel
import java.nio.file.AccessDeniedException
import java.nio.file.FileSystemLoopException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.OpenOption
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/** Result returned when booting, forking, restarting, or restoring a sandbox. */
data class SandboxCreateResult(
    val sandboxId: String,
    val name: String,
    val agentVersion: String? = null,
    val inWorker: Boolean = false,
)

/**
 * Pluggable execution backend for the Kotlin / Android Microsandbox SDK.
 *
 * Implementations include:
 * - `dev.microsandbox.android.AndroidWebViewEngine` (on-device Wasm Linux + `agentd` inside Android `WebView`)
 * - Future scoped-token remote / Cloud engines sharing the exact same [Sandbox] API.
 */
interface SandboxEngine : Closeable {
    suspend fun hostCapabilities(): HostCapabilities

    // Sandbox lifecycle & observability
    suspend fun createSandbox(config: SandboxConfig): SandboxCreateResult
    suspend fun sandboxInfo(sandboxId: String): SandboxInfo
    suspend fun sandboxStatus(sandboxId: String): SandboxStatus
    suspend fun sandboxConfig(sandboxId: String): JsonObject
    suspend fun sandboxMetrics(sandboxId: String): SandboxMetrics
    fun sandboxMetricsStream(sandboxId: String, intervalMs: Long = 1000L): Flow<SandboxMetrics> = flow {
        val clampedMs = intervalMs.coerceAtLeast(10L)
        while (true) {
            emit(sandboxMetrics(sandboxId))
            delay(clampedMs)
        }
    }
    suspend fun sandboxLogs(sandboxId: String, options: LogReadOptions = LogReadOptions()): List<LogEntry>
    fun sandboxLogStream(sandboxId: String, options: LogStreamOptions = LogStreamOptions()): Flow<LogEntry> = flow {
        val entries = sandboxLogs(
            sandboxId,
            LogReadOptions(since = options.since, until = options.until, sources = options.sources),
        )
        for (entry in entries) {
            emit(entry)
        }
    }
    fun sandboxEventStream(sandboxId: String, options: EventStreamOptions = EventStreamOptions()): Flow<SandboxEvent> = flow {
        throw UnsupportedOperationMicrosandboxException(
            "Sandbox eventStream requires a local Linux or macOS native runtime.",
        )
    }
    suspend fun sandboxPing(sandboxId: String): SandboxPingResult
    suspend fun sandboxTouch(sandboxId: String): SandboxTouchResult
    suspend fun sandboxModify(sandboxId: String, options: ModifyOptions): SandboxModificationPlan
    suspend fun sandboxSnapshot(
        sandboxId: String,
        group: String,
        options: SnapshotCaptureOptions = SnapshotCaptureOptions(),
    ): SnapshotMetadata
    suspend fun sandboxFork(sandboxId: String, newName: String): SandboxCreateResult
    suspend fun sandboxPause(sandboxId: String)
    suspend fun sandboxResume(sandboxId: String)
    suspend fun sandboxRestart(sandboxId: String): SandboxCreateResult
    suspend fun sandboxStop(sandboxId: String, timeoutMs: Long? = null)
    suspend fun sandboxKill(sandboxId: String)
    suspend fun sandboxDestroy(sandboxId: String)
    suspend fun listSandboxes(): SandboxPage
    suspend fun removeSandbox(name: String)

    // Execution & streaming PTY
    suspend fun execRun(
        sandboxId: String,
        cmd: String,
        args: List<String> = emptyList(),
        options: BuiltExecOptions? = null,
    ): ExecOutput

    suspend fun execDefault(
        sandboxId: String,
        options: BuiltExecOptions? = null,
    ): ExecOutput

    suspend fun execStreamStart(
        sandboxId: String,
        cmd: String,
        args: List<String> = emptyList(),
        options: BuiltExecOptions? = null,
    ): ExecStreamSession

    suspend fun sshExec(
        sandboxId: String,
        command: String,
        inactivityTimeoutSecs: Long? = null,
    ): ExecOutput = throw UnsupportedOperationMicrosandboxException(
        "Native SSH sessions require a JVM desktop or Cloud runtime.",
    )

    suspend fun startSandbox(name: String): SandboxCreateResult = sandboxRestart(name)

    // Detached jobs
    suspend fun startJob(
        sandboxId: String,
        cmd: String,
        args: List<String> = emptyList(),
        options: BuiltExecOptions? = null,
    ): JobInfo
    suspend fun listJobs(
        sandboxId: String,
        includeAll: Boolean = false,
        limit: Int = 50,
        cursor: String? = null,
    ): JobPage
    suspend fun inspectJob(jobId: String): JobInfo
    suspend fun waitJob(jobId: String): JobExit
    suspend fun signalJob(jobId: String, signal: Int)
    suspend fun killJob(jobId: String)
    suspend fun jobLogs(jobId: String, options: JobLogOptions = JobLogOptions()): List<JobLogEntry>

    // Guest filesystem
    suspend fun fsRead(sandboxId: String, path: String): ByteArray
    suspend fun fsWrite(sandboxId: String, path: String, data: ByteArray)
    suspend fun fsList(sandboxId: String, path: String): List<FsEntry>
    suspend fun fsMkdir(sandboxId: String, path: String)
    suspend fun fsRemove(sandboxId: String, path: String)
    suspend fun fsRemoveDir(sandboxId: String, path: String)
    suspend fun fsCopy(sandboxId: String, from: String, to: String)
    suspend fun fsRename(sandboxId: String, from: String, to: String)
    suspend fun fsStat(sandboxId: String, path: String): FsMetadata
    suspend fun fsExists(sandboxId: String, path: String): Boolean

    // Volumes
    suspend fun createVolume(spec: VolumeCreateSpec): VolumeInfo
    suspend fun listVolumes(): List<VolumeInfo>
    suspend fun getVolume(name: String): VolumeInfo
    suspend fun removeVolume(name: String)

    // Snapshots
    suspend fun listSnapshots(): List<SnapshotMetadata>
    suspend fun getSnapshot(nameOrGroup: String): SnapshotMetadata
    suspend fun removeSnapshot(nameOrGroup: String)
    suspend fun restoreSnapshot(snapshotNameOrId: String, overrides: RestoreOverrides): SandboxCreateResult

    override fun close()
}

/**
 * Optional capability interface implemented by [SandboxEngine] backends that support
 * Managed Cloud Services (for example, [NativeRuntimeEngine] and [RustBackedSandboxEngine]).
 */
interface CloudServiceEngine {
    suspend fun createService(slug: String, sandbox: String, port: Int): ServiceInfo
    suspend fun getService(slug: String): ServiceInfo
    suspend fun listServices(options: ServiceListOptions = ServiceListOptions()): ServiceInfoPage
    suspend fun updateService(slug: String, sandbox: String, port: Int): ServiceInfo
    suspend fun enableService(slug: String): ServiceInfo
    suspend fun disableService(slug: String): ServiceInfo
    suspend fun removeService(slug: String)
}

suspend fun SandboxEngine.createService(slug: String, sandbox: String, port: Int): ServiceInfo =
    (this as? CloudServiceEngine)?.createService(slug, sandbox, port)
        ?: throw UnsupportedOperationMicrosandboxException("Cloud Services require a Cloud runtime.")

suspend fun SandboxEngine.getService(slug: String): ServiceInfo =
    (this as? CloudServiceEngine)?.getService(slug)
        ?: throw UnsupportedOperationMicrosandboxException("Cloud Services require a Cloud runtime.")

suspend fun SandboxEngine.listServices(options: ServiceListOptions = ServiceListOptions()): ServiceInfoPage =
    (this as? CloudServiceEngine)?.listServices(options)
        ?: throw UnsupportedOperationMicrosandboxException("Cloud Services require a Cloud runtime.")

suspend fun SandboxEngine.updateService(slug: String, sandbox: String, port: Int): ServiceInfo =
    (this as? CloudServiceEngine)?.updateService(slug, sandbox, port)
        ?: throw UnsupportedOperationMicrosandboxException("Cloud Services require a Cloud runtime.")

suspend fun SandboxEngine.enableService(slug: String): ServiceInfo =
    (this as? CloudServiceEngine)?.enableService(slug)
        ?: throw UnsupportedOperationMicrosandboxException("Cloud Services require a Cloud runtime.")

suspend fun SandboxEngine.disableService(slug: String): ServiceInfo =
    (this as? CloudServiceEngine)?.disableService(slug)
        ?: throw UnsupportedOperationMicrosandboxException("Cloud Services require a Cloud runtime.")

suspend fun SandboxEngine.removeService(slug: String): Unit =
    (this as? CloudServiceEngine)?.removeService(slug)
        ?: throw UnsupportedOperationMicrosandboxException("Cloud Services require a Cloud runtime.")

internal class SandboxHandleLease(val id: String)

internal interface HandleAwareSandboxEngine {
    val defaultSnapshotFull: Boolean
    suspend fun getSandboxHandle(name: String): Pair<String, SandboxInfo>?
    suspend fun removeSnapshotById(id: String)
    fun releaseSandboxHandle(sandboxId: String)
    fun trackSandboxHandle(owner: Any, sandboxId: String)
    suspend fun inspectJob(sandboxId: String, jobId: String): JobInfo
    suspend fun waitJob(sandboxId: String, jobId: String): JobExit
    suspend fun signalJob(sandboxId: String, jobId: String, signal: Int)
    suspend fun killJob(sandboxId: String, jobId: String)
    suspend fun jobLogs(
        sandboxId: String,
        jobId: String,
        options: JobLogOptions = JobLogOptions(),
    ): List<JobLogEntry>
}

/**
 * Global default [SandboxEngine] holder so callers can use `Sandbox.builder(...)`,
 * `Volume.builder(...)`, and `Snapshot.list()` without threading an engine everywhere.
 */
object Microsandbox {
    @Volatile
    var defaultEngine: SandboxEngine? = null
        private set

    @Volatile
    private var defaultEngineFactory: (() -> SandboxEngine)? = null

    fun setDefaultEngine(engine: SandboxEngine?) {
        defaultEngine = engine
    }

    /**
     * Register a lazy factory used when no explicit engine has been configured
     * (used by Android auto-initialization so Android apps need zero startup boilerplate).
     */
    fun registerDefaultEngineFactory(factory: (() -> SandboxEngine)?) {
        defaultEngineFactory = factory
    }

    fun requireDefaultEngine(): SandboxEngine {
        defaultEngine?.let { return it }
        synchronized(this) {
            defaultEngine?.let { return it }
            defaultEngineFactory?.let { factory ->
                val created = factory()
                defaultEngine = created
                return created
            }
            if (RustCore.hasLocalRuntime()) {
                val local = NativeRuntimeEngine.local()
                defaultEngine = local
                return local
            }
        }
        throw InvalidConfigException(
            "No default SandboxEngine configured. On desktop JVM, load the native local runtime; on Android, include microsandbox-android or call Microsandbox.setDefaultEngine(...).",
        )
    }
}

// ---------------------------------------------------------------------------
// Native disk snapshot persistence (`store.save` / `store.load` / `store.remove`)
// ---------------------------------------------------------------------------

/** Persistence store for suspended VM snapshots outside WebView/OPFS storage. */
interface SnapshotStore {
    fun save(id: String, encoded: ByteArray)
    fun load(id: String): ByteArray?
    fun remove(id: String)
    fun listIds(): List<String> = emptyList()
}

/**
 * Disk-backed [SnapshotStore] storing encoded snapshots under [rootDir] with
 * strict filename containment and atomic write-then-rename publication.
 */
class DiskSnapshotStore(rootDir: File) : SnapshotStore {
    val root: File = rootDir.apply { mkdirs() }.canonicalFile

    override fun save(id: String, encoded: ByteArray) {
        val target = snapshotFile(id)
        val tmp = File(root, ".${target.name}.${System.nanoTime()}.tmp")
        try {
            tmp.writeBytes(encoded)
            try {
                Files.move(
                    tmp.toPath(),
                    target.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE,
                )
            } catch (_: Exception) {
                Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING)
            }
        } finally {
            if (tmp.exists()) {
                runCatching { tmp.delete() }
            }
        }
    }

    override fun load(id: String): ByteArray? {
        val target = snapshotFile(id)
        if (!target.exists() || Files.isSymbolicLink(target.toPath())) return null
        return target.readBytes()
    }

    override fun remove(id: String) {
        val target = snapshotFile(id)
        if (target.exists() && !Files.isSymbolicLink(target.toPath())) {
            target.delete()
        }
    }

    override fun listIds(): List<String> =
        root.listFiles()
            ?.filter { it.isFile && !Files.isSymbolicLink(it.toPath()) && it.name.endsWith(".msbsnap") }
            ?.map { it.name.removeSuffix(".msbsnap") }
            ?.sorted()
            ?: emptyList()

    /** Dispatch a `store.*` host-bridge RPC from `WebViewRuntimeHost`. */
    fun handleBridgeCall(method: String, params: JsonObject): JsonValue = when (method) {
        "store.save" -> {
            val id = params.requireString("id")
            val data = Base64Codec.decode(params.requireString("data"))
            save(id, data)
            JsonObject.EMPTY
        }
        "store.load" -> {
            val id = params.requireString("id")
            val bytes = load(id)
            jsonObject {
                if (bytes != null) put("data", Base64Codec.encode(bytes)) else putNull("data")
            }
        }
        "store.remove" -> {
            val id = params.requireString("id")
            remove(id)
            JsonObject.EMPTY
        }
        else -> throw ProtocolException("unsupported snapshot store bridge method: $method")
    }

    private fun snapshotFile(id: String): File {
        if (id.isEmpty() || id.length > 200) {
            throw InvalidConfigException("invalid snapshot id length: '$id'")
        }
        if (id == "." || id == ".." || id.contains('/') || id.contains('\\') || id.contains('\u0000')) {
            throw InvalidConfigException("snapshot id escapes store root: '$id'")
        }
        if (!SAFE_ID_REGEX.matches(id)) {
            throw InvalidConfigException("snapshot id contains unsupported characters: '$id'")
        }
        val candidate = File(root, "$id.msbsnap")
        val canonicalParent = candidate.parentFile?.canonicalFile
            ?: throw SandboxIoException("snapshot store parent missing")
        if (canonicalParent.path != root.path) {
            throw SandboxIoException("snapshot path escapes store root: '$id'")
        }
        return candidate
    }

    companion object {
        private val SAFE_ID_REGEX = Regex("^[A-Za-z0-9._-]+$")
    }
}

// ---------------------------------------------------------------------------
// Strictly contained HostFsBridge for 9P2000.L `fs.*` host-bridge calls
// ---------------------------------------------------------------------------

/** POSIX errno exception raised by [HostFsBridge] to match `ShareError(code, message)`. */
class HostFsErrnoException(
    val errno: Int,
    override val message: String,
) : RuntimeException(message) {
    companion object {
        const val ENOENT = 2
        const val EBADF = 9
        const val EACCES = 13
        const val EEXIST = 17
        const val ENOTDIR = 20
        const val EISDIR = 21
        const val EINVAL = 22
        const val EROFS = 30
    }
}

/**
 * Strictly contained host filesystem bridge implementing the `fs.*` RPC contract
 * expected by `@microsandbox/wasm`'s `createNativeBridgeShare`.
 *
 * Security invariants:
 * - Rejects `.`, `..`, empty segments, path separators (`/` and `\`), and NUL bytes.
 * - Rejects symlinks at every path component and final target (prevents symlink escape).
 * - Verifies canonical path containment inside the registered share root before I/O.
 * - Only accesses explicitly registered share roots (or [defaultRootDir] when allowed).
 */
class HostFsBridge(
    defaultRootDir: File,
    initialShares: Map<String, File> = emptyMap(),
    private val allowDefaultRootFallback: Boolean = true,
) : Closeable {
    private val defaultRoot: File = defaultRootDir.apply { mkdirs() }.canonicalFile
    private val shareRoots = ConcurrentHashMap<String, File>()
    private val readonlyShares = ConcurrentHashMap<String, Boolean>()
    private val openFiles = ConcurrentHashMap<Int, OpenFileRecord>()
    private val nextHandleId = AtomicInteger(1)

    private data class OpenFileRecord(
        val channel: SeekableByteChannel,
        val readonly: Boolean,
        val append: Boolean,
    )

    init {
        for ((id, dir) in initialShares) {
            registerShare(id, dir, readonly = false)
        }
    }

    fun registerShare(shareId: String, directory: File, readonly: Boolean = false) {
        val canonical = directory.apply { mkdirs() }.canonicalFile
        shareRoots[shareId] = canonical
        readonlyShares[shareId] = readonly
    }

    /**
     * Resolve and register a bind mount identifier strictly as a contained subdirectory
     * under [defaultRoot] (or validate an existing explicit share registration).
     */
    fun registerBindMount(hostPath: String, readonly: Boolean) {
        if (shareRoots.containsKey(hostPath)) {
            val existingReadonly = readonlyShares[hostPath] == true
            if (existingReadonly != readonly) {
                val existingMode = if (existingReadonly) "read-only" else "read-write"
                val requestedMode = if (readonly) "read-only" else "read-write"
                throw InvalidConfigException(
                    "host share '$hostPath' is already registered $existingMode and cannot be mounted $requestedMode",
                )
            }
            return
        }
        if (hostPath.isEmpty() ||
            hostPath.startsWith("/") ||
            hostPath.endsWith("/") ||
            hostPath.contains('\\') ||
            hostPath.contains('\u0000')
        ) {
            throw InvalidConfigException(
                "bind mount host path '$hostPath' must be a relative path inside shareRoot",
            )
        }
        val parts = hostPath.split('/')
        val target = try {
            resolveContained(shareId = null, parts = parts, mustExist = false)
        } catch (err: HostFsErrnoException) {
            throw InvalidConfigException("bind mount host path '$hostPath' escapes shareRoot: ${err.message}")
        }
        target.mkdirs()
        if (Files.isSymbolicLink(target.toPath())) {
            throw InvalidConfigException("bind mount host path '$hostPath' cannot be a symlink")
        }
        val canonical = target.canonicalFile
        val rootPath = defaultRoot.path
        val rootPrefix = if (rootPath.endsWith(File.separator)) rootPath else "$rootPath${File.separator}"
        if (canonical.path != rootPath && !canonical.path.startsWith(rootPrefix)) {
            throw InvalidConfigException("bind mount host path '$hostPath' escapes shareRoot")
        }
        shareRoots[hostPath] = canonical
        readonlyShares[hostPath] = readonly
    }

    /** Validate and register every bind volume mount in [volumes] before launching a sandbox. */
    fun registerBindMounts(volumes: List<VolumeMount>) {
        for (vol in volumes) {
            if (vol.kind != MountKind.BIND) continue
            val host = vol.host
            if (host.isNullOrEmpty()) {
                throw InvalidConfigException("bind mount at '${vol.guest}' requires a host path")
            }
            registerBindMount(host, vol.readonly)
        }
    }

    fun unregisterShare(shareId: String) {
        shareRoots.remove(shareId)
        readonlyShares.remove(shareId)
    }

    /** Resolve [parts] within the root for [shareId], rejecting traversal and symlink escapes. */
    fun resolveContained(shareId: String?, parts: List<String>, mustExist: Boolean): File {
        val root = resolveRoot(shareId)
        var current = root
        val rootPath = root.path
        val rootPrefix = if (rootPath.endsWith(File.separator)) rootPath else "$rootPath${File.separator}"

        for (segment in parts) {
            if (segment.isEmpty() ||
                segment == "." ||
                segment == ".." ||
                segment.contains('/') ||
                segment.contains('\\') ||
                segment.contains('\u0000')
            ) {
                throw HostFsErrnoException(HostFsErrnoException.EINVAL, "invalid path segment: '$segment'")
            }
            val next = File(current, segment)
            val nextPath = next.toPath()
            if (Files.isSymbolicLink(nextPath)) {
                throw HostFsErrnoException(HostFsErrnoException.EACCES, "symlinks are not permitted in host share")
            }
            if (next.exists()) {
                val canonical = next.canonicalFile.path
                if (canonical != rootPath && !canonical.startsWith(rootPrefix)) {
                    throw HostFsErrnoException(HostFsErrnoException.EACCES, "path escapes share root")
                }
            }
            current = next
        }

        val parentCanonical = current.parentFile?.canonicalFile
        if (current.path != rootPath) {
            val parentPath = parentCanonical?.path
                ?: throw HostFsErrnoException(HostFsErrnoException.EACCES, "path escapes share root")
            if (parentPath != rootPath && !parentPath.startsWith(rootPrefix)) {
                throw HostFsErrnoException(HostFsErrnoException.EACCES, "path escapes share root")
            }
        }
        if (Files.isSymbolicLink(current.toPath())) {
            throw HostFsErrnoException(HostFsErrnoException.EACCES, "symlinks are not permitted in host share")
        }
        if (mustExist && !current.exists()) {
            throw HostFsErrnoException(HostFsErrnoException.ENOENT, "ENOENT: ${parts.joinToString("/")}")
        }
        if (current.exists()) {
            val canonical = current.canonicalFile.path
            if (canonical != rootPath && !canonical.startsWith(rootPrefix)) {
                throw HostFsErrnoException(HostFsErrnoException.EACCES, "path escapes share root")
            }
        }
        return current
    }

    /** Dispatch a `fs.*` host-bridge RPC matching `packages/wasm/src/bridge.ts`. */
    fun handleBridgeCall(method: String, params: JsonObject): JsonValue {
        return when (method) {
            "fs.stat" -> {
                val target = resolveContained(params.string("shareId"), params.stringList("parts"), mustExist = true)
                statJson(target)
            }

            "fs.readdir" -> {
                val target = resolveContained(params.string("shareId"), params.stringList("parts"), mustExist = true)
                if (!target.isDirectory) {
                    throw HostFsErrnoException(HostFsErrnoException.ENOTDIR, "ENOTDIR")
                }
                val children = target.listFiles().orEmpty()
                    .filter { !Files.isSymbolicLink(it.toPath()) }
                    .sortedBy { it.name }
                JsonArray(
                    children.map { child ->
                        jsonObject {
                            put("name", child.name)
                            put("stat", statJson(child))
                        }
                    },
                )
            }

            "fs.open" -> {
                val shareId = params.string("shareId")
                val opts = params.obj("opts") ?: JsonObject.EMPTY
                val read = opts.bool("read") ?: true
                val write = opts.bool("write") ?: false
                val create = opts.bool("create") ?: false
                val truncate = opts.bool("truncate") ?: false
                val append = opts.bool("append") ?: false
                val writable = write || append
                if ((writable || create || truncate) && isReadonly(shareId)) {
                    throw HostFsErrnoException(HostFsErrnoException.EROFS, "share is read-only")
                }
                val target = resolveContained(shareId, params.stringList("parts"), mustExist = !create)
                val targetPath = target.toPath()
                if (Files.isDirectory(targetPath, LinkOption.NOFOLLOW_LINKS)) {
                    throw HostFsErrnoException(HostFsErrnoException.EISDIR, "EISDIR")
                }
                val openOptions = buildList<OpenOption> {
                    if (read || !writable) add(StandardOpenOption.READ)
                    if (writable) add(StandardOpenOption.WRITE)
                    if (create && writable) add(StandardOpenOption.CREATE)
                    if (truncate && writable) add(StandardOpenOption.TRUNCATE_EXISTING)
                    add(LinkOption.NOFOLLOW_LINKS)
                }.toTypedArray()
                val channel = try {
                    Files.newByteChannel(targetPath, *openOptions)
                } catch (_: NoSuchFileException) {
                    throw HostFsErrnoException(HostFsErrnoException.ENOENT, "ENOENT")
                } catch (_: FileSystemLoopException) {
                    throw HostFsErrnoException(HostFsErrnoException.EACCES, "symlinks are not permitted in host share")
                } catch (_: AccessDeniedException) {
                    throw HostFsErrnoException(HostFsErrnoException.EACCES, "EACCES")
                } catch (err: IOException) {
                    if (Files.isSymbolicLink(targetPath)) {
                        throw HostFsErrnoException(HostFsErrnoException.EACCES, "symlinks are not permitted in host share")
                    }
                    if (Files.isDirectory(targetPath, LinkOption.NOFOLLOW_LINKS)) {
                        throw HostFsErrnoException(HostFsErrnoException.EISDIR, "EISDIR")
                    }
                    throw HostFsErrnoException(HostFsErrnoException.EACCES, err.message ?: "open failed")
                }
                val handleId = nextHandleId.getAndIncrement()
                openFiles[handleId] = OpenFileRecord(channel = channel, readonly = !writable, append = append)
                jsonObject { put("handleId", handleId) }
            }

            "fs.read" -> {
                val handleId = params.int("handleId")
                    ?: throw HostFsErrnoException(HostFsErrnoException.EBADF, "missing handleId")
                val rec = openFiles[handleId]
                    ?: throw HostFsErrnoException(HostFsErrnoException.EBADF, "unknown handle $handleId")
                val offset = (params.long("offset") ?: 0L).coerceAtLeast(0L)
                val length = (params.int("length") ?: 0).coerceAtLeast(0)
                val buf = ByteBuffer.allocate(length)
                val readCount = synchronized(rec.channel) {
                    rec.channel.position(offset)
                    if (length == 0) {
                        0
                    } else {
                        var total = 0
                        while (buf.hasRemaining()) {
                            val n = rec.channel.read(buf)
                            if (n <= 0) break
                            total += n
                        }
                        total
                    }
                }
                jsonObject {
                    put("data", Base64Codec.encode(buf.array(), 0, readCount))
                }
            }

            "fs.write" -> {
                val handleId = params.int("handleId")
                    ?: throw HostFsErrnoException(HostFsErrnoException.EBADF, "missing handleId")
                val rec = openFiles[handleId]
                    ?: throw HostFsErrnoException(HostFsErrnoException.EBADF, "unknown handle $handleId")
                if (rec.readonly) {
                    throw HostFsErrnoException(HostFsErrnoException.EROFS, "file opened read-only")
                }
                val offset = (params.long("offset") ?: 0L).coerceAtLeast(0L)
                val data = Base64Codec.decode(params.requireString("data"))
                synchronized(rec.channel) {
                    rec.channel.position(if (rec.append) rec.channel.size() else offset)
                    val buf = ByteBuffer.wrap(data)
                    while (buf.hasRemaining()) {
                        rec.channel.write(buf)
                    }
                }
                jsonObject { put("bytesWritten", data.size) }
            }

            "fs.close" -> {
                val handleId = params.int("handleId")
                if (handleId != null) {
                    openFiles.remove(handleId)?.let { runCatching { it.channel.close() } }
                }
                JsonObject.EMPTY
            }

            "fs.mkdir" -> {
                val shareId = params.string("shareId")
                if (isReadonly(shareId)) {
                    throw HostFsErrnoException(HostFsErrnoException.EROFS, "share is read-only")
                }
                val target = resolveContained(shareId, params.stringList("parts"), mustExist = false)
                if (target.exists()) {
                    throw HostFsErrnoException(HostFsErrnoException.EEXIST, "EEXIST")
                }
                if (!target.mkdir()) {
                    throw HostFsErrnoException(HostFsErrnoException.ENOENT, "mkdir failed")
                }
                JsonObject.EMPTY
            }

            "fs.unlink" -> {
                val shareId = params.string("shareId")
                if (isReadonly(shareId)) {
                    throw HostFsErrnoException(HostFsErrnoException.EROFS, "share is read-only")
                }
                val target = resolveContained(shareId, params.stringList("parts"), mustExist = true)
                val isDir = params.bool("isDir") ?: false
                if (isDir && !target.isDirectory) {
                    throw HostFsErrnoException(HostFsErrnoException.ENOTDIR, "ENOTDIR")
                }
                if (!isDir && target.isDirectory) {
                    throw HostFsErrnoException(HostFsErrnoException.EISDIR, "EISDIR")
                }
                if (!target.delete()) {
                    throw HostFsErrnoException(HostFsErrnoException.EACCES, "unlink failed")
                }
                JsonObject.EMPTY
            }

            "fs.rename" -> {
                val shareId = params.string("shareId")
                if (isReadonly(shareId)) {
                    throw HostFsErrnoException(HostFsErrnoException.EROFS, "share is read-only")
                }
                val fromParts = if (params.containsKey("oldParts")) params.stringList("oldParts") else params.stringList("from")
                val toParts = if (params.containsKey("newParts")) params.stringList("newParts") else params.stringList("to")
                val from = resolveContained(shareId, fromParts, mustExist = true)
                val to = resolveContained(shareId, toParts, mustExist = false)
                if (!from.renameTo(to)) {
                    throw HostFsErrnoException(HostFsErrnoException.EACCES, "rename failed")
                }
                JsonObject.EMPTY
            }

            else -> throw HostFsErrnoException(HostFsErrnoException.EINVAL, "unsupported fs bridge method: $method")
        }
    }

    override fun close() {
        val entries = openFiles.values.toList()
        openFiles.clear()
        for (rec in entries) {
            runCatching { rec.channel.close() }
        }
    }

    private fun resolveRoot(shareId: String?): File {
        if (!shareId.isNullOrEmpty()) {
            shareRoots[shareId]?.let { return it }
            throw HostFsErrnoException(HostFsErrnoException.EACCES, "unregistered host share: '$shareId'")
        }
        if (!allowDefaultRootFallback) {
            throw HostFsErrnoException(HostFsErrnoException.EACCES, "default host share root fallback is disabled")
        }
        return defaultRoot
    }

    private fun isReadonly(shareId: String?): Boolean =
        if (shareId != null) readonlyShares[shareId] == true else false

    private fun statJson(file: File): JsonObject = jsonObject {
        put("kind", if (file.isDirectory) "dir" else "file")
        put("mode", if (file.isDirectory) (0x4000 or 493) else (0x8000 or 420)) // S_IFDIR|0755 or S_IFREG|0644
        put("size", if (file.isFile) file.length() else 0L)
        put("mtimeMs", file.lastModified())
        put("ino", file.canonicalPath.hashCode().toLong() and 0x7fff_ffffL)
    }
}
