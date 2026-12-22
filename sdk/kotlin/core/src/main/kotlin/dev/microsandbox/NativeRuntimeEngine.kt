package dev.microsandbox

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.withContext
import uniffi.microsandbox_uniffi.NativeBridgeClient
import uniffi.microsandbox_uniffi.NativeBridgeException
import java.lang.ref.ReferenceQueue
import java.lang.ref.WeakReference
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/** Options for configuring a desktop [LocalContext] (`msb` + `vm` / `wasm`). */
data class LocalContextOptions(
    val home: String? = null,
    val sandboxesDir: String? = null,
    val volumesDir: String? = null,
    val snapshotsDir: String? = null,
    val cacheDir: String? = null,
    val defaultCpus: Int? = null,
    val defaultMemoryMib: Int? = null,
) {
    fun toJsonString(): String? {
        val obj = jsonObject {
            putIfNotNull("home", home)
            putIfNotNull("sandboxesDir", sandboxesDir)
            putIfNotNull("volumesDir", volumesDir)
            putIfNotNull("snapshotsDir", snapshotsDir)
            putIfNotNull("cacheDir", cacheDir)
            putIfNotNull("defaultCpus", defaultCpus)
            putIfNotNull("defaultMemoryMib", defaultMemoryMib)
        }
        return if (obj.entries.isEmpty()) null else obj.toJsonString()
    }
}

/** Options for configuring a Managed Cloud [RemoteContext]. */
data class RemoteContextOptions(
    val apiKey: String? = null,
    val url: String? = null,
    val profile: String? = null,
    val requestTimeoutMs: Long? = null,
    val userAgent: String? = null,
) {
    fun toJsonString(): String? {
        val obj = jsonObject {
            putIfNotNull("apiKey", apiKey)
            putIfNotNull("url", url)
            putIfNotNull("profile", profile)
            putIfNotNull("requestTimeoutMs", requestTimeoutMs)
            putIfNotNull("userAgent", userAgent)
        }
        return if (obj.entries.isEmpty()) null else obj.toJsonString()
    }
}

/**
 * Native Rust-backed [SandboxEngine] driving either:
 * - JVM desktop `LocalContext` (`msb` + `vm` KVM/HVF/WHP or `.runtime(SandboxRuntimeName.WASM)`)
 * - Managed Cloud `RemoteContext` (HTTPS / WebSocket)
 *
 * Shares the exact same [Sandbox], [Volume], and [SandboxFsOps] API as
 * `AndroidWebViewEngine` with zero caller code changes.
 */
class NativeRuntimeEngine private constructor(
    private val client: NativeBridgeClient,
    private val kind: String,
) : SandboxEngine, CloudServiceEngine, HandleAwareSandboxEngine {
    private val jobSandboxes = ConcurrentHashMap<String, String>()
    internal val handleNames = ConcurrentHashMap<String, String>()
    private val releasedHandleQueue = ReferenceQueue<Any>()
    private val trackedHandles = ConcurrentHashMap<WeakReference<Any>, String>()

    @Volatile
    private var closed = false

    companion object {
        /** Create a desktop local VM engine (`vm` by default, or `.runtime(SandboxRuntimeName.WASM)`). */
        fun local(options: LocalContextOptions = LocalContextOptions()): NativeRuntimeEngine =
            NativeRuntimeEngine(
                client = mapNativeRuntimeErrors { NativeBridgeClient.newLocal(options.toJsonString()) },
                kind = "local",
            )

        /** Create a Managed Cloud engine from explicit options or `MSB_API_KEY` / `MSB_API_URL`. */
        fun cloud(options: RemoteContextOptions = RemoteContextOptions()): NativeRuntimeEngine =
            NativeRuntimeEngine(
                client = mapNativeRuntimeErrors { NativeBridgeClient.newCloud(options.toJsonString()) },
                kind = "cloud",
            )
    }

    private suspend fun <T> runBlockingIo(block: () -> T): T =
        withContext(Dispatchers.IO) { mapNativeRuntimeErrors(block) }

    private fun rememberHandle(sandboxId: String, name: String) {
        drainReleasedHandles()
        handleNames[sandboxId] = name
    }

    internal fun drainReleasedHandles() {
        while (true) {
            val ref = releasedHandleQueue.poll() ?: break
            val handleId = trackedHandles.remove(ref) ?: continue
            handleNames.remove(handleId)
            if (!closed) {
                runCatching { client.releaseSandboxHandle(handleId) }
            }
        }
    }

    override fun releaseSandboxHandle(sandboxId: String) {
        drainReleasedHandles()
        handleNames.remove(sandboxId)
        if (!closed) {
            runCatching { client.releaseSandboxHandle(sandboxId) }
        }
    }

    override fun trackSandboxHandle(owner: Any, sandboxId: String) {
        drainReleasedHandles()
        if (!closed) {
            trackedHandles[WeakReference(owner, releasedHandleQueue)] = sandboxId
        }
    }

    override val defaultSnapshotFull: Boolean get() = kind != "cloud"

    override suspend fun hostCapabilities(): HostCapabilities =
        HostCapabilities(
            protocol = "native-$kind",
            isBrowser = false,
            recommendedCpus = Runtime.getRuntime().availableProcessors(),
        )

    override suspend fun createSandbox(config: SandboxConfig): SandboxCreateResult {
        val specJson = config.toJson().toJsonString()
        val replyJson = runBlockingIo { client.createSandbox(specJson) }
        val obj = JsonCodec.parseObject(replyJson)
        val name = obj.string("name") ?: config.name
        val sandboxId = obj.string("sandboxId") ?: name
        rememberHandle(sandboxId, name)
        return SandboxCreateResult(sandboxId = sandboxId, name = name, agentVersion = RustCore.version(), inWorker = false)
    }

    override suspend fun startSandbox(name: String): SandboxCreateResult {
        val replyJson = runBlockingIo { client.startSandbox(name) }
        val obj = JsonCodec.parseObject(replyJson)
        val resolved = obj.string("name") ?: name
        val sandboxId = obj.string("sandboxId") ?: resolved
        rememberHandle(sandboxId, resolved)
        return SandboxCreateResult(sandboxId = sandboxId, name = resolved, agentVersion = RustCore.version(), inWorker = false)
    }

    override suspend fun sshExec(
        sandboxId: String,
        command: String,
        inactivityTimeoutSecs: Long?,
    ): ExecOutput {
        val timeout = inactivityTimeoutSecs?.coerceAtLeast(0L)?.toULong()
        val raw = runBlockingIo { client.sshExec(sandboxId, command, timeout) }
        return decodeExecOutput(raw)
    }

    override suspend fun resumeSandbox(config: SandboxConfig, snapshotId: String): SandboxCreateResult {
        val overrides = RestoreOverrides(
            name = config.name,
            env = config.env,
            labels = config.labels,
            disableNetwork = !config.network.enabled,
        )
        return restoreSnapshot(snapshotId, overrides)
    }

    override suspend fun sandboxInfo(sandboxId: String): SandboxInfo {
        val replyJson = runBlockingIo { client.sandboxInfo(sandboxId) }
        return SandboxInfo.fromJson(JsonCodec.parseObject(replyJson))
    }

    override suspend fun sandboxStatus(sandboxId: String): SandboxStatus {
        val raw = runBlockingIo { client.sandboxStatus(sandboxId) }
        return SandboxStatus.fromWire(raw)
    }

    override suspend fun sandboxConfig(sandboxId: String): JsonObject {
        val replyJson = runBlockingIo { client.sandboxConfig(sandboxId) }
        return JsonCodec.parseObject(replyJson)
    }

    override suspend fun sandboxMetrics(sandboxId: String): SandboxMetrics {
        val replyJson = runBlockingIo { client.sandboxMetrics(sandboxId) }
        return SandboxMetrics.fromJson(JsonCodec.parseObject(replyJson))
    }

    override suspend fun sandboxLogs(sandboxId: String, options: LogReadOptions): List<LogEntry> {
        val replyJson = runBlockingIo {
            client.sandboxLogs(sandboxId, options.tail?.toUInt(), options.since)
        }
        val arr = JsonCodec.parse(replyJson) as? JsonArray ?: return emptyList()
        return arr.elements.mapNotNull { item ->
            val obj = item as? JsonObject ?: return@mapNotNull null
            LogEntry(
                timestamp = obj.long("timestampMs") ?: 0L,
                source = LogSource.CONSOLE,
                line = obj.string("line") ?: "",
            )
        }
    }

    override suspend fun sandboxPing(sandboxId: String): SandboxPingResult {
        val replyJson = runBlockingIo { client.sandboxPing(sandboxId) }
        val obj = JsonCodec.parseObject(replyJson)
        return SandboxPingResult(
            name = handleNames[sandboxId] ?: sandboxId,
            latencyMs = (obj.double("latencyMs") ?: 0.0).toLong(),
        )
    }

    override suspend fun sandboxTouch(sandboxId: String): SandboxTouchResult {
        runBlockingIo { client.sandboxTouch(sandboxId) }
        return SandboxTouchResult(name = handleNames[sandboxId] ?: sandboxId, activitySeq = 1L)
    }

    override suspend fun sandboxModify(sandboxId: String, options: ModifyOptions): SandboxModificationPlan {
        val optsJson = jsonObject {
            putIfNotNull("cpus", options.cpus)
            putIfNotNull("memoryMib", options.memory?.value)
        }.toJsonString()
        val replyJson = runBlockingIo { client.sandboxModify(sandboxId, optsJson) }
        return SandboxModificationPlan.fromJson(JsonCodec.parseObject(replyJson))
    }

    override suspend fun sandboxSnapshot(
        sandboxId: String,
        group: String,
        options: SnapshotCaptureOptions,
    ): SnapshotMetadata {
        val optsJson = options.toJson().toJsonString()
        val replyJson = runBlockingIo { client.sandboxSnapshot(sandboxId, group, optsJson) }
        return SnapshotMetadata.fromJson(JsonCodec.parseObject(replyJson))
    }

    override suspend fun sandboxFork(sandboxId: String, newName: String): SandboxCreateResult {
        val replyJson = runBlockingIo { client.sandboxFork(sandboxId, newName) }
        val obj = JsonCodec.parseObject(replyJson)
        val name = obj.string("name") ?: newName
        val forkedId = obj.string("sandboxId") ?: name
        rememberHandle(forkedId, name)
        return SandboxCreateResult(
            sandboxId = forkedId,
            name = name,
            agentVersion = RustCore.version(),
            inWorker = false,
        )
    }

    override suspend fun sandboxSuspend(sandboxId: String, snapshotId: String): SuspendResult {
        val replyJson = runBlockingIo { client.sandboxSuspend(sandboxId, snapshotId.ifBlank { null }) }
        handleNames.remove(sandboxId)
        val obj = JsonCodec.parseObject(replyJson)
        return SuspendResult(bytes = obj.long("bytes") ?: 0L)
    }

    override suspend fun sandboxRestart(sandboxId: String): SandboxCreateResult {
        val replyJson = runBlockingIo { client.restartSandbox(sandboxId) }
        val obj = JsonCodec.parseObject(replyJson)
        val fallbackName = handleNames[sandboxId] ?: sandboxId
        val resolvedName = obj.string("name") ?: fallbackName
        val newSandboxId = obj.string("sandboxId") ?: resolvedName
        rememberHandle(newSandboxId, resolvedName)
        return SandboxCreateResult(sandboxId = newSandboxId, name = resolvedName)
    }

    override suspend fun sandboxStop(sandboxId: String, timeoutMs: Long?) {
        runBlockingIo { client.stopSandbox(sandboxId) }
    }

    override suspend fun sandboxDestroy(sandboxId: String) {
        runBlockingIo { client.destroySandbox(sandboxId) }
        handleNames.remove(sandboxId)
    }

    override suspend fun listSandboxes(): SandboxPage {
        val replyJson = runBlockingIo { client.listSandboxes() }
        val obj = JsonCodec.parseObject(replyJson)
        val items = obj.array("items")?.elements?.mapNotNull { item ->
            val entry = item as? JsonObject ?: return@mapNotNull null
            SandboxInfo.fromJson(entry)
        }.orEmpty()
        return SandboxPage(items = items, nextCursor = obj.string("nextCursor"))
    }

    override suspend fun getSandboxHandle(name: String): Pair<String, SandboxInfo>? {
        val replyJson = try {
            runBlockingIo { client.getSandbox(name) }
        } catch (_: SandboxNotFoundException) {
            return null
        }
        val obj = JsonCodec.parseObject(replyJson)
        val resolvedName = obj.string("name") ?: name
        val sandboxId = obj.string("sandboxId") ?: resolvedName
        val infoObj = obj.obj("info")
            ?: throw ProtocolException("missing required object field 'info'")
        val info = SandboxInfo.fromJson(infoObj)
        rememberHandle(sandboxId, info.name)
        return sandboxId to info
    }

    override suspend fun removeSandbox(name: String) {
        runBlockingIo { client.removeSandbox(name) }
    }

    override suspend fun execRun(
        sandboxId: String,
        cmd: String,
        args: List<String>,
        options: BuiltExecOptions?,
    ): ExecOutput {
        val optsJson = encodeExecOptions(args, options)
        val replyJson = runBlockingIo { client.execSandbox(sandboxId, cmd, optsJson) }
        return decodeExecOutput(replyJson)
    }

    override suspend fun execDefault(sandboxId: String, options: BuiltExecOptions?): ExecOutput {
        val optsJson = encodeExecOptions(emptyList(), options)
        val replyJson = runBlockingIo { client.execDefaultSandbox(sandboxId, optsJson) }
        return decodeExecOutput(replyJson)
    }

    override suspend fun execStreamStart(
        sandboxId: String,
        cmd: String,
        args: List<String>,
        options: BuiltExecOptions?,
    ): ExecStreamSession {
        val output = execRun(sandboxId, cmd, args, options)
        val ch = Channel<ExecEvent>(Channel.UNLIMITED)
        val outBytes = output.stdoutBytes()
        val errBytes = output.stderrBytes()
        if (outBytes.isNotEmpty()) ch.trySend(ExecEvent.Stdout(outBytes))
        if (errBytes.isNotEmpty()) ch.trySend(ExecEvent.Stderr(errBytes))
        ch.trySend(ExecEvent.Exited(output.code))
        ch.close()
        return object : ExecStreamSession {
            override val streamId: String = UUID.randomUUID().toString()
            override val channel: Channel<ExecEvent> = ch
            override suspend fun writeStdin(data: ByteArray) {}
            override suspend fun closeStdin() {}
            override suspend fun resize(rows: Int, cols: Int) {}
            override suspend fun signal(signal: Int) {}
            override suspend fun kill() {}
            override fun closeLocal() {
                ch.close()
            }
        }
    }

    private suspend fun resolveSandboxForJob(jobId: String): String {
        jobSandboxes[jobId]?.let { cached ->
            if (!cached.startsWith("__msb_handle:") || handleNames.containsKey(cached)) {
                return cached
            }
            jobSandboxes.remove(jobId, cached)
        }
        for (sb in listSandboxes().items) {
            val page = runCatching { listJobs(sb.name, includeAll = true, limit = 100, cursor = null) }.getOrNull()
                ?: continue
            for (item in page.items) {
                jobSandboxes[item.id] = sb.name
            }
            if (jobSandboxes.containsKey(jobId)) {
                return sb.name
            }
        }
        throw SandboxNotFoundException("job '$jobId' not found on any known sandbox")
    }

    override suspend fun startJob(
        sandboxId: String,
        cmd: String,
        args: List<String>,
        options: BuiltExecOptions?,
    ): JobInfo {
        val optsJson = encodeExecOptions(args, options)
        val replyJson = runBlockingIo { client.startJob(sandboxId, cmd, optsJson) }
        val info = JobInfo.fromJson(JsonCodec.parseObject(replyJson))
        jobSandboxes[info.id] = handleNames[sandboxId] ?: sandboxId
        return info
    }

    override suspend fun listJobs(
        sandboxId: String,
        includeAll: Boolean,
        limit: Int,
        cursor: String?,
    ): JobPage {
        val clamped = limit.coerceIn(1, 100).toUInt()
        val replyJson = runBlockingIo { client.listJobs(sandboxId, includeAll, clamped, cursor) }
        val obj = JsonCodec.parseObject(replyJson)
        val items = obj.array("items")?.elements?.mapNotNull { el ->
            (el as? JsonObject)?.let { JobInfo.fromJson(it) }
        }.orEmpty()
        val ownerName = handleNames[sandboxId] ?: sandboxId
        for (item in items) {
            jobSandboxes[item.id] = ownerName
        }
        return JobPage(items = items, nextCursor = obj.string("nextCursor"))
    }

    override suspend fun inspectJob(sandboxId: String, jobId: String): JobInfo {
        val replyJson = runBlockingIo { client.inspectJob(sandboxId, jobId) }
        return JobInfo.fromJson(JsonCodec.parseObject(replyJson))
    }

    override suspend fun waitJob(sandboxId: String, jobId: String): JobExit {
        val replyJson = runBlockingIo { client.waitJob(sandboxId, jobId) }
        return JobExit.fromJson(JsonCodec.parseObject(replyJson))
    }

    override suspend fun signalJob(sandboxId: String, jobId: String, signal: Int) {
        runBlockingIo { client.signalJob(sandboxId, jobId, signal) }
    }

    override suspend fun killJob(sandboxId: String, jobId: String) {
        runBlockingIo { client.killJob(sandboxId, jobId) }
    }

    override suspend fun jobLogs(
        sandboxId: String,
        jobId: String,
        options: JobLogOptions,
    ): List<JobLogEntry> {
        val optsJson = jsonObject {
            putIfNotNull("tail", options.tail)
            putIfNotNull("since", options.since)
            putIfNotNull("until", options.until)
            putIfNotNull("fromCursor", options.fromCursor)
            options.sources?.let { srcs -> putStringList("sources", srcs.map { it.wireValue }) }
        }.toJsonString()
        val replyJson = runBlockingIo { client.jobLogs(sandboxId, jobId, optsJson) }
        val arr = JsonCodec.parse(replyJson) as? JsonArray ?: return emptyList()
        return arr.elements.mapNotNull { el ->
            (el as? JsonObject)?.let { JobLogEntry.fromJson(it) }
        }
    }

    override suspend fun inspectJob(jobId: String): JobInfo =
        inspectJob(resolveSandboxForJob(jobId), jobId)

    override suspend fun waitJob(jobId: String): JobExit =
        waitJob(resolveSandboxForJob(jobId), jobId)

    override suspend fun signalJob(jobId: String, signal: Int) =
        signalJob(resolveSandboxForJob(jobId), jobId, signal)

    override suspend fun killJob(jobId: String) =
        killJob(resolveSandboxForJob(jobId), jobId)

    override suspend fun jobLogs(jobId: String, options: JobLogOptions): List<JobLogEntry> =
        jobLogs(resolveSandboxForJob(jobId), jobId, options)

    override suspend fun fsRead(sandboxId: String, path: String): ByteArray {
        val replyJson = runBlockingIo { client.fsRead(sandboxId, path) }
        val obj = JsonCodec.parseObject(replyJson)
        val b64 = obj.string("dataBase64") ?: return ByteArray(0)
        return Base64Codec.decode(b64)
    }

    override suspend fun fsWrite(sandboxId: String, path: String, data: ByteArray) {
        val b64 = Base64Codec.encode(data)
        runBlockingIo { client.fsWrite(sandboxId, path, b64) }
    }

    override suspend fun fsList(sandboxId: String, path: String): List<FsEntry> {
        val replyJson = runBlockingIo { client.fsList(sandboxId, path) }
        val arr = JsonCodec.parse(replyJson) as? JsonArray ?: return emptyList()
        return arr.elements.mapNotNull { item ->
            val obj = item as? JsonObject ?: return@mapNotNull null
            FsEntry.fromJson(obj)
        }
    }

    override suspend fun fsMkdir(sandboxId: String, path: String) {
        runBlockingIo { client.fsMkdir(sandboxId, path) }
    }

    override suspend fun fsRemove(sandboxId: String, path: String) {
        runBlockingIo { client.fsRemove(sandboxId, path) }
    }

    override suspend fun fsRemoveDir(sandboxId: String, path: String) {
        runBlockingIo { client.fsRemoveDir(sandboxId, path) }
    }

    override suspend fun fsCopy(sandboxId: String, from: String, to: String) {
        runBlockingIo { client.fsCopy(sandboxId, from, to) }
    }

    override suspend fun fsRename(sandboxId: String, from: String, to: String) {
        runBlockingIo { client.fsRename(sandboxId, from, to) }
    }

    override suspend fun fsStat(sandboxId: String, path: String): FsMetadata {
        val replyJson = runBlockingIo { client.fsStat(sandboxId, path) }
        return FsMetadata.fromJson(JsonCodec.parseObject(replyJson))
    }

    override suspend fun fsExists(sandboxId: String, path: String): Boolean =
        runBlockingIo { client.fsExists(sandboxId, path) }

    override suspend fun createVolume(spec: VolumeCreateSpec): VolumeInfo {
        val specJson = spec.toJson().toJsonString()
        val replyJson = runBlockingIo { client.createVolume(specJson) }
        val obj = JsonCodec.parseObject(replyJson)
        val name = obj.string("name") ?: spec.name
        return VolumeInfo(id = name, name = name, kind = spec.kind)
    }

    override suspend fun listVolumes(): List<VolumeInfo> {
        val replyJson = runBlockingIo { client.listVolumes() }
        val obj = JsonCodec.parseObject(replyJson)
        return obj.array("items")?.elements?.mapNotNull { item ->
            val entry = item as? JsonObject ?: return@mapNotNull null
            val name = entry.string("name") ?: return@mapNotNull null
            VolumeInfo(id = name, name = name, kind = VolumeKind.DIR)
        }.orEmpty()
    }

    override suspend fun getVolume(name: String): VolumeInfo {
        val replyJson = runBlockingIo { client.getVolume(name) }
        val obj = JsonCodec.parseObject(replyJson)
        val resolved = obj.string("name") ?: name
        return VolumeInfo(id = resolved, name = resolved, kind = VolumeKind.DIR)
    }

    override suspend fun removeVolume(name: String) {
        runBlockingIo { client.removeVolume(name) }
    }

    override suspend fun listSnapshots(): List<SnapshotMetadata> {
        val replyJson = runBlockingIo { client.listSnapshots() }
        val obj = JsonCodec.parseObject(replyJson)
        return obj.array("items")?.elements?.mapNotNull { el ->
            (el as? JsonObject)?.let { SnapshotMetadata.fromJson(it) }
        }.orEmpty()
    }

    override suspend fun getSnapshot(nameOrGroup: String): SnapshotMetadata {
        val replyJson = runBlockingIo { client.getSnapshot(nameOrGroup) }
        return SnapshotMetadata.fromJson(JsonCodec.parseObject(replyJson))
    }

    override suspend fun removeSnapshot(nameOrGroup: String) {
        runBlockingIo { client.removeSnapshot(nameOrGroup) }
    }

    override suspend fun removeSnapshotById(id: String) {
        runBlockingIo { client.removeSnapshotById(id) }
    }

    override suspend fun restoreSnapshot(snapshotNameOrId: String, overrides: RestoreOverrides): SandboxCreateResult {
        val overridesJson = overrides.toJson(snapshotNameOrId).toJsonString()
        val replyJson = runBlockingIo { client.restoreSnapshot(snapshotNameOrId, overridesJson) }
        val obj = JsonCodec.parseObject(replyJson)
        val name = obj.string("name") ?: overrides.name ?: snapshotNameOrId
        val restoredId = obj.string("sandboxId") ?: name
        rememberHandle(restoredId, name)
        return SandboxCreateResult(
            sandboxId = restoredId,
            name = name,
            agentVersion = RustCore.version(),
            inWorker = false,
        )
    }

    override suspend fun createService(slug: String, sandbox: String, port: Int): ServiceInfo {
        val validatedPort = validateServicePort(port)
        val replyJson = runBlockingIo { client.createService(slug, sandbox, validatedPort) }
        return ServiceInfo.fromJson(JsonCodec.parseObject(replyJson))
    }

    override suspend fun getService(slug: String): ServiceInfo {
        val replyJson = runBlockingIo { client.getService(slug) }
        return ServiceInfo.fromJson(JsonCodec.parseObject(replyJson))
    }

    override suspend fun listServices(options: ServiceListOptions): ServiceInfoPage {
        val optsObj = options.toJson()
        val optsJson = if (optsObj.fields.isEmpty()) null else optsObj.toJsonString()
        val replyJson = runBlockingIo { client.listServices(optsJson) }
        val obj = JsonCodec.parseObject(replyJson)
        val services = obj.array("services")?.elements?.mapNotNull { item ->
            (item as? JsonObject)?.let { ServiceInfo.fromJson(it) }
        }.orEmpty()
        return ServiceInfoPage(services = services, nextCursor = obj.string("nextCursor"))
    }

    override suspend fun updateService(slug: String, sandbox: String, port: Int): ServiceInfo {
        val validatedPort = validateServicePort(port)
        val replyJson = runBlockingIo { client.updateService(slug, sandbox, validatedPort) }
        return ServiceInfo.fromJson(JsonCodec.parseObject(replyJson))
    }

    override suspend fun enableService(slug: String): ServiceInfo {
        val replyJson = runBlockingIo { client.enableService(slug) }
        return ServiceInfo.fromJson(JsonCodec.parseObject(replyJson))
    }

    override suspend fun disableService(slug: String): ServiceInfo {
        val replyJson = runBlockingIo { client.disableService(slug) }
        return ServiceInfo.fromJson(JsonCodec.parseObject(replyJson))
    }

    override suspend fun removeService(slug: String) {
        runBlockingIo { client.removeService(slug) }
    }

    override fun close() {
        closed = true
        drainReleasedHandles()
        trackedHandles.clear()
        handleNames.clear()
        client.close()
    }
}

/** High-level JVM desktop context (`vm` hardware virtualization by default, or `.runtime(SandboxRuntimeName.WASM)`). */
class LocalContext(options: LocalContextOptions = LocalContextOptions()) : AutoCloseable {
    val engine: NativeRuntimeEngine = NativeRuntimeEngine.local(options)

    /** Create a fluent [SandboxBuilder] bound to this local desktop context. */
    fun sandbox(name: String = "sandbox"): SandboxBuilder =
        Sandbox.builder(name, engine)

    override fun close() = engine.close()
}

/** High-level Managed Cloud context (works from JVM desktop and Android when built with `cloud`). */
class RemoteContext(options: RemoteContextOptions) : AutoCloseable {
    constructor(apiKey: String, url: String? = null, requestTimeoutMs: Long? = null) : this(
        RemoteContextOptions(apiKey = apiKey, url = url, requestTimeoutMs = requestTimeoutMs),
    )

    val engine: NativeRuntimeEngine = NativeRuntimeEngine.cloud(options)

    /** Create a fluent [SandboxBuilder] bound to this Managed Cloud context. */
    fun sandbox(name: String = "sandbox"): SandboxBuilder =
        Sandbox.builder(name, engine)

    /** Create a fluent [ServiceBuilder] bound to this Managed Cloud context. */
    fun service(slug: String): ServiceBuilder =
        Service.builder(slug, engine)

    /** Create a fluent [VolumeBuilder] bound to this Managed Cloud context. */
    fun volume(name: String): VolumeBuilder =
        Volume.builder(name, engine)

    override fun close() = engine.close()

    companion object {
        /** Construct from `MSB_API_KEY` and optional `MSB_API_URL`. */
        fun fromEnv(): RemoteContext = RemoteContext(RemoteContextOptions())

        /** Construct from a named profile in `~/.microsandbox/config.json`. */
        fun fromProfile(name: String): RemoteContext = RemoteContext(RemoteContextOptions(profile = name))
    }
}

private fun validateServicePort(port: Int): UShort {
    if (port !in 1..65535) {
        throw InvalidConfigException("service target port must be between 1 and 65535 (got $port)")
    }
    return port.toUShort()
}

private fun encodeExecOptions(args: List<String>, options: BuiltExecOptions?): String? {
    val allArgs = buildList {
        addAll(args)
        options?.args?.let { addAll(it) }
    }
    val obj = jsonObject {
        if (allArgs.isNotEmpty()) putStringList("args", allArgs)
        putIfNotNull("cwd", options?.cwd)
        putIfNotNull("user", options?.user)
        if (!options?.env.isNullOrEmpty()) putStringMap("env", options!!.env)
        putIfNotNull("timeoutMs", options?.timeoutMs)
        if (options?.stdinMode == StdinMode.NULL) {
            put("stdinMode", "null")
        }
        options?.stdinBytes?.let { put("stdinBase64", Base64Codec.encode(it)) }
    }
    return if (obj.fields.isEmpty()) null else obj.toJsonString()
}

private fun decodeExecOutput(raw: String): ExecOutput {
    val obj = JsonCodec.parseObject(raw)
    val statusObj = obj.obj("status")
    val code = statusObj?.int("code") ?: 0
    val stdoutBytes = obj.string("stdoutBase64")?.let { Base64Codec.decode(it) } ?: ByteArray(0)
    val stderrBytes = obj.string("stderrBase64")?.let { Base64Codec.decode(it) } ?: ByteArray(0)
    return ExecOutput(code = code, stdout = stdoutBytes, stderr = stderrBytes)
}

private inline fun <T> mapNativeRuntimeErrors(block: () -> T): T {
    return try {
        block()
    } catch (e: MicrosandboxException) {
        throw e
    } catch (e: NativeBridgeException.InvalidConfig) {
        throw InvalidConfigException(e.detail)
    } catch (e: NativeBridgeException.NetworkBuilder) {
        throw NetworkBuilderException(e.detail)
    } catch (e: NativeBridgeException.SandboxNotFound) {
        throw SandboxNotFoundException.raw(e.detail)
    } catch (e: NativeBridgeException.SandboxAlreadyExists) {
        throw SandboxAlreadyExistsException.raw(e.detail)
    } catch (e: NativeBridgeException.SandboxNotRunning) {
        throw SandboxNotRunningException.raw(e.detail)
    } catch (e: NativeBridgeException.VolumeNotFound) {
        throw VolumeNotFoundException.raw(e.detail)
    } catch (e: NativeBridgeException.VolumeAlreadyExists) {
        throw VolumeAlreadyExistsException.raw(e.detail)
    } catch (e: NativeBridgeException.SnapshotNotFound) {
        throw SnapshotNotFoundException.raw(e.detail)
    } catch (e: NativeBridgeException.SnapshotAlreadyExists) {
        throw SnapshotAlreadyExistsException.raw(e.detail)
    } catch (e: NativeBridgeException.ServiceNotFound) {
        throw ServiceNotFoundException.raw(e.detail, e)
    } catch (e: NativeBridgeException.ServiceAlreadyExists) {
        throw ServiceAlreadyExistsException.raw(e.detail, e)
    } catch (e: NativeBridgeException.ServiceException) {
        throw ServiceException.fromNative(e.metadataJson, e.detail, e)
    } catch (e: NativeBridgeException.Unsupported) {
        throw UnsupportedOperationMicrosandboxException(e.detail)
    } catch (e: NativeBridgeException.ConnectFailed) {
        throw ConnectionFailedException(e.detail, e)
    } catch (e: NativeBridgeException.Transport) {
        throw SandboxRuntimeException(e.detail)
    }
}
