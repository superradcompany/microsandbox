package dev.microsandbox

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import uniffi.microsandbox_uniffi.NativeBridgeClient
import uniffi.microsandbox_uniffi.NativeBridgeException
import uniffi.microsandbox_uniffi.NativeBridgeTransport
import uniffi.microsandbox_uniffi.buildSandboxConfigJson
import uniffi.microsandbox_uniffi.buildVolumeConfigJson
import uniffi.microsandbox_uniffi.ensureRuntime as nativeEnsureRuntime
import uniffi.microsandbox_uniffi.hasCloudRuntime as nativeHasCloudRuntime
import uniffi.microsandbox_uniffi.hasLocalRuntime as nativeHasLocalRuntime
import uniffi.microsandbox_uniffi.isRuntimeInstalled as nativeIsRuntimeInstalled
import uniffi.microsandbox_uniffi.sdkVersion
import uniffi.microsandbox_uniffi.validateNetworkPolicyJson
import uniffi.microsandbox_uniffi.validateSandboxName as nativeValidateSandboxName
import java.lang.ref.ReferenceQueue
import java.lang.ref.WeakReference
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap

/** Resolved local runtime paths (`bundled == true` on Android where the Wasm runtime ships in the APK). */
data class ResolvedRuntime(
    val msbPath: String?,
    val libkrunfwPath: String?,
    val bundled: Boolean,
)

/** Return `true` if the local runtime is installed (or bundled on Android). */
fun isRuntimeInstalled(): Boolean = RustCore.isRuntimeInstalled()

/** Reuse an existing desktop runtime or install one if missing; returns `bundled = true` on Android. */
suspend fun ensureRuntime(): ResolvedRuntime = withContext(Dispatchers.IO) {
    RustCore.ensureRuntime()
}

/**
 * Kotlin facade over the compiled `sdk/rust` (`microsandbox-uniffi`) portable core.
 *
 * Delegates sandbox name validation, RFC 2181 [NetworkPolicy] validation,
 * [SandboxConfig] / volume building, and `BridgeContext` lifecycle orchestration
 * directly to Rust so Kotlin (Android), Swift (iOS/macOS), Dart (Flutter), and
 * `/web` share one single source of truth.
 */
object RustCore {
    @Volatile
    private var availabilityCache: Boolean? = null

    /** Return `true` when `libmicrosandbox_uniffi` is loadable in the current process. */
    fun isAvailable(): Boolean {
        availabilityCache?.let { return it }
        val loaded = try {
            sdkVersion().isNotEmpty()
        } catch (_: UnsatisfiedLinkError) {
            false
        } catch (_: NoClassDefFoundError) {
            false
        }
        availabilityCache = loaded
        return loaded
    }

    /** Return the compiled `sdk/rust` (`microsandbox-uniffi`) crate version. */
    fun version(): String = sdkVersion()

    /** Return `true` when this native library includes the desktop local VM runtime (`msb` + `vm` / `wasm`). */
    fun hasLocalRuntime(): Boolean = isAvailable() && nativeHasLocalRuntime()

    /** Return `true` when this native library includes the Managed Cloud backend (`RemoteContext`). */
    fun hasCloudRuntime(): Boolean = isAvailable() && nativeHasCloudRuntime()

    /** Return `true` when the local runtime is installed (or bundled on Android). */
    fun isRuntimeInstalled(): Boolean = isAvailable() && nativeIsRuntimeInstalled()

    /** Reuse an existing desktop runtime or install one if missing. */
    fun ensureRuntime(): ResolvedRuntime {
        val raw = mapNativeErrors { nativeEnsureRuntime() }
        val obj = JsonCodec.parseObject(raw)
        return ResolvedRuntime(
            msbPath = obj.string("msbPath"),
            libkrunfwPath = obj.string("libkrunfwPath"),
            bundled = obj.bool("bundled") ?: false,
        )
    }

    /** Validate a sandbox name using the canonical `sdk/rust` validator. */
    fun validateSandboxName(name: String) {
        mapNativeErrors { nativeValidateSandboxName(name) }
    }

    /**
     * Validate a [BuiltNetworkPolicy] using `microsandbox-network`'s pure-Rust
     * RFC 2181 DNS validator, CIDR/IP parser, and port-range checks.
     */
    fun validateNetworkPolicy(policy: BuiltNetworkPolicy): String {
        val json = policy.toJson().toJsonString()
        return mapNativeErrors { validateNetworkPolicyJson(json) }
    }

    /**
     * Validate and build a [SandboxConfig] through the real `sdk/rust` `SandboxBuilder`.
     * Returns the canonical `sdk/rust` `SandboxConfig` JSON string.
     */
    fun buildSandboxConfig(config: SandboxConfig): String {
        val json = config.toJson().toJsonString()
        return mapNativeErrors { buildSandboxConfigJson(json) }
    }

    /** Validate and normalize a volume specification JSON through `sdk/rust`. */
    fun buildVolumeConfig(specJson: String): String =
        mapNativeErrors { buildVolumeConfigJson(specJson) }

    /** Validate and normalize a [VolumeCreateSpec] through `sdk/rust`. */
    fun buildVolumeConfig(spec: VolumeCreateSpec): String =
        buildVolumeConfig(spec.toJson().toJsonString())

    /**
     * Validate [config] through `sdk/rust` when `libmicrosandbox_uniffi` is loaded
     * (always true on Android with packaged `jniLibs` or JVM tests with `java.library.path`).
     */
    internal fun validateIfLoaded(config: SandboxConfig) {
        if (isAvailable()) {
            buildSandboxConfig(config)
        }
    }

    /** Validate [spec] through `sdk/rust` when `libmicrosandbox_uniffi` is loaded. */
    internal fun validateVolumeIfLoaded(spec: VolumeCreateSpec) {
        if (isAvailable()) {
            buildVolumeConfig(spec)
        }
    }
}

/** Callback invoked by Rust's `BridgeContext` for lifecycle RPCs. */
fun interface RustBridgeRpcHandler {
    fun call(method: String, paramsJson: String): String
}

/**
 * Kotlin wrapper around `sdk/rust`'s `BridgeContext` ([NativeBridgeClient]).
 *
 * Drives sandbox and volume lifecycle operations through `sdk/rust`, calling
 * back into the supplied Kotlin transport (e.g. `AndroidWebViewEngine`) only
 * for host VM lifecycle RPCs.
 */
class RustBridgeClient(rpcHandler: RustBridgeRpcHandler) : AutoCloseable {
    private val client: NativeBridgeClient = mapNativeErrors {
        NativeBridgeClient(
            object : NativeBridgeTransport {
                override fun call(method: String, paramsJson: String): String {
                    return try {
                        rpcHandler.call(method, paramsJson)
                    } catch (err: MicrosandboxException) {
                        throw mapToNativeError(err)
                    } catch (err: Throwable) {
                        throw NativeBridgeException.Transport(err.message ?: err.toString())
                    }
                }
            },
        )
    }

    fun createSandbox(config: SandboxConfig): String {
        val json = config.toJson().toJsonString()
        return mapNativeErrors { client.createSandbox(json) }
    }

    fun getSandbox(name: String): String = mapNativeErrors { client.getSandbox(name) }

    fun listSandboxes(): String = mapNativeErrors { client.listSandboxes() }

    fun startSandbox(name: String): String = mapNativeErrors { client.startSandbox(name) }

    fun releaseSandboxHandle(handleId: String) = client.releaseSandboxHandle(handleId)

    fun stopSandbox(name: String) = mapNativeErrors { client.stopSandbox(name) }

    fun killSandbox(name: String) = mapNativeErrors { client.killSandbox(name) }

    fun removeSandbox(name: String) = mapNativeErrors { client.removeSandbox(name) }

    fun sandboxMetrics(name: String): String = mapNativeErrors { client.sandboxMetrics(name) }

    fun sandboxLogs(name: String, tail: UInt? = null, sinceMs: Long? = null): String =
        mapNativeErrors { client.sandboxLogs(name, tail, sinceMs) }

    fun createVolume(specJson: String): String = mapNativeErrors { client.createVolume(specJson) }

    fun getVolume(name: String): String = mapNativeErrors { client.getVolume(name) }

    fun listVolumes(): String = mapNativeErrors { client.listVolumes() }

    fun removeVolume(name: String) = mapNativeErrors { client.removeVolume(name) }

    override fun close() {
        client.close()
    }
}

/**
 * [SandboxEngine] adapter routing sandbox and volume lifecycle calls through
 * `sdk/rust`'s `BridgeContext` ([RustBridgeClient]), which calls back into the
 * wrapped host engine (e.g. `AndroidWebViewEngine`) via [NativeBridgeTransport].
 */
class RustBackedSandboxEngine(
    val underlying: SandboxEngine,
) : SandboxEngine, CloudServiceEngine, HandleAwareSandboxEngine {
    private val pendingCreateConfigs = ConcurrentHashMap<String, SandboxConfig>()
    private val lastCreatedRecords = ConcurrentHashMap<String, SandboxCreateResult>()
    private val pendingVolumeSpecs = ConcurrentHashMap<String, VolumeCreateSpec>()
    private val lastVolumeInfos = ConcurrentHashMap<String, VolumeInfo>()
    private val sandboxIdToName = ConcurrentHashMap<String, String>()
    private val trackedHandleQueue = ReferenceQueue<Any>()
    private val trackedHandles = ConcurrentHashMap<WeakReference<Any>, String>()
    private val lastMetrics = ConcurrentHashMap<String, SandboxMetrics>()

    private fun drainReleasedHandles() {
        while (true) {
            val ref = trackedHandleQueue.poll() ?: break
            val releasedId = trackedHandles.remove(ref) ?: continue
            sandboxIdToName.remove(releasedId)
        }
    }

    @Volatile
    private var lastSandboxPage: SandboxPage? = null

    @Volatile
    private var lastVolumeList: List<VolumeInfo>? = null

    internal val rustClient = RustBridgeClient { method, paramsJson ->
        handleRustTransportRpc(method, paramsJson)
    }

    private fun releaseOuterSandboxHandle(replyJson: String) {
        val outerId = runCatching { JsonCodec.parseObject(replyJson).string("sandboxId") }.getOrNull()
        if (!outerId.isNullOrEmpty()) {
            rustClient.releaseSandboxHandle(outerId)
        }
    }

    private fun handleRustTransportRpc(method: String, paramsJson: String): String {
        val params = try {
            JsonCodec.parseObject(paramsJson)
        } catch (_: Throwable) {
            JsonObject.EMPTY
        }

        return when (method) {
            "msb.sandbox.create" -> {
                val name = params.obj("config")?.string("name") ?: "sandbox"
                val cfg = pendingCreateConfigs.remove(name) ?: Sandbox.builder(name).build()
                val created = runBlocking { underlying.createSandbox(cfg) }
                lastCreatedRecords[name] = created
                sandboxIdToName[created.sandboxId] = created.name
                jsonObject {
                    put("sandboxId", created.sandboxId)
                    put("name", created.name)
                    put("createdAt", Instant.now().toString())
                }.toJsonString()
            }

            "msb.sandbox.info" -> {
                val name = params.string("name") ?: ""
                val page = runBlocking { underlying.listSandboxes() }
                val match = page.items.firstOrNull { it.name == name }
                    ?: throw SandboxNotFoundException(name)
                sandboxIdToName[match.id] = match.name
                jsonObject {
                    put("id", match.id)
                    put("name", match.name)
                    put("status", match.status.wireValue)
                    put("createdAt", Instant.now().toString())
                }.toJsonString()
            }

            "msb.sandbox.list" -> {
                val page = runBlocking { underlying.listSandboxes() }
                lastSandboxPage = page
                jsonObject {
                    put(
                        "items",
                        JsonArray(
                            page.items.map { item ->
                                jsonObject {
                                    put("id", item.id)
                                    put("name", item.name)
                                    put("status", item.status.wireValue)
                                }
                            },
                        ),
                    )
                }.toJsonString()
            }

            "msb.sandbox.start" -> {
                val name = params.string("name") ?: ""
                val started = runBlocking { underlying.startSandbox(name) }
                lastCreatedRecords[name] = started
                sandboxIdToName[started.sandboxId] = started.name
                jsonObject {
                    put("sandboxId", started.sandboxId)
                    put("name", started.name)
                    put("createdAt", Instant.now().toString())
                }.toJsonString()
            }

            "msb.sandbox.stop" -> {
                val name = params.string("name") ?: ""
                val timeoutMs = params.long("timeoutMs")
                val page = runBlocking { underlying.listSandboxes() }
                page.items.firstOrNull { it.name == name }?.let { match ->
                    runBlocking { underlying.sandboxStop(match.id, timeoutMs) }
                }
                "{}"
            }

            "msb.sandbox.remove" -> {
                val name = params.string("name") ?: ""
                runBlocking { underlying.removeSandbox(name) }
                "{}"
            }

            "msb.sandbox.metrics" -> {
                val name = params.string("name") ?: ""
                val page = runBlocking { underlying.listSandboxes() }
                val match = page.items.firstOrNull { it.name == name }
                    ?: throw SandboxNotFoundException(name)
                val m = runBlocking { underlying.sandboxMetrics(match.id) }
                lastMetrics[name] = m
                jsonObject {
                    put("cpuPercent", m.cpuPercent)
                    put("vcpuTimeNs", m.vcpuTimeNs)
                    put("memoryBytes", m.memoryBytes)
                    put("memoryLimitBytes", m.memoryLimitBytes)
                    put("diskReadBytes", m.diskReadBytes)
                    put("diskWriteBytes", m.diskWriteBytes)
                    put("netRxBytes", m.netRxBytes)
                    put("netTxBytes", m.netTxBytes)
                    put("uptimeMs", m.uptimeMs)
                    put("timestampMs", m.timestampMs)
                }.toJsonString()
            }

            "msb.volume.create" -> {
                val name = params.string("name") ?: "volume"
                val spec = pendingVolumeSpecs.remove(name) ?: VolumeCreateSpec(name = name)
                val info = runBlocking { underlying.createVolume(spec) }
                lastVolumeInfos[name] = info
                jsonObject {
                    put("id", info.id)
                    put("name", info.name)
                    put("kind", info.kind.wireValue)
                }.toJsonString()
            }

            "msb.volume.get" -> {
                val name = params.string("name") ?: ""
                val info = runBlocking { underlying.getVolume(name) }
                lastVolumeInfos[name] = info
                jsonObject {
                    put("id", info.id)
                    put("name", info.name)
                    put("kind", info.kind.wireValue)
                }.toJsonString()
            }

            "msb.volume.list" -> {
                val vols = runBlocking { underlying.listVolumes() }
                lastVolumeList = vols
                jsonObject {
                    put(
                        "items",
                        JsonArray(
                            vols.map { v ->
                                jsonObject {
                                    put("id", v.id)
                                    put("name", v.name)
                                    put("kind", v.kind.wireValue)
                                }
                            },
                        ),
                    )
                }.toJsonString()
            }

            "msb.volume.remove" -> {
                val name = params.string("name") ?: ""
                runBlocking { underlying.removeVolume(name) }
                "{}"
            }

            else -> "{}"
        }
    }

    override val defaultSnapshotFull: Boolean
        get() = (underlying as? HandleAwareSandboxEngine)?.defaultSnapshotFull ?: true

    override suspend fun hostCapabilities(): HostCapabilities = underlying.hostCapabilities()

    override suspend fun createSandbox(config: SandboxConfig): SandboxCreateResult =
        withContext(Dispatchers.IO) {
            pendingCreateConfigs[config.name] = config
            try {
                val replyJson = rustClient.createSandbox(config)
                releaseOuterSandboxHandle(replyJson)
                lastCreatedRecords.remove(config.name)
                    ?: SandboxCreateResult(sandboxId = config.name, name = config.name)
            } finally {
                pendingCreateConfigs.remove(config.name)
            }
        }

    override suspend fun startSandbox(name: String): SandboxCreateResult =
        withContext(Dispatchers.IO) {
            val replyJson = rustClient.startSandbox(name)
            releaseOuterSandboxHandle(replyJson)
            lastCreatedRecords.remove(name)
                ?: SandboxCreateResult(sandboxId = name, name = name)
        }

    override suspend fun resumeSandbox(config: SandboxConfig, snapshotId: String): SandboxCreateResult {
        RustCore.buildSandboxConfig(config)
        val rec = underlying.resumeSandbox(config, snapshotId)
        sandboxIdToName[rec.sandboxId] = rec.name
        return rec
    }

    override suspend fun sandboxInfo(sandboxId: String): SandboxInfo = underlying.sandboxInfo(sandboxId)
    override suspend fun sandboxStatus(sandboxId: String): SandboxStatus = underlying.sandboxStatus(sandboxId)
    override suspend fun sandboxConfig(sandboxId: String): JsonObject = underlying.sandboxConfig(sandboxId)

    override suspend fun sandboxMetrics(sandboxId: String): SandboxMetrics {
        val name = sandboxIdToName[sandboxId]
        if (name != null) {
            withContext(Dispatchers.IO) { rustClient.sandboxMetrics(name) }
            lastMetrics.remove(name)?.let { return it }
        }
        return underlying.sandboxMetrics(sandboxId)
    }

    override suspend fun sandboxLogs(sandboxId: String, options: LogReadOptions): List<LogEntry> =
        underlying.sandboxLogs(sandboxId, options)

    override suspend fun sandboxPing(sandboxId: String): SandboxPingResult = underlying.sandboxPing(sandboxId)
    override suspend fun sandboxTouch(sandboxId: String): SandboxTouchResult = underlying.sandboxTouch(sandboxId)
    override suspend fun sandboxModify(sandboxId: String, options: ModifyOptions): SandboxModificationPlan =
        underlying.sandboxModify(sandboxId, options)

    override suspend fun sandboxSnapshot(
        sandboxId: String,
        group: String,
        options: SnapshotCaptureOptions,
    ): SnapshotMetadata = underlying.sandboxSnapshot(sandboxId, group, options)

    override suspend fun sandboxFork(sandboxId: String, newName: String): SandboxCreateResult {
        RustCore.validateSandboxName(newName)
        return underlying.sandboxFork(sandboxId, newName)
    }

    override suspend fun sandboxSuspend(sandboxId: String, snapshotId: String): SuspendResult {
        val result = underlying.sandboxSuspend(sandboxId, snapshotId)
        sandboxIdToName.remove(sandboxId)
        return result
    }

    override suspend fun sandboxRestart(sandboxId: String): SandboxCreateResult =
        underlying.sandboxRestart(sandboxId)

    override suspend fun sandboxStop(sandboxId: String, timeoutMs: Long?) {
        val name = sandboxIdToName[sandboxId]
        if (name != null && timeoutMs == null) {
            withContext(Dispatchers.IO) { rustClient.stopSandbox(name) }
            return
        }
        underlying.sandboxStop(sandboxId, timeoutMs)
    }

    override suspend fun sandboxDestroy(sandboxId: String) {
        underlying.sandboxDestroy(sandboxId)
        sandboxIdToName.remove(sandboxId)
    }

    override suspend fun listSandboxes(): SandboxPage {
        withContext(Dispatchers.IO) { rustClient.listSandboxes() }
        return lastSandboxPage ?: underlying.listSandboxes()
    }

    override suspend fun getSandboxHandle(name: String): Pair<String, SandboxInfo>? =
        if (underlying is HandleAwareSandboxEngine) {
            underlying.getSandboxHandle(name)
        } else {
            underlying.listSandboxes().items.firstOrNull { it.name == name }?.let { it.id to it }
        }

    override fun releaseSandboxHandle(sandboxId: String) {
        drainReleasedHandles()
        sandboxIdToName.remove(sandboxId)
        (underlying as? HandleAwareSandboxEngine)?.releaseSandboxHandle(sandboxId)
    }

    override fun trackSandboxHandle(owner: Any, sandboxId: String) {
        drainReleasedHandles()
        trackedHandles[WeakReference(owner, trackedHandleQueue)] = sandboxId
        (underlying as? HandleAwareSandboxEngine)?.trackSandboxHandle(owner, sandboxId)
    }

    override suspend fun removeSandbox(name: String) {
        withContext(Dispatchers.IO) { rustClient.removeSandbox(name) }
    }

    override suspend fun execRun(
        sandboxId: String,
        cmd: String,
        args: List<String>,
        options: BuiltExecOptions?,
    ): ExecOutput = underlying.execRun(sandboxId, cmd, args, options)

    override suspend fun execDefault(sandboxId: String, options: BuiltExecOptions?): ExecOutput =
        underlying.execDefault(sandboxId, options)

    override suspend fun execStreamStart(
        sandboxId: String,
        cmd: String,
        args: List<String>,
        options: BuiltExecOptions?,
    ): ExecStreamSession = underlying.execStreamStart(sandboxId, cmd, args, options)

    override suspend fun startJob(
        sandboxId: String,
        cmd: String,
        args: List<String>,
        options: BuiltExecOptions?,
    ): JobInfo = underlying.startJob(sandboxId, cmd, args, options)

    override suspend fun listJobs(
        sandboxId: String,
        includeAll: Boolean,
        limit: Int,
        cursor: String?,
    ): JobPage = underlying.listJobs(sandboxId, includeAll, limit, cursor)

    override suspend fun inspectJob(sandboxId: String, jobId: String): JobInfo =
        (underlying as? HandleAwareSandboxEngine)?.inspectJob(sandboxId, jobId)
            ?: underlying.inspectJob(jobId)

    override suspend fun waitJob(sandboxId: String, jobId: String): JobExit =
        (underlying as? HandleAwareSandboxEngine)?.waitJob(sandboxId, jobId)
            ?: underlying.waitJob(jobId)

    override suspend fun signalJob(sandboxId: String, jobId: String, signal: Int) {
        val handleAware = underlying as? HandleAwareSandboxEngine
        if (handleAware != null) {
            handleAware.signalJob(sandboxId, jobId, signal)
        } else {
            underlying.signalJob(jobId, signal)
        }
    }

    override suspend fun killJob(sandboxId: String, jobId: String) {
        val handleAware = underlying as? HandleAwareSandboxEngine
        if (handleAware != null) {
            handleAware.killJob(sandboxId, jobId)
        } else {
            underlying.killJob(jobId)
        }
    }

    override suspend fun jobLogs(
        sandboxId: String,
        jobId: String,
        options: JobLogOptions,
    ): List<JobLogEntry> =
        (underlying as? HandleAwareSandboxEngine)?.jobLogs(sandboxId, jobId, options)
            ?: underlying.jobLogs(jobId, options)

    override suspend fun inspectJob(jobId: String): JobInfo = underlying.inspectJob(jobId)
    override suspend fun waitJob(jobId: String): JobExit = underlying.waitJob(jobId)
    override suspend fun signalJob(jobId: String, signal: Int) = underlying.signalJob(jobId, signal)
    override suspend fun killJob(jobId: String) = underlying.killJob(jobId)
    override suspend fun jobLogs(jobId: String, options: JobLogOptions): List<JobLogEntry> =
        underlying.jobLogs(jobId, options)

    override suspend fun fsRead(sandboxId: String, path: String): ByteArray = underlying.fsRead(sandboxId, path)
    override suspend fun fsWrite(sandboxId: String, path: String, data: ByteArray) =
        underlying.fsWrite(sandboxId, path, data)
    override suspend fun fsList(sandboxId: String, path: String): List<FsEntry> = underlying.fsList(sandboxId, path)
    override suspend fun fsMkdir(sandboxId: String, path: String) = underlying.fsMkdir(sandboxId, path)
    override suspend fun fsRemove(sandboxId: String, path: String) = underlying.fsRemove(sandboxId, path)
    override suspend fun fsRemoveDir(sandboxId: String, path: String) = underlying.fsRemoveDir(sandboxId, path)
    override suspend fun fsCopy(sandboxId: String, from: String, to: String) = underlying.fsCopy(sandboxId, from, to)
    override suspend fun fsRename(sandboxId: String, from: String, to: String) =
        underlying.fsRename(sandboxId, from, to)
    override suspend fun fsStat(sandboxId: String, path: String): FsMetadata = underlying.fsStat(sandboxId, path)
    override suspend fun fsExists(sandboxId: String, path: String): Boolean = underlying.fsExists(sandboxId, path)

    override suspend fun createVolume(spec: VolumeCreateSpec): VolumeInfo =
        withContext(Dispatchers.IO) {
            pendingVolumeSpecs[spec.name] = spec
            try {
                rustClient.createVolume(spec.toJson().toJsonString())
                lastVolumeInfos.remove(spec.name)
                    ?: VolumeInfo(id = spec.name, name = spec.name, kind = spec.kind)
            } finally {
                pendingVolumeSpecs.remove(spec.name)
            }
        }

    override suspend fun listVolumes(): List<VolumeInfo> {
        withContext(Dispatchers.IO) { rustClient.listVolumes() }
        return lastVolumeList ?: underlying.listVolumes()
    }

    override suspend fun getVolume(name: String): VolumeInfo {
        withContext(Dispatchers.IO) { rustClient.getVolume(name) }
        return lastVolumeInfos.remove(name) ?: underlying.getVolume(name)
    }

    override suspend fun removeVolume(name: String) {
        withContext(Dispatchers.IO) { rustClient.removeVolume(name) }
    }

    override suspend fun listSnapshots(): List<SnapshotMetadata> = underlying.listSnapshots()
    override suspend fun getSnapshot(nameOrGroup: String): SnapshotMetadata = underlying.getSnapshot(nameOrGroup)
    override suspend fun removeSnapshot(nameOrGroup: String) = underlying.removeSnapshot(nameOrGroup)
    override suspend fun removeSnapshotById(id: String) {
        val handleAware = underlying as? HandleAwareSandboxEngine
        if (handleAware != null) {
            handleAware.removeSnapshotById(id)
        } else {
            underlying.removeSnapshot(id)
        }
    }

    override suspend fun createService(slug: String, sandbox: String, port: Int): ServiceInfo =
        (underlying as? CloudServiceEngine)?.createService(slug, sandbox, port)
            ?: throw UnsupportedOperationMicrosandboxException("Cloud Services require a Cloud runtime.")

    override suspend fun getService(slug: String): ServiceInfo =
        (underlying as? CloudServiceEngine)?.getService(slug)
            ?: throw UnsupportedOperationMicrosandboxException("Cloud Services require a Cloud runtime.")

    override suspend fun listServices(options: ServiceListOptions): ServiceInfoPage =
        (underlying as? CloudServiceEngine)?.listServices(options)
            ?: throw UnsupportedOperationMicrosandboxException("Cloud Services require a Cloud runtime.")

    override suspend fun updateService(slug: String, sandbox: String, port: Int): ServiceInfo =
        (underlying as? CloudServiceEngine)?.updateService(slug, sandbox, port)
            ?: throw UnsupportedOperationMicrosandboxException("Cloud Services require a Cloud runtime.")

    override suspend fun enableService(slug: String): ServiceInfo =
        (underlying as? CloudServiceEngine)?.enableService(slug)
            ?: throw UnsupportedOperationMicrosandboxException("Cloud Services require a Cloud runtime.")

    override suspend fun disableService(slug: String): ServiceInfo =
        (underlying as? CloudServiceEngine)?.disableService(slug)
            ?: throw UnsupportedOperationMicrosandboxException("Cloud Services require a Cloud runtime.")

    override suspend fun removeService(slug: String) {
        (underlying as? CloudServiceEngine)?.removeService(slug)
            ?: throw UnsupportedOperationMicrosandboxException("Cloud Services require a Cloud runtime.")
    }

    override suspend fun restoreSnapshot(
        snapshotNameOrId: String,
        overrides: RestoreOverrides,
    ): SandboxCreateResult {
        overrides.name?.let { RustCore.validateSandboxName(it) }
        return underlying.restoreSnapshot(snapshotNameOrId, overrides)
    }

    override fun close() {
        trackedHandles.clear()
        sandboxIdToName.clear()
        rustClient.close()
        underlying.close()
    }
}

private inline fun <T> mapNativeErrors(block: () -> T): T {
    return try {
        block()
    } catch (err: NativeBridgeException) {
        throw mapNativeError(err)
    }
}

private fun mapNativeError(err: NativeBridgeException): MicrosandboxException {
    return when (err) {
        is NativeBridgeException.InvalidConfig -> InvalidConfigException(err.detail, err)
        is NativeBridgeException.NetworkBuilder -> NetworkBuilderException(err.detail, err)
        is NativeBridgeException.SandboxNotFound -> SandboxNotFoundException.raw(err.detail, err)
        is NativeBridgeException.SandboxAlreadyExists -> SandboxAlreadyExistsException.raw(err.detail, err)
        is NativeBridgeException.SandboxNotRunning -> SandboxNotRunningException.raw(err.detail, err)
        is NativeBridgeException.VolumeNotFound -> VolumeNotFoundException.raw(err.detail, err)
        is NativeBridgeException.VolumeAlreadyExists -> VolumeAlreadyExistsException.raw(err.detail, err)
        is NativeBridgeException.SnapshotNotFound -> SnapshotNotFoundException.raw(err.detail, err)
        is NativeBridgeException.SnapshotAlreadyExists -> SnapshotAlreadyExistsException.raw(err.detail, err)
        is NativeBridgeException.ServiceNotFound -> ServiceNotFoundException.raw(err.detail, err)
        is NativeBridgeException.ServiceAlreadyExists -> ServiceAlreadyExistsException.raw(err.detail, err)
        is NativeBridgeException.ServiceException -> ServiceException.fromNative(err.metadataJson, err.detail, err)
        is NativeBridgeException.Unsupported -> UnsupportedException(err.detail, err)
        is NativeBridgeException.ConnectFailed -> ConnectionFailedException(err.detail, err)
        is NativeBridgeException.Transport -> SandboxRuntimeException(err.detail, err)
    }
}

private fun mapToNativeError(err: MicrosandboxException): NativeBridgeException {
    return when (err.code) {
        MicrosandboxErrorCode.INVALID_CONFIG -> NativeBridgeException.InvalidConfig(err.message)
        MicrosandboxErrorCode.NETWORK_BUILDER -> NativeBridgeException.NetworkBuilder(err.message)
        MicrosandboxErrorCode.SANDBOX_NOT_FOUND -> NativeBridgeException.SandboxNotFound(err.message)
        MicrosandboxErrorCode.SANDBOX_ALREADY_EXISTS -> NativeBridgeException.SandboxAlreadyExists(err.message)
        MicrosandboxErrorCode.SANDBOX_NOT_RUNNING -> NativeBridgeException.SandboxNotRunning(err.message)
        MicrosandboxErrorCode.VOLUME_NOT_FOUND -> NativeBridgeException.VolumeNotFound(err.message)
        MicrosandboxErrorCode.VOLUME_ALREADY_EXISTS -> NativeBridgeException.VolumeAlreadyExists(err.message)
        MicrosandboxErrorCode.SNAPSHOT_NOT_FOUND -> NativeBridgeException.SnapshotNotFound(err.message)
        MicrosandboxErrorCode.SNAPSHOT_ALREADY_EXISTS -> NativeBridgeException.SnapshotAlreadyExists(err.message)
        MicrosandboxErrorCode.SERVICE_NOT_FOUND -> NativeBridgeException.ServiceNotFound(err.message)
        MicrosandboxErrorCode.SERVICE_ALREADY_EXISTS -> NativeBridgeException.ServiceAlreadyExists(err.message)
        MicrosandboxErrorCode.SERVICE_ERROR -> {
            val metaJson = if (err is ServiceException) {
                jsonObject {
                    put("slug", err.slug)
                    put("reason", err.reason)
                    put("changeState", err.changeState)
                    putIfNotNull("retryAfterMs", err.retryAfterMs)
                    putIfNotNull("rawCode", err.rawCode)
                    putIfNotNull("httpStatus", err.httpStatus)
                }.toJsonString()
            } else {
                "{}"
            }
            NativeBridgeException.ServiceException(metaJson, err.message)
        }
        MicrosandboxErrorCode.CONNECT_FAILED -> NativeBridgeException.ConnectFailed(err.message)
        MicrosandboxErrorCode.UNSUPPORTED, MicrosandboxErrorCode.UNSUPPORTED_OPERATION ->
            NativeBridgeException.Unsupported(err.message)
        else -> NativeBridgeException.Transport(err.message)
    }
}
