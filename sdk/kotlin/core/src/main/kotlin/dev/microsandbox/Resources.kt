package dev.microsandbox

import java.nio.charset.StandardCharsets

// ---------------------------------------------------------------------------
// Volumes
// ---------------------------------------------------------------------------

enum class VolumeKind(val wireValue: String) {
    DIR("dir"),
    DISK("disk");

    companion object {
        fun fromWire(value: String?): VolumeKind = when (value) {
            "disk" -> DISK
            else -> DIR
        }
    }
}

data class VolumeInfo(
    val id: String,
    val name: String,
    val kind: VolumeKind = VolumeKind.DIR,
    val isDefault: Boolean = false,
    val quotaMib: Int? = null,
    val usedBytes: Long? = null,
    val capacityBytes: Long? = null,
    val diskFormat: String? = null,
    val diskFstype: String? = null,
    val labels: Map<String, String> = emptyMap(),
    val createdAtIso: String? = null,
) {
    companion object {
        fun fromJson(obj: JsonObject): VolumeInfo {
            val labelsMap = linkedMapOf<String, String>()
            val rawLabels = obj.fields["labels"]
            when (rawLabels) {
                is JsonObject -> {
                    for ((k, v) in rawLabels.fields) {
                        if (v is JsonString) labelsMap[k] = v.value
                    }
                }
                is JsonArray -> {
                    for (entry in rawLabels.elements) {
                        if (entry is JsonArray && entry.elements.size >= 2) {
                            val k = (entry.elements[0] as? JsonString)?.value
                            val v = (entry.elements[1] as? JsonString)?.value
                            if (k != null && v != null) labelsMap[k] = v
                        }
                    }
                }
                else -> Unit
            }
            return VolumeInfo(
                id = obj.string("id") ?: obj.requireString("name"),
                name = obj.requireString("name"),
                kind = VolumeKind.fromWire(obj.string("kind")),
                isDefault = obj.bool("isDefault") ?: false,
                quotaMib = obj.int("quotaMib"),
                usedBytes = obj.long("usedBytes"),
                capacityBytes = obj.long("capacityBytes"),
                diskFormat = obj.string("diskFormat"),
                diskFstype = obj.string("diskFstype"),
                labels = labelsMap,
                createdAtIso = obj.string("createdAt"),
            )
        }
    }
}

data class VolumeCreateSpec(
    val name: String,
    val kind: VolumeKind = VolumeKind.DIR,
    val quotaMib: Int? = null,
    val sizeMib: Int? = null,
    val format: String? = null,
    val fstype: String? = null,
    val labels: Map<String, String> = emptyMap(),
) {
    fun toJson(): JsonObject = jsonObject {
        put("name", name)
        put("kind", kind.wireValue)
        putIfNotNull("quotaMib", quotaMib)
        putIfNotNull("sizeMib", sizeMib)
        putIfNotNull("format", format)
        putIfNotNull("fstype", fstype)
        if (labels.isNotEmpty()) putStringMap("labels", labels)
    }
}

class VolumeBuilder(
    private val name: String,
    private var _engine: SandboxEngine? = null,
) {
    private var _kind: VolumeKind = VolumeKind.DIR
    private var _quotaMib: Int? = null
    private var _sizeMib: Int? = null
    private var _format: String? = null
    private var _fstype: String? = null
    private val _labels = linkedMapOf<String, String>()

    fun engine(engine: SandboxEngine): VolumeBuilder = apply { _engine = engine }
    fun kind(kind: VolumeKind): VolumeBuilder = apply { _kind = kind }
    fun kind(kind: String): VolumeBuilder = apply { _kind = VolumeKind.fromWire(kind) }
    fun quota(mib: Int): VolumeBuilder = apply { _quotaMib = mib }
    fun quota(size: Mebibytes): VolumeBuilder = apply { _quotaMib = size.value }
    fun size(mib: Int): VolumeBuilder = apply { _sizeMib = mib }
    fun size(size: Mebibytes): VolumeBuilder = apply { _sizeMib = size.value }
    fun format(format: String): VolumeBuilder = apply { _format = format }
    fun fstype(fstype: String): VolumeBuilder = apply { _fstype = fstype }
    fun label(key: String, value: String): VolumeBuilder = apply { _labels[key] = value }
    fun labels(labels: Map<String, String>): VolumeBuilder = apply { _labels.putAll(labels) }

    fun buildSpec(): VolumeCreateSpec = VolumeCreateSpec(
        name = name,
        kind = _kind,
        quotaMib = _quotaMib,
        sizeMib = _sizeMib,
        format = _format,
        fstype = _fstype,
        labels = LinkedHashMap(_labels),
    )

    suspend fun create(): Volume {
        val engine = _engine ?: Microsandbox.requireDefaultEngine()
        val spec = buildSpec()
        RustCore.validateVolumeIfLoaded(spec)
        val info = engine.createVolume(spec)
        return Volume(cachedInfo = info, engine = engine)
    }
}

class Volume internal constructor(
    private var cachedInfo: VolumeInfo,
    private val engine: SandboxEngine,
) {
    val id: String get() = cachedInfo.id
    val name: String get() = cachedInfo.name
    val kind: VolumeKind get() = cachedInfo.kind
    val isDefault: Boolean get() = cachedInfo.isDefault
    val diskFormat: String? get() = cachedInfo.diskFormat
    val diskFstype: String? get() = cachedInfo.diskFstype
    val createdAtIso: String? get() = cachedInfo.createdAtIso

    suspend fun info(): VolumeInfo {
        val fresh = engine.getVolume(name)
        cachedInfo = fresh
        return fresh
    }

    suspend fun destroy() {
        engine.removeVolume(name)
    }

    companion object {
        fun builder(name: String, engine: SandboxEngine? = null): VolumeBuilder =
            VolumeBuilder(name, engine)

        suspend fun get(name: String, engine: SandboxEngine? = null): Volume {
            val resolved = engine ?: Microsandbox.requireDefaultEngine()
            return Volume(resolved.getVolume(name), resolved)
        }

        suspend fun list(engine: SandboxEngine? = null): List<Volume> {
            val resolved = engine ?: Microsandbox.requireDefaultEngine()
            return resolved.listVolumes().map { Volume(it, resolved) }
        }

        suspend fun remove(name: String, engine: SandboxEngine? = null) {
            val resolved = engine ?: Microsandbox.requireDefaultEngine()
            resolved.removeVolume(name)
        }
    }
}

// ---------------------------------------------------------------------------
// Cloud Services
// ---------------------------------------------------------------------------

enum class ServiceStatus(val wireValue: String) {
    ENABLED("enabled"),
    DISABLED("disabled"),
    DETACHED("detached"),
    UNKNOWN("unknown");

    companion object {
        fun fromWire(value: String?): ServiceStatus =
            entries.firstOrNull { it.wireValue == value } ?: UNKNOWN
    }
}

data class ServiceTarget(
    val sandbox: String,
    val port: Int,
) {
    companion object {
        fun fromJson(obj: JsonObject): ServiceTarget = ServiceTarget(
            sandbox = obj.requireString("sandbox"),
            port = obj.int("port")
                ?: throw ProtocolException("missing required integer field 'port'"),
        )
    }
}

data class ServiceInfo(
    val slug: String,
    val url: String,
    val status: ServiceStatus,
    val target: ServiceTarget? = null,
    val createdAtIso: String? = null,
    val updatedAtIso: String? = null,
) {
    companion object {
        fun fromJson(obj: JsonObject): ServiceInfo = ServiceInfo(
            slug = obj.requireString("slug"),
            url = obj.requireString("url"),
            status = ServiceStatus.fromWire(obj.string("status")),
            target = obj.obj("target")?.let { ServiceTarget.fromJson(it) },
            createdAtIso = obj.string("createdAt"),
            updatedAtIso = obj.string("updatedAt"),
        )
    }
}

data class ServiceListOptions(
    val sandbox: String? = null,
    val limit: Int? = null,
    val cursor: String? = null,
) {
    fun toJson(): JsonObject = jsonObject {
        putIfNotNull("sandbox", sandbox)
        putIfNotNull("limit", limit)
        putIfNotNull("cursor", cursor)
    }
}

data class ServiceInfoPage(
    val services: List<ServiceInfo>,
    val nextCursor: String? = null,
)

data class ServicePage(
    val services: List<Service>,
    val nextCursor: String? = null,
)

class ServiceBuilder(
    private val slug: String,
    private var _engine: SandboxEngine? = null,
) {
    private var _target: ServiceTarget? = null

    fun target(sandbox: String, port: Int): ServiceBuilder = apply {
        _target = ServiceTarget(sandbox = sandbox, port = port)
    }

    fun engine(engine: SandboxEngine): ServiceBuilder = apply { _engine = engine }

    suspend fun create(): Service {
        val target = _target
            ?: throw InvalidConfigException("service '$slug' requires a target sandbox and port")
        if (target.port !in 1..65535) {
            throw InvalidConfigException("service target port must be between 1 and 65535 (got ${target.port})")
        }
        val engine = _engine ?: Microsandbox.requireDefaultEngine()
        val info = engine.createService(slug, target.sandbox, target.port)
        return Service(cachedInfo = info, engine = engine)
    }
}

class Service internal constructor(
    private var cachedInfo: ServiceInfo,
    private val engine: SandboxEngine,
) {
    val slug: String get() = cachedInfo.slug
    val url: String get() = cachedInfo.url
    val status: ServiceStatus get() = cachedInfo.status
    val target: ServiceTarget? get() = cachedInfo.target
    val createdAtIso: String? get() = cachedInfo.createdAtIso
    val updatedAtIso: String? get() = cachedInfo.updatedAtIso

    suspend fun update(sandbox: String, port: Int): Service {
        if (port !in 1..65535) {
            throw InvalidConfigException("service target port must be between 1 and 65535 (got $port)")
        }
        cachedInfo = engine.updateService(slug, sandbox, port)
        return this
    }

    suspend fun enable(): Service {
        cachedInfo = engine.enableService(slug)
        return this
    }

    suspend fun disable(): Service {
        cachedInfo = engine.disableService(slug)
        return this
    }

    suspend fun refresh(): Service {
        cachedInfo = engine.getService(slug)
        return this
    }

    suspend fun destroy() {
        engine.removeService(slug)
    }

    companion object {
        fun builder(slug: String, engine: SandboxEngine? = null): ServiceBuilder =
            ServiceBuilder(slug, engine)

        suspend fun get(slug: String, engine: SandboxEngine? = null): Service {
            val resolved = engine ?: Microsandbox.requireDefaultEngine()
            return Service(resolved.getService(slug), resolved)
        }

        suspend fun list(
            options: ServiceListOptions = ServiceListOptions(),
            engine: SandboxEngine? = null,
        ): ServicePage {
            val resolved = engine ?: Microsandbox.requireDefaultEngine()
            val page = resolved.listServices(options)
            return ServicePage(
                services = page.services.map { Service(it, resolved) },
                nextCursor = page.nextCursor,
            )
        }

        suspend fun remove(slug: String, engine: SandboxEngine? = null) {
            val resolved = engine ?: Microsandbox.requireDefaultEngine()
            resolved.removeService(slug)
        }
    }
}

// ---------------------------------------------------------------------------
// Snapshots & RestoreBuilder
// ---------------------------------------------------------------------------

enum class GuestFlushMode(val wireValue: String) {
    AUTO("auto"),
    REQUIRED("required"),
    SKIP("skip");
}

data class SnapshotCaptureOptions(
    var name: String? = null,
    var full: Boolean = true,
    var recordIntegrity: Boolean? = null,
    var guestFlush: GuestFlushMode? = null,
    val labels: MutableMap<String, String> = linkedMapOf(),
) {
    fun name(value: String): SnapshotCaptureOptions = apply { name = value }
    fun full(value: Boolean): SnapshotCaptureOptions = apply { full = value }
    fun recordIntegrity(value: Boolean): SnapshotCaptureOptions = apply { recordIntegrity = value }
    fun guestFlush(mode: GuestFlushMode): SnapshotCaptureOptions = apply { guestFlush = mode }
    fun label(key: String, value: String): SnapshotCaptureOptions = apply { labels[key] = value }
    fun labels(values: Map<String, String>): SnapshotCaptureOptions = apply { labels.putAll(values) }

    fun toJson(): JsonObject = jsonObject {
        putIfNotNull("name", name)
        put("full", full)
        putIfNotNull("recordIntegrity", recordIntegrity)
        putIfNotNull("guestFlush", guestFlush?.wireValue)
        if (labels.isNotEmpty()) putStringMap("labels", labels)
    }
}

data class SnapshotMetadata(
    val id: String,
    val group: String,
    val name: String,
    val sourceSandbox: String,
    val sizeBytes: Long,
    val scope: String = "full",
    val labels: Map<String, String> = emptyMap(),
    val createdAtIso: String? = null,
    val configJson: JsonObject? = null,
) {
    companion object {
        fun fromJson(obj: JsonObject): SnapshotMetadata = SnapshotMetadata(
            id = obj.string("id") ?: "${obj.string("group") ?: "default"}/${obj.requireString("name")}",
            group = obj.string("group") ?: "default",
            name = obj.requireString("name"),
            sourceSandbox = obj.string("sourceSandbox") ?: "",
            sizeBytes = obj.long("sizeBytes") ?: 0L,
            scope = obj.string("scope") ?: "full",
            labels = obj.stringMap("labels"),
            createdAtIso = obj.string("createdAt"),
            configJson = obj.obj("config"),
        )
    }
}

data class SnapshotCreateResult(
    val group: String,
    val name: String,
    val sizeBytes: Long,
    val snapshot: Snapshot,
)

class Snapshot internal constructor(
    val metadata: SnapshotMetadata,
    internal val engine: SandboxEngine,
) {
    val id: String get() = metadata.id
    val group: String get() = metadata.group
    val name: String get() = metadata.name

    suspend fun remove() {
        if (engine is HandleAwareSandboxEngine) {
            engine.removeSnapshotById(id)
        } else {
            engine.removeSnapshot(id)
        }
    }

    companion object {
        suspend fun get(nameOrGroup: String, engine: SandboxEngine? = null): Snapshot {
            val resolved = engine ?: Microsandbox.requireDefaultEngine()
            return Snapshot(resolved.getSnapshot(nameOrGroup), resolved)
        }

        suspend fun list(engine: SandboxEngine? = null): List<Snapshot> {
            val resolved = engine ?: Microsandbox.requireDefaultEngine()
            return resolved.listSnapshots().map { Snapshot(it, resolved) }
        }

        suspend fun remove(nameOrGroup: String, engine: SandboxEngine? = null) {
            val resolved = engine ?: Microsandbox.requireDefaultEngine()
            resolved.removeSnapshot(nameOrGroup)
        }
    }
}

data class RestoreOverrides(
    val name: String? = null,
    val hostname: String? = null,
    val workdir: String? = null,
    val shell: String? = null,
    val entrypoint: List<String>? = null,
    val cmd: List<String>? = null,
    val env: Map<String, String> = emptyMap(),
    val labels: Map<String, String> = emptyMap(),
    val cpus: Int? = null,
    val memoryMib: Int? = null,
    val maxCpus: Int? = null,
    val maxMemoryMib: Int? = null,
    val runtime: SandboxRuntimeName? = null,
    val disableNetwork: Boolean = false,
    val networkPolicy: BuiltNetworkPolicy? = null,
    val proxy: OutboundProxy? = null,
    val security: SecurityProfile? = null,
    val maxDurationSeconds: Long? = null,
    val idleTimeoutSeconds: Long? = null,
    val diskOnly: Boolean = false,
) {
    fun toJson(snapshotNameOrId: String): JsonObject = jsonObject {
        put("snapshot", snapshotNameOrId)
        putIfNotNull("name", name)
        putIfNotNull("hostname", hostname)
        putIfNotNull("workdir", workdir)
        putIfNotNull("shell", shell)
        if (entrypoint != null) putStringList("entrypoint", entrypoint)
        if (cmd != null) putStringList("cmd", cmd)
        if (env.isNotEmpty()) putStringMap("env", env)
        if (labels.isNotEmpty()) putStringMap("labels", labels)
        putIfNotNull("cpus", cpus)
        putIfNotNull("memoryMib", memoryMib)
        putIfNotNull("maxCpus", maxCpus)
        putIfNotNull("maxMemoryMib", maxMemoryMib)
        putIfNotNull("runtime", runtime?.wireValue)
        if (disableNetwork) put("disableNetwork", true)
        putIfNotNull("networkPolicy", networkPolicy?.toJson())
        putIfNotNull("proxy", proxy?.toJson())
        putIfNotNull("security", security?.wireValue)
        putIfNotNull("maxDurationSeconds", maxDurationSeconds)
        putIfNotNull("idleTimeoutSeconds", idleTimeoutSeconds)
        if (diskOnly) put("diskOnly", true)
    }
}

class RestoreBuilder internal constructor(
    private val snapshotNameOrId: String,
    private val engine: SandboxEngine,
) {
    private var _name: String? = null
    private var _hostname: String? = null
    private var _workdir: String? = null
    private var _shell: String? = null
    private var _entrypoint: List<String>? = null
    private var _cmd: List<String>? = null
    private val _env = linkedMapOf<String, String>()
    private val _labels = linkedMapOf<String, String>()
    private var _cpus: Int? = null
    private var _memoryMib: Int? = null
    private var _maxCpus: Int? = null
    private var _maxMemoryMib: Int? = null
    private var _runtime: SandboxRuntimeName? = null
    private var _disableNetwork: Boolean = false
    private var _networkPolicy: BuiltNetworkPolicy? = null
    private var _proxy: OutboundProxy? = null
    private var _security: SecurityProfile? = null
    private var _maxDurationSeconds: Long? = null
    private var _idleTimeoutSeconds: Long? = null
    private var _diskOnly: Boolean = false

    fun name(name: String): RestoreBuilder = apply { _name = name }
    fun hostname(name: String): RestoreBuilder = apply { _hostname = name }
    fun workdir(path: String): RestoreBuilder = apply { _workdir = path }
    fun shell(shell: String): RestoreBuilder = apply { _shell = shell }
    fun entrypoint(argv: List<String>): RestoreBuilder = apply { _entrypoint = argv.toList() }
    fun cmd(argv: List<String>): RestoreBuilder = apply { _cmd = argv.toList() }
    fun env(key: String, value: String): RestoreBuilder = apply { _env[key] = value }
    fun envs(values: Map<String, String>): RestoreBuilder = apply { _env.putAll(values) }
    fun label(key: String, value: String): RestoreBuilder = apply { _labels[key] = value }
    fun labels(values: Map<String, String>): RestoreBuilder = apply { _labels.putAll(values) }
    fun cpus(count: Int): RestoreBuilder = apply { _cpus = count }
    fun memory(mib: Int): RestoreBuilder = apply { _memoryMib = mib }
    fun memory(size: Mebibytes): RestoreBuilder = apply { _memoryMib = size.value }
    fun maxCpus(count: Int): RestoreBuilder = apply { _maxCpus = count }
    fun maxMemory(mib: Int): RestoreBuilder = apply { _maxMemoryMib = mib }
    fun maxMemory(size: Mebibytes): RestoreBuilder = apply { _maxMemoryMib = size.value }
    fun runtime(runtime: SandboxRuntimeName): RestoreBuilder = apply { _runtime = runtime }
    fun runtime(runtime: String): RestoreBuilder = runtime(SandboxRuntimeName.fromWire(runtime))
    fun disableNetwork(): RestoreBuilder = apply { _disableNetwork = true }
    fun networkPolicy(policy: NetworkPolicy): RestoreBuilder = apply { _networkPolicy = policy.spec }
    fun networkPolicy(builder: NetworkPolicyBuilder): RestoreBuilder = apply { _networkPolicy = builder.build() }
    fun proxy(configure: OutboundProxyBuilder.() -> OutboundProxySpecBuilder): RestoreBuilder = apply {
        _proxy = OutboundProxyBuilder().configure().build()
    }
    fun security(profile: SecurityProfile): RestoreBuilder = apply { _security = profile }
    fun maxDurationSeconds(secs: Long): RestoreBuilder = apply { _maxDurationSeconds = secs }
    fun idleTimeoutSeconds(secs: Long): RestoreBuilder = apply { _idleTimeoutSeconds = secs }
    fun diskOnly(): RestoreBuilder = apply { _diskOnly = true }

    fun buildOverrides(): RestoreOverrides = RestoreOverrides(
        name = _name,
        hostname = _hostname,
        workdir = _workdir,
        shell = _shell,
        entrypoint = _entrypoint,
        cmd = _cmd,
        env = LinkedHashMap(_env),
        labels = LinkedHashMap(_labels),
        cpus = _cpus,
        memoryMib = _memoryMib,
        maxCpus = _maxCpus,
        maxMemoryMib = _maxMemoryMib,
        runtime = _runtime,
        disableNetwork = _disableNetwork,
        networkPolicy = _networkPolicy,
        proxy = _proxy,
        security = _security,
        maxDurationSeconds = _maxDurationSeconds,
        idleTimeoutSeconds = _idleTimeoutSeconds,
        diskOnly = _diskOnly,
    )

    suspend fun restore(): Sandbox {
        val overrides = buildOverrides()
        val created = engine.restoreSnapshot(snapshotNameOrId, overrides)
        val cfg = SandboxConfig(
            name = created.name,
            runtime = overrides.runtime ?: SandboxRuntimeName.WASM,
            cpus = overrides.cpus ?: 1,
            memoryMib = overrides.memoryMib ?: 256,
            hostname = overrides.hostname ?: created.name,
            workdir = overrides.workdir,
            shell = overrides.shell ?: "/bin/sh",
            env = overrides.env,
            labels = overrides.labels,
        )
        return Sandbox(
            id = created.sandboxId,
            name = created.name,
            initialConfig = cfg,
            engine = engine,
            agentVersion = created.agentVersion,
            inWorker = created.inWorker,
        )
    }
}

// ---------------------------------------------------------------------------
// Detached Jobs
// ---------------------------------------------------------------------------

enum class JobState(val wireValue: String) {
    STARTING("starting"),
    RUNNING("running"),
    EXITED("exited"),
    FAILED("failed"),
    LOST("lost");

    companion object {
        fun fromWire(value: String?): JobState =
            entries.firstOrNull { it.wireValue == value } ?: RUNNING
    }
}

enum class JobOutputSource(val wireValue: String) {
    STDOUT("stdout"),
    STDERR("stderr"),
    OUTPUT("output"),
    STDIN_ERROR("stdin_error");

    companion object {
        fun fromWire(value: String?): JobOutputSource =
            entries.firstOrNull { it.wireValue == value } ?: OUTPUT
    }
}

data class JobInfo(
    val id: String,
    val runtimeBootId: String = "",
    val command: List<String> = emptyList(),
    val state: JobState = JobState.RUNNING,
    val tty: Boolean = false,
    val stdinClosed: Boolean = false,
    val pid: Int? = null,
    val createdAt: Long = 0L,
    val startedAt: Long? = null,
    val finishedAt: Long? = null,
    val exitCode: Int? = null,
    val timedOut: Boolean = false,
    val error: String? = null,
) {
    companion object {
        fun fromJson(obj: JsonObject): JobInfo = JobInfo(
            id = obj.requireString("id"),
            runtimeBootId = obj.string("runtimeBootId") ?: "",
            command = obj.stringList("command"),
            state = JobState.fromWire(obj.string("state")),
            tty = obj.bool("tty") ?: false,
            stdinClosed = obj.bool("stdinClosed") ?: false,
            pid = obj.int("pid"),
            createdAt = obj.long("createdAt") ?: 0L,
            startedAt = obj.long("startedAt"),
            finishedAt = obj.long("finishedAt"),
            exitCode = obj.int("exitCode"),
            timedOut = obj.bool("timedOut") ?: false,
            error = obj.string("error"),
        )
    }
}

data class JobPage(
    val items: List<JobInfo>,
    val nextCursor: String? = null,
)

data class JobExit(
    val code: Int,
    val success: Boolean = code == 0,
    val timedOut: Boolean = false,
) {
    companion object {
        fun fromJson(obj: JsonObject): JobExit = JobExit(
            code = obj.int("code") ?: -1,
            success = obj.bool("success") ?: ((obj.int("code") ?: -1) == 0),
            timedOut = obj.bool("timedOut") ?: false,
        )
    }
}

data class JobLogEntry(
    val timestamp: Long,
    val source: JobOutputSource,
    val data: ByteArray,
    val cursor: String,
) {
    fun text(): String = String(data, StandardCharsets.UTF_8)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is JobLogEntry) return false
        return timestamp == other.timestamp &&
            source == other.source &&
            data.contentEquals(other.data) &&
            cursor == other.cursor
    }

    override fun hashCode(): Int {
        var result = timestamp.hashCode()
        result = 31 * result + source.hashCode()
        result = 31 * result + data.contentHashCode()
        result = 31 * result + cursor.hashCode()
        return result
    }

    companion object {
        fun fromJson(obj: JsonObject): JobLogEntry = JobLogEntry(
            timestamp = obj.long("timestamp") ?: 0L,
            source = JobOutputSource.fromWire(obj.string("source")),
            data = obj.string("dataBase64")?.let { Base64Codec.decode(it) } ?: ByteArray(0),
            cursor = obj.string("cursor") ?: "0",
        )
    }
}

data class JobLogOptions(
    val tail: Int? = null,
    val since: Long? = null,
    val until: Long? = null,
    val sources: List<JobOutputSource>? = null,
    val fromCursor: String? = null,
)

class JobListBuilder {
    var includeAll: Boolean = false
        private set
    var pageSize: Int = 50
        private set
    var afterCursor: String? = null
        private set

    fun all(value: Boolean = true): JobListBuilder = apply { includeAll = value }
    fun limit(value: Int): JobListBuilder = apply { pageSize = value }
    fun cursor(value: String): JobListBuilder = apply { afterCursor = value }
}

class JobAttachOptionsBuilder {
    var observer: Boolean = false
        private set
    var recentBytes: Int? = null
        private set
    var afterCursor: String? = null
        private set

    fun readOnly(value: Boolean = true): JobAttachOptionsBuilder = apply { observer = value }
    fun replayRecent(maxBytes: Int): JobAttachOptionsBuilder = apply {
        recentBytes = maxBytes
        afterCursor = null
    }
    fun replayAfter(cursor: String): JobAttachOptionsBuilder = apply {
        afterCursor = cursor
        recentBytes = null
    }
}

class Job internal constructor(
    val id: String,
    private val engine: SandboxEngine,
    internal val handleLease: SandboxHandleLease? = null,
) {
    suspend fun inspect(): JobInfo {
        val lease = handleLease
        return if (lease != null && engine is HandleAwareSandboxEngine) {
            engine.inspectJob(lease.id, id)
        } else {
            engine.inspectJob(id)
        }
    }

    suspend fun wait(): JobExit {
        val lease = handleLease
        return if (lease != null && engine is HandleAwareSandboxEngine) {
            engine.waitJob(lease.id, id)
        } else {
            engine.waitJob(id)
        }
    }

    suspend fun signal(signal: Int) {
        val lease = handleLease
        if (lease != null && engine is HandleAwareSandboxEngine) {
            engine.signalJob(lease.id, id, signal)
        } else {
            engine.signalJob(id, signal)
        }
    }

    suspend fun kill() {
        val lease = handleLease
        if (lease != null && engine is HandleAwareSandboxEngine) {
            engine.killJob(lease.id, id)
        } else {
            engine.killJob(id)
        }
    }

    suspend fun logs(options: JobLogOptions = JobLogOptions()): List<JobLogEntry> {
        val lease = handleLease
        return if (lease != null && engine is HandleAwareSandboxEngine) {
            engine.jobLogs(lease.id, id, options)
        } else {
            engine.jobLogs(id, options)
        }
    }
}

// ---------------------------------------------------------------------------
// Observability: Logs, Metrics, SandboxInfo, Modify, Ping, Touch
// ---------------------------------------------------------------------------

enum class LogSource(val wireValue: String) {
    CONSOLE("console"),
    STDOUT("stdout"),
    STDERR("stderr"),
    OUTPUT("output"),
    SYSTEM("system");

    companion object {
        fun fromWire(value: String?): LogSource =
            entries.firstOrNull { it.wireValue == value?.lowercase() } ?: CONSOLE
    }
}

data class LogEntry(
    val timestamp: Long,
    val source: LogSource,
    val line: String,
    val sessionId: Int? = null,
    val cursor: String? = null,
) {
    companion object {
        fun fromJson(obj: JsonObject): LogEntry = LogEntry(
            timestamp = obj.long("timestamp") ?: 0L,
            source = LogSource.fromWire(obj.string("source")),
            line = obj.string("line") ?: obj.string("text") ?: "",
            sessionId = obj.int("sessionId"),
            cursor = obj.string("cursor"),
        )
    }
}

data class LogReadOptions(
    val tail: Int? = null,
    val since: Long? = null,
    val until: Long? = null,
    val sources: List<LogSource>? = null,
)

data class LogStreamOptions(
    val sources: List<LogSource>? = null,
    val since: Long? = null,
    val fromCursor: String? = null,
    val until: Long? = null,
    val follow: Boolean = false,
)

data class SandboxMetrics(
    val cpuPercent: Double = 0.0,
    val vcpuTimeNs: Long = 0L,
    val memoryBytes: Long = 0L,
    val memoryLimitBytes: Long = 0L,
    val diskReadBytes: Long = 0L,
    val diskWriteBytes: Long = 0L,
    val netRxBytes: Long = 0L,
    val netTxBytes: Long = 0L,
    val uptimeMs: Long = 0L,
    val timestampMs: Long = 0L,
) {
    companion object {
        fun fromJson(obj: JsonObject): SandboxMetrics = SandboxMetrics(
            cpuPercent = obj.double("cpuPercent") ?: 0.0,
            vcpuTimeNs = obj.long("vcpuTimeNs") ?: 0L,
            memoryBytes = obj.long("memoryBytes") ?: 0L,
            memoryLimitBytes = obj.long("memoryLimitBytes") ?: 0L,
            diskReadBytes = obj.long("diskReadBytes") ?: 0L,
            diskWriteBytes = obj.long("diskWriteBytes") ?: 0L,
            netRxBytes = obj.long("netRxBytes") ?: 0L,
            netTxBytes = obj.long("netTxBytes") ?: 0L,
            uptimeMs = obj.long("uptimeMs") ?: 0L,
            timestampMs = obj.long("timestampMs") ?: 0L,
        )
    }
}

enum class SandboxStatus(val wireValue: String) {
    CREATED("created"),
    STARTING("starting"),
    RUNNING("running"),
    DRAINING("draining"),
    PAUSED("paused"),
    STOPPED("stopped"),
    CRASHED("crashed");

    companion object {
        fun fromWire(value: String?): SandboxStatus =
            entries.firstOrNull { it.wireValue == value } ?: STOPPED
    }
}

data class SandboxInfo(
    val id: String,
    val name: String,
    val status: SandboxStatus,
    val runtime: String = "wasm",
    val inWorker: Boolean = false,
    val cpus: Int = 1,
    val memoryMib: Int = 256,
    val hostname: String = name,
    val labels: Map<String, String> = emptyMap(),
    val createdAtIso: String? = null,
) {
    companion object {
        fun fromJson(obj: JsonObject): SandboxInfo = SandboxInfo(
            id = obj.string("id") ?: obj.requireString("name"),
            name = obj.requireString("name"),
            status = SandboxStatus.fromWire(obj.string("status")),
            runtime = obj.string("runtime") ?: "wasm",
            inWorker = obj.bool("inWorker") ?: false,
            cpus = obj.int("cpus") ?: 1,
            memoryMib = obj.int("memoryMib") ?: 256,
            hostname = obj.string("hostname") ?: obj.requireString("name"),
            labels = obj.stringMap("labels"),
            createdAtIso = obj.string("createdAt"),
        )
    }
}

data class SandboxPage(
    val items: List<SandboxInfo>,
    val nextCursor: String? = null,
)

data class ModifyOptions(
    val cpus: Int? = null,
    val memory: Mebibytes? = null,
) {
    constructor(cpus: Int?, memoryMib: Int) : this(
        cpus = cpus,
        memory = Mebibytes(memoryMib),
    )

    companion object {
        fun of(cpus: Int? = null, memoryMib: Int? = null): ModifyOptions =
            ModifyOptions(cpus = cpus, memory = memoryMib?.let { Mebibytes(it) })
    }
}

data class SandboxModificationPlan(
    val cpus: Int? = null,
    val memoryMib: Int? = null,
) {
    companion object {
        fun fromJson(obj: JsonObject): SandboxModificationPlan {
            val resizeStatus = obj.obj("resizeStatus")
            return SandboxModificationPlan(
                cpus = obj.int("cpus") ?: resizeStatus?.int("cpus"),
                memoryMib = obj.int("memoryMib") ?: resizeStatus?.int("memoryMib"),
            )
        }
    }
}

data class SandboxPingResult(
    val name: String,
    val latencyMs: Long,
) {
    companion object {
        fun fromJson(obj: JsonObject): SandboxPingResult = SandboxPingResult(
            name = obj.requireString("name"),
            latencyMs = obj.long("latencyMs") ?: 0L,
        )
    }
}

data class SandboxTouchResult(
    val name: String,
    val activitySeq: Long,
) {
    companion object {
        fun fromJson(obj: JsonObject): SandboxTouchResult = SandboxTouchResult(
            name = obj.requireString("name"),
            activitySeq = obj.long("activitySeq") ?: 0L,
        )
    }
}

data class HostCapabilities(
    val protocol: String,
    val isBrowser: Boolean = true,
    val crossOriginIsolated: Boolean = false,
    val sharedArrayBuffer: Boolean = false,
    val webWorker: Boolean = false,
    val opfs: Boolean = false,
    val recommendedCpus: Int = 1,
    val recommendedWorker: Boolean = false,
) {
    companion object {
        fun fromJson(obj: JsonObject): HostCapabilities = HostCapabilities(
            protocol = obj.string("protocol") ?: "msb.v1",
            isBrowser = obj.bool("isBrowser") ?: true,
            crossOriginIsolated = obj.bool("crossOriginIsolated") ?: false,
            sharedArrayBuffer = obj.bool("sharedArrayBuffer") ?: false,
            webWorker = obj.bool("webWorker") ?: false,
            opfs = obj.bool("opfs") ?: false,
            recommendedCpus = obj.int("recommendedCpus") ?: 1,
            recommendedWorker = obj.bool("recommendedWorker") ?: false,
        )
    }
}
