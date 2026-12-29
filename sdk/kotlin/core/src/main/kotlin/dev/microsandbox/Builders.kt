package dev.microsandbox

import java.nio.charset.StandardCharsets

// ---------------------------------------------------------------------------
// Enums & shared value types
// ---------------------------------------------------------------------------

enum class RootDiskKind(val wireValue: String) {
    MANAGED("managed"),
    TMPFS("tmpfs"),
    FLAT("flat"),
    DISK("disk");

    companion object {
        fun fromWire(value: String): RootDiskKind =
            entries.firstOrNull { it.wireValue == value }
                ?: throw InvalidConfigException("invalid rootDisk kind: $value")
    }
}

enum class DiskFormat(val wireValue: String) {
    RAW("raw"),
    QCOW2("qcow2");

    companion object {
        fun fromWire(value: String): DiskFormat =
            entries.firstOrNull { it.wireValue == value }
                ?: throw InvalidConfigException("invalid disk format: $value")
    }
}

enum class CloneStrategy(val wireValue: String) {
    AUTO("auto"),
    COPY("copy"),
    REFLINK("reflink");

    companion object {
        fun fromWire(value: String): CloneStrategy =
            entries.firstOrNull { it.wireValue == value }
                ?: throw InvalidConfigException("invalid clone strategy: $value")
    }
}

enum class ImageKind(val wireValue: String) {
    OCI("oci"),
    DISK("disk"),
    BIND("bind");

    companion object {
        fun fromWire(value: String): ImageKind =
            entries.firstOrNull { it.wireValue == value }
                ?: throw InvalidConfigException("invalid image kind: $value")
    }
}

enum class MountKind(val wireValue: String) {
    BIND("bind"),
    NAMED("named"),
    OWNED("owned"),
    TMPFS("tmpfs"),
    DISK("disk");
}

enum class NamedVolumeMode(val wireValue: String) {
    EXISTING("existing"),
    CREATE("create"),
    ENSURE_EXISTS("ensure-exists");

    companion object {
        fun fromWire(value: String): NamedVolumeMode =
            entries.firstOrNull { it.wireValue == value }
                ?: throw InvalidConfigException("invalid named volume mode: $value")
    }
}

enum class PatchKind(val wireValue: String) {
    TEXT("text"),
    FILE("file"),
    COPY_FILE("copyFile"),
    COPY_DIR("copyDir"),
    SYMLINK("symlink"),
    MKDIR("mkdir"),
    REMOVE("remove"),
    APPEND("append");
}

enum class PolicyAction(val wireValue: String) {
    ALLOW("allow"),
    DENY("deny");

    companion object {
        fun fromWire(value: String): PolicyAction =
            entries.firstOrNull { it.wireValue == value }
                ?: throw NetworkBuilderException("invalid policy action: $value")
    }
}

enum class RuleDirection(val wireValue: String) {
    EGRESS("egress"),
    INGRESS("ingress"),
    ANY("any");

    companion object {
        fun fromWire(value: String): RuleDirection =
            entries.firstOrNull { it.wireValue == value }
                ?: throw NetworkBuilderException("invalid rule direction: $value")
    }
}

enum class ViolationAction(val wireValue: String) {
    BLOCK("block"),
    BLOCK_AND_LOG("block-and-log"),
    BLOCK_AND_TERMINATE("block-and-terminate");

    companion object {
        fun fromWire(value: String): ViolationAction =
            entries.firstOrNull { it.wireValue == value }
                ?: throw NetworkBuilderException("invalid violation action: $value")
    }
}

enum class DenyResponseFormat(val wireValue: String) {
    TEXT("text"),
    JSON("json");

    companion object {
        fun fromWire(value: String): DenyResponseFormat =
            entries.firstOrNull { it.wireValue == value }
                ?: throw NetworkBuilderException("invalid deny response format: $value")
    }
}

enum class SandboxRuntimeName(val wireValue: String) {
    VM("vm"),
    WASM("wasm"),
    AUTO("auto");

    companion object {
        fun fromWire(value: String): SandboxRuntimeName =
            when (value) {
                "vm" -> VM
                "wasm" -> WASM
                "auto" -> AUTO
                else -> throw InvalidConfigException("invalid runtime: $value")
            }
    }
}

enum class SecurityProfile(val wireValue: String) {
    DEFAULT("default"),
    RESTRICTED("restricted");

    companion object {
        fun fromWire(value: String): SecurityProfile =
            entries.firstOrNull { it.wireValue == value }
                ?: throw InvalidConfigException("invalid security profile: $value")
    }
}

enum class LogLevel(val wireValue: String) {
    TRACE("trace"),
    DEBUG("debug"),
    INFO("info"),
    WARN("warn"),
    ERROR("error");

    companion object {
        fun fromWire(value: String): LogLevel =
            entries.firstOrNull { it.wireValue == value }
                ?: throw InvalidConfigException("invalid log level: $value")
    }
}

enum class PullPolicy(val wireValue: String) {
    IF_MISSING("if-missing"),
    ALWAYS("always"),
    NEVER("never");

    companion object {
        fun fromWire(value: String): PullPolicy =
            entries.firstOrNull { it.wireValue == value }
                ?: throw InvalidConfigException("invalid pull policy: $value")
    }
}

/** POSIX resource limit applied to a sandbox or exec process. */
data class ExecRlimit(
    val resource: String,
    val soft: Long,
    val hard: Long,
) {
    fun toJson(): JsonObject = jsonObject {
        put("resource", resource)
        put("soft", soft)
        put("hard", hard)
    }

    companion object {
        fun fromJson(obj: JsonObject): ExecRlimit = ExecRlimit(
            resource = obj.requireString("resource"),
            soft = obj.long("soft") ?: 0L,
            hard = obj.long("hard") ?: 0L,
        )
    }
}

// ---------------------------------------------------------------------------
// Image & RootDisk builders
// ---------------------------------------------------------------------------

data class BuiltRootDiskConfig(
    val kind: RootDiskKind = RootDiskKind.TMPFS,
    val sizeMib: Int? = null,
    val path: String? = null,
    val format: DiskFormat? = null,
    val fstype: String? = null,
    val cloneStrategy: CloneStrategy? = null,
) {
    fun toJson(): JsonObject = jsonObject {
        put("kind", kind.wireValue)
        putIfNotNull("sizeMib", sizeMib)
        putIfNotNull("path", path)
        putIfNotNull("format", format?.wireValue)
        putIfNotNull("fstype", fstype)
        putIfNotNull("cloneStrategy", cloneStrategy?.wireValue)
    }
}

class RootDiskBuilder {
    private var _kind: RootDiskKind = RootDiskKind.TMPFS
    private var _sizeMib: Int? = null
    private var _path: String? = null
    private var _format: DiskFormat? = null
    private var _fstype: String? = null
    private var _cloneStrategy: CloneStrategy? = null

    fun size(mib: Int): RootDiskBuilder = apply { _sizeMib = mib }
    fun size(size: Mebibytes): RootDiskBuilder = apply { _sizeMib = size.value }
    fun tmpfs(): RootDiskBuilder = apply { _kind = RootDiskKind.TMPFS }
    fun flat(): RootDiskBuilder = apply { _kind = RootDiskKind.FLAT }
    fun disk(path: String): RootDiskBuilder = apply {
        _kind = RootDiskKind.DISK
        _path = path
    }
    fun format(format: DiskFormat): RootDiskBuilder = apply { _format = format }
    fun format(format: String): RootDiskBuilder = format(DiskFormat.fromWire(format))
    fun fstype(fstype: String): RootDiskBuilder = apply { _fstype = fstype }
    fun cloneStrategy(strategy: CloneStrategy): RootDiskBuilder = apply { _cloneStrategy = strategy }
    fun cloneStrategy(strategy: String): RootDiskBuilder = cloneStrategy(CloneStrategy.fromWire(strategy))

    fun build(): BuiltRootDiskConfig = BuiltRootDiskConfig(
        kind = _kind,
        sizeMib = _sizeMib,
        path = _path,
        format = _format,
        fstype = _fstype,
        cloneStrategy = _cloneStrategy,
    )
}

data class BuiltImageConfig(
    val kind: ImageKind = ImageKind.OCI,
    val reference: String? = null,
    val path: String? = null,
    val fstype: String? = null,
    val rootDisk: BuiltRootDiskConfig? = null,
) {
    fun toJson(): JsonObject = jsonObject {
        put("kind", kind.wireValue)
        putIfNotNull("reference", reference)
        putIfNotNull("path", path)
        putIfNotNull("fstype", fstype)
        putIfNotNull("rootDisk", rootDisk?.toJson())
    }
}

class ImageBuilder {
    private var _kind: ImageKind = ImageKind.OCI
    private var _reference: String? = null
    private var _path: String? = null
    private var _fstype: String? = null
    private var _rootDisk: BuiltRootDiskConfig? = null

    fun oci(reference: String): ImageBuilder = apply {
        _kind = ImageKind.OCI
        _reference = reference
    }

    fun rootDisk(sizeMiB: Int): ImageBuilder = apply {
        _rootDisk = RootDiskBuilder().tmpfs().size(sizeMiB).build()
    }

    fun rootDisk(size: Mebibytes): ImageBuilder = rootDisk(size.value)

    fun rootDisk(configure: RootDiskBuilder.() -> Unit): ImageBuilder = apply {
        _rootDisk = RootDiskBuilder().apply(configure).build()
    }

    fun upperSize(sizeMiB: Int): ImageBuilder = rootDisk(sizeMiB)
    fun upperSize(size: Mebibytes): ImageBuilder = rootDisk(size.value)

    fun disk(path: String): ImageBuilder = apply {
        _kind = ImageKind.DISK
        _path = path
    }

    fun bind(host: String): ImageBuilder = apply {
        _kind = ImageKind.BIND
        _path = host
    }

    fun fstype(fstype: String): ImageBuilder = apply { _fstype = fstype }

    fun build(): BuiltImageConfig = BuiltImageConfig(
        kind = _kind,
        reference = _reference,
        path = _path,
        fstype = _fstype,
        rootDisk = _rootDisk,
    )
}

// ---------------------------------------------------------------------------
// InitOptionsBuilder
// ---------------------------------------------------------------------------

data class BuiltInitConfig(
    val cmd: String,
    val args: List<String> = emptyList(),
    val env: Map<String, String> = emptyMap(),
) {
    fun toJson(): JsonObject = jsonObject {
        put("cmd", cmd)
        putStringList("args", args)
        putStringMap("env", env)
    }
}

class InitOptionsBuilder {
    private val _args = mutableListOf<String>()
    private val _env = linkedMapOf<String, String>()

    fun arg(arg: String): InitOptionsBuilder = apply { _args.add(arg) }
    fun args(args: List<String>): InitOptionsBuilder = apply { _args.addAll(args) }
    fun args(vararg args: String): InitOptionsBuilder = apply { _args.addAll(args) }
    fun env(key: String, value: String): InitOptionsBuilder = apply { _env[key] = value }
    fun envs(vars: Map<String, String>): InitOptionsBuilder = apply { _env.putAll(vars) }

    fun build(cmd: String): BuiltInitConfig = BuiltInitConfig(
        cmd = cmd,
        args = _args.toList(),
        env = LinkedHashMap(_env),
    )
}

// ---------------------------------------------------------------------------
// MountBuilder
// ---------------------------------------------------------------------------

data class OwnedVolumeOptions(
    val kind: VolumeKind = VolumeKind.DIR,
    val sizeMib: Int? = null,
    val quotaMib: Int? = null,
)

data class VolumeMount(
    val kind: MountKind,
    val guest: String,
    val readonly: Boolean = false,
    val noexec: Boolean = false,
    val nosuid: Boolean = false,
    val nodev: Boolean = false,
    val host: String? = null,
    val name: String? = null,
    val namedMode: NamedVolumeMode? = null,
    val namedKind: VolumeKind? = null,
    val ownedKind: VolumeKind? = null,
    val sizeMib: Int? = null,
    val quotaMib: Int? = null,
    val format: String? = null,
    val fstype: String? = null,
    val statVirtualization: String? = null,
    val hostPermissions: String? = null,
    val overrideUid: Int? = null,
    val overrideGid: Int? = null,
    val captured: Boolean = false,
) {
    fun toJson(): JsonObject = jsonObject {
        put("kind", kind.wireValue)
        put("guest", guest)
        put("readonly", readonly)
        put("noexec", noexec)
        put("nosuid", nosuid)
        put("nodev", nodev)
        putIfNotNull("host", host)
        putIfNotNull("name", name)
        putIfNotNull("namedMode", namedMode?.wireValue)
        putIfNotNull("namedKind", namedKind?.wireValue)
        putIfNotNull("ownedKind", ownedKind?.wireValue)
        putIfNotNull("sizeMib", sizeMib)
        putIfNotNull("quotaMib", quotaMib)
        putIfNotNull("format", format)
        putIfNotNull("fstype", fstype)
        putIfNotNull("statVirtualization", statVirtualization)
        putIfNotNull("hostPermissions", hostPermissions)
        putIfNotNull("overrideUid", overrideUid)
        putIfNotNull("overrideGid", overrideGid)
        if (captured) put("captured", true)
    }
}

class MountBuilder(private val guestPath: String) {
    private var _kind: MountKind = MountKind.TMPFS
    private var _readonly: Boolean = false
    private var _noexec: Boolean = false
    private var _nosuid: Boolean = false
    private var _nodev: Boolean = false
    private var _host: String? = null
    private var _name: String? = null
    private var _namedMode: NamedVolumeMode? = null
    private var _namedKind: VolumeKind? = null
    private var _ownedKind: VolumeKind? = null
    private var _sizeMib: Int? = null
    private var _quotaMib: Int? = null
    private var _format: String? = null
    private var _fstype: String? = null
    private var _statVirtualization: String? = null
    private var _hostPermissions: String? = null
    private var _overrideUid: Int? = null
    private var _overrideGid: Int? = null
    private var _captured: Boolean = false

    fun captured(): MountBuilder = apply { _captured = true }

    fun bind(host: String): MountBuilder = apply {
        _kind = MountKind.BIND
        _host = host
    }

    fun named(name: String): MountBuilder = apply {
        _kind = MountKind.NAMED
        _name = name
        _namedMode = NamedVolumeMode.ENSURE_EXISTS
    }

    fun owned(options: OwnedVolumeOptions): MountBuilder = apply {
        _kind = MountKind.OWNED
        _ownedKind = options.kind
        _sizeMib = options.sizeMib
        _quotaMib = options.quotaMib
    }

    fun owned(kind: VolumeKind = VolumeKind.DIR, sizeMib: Int? = null, quotaMib: Int? = null): MountBuilder =
        owned(OwnedVolumeOptions(kind = kind, sizeMib = sizeMib, quotaMib = quotaMib))

    fun namedWith(
        name: String,
        mode: NamedVolumeMode = NamedVolumeMode.ENSURE_EXISTS,
        kind: VolumeKind = VolumeKind.DIR,
        sizeMib: Int? = null,
        quotaMib: Int? = null,
    ): MountBuilder = apply {
        _kind = MountKind.NAMED
        _name = name
        _namedMode = mode
        _namedKind = kind
        _sizeMib = sizeMib
        _quotaMib = quotaMib
    }

    fun namedWith(
        name: String,
        mode: String,
        kind: String = "dir",
        sizeMib: Int? = null,
        quotaMib: Int? = null,
    ): MountBuilder = namedWith(
        name = name,
        mode = NamedVolumeMode.fromWire(mode),
        kind = if (kind == "disk") VolumeKind.DISK else VolumeKind.DIR,
        sizeMib = sizeMib,
        quotaMib = quotaMib,
    )

    fun tmpfs(): MountBuilder = apply { _kind = MountKind.TMPFS }

    fun disk(host: String): MountBuilder = apply {
        _kind = MountKind.DISK
        _host = host
    }

    fun format(format: String): MountBuilder = apply { _format = format }
    fun fstype(fstype: String): MountBuilder = apply { _fstype = fstype }
    fun readonly(): MountBuilder = apply { _readonly = true }
    fun noexec(): MountBuilder = apply { _noexec = true }
    fun nosuid(): MountBuilder = apply { _nosuid = true }
    fun nodev(): MountBuilder = apply { _nodev = true }
    fun size(mib: Int): MountBuilder = apply { _sizeMib = mib }
    fun size(size: Mebibytes): MountBuilder = apply { _sizeMib = size.value }
    fun quota(mib: Int): MountBuilder = apply { _quotaMib = mib }
    fun quota(size: Mebibytes): MountBuilder = apply { _quotaMib = size.value }
    fun statVirtualization(policy: String): MountBuilder = apply { _statVirtualization = policy }
    fun hostPermissions(policy: String): MountBuilder = apply { _hostPermissions = policy }
    fun owner(uid: Int, gid: Int): MountBuilder = apply {
        _overrideUid = uid
        _overrideGid = gid
    }

    fun build(): VolumeMount = VolumeMount(
        kind = _kind,
        guest = guestPath,
        readonly = _readonly,
        noexec = _noexec,
        nosuid = _nosuid,
        nodev = _nodev,
        host = _host,
        name = _name,
        namedMode = _namedMode,
        namedKind = _namedKind,
        ownedKind = _ownedKind,
        sizeMib = _sizeMib,
        quotaMib = _quotaMib,
        format = _format,
        fstype = _fstype,
        statVirtualization = _statVirtualization,
        hostPermissions = _hostPermissions,
        overrideUid = _overrideUid,
        overrideGid = _overrideGid,
        captured = _captured,
    )
}

// ---------------------------------------------------------------------------
// PatchBuilder
// ---------------------------------------------------------------------------

data class BuiltPatch(
    val kind: PatchKind,
    val path: String? = null,
    val src: String? = null,
    val dst: String? = null,
    val target: String? = null,
    val link: String? = null,
    val content: String? = null,
    val contentBase64: String? = null,
    val mode: Int? = null,
    val replace: Boolean? = null,
) {
    fun toJson(): JsonObject = jsonObject {
        put("kind", kind.wireValue)
        putIfNotNull("path", path)
        putIfNotNull("src", src)
        putIfNotNull("dst", dst)
        putIfNotNull("target", target)
        putIfNotNull("link", link)
        putIfNotNull("content", content)
        putIfNotNull("contentBase64", contentBase64)
        putIfNotNull("mode", mode)
        putIfNotNull("replace", replace)
    }
}

class PatchBuilder {
    private val patches = mutableListOf<BuiltPatch>()

    fun text(path: String, content: String, mode: Int? = null, replace: Boolean? = null): PatchBuilder = apply {
        patches.add(BuiltPatch(kind = PatchKind.TEXT, path = path, content = content, mode = mode, replace = replace))
    }

    fun file(path: String, content: ByteArray, mode: Int? = null, replace: Boolean? = null): PatchBuilder = apply {
        patches.add(
            BuiltPatch(
                kind = PatchKind.FILE,
                path = path,
                contentBase64 = Base64Codec.encode(content),
                mode = mode,
                replace = replace,
            ),
        )
    }

    fun copyFile(src: String, dst: String, mode: Int? = null, replace: Boolean? = null): PatchBuilder = apply {
        patches.add(BuiltPatch(kind = PatchKind.COPY_FILE, src = src, dst = dst, mode = mode, replace = replace))
    }

    fun copyDir(src: String, dst: String, replace: Boolean? = null): PatchBuilder = apply {
        patches.add(BuiltPatch(kind = PatchKind.COPY_DIR, src = src, dst = dst, replace = replace))
    }

    fun symlink(target: String, link: String, replace: Boolean? = null): PatchBuilder = apply {
        patches.add(BuiltPatch(kind = PatchKind.SYMLINK, target = target, link = link, replace = replace))
    }

    fun mkdir(path: String, mode: Int? = null): PatchBuilder = apply {
        patches.add(BuiltPatch(kind = PatchKind.MKDIR, path = path, mode = mode))
    }

    fun remove(path: String): PatchBuilder = apply {
        patches.add(BuiltPatch(kind = PatchKind.REMOVE, path = path))
    }

    fun append(path: String, content: String): PatchBuilder = apply {
        patches.add(BuiltPatch(kind = PatchKind.APPEND, path = path, content = content))
    }

    fun build(): List<BuiltPatch> = patches.toList()
}

// ---------------------------------------------------------------------------
// RegistryConfigBuilder
// ---------------------------------------------------------------------------

sealed interface RegistryAuth {
    fun toJson(): JsonObject

    data class Basic(val username: String, val password: String) : RegistryAuth {
        override fun toJson(): JsonObject = jsonObject {
            put("kind", "basic")
            put("username", username)
            put("password", password)
        }
    }

    data class Bearer(val token: String) : RegistryAuth {
        override fun toJson(): JsonObject = jsonObject {
            put("kind", "bearer")
            put("token", token)
        }
    }
}

data class BuiltRegistryConfig(
    val auth: RegistryAuth? = null,
    val insecure: Boolean = false,
    val caCertsPem: List<String> = emptyList(),
    val caCertsPath: String? = null,
) {
    fun toJson(): JsonObject = jsonObject {
        putIfNotNull("auth", auth?.toJson())
        put("insecure", insecure)
        putStringList("caCertsPem", caCertsPem)
        putIfNotNull("caCertsPath", caCertsPath)
    }
}

class RegistryConfigBuilder {
    private var _auth: RegistryAuth? = null
    private var _insecure: Boolean = false
    private val _caCerts = mutableListOf<String>()
    private var _caCertsPath: String? = null

    fun auth(auth: RegistryAuth): RegistryConfigBuilder = apply { _auth = auth }
    fun basicAuth(username: String, password: String): RegistryConfigBuilder = auth(RegistryAuth.Basic(username, password))
    fun bearerAuth(token: String): RegistryConfigBuilder = auth(RegistryAuth.Bearer(token))
    fun insecure(): RegistryConfigBuilder = apply { _insecure = true }
    fun caCerts(pem: String): RegistryConfigBuilder = apply { _caCerts.add(pem) }
    fun caCerts(pem: ByteArray): RegistryConfigBuilder = apply { _caCerts.add(String(pem, StandardCharsets.UTF_8)) }
    fun caCertsPath(path: String): RegistryConfigBuilder = apply { _caCertsPath = path }

    fun build(): BuiltRegistryConfig = BuiltRegistryConfig(
        auth = _auth,
        insecure = _insecure,
        caCertsPem = _caCerts.toList(),
        caCertsPath = _caCertsPath,
    )
}

// ---------------------------------------------------------------------------
// NetworkPolicy, RuleBuilder, RuleDestinationBuilder
// ---------------------------------------------------------------------------

data class PortRange(val start: Int, val end: Int) {
    fun toJson(): JsonObject = jsonObject {
        put("start", start)
        put("end", end)
    }
}

data class BuiltNetworkPolicyDestination(
    val kind: String,
    val ip: String? = null,
    val cidr: String? = null,
    val domain: String? = null,
    val suffix: String? = null,
    val group: String? = null,
) {
    fun toJson(): JsonObject = jsonObject {
        put("kind", kind)
        putIfNotNull("ip", ip)
        putIfNotNull("cidr", cidr)
        putIfNotNull("domain", domain)
        putIfNotNull("suffix", suffix)
        putIfNotNull("group", group)
    }

    companion object {
        fun fromJson(obj: JsonObject): BuiltNetworkPolicyDestination = BuiltNetworkPolicyDestination(
            kind = obj.requireString("kind"),
            ip = obj.string("ip"),
            cidr = obj.string("cidr"),
            domain = obj.string("domain"),
            suffix = obj.string("suffix"),
            group = obj.string("group"),
        )
    }
}

data class BuiltNetworkPolicyRule(
    val direction: RuleDirection,
    val destination: BuiltNetworkPolicyDestination,
    val protocols: List<String>,
    val ports: List<PortRange>,
    val action: PolicyAction,
) {
    fun toJson(): JsonObject = jsonObject {
        put("direction", direction.wireValue)
        put("destination", destination.toJson())
        putStringList("protocols", protocols)
        put("ports", JsonArray(ports.map { it.toJson() }))
        put("action", action.wireValue)
    }

    companion object {
        fun fromJson(obj: JsonObject): BuiltNetworkPolicyRule {
            val destObj = obj.obj("destination")
                ?: throw NetworkBuilderException("network policy rule missing destination")
            val portsArr = obj.array("ports")?.elements.orEmpty().mapNotNull { el ->
                val po = el as? JsonObject ?: return@mapNotNull null
                PortRange(po.int("start") ?: 0, po.int("end") ?: 0)
            }
            return BuiltNetworkPolicyRule(
                direction = RuleDirection.fromWire(obj.requireString("direction")),
                destination = BuiltNetworkPolicyDestination.fromJson(destObj),
                protocols = obj.stringList("protocols"),
                ports = portsArr,
                action = PolicyAction.fromWire(obj.requireString("action")),
            )
        }
    }
}

data class BuiltNetworkPolicy(
    val defaultEgress: PolicyAction,
    val defaultIngress: PolicyAction,
    val rules: List<BuiltNetworkPolicyRule>,
) {
    fun toJson(): JsonObject = jsonObject {
        put("defaultEgress", defaultEgress.wireValue)
        put("defaultIngress", defaultIngress.wireValue)
        put("rules", JsonArray(rules.map { it.toJson() }))
    }

    companion object {
        fun fromJson(obj: JsonObject): BuiltNetworkPolicy {
            val rules = obj.array("rules")?.elements.orEmpty().map { el ->
                val ro = el as? JsonObject
                    ?: throw NetworkBuilderException("invalid rule entry in network policy JSON")
                BuiltNetworkPolicyRule.fromJson(ro)
            }
            return BuiltNetworkPolicy(
                defaultEgress = PolicyAction.fromWire(obj.string("defaultEgress") ?: "deny"),
                defaultIngress = PolicyAction.fromWire(obj.string("defaultIngress") ?: "allow"),
                rules = rules,
            )
        }
    }
}

class RuleDestinationBuilder {
    private var dest: BuiltNetworkPolicyDestination = BuiltNetworkPolicyDestination(kind = "any")

    fun ip(ip: String): RuleDestinationBuilder = apply {
        dest = BuiltNetworkPolicyDestination(kind = "ip", ip = ip)
    }

    fun cidr(cidr: String): RuleDestinationBuilder = apply {
        dest = BuiltNetworkPolicyDestination(kind = "cidr", cidr = cidr)
    }

    fun domain(domain: String): RuleDestinationBuilder = apply {
        dest = BuiltNetworkPolicyDestination(kind = "domain", domain = domain)
    }

    fun domainSuffix(suffix: String): RuleDestinationBuilder = apply {
        dest = BuiltNetworkPolicyDestination(kind = "domainSuffix", suffix = suffix)
    }

    fun group(group: String): RuleDestinationBuilder = apply {
        dest = BuiltNetworkPolicyDestination(kind = "group", group = group)
    }

    fun any(): RuleDestinationBuilder = apply {
        dest = BuiltNetworkPolicyDestination(kind = "any")
    }

    fun build(): BuiltNetworkPolicyDestination = dest
}

class RuleBuilder(initialDirection: RuleDirection = RuleDirection.EGRESS) {
    private var _direction: RuleDirection = initialDirection
    private val _protocols = mutableListOf<String>()
    private val _ports = mutableListOf<PortRange>()
    private val _built = mutableListOf<BuiltNetworkPolicyRule>()

    fun egress(): RuleBuilder = apply { _direction = RuleDirection.EGRESS }
    fun ingress(): RuleBuilder = apply { _direction = RuleDirection.INGRESS }
    fun any(): RuleBuilder = apply { _direction = RuleDirection.ANY }

    fun tcp(): RuleBuilder = apply { _protocols.add("tcp") }
    fun udp(): RuleBuilder = apply { _protocols.add("udp") }
    fun icmpv4(): RuleBuilder = apply { _protocols.add("icmpv4") }
    fun icmpv6(): RuleBuilder = apply { _protocols.add("icmpv6") }

    fun port(port: Int): RuleBuilder = apply { _ports.add(PortRange(port, port)) }
    fun portRange(lo: Int, hi: Int): RuleBuilder = apply { _ports.add(PortRange(lo, hi)) }
    fun ports(ports: List<Int>): RuleBuilder = apply {
        for (p in ports) _ports.add(PortRange(p, p))
    }
    fun ports(vararg ports: Int): RuleBuilder = apply {
        for (p in ports) _ports.add(PortRange(p, p))
    }

    private fun push(action: PolicyAction, destination: BuiltNetworkPolicyDestination): RuleBuilder = apply {
        _built.add(
            BuiltNetworkPolicyRule(
                direction = _direction,
                destination = destination,
                protocols = _protocols.toList(),
                ports = _ports.toList(),
                action = action,
            ),
        )
    }

    fun allowPublic(): RuleBuilder = push(PolicyAction.ALLOW, BuiltNetworkPolicyDestination(kind = "group", group = "public"))
    fun denyPublic(): RuleBuilder = push(PolicyAction.DENY, BuiltNetworkPolicyDestination(kind = "group", group = "public"))
    fun allowPrivate(): RuleBuilder = push(PolicyAction.ALLOW, BuiltNetworkPolicyDestination(kind = "group", group = "private"))
    fun denyPrivate(): RuleBuilder = push(PolicyAction.DENY, BuiltNetworkPolicyDestination(kind = "group", group = "private"))
    fun allowLoopback(): RuleBuilder = push(PolicyAction.ALLOW, BuiltNetworkPolicyDestination(kind = "group", group = "loopback"))
    fun denyLoopback(): RuleBuilder = push(PolicyAction.DENY, BuiltNetworkPolicyDestination(kind = "group", group = "loopback"))
    fun allowLinkLocal(): RuleBuilder = push(PolicyAction.ALLOW, BuiltNetworkPolicyDestination(kind = "group", group = "linkLocal"))
    fun denyLinkLocal(): RuleBuilder = push(PolicyAction.DENY, BuiltNetworkPolicyDestination(kind = "group", group = "linkLocal"))
    fun allowMeta(): RuleBuilder = push(PolicyAction.ALLOW, BuiltNetworkPolicyDestination(kind = "group", group = "meta"))
    fun denyMeta(): RuleBuilder = push(PolicyAction.DENY, BuiltNetworkPolicyDestination(kind = "group", group = "meta"))
    fun allowMulticast(): RuleBuilder = push(PolicyAction.ALLOW, BuiltNetworkPolicyDestination(kind = "group", group = "multicast"))
    fun denyMulticast(): RuleBuilder = push(PolicyAction.DENY, BuiltNetworkPolicyDestination(kind = "group", group = "multicast"))
    fun allowHost(): RuleBuilder = push(PolicyAction.ALLOW, BuiltNetworkPolicyDestination(kind = "group", group = "host"))
    fun denyHost(): RuleBuilder = push(PolicyAction.DENY, BuiltNetworkPolicyDestination(kind = "group", group = "host"))
    fun allowLocal(): RuleBuilder = push(PolicyAction.ALLOW, BuiltNetworkPolicyDestination(kind = "group", group = "local"))
    fun denyLocal(): RuleBuilder = push(PolicyAction.DENY, BuiltNetworkPolicyDestination(kind = "group", group = "local"))

    fun allowDomain(name: String): RuleBuilder =
        push(PolicyAction.ALLOW, BuiltNetworkPolicyDestination(kind = "domain", domain = name))

    fun denyDomain(name: String): RuleBuilder =
        push(PolicyAction.DENY, BuiltNetworkPolicyDestination(kind = "domain", domain = name))

    fun allowDomains(names: List<String>): RuleBuilder = apply {
        for (n in names) allowDomain(n)
    }

    fun denyDomains(names: List<String>): RuleBuilder = apply {
        for (n in names) denyDomain(n)
    }

    fun allowDomainSuffix(suffix: String): RuleBuilder =
        push(PolicyAction.ALLOW, BuiltNetworkPolicyDestination(kind = "domainSuffix", suffix = suffix))

    fun denyDomainSuffix(suffix: String): RuleBuilder =
        push(PolicyAction.DENY, BuiltNetworkPolicyDestination(kind = "domainSuffix", suffix = suffix))

    fun allowDomainSuffixes(suffixes: List<String>): RuleBuilder = apply {
        for (s in suffixes) allowDomainSuffix(s)
    }

    fun denyDomainSuffixes(suffixes: List<String>): RuleBuilder = apply {
        for (s in suffixes) denyDomainSuffix(s)
    }

    fun allow(configure: RuleDestinationBuilder.() -> Unit): RuleBuilder =
        push(PolicyAction.ALLOW, RuleDestinationBuilder().apply(configure).build())

    fun deny(configure: RuleDestinationBuilder.() -> Unit): RuleBuilder =
        push(PolicyAction.DENY, RuleDestinationBuilder().apply(configure).build())

    internal fun buildRules(): List<BuiltNetworkPolicyRule> = _built.toList()
}

class NetworkPolicyBuilder {
    private var _defaultEgress: PolicyAction = PolicyAction.DENY
    private var _defaultIngress: PolicyAction = PolicyAction.ALLOW
    private val _rules = mutableListOf<BuiltNetworkPolicyRule>()

    fun defaultAllow(): NetworkPolicyBuilder = apply {
        _defaultEgress = PolicyAction.ALLOW
        _defaultIngress = PolicyAction.ALLOW
    }

    fun defaultDeny(): NetworkPolicyBuilder = apply {
        _defaultEgress = PolicyAction.DENY
        _defaultIngress = PolicyAction.DENY
    }

    fun defaultEgress(action: PolicyAction): NetworkPolicyBuilder = apply { _defaultEgress = action }
    fun defaultIngress(action: PolicyAction): NetworkPolicyBuilder = apply { _defaultIngress = action }

    fun rule(configure: RuleBuilder.() -> Unit): NetworkPolicyBuilder = apply {
        _rules.addAll(RuleBuilder(RuleDirection.EGRESS).apply(configure).buildRules())
    }

    fun egress(configure: RuleBuilder.() -> Unit): NetworkPolicyBuilder = apply {
        _rules.addAll(RuleBuilder(RuleDirection.EGRESS).apply(configure).buildRules())
    }

    fun ingress(configure: RuleBuilder.() -> Unit): NetworkPolicyBuilder = apply {
        _rules.addAll(RuleBuilder(RuleDirection.INGRESS).apply(configure).buildRules())
    }

    fun any(configure: RuleBuilder.() -> Unit): NetworkPolicyBuilder = apply {
        _rules.addAll(RuleBuilder(RuleDirection.ANY).apply(configure).buildRules())
    }

    fun build(): BuiltNetworkPolicy = BuiltNetworkPolicy(
        defaultEgress = _defaultEgress,
        defaultIngress = _defaultIngress,
        rules = _rules.toList(),
    )
}

data class NetworkPolicy(val spec: BuiltNetworkPolicy) {
    fun toJson(): JsonObject = spec.toJson()

    companion object {
        fun builder(): NetworkPolicyBuilder = NetworkPolicyBuilder()

        fun build(configure: NetworkPolicyBuilder.() -> Unit): NetworkPolicy =
            NetworkPolicy(NetworkPolicyBuilder().apply(configure).build())

        fun allowAll(): NetworkPolicy =
            NetworkPolicy(NetworkPolicyBuilder().defaultAllow().build())

        fun none(): NetworkPolicy =
            NetworkPolicy(NetworkPolicyBuilder().defaultDeny().build())

        fun publicOnly(): NetworkPolicy = NetworkPolicy(
            NetworkPolicyBuilder()
                .defaultDeny()
                .egress {
                    denyPrivate()
                    denyLoopback()
                    denyLinkLocal()
                    denyMeta()
                    allowPublic()
                }
                .build(),
        )
    }
}

// ---------------------------------------------------------------------------
// DNS, HTTP, TLS, Secrets, Interface, RateLimiter, OutboundProxy builders
// ---------------------------------------------------------------------------

data class DnsConfig(
    val rebindProtection: Boolean = true,
    val nameservers: List<String> = emptyList(),
    val queryTimeoutMs: Long = 5000L,
) {
    fun toJson(): JsonObject = jsonObject {
        put("rebindProtection", rebindProtection)
        putStringList("nameservers", nameservers)
        put("queryTimeoutMs", queryTimeoutMs)
    }
}

class DnsBuilder {
    private var _rebindProtection: Boolean = true
    private var _nameservers: List<String> = emptyList()
    private var _queryTimeoutMs: Long = 5000L

    fun rebindProtection(enabled: Boolean): DnsBuilder = apply { _rebindProtection = enabled }
    fun nameservers(servers: List<String>): DnsBuilder = apply { _nameservers = servers.toList() }
    fun nameservers(vararg servers: String): DnsBuilder = apply { _nameservers = servers.toList() }
    fun queryTimeoutMs(ms: Long): DnsBuilder = apply { _queryTimeoutMs = ms }

    fun build(): DnsConfig = DnsConfig(
        rebindProtection = _rebindProtection,
        nameservers = _nameservers,
        queryTimeoutMs = _queryTimeoutMs,
    )
}

data class HttpConfig(
    val denyResponse: Boolean = true,
    val denyResponseFormat: DenyResponseFormat = DenyResponseFormat.TEXT,
    val networkDenyMessage: String? = null,
    val secretDenyMessage: String? = null,
) {
    fun toJson(): JsonObject = jsonObject {
        put("denyResponse", denyResponse)
        put("denyResponseFormat", denyResponseFormat.wireValue)
        putIfNotNull("networkDenyMessage", networkDenyMessage)
        putIfNotNull("secretDenyMessage", secretDenyMessage)
    }
}

class HttpBuilder {
    private var _denyResponse: Boolean = true
    private var _denyResponseFormat: DenyResponseFormat = DenyResponseFormat.TEXT
    private var _networkDenyMessage: String? = null
    private var _secretDenyMessage: String? = null

    fun denyResponse(enabled: Boolean): HttpBuilder = apply { _denyResponse = enabled }
    fun denyResponseFormat(format: DenyResponseFormat): HttpBuilder = apply { _denyResponseFormat = format }
    fun denyResponseFormat(format: String): HttpBuilder = denyResponseFormat(DenyResponseFormat.fromWire(format))
    fun denyMessage(message: String): HttpBuilder = apply { _networkDenyMessage = message }
    fun networkDenyMessage(message: String): HttpBuilder = apply { _networkDenyMessage = message }
    fun secretDenyMessage(message: String): HttpBuilder = apply { _secretDenyMessage = message }

    fun build(): HttpConfig = HttpConfig(
        denyResponse = _denyResponse,
        denyResponseFormat = _denyResponseFormat,
        networkDenyMessage = _networkDenyMessage,
        secretDenyMessage = _secretDenyMessage,
    )
}

data class ScopedUpstreamCaCert(val pattern: String, val path: String) {
    fun toJson(): JsonObject = jsonObject {
        put("pattern", pattern)
        put("path", path)
    }
}

data class ScopedVerifyUpstream(val pattern: String, val verify: Boolean) {
    fun toJson(): JsonObject = jsonObject {
        put("pattern", pattern)
        put("verify", verify)
    }
}

data class TlsConfig(
    val enabled: Boolean = true,
    val bypass: List<String> = emptyList(),
    val verifyUpstream: Boolean = true,
    val interceptedPorts: List<Int> = listOf(443),
    val blockQuic: Boolean = true,
    val upstreamCaCertPaths: List<String> = emptyList(),
    val scopedUpstreamCaCerts: List<ScopedUpstreamCaCert> = emptyList(),
    val scopedVerifyUpstream: List<ScopedVerifyUpstream> = emptyList(),
    val interceptCaCertPath: String? = null,
    val interceptCaKeyPath: String? = null,
) {
    fun toJson(): JsonObject = jsonObject {
        put("enabled", enabled)
        putStringList("bypass", bypass)
        put("verifyUpstream", verifyUpstream)
        putIntList("interceptedPorts", interceptedPorts)
        put("blockQuic", blockQuic)
        putStringList("upstreamCaCertPaths", upstreamCaCertPaths)
        put("scopedUpstreamCaCerts", JsonArray(scopedUpstreamCaCerts.map { it.toJson() }))
        put("scopedVerifyUpstream", JsonArray(scopedVerifyUpstream.map { it.toJson() }))
        if (interceptCaCertPath != null) put("interceptCaCertPath", interceptCaCertPath) else putNull("interceptCaCertPath")
        if (interceptCaKeyPath != null) put("interceptCaKeyPath", interceptCaKeyPath) else putNull("interceptCaKeyPath")
    }
}

class TlsBuilder {
    private val _bypass = mutableListOf<String>()
    private var _verifyUpstream: Boolean = true
    private var _interceptedPorts: List<Int> = listOf(443)
    private var _blockQuic: Boolean = true
    private val _upstreamCaCerts = mutableListOf<String>()
    private val _scopedCa = mutableListOf<ScopedUpstreamCaCert>()
    private val _scopedVerify = mutableListOf<ScopedVerifyUpstream>()
    private var _interceptCaCert: String? = null
    private var _interceptCaKey: String? = null

    fun bypass(pattern: String): TlsBuilder = apply { _bypass.add(pattern) }
    fun verifyUpstream(verify: Boolean): TlsBuilder = apply { _verifyUpstream = verify }
    fun verifyUpstreamFor(pattern: String, verify: Boolean): TlsBuilder = apply {
        _scopedVerify.add(ScopedVerifyUpstream(pattern, verify))
    }
    fun interceptedPorts(ports: List<Int>): TlsBuilder = apply { _interceptedPorts = ports.toList() }
    fun blockQuic(block: Boolean): TlsBuilder = apply { _blockQuic = block }
    fun upstreamCaCert(path: String): TlsBuilder = apply { _upstreamCaCerts.add(path) }
    fun upstreamCaCertFor(pattern: String, path: String): TlsBuilder = apply {
        _scopedCa.add(ScopedUpstreamCaCert(pattern, path))
    }
    fun interceptCaCert(path: String): TlsBuilder = apply { _interceptCaCert = path }
    fun interceptCaKey(path: String): TlsBuilder = apply { _interceptCaKey = path }

    fun build(): TlsConfig = TlsConfig(
        enabled = true,
        bypass = _bypass.toList(),
        verifyUpstream = _verifyUpstream,
        interceptedPorts = _interceptedPorts,
        blockQuic = _blockQuic,
        upstreamCaCertPaths = _upstreamCaCerts.toList(),
        scopedUpstreamCaCerts = _scopedCa.toList(),
        scopedVerifyUpstream = _scopedVerify.toList(),
        interceptCaCertPath = _interceptCaCert,
        interceptCaKeyPath = _interceptCaKey,
    )
}

data class SecretSubstitution(
    val headers: Boolean = true,
    val headerFields: List<String> = emptyList(),
    val query: Boolean = false,
    val body: Boolean = false,
) {
    fun toJson(): JsonObject = jsonObject {
        put("headers", headers)
        putStringList("headerFields", headerFields)
        put("query", query)
        put("body", body)
    }
}

data class SecretEntry(
    val envVar: String,
    val value: String,
    val placeholder: String,
    val allowedHosts: List<String> = emptyList(),
    val allowedHostPatterns: List<String> = emptyList(),
    val allowAnyHost: Boolean = false,
    val passthroughHosts: List<String> = emptyList(),
    val violationAction: ViolationAction? = null,
    val requireTlsIdentity: Boolean = true,
    val substitution: SecretSubstitution = SecretSubstitution(),
) {
    fun toJson(): JsonObject = jsonObject {
        put("envVar", envVar)
        put("value", value)
        put("placeholder", placeholder)
        putStringList("allowedHosts", allowedHosts)
        putStringList("allowedHostPatterns", allowedHostPatterns)
        put("allowAnyHost", allowAnyHost)
        putStringList("passthroughHosts", passthroughHosts)
        putIfNotNull("violationAction", violationAction?.wireValue)
        put("requireTlsIdentity", requireTlsIdentity)
        put("substitution", substitution.toJson())
    }
}

class SecretBuilder {
    private var _envVar: String = ""
    private var _value: String = ""
    private var _placeholder: String = ""
    private val _allowedHosts = mutableListOf<String>()
    private val _allowedPatterns = mutableListOf<String>()
    private var _allowAnyHost: Boolean = false
    private val _passthroughHosts = mutableListOf<String>()
    private var _violationAction: ViolationAction? = null
    private var _requireTlsIdentity: Boolean = true
    private var _headers: Boolean = true
    private var _headerFields: List<String> = emptyList()
    private var _query: Boolean = false
    private var _body: Boolean = false

    fun env(varName: String): SecretBuilder = apply { _envVar = varName }
    fun value(value: String): SecretBuilder = apply { _value = value }
    fun placeholder(placeholder: String): SecretBuilder = apply { _placeholder = placeholder }
    fun allow(host: String): SecretBuilder = apply {
        if ('*' in host) _allowedPatterns.add(host) else _allowedHosts.add(host)
    }
    fun allowAnyHostDangerous(iUnderstand: Boolean): SecretBuilder = apply { _allowAnyHost = iUnderstand }
    fun allowPlaceholderFor(host: String): SecretBuilder = apply { _passthroughHosts.add(host) }
    fun allowPassthroughFor(host: String): SecretBuilder = allowPlaceholderFor(host)
    fun requireTlsIdentity(enabled: Boolean): SecretBuilder = apply { _requireTlsIdentity = enabled }
    fun substituteInHeaders(enabled: Boolean): SecretBuilder = apply { _headers = enabled }
    fun substituteInHeaderFields(fields: List<String>): SecretBuilder = apply { _headerFields = fields.toList() }
    fun substituteInQuery(enabled: Boolean): SecretBuilder = apply { _query = enabled }
    fun substituteInBody(enabled: Boolean): SecretBuilder = apply { _body = enabled }
    fun violationAction(action: ViolationAction): SecretBuilder = apply { _violationAction = action }

    fun build(): SecretEntry {
        val ph = _placeholder.ifEmpty { "__MSB_SECRET_${_envVar}__" }
        return SecretEntry(
            envVar = _envVar,
            value = _value,
            placeholder = ph,
            allowedHosts = _allowedHosts.toList(),
            allowedHostPatterns = _allowedPatterns.toList(),
            allowAnyHost = _allowAnyHost,
            passthroughHosts = _passthroughHosts.toList(),
            violationAction = _violationAction,
            requireTlsIdentity = _requireTlsIdentity,
            substitution = SecretSubstitution(
                headers = _headers,
                headerFields = _headerFields,
                query = _query,
                body = _body,
            ),
        )
    }
}

data class InterfaceOverrides(
    val mac: String? = null,
    val mtu: Int? = null,
    val ipv4: String? = null,
    val ipv6: String? = null,
) {
    fun toJson(): JsonObject = jsonObject {
        putIfNotNull("mac", mac)
        putIfNotNull("mtu", mtu)
        putIfNotNull("ipv4", ipv4)
        putIfNotNull("ipv6", ipv6)
    }
}

class InterfaceOverridesBuilder {
    private var _mac: String? = null
    private var _mtu: Int? = null
    private var _ipv4: String? = null
    private var _ipv6: String? = null

    fun mac(mac: String): InterfaceOverridesBuilder = apply { _mac = mac }
    fun mtu(mtu: Int): InterfaceOverridesBuilder = apply { _mtu = mtu }
    fun ipv4(address: String): InterfaceOverridesBuilder = apply { _ipv4 = address }
    fun ipv6(address: String): InterfaceOverridesBuilder = apply { _ipv6 = address }

    fun build(): InterfaceOverrides = InterfaceOverrides(
        mac = _mac,
        mtu = _mtu,
        ipv4 = _ipv4,
        ipv6 = _ipv6,
    )
}

data class RateLimiterBucket(
    val bandwidthBytes: Long? = null,
    val bandwidthRefillMs: Long? = null,
    val bandwidthBurstBytes: Long? = null,
    val opsCount: Long? = null,
    val opsRefillMs: Long? = null,
    val opsBurst: Long? = null,
) {
    fun toJson(): JsonObject = jsonObject {
        putIfNotNull("bandwidthBytes", bandwidthBytes)
        putIfNotNull("bandwidthRefillMs", bandwidthRefillMs)
        putIfNotNull("bandwidthBurstBytes", bandwidthBurstBytes)
        putIfNotNull("opsCount", opsCount)
        putIfNotNull("opsRefillMs", opsRefillMs)
        putIfNotNull("opsBurst", opsBurst)
    }
}

class RateLimiterBuilder {
    private var _bw: Long? = null
    private var _bwRefill: Long? = null
    private var _bwBurst: Long? = null
    private var _ops: Long? = null
    private var _opsRefill: Long? = null
    private var _opsBurst: Long? = null

    fun bandwidth(sizeBytes: Long, refillTimeMs: Long): RateLimiterBuilder = apply {
        _bw = sizeBytes
        _bwRefill = refillTimeMs
    }

    fun bandwidthBurst(sizeBytes: Long): RateLimiterBuilder = apply { _bwBurst = sizeBytes }

    fun ops(count: Long, refillTimeMs: Long): RateLimiterBuilder = apply {
        _ops = count
        _opsRefill = refillTimeMs
    }

    fun opsBurst(count: Long): RateLimiterBuilder = apply { _opsBurst = count }

    fun build(): RateLimiterBucket = RateLimiterBucket(
        bandwidthBytes = _bw,
        bandwidthRefillMs = _bwRefill,
        bandwidthBurstBytes = _bwBurst,
        opsCount = _ops,
        opsRefillMs = _opsRefill,
        opsBurst = _opsBurst,
    )
}

data class NetworkRateLimiterConfig(
    val egress: RateLimiterBucket? = null,
    val ingress: RateLimiterBucket? = null,
) {
    fun toJson(): JsonObject = jsonObject {
        putIfNotNull("egress", egress?.toJson())
        putIfNotNull("ingress", ingress?.toJson())
    }
}

class NetworkRateLimiterBuilder {
    private var _egress: RateLimiterBucket? = null
    private var _ingress: RateLimiterBucket? = null

    fun egress(configure: RateLimiterBuilder.() -> Unit): NetworkRateLimiterBuilder = apply {
        _egress = RateLimiterBuilder().apply(configure).build()
    }

    fun ingress(configure: RateLimiterBuilder.() -> Unit): NetworkRateLimiterBuilder = apply {
        _ingress = RateLimiterBuilder().apply(configure).build()
    }

    fun build(): NetworkRateLimiterConfig = NetworkRateLimiterConfig(
        egress = _egress,
        ingress = _ingress,
    )
}

data class ProxyPasswordEnv(val envVar: String) {
    companion object {
        fun env(varName: String): ProxyPasswordEnv = ProxyPasswordEnv(varName)
    }
}

enum class OutboundProxyKind(val wireValue: String) {
    HTTP_CONNECT("httpConnect"),
    SOCKS4("socks4"),
    SOCKS5("socks5");
}

data class OutboundProxy(
    val kind: OutboundProxyKind,
    val address: String,
    val username: String? = null,
    val passwordEnvVar: String? = null,
    val userId: String? = null,
) {
    fun toJson(): JsonObject = jsonObject {
        put("kind", kind.wireValue)
        put("address", address)
        putIfNotNull("username", username)
        putIfNotNull("passwordEnvVar", passwordEnvVar)
        putIfNotNull("userId", userId)
    }
}

sealed interface OutboundProxySpecBuilder {
    fun build(): OutboundProxy
}

class HttpConnectProxyBuilder(private val address: String) : OutboundProxySpecBuilder {
    private var _username: String? = null
    private var _passwordEnvVar: String? = null

    fun credentials(username: String, password: ProxyPasswordEnv): HttpConnectProxyBuilder = apply {
        _username = username
        _passwordEnvVar = password.envVar
    }

    fun credentials(username: String, passwordEnvVar: String): HttpConnectProxyBuilder = apply {
        _username = username
        _passwordEnvVar = passwordEnvVar
    }

    override fun build(): OutboundProxy = OutboundProxy(
        kind = OutboundProxyKind.HTTP_CONNECT,
        address = address,
        username = _username,
        passwordEnvVar = _passwordEnvVar,
    )
}

class Socks4ProxyBuilder(private val address: String) : OutboundProxySpecBuilder {
    private var _userId: String? = null

    fun userId(userId: String): Socks4ProxyBuilder = apply { _userId = userId }

    override fun build(): OutboundProxy = OutboundProxy(
        kind = OutboundProxyKind.SOCKS4,
        address = address,
        userId = _userId,
    )
}

class Socks5ProxyBuilder(private val address: String) : OutboundProxySpecBuilder {
    private var _username: String? = null
    private var _passwordEnvVar: String? = null

    fun credentials(username: String, password: ProxyPasswordEnv): Socks5ProxyBuilder = apply {
        _username = username
        _passwordEnvVar = password.envVar
    }

    fun credentials(username: String, passwordEnvVar: String): Socks5ProxyBuilder = apply {
        _username = username
        _passwordEnvVar = passwordEnvVar
    }

    override fun build(): OutboundProxy = OutboundProxy(
        kind = OutboundProxyKind.SOCKS5,
        address = address,
        username = _username,
        passwordEnvVar = _passwordEnvVar,
    )
}

class OutboundProxyBuilder {
    fun httpConnect(address: String): HttpConnectProxyBuilder = HttpConnectProxyBuilder(address)
    fun socks4(address: String): Socks4ProxyBuilder = Socks4ProxyBuilder(address)
    fun socks5(address: String): Socks5ProxyBuilder = Socks5ProxyBuilder(address)
}

data class PortPublish(
    val protocol: String,
    val host: Int,
    val guest: Int,
    val bind: String? = null,
) {
    fun toJson(): JsonObject = jsonObject {
        put("protocol", protocol)
        putIfNotNull("bind", bind)
        put("host", host)
        put("guest", guest)
    }
}

data class NetworkConfig(
    val enabled: Boolean = true,
    val ports: List<PortPublish> = emptyList(),
    val policy: BuiltNetworkPolicy? = null,
    val dns: DnsConfig? = null,
    val tls: TlsConfig? = null,
    val http: HttpConfig? = null,
    val secrets: List<SecretEntry> = emptyList(),
    val secretViolationAction: ViolationAction? = null,
    val interfaceOverrides: InterfaceOverrides? = null,
    val maxTcpConnections: Int? = null,
    val maxUdpConnections: Int? = null,
    val tcpAcceptQueueSize: Int? = null,
    val maxInboundTcpConnections: Int? = null,
    val strict: Boolean = false,
    val ipv4Pool: String? = null,
    val ipv6Pool: String? = null,
    val nat64Prefix: String? = null,
    val trustHostCAs: Boolean = false,
    val rateLimiter: NetworkRateLimiterConfig? = null,
    val proxy: OutboundProxy? = null,
) {
    fun toJson(): JsonObject = jsonObject {
        put("enabled", enabled)
        put("ports", JsonArray(ports.map { it.toJson() }))
        putIfNotNull("policy", policy?.toJson())
        putIfNotNull("dns", dns?.toJson())
        putIfNotNull("tls", tls?.toJson())
        putIfNotNull("http", http?.toJson())
        put("secrets", JsonArray(secrets.map { it.toJson() }))
        putIfNotNull("secretViolationAction", secretViolationAction?.wireValue)
        putIfNotNull("interfaceOverrides", interfaceOverrides?.toJson())
        putIfNotNull("maxTcpConnections", maxTcpConnections)
        putIfNotNull("maxUdpConnections", maxUdpConnections)
        putIfNotNull("tcpAcceptQueueSize", tcpAcceptQueueSize)
        putIfNotNull("maxInboundTcpConnections", maxInboundTcpConnections)
        put("strict", strict)
        putIfNotNull("ipv4Pool", ipv4Pool)
        putIfNotNull("ipv6Pool", ipv6Pool)
        putIfNotNull("nat64Prefix", nat64Prefix)
        put("trustHostCAs", trustHostCAs)
        putIfNotNull("rateLimiter", rateLimiter?.toJson())
        putIfNotNull("proxy", proxy?.toJson())
    }
}

class NetworkBuilder {
    private var _enabled: Boolean = true
    private val _ports = mutableListOf<PortPublish>()
    private var _policy: BuiltNetworkPolicy? = null
    private var _dns: DnsConfig? = null
    private var _tls: TlsConfig? = null
    private var _http: HttpConfig? = null
    private val _secrets = mutableListOf<SecretEntry>()
    private var _secretViolationAction: ViolationAction? = null
    private var _interface: InterfaceOverrides? = null
    private var _maxTcp: Int? = null
    private var _maxUdp: Int? = null
    private var _tcpAcceptQueue: Int? = null
    private var _maxInboundTcp: Int? = null
    private var _strict: Boolean = false
    private var _ipv4Pool: String? = null
    private var _ipv6Pool: String? = null
    private var _nat64Prefix: String? = null
    private var _trustHostCAs: Boolean = false
    private var _rateLimiter: NetworkRateLimiterConfig? = null
    private var _proxy: OutboundProxy? = null

    fun enabled(enabled: Boolean): NetworkBuilder = apply { _enabled = enabled }

    fun port(host: Int, guest: Int): NetworkBuilder = apply {
        _ports.add(PortPublish(protocol = "tcp", host = host, guest = guest))
    }

    fun portBind(bind: String, host: Int, guest: Int): NetworkBuilder = apply {
        _ports.add(PortPublish(protocol = "tcp", bind = bind, host = host, guest = guest))
    }

    fun portUdp(host: Int, guest: Int): NetworkBuilder = apply {
        _ports.add(PortPublish(protocol = "udp", host = host, guest = guest))
    }

    fun portUdpBind(bind: String, host: Int, guest: Int): NetworkBuilder = apply {
        _ports.add(PortPublish(protocol = "udp", bind = bind, host = host, guest = guest))
    }

    fun policy(policy: NetworkPolicy): NetworkBuilder = apply { _policy = policy.spec }
    fun policy(builder: NetworkPolicyBuilder): NetworkBuilder = apply { _policy = builder.build() }
    fun policy(configure: NetworkPolicyBuilder.() -> Unit): NetworkBuilder = apply {
        _policy = NetworkPolicyBuilder().apply(configure).build()
    }
    fun policyJson(json: String): NetworkBuilder = apply {
        _policy = BuiltNetworkPolicy.fromJson(JsonCodec.parseObject(json))
    }
    fun policyFromBuilder(builder: NetworkPolicyBuilder): NetworkBuilder = policy(builder)

    fun dns(configure: DnsBuilder.() -> Unit): NetworkBuilder = apply {
        _dns = DnsBuilder().apply(configure).build()
    }

    fun tls(configure: TlsBuilder.() -> Unit = {}): NetworkBuilder = apply {
        _tls = TlsBuilder().apply(configure).build()
    }

    fun secret(configure: SecretBuilder.() -> Unit): NetworkBuilder = apply {
        _secrets.add(SecretBuilder().apply(configure).build())
    }

    fun secretEnv(envVar: String, value: String, placeholder: String, allowedHost: String): NetworkBuilder = apply {
        _secrets.add(SecretBuilder().env(envVar).value(value).placeholder(placeholder).allow(allowedHost).build())
    }

    fun secretEnv(envVar: String, value: String, allowedHost: String): NetworkBuilder = apply {
        _secrets.add(SecretBuilder().env(envVar).value(value).allow(allowedHost).build())
    }

    fun secretEnvSimple(envVar: String, value: String, allowedHost: String): NetworkBuilder =
        secretEnv(envVar, value, allowedHost)

    fun `interface`(configure: InterfaceOverridesBuilder.() -> Unit): NetworkBuilder = apply {
        _interface = InterfaceOverridesBuilder().apply(configure).build()
    }

    fun interfaceOverrides(configure: InterfaceOverridesBuilder.() -> Unit): NetworkBuilder = `interface`(configure)

    fun secretViolationAction(action: ViolationAction): NetworkBuilder = apply { _secretViolationAction = action }
    fun maxConnections(max: Int): NetworkBuilder = maxTcpConnections(max)
    fun maxTcpConnections(max: Int): NetworkBuilder = apply { _maxTcp = max }
    fun maxUdpConnections(max: Int): NetworkBuilder = apply { _maxUdp = max }
    fun tcpAcceptQueueSize(size: Int): NetworkBuilder = apply { _tcpAcceptQueue = size }
    fun maxInboundTcpConnections(value: Int): NetworkBuilder = apply { _maxInboundTcp = value }
    fun strict(enabled: Boolean): NetworkBuilder = apply { _strict = enabled }
    fun ipv4Pool(pool: String): NetworkBuilder = apply { _ipv4Pool = pool }
    fun ipv6Pool(pool: String): NetworkBuilder = apply { _ipv6Pool = pool }
    fun nat64Prefix(prefix: String): NetworkBuilder = apply { _nat64Prefix = prefix }
    fun trustHostCAs(enabled: Boolean): NetworkBuilder = apply { _trustHostCAs = enabled }

    fun http(configure: HttpBuilder.() -> Unit): NetworkBuilder = apply {
        _http = HttpBuilder().apply(configure).build()
    }

    fun rateLimiter(configure: NetworkRateLimiterBuilder.() -> Unit): NetworkBuilder = apply {
        _rateLimiter = NetworkRateLimiterBuilder().apply(configure).build()
    }

    fun proxy(configure: OutboundProxyBuilder.() -> OutboundProxySpecBuilder): NetworkBuilder = apply {
        _proxy = OutboundProxyBuilder().configure().build()
    }

    fun build(): NetworkConfig = NetworkConfig(
        enabled = _enabled,
        ports = _ports.toList(),
        policy = _policy,
        dns = _dns,
        tls = _tls,
        http = _http,
        secrets = _secrets.toList(),
        secretViolationAction = _secretViolationAction,
        interfaceOverrides = _interface,
        maxTcpConnections = _maxTcp,
        maxUdpConnections = _maxUdp,
        tcpAcceptQueueSize = _tcpAcceptQueue,
        maxInboundTcpConnections = _maxInboundTcp,
        strict = _strict,
        ipv4Pool = _ipv4Pool,
        ipv6Pool = _ipv6Pool,
        nat64Prefix = _nat64Prefix,
        trustHostCAs = _trustHostCAs,
        rateLimiter = _rateLimiter,
        proxy = _proxy,
    )
}

// ---------------------------------------------------------------------------
// Complete wire-serializable SandboxConfig & SandboxBuilder
// ---------------------------------------------------------------------------

enum class EventCategory(val wireValue: String) {
    NETWORK("network");

    companion object {
        fun fromWire(value: String?): EventCategory =
            entries.firstOrNull { it.wireValue == value?.lowercase() } ?: NETWORK
    }
}

enum class NetworkEventKind(val wireValue: String) {
    DNS("dns"),
    CONNECTION("connection"),
    SECRET("secret");

    companion object {
        fun fromWire(value: String?): NetworkEventKind =
            entries.firstOrNull { it.wireValue == value?.lowercase() } ?: CONNECTION
    }
}

enum class NetworkEventOutcome(val wireValue: String) {
    ALLOWED("allowed"),
    DENIED("denied"),
    SUBSTITUTED("substituted"),
    BLOCKED_AND_TERMINATED("blocked_and_terminated"),
    BLOCKED_AND_LOGGED("blocked_and_logged"),
    PASSTHROUGH("passthrough");

    companion object {
        fun fromWire(value: String?): NetworkEventOutcome =
            entries.firstOrNull { it.wireValue == value?.lowercase() } ?: DENIED
    }
}

enum class NetworkEventDirection(val wireValue: String) {
    INGRESS("ingress"),
    EGRESS("egress"),
    ANY("any");

    companion object {
        fun fromWire(value: String?): NetworkEventDirection =
            entries.firstOrNull { it.wireValue == value?.lowercase() } ?: EGRESS
    }
}

data class NetworkEventFilter(
    val kind: NetworkEventKind? = null,
    val outcomes: List<NetworkEventOutcome>? = null,
    val directions: List<NetworkEventDirection>? = null,
) {
    fun toJson(): JsonObject = jsonObject {
        put("category", EventCategory.NETWORK.wireValue)
        putIfNotNull("kind", kind?.wireValue)
        outcomes?.let { putStringList("outcomes", it.map { o -> o.wireValue }) }
        directions?.let { putStringList("directions", it.map { d -> d.wireValue }) }
    }
}

sealed class EventRecordingSelector {
    data class Category(val category: EventCategory) : EventRecordingSelector()
    data class Filter(val filter: NetworkEventFilter) : EventRecordingSelector()

    fun toJson(): JsonValue = when (this) {
        is Category -> JsonString(category.wireValue)
        is Filter -> filter.toJson()
    }
}

data class EventStreamOptions(
    val categories: List<EventCategory>? = null,
    val since: Long? = null,
    val fromCursor: String? = null,
    val until: Long? = null,
    val follow: Boolean = false,
)

data class SandboxEvent(
    val timestampMs: Long,
    val sandbox: String,
    val category: EventCategory,
    val kind: NetworkEventKind,
    val outcome: NetworkEventOutcome,
    val direction: NetworkEventDirection,
    val cursor: String,
)

/**
 * Immutable wire-serializable sandbox specification matching `@microsandbox/wasm`
 * (`builders.ts`) and the `msb.v1` JSON-RPC bridge contract verbatim.
 */
data class SandboxConfig(
    val name: String,
    val image: String? = null,
    val imageConfig: BuiltImageConfig? = null,
    val rootDisk: BuiltRootDiskConfig? = null,
    val runtime: SandboxRuntimeName? = null,
    val cpus: Int = 1,
    val maxCpus: Int? = null,
    val memoryMib: Int = 256,
    val maxMemoryMib: Int? = null,
    val memory64: Boolean? = null,
    val hostname: String = name,
    val workdir: String? = null,
    val shell: String = "/bin/sh",
    val user: String? = null,
    val env: Map<String, String> = emptyMap(),
    val labels: Map<String, String> = emptyMap(),
    val rlimits: List<ExecRlimit> = emptyList(),
    val entrypoint: List<String>? = null,
    val cmd: List<String>? = null,
    val init: BuiltInitConfig? = null,
    val scripts: Map<String, String> = emptyMap(),
    val patches: List<BuiltPatch> = emptyList(),
    val volumes: List<VolumeMount> = emptyList(),
    val network: NetworkConfig = NetworkConfig(),
    val registry: BuiltRegistryConfig? = null,
    val pullPolicy: PullPolicy? = null,
    val security: SecurityProfile = SecurityProfile.DEFAULT,
    val logLevel: LogLevel? = null,
    val quietLogs: Boolean = false,
    val ephemeral: Boolean = false,
    val metricsSampleIntervalMs: Long? = null,
    val metricsSampleDisabled: Boolean = false,
    val replace: Boolean = false,
    val replaceTimeoutMs: Long? = null,
    val maxDurationSeconds: Long? = null,
    val idleTimeoutSeconds: Long? = null,
    val recordEvents: List<EventRecordingSelector>? = null,
) {
    /** Serialize to exact `msb.v1` JSON matching `builders.ts`. */
    fun toJson(): JsonObject = jsonObject {
        put("name", name)
        putIfNotNull("image", image)
        putIfNotNull("imageConfig", imageConfig?.toJson())
        putIfNotNull("rootDisk", rootDisk?.toJson())
        putIfNotNull("runtime", runtime?.wireValue)
        put("cpus", cpus)
        putIfNotNull("maxCpus", maxCpus)
        put("memoryMib", memoryMib)
        putIfNotNull("maxMemoryMib", maxMemoryMib)
        putIfNotNull("memory64", memory64)
        put("hostname", hostname)
        putIfNotNull("workdir", workdir)
        put("shell", shell)
        putIfNotNull("user", user)
        putStringMap("env", env)
        putStringMap("labels", labels)
        put("rlimits", JsonArray(rlimits.map { it.toJson() }))
        if (entrypoint != null) putStringList("entrypoint", entrypoint)
        if (cmd != null) putStringList("cmd", cmd)
        putIfNotNull("init", init?.toJson())
        putStringMap("scripts", scripts)
        put("patches", JsonArray(patches.map { it.toJson() }))
        put("volumes", JsonArray(volumes.map { it.toJson() }))
        put("network", network.toJson())
        putIfNotNull("registry", registry?.toJson())
        putIfNotNull("pullPolicy", pullPolicy?.wireValue)
        put("security", security.wireValue)
        putIfNotNull("logLevel", logLevel?.wireValue)
        put("quietLogs", quietLogs)
        put("ephemeral", ephemeral)
        if (metricsSampleDisabled) {
            putNull("metricsSampleIntervalMs")
        } else if (metricsSampleIntervalMs != null) {
            put("metricsSampleIntervalMs", metricsSampleIntervalMs)
        }
        put("replace", replace)
        putIfNotNull("replaceTimeoutMs", replaceTimeoutMs)
        putIfNotNull("maxDurationSeconds", maxDurationSeconds)
        putIfNotNull("idleTimeoutSeconds", idleTimeoutSeconds)
        if (!recordEvents.isNullOrEmpty()) {
            put("recordEvents", JsonArray(recordEvents.map { it.toJson() }))
        }
    }

    fun toJsonString(): String = toJson().toJsonString()
}

/**
 * Fluent & DSL builder for a [Sandbox], covering every supported setter in
 * `sdk/MOBILE_PARITY.md`.
 */
class SandboxBuilder(
    private val name: String = "sandbox",
    private var _engine: SandboxEngine? = null,
) {
    private var _image: String? = null
    private var _imageConfig: BuiltImageConfig? = null
    private var _rootDisk: BuiltRootDiskConfig? = null
    private var _runtime: SandboxRuntimeName? = null
    private var _cpus: Int = 1
    private var _maxCpus: Int? = null
    private var _memoryMib: Int = 256
    private var _maxMemoryMib: Int? = null
    private var _memory64: Boolean? = null
    private var _hostname: String? = null
    private var _workdir: String? = null
    private var _shell: String = "/bin/sh"
    private var _user: String? = null
    private val _env = linkedMapOf<String, String>()
    private val _labels = linkedMapOf<String, String>()
    private val _rlimits = mutableListOf<ExecRlimit>()
    private var _entrypoint: List<String>? = null
    private var _cmd: List<String>? = null
    private var _init: BuiltInitConfig? = null
    private val _scripts = linkedMapOf<String, String>()
    private val _patches = mutableListOf<BuiltPatch>()
    private val _volumes = mutableListOf<VolumeMount>()
    private val _networkBuilder = NetworkBuilder()
    private var _registry: BuiltRegistryConfig? = null
    private var _pullPolicy: PullPolicy? = null
    private var _security: SecurityProfile = SecurityProfile.DEFAULT
    private var _logLevel: LogLevel? = null
    private var _quietLogs: Boolean = false
    private var _ephemeral: Boolean = false
    private var _metricsSampleIntervalMs: Long? = null
    private var _metricsSampleDisabled: Boolean = false
    private var _replace: Boolean = false
    private var _replaceTimeoutMs: Long? = null
    private var _maxDurationSeconds: Long? = null
    private var _idleTimeoutSeconds: Long? = null
    private var _recordEvents: List<EventRecordingSelector>? = null

    fun engine(engine: SandboxEngine): SandboxBuilder = apply { _engine = engine }

    fun image(ref: String): SandboxBuilder = apply { _image = ref }

    fun imageWith(configure: ImageBuilder.() -> Unit): SandboxBuilder = apply {
        val built = ImageBuilder().apply(configure).build()
        _imageConfig = built
        if (built.reference != null) _image = built.reference
        if (built.rootDisk != null) _rootDisk = built.rootDisk
    }

    fun rootDisk(sizeMiB: Int): SandboxBuilder = apply {
        _rootDisk = RootDiskBuilder().tmpfs().size(sizeMiB).build()
    }

    fun rootDisk(size: Mebibytes): SandboxBuilder = rootDisk(size.value)

    fun rootDisk(configure: RootDiskBuilder.() -> Unit): SandboxBuilder = apply {
        _rootDisk = RootDiskBuilder().apply(configure).build()
    }

    fun cpus(count: Int): SandboxBuilder = apply { _cpus = count }
    fun maxCpus(count: Int): SandboxBuilder = apply { _maxCpus = count }
    fun memory(size: Mebibytes): SandboxBuilder = apply { _memoryMib = size.value }
    fun memory(mib: Int): SandboxBuilder = apply { _memoryMib = mib }
    fun maxMemory(size: Mebibytes): SandboxBuilder = apply { _maxMemoryMib = size.value }
    fun maxMemory(mib: Int): SandboxBuilder = apply { _maxMemoryMib = mib }
    fun memory64(enabled: Boolean): SandboxBuilder = apply { _memory64 = enabled }

    fun runtime(runtime: SandboxRuntimeName): SandboxBuilder = apply { _runtime = runtime }
    fun runtime(runtime: String): SandboxBuilder = runtime(SandboxRuntimeName.fromWire(runtime))

    fun hostname(name: String): SandboxBuilder = apply { _hostname = name }
    fun workdir(path: String): SandboxBuilder = apply { _workdir = path }
    fun shell(path: String): SandboxBuilder = apply { _shell = path }
    fun user(user: String): SandboxBuilder = apply { _user = user }

    fun env(key: String, value: String): SandboxBuilder = apply { _env[key] = value }
    fun envs(vars: Map<String, String>): SandboxBuilder = apply { _env.putAll(vars) }

    fun label(key: String, value: String): SandboxBuilder = apply { _labels[key] = value }
    fun labels(labels: Map<String, String>): SandboxBuilder = apply { _labels.putAll(labels) }

    fun rlimit(resource: String, limit: Long): SandboxBuilder = apply {
        _rlimits.add(ExecRlimit(resource = resource.lowercase(), soft = limit, hard = limit))
    }

    fun rlimitRange(resource: String, soft: Long, hard: Long): SandboxBuilder = apply {
        _rlimits.add(ExecRlimit(resource = resource.lowercase(), soft = soft, hard = hard))
    }

    fun entrypoint(argv: List<String>): SandboxBuilder = apply { _entrypoint = argv.toList() }
    fun entrypoint(vararg argv: String): SandboxBuilder = apply { _entrypoint = argv.toList() }

    fun cmd(argv: List<String>): SandboxBuilder = apply { _cmd = argv.toList() }
    fun cmd(vararg argv: String): SandboxBuilder = apply { _cmd = argv.toList() }

    fun init(cmd: String, args: List<String> = emptyList()): SandboxBuilder = apply {
        _init = BuiltInitConfig(cmd = cmd, args = args.toList(), env = emptyMap())
    }

    fun initWith(cmd: String, configure: InitOptionsBuilder.() -> Unit): SandboxBuilder = apply {
        _init = InitOptionsBuilder().apply(configure).build(cmd)
    }

    fun script(name: String, content: String): SandboxBuilder = apply { _scripts[name] = content }
    fun scripts(scripts: Map<String, String>): SandboxBuilder = apply { _scripts.putAll(scripts) }

    fun patch(configure: PatchBuilder.() -> Unit): SandboxBuilder = apply {
        _patches.addAll(PatchBuilder().apply(configure).build())
    }

    fun volume(guestPath: String, configure: MountBuilder.() -> Unit): SandboxBuilder = apply {
        _volumes.add(MountBuilder(guestPath).apply(configure).build())
    }

    fun disableNetwork(): SandboxBuilder = apply { _networkBuilder.enabled(false) }

    fun interceptTls(): SandboxBuilder = apply { _networkBuilder.tls {} }

    fun network(configure: NetworkBuilder.() -> Unit): SandboxBuilder = apply {
        _networkBuilder.apply(configure)
    }

    fun proxy(configure: OutboundProxyBuilder.() -> OutboundProxySpecBuilder): SandboxBuilder = apply {
        _networkBuilder.proxy(configure)
    }

    fun port(host: Int, guest: Int): SandboxBuilder = apply { _networkBuilder.port(host, guest) }
    fun portBind(bind: String, host: Int, guest: Int): SandboxBuilder = apply { _networkBuilder.portBind(bind, host, guest) }
    fun portUdp(host: Int, guest: Int): SandboxBuilder = apply { _networkBuilder.portUdp(host, guest) }
    fun portUdpBind(bind: String, host: Int, guest: Int): SandboxBuilder = apply { _networkBuilder.portUdpBind(bind, host, guest) }

    fun secret(configure: SecretBuilder.() -> Unit): SandboxBuilder = apply { _networkBuilder.secret(configure) }

    fun secretEnv(envVar: String, value: String, allowedHost: String): SandboxBuilder = apply {
        _networkBuilder.secretEnv(envVar, value, allowedHost)
    }

    fun registry(configure: RegistryConfigBuilder.() -> Unit): SandboxBuilder = apply {
        _registry = RegistryConfigBuilder().apply(configure).build()
    }

    fun pullPolicy(policy: PullPolicy): SandboxBuilder = apply { _pullPolicy = policy }
    fun pullPolicy(policy: String): SandboxBuilder = pullPolicy(PullPolicy.fromWire(policy))

    fun security(profile: SecurityProfile): SandboxBuilder = apply { _security = profile }
    fun security(profile: String): SandboxBuilder = security(SecurityProfile.fromWire(profile))

    fun logLevel(level: LogLevel): SandboxBuilder = apply { _logLevel = level }
    fun logLevel(level: String): SandboxBuilder = logLevel(LogLevel.fromWire(level))

    fun quietLogs(): SandboxBuilder = apply { _quietLogs = true }
    fun ephemeral(enabled: Boolean = true): SandboxBuilder = apply { _ephemeral = enabled }

    fun metricsSampleIntervalMs(ms: Long): SandboxBuilder = apply {
        _metricsSampleIntervalMs = ms
        _metricsSampleDisabled = false
    }

    fun disableMetricsSample(): SandboxBuilder = apply {
        _metricsSampleIntervalMs = null
        _metricsSampleDisabled = true
    }

    fun replace(): SandboxBuilder = apply { _replace = true }

    fun replaceWithTimeout(timeoutMs: Long): SandboxBuilder = apply {
        _replace = true
        _replaceTimeoutMs = timeoutMs
    }

    fun maxDurationSeconds(seconds: Long): SandboxBuilder = apply { _maxDurationSeconds = seconds }
    fun idleTimeoutSeconds(seconds: Long): SandboxBuilder = apply { _idleTimeoutSeconds = seconds }

    fun recordEvents(categories: List<EventCategory>): SandboxBuilder = apply {
        _recordEvents = categories.map { EventRecordingSelector.Category(it) }
    }

    fun recordEventFilters(filters: List<EventRecordingSelector>): SandboxBuilder = apply {
        _recordEvents = filters.toList()
    }

    /** Build the immutable wire-serializable [SandboxConfig] without starting a VM. */
    fun build(): SandboxConfig {
        val netCfg = _networkBuilder.build()
        val envCopy = LinkedHashMap(_env)
        for (secret in netCfg.secrets) {
            if (secret.envVar.isNotEmpty() && !envCopy.containsKey(secret.envVar)) {
                envCopy[secret.envVar] = secret.placeholder
            }
        }
        return SandboxConfig(
            name = name,
            image = _image,
            imageConfig = _imageConfig,
            rootDisk = _rootDisk,
            runtime = _runtime,
            cpus = _cpus,
            maxCpus = _maxCpus,
            memoryMib = _memoryMib,
            maxMemoryMib = _maxMemoryMib,
            memory64 = _memory64,
            hostname = _hostname ?: name,
            workdir = _workdir,
            shell = _shell,
            user = _user,
            env = envCopy,
            labels = LinkedHashMap(_labels),
            rlimits = _rlimits.toList(),
            entrypoint = _entrypoint,
            cmd = _cmd,
            init = _init,
            scripts = LinkedHashMap(_scripts),
            patches = _patches.toList(),
            volumes = _volumes.toList(),
            network = netCfg,
            registry = _registry,
            pullPolicy = _pullPolicy,
            security = _security,
            logLevel = _logLevel,
            quietLogs = _quietLogs,
            ephemeral = _ephemeral,
            metricsSampleIntervalMs = _metricsSampleIntervalMs,
            metricsSampleDisabled = _metricsSampleDisabled,
            replace = _replace,
            replaceTimeoutMs = _replaceTimeoutMs,
            maxDurationSeconds = _maxDurationSeconds,
            idleTimeoutSeconds = _idleTimeoutSeconds,
            recordEvents = _recordEvents,
        )
    }

    private fun resolveEngine(): SandboxEngine = _engine ?: Microsandbox.requireDefaultEngine()

    /** Create and boot the sandbox on the configured [SandboxEngine]. */
    suspend fun create(): Sandbox {
        val engine = resolveEngine()
        val config = build()
        RustCore.validateIfLoaded(config)
        val created = engine.createSandbox(config)
        return Sandbox(
            id = created.sandboxId,
            name = created.name,
            initialConfig = config,
            engine = engine,
            agentVersion = created.agentVersion,
            inWorker = created.inWorker,
        )
    }

    /** Connect to an existing running sandbox with this name, or create it if absent. */
    suspend fun connectOrCreate(): Sandbox {
        val engine = resolveEngine()
        val existing = Sandbox.getRunningOrNull(name, engine)
        if (existing != null) return existing
        return create()
    }
}
