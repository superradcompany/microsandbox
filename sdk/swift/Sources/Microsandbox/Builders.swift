import Foundation

// MARK: - Resource Limits

/// POSIX resource limit applied to a sandbox or guest command.
public struct ExecRlimit: Sendable, Codable, Equatable, Hashable {
    public let resource: String
    public let soft: Int
    public let hard: Int

    public init(resource: String, soft: Int, hard: Int) {
        self.resource = resource
        self.soft = soft
        self.hard = hard
    }
}

// MARK: - Image & RootDisk Builders

/// Backing kind for a sandbox root disk.
public enum RootDiskKind: String, Sendable, Codable, Hashable {
    case managed
    case tmpfs
    case flat
    case disk
}

/// On-disk image format.
public enum DiskFormat: String, Sendable, Codable, Hashable {
    case raw
    case qcow2
}

/// Clone strategy for root disks.
public enum CloneStrategy: String, Sendable, Codable, Hashable {
    case auto
    case copy
    case reflink
}

/// Wire-serializable root disk configuration matching `BuiltRootDiskConfig` in `builders.ts`.
public struct BuiltRootDiskConfig: Sendable, Codable, Equatable {
    public let kind: RootDiskKind
    public let sizeMib: Int?
    public let path: String?
    public let format: DiskFormat?
    public let fstype: String?
    public let cloneStrategy: CloneStrategy?

    public init(
        kind: RootDiskKind,
        sizeMib: Int? = nil,
        path: String? = nil,
        format: DiskFormat? = nil,
        fstype: String? = nil,
        cloneStrategy: CloneStrategy? = nil
    ) {
        self.kind = kind
        self.sizeMib = sizeMib
        self.path = path
        self.format = format
        self.fstype = fstype
        self.cloneStrategy = cloneStrategy
    }
}

/// Fluent builder for sandbox root disk configuration.
public final class RootDiskBuilder {
    private var _kind: RootDiskKind = .tmpfs
    private var _sizeMib: Int?
    private var _path: String?
    private var _format: DiskFormat?
    private var _fstype: String?
    private var _cloneStrategy: CloneStrategy?

    public init() {}

    @discardableResult
    public func size(_ size: Mebibytes) -> Self {
        _sizeMib = size.mib
        return self
    }

    @discardableResult
    public func tmpfs() -> Self {
        _kind = .tmpfs
        return self
    }

    @discardableResult
    public func flat() -> Self {
        _kind = .flat
        return self
    }

    @discardableResult
    public func disk(_ path: String) -> Self {
        _kind = .disk
        _path = path
        return self
    }

    @discardableResult
    public func format(_ format: DiskFormat) -> Self {
        _format = format
        return self
    }

    @discardableResult
    public func fstype(_ fstype: String) -> Self {
        _fstype = fstype
        return self
    }

    @discardableResult
    public func cloneStrategy(_ strategy: CloneStrategy) -> Self {
        _cloneStrategy = strategy
        return self
    }

    public func build() -> BuiltRootDiskConfig {
        BuiltRootDiskConfig(
            kind: _kind,
            sizeMib: _sizeMib,
            path: _path,
            format: _format,
            fstype: _fstype,
            cloneStrategy: _cloneStrategy
        )
    }
}

/// Image source kind.
public enum ImageKind: String, Sendable, Codable, Hashable {
    case oci
    case disk
    case bind
}

/// Wire-serializable image configuration matching `BuiltImageConfig` in `builders.ts`.
public struct BuiltImageConfig: Sendable, Codable, Equatable {
    public let kind: ImageKind
    public let reference: String?
    public let path: String?
    public let fstype: String?
    public let rootDisk: BuiltRootDiskConfig?

    public init(
        kind: ImageKind,
        reference: String? = nil,
        path: String? = nil,
        fstype: String? = nil,
        rootDisk: BuiltRootDiskConfig? = nil
    ) {
        self.kind = kind
        self.reference = reference
        self.path = path
        self.fstype = fstype
        self.rootDisk = rootDisk
    }
}

/// Fluent builder for sandbox image configuration.
public final class ImageBuilder {
    private var _kind: ImageKind = .oci
    private var _reference: String?
    private var _path: String?
    private var _fstype: String?
    private var _rootDisk: BuiltRootDiskConfig?

    public init() {}

    @discardableResult
    public func oci(_ reference: String) -> Self {
        _kind = .oci
        _reference = reference
        return self
    }

    @discardableResult
    public func rootDisk(_ size: Mebibytes) -> Self {
        _rootDisk = RootDiskBuilder().tmpfs().size(size).build()
        return self
    }

    @discardableResult
    public func rootDisk(_ configure: (RootDiskBuilder) -> RootDiskBuilder) -> Self {
        _rootDisk = configure(RootDiskBuilder()).build()
        return self
    }

    @discardableResult
    public func upperSize(_ size: Mebibytes) -> Self {
        rootDisk(size)
    }

    @discardableResult
    public func disk(_ path: String) -> Self {
        _kind = .disk
        _path = path
        return self
    }

    @discardableResult
    public func bind(_ host: String) -> Self {
        _kind = .bind
        _path = host
        return self
    }

    @discardableResult
    public func fstype(_ fstype: String) -> Self {
        _fstype = fstype
        return self
    }

    public func build() -> BuiltImageConfig {
        BuiltImageConfig(
            kind: _kind,
            reference: _reference,
            path: _path,
            fstype: _fstype,
            rootDisk: _rootDisk
        )
    }
}

// MARK: - InitOptionsBuilder

/// Wire-serializable guest init configuration matching `BuiltInitConfig` in `builders.ts`.
public struct BuiltInitConfig: Sendable, Codable, Equatable {
    public let cmd: String
    public let args: [String]
    public let env: [String: String]

    public init(cmd: String, args: [String] = [], env: [String: String] = [:]) {
        self.cmd = cmd
        self.args = args
        self.env = env
    }
}

/// Fluent builder for guest init command arguments and environment.
public final class InitOptionsBuilder {
    private var _args: [String] = []
    private var _env: [String: String] = [:]

    public init() {}

    @discardableResult
    public func arg(_ arg: String) -> Self {
        _args.append(arg)
        return self
    }

    @discardableResult
    public func args(_ args: [String]) -> Self {
        _args.append(contentsOf: args)
        return self
    }

    @discardableResult
    public func env(_ key: String, _ value: String) -> Self {
        _env[key] = value
        return self
    }

    @discardableResult
    public func envs(_ vars: [String: String]) -> Self {
        for (k, v) in vars { _env[k] = v }
        return self
    }

    public func build(cmd: String) -> BuiltInitConfig {
        BuiltInitConfig(cmd: cmd, args: _args, env: _env)
    }
}

// MARK: - MountBuilder

/// Volume storage kind.
public enum VolumeKind: String, Sendable, Codable, Hashable {
    case dir
    case disk
}

/// Mount source kind.
public enum VolumeMountKind: String, Sendable, Codable, Hashable {
    case bind
    case named
    case owned
    case tmpfs
    case disk
}

/// Named volume open/create mode.
public enum NamedVolumeMode: String, Sendable, Codable, Hashable {
    case existing
    case create
    case ensureExists = "ensure-exists"
}

/// Options for an owned (sandbox-scoped) volume mount.
public struct OwnedVolumeOptions: Sendable, Codable, Equatable {
    public var kind: VolumeKind?
    public var sizeMib: Int?
    public var quotaMib: Int?

    public init(kind: VolumeKind? = nil, sizeMib: Int? = nil, quotaMib: Int? = nil) {
        self.kind = kind
        self.sizeMib = sizeMib
        self.quotaMib = quotaMib
    }
}

/// Wire-serializable mount configuration matching `VolumeMount` in `builders.ts`.
public struct VolumeMount: Sendable, Codable, Equatable {
    public let kind: VolumeMountKind
    public let guest: String
    public let readonly: Bool
    public let noexec: Bool
    public let nosuid: Bool
    public let nodev: Bool
    public let host: String?
    public let name: String?
    public let namedMode: NamedVolumeMode?
    public let namedKind: VolumeKind?
    public let ownedKind: VolumeKind?
    public let sizeMib: Int?
    public let quotaMib: Int?
    public let format: String?
    public let fstype: String?
    public let statVirtualization: String?
    public let hostPermissions: String?
    public let overrideUid: Int?
    public let overrideGid: Int?
    public let captured: Bool?

    public init(
        kind: VolumeMountKind,
        guest: String,
        readonly: Bool = false,
        noexec: Bool = false,
        nosuid: Bool = false,
        nodev: Bool = false,
        host: String? = nil,
        name: String? = nil,
        namedMode: NamedVolumeMode? = nil,
        namedKind: VolumeKind? = nil,
        ownedKind: VolumeKind? = nil,
        sizeMib: Int? = nil,
        quotaMib: Int? = nil,
        format: String? = nil,
        fstype: String? = nil,
        statVirtualization: String? = nil,
        hostPermissions: String? = nil,
        overrideUid: Int? = nil,
        overrideGid: Int? = nil,
        captured: Bool? = nil
    ) {
        self.kind = kind
        self.guest = guest
        self.readonly = readonly
        self.noexec = noexec
        self.nosuid = nosuid
        self.nodev = nodev
        self.host = host
        self.name = name
        self.namedMode = namedMode
        self.namedKind = namedKind
        self.ownedKind = ownedKind
        self.sizeMib = sizeMib
        self.quotaMib = quotaMib
        self.format = format
        self.fstype = fstype
        self.statVirtualization = statVirtualization
        self.hostPermissions = hostPermissions
        self.overrideUid = overrideUid
        self.overrideGid = overrideGid
        self.captured = captured
    }
}

/// Fluent builder for volume mounts attached to a sandbox.
public final class MountBuilder {
    private let guestPath: String
    private var _kind: VolumeMountKind = .tmpfs
    private var _readonly = false
    private var _noexec = false
    private var _nosuid = false
    private var _nodev = false
    private var _host: String?
    private var _name: String?
    private var _namedMode: NamedVolumeMode?
    private var _namedKind: VolumeKind?
    private var _ownedKind: VolumeKind?
    private var _sizeMib: Int?
    private var _quotaMib: Int?
    private var _format: String?
    private var _fstype: String?
    private var _statVirtualization: String?
    private var _hostPermissions: String?
    private var _overrideUid: Int?
    private var _overrideGid: Int?
    private var _captured = false

    public init(guestPath: String) {
        self.guestPath = guestPath
    }

    @discardableResult
    public func captured() -> Self {
        _captured = true
        return self
    }

    @discardableResult
    public func bind(_ host: String) -> Self {
        _kind = .bind
        _host = host
        return self
    }

    @discardableResult
    public func named(_ name: String) -> Self {
        _kind = .named
        _name = name
        _namedMode = .ensureExists
        return self
    }

    @discardableResult
    public func owned(_ options: OwnedVolumeOptions = OwnedVolumeOptions()) -> Self {
        _kind = .owned
        _ownedKind = options.kind ?? .dir
        _sizeMib = options.sizeMib
        _quotaMib = options.quotaMib
        return self
    }

    @discardableResult
    public func namedWith(
        _ name: String,
        mode: NamedVolumeMode = .ensureExists,
        kind: VolumeKind = .dir,
        sizeMib: Int? = nil,
        quotaMib: Int? = nil
    ) -> Self {
        _kind = .named
        _name = name
        _namedMode = mode
        _namedKind = kind
        _sizeMib = sizeMib
        _quotaMib = quotaMib
        return self
    }

    @discardableResult
    public func tmpfs() -> Self {
        _kind = .tmpfs
        return self
    }

    @discardableResult
    public func disk(_ host: String) -> Self {
        _kind = .disk
        _host = host
        return self
    }

    @discardableResult
    public func format(_ format: String) -> Self {
        _format = format
        return self
    }

    @discardableResult
    public func fstype(_ fstype: String) -> Self {
        _fstype = fstype
        return self
    }

    @discardableResult
    public func readonly() -> Self {
        _readonly = true
        return self
    }

    @discardableResult
    public func noexec() -> Self {
        _noexec = true
        return self
    }

    @discardableResult
    public func nosuid() -> Self {
        _nosuid = true
        return self
    }

    @discardableResult
    public func nodev() -> Self {
        _nodev = true
        return self
    }

    @discardableResult
    public func size(_ size: Mebibytes) -> Self {
        _sizeMib = size.mib
        return self
    }

    @discardableResult
    public func quota(_ quota: Mebibytes) -> Self {
        _quotaMib = quota.mib
        return self
    }

    @discardableResult
    public func statVirtualization(_ policy: String) -> Self {
        _statVirtualization = policy
        return self
    }

    @discardableResult
    public func hostPermissions(_ policy: String) -> Self {
        _hostPermissions = policy
        return self
    }

    @discardableResult
    public func owner(uid: Int, gid: Int) -> Self {
        _overrideUid = uid
        _overrideGid = gid
        return self
    }

    public func build() -> VolumeMount {
        VolumeMount(
            kind: _kind,
            guest: guestPath,
            readonly: _readonly,
            noexec: _noexec,
            nosuid: _nosuid,
            nodev: _nodev,
            host: _host,
            name: _name,
            namedMode: _namedMode,
            namedKind: _namedKind,
            ownedKind: _ownedKind,
            sizeMib: _sizeMib,
            quotaMib: _quotaMib,
            format: _format,
            fstype: _fstype,
            statVirtualization: _statVirtualization,
            hostPermissions: _hostPermissions,
            overrideUid: _overrideUid,
            overrideGid: _overrideGid,
            captured: _captured ? true : nil
        )
    }
}

// MARK: - PatchBuilder

/// Rootfs patch operation kind.
public enum PatchKind: String, Sendable, Codable, Hashable {
    case text
    case file
    case copyFile
    case copyDir
    case symlink
    case mkdir
    case remove
    case append
}

/// Wire-serializable rootfs patch matching `BuiltPatch` in `builders.ts`.
public struct BuiltPatch: Sendable, Codable, Equatable {
    public let kind: PatchKind
    public let path: String?
    public let src: String?
    public let dst: String?
    public let target: String?
    public let link: String?
    public let content: String?
    public let contentBase64: String?
    public let mode: Int?
    public let replace: Bool?

    public init(
        kind: PatchKind,
        path: String? = nil,
        src: String? = nil,
        dst: String? = nil,
        target: String? = nil,
        link: String? = nil,
        content: String? = nil,
        contentBase64: String? = nil,
        mode: Int? = nil,
        replace: Bool? = nil
    ) {
        self.kind = kind
        self.path = path
        self.src = src
        self.dst = dst
        self.target = target
        self.link = link
        self.content = content
        self.contentBase64 = contentBase64
        self.mode = mode
        self.replace = replace
    }
}

/// Fluent builder for pre-boot rootfs patches.
public final class PatchBuilder {
    private var patches: [BuiltPatch] = []

    public init() {}

    @discardableResult
    public func text(_ path: String, _ content: String, mode: Int? = nil, replace: Bool? = nil) -> Self {
        patches.append(BuiltPatch(kind: .text, path: path, content: content, mode: mode, replace: replace))
        return self
    }

    @discardableResult
    public func file(_ path: String, _ content: Data, mode: Int? = nil, replace: Bool? = nil) -> Self {
        patches.append(
            BuiltPatch(
                kind: .file,
                path: path,
                contentBase64: content.base64EncodedString(),
                mode: mode,
                replace: replace
            )
        )
        return self
    }

    @discardableResult
    public func copyFile(src: String, dst: String, mode: Int? = nil, replace: Bool? = nil) -> Self {
        patches.append(BuiltPatch(kind: .copyFile, src: src, dst: dst, mode: mode, replace: replace))
        return self
    }

    @discardableResult
    public func copyDir(src: String, dst: String, replace: Bool? = nil) -> Self {
        patches.append(BuiltPatch(kind: .copyDir, src: src, dst: dst, replace: replace))
        return self
    }

    @discardableResult
    public func symlink(target: String, link: String, replace: Bool? = nil) -> Self {
        patches.append(BuiltPatch(kind: .symlink, target: target, link: link, replace: replace))
        return self
    }

    @discardableResult
    public func mkdir(_ path: String, mode: Int? = nil) -> Self {
        patches.append(BuiltPatch(kind: .mkdir, path: path, mode: mode))
        return self
    }

    @discardableResult
    public func remove(_ path: String) -> Self {
        patches.append(BuiltPatch(kind: .remove, path: path))
        return self
    }

    @discardableResult
    public func append(_ path: String, _ content: String) -> Self {
        patches.append(BuiltPatch(kind: .append, path: path, content: content))
        return self
    }

    public func build() -> [BuiltPatch] {
        patches
    }
}

// MARK: - RegistryConfigBuilder

/// Registry authentication credentials matching `RegistryAuth` in `builders.ts`.
public enum RegistryAuth: Sendable, Equatable, Codable {
    case basic(username: String, password: String)
    case bearer(token: String)

    private enum CodingKeys: String, CodingKey {
        case kind
        case username
        case password
        case token
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try container.decode(String.self, forKey: .kind)
        switch kind {
        case "basic":
            let username = try container.decode(String.self, forKey: .username)
            let password = try container.decode(String.self, forKey: .password)
            self = .basic(username: username, password: password)
        case "bearer":
            let token = try container.decode(String.self, forKey: .token)
            self = .bearer(token: token)
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .kind,
                in: container,
                debugDescription: "Unknown RegistryAuth kind: \(kind)"
            )
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case let .basic(username, password):
            try container.encode("basic", forKey: .kind)
            try container.encode(username, forKey: .username)
            try container.encode(password, forKey: .password)
        case let .bearer(token):
            try container.encode("bearer", forKey: .kind)
            try container.encode(token, forKey: .token)
        }
    }
}

/// Wire-serializable OCI registry configuration matching `BuiltRegistryConfig` in `builders.ts`.
public struct BuiltRegistryConfig: Sendable, Codable, Equatable {
    public let auth: RegistryAuth?
    public let insecure: Bool
    public let caCertsPem: [String]
    public let caCertsPath: String?

    public init(
        auth: RegistryAuth? = nil,
        insecure: Bool = false,
        caCertsPem: [String] = [],
        caCertsPath: String? = nil
    ) {
        self.auth = auth
        self.insecure = insecure
        self.caCertsPem = caCertsPem
        self.caCertsPath = caCertsPath
    }
}

/// Fluent builder for OCI registry settings.
public final class RegistryConfigBuilder {
    private var _auth: RegistryAuth?
    private var _insecure = false
    private var _caCerts: [String] = []
    private var _caCertsPath: String?

    public init() {}

    @discardableResult
    public func auth(_ auth: RegistryAuth) -> Self {
        _auth = auth
        return self
    }

    @discardableResult
    public func insecure() -> Self {
        _insecure = true
        return self
    }

    @discardableResult
    public func caCerts(_ pem: String) -> Self {
        _caCerts.append(pem)
        return self
    }

    @discardableResult
    public func caCerts(_ pem: Data) -> Self {
        _caCerts.append(String(decoding: pem, as: UTF8.self))
        return self
    }

    @discardableResult
    public func caCertsPath(_ path: String) -> Self {
        _caCertsPath = path
        return self
    }

    public func build() -> BuiltRegistryConfig {
        BuiltRegistryConfig(
            auth: _auth,
            insecure: _insecure,
            caCertsPem: _caCerts,
            caCertsPath: _caCertsPath
        )
    }
}

// MARK: - Network Policy, DNS, TLS, HTTP, Secrets, RateLimiter & Proxy Builders

/// Network policy verdict.
public enum PolicyAction: String, Sendable, Codable, Hashable {
    case allow
    case deny
}

/// Network rule traffic direction.
public enum RuleDirection: String, Sendable, Codable, Hashable {
    case egress
    case ingress
    case any
}

/// Action taken when a secret exfiltration rule is violated.
public enum ViolationAction: String, Sendable, Codable, Hashable {
    case block
    case blockAndLog = "block-and-log"
    case blockAndTerminate = "block-and-terminate"
}

/// Destination matcher kind.
public enum NetworkPolicyDestinationKind: String, Sendable, Codable, Hashable {
    case ip
    case cidr
    case domain
    case domainSuffix
    case group
    case any
}

/// Wire-serializable destination matcher matching `BuiltNetworkPolicyDestination` in `builders.ts`.
public struct BuiltNetworkPolicyDestination: Sendable, Codable, Equatable {
    public let kind: NetworkPolicyDestinationKind
    public let ip: String?
    public let cidr: String?
    public let domain: String?
    public let suffix: String?
    public let group: String?

    public init(
        kind: NetworkPolicyDestinationKind,
        ip: String? = nil,
        cidr: String? = nil,
        domain: String? = nil,
        suffix: String? = nil,
        group: String? = nil
    ) {
        self.kind = kind
        self.ip = ip
        self.cidr = cidr
        self.domain = domain
        self.suffix = suffix
        self.group = group
    }
}

/// Inclusive port range (`start...end`).
public struct PortRange: Sendable, Codable, Equatable, Hashable {
    public let start: Int
    public let end: Int

    public init(start: Int, end: Int) {
        self.start = start
        self.end = end
    }
}

/// Wire-serializable network policy rule matching `BuiltNetworkPolicyRule` in `builders.ts`.
public struct BuiltNetworkPolicyRule: Sendable, Codable, Equatable {
    public let direction: RuleDirection
    public let destination: BuiltNetworkPolicyDestination
    public let protocols: [String]
    public let ports: [PortRange]
    public let action: PolicyAction

    public init(
        direction: RuleDirection,
        destination: BuiltNetworkPolicyDestination,
        protocols: [String],
        ports: [PortRange],
        action: PolicyAction
    ) {
        self.direction = direction
        self.destination = destination
        self.protocols = protocols
        self.ports = ports
        self.action = action
    }
}

/// Wire-serializable network policy matching `BuiltNetworkPolicy` in `builders.ts`.
public struct BuiltNetworkPolicy: Sendable, Codable, Equatable {
    public let defaultEgress: PolicyAction
    public let defaultIngress: PolicyAction
    public let rules: [BuiltNetworkPolicyRule]

    public init(
        defaultEgress: PolicyAction,
        defaultIngress: PolicyAction,
        rules: [BuiltNetworkPolicyRule]
    ) {
        self.defaultEgress = defaultEgress
        self.defaultIngress = defaultIngress
        self.rules = rules
    }
}

/// Fluent destination matcher builder.
public final class RuleDestinationBuilder {
    private var dest = BuiltNetworkPolicyDestination(kind: .any)

    public init() {}

    @discardableResult
    public func ip(_ ip: String) -> Self {
        dest = BuiltNetworkPolicyDestination(kind: .ip, ip: ip)
        return self
    }

    @discardableResult
    public func cidr(_ cidr: String) -> Self {
        dest = BuiltNetworkPolicyDestination(kind: .cidr, cidr: cidr)
        return self
    }

    @discardableResult
    public func domain(_ domain: String) -> Self {
        dest = BuiltNetworkPolicyDestination(kind: .domain, domain: domain)
        return self
    }

    @discardableResult
    public func domainSuffix(_ suffix: String) -> Self {
        dest = BuiltNetworkPolicyDestination(kind: .domainSuffix, suffix: suffix)
        return self
    }

    @discardableResult
    public func group(_ group: String) -> Self {
        dest = BuiltNetworkPolicyDestination(kind: .group, group: group)
        return self
    }

    @discardableResult
    public func any() -> Self {
        dest = BuiltNetworkPolicyDestination(kind: .any)
        return self
    }

    public func build() -> BuiltNetworkPolicyDestination {
        dest
    }
}

/// Fluent network policy rule builder matching `RuleBuilder` in `builders.ts`.
public final class RuleBuilder {
    private var _direction: RuleDirection
    private var _protocols: [String] = []
    private var _ports: [PortRange] = []
    private var _built: [BuiltNetworkPolicyRule] = []

    public init(direction: RuleDirection = .egress) {
        self._direction = direction
    }

    @discardableResult public func egress() -> Self { _direction = .egress; return self }
    @discardableResult public func ingress() -> Self { _direction = .ingress; return self }
    @discardableResult public func any() -> Self { _direction = .any; return self }

    @discardableResult public func tcp() -> Self { _protocols.append("tcp"); return self }
    @discardableResult public func udp() -> Self { _protocols.append("udp"); return self }
    @discardableResult public func icmpv4() -> Self { _protocols.append("icmpv4"); return self }
    @discardableResult public func icmpv6() -> Self { _protocols.append("icmpv6"); return self }

    @discardableResult
    public func port(_ port: Int) -> Self {
        _ports.append(PortRange(start: port, end: port))
        return self
    }

    @discardableResult
    public func portRange(_ lo: Int, _ hi: Int) -> Self {
        _ports.append(PortRange(start: lo, end: hi))
        return self
    }

    @discardableResult
    public func ports(_ ports: [Int]) -> Self {
        for p in ports { _ports.append(PortRange(start: p, end: p)) }
        return self
    }

    @discardableResult
    private func push(_ action: PolicyAction, _ destination: BuiltNetworkPolicyDestination) -> Self {
        _built.append(
            BuiltNetworkPolicyRule(
                direction: _direction,
                destination: destination,
                protocols: _protocols,
                ports: _ports,
                action: action
            )
        )
        return self
    }

    @discardableResult public func allowPublic() -> Self { push(.allow, BuiltNetworkPolicyDestination(kind: .group, group: "public")) }
    @discardableResult public func denyPublic() -> Self { push(.deny, BuiltNetworkPolicyDestination(kind: .group, group: "public")) }
    @discardableResult public func allowPrivate() -> Self { push(.allow, BuiltNetworkPolicyDestination(kind: .group, group: "private")) }
    @discardableResult public func denyPrivate() -> Self { push(.deny, BuiltNetworkPolicyDestination(kind: .group, group: "private")) }
    @discardableResult public func allowLoopback() -> Self { push(.allow, BuiltNetworkPolicyDestination(kind: .group, group: "loopback")) }
    @discardableResult public func denyLoopback() -> Self { push(.deny, BuiltNetworkPolicyDestination(kind: .group, group: "loopback")) }
    @discardableResult public func allowLinkLocal() -> Self { push(.allow, BuiltNetworkPolicyDestination(kind: .group, group: "linkLocal")) }
    @discardableResult public func denyLinkLocal() -> Self { push(.deny, BuiltNetworkPolicyDestination(kind: .group, group: "linkLocal")) }
    @discardableResult public func allowMeta() -> Self { push(.allow, BuiltNetworkPolicyDestination(kind: .group, group: "meta")) }
    @discardableResult public func denyMeta() -> Self { push(.deny, BuiltNetworkPolicyDestination(kind: .group, group: "meta")) }
    @discardableResult public func allowMulticast() -> Self { push(.allow, BuiltNetworkPolicyDestination(kind: .group, group: "multicast")) }
    @discardableResult public func denyMulticast() -> Self { push(.deny, BuiltNetworkPolicyDestination(kind: .group, group: "multicast")) }
    @discardableResult public func allowHost() -> Self { push(.allow, BuiltNetworkPolicyDestination(kind: .group, group: "host")) }
    @discardableResult public func denyHost() -> Self { push(.deny, BuiltNetworkPolicyDestination(kind: .group, group: "host")) }
    @discardableResult public func allowLocal() -> Self { push(.allow, BuiltNetworkPolicyDestination(kind: .group, group: "local")) }
    @discardableResult public func denyLocal() -> Self { push(.deny, BuiltNetworkPolicyDestination(kind: .group, group: "local")) }

    @discardableResult public func allowDomain(_ name: String) -> Self { push(.allow, BuiltNetworkPolicyDestination(kind: .domain, domain: name)) }
    @discardableResult public func denyDomain(_ name: String) -> Self { push(.deny, BuiltNetworkPolicyDestination(kind: .domain, domain: name)) }

    @discardableResult
    public func allowDomains(_ names: [String]) -> Self {
        for n in names { allowDomain(n) }
        return self
    }

    @discardableResult
    public func denyDomains(_ names: [String]) -> Self {
        for n in names { denyDomain(n) }
        return self
    }

    @discardableResult public func allowDomainSuffix(_ suffix: String) -> Self { push(.allow, BuiltNetworkPolicyDestination(kind: .domainSuffix, suffix: suffix)) }
    @discardableResult public func denyDomainSuffix(_ suffix: String) -> Self { push(.deny, BuiltNetworkPolicyDestination(kind: .domainSuffix, suffix: suffix)) }

    @discardableResult
    public func allowDomainSuffixes(_ suffixes: [String]) -> Self {
        for s in suffixes { allowDomainSuffix(s) }
        return self
    }

    @discardableResult
    public func denyDomainSuffixes(_ suffixes: [String]) -> Self {
        for s in suffixes { denyDomainSuffix(s) }
        return self
    }

    @discardableResult
    public func allow(_ configure: (RuleDestinationBuilder) -> RuleDestinationBuilder) -> Self {
        push(.allow, configure(RuleDestinationBuilder()).build())
    }

    @discardableResult
    public func deny(_ configure: (RuleDestinationBuilder) -> RuleDestinationBuilder) -> Self {
        push(.deny, configure(RuleDestinationBuilder()).build())
    }

    public func buildRules() -> [BuiltNetworkPolicyRule] {
        _built
    }
}

/// Fluent builder for a ``BuiltNetworkPolicy``.
public final class NetworkPolicyBuilder {
    private var _defaultEgress: PolicyAction = .deny
    private var _defaultIngress: PolicyAction = .allow
    private var _rules: [BuiltNetworkPolicyRule] = []

    public init() {}

    @discardableResult
    public func defaultAllow() -> Self {
        _defaultEgress = .allow
        _defaultIngress = .allow
        return self
    }

    @discardableResult
    public func defaultDeny() -> Self {
        _defaultEgress = .deny
        _defaultIngress = .deny
        return self
    }

    @discardableResult
    public func defaultEgress(_ action: PolicyAction) -> Self {
        _defaultEgress = action
        return self
    }

    @discardableResult
    public func defaultIngress(_ action: PolicyAction) -> Self {
        _defaultIngress = action
        return self
    }

    @discardableResult
    public func rule(_ configure: (RuleBuilder) -> RuleBuilder) -> Self {
        _rules.append(contentsOf: configure(RuleBuilder(direction: .egress)).buildRules())
        return self
    }

    @discardableResult
    public func egress(_ configure: (RuleBuilder) -> RuleBuilder) -> Self {
        _rules.append(contentsOf: configure(RuleBuilder(direction: .egress)).buildRules())
        return self
    }

    @discardableResult
    public func ingress(_ configure: (RuleBuilder) -> RuleBuilder) -> Self {
        _rules.append(contentsOf: configure(RuleBuilder(direction: .ingress)).buildRules())
        return self
    }

    @discardableResult
    public func any(_ configure: (RuleBuilder) -> RuleBuilder) -> Self {
        _rules.append(contentsOf: configure(RuleBuilder(direction: .any)).buildRules())
        return self
    }

    public func build() -> BuiltNetworkPolicy {
        BuiltNetworkPolicy(
            defaultEgress: _defaultEgress,
            defaultIngress: _defaultIngress,
            rules: _rules
        )
    }
}

/// High-level network policy value and preset factory.
public struct NetworkPolicy: Sendable, Codable, Equatable {
    public let spec: BuiltNetworkPolicy

    public init(spec: BuiltNetworkPolicy) {
        self.spec = spec
    }

    public static func builder() -> NetworkPolicyBuilder {
        NetworkPolicyBuilder()
    }

    public static func allowAll() -> NetworkPolicy {
        NetworkPolicy(spec: NetworkPolicyBuilder().defaultAllow().build())
    }

    public static func none() -> NetworkPolicy {
        NetworkPolicy(spec: NetworkPolicyBuilder().defaultDeny().build())
    }

    public static func publicOnly() -> NetworkPolicy {
        NetworkPolicy(
            spec: NetworkPolicyBuilder()
                .defaultDeny()
                .egress { $0.denyPrivate().denyLoopback().denyLinkLocal().denyMeta().allowPublic() }
                .build()
        )
    }
}

/// Wire-serializable DNS configuration matching `DnsConfig` in `builders.ts`.
public struct DnsConfig: Sendable, Codable, Equatable {
    public let rebindProtection: Bool
    public let nameservers: [String]
    public let queryTimeoutMs: Int

    public init(rebindProtection: Bool = true, nameservers: [String] = [], queryTimeoutMs: Int = 5000) {
        self.rebindProtection = rebindProtection
        self.nameservers = nameservers
        self.queryTimeoutMs = queryTimeoutMs
    }
}

/// Fluent builder for DNS settings.
public final class DnsBuilder {
    private var _rebindProtection = true
    private var _nameservers: [String] = []
    private var _queryTimeoutMs = 5000

    public init() {}

    @discardableResult
    public func rebindProtection(_ enabled: Bool) -> Self {
        _rebindProtection = enabled
        return self
    }

    @discardableResult
    public func nameservers(_ servers: [String]) -> Self {
        _nameservers = servers
        return self
    }

    @discardableResult
    public func queryTimeoutMs(_ ms: Int) -> Self {
        _queryTimeoutMs = ms
        return self
    }

    public func build() -> DnsConfig {
        DnsConfig(
            rebindProtection: _rebindProtection,
            nameservers: _nameservers,
            queryTimeoutMs: _queryTimeoutMs
        )
    }
}

/// Format of HTTP policy denial responses.
public enum HttpDenyResponseFormat: String, Sendable, Codable, Hashable {
    case text
    case json
}

/// Wire-serializable HTTP interception settings matching `HttpConfig` in `builders.ts`.
public struct HttpConfig: Sendable, Codable, Equatable {
    public let denyResponse: Bool
    public let denyResponseFormat: HttpDenyResponseFormat
    public let networkDenyMessage: String?
    public let secretDenyMessage: String?

    public init(
        denyResponse: Bool = true,
        denyResponseFormat: HttpDenyResponseFormat = .text,
        networkDenyMessage: String? = nil,
        secretDenyMessage: String? = nil
    ) {
        self.denyResponse = denyResponse
        self.denyResponseFormat = denyResponseFormat
        self.networkDenyMessage = networkDenyMessage
        self.secretDenyMessage = secretDenyMessage
    }
}

/// Fluent builder for HTTP interception settings.
public final class HttpBuilder {
    private var _denyResponse = true
    private var _denyResponseFormat: HttpDenyResponseFormat = .text
    private var _networkDenyMessage: String?
    private var _secretDenyMessage: String?

    public init() {}

    @discardableResult
    public func denyResponse(_ enabled: Bool) -> Self {
        _denyResponse = enabled
        return self
    }

    @discardableResult
    public func denyResponseFormat(_ format: HttpDenyResponseFormat) -> Self {
        _denyResponseFormat = format
        return self
    }

    @discardableResult
    public func denyMessage(_ message: String) -> Self {
        _networkDenyMessage = message
        return self
    }

    @discardableResult
    public func networkDenyMessage(_ message: String) -> Self {
        _networkDenyMessage = message
        return self
    }

    @discardableResult
    public func secretDenyMessage(_ message: String) -> Self {
        _secretDenyMessage = message
        return self
    }

    public func build() -> HttpConfig {
        HttpConfig(
            denyResponse: _denyResponse,
            denyResponseFormat: _denyResponseFormat,
            networkDenyMessage: _networkDenyMessage,
            secretDenyMessage: _secretDenyMessage
        )
    }
}

/// Upstream CA certificate scoped to a host pattern.
public struct ScopedUpstreamCaCert: Sendable, Codable, Equatable {
    public let pattern: String
    public let path: String

    public init(pattern: String, path: String) {
        self.pattern = pattern
        self.path = path
    }
}

/// Upstream TLS verification override scoped to a host pattern.
public struct ScopedVerifyUpstream: Sendable, Codable, Equatable {
    public let pattern: String
    public let verify: Bool

    public init(pattern: String, verify: Bool) {
        self.pattern = pattern
        self.verify = verify
    }
}

/// Wire-serializable TLS interception settings matching `TlsConfig` in `builders.ts`.
public struct TlsConfig: Sendable, Codable, Equatable {
    public let enabled: Bool
    public let bypass: [String]
    public let verifyUpstream: Bool
    public let interceptedPorts: [Int]
    public let blockQuic: Bool
    public let upstreamCaCertPaths: [String]
    public let scopedUpstreamCaCerts: [ScopedUpstreamCaCert]
    public let scopedVerifyUpstream: [ScopedVerifyUpstream]
    public let interceptCaCertPath: String?
    public let interceptCaKeyPath: String?

    public init(
        enabled: Bool = true,
        bypass: [String] = [],
        verifyUpstream: Bool = true,
        interceptedPorts: [Int] = [443],
        blockQuic: Bool = true,
        upstreamCaCertPaths: [String] = [],
        scopedUpstreamCaCerts: [ScopedUpstreamCaCert] = [],
        scopedVerifyUpstream: [ScopedVerifyUpstream] = [],
        interceptCaCertPath: String? = nil,
        interceptCaKeyPath: String? = nil
    ) {
        self.enabled = enabled
        self.bypass = bypass
        self.verifyUpstream = verifyUpstream
        self.interceptedPorts = interceptedPorts
        self.blockQuic = blockQuic
        self.upstreamCaCertPaths = upstreamCaCertPaths
        self.scopedUpstreamCaCerts = scopedUpstreamCaCerts
        self.scopedVerifyUpstream = scopedVerifyUpstream
        self.interceptCaCertPath = interceptCaCertPath
        self.interceptCaKeyPath = interceptCaKeyPath
    }

    private enum CodingKeys: String, CodingKey {
        case enabled
        case bypass
        case verifyUpstream
        case interceptedPorts
        case blockQuic
        case upstreamCaCertPaths
        case scopedUpstreamCaCerts
        case scopedVerifyUpstream
        case interceptCaCertPath
        case interceptCaKeyPath
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(enabled, forKey: .enabled)
        try container.encode(bypass, forKey: .bypass)
        try container.encode(verifyUpstream, forKey: .verifyUpstream)
        try container.encode(interceptedPorts, forKey: .interceptedPorts)
        try container.encode(blockQuic, forKey: .blockQuic)
        try container.encode(upstreamCaCertPaths, forKey: .upstreamCaCertPaths)
        try container.encode(scopedUpstreamCaCerts, forKey: .scopedUpstreamCaCerts)
        try container.encode(scopedVerifyUpstream, forKey: .scopedVerifyUpstream)
        try container.encode(interceptCaCertPath, forKey: .interceptCaCertPath)
        try container.encode(interceptCaKeyPath, forKey: .interceptCaKeyPath)
    }
}

/// Fluent builder for TLS interception configuration.
public final class TlsBuilder {
    private var _bypass: [String] = []
    private var _verifyUpstream = true
    private var _interceptedPorts: [Int] = [443]
    private var _blockQuic = true
    private var _upstreamCaCerts: [String] = []
    private var _scopedCa: [ScopedUpstreamCaCert] = []
    private var _scopedVerify: [ScopedVerifyUpstream] = []
    private var _interceptCaCert: String?
    private var _interceptCaKey: String?

    public init() {}

    @discardableResult public func bypass(_ pattern: String) -> Self { _bypass.append(pattern); return self }
    @discardableResult public func verifyUpstream(_ verify: Bool) -> Self { _verifyUpstream = verify; return self }
    @discardableResult public func verifyUpstreamFor(_ pattern: String, _ verify: Bool) -> Self {
        _scopedVerify.append(ScopedVerifyUpstream(pattern: pattern, verify: verify))
        return self
    }
    @discardableResult public func interceptedPorts(_ ports: [Int]) -> Self { _interceptedPorts = ports; return self }
    @discardableResult public func blockQuic(_ block: Bool) -> Self { _blockQuic = block; return self }
    @discardableResult public func upstreamCaCert(_ path: String) -> Self { _upstreamCaCerts.append(path); return self }
    @discardableResult public func upstreamCaCertFor(_ pattern: String, _ path: String) -> Self {
        _scopedCa.append(ScopedUpstreamCaCert(pattern: pattern, path: path))
        return self
    }
    @discardableResult public func interceptCaCert(_ path: String) -> Self { _interceptCaCert = path; return self }
    @discardableResult public func interceptCaKey(_ path: String) -> Self { _interceptCaKey = path; return self }

    public func build() -> TlsConfig {
        TlsConfig(
            enabled: true,
            bypass: _bypass,
            verifyUpstream: _verifyUpstream,
            interceptedPorts: _interceptedPorts,
            blockQuic: _blockQuic,
            upstreamCaCertPaths: _upstreamCaCerts,
            scopedUpstreamCaCerts: _scopedCa,
            scopedVerifyUpstream: _scopedVerify,
            interceptCaCertPath: _interceptCaCert,
            interceptCaKeyPath: _interceptCaKey
        )
    }
}

/// Secret substitution target locations.
public struct SecretSubstitution: Sendable, Codable, Equatable {
    public let headers: Bool
    public let headerFields: [String]
    public let query: Bool
    public let body: Bool

    public init(headers: Bool = true, headerFields: [String] = [], query: Bool = false, body: Bool = false) {
        self.headers = headers
        self.headerFields = headerFields
        self.query = query
        self.body = body
    }
}

/// Wire-serializable secret injection entry matching `SecretEntry` in `builders.ts`.
public struct SecretEntry: Sendable, Codable, Equatable {
    public let envVar: String
    public let value: String
    public let placeholder: String
    public let allowedHosts: [String]
    public let allowedHostPatterns: [String]
    public let allowAnyHost: Bool
    public let passthroughHosts: [String]
    public let violationAction: ViolationAction?
    public let requireTlsIdentity: Bool
    public let substitution: SecretSubstitution

    public init(
        envVar: String,
        value: String,
        placeholder: String,
        allowedHosts: [String] = [],
        allowedHostPatterns: [String] = [],
        allowAnyHost: Bool = false,
        passthroughHosts: [String] = [],
        violationAction: ViolationAction? = nil,
        requireTlsIdentity: Bool = true,
        substitution: SecretSubstitution = SecretSubstitution()
    ) {
        self.envVar = envVar
        self.value = value
        self.placeholder = placeholder
        self.allowedHosts = allowedHosts
        self.allowedHostPatterns = allowedHostPatterns
        self.allowAnyHost = allowAnyHost
        self.passthroughHosts = passthroughHosts
        self.violationAction = violationAction
        self.requireTlsIdentity = requireTlsIdentity
        self.substitution = substitution
    }
}

/// Fluent builder for secret injection rules.
public final class SecretBuilder {
    private var _envVar = ""
    private var _value = ""
    private var _placeholder = ""
    private var _allowedHosts: [String] = []
    private var _allowedPatterns: [String] = []
    private var _allowAnyHost = false
    private var _passthroughHosts: [String] = []
    private var _violationAction: ViolationAction?
    private var _requireTlsIdentity = true
    private var _headers = true
    private var _headerFields: [String] = []
    private var _query = false
    private var _body = false

    public init() {}

    @discardableResult public func env(_ varName: String) -> Self { _envVar = varName; return self }
    @discardableResult public func value(_ value: String) -> Self { _value = value; return self }
    @discardableResult public func placeholder(_ placeholder: String) -> Self { _placeholder = placeholder; return self }

    @discardableResult
    public func allow(_ host: String) -> Self {
        if host.contains("*") {
            _allowedPatterns.append(host)
        } else {
            _allowedHosts.append(host)
        }
        return self
    }

    @discardableResult public func allowAnyHostDangerous(_ iUnderstand: Bool) -> Self { _allowAnyHost = iUnderstand; return self }
    @discardableResult public func allowPlaceholderFor(_ host: String) -> Self { _passthroughHosts.append(host); return self }
    @discardableResult public func allowPassthroughFor(_ host: String) -> Self { allowPlaceholderFor(host) }
    @discardableResult public func requireTlsIdentity(_ enabled: Bool) -> Self { _requireTlsIdentity = enabled; return self }
    @discardableResult public func substituteInHeaders(_ enabled: Bool) -> Self { _headers = enabled; return self }
    @discardableResult public func substituteInHeaderFields(_ fields: [String]) -> Self { _headerFields = fields; return self }
    @discardableResult public func substituteInQuery(_ enabled: Bool) -> Self { _query = enabled; return self }
    @discardableResult public func substituteInBody(_ enabled: Bool) -> Self { _body = enabled; return self }
    @discardableResult public func violationAction(_ action: ViolationAction) -> Self { _violationAction = action; return self }

    public func build() -> SecretEntry {
        let placeholder = _placeholder.isEmpty ? "__MSB_SECRET_\(_envVar)__" : _placeholder
        return SecretEntry(
            envVar: _envVar,
            value: _value,
            placeholder: placeholder,
            allowedHosts: _allowedHosts,
            allowedHostPatterns: _allowedPatterns,
            allowAnyHost: _allowAnyHost,
            passthroughHosts: _passthroughHosts,
            violationAction: _violationAction,
            requireTlsIdentity: _requireTlsIdentity,
            substitution: SecretSubstitution(
                headers: _headers,
                headerFields: _headerFields,
                query: _query,
                body: _body
            )
        )
    }
}

/// Wire-serializable guest network interface overrides matching `InterfaceOverrides` in `builders.ts`.
public struct InterfaceOverrides: Sendable, Codable, Equatable {
    public let mac: String?
    public let mtu: Int?
    public let ipv4: String?
    public let ipv6: String?

    public init(mac: String? = nil, mtu: Int? = nil, ipv4: String? = nil, ipv6: String? = nil) {
        self.mac = mac
        self.mtu = mtu
        self.ipv4 = ipv4
        self.ipv6 = ipv6
    }
}

/// Fluent builder for guest network interface overrides.
public final class InterfaceOverridesBuilder {
    private var _mac: String?
    private var _mtu: Int?
    private var _ipv4: String?
    private var _ipv6: String?

    public init() {}

    @discardableResult public func mac(_ mac: String) -> Self { _mac = mac; return self }
    @discardableResult public func mtu(_ mtu: Int) -> Self { _mtu = mtu; return self }
    @discardableResult public func ipv4(_ address: String) -> Self { _ipv4 = address; return self }
    @discardableResult public func ipv6(_ address: String) -> Self { _ipv6 = address; return self }

    public func build() -> InterfaceOverrides {
        InterfaceOverrides(mac: _mac, mtu: _mtu, ipv4: _ipv4, ipv6: _ipv6)
    }
}

/// Token-bucket rate limiter settings matching `RateLimiterBucket` in `builders.ts`.
public struct RateLimiterBucket: Sendable, Codable, Equatable {
    public let bandwidthBytes: Int?
    public let bandwidthRefillMs: Int?
    public let bandwidthBurstBytes: Int?
    public let opsCount: Int?
    public let opsRefillMs: Int?
    public let opsBurst: Int?

    public init(
        bandwidthBytes: Int? = nil,
        bandwidthRefillMs: Int? = nil,
        bandwidthBurstBytes: Int? = nil,
        opsCount: Int? = nil,
        opsRefillMs: Int? = nil,
        opsBurst: Int? = nil
    ) {
        self.bandwidthBytes = bandwidthBytes
        self.bandwidthRefillMs = bandwidthRefillMs
        self.bandwidthBurstBytes = bandwidthBurstBytes
        self.opsCount = opsCount
        self.opsRefillMs = opsRefillMs
        self.opsBurst = opsBurst
    }
}

/// Fluent builder for a single directional rate limiter bucket.
public final class RateLimiterBuilder {
    private var _bw: Int?
    private var _bwRefill: Int?
    private var _bwBurst: Int?
    private var _ops: Int?
    private var _opsRefill: Int?
    private var _opsBurst: Int?

    public init() {}

    @discardableResult
    public func bandwidth(_ sizeBytes: Int, _ refillTimeMs: Int) -> Self {
        _bw = sizeBytes
        _bwRefill = refillTimeMs
        return self
    }

    @discardableResult
    public func bandwidthBurst(_ sizeBytes: Int) -> Self {
        _bwBurst = sizeBytes
        return self
    }

    @discardableResult
    public func ops(_ count: Int, _ refillTimeMs: Int) -> Self {
        _ops = count
        _opsRefill = refillTimeMs
        return self
    }

    @discardableResult
    public func opsBurst(_ count: Int) -> Self {
        _opsBurst = count
        return self
    }

    public func build() -> RateLimiterBucket {
        RateLimiterBucket(
            bandwidthBytes: _bw,
            bandwidthRefillMs: _bwRefill,
            bandwidthBurstBytes: _bwBurst,
            opsCount: _ops,
            opsRefillMs: _opsRefill,
            opsBurst: _opsBurst
        )
    }
}

/// Directional network rate limiter configuration matching `NetworkRateLimiterConfig` in `builders.ts`.
public struct NetworkRateLimiterConfig: Sendable, Codable, Equatable {
    public let egress: RateLimiterBucket?
    public let ingress: RateLimiterBucket?

    public init(egress: RateLimiterBucket? = nil, ingress: RateLimiterBucket? = nil) {
        self.egress = egress
        self.ingress = ingress
    }
}

/// Fluent builder for egress and ingress network rate limiters.
public final class NetworkRateLimiterBuilder {
    private var _egress: RateLimiterBucket?
    private var _ingress: RateLimiterBucket?

    public init() {}

    @discardableResult
    public func egress(_ configure: (RateLimiterBuilder) -> RateLimiterBuilder) -> Self {
        _egress = configure(RateLimiterBuilder()).build()
        return self
    }

    @discardableResult
    public func ingress(_ configure: (RateLimiterBuilder) -> RateLimiterBuilder) -> Self {
        _ingress = configure(RateLimiterBuilder()).build()
        return self
    }

    public func build() -> NetworkRateLimiterConfig {
        NetworkRateLimiterConfig(egress: _egress, ingress: _ingress)
    }
}

/// Outbound proxy protocol kind.
public enum OutboundProxyKind: String, Sendable, Codable, Hashable {
    case httpConnect
    case socks4
    case socks5
}

/// Password reference for proxy authentication.
public enum ProxyPassword: Sendable, Equatable {
    case env(String)

    public var envVarName: String {
        switch self {
        case .env(let name): return name
        }
    }
}

/// Wire-serializable outbound proxy configuration matching `OutboundProxy` in `builders.ts`.
public struct OutboundProxy: Sendable, Codable, Equatable {
    public let kind: OutboundProxyKind
    public let address: String
    public let username: String?
    public let passwordEnvVar: String?
    public let userId: String?

    public init(
        kind: OutboundProxyKind,
        address: String,
        username: String? = nil,
        passwordEnvVar: String? = nil,
        userId: String? = nil
    ) {
        self.kind = kind
        self.address = address
        self.username = username
        self.passwordEnvVar = passwordEnvVar
        self.userId = userId
    }
}

/// Common protocol conformed to by all outbound proxy builders.
public protocol OutboundProxySpec {
    func build() -> OutboundProxy
}

/// Fluent builder for an HTTP CONNECT outbound proxy.
public final class HttpConnectProxyBuilder: OutboundProxySpec {
    private let address: String
    private var _username: String?
    private var _passwordEnvVar: String?

    public init(address: String) {
        self.address = address
    }

    @discardableResult
    public func credentials(_ username: String, password: ProxyPassword) -> Self {
        _username = username
        _passwordEnvVar = password.envVarName
        return self
    }

    public func build() -> OutboundProxy {
        OutboundProxy(
            kind: .httpConnect,
            address: address,
            username: _username,
            passwordEnvVar: _passwordEnvVar
        )
    }
}

/// Fluent builder for a SOCKS4 outbound proxy.
public final class Socks4ProxyBuilder: OutboundProxySpec {
    private let address: String
    private var _userId: String?

    public init(address: String) {
        self.address = address
    }

    @discardableResult
    public func userId(_ userId: String) -> Self {
        _userId = userId
        return self
    }

    public func build() -> OutboundProxy {
        OutboundProxy(kind: .socks4, address: address, userId: _userId)
    }
}

/// Fluent builder for a SOCKS5 outbound proxy.
public final class Socks5ProxyBuilder: OutboundProxySpec {
    private let address: String
    private var _username: String?
    private var _passwordEnvVar: String?

    public init(address: String) {
        self.address = address
    }

    @discardableResult
    public func credentials(_ username: String, password: ProxyPassword) -> Self {
        _username = username
        _passwordEnvVar = password.envVarName
        return self
    }

    public func build() -> OutboundProxy {
        OutboundProxy(
            kind: .socks5,
            address: address,
            username: _username,
            passwordEnvVar: _passwordEnvVar
        )
    }
}

/// Entry-point builder for selecting an outbound proxy protocol.
public final class OutboundProxyBuilder {
    public init() {}

    public func httpConnect(_ address: String) -> HttpConnectProxyBuilder {
        HttpConnectProxyBuilder(address: address)
    }

    public func socks4(_ address: String) -> Socks4ProxyBuilder {
        Socks4ProxyBuilder(address: address)
    }

    public func socks5(_ address: String) -> Socks5ProxyBuilder {
        Socks5ProxyBuilder(address: address)
    }
}

/// Published port transport protocol.
public enum PortProtocol: String, Sendable, Codable, Hashable {
    case tcp
    case udp
}

/// Wire-serializable published port mapping matching `PortPublish` in `builders.ts`.
public struct PortPublish: Sendable, Codable, Equatable {
    public let protocolName: PortProtocol
    public let bind: String?
    public let host: Int
    public let guest: Int

    public init(protocol: PortProtocol, bind: String? = nil, host: Int, guest: Int) {
        self.protocolName = `protocol`
        self.bind = bind
        self.host = host
        self.guest = guest
    }

    private enum CodingKeys: String, CodingKey {
        case protocolName = "protocol"
        case bind
        case host
        case guest
    }
}

/// Wire-serializable sandbox network configuration matching `NetworkConfig` in `builders.ts`.
public struct NetworkConfig: Sendable, Codable, Equatable {
    public let enabled: Bool
    public let ports: [PortPublish]
    public let policy: BuiltNetworkPolicy?
    public let dns: DnsConfig?
    public let tls: TlsConfig?
    public let http: HttpConfig?
    public let secrets: [SecretEntry]
    public let secretViolationAction: ViolationAction?
    public let interfaceOverrides: InterfaceOverrides?
    public let maxTcpConnections: Int?
    public let maxUdpConnections: Int?
    public let tcpAcceptQueueSize: Int?
    public let maxInboundTcpConnections: Int?
    public let strict: Bool
    public let ipv4Pool: String?
    public let ipv6Pool: String?
    public let nat64Prefix: String?
    public let trustHostCAs: Bool
    public let rateLimiter: NetworkRateLimiterConfig?
    public let proxy: OutboundProxy?

    public init(
        enabled: Bool = true,
        ports: [PortPublish] = [],
        policy: BuiltNetworkPolicy? = nil,
        dns: DnsConfig? = nil,
        tls: TlsConfig? = nil,
        http: HttpConfig? = nil,
        secrets: [SecretEntry] = [],
        secretViolationAction: ViolationAction? = nil,
        interfaceOverrides: InterfaceOverrides? = nil,
        maxTcpConnections: Int? = nil,
        maxUdpConnections: Int? = nil,
        tcpAcceptQueueSize: Int? = nil,
        maxInboundTcpConnections: Int? = nil,
        strict: Bool = false,
        ipv4Pool: String? = nil,
        ipv6Pool: String? = nil,
        nat64Prefix: String? = nil,
        trustHostCAs: Bool = false,
        rateLimiter: NetworkRateLimiterConfig? = nil,
        proxy: OutboundProxy? = nil
    ) {
        self.enabled = enabled
        self.ports = ports
        self.policy = policy
        self.dns = dns
        self.tls = tls
        self.http = http
        self.secrets = secrets
        self.secretViolationAction = secretViolationAction
        self.interfaceOverrides = interfaceOverrides
        self.maxTcpConnections = maxTcpConnections
        self.maxUdpConnections = maxUdpConnections
        self.tcpAcceptQueueSize = tcpAcceptQueueSize
        self.maxInboundTcpConnections = maxInboundTcpConnections
        self.strict = strict
        self.ipv4Pool = ipv4Pool
        self.ipv6Pool = ipv6Pool
        self.nat64Prefix = nat64Prefix
        self.trustHostCAs = trustHostCAs
        self.rateLimiter = rateLimiter
        self.proxy = proxy
    }
}

/// Fluent builder for sandbox networking matching `NetworkBuilder` in `builders.ts`.
public final class NetworkBuilder {
    private var _enabled = true
    private var _ports: [PortPublish] = []
    private var _policy: BuiltNetworkPolicy?
    private var _dns: DnsConfig?
    private var _tls: TlsConfig?
    private var _http: HttpConfig?
    private var _secrets: [SecretEntry] = []
    private var _secretViolationAction: ViolationAction?
    private var _interface: InterfaceOverrides?
    private var _maxTcp: Int?
    private var _maxUdp: Int?
    private var _tcpAcceptQueue: Int?
    private var _maxInboundTcp: Int?
    private var _strict = false
    private var _ipv4Pool: String?
    private var _ipv6Pool: String?
    private var _nat64Prefix: String?
    private var _trustHostCAs = false
    private var _rateLimiter: NetworkRateLimiterConfig?
    private var _proxy: OutboundProxy?

    public init() {}

    @discardableResult public func enabled(_ enabled: Bool) -> Self { _enabled = enabled; return self }

    @discardableResult
    public func port(_ host: Int, _ guest: Int) -> Self {
        _ports.append(PortPublish(protocol: .tcp, host: host, guest: guest))
        return self
    }

    @discardableResult
    public func portBind(_ bind: String, _ host: Int, _ guest: Int) -> Self {
        _ports.append(PortPublish(protocol: .tcp, bind: bind, host: host, guest: guest))
        return self
    }

    @discardableResult
    public func portUdp(_ host: Int, _ guest: Int) -> Self {
        _ports.append(PortPublish(protocol: .udp, host: host, guest: guest))
        return self
    }

    @discardableResult
    public func portUdpBind(_ bind: String, _ host: Int, _ guest: Int) -> Self {
        _ports.append(PortPublish(protocol: .udp, bind: bind, host: host, guest: guest))
        return self
    }

    @discardableResult
    public func policy(_ policy: NetworkPolicy) -> Self {
        _policy = policy.spec
        return self
    }

    @discardableResult
    public func policy(_ builder: NetworkPolicyBuilder) -> Self {
        _policy = builder.build()
        return self
    }

    @discardableResult
    public func policyFromBuilder(_ builder: NetworkPolicyBuilder) -> Self {
        _policy = builder.build()
        return self
    }

    @discardableResult
    public func policyJson(_ json: String) throws -> Self {
        guard let data = json.data(using: .utf8) else {
            throw MicrosandboxError.networkBuilder("invalid UTF-8 policy JSON")
        }
        do {
            _policy = try JSONDecoder().decode(BuiltNetworkPolicy.self, from: data)
        } catch {
            throw MicrosandboxError.networkBuilder("failed to decode policy JSON: \(error.localizedDescription)")
        }
        return self
    }

    @discardableResult
    public func dns(_ configure: (DnsBuilder) -> DnsBuilder) -> Self {
        _dns = configure(DnsBuilder()).build()
        return self
    }

    @discardableResult
    public func tls(_ configure: (TlsBuilder) -> TlsBuilder) -> Self {
        _tls = configure(TlsBuilder()).build()
        return self
    }

    @discardableResult
    public func secret(_ configure: (SecretBuilder) -> SecretBuilder) -> Self {
        _secrets.append(configure(SecretBuilder()).build())
        return self
    }

    @discardableResult
    public func secretEnv(
        _ envVar: String,
        value: String,
        placeholder: String,
        allowedHost: String
    ) -> Self {
        _secrets.append(
            SecretBuilder()
                .env(envVar)
                .value(value)
                .placeholder(placeholder)
                .allow(allowedHost)
                .build()
        )
        return self
    }

    @discardableResult
    public func secretEnv(_ envVar: String, value: String, allowedHost: String) -> Self {
        _secrets.append(
            SecretBuilder()
                .env(envVar)
                .value(value)
                .allow(allowedHost)
                .build()
        )
        return self
    }

    @discardableResult
    public func interface(_ configure: (InterfaceOverridesBuilder) -> InterfaceOverridesBuilder) -> Self {
        _interface = configure(InterfaceOverridesBuilder()).build()
        return self
    }

    @discardableResult
    public func secretViolationAction(_ action: ViolationAction) -> Self {
        _secretViolationAction = action
        return self
    }

    @discardableResult public func maxConnections(_ max: Int) -> Self { maxTcpConnections(max) }
    @discardableResult public func maxTcpConnections(_ max: Int) -> Self { _maxTcp = max; return self }
    @discardableResult public func maxUdpConnections(_ max: Int) -> Self { _maxUdp = max; return self }
    @discardableResult public func tcpAcceptQueueSize(_ size: Int) -> Self { _tcpAcceptQueue = size; return self }
    @discardableResult public func maxInboundTcpConnections(_ value: Int) -> Self { _maxInboundTcp = value; return self }
    @discardableResult public func strict(_ enabled: Bool) -> Self { _strict = enabled; return self }
    @discardableResult public func ipv4Pool(_ pool: String) -> Self { _ipv4Pool = pool; return self }
    @discardableResult public func ipv6Pool(_ pool: String) -> Self { _ipv6Pool = pool; return self }
    @discardableResult public func nat64Prefix(_ prefix: String) -> Self { _nat64Prefix = prefix; return self }
    @discardableResult public func trustHostCAs(_ enabled: Bool) -> Self { _trustHostCAs = enabled; return self }

    @discardableResult
    public func http(_ configure: (HttpBuilder) -> HttpBuilder) -> Self {
        _http = configure(HttpBuilder()).build()
        return self
    }

    @discardableResult
    public func rateLimiter(_ configure: (NetworkRateLimiterBuilder) -> NetworkRateLimiterBuilder) -> Self {
        _rateLimiter = configure(NetworkRateLimiterBuilder()).build()
        return self
    }

    @discardableResult
    public func proxy(_ configure: (OutboundProxyBuilder) -> any OutboundProxySpec) -> Self {
        _proxy = configure(OutboundProxyBuilder()).build()
        return self
    }

    public func build() -> NetworkConfig {
        NetworkConfig(
            enabled: _enabled,
            ports: _ports,
            policy: _policy,
            dns: _dns,
            tls: _tls,
            http: _http,
            secrets: _secrets,
            secretViolationAction: _secretViolationAction,
            interfaceOverrides: _interface,
            maxTcpConnections: _maxTcp,
            maxUdpConnections: _maxUdp,
            tcpAcceptQueueSize: _tcpAcceptQueue,
            maxInboundTcpConnections: _maxInboundTcp,
            strict: _strict,
            ipv4Pool: _ipv4Pool,
            ipv6Pool: _ipv6Pool,
            nat64Prefix: _nat64Prefix,
            trustHostCAs: _trustHostCAs,
            rateLimiter: _rateLimiter,
            proxy: _proxy
        )
    }
}

// MARK: - SandboxConfig & SandboxBuilder

/// Supported sandbox runtime selector.
///
/// Desktop (`NativeRuntimeEngine.local()`) supports both `.vm` and `.wasm`;
/// mobile (`WKWebViewEngine`) runs `.wasm`.
public enum SandboxRuntimeName: String, Sendable, Codable, Hashable {
    case vm
    case wasm
    case auto
}

/// Security profile selector.
public enum SecurityProfile: String, Sendable, Codable, Hashable {
    case `default`
    case restricted
}

/// Guest/runtime log verbosity level.
public enum LogLevel: String, Sendable, Codable, Hashable {
    case trace
    case debug
    case info
    case warn
    case error
}

/// Image pull policy.
public enum PullPolicy: String, Sendable, Codable, Hashable {
    case ifMissing = "if-missing"
    case always
    case never
}

/// Structured event category supported by `recordEvents(...)` / `eventStream(...)`.
public enum EventCategory: String, Sendable, Codable, Hashable {
    case network
}

/// Network policy event kind.
public enum NetworkEventKind: String, Sendable, Codable, Hashable {
    case dns
    case connection
    case secret
}

/// Network policy decision outcome.
public enum NetworkEventOutcome: String, Sendable, Codable, Hashable {
    case allowed
    case denied
    case substituted
    case blockedAndTerminated = "blocked_and_terminated"
    case blockedAndLogged = "blocked_and_logged"
    case passthrough
}

/// Network policy event direction.
public enum NetworkEventDirection: String, Sendable, Codable, Hashable {
    case ingress
    case egress
    case any
}

/// Explicit filter for recording network policy events.
public struct NetworkEventFilter: Sendable, Codable, Equatable {
    public var category: EventCategory
    public var kind: NetworkEventKind?
    public var outcomes: [NetworkEventOutcome]?
    public var directions: [NetworkEventDirection]?

    public init(
        kind: NetworkEventKind? = nil,
        outcomes: [NetworkEventOutcome]? = nil,
        directions: [NetworkEventDirection]? = nil
    ) {
        self.category = .network
        self.kind = kind
        self.outcomes = outcomes
        self.directions = directions
    }
}

/// Selector entry accepted by `SandboxBuilder.recordEventFilters(...)`.
public enum EventRecordingSelector: Sendable, Equatable, Codable {
    case category(EventCategory)
    case filter(NetworkEventFilter)

    public init(from decoder: any Decoder) throws {
        if let single = try? decoder.singleValueContainer(),
           let cat = try? single.decode(EventCategory.self) {
            self = .category(cat)
            return
        }
        self = .filter(try NetworkEventFilter(from: decoder))
    }

    public func encode(to encoder: any Encoder) throws {
        switch self {
        case .category(let cat):
            var container = encoder.singleValueContainer()
            try container.encode(cat)
        case .filter(let filter):
            try filter.encode(to: encoder)
        }
    }
}

/// Options for streaming structured sandbox events.
public struct EventStreamOptions: Sendable, Codable, Equatable {
    public var categories: [EventCategory]?
    public var since: Int64?
    public var fromCursor: String?
    public var until: Int64?
    public var follow: Bool

    public init(
        categories: [EventCategory]? = nil,
        since: Int64? = nil,
        fromCursor: String? = nil,
        until: Int64? = nil,
        follow: Bool = false
    ) {
        self.categories = categories
        self.since = since
        self.fromCursor = fromCursor
        self.until = until
        self.follow = follow
    }
}

/// Structured policy event emitted by a local sandbox runtime.
public struct SandboxEvent: Sendable, Codable, Equatable {
    public let timestampMs: Int64
    public let sandbox: String
    public let category: EventCategory
    public let kind: NetworkEventKind
    public let outcome: NetworkEventOutcome
    public let direction: NetworkEventDirection
    public let cursor: String

    public init(
        timestampMs: Int64,
        sandbox: String,
        category: EventCategory,
        kind: NetworkEventKind,
        outcome: NetworkEventOutcome,
        direction: NetworkEventDirection,
        cursor: String
    ) {
        self.timestampMs = timestampMs
        self.sandbox = sandbox
        self.category = category
        self.kind = kind
        self.outcome = outcome
        self.direction = direction
        self.cursor = cursor
    }
}

/// Complete wire-serializable `msb.v1` sandbox configuration matching `SandboxConfig` in `builders.ts`.
public struct SandboxConfig: Sendable, Equatable, Codable {
    public let name: String
    public let image: String?
    public let imageConfig: BuiltImageConfig?
    public let rootDisk: BuiltRootDiskConfig?
    public let runtime: SandboxRuntimeName?
    public let cpus: Int
    public let maxCpus: Int?
    public let memoryMib: Int
    public let maxMemoryMib: Int?
    public let memory64: Bool?
    public let hostname: String
    public let workdir: String?
    public let shell: String
    public let user: String?
    public let env: [String: String]
    public let labels: [String: String]
    public let rlimits: [ExecRlimit]
    public let entrypoint: [String]?
    public let cmd: [String]?
    public let `init`: BuiltInitConfig?
    public let scripts: [String: String]
    public let patches: [BuiltPatch]
    public let volumes: [VolumeMount]
    public let network: NetworkConfig
    public let registry: BuiltRegistryConfig?
    public let pullPolicy: PullPolicy?
    public let security: SecurityProfile
    public let logLevel: LogLevel?
    public let quietLogs: Bool
    public let ephemeral: Bool
    /// Explicit sampling interval in ms; `nil` when unset or disabled (see ``metricsSampleDisabled``).
    public let metricsSampleIntervalMs: Int?
    /// `true` when `disableMetricsSample()` was explicitly requested (encoded as `"metricsSampleIntervalMs": null`).
    public let metricsSampleDisabled: Bool
    public let replace: Bool
    public let replaceTimeoutMs: Int?
    public let maxDurationSeconds: Int?
    public let idleTimeoutSeconds: Int?
    public let recordEvents: [EventRecordingSelector]?

    public init(
        name: String,
        image: String? = nil,
        imageConfig: BuiltImageConfig? = nil,
        rootDisk: BuiltRootDiskConfig? = nil,
        runtime: SandboxRuntimeName? = nil,
        cpus: Int = 1,
        maxCpus: Int? = nil,
        memoryMib: Int = 256,
        maxMemoryMib: Int? = nil,
        memory64: Bool? = nil,
        hostname: String? = nil,
        workdir: String? = nil,
        shell: String = "/bin/sh",
        user: String? = nil,
        env: [String: String] = [:],
        labels: [String: String] = [:],
        rlimits: [ExecRlimit] = [],
        entrypoint: [String]? = nil,
        cmd: [String]? = nil,
        initConfig: BuiltInitConfig? = nil,
        scripts: [String: String] = [:],
        patches: [BuiltPatch] = [],
        volumes: [VolumeMount] = [],
        network: NetworkConfig = NetworkConfig(),
        registry: BuiltRegistryConfig? = nil,
        pullPolicy: PullPolicy? = nil,
        security: SecurityProfile = .default,
        logLevel: LogLevel? = nil,
        quietLogs: Bool = false,
        ephemeral: Bool = false,
        metricsSampleIntervalMs: Int? = nil,
        metricsSampleDisabled: Bool = false,
        replace: Bool = false,
        replaceTimeoutMs: Int? = nil,
        maxDurationSeconds: Int? = nil,
        idleTimeoutSeconds: Int? = nil,
        recordEvents: [EventRecordingSelector]? = nil
    ) {
        self.name = name
        self.image = image
        self.imageConfig = imageConfig
        self.rootDisk = rootDisk
        self.runtime = runtime
        self.cpus = cpus
        self.maxCpus = maxCpus
        self.memoryMib = memoryMib
        self.maxMemoryMib = maxMemoryMib
        self.memory64 = memory64
        self.hostname = hostname ?? name
        self.workdir = workdir
        self.shell = shell
        self.user = user
        self.env = env
        self.labels = labels
        self.rlimits = rlimits
        self.entrypoint = entrypoint
        self.cmd = cmd
        self.`init` = initConfig
        self.scripts = scripts
        self.patches = patches
        self.volumes = volumes
        self.network = network
        self.registry = registry
        self.pullPolicy = pullPolicy
        self.security = security
        self.logLevel = logLevel
        self.quietLogs = quietLogs
        self.ephemeral = ephemeral
        self.metricsSampleIntervalMs = metricsSampleDisabled ? nil : metricsSampleIntervalMs
        self.metricsSampleDisabled = metricsSampleDisabled
        self.replace = replace
        self.replaceTimeoutMs = replaceTimeoutMs
        self.maxDurationSeconds = maxDurationSeconds
        self.idleTimeoutSeconds = idleTimeoutSeconds
        self.recordEvents = recordEvents
    }

    private enum CodingKeys: String, CodingKey {
        case name
        case image
        case imageConfig
        case rootDisk
        case runtime
        case cpus
        case maxCpus
        case memoryMib
        case maxMemoryMib
        case memory64
        case hostname
        case workdir
        case shell
        case user
        case env
        case labels
        case rlimits
        case entrypoint
        case cmd
        case `init`
        case scripts
        case patches
        case volumes
        case network
        case registry
        case pullPolicy
        case security
        case logLevel
        case quietLogs
        case ephemeral
        case metricsSampleIntervalMs
        case replace
        case replaceTimeoutMs
        case maxDurationSeconds
        case idleTimeoutSeconds
        case recordEvents
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let name = try c.decode(String.self, forKey: .name)
        self.name = name
        self.image = try c.decodeIfPresent(String.self, forKey: .image)
        self.imageConfig = try c.decodeIfPresent(BuiltImageConfig.self, forKey: .imageConfig)
        self.rootDisk = try c.decodeIfPresent(BuiltRootDiskConfig.self, forKey: .rootDisk)
        self.runtime = try c.decodeIfPresent(SandboxRuntimeName.self, forKey: .runtime)
        self.cpus = try c.decodeIfPresent(Int.self, forKey: .cpus) ?? 1
        self.maxCpus = try c.decodeIfPresent(Int.self, forKey: .maxCpus)
        self.memoryMib = try c.decodeIfPresent(Int.self, forKey: .memoryMib) ?? 256
        self.maxMemoryMib = try c.decodeIfPresent(Int.self, forKey: .maxMemoryMib)
        self.memory64 = try c.decodeIfPresent(Bool.self, forKey: .memory64)
        self.hostname = try c.decodeIfPresent(String.self, forKey: .hostname) ?? name
        self.workdir = try c.decodeIfPresent(String.self, forKey: .workdir)
        self.shell = try c.decodeIfPresent(String.self, forKey: .shell) ?? "/bin/sh"
        self.user = try c.decodeIfPresent(String.self, forKey: .user)
        self.env = try c.decodeIfPresent([String: String].self, forKey: .env) ?? [:]
        self.labels = try c.decodeIfPresent([String: String].self, forKey: .labels) ?? [:]
        self.rlimits = try c.decodeIfPresent([ExecRlimit].self, forKey: .rlimits) ?? []
        self.entrypoint = try c.decodeIfPresent([String].self, forKey: .entrypoint)
        self.cmd = try c.decodeIfPresent([String].self, forKey: .cmd)
        self.`init` = try c.decodeIfPresent(BuiltInitConfig.self, forKey: .`init`)
        self.scripts = try c.decodeIfPresent([String: String].self, forKey: .scripts) ?? [:]
        self.patches = try c.decodeIfPresent([BuiltPatch].self, forKey: .patches) ?? []
        self.volumes = try c.decodeIfPresent([VolumeMount].self, forKey: .volumes) ?? []
        self.network = try c.decodeIfPresent(NetworkConfig.self, forKey: .network) ?? NetworkConfig()
        self.registry = try c.decodeIfPresent(BuiltRegistryConfig.self, forKey: .registry)
        self.pullPolicy = try c.decodeIfPresent(PullPolicy.self, forKey: .pullPolicy)
        self.security = try c.decodeIfPresent(SecurityProfile.self, forKey: .security) ?? .default
        self.logLevel = try c.decodeIfPresent(LogLevel.self, forKey: .logLevel)
        self.quietLogs = try c.decodeIfPresent(Bool.self, forKey: .quietLogs) ?? false
        self.ephemeral = try c.decodeIfPresent(Bool.self, forKey: .ephemeral) ?? false
        if c.contains(.metricsSampleIntervalMs) {
            if try c.decodeNil(forKey: .metricsSampleIntervalMs) {
                self.metricsSampleIntervalMs = nil
                self.metricsSampleDisabled = true
            } else {
                self.metricsSampleIntervalMs = try c.decode(Int.self, forKey: .metricsSampleIntervalMs)
                self.metricsSampleDisabled = false
            }
        } else {
            self.metricsSampleIntervalMs = nil
            self.metricsSampleDisabled = false
        }
        self.replace = try c.decodeIfPresent(Bool.self, forKey: .replace) ?? false
        self.replaceTimeoutMs = try c.decodeIfPresent(Int.self, forKey: .replaceTimeoutMs)
        self.maxDurationSeconds = try c.decodeIfPresent(Int.self, forKey: .maxDurationSeconds)
        self.idleTimeoutSeconds = try c.decodeIfPresent(Int.self, forKey: .idleTimeoutSeconds)
        self.recordEvents = try c.decodeIfPresent([EventRecordingSelector].self, forKey: .recordEvents)
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(name, forKey: .name)
        try c.encodeIfPresent(image, forKey: .image)
        try c.encodeIfPresent(imageConfig, forKey: .imageConfig)
        try c.encodeIfPresent(rootDisk, forKey: .rootDisk)
        try c.encodeIfPresent(runtime, forKey: .runtime)
        try c.encode(cpus, forKey: .cpus)
        try c.encodeIfPresent(maxCpus, forKey: .maxCpus)
        try c.encode(memoryMib, forKey: .memoryMib)
        try c.encodeIfPresent(maxMemoryMib, forKey: .maxMemoryMib)
        try c.encodeIfPresent(memory64, forKey: .memory64)
        try c.encode(hostname, forKey: .hostname)
        try c.encodeIfPresent(workdir, forKey: .workdir)
        try c.encode(shell, forKey: .shell)
        try c.encodeIfPresent(user, forKey: .user)
        try c.encode(env, forKey: .env)
        try c.encode(labels, forKey: .labels)
        try c.encode(rlimits, forKey: .rlimits)
        try c.encodeIfPresent(entrypoint, forKey: .entrypoint)
        try c.encodeIfPresent(cmd, forKey: .cmd)
        try c.encodeIfPresent(`init`, forKey: .`init`)
        try c.encode(scripts, forKey: .scripts)
        try c.encode(patches, forKey: .patches)
        try c.encode(volumes, forKey: .volumes)
        try c.encode(network, forKey: .network)
        try c.encodeIfPresent(registry, forKey: .registry)
        try c.encodeIfPresent(pullPolicy, forKey: .pullPolicy)
        try c.encode(security, forKey: .security)
        try c.encodeIfPresent(logLevel, forKey: .logLevel)
        try c.encode(quietLogs, forKey: .quietLogs)
        try c.encode(ephemeral, forKey: .ephemeral)
        if metricsSampleDisabled {
            try c.encodeNil(forKey: .metricsSampleIntervalMs)
        } else if let interval = metricsSampleIntervalMs {
            try c.encode(interval, forKey: .metricsSampleIntervalMs)
        }
        try c.encode(replace, forKey: .replace)
        try c.encodeIfPresent(replaceTimeoutMs, forKey: .replaceTimeoutMs)
        try c.encodeIfPresent(maxDurationSeconds, forKey: .maxDurationSeconds)
        try c.encodeIfPresent(idleTimeoutSeconds, forKey: .idleTimeoutSeconds)
        if let recordEvents, !recordEvents.isEmpty {
            try c.encode(recordEvents, forKey: .recordEvents)
        }
    }
}

/// Fluent builder for creating, connecting to, or resuming a ``Sandbox``.
public final class SandboxBuilder: @unchecked Sendable {
    private let lock = NSLock()

    private let _name: String
    private var _image: String?
    private var _imageConfig: BuiltImageConfig?
    private var _rootDisk: BuiltRootDiskConfig?
    private var _runtime: SandboxRuntimeName?
    private var _cpus: Int = 1
    private var _maxCpus: Int?
    private var _memoryMib: Int = 256
    private var _maxMemoryMib: Int?
    private var _memory64: Bool?
    private var _hostname: String?
    private var _workdir: String?
    private var _shell: String = "/bin/sh"
    private var _user: String?
    private var _env: [String: String] = [:]
    private var _labels: [String: String] = [:]
    private var _rlimits: [ExecRlimit] = []
    private var _entrypoint: [String]?
    private var _cmd: [String]?
    private var _initConfig: BuiltInitConfig?
    private var _scripts: [String: String] = [:]
    private var _patches: [BuiltPatch] = []
    private var _volumes: [VolumeMount] = []
    private var _networkBuilder = NetworkBuilder()
    private var _registryConfig: BuiltRegistryConfig?
    private var _pullPolicy: PullPolicy?
    private var _security: SecurityProfile = .default
    private var _logLevel: LogLevel?
    private var _quietLogs = false
    private var _ephemeral = false
    private var _metricsSampleIntervalMs: Int?
    private var _metricsSampleDisabled = false
    private var _replace = false
    private var _replaceTimeoutMs: Int?
    private var _maxDurationSeconds: Int?
    private var _idleTimeoutSeconds: Int?
    private var _recordEvents: [EventRecordingSelector]?
    private var _engine: (any SandboxEngine)?

    public init(_ name: String = "sandbox") {
        self._name = name
    }

    private func withLock<T>(_ body: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }

    /// Inject a custom ``SandboxEngine`` (useful for testing or remote backends).
    @discardableResult
    public func engine(_ engine: any SandboxEngine) -> Self {
        withLock { _engine = engine }
        return self
    }

    @discardableResult
    public func image(_ ref: String) -> Self {
        withLock { _image = ref }
        return self
    }

    @discardableResult
    public func image(_ url: URL) -> Self {
        withLock { _image = url.absoluteString }
        return self
    }

    @discardableResult
    public func imageWith(_ configure: (ImageBuilder) -> ImageBuilder) -> Self {
        let built = configure(ImageBuilder()).build()
        withLock {
            _imageConfig = built
            if let ref = built.reference { _image = ref }
            if let rd = built.rootDisk { _rootDisk = rd }
        }
        return self
    }

    @discardableResult
    public func rootDisk(_ size: Mebibytes) -> Self {
        withLock { _rootDisk = RootDiskBuilder().tmpfs().size(size).build() }
        return self
    }

    @discardableResult
    public func rootDisk(_ configure: (RootDiskBuilder) -> RootDiskBuilder) -> Self {
        let built = configure(RootDiskBuilder()).build()
        withLock { _rootDisk = built }
        return self
    }

    @discardableResult
    public func cpus(_ count: Int) -> Self {
        withLock { _cpus = count }
        return self
    }

    @discardableResult
    public func maxCpus(_ count: Int) -> Self {
        withLock { _maxCpus = count }
        return self
    }

    @discardableResult
    public func memory(_ size: Mebibytes) -> Self {
        withLock { _memoryMib = size.mib }
        return self
    }

    @discardableResult
    public func maxMemory(_ size: Mebibytes) -> Self {
        withLock { _maxMemoryMib = size.mib }
        return self
    }

    @discardableResult
    public func memory64(_ enabled: Bool) -> Self {
        withLock { _memory64 = enabled }
        return self
    }

    @discardableResult
    public func runtime(_ runtime: SandboxRuntimeName) -> Self {
        withLock { _runtime = runtime }
        return self
    }

    @discardableResult
    public func hostname(_ name: String) -> Self {
        withLock { _hostname = name }
        return self
    }

    @discardableResult
    public func workdir(_ path: String) -> Self {
        withLock { _workdir = path }
        return self
    }

    @discardableResult
    public func shell(_ path: String) -> Self {
        withLock { _shell = path }
        return self
    }

    @discardableResult
    public func user(_ user: String) -> Self {
        withLock { _user = user }
        return self
    }

    @discardableResult
    public func env(_ key: String, _ value: String) -> Self {
        withLock { _env[key] = value }
        return self
    }

    @discardableResult
    public func envs(_ vars: [String: String]) -> Self {
        withLock {
            for (k, v) in vars { _env[k] = v }
        }
        return self
    }

    @discardableResult
    public func label(_ key: String, _ value: String) -> Self {
        withLock { _labels[key] = value }
        return self
    }

    @discardableResult
    public func labels(_ labels: [String: String]) -> Self {
        withLock {
            for (k, v) in labels { _labels[k] = v }
        }
        return self
    }

    @discardableResult
    public func rlimit(_ resource: String, _ limit: Int) -> Self {
        withLock {
            _rlimits.append(ExecRlimit(resource: resource.lowercased(), soft: limit, hard: limit))
        }
        return self
    }

    @discardableResult
    public func rlimitRange(_ resource: String, soft: Int, hard: Int) -> Self {
        withLock {
            _rlimits.append(ExecRlimit(resource: resource.lowercased(), soft: soft, hard: hard))
        }
        return self
    }

    @discardableResult
    public func entrypoint(_ argv: [String]) -> Self {
        withLock { _entrypoint = argv }
        return self
    }

    @discardableResult
    public func cmd(_ argv: [String]) -> Self {
        withLock { _cmd = argv }
        return self
    }

    @discardableResult
    public func `init`(_ cmd: String, args: [String] = []) -> Self {
        withLock { _initConfig = BuiltInitConfig(cmd: cmd, args: args, env: [:]) }
        return self
    }

    @discardableResult
    public func initWith(_ cmd: String, _ configure: (InitOptionsBuilder) -> InitOptionsBuilder) -> Self {
        let built = configure(InitOptionsBuilder()).build(cmd: cmd)
        withLock { _initConfig = built }
        return self
    }

    @discardableResult
    public func script(_ name: String, _ content: String) -> Self {
        withLock { _scripts[name] = content }
        return self
    }

    @discardableResult
    public func scripts(_ scripts: [String: String]) -> Self {
        withLock {
            for (k, v) in scripts { _scripts[k] = v }
        }
        return self
    }

    @discardableResult
    public func patch(_ configure: (PatchBuilder) -> PatchBuilder) -> Self {
        let built = configure(PatchBuilder()).build()
        withLock { _patches.append(contentsOf: built) }
        return self
    }

    @discardableResult
    public func volume(_ guestPath: String, _ configure: (MountBuilder) -> MountBuilder) -> Self {
        let built = configure(MountBuilder(guestPath: guestPath)).build()
        withLock { _volumes.append(built) }
        return self
    }

    @discardableResult
    public func disableNetwork() -> Self {
        withLock { _ = _networkBuilder.enabled(false) }
        return self
    }

    @discardableResult
    public func interceptTls() -> Self {
        withLock { _ = _networkBuilder.tls { $0 } }
        return self
    }

    @discardableResult
    public func network(_ configure: (NetworkBuilder) -> NetworkBuilder) -> Self {
        withLock { _networkBuilder = configure(_networkBuilder) }
        return self
    }

    @discardableResult
    public func proxy(_ configure: (OutboundProxyBuilder) -> any OutboundProxySpec) -> Self {
        withLock { _ = _networkBuilder.proxy(configure) }
        return self
    }

    @discardableResult
    public func port(_ host: Int, _ guest: Int) -> Self {
        withLock { _ = _networkBuilder.port(host, guest) }
        return self
    }

    @discardableResult
    public func portBind(_ bind: String, _ host: Int, _ guest: Int) -> Self {
        withLock { _ = _networkBuilder.portBind(bind, host, guest) }
        return self
    }

    @discardableResult
    public func portUdp(_ host: Int, _ guest: Int) -> Self {
        withLock { _ = _networkBuilder.portUdp(host, guest) }
        return self
    }

    @discardableResult
    public func portUdpBind(_ bind: String, _ host: Int, _ guest: Int) -> Self {
        withLock { _ = _networkBuilder.portUdpBind(bind, host, guest) }
        return self
    }

    @discardableResult
    public func secret(_ configure: (SecretBuilder) -> SecretBuilder) -> Self {
        withLock { _ = _networkBuilder.secret(configure) }
        return self
    }

    @discardableResult
    public func secretEnv(_ envVar: String, value: String, allowedHost: String) -> Self {
        withLock { _ = _networkBuilder.secretEnv(envVar, value: value, allowedHost: allowedHost) }
        return self
    }

    @discardableResult
    public func registry(_ configure: (RegistryConfigBuilder) -> RegistryConfigBuilder) -> Self {
        let built = configure(RegistryConfigBuilder()).build()
        withLock { _registryConfig = built }
        return self
    }

    @discardableResult
    public func pullPolicy(_ policy: PullPolicy) -> Self {
        withLock { _pullPolicy = policy }
        return self
    }

    @discardableResult
    public func security(_ profile: SecurityProfile) -> Self {
        withLock { _security = profile }
        return self
    }

    @discardableResult
    public func logLevel(_ level: LogLevel) -> Self {
        withLock { _logLevel = level }
        return self
    }

    @discardableResult
    public func quietLogs() -> Self {
        withLock { _quietLogs = true }
        return self
    }

    @discardableResult
    public func ephemeral(_ enabled: Bool) -> Self {
        withLock { _ephemeral = enabled }
        return self
    }

    @discardableResult
    public func metricsSampleIntervalMs(_ ms: Int) -> Self {
        withLock {
            _metricsSampleDisabled = false
            _metricsSampleIntervalMs = ms
        }
        return self
    }

    @discardableResult
    public func disableMetricsSample() -> Self {
        withLock {
            _metricsSampleDisabled = true
            _metricsSampleIntervalMs = nil
        }
        return self
    }

    @discardableResult
    public func replace() -> Self {
        withLock { _replace = true }
        return self
    }

    @discardableResult
    public func replaceWithTimeout(_ timeoutMs: Int) -> Self {
        withLock {
            _replace = true
            _replaceTimeoutMs = timeoutMs
        }
        return self
    }

    @discardableResult
    public func maxDurationSeconds(_ secs: Int) -> Self {
        withLock { _maxDurationSeconds = secs }
        return self
    }

    @discardableResult
    public func idleTimeoutSeconds(_ secs: Int) -> Self {
        withLock { _idleTimeoutSeconds = secs }
        return self
    }

    /// Record structured sandbox events for the specified categories (local Linux/macOS runtimes).
    @discardableResult
    public func recordEvents(_ categories: [EventCategory]) -> Self {
        withLock { _recordEvents = categories.map { .category($0) } }
        return self
    }

    /// Record structured sandbox events matching explicit selectors or filters.
    @discardableResult
    public func recordEventFilters(_ filters: [EventRecordingSelector]) -> Self {
        withLock { _recordEvents = filters }
        return self
    }

    /// Build the immutable, wire-serializable ``SandboxConfig`` without starting the sandbox.
    public func build() -> SandboxConfig {
        withLock {
            let netCfg = _networkBuilder.build()
            var mergedEnv = _env
            for sec in netCfg.secrets where !sec.envVar.isEmpty {
                if mergedEnv[sec.envVar] == nil {
                    mergedEnv[sec.envVar] = sec.placeholder
                }
            }
            return SandboxConfig(
                name: _name,
                image: _image,
                imageConfig: _imageConfig,
                rootDisk: _rootDisk,
                runtime: _runtime,
                cpus: _cpus,
                maxCpus: _maxCpus,
                memoryMib: _memoryMib,
                maxMemoryMib: _maxMemoryMib,
                memory64: _memory64,
                hostname: _hostname ?? _name,
                workdir: _workdir,
                shell: _shell,
                user: _user,
                env: mergedEnv,
                labels: _labels,
                rlimits: _rlimits,
                entrypoint: _entrypoint,
                cmd: _cmd,
                initConfig: _initConfig,
                scripts: _scripts,
                patches: _patches,
                volumes: _volumes,
                network: netCfg,
                registry: _registryConfig,
                pullPolicy: _pullPolicy,
                security: _security,
                logLevel: _logLevel,
                quietLogs: _quietLogs,
                ephemeral: _ephemeral,
                metricsSampleIntervalMs: _metricsSampleIntervalMs,
                metricsSampleDisabled: _metricsSampleDisabled,
                replace: _replace,
                replaceTimeoutMs: _replaceTimeoutMs,
                maxDurationSeconds: _maxDurationSeconds,
                idleTimeoutSeconds: _idleTimeoutSeconds,
                recordEvents: _recordEvents
            )
        }
    }

    private func resolvedEngine() throws -> any SandboxEngine {
        if let explicit = withLock({ _engine }) {
            return explicit
        }
        return try Sandbox.requireDefaultEngine()
    }

    /// Create and boot a new ``Sandbox``.
    public func create() async throws -> Sandbox {
        let cfg = build()
        _ = try RustCore.buildSandboxConfig(cfg)
        let engine = try resolvedEngine()
        let created = try await engine.createSandbox(config: cfg)
        return Sandbox(
            id: created.sandboxId,
            name: created.name,
            agentVersion: created.agentVersion,
            inWorker: created.inWorker,
            engine: engine
        )
    }

    /// Connect to an existing running sandbox with the same name, or create it if absent.
    public func connectOrCreate() async throws -> Sandbox {
        let cfg = build()
        _ = try RustCore.buildSandboxConfig(cfg)
        let engine = try resolvedEngine()
        if let existing = try await engine.findRunningSandbox(name: cfg.name) {
            return Sandbox(
                id: existing.sandboxId,
                name: existing.name,
                agentVersion: existing.agentVersion,
                inWorker: existing.inWorker,
                engine: engine
            )
        }
        let created = try await engine.createSandbox(config: cfg)
        return Sandbox(
            id: created.sandboxId,
            name: created.name,
            agentVersion: created.agentVersion,
            inWorker: created.inWorker,
            engine: engine
        )
    }
}
