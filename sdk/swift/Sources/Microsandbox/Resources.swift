import Foundation

// MARK: - Volumes

/// Metadata describing a named Microsandbox volume.
public struct VolumeInfo: Sendable, Equatable, Codable {
    public let id: String
    public let name: String
    public let kind: VolumeKind
    public let isDefault: Bool
    public let quotaMib: Int?
    public let usedBytes: Int64?
    public let capacityBytes: Int64?
    public let diskFormat: String?
    public let diskFstype: String?
    public let labels: [String: String]
    public let createdAt: Date?

    public init(
        id: String,
        name: String,
        kind: VolumeKind = .dir,
        isDefault: Bool = false,
        quotaMib: Int? = nil,
        usedBytes: Int64? = nil,
        capacityBytes: Int64? = nil,
        diskFormat: String? = nil,
        diskFstype: String? = nil,
        labels: [String: String] = [:],
        createdAt: Date? = nil
    ) {
        self.id = id
        self.name = name
        self.kind = kind
        self.isDefault = isDefault
        self.quotaMib = quotaMib
        self.usedBytes = usedBytes
        self.capacityBytes = capacityBytes
        self.diskFormat = diskFormat
        self.diskFstype = diskFstype
        self.labels = labels
        self.createdAt = createdAt
    }

    private enum CodingKeys: String, CodingKey {
        case id, name, kind, isDefault, quotaMib, usedBytes, capacityBytes
        case diskFormat, diskFstype, labels, createdAt
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decode(String.self, forKey: .id)
        self.name = try c.decode(String.self, forKey: .name)
        self.kind = try c.decodeIfPresent(VolumeKind.self, forKey: .kind) ?? .dir
        self.isDefault = try c.decodeIfPresent(Bool.self, forKey: .isDefault) ?? false
        self.quotaMib = try c.decodeIfPresent(Int.self, forKey: .quotaMib)
        self.usedBytes = try c.decodeIfPresent(Int64.self, forKey: .usedBytes)
        self.capacityBytes = try c.decodeIfPresent(Int64.self, forKey: .capacityBytes)
        self.diskFormat = try c.decodeIfPresent(String.self, forKey: .diskFormat)
        self.diskFstype = try c.decodeIfPresent(String.self, forKey: .diskFstype)
        if let dict = try? c.decode([String: String].self, forKey: .labels) {
            self.labels = dict
        } else if let pairs = try? c.decode([[String]].self, forKey: .labels) {
            var map: [String: String] = [:]
            for pair in pairs where pair.count >= 2 {
                map[pair[0]] = pair[1]
            }
            self.labels = map
        } else {
            self.labels = [:]
        }
        self.createdAt = try c.decodeIfPresent(Date.self, forKey: .createdAt)
    }
}

/// Wire request for creating a named volume.
public struct VolumeCreateRequest: Sendable, Codable, Equatable {
    public let name: String
    public let kind: VolumeKind
    public let quotaMib: Int?
    public let sizeMib: Int?
    public let format: String?
    public let fstype: String?
    public let labels: [String: String]

    public init(
        name: String,
        kind: VolumeKind = .dir,
        quotaMib: Int? = nil,
        sizeMib: Int? = nil,
        format: String? = nil,
        fstype: String? = nil,
        labels: [String: String] = [:]
    ) {
        self.name = name
        self.kind = kind
        self.quotaMib = quotaMib
        self.sizeMib = sizeMib
        self.format = format
        self.fstype = fstype
        self.labels = labels
    }
}

/// Fluent builder for creating a named ``Volume``.
public final class VolumeBuilder: @unchecked Sendable {
    private let lock = NSLock()
    private let _name: String
    private var _kind: VolumeKind = .dir
    private var _quotaMib: Int?
    private var _sizeMib: Int?
    private var _format: String?
    private var _fstype: String?
    private var _labels: [String: String] = [:]
    private var _engine: (any SandboxEngine)?

    public init(_ name: String) {
        self._name = name
    }

    private func withLock<T>(_ body: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }

    @discardableResult public func engine(_ engine: any SandboxEngine) -> Self {
        withLock { _engine = engine }
        return self
    }

    @discardableResult public func directory() -> Self {
        withLock { _kind = .dir }
        return self
    }

    @discardableResult public func disk() -> Self {
        withLock { _kind = .disk }
        return self
    }

    @discardableResult public func kind(_ kind: VolumeKind) -> Self {
        withLock { _kind = kind }
        return self
    }

    @discardableResult public func quota(_ size: Mebibytes) -> Self {
        withLock { _quotaMib = size.mib }
        return self
    }

    @discardableResult public func size(_ size: Mebibytes) -> Self {
        withLock { _sizeMib = size.mib }
        return self
    }

    @discardableResult public func format(_ format: String) -> Self {
        withLock { _format = format }
        return self
    }

    @discardableResult public func fstype(_ fstype: String) -> Self {
        withLock { _fstype = fstype }
        return self
    }

    @discardableResult public func label(_ key: String, _ value: String) -> Self {
        withLock { _labels[key] = value }
        return self
    }

    @discardableResult public func labels(_ labels: [String: String]) -> Self {
        withLock {
            for (k, v) in labels { _labels[k] = v }
        }
        return self
    }

    public func build() -> VolumeCreateRequest {
        withLock {
            VolumeCreateRequest(
                name: _name,
                kind: _kind,
                quotaMib: _quotaMib,
                sizeMib: _sizeMib,
                format: _format,
                fstype: _fstype,
                labels: _labels
            )
        }
    }

    public func create() async throws -> Volume {
        let req = build()
        _ = try RustCore.buildVolumeConfig(req)
        let engine = try withLock({ _engine }) ?? Sandbox.requireDefaultEngine()
        let info = try await engine.createVolume(req)
        return Volume(info: info, engine: engine)
    }
}

/// Handle to a named Microsandbox volume.
public final class Volume: Sendable {
    public let id: String
    public let name: String
    public let kind: VolumeKind
    public let cachedInfo: VolumeInfo
    private let engine: any SandboxEngine

    public init(info: VolumeInfo, engine: any SandboxEngine) {
        self.id = info.id
        self.name = info.name
        self.kind = info.kind
        self.cachedInfo = info
        self.engine = engine
    }

    public static func builder(_ name: String) -> VolumeBuilder {
        VolumeBuilder(name)
    }

    public static func get(_ name: String, engine: (any SandboxEngine)? = nil) async throws -> Volume {
        let resolved = try engine ?? Sandbox.requireDefaultEngine()
        let info = try await resolved.getVolume(name: name)
        return Volume(info: info, engine: resolved)
    }

    public static func list(engine: (any SandboxEngine)? = nil) async throws -> [Volume] {
        let resolved = try engine ?? Sandbox.requireDefaultEngine()
        let infos = try await resolved.listVolumes()
        return infos.map { Volume(info: $0, engine: resolved) }
    }

    public static func remove(_ name: String, engine: (any SandboxEngine)? = nil) async throws {
        let resolved = try engine ?? Sandbox.requireDefaultEngine()
        try await resolved.removeVolume(name: name)
    }

    public func info() async throws -> VolumeInfo {
        try await engine.getVolume(name: name)
    }

    public func destroy() async throws {
        try await engine.removeVolume(name: name)
    }
}

// MARK: - Snapshots & RestoreBuilder

/// Guest filesystem flush behavior during snapshot capture.
public enum SnapshotGuestFlush: String, Sendable, Codable, Hashable {
    case auto
    case required
    case skip
}

/// Options controlling snapshot capture.
public struct SnapshotCaptureOptions: Sendable, Codable, Equatable {
    public var name: String?
    public var full: Bool?
    public var recordIntegrity: Bool?
    public var guestFlush: SnapshotGuestFlush?
    public var labels: [String: String]?

    public init(
        name: String? = nil,
        full: Bool? = nil,
        recordIntegrity: Bool? = nil,
        guestFlush: SnapshotGuestFlush? = nil,
        labels: [String: String]? = nil
    ) {
        self.name = name
        self.full = full
        self.recordIntegrity = recordIntegrity
        self.guestFlush = guestFlush
        self.labels = labels
    }
}

/// Snapshot capture scope.
public enum SnapshotScope: String, Sendable, Codable, Hashable {
    case full
    case disk
}

/// Metadata stored with a sandbox snapshot.
public struct SnapshotMetadata: Sendable, Codable, Equatable {
    public let id: String
    public let group: String
    public let name: String
    public let sourceSandbox: String
    public let sizeBytes: Int64
    public let scope: SnapshotScope
    public let labels: [String: String]
    public let createdAt: String
    public let config: SandboxConfig

    public init(
        id: String,
        group: String,
        name: String,
        sourceSandbox: String,
        sizeBytes: Int64,
        scope: SnapshotScope = .full,
        labels: [String: String] = [:],
        createdAt: String,
        config: SandboxConfig
    ) {
        self.id = id
        self.group = group
        self.name = name
        self.sourceSandbox = sourceSandbox
        self.sizeBytes = sizeBytes
        self.scope = scope
        self.labels = labels
        self.createdAt = createdAt
        self.config = config
    }
}

/// Result returned by ``Sandbox/snapshot(_:)`` and ``Sandbox/snapshotWith(_:_:)``.
public struct SnapshotCreateResult: Sendable {
    public let group: String
    public let name: String
    public let sizeBytes: Int64
    public let snapshot: Snapshot

    public init(group: String, name: String, sizeBytes: Int64, snapshot: Snapshot) {
        self.group = group
        self.name = name
        self.sizeBytes = sizeBytes
        self.snapshot = snapshot
    }
}

/// Handle to a captured sandbox snapshot.
public final class Snapshot: Sendable {
    public let id: String
    public let group: String
    public let name: String
    public let metadata: SnapshotMetadata
    internal let engine: any SandboxEngine

    public init(metadata: SnapshotMetadata, engine: any SandboxEngine) {
        self.id = metadata.id
        self.group = metadata.group
        self.name = metadata.name
        self.metadata = metadata
        self.engine = engine
    }

    public static func get(_ nameOrGroup: String, engine: (any SandboxEngine)? = nil) async throws -> Snapshot {
        let resolved = try engine ?? Sandbox.requireDefaultEngine()
        let meta = try await resolved.getSnapshot(name: nameOrGroup)
        return Snapshot(metadata: meta, engine: resolved)
    }

    public static func list(engine: (any SandboxEngine)? = nil) async throws -> [Snapshot] {
        let resolved = try engine ?? Sandbox.requireDefaultEngine()
        let metas = try await resolved.listSnapshots()
        return metas.map { Snapshot(metadata: $0, engine: resolved) }
    }

    public static func remove(_ nameOrGroup: String, engine: (any SandboxEngine)? = nil) async throws {
        let resolved = try engine ?? Sandbox.requireDefaultEngine()
        try await resolved.removeSnapshot(name: nameOrGroup)
    }

    public func destroy() async throws {
        try await engine.removeSnapshotById(id: id)
    }
}

/// Wire-serializable overrides applied when restoring a ``Snapshot``.
public struct RestoreOverrides: Sendable, Codable, Equatable {
    public var name: String?
    public var hostname: String?
    public var workdir: String?
    public var shell: String?
    public var entrypoint: [String]?
    public var cmd: [String]?
    public var env: [String: String]
    public var labels: [String: String]
    public var cpus: Int?
    public var memoryMib: Int?
    public var maxCpus: Int?
    public var maxMemoryMib: Int?
    public var runtime: SandboxRuntimeName?
    public var disableNetwork: Bool?
    public var networkPolicy: BuiltNetworkPolicy?
    public var proxy: OutboundProxy?
    public var security: SecurityProfile?
    public var maxDurationSeconds: Int?
    public var idleTimeoutSeconds: Int?
    public var diskOnly: Bool?

    public init(
        name: String? = nil,
        hostname: String? = nil,
        workdir: String? = nil,
        shell: String? = nil,
        entrypoint: [String]? = nil,
        cmd: [String]? = nil,
        env: [String: String] = [:],
        labels: [String: String] = [:],
        cpus: Int? = nil,
        memoryMib: Int? = nil,
        maxCpus: Int? = nil,
        maxMemoryMib: Int? = nil,
        runtime: SandboxRuntimeName? = nil,
        disableNetwork: Bool? = nil,
        networkPolicy: BuiltNetworkPolicy? = nil,
        proxy: OutboundProxy? = nil,
        security: SecurityProfile? = nil,
        maxDurationSeconds: Int? = nil,
        idleTimeoutSeconds: Int? = nil,
        diskOnly: Bool? = nil
    ) {
        self.name = name
        self.hostname = hostname
        self.workdir = workdir
        self.shell = shell
        self.entrypoint = entrypoint
        self.cmd = cmd
        self.env = env
        self.labels = labels
        self.cpus = cpus
        self.memoryMib = memoryMib
        self.maxCpus = maxCpus
        self.maxMemoryMib = maxMemoryMib
        self.runtime = runtime
        self.disableNetwork = disableNetwork
        self.networkPolicy = networkPolicy
        self.proxy = proxy
        self.security = security
        self.maxDurationSeconds = maxDurationSeconds
        self.idleTimeoutSeconds = idleTimeoutSeconds
        self.diskOnly = diskOnly
    }
}

/// Fluent builder for restoring a ``Sandbox`` from a ``Snapshot``.
public final class RestoreBuilder: @unchecked Sendable {
    private let lock = NSLock()
    private let snapshotId: String
    private let engine: any SandboxEngine
    private var overrides = RestoreOverrides()

    public init(snapshot: Snapshot, engine: any SandboxEngine) {
        self.snapshotId = snapshot.id
        self.engine = engine
    }

    public init(snapshotId: String, engine: any SandboxEngine) {
        self.snapshotId = snapshotId
        self.engine = engine
    }

    private func mutate(_ body: (inout RestoreOverrides) -> Void) -> Self {
        lock.lock()
        defer { lock.unlock() }
        body(&overrides)
        return self
    }

    @discardableResult public func name(_ name: String) -> Self { mutate { $0.name = name } }
    @discardableResult public func hostname(_ hostname: String) -> Self { mutate { $0.hostname = hostname } }
    @discardableResult public func workdir(_ path: String) -> Self { mutate { $0.workdir = path } }
    @discardableResult public func shell(_ shell: String) -> Self { mutate { $0.shell = shell } }
    @discardableResult public func entrypoint(_ argv: [String]) -> Self { mutate { $0.entrypoint = argv } }
    @discardableResult public func cmd(_ argv: [String]) -> Self { mutate { $0.cmd = argv } }
    @discardableResult public func env(_ key: String, _ value: String) -> Self { mutate { $0.env[key] = value } }
    @discardableResult public func envs(_ values: [String: String]) -> Self {
        mutate { for (k, v) in values { $0.env[k] = v } }
    }
    @discardableResult public func label(_ key: String, _ value: String) -> Self { mutate { $0.labels[key] = value } }
    @discardableResult public func labels(_ values: [String: String]) -> Self {
        mutate { for (k, v) in values { $0.labels[k] = v } }
    }
    @discardableResult public func cpus(_ count: Int) -> Self { mutate { $0.cpus = count } }
    @discardableResult public func memory(_ size: Mebibytes) -> Self { mutate { $0.memoryMib = size.mib } }
    @discardableResult public func maxCpus(_ count: Int) -> Self { mutate { $0.maxCpus = count } }
    @discardableResult public func maxMemory(_ size: Mebibytes) -> Self { mutate { $0.maxMemoryMib = size.mib } }
    @discardableResult public func runtime(_ runtime: SandboxRuntimeName) -> Self { mutate { $0.runtime = runtime } }
    @discardableResult public func disableNetwork() -> Self { mutate { $0.disableNetwork = true } }
    @discardableResult public func networkPolicy(_ policy: NetworkPolicy) -> Self { mutate { $0.networkPolicy = policy.spec } }
    @discardableResult public func networkPolicy(_ builder: NetworkPolicyBuilder) -> Self { mutate { $0.networkPolicy = builder.build() } }
    @discardableResult public func proxy(_ configure: (OutboundProxyBuilder) -> any OutboundProxySpec) -> Self {
        let built = configure(OutboundProxyBuilder()).build()
        return mutate { $0.proxy = built }
    }
    @discardableResult public func security(_ profile: SecurityProfile) -> Self { mutate { $0.security = profile } }
    @discardableResult public func maxDurationSeconds(_ secs: Int) -> Self { mutate { $0.maxDurationSeconds = secs } }
    @discardableResult public func idleTimeoutSeconds(_ secs: Int) -> Self { mutate { $0.idleTimeoutSeconds = secs } }
    @discardableResult public func diskOnly() -> Self { mutate { $0.diskOnly = true } }

    public func buildOverrides() -> RestoreOverrides {
        lock.lock()
        defer { lock.unlock() }
        return overrides
    }

    public func restore() async throws -> Sandbox {
        let ov = buildOverrides()
        let created = try await engine.restoreSnapshot(snapshot: snapshotId, overrides: ov)
        return Sandbox(
            id: created.sandboxId,
            name: created.name,
            agentVersion: created.agentVersion,
            inWorker: created.inWorker,
            engine: engine
        )
    }
}

// MARK: - Detached Jobs

/// Execution state of a detached job.
public enum JobState: String, Sendable, Codable, Hashable {
    case starting
    case running
    case exited
    case failed
    case lost
}

/// Output stream source for a detached job log entry.
public enum JobOutputSource: String, Sendable, Codable, Hashable {
    case stdout
    case stderr
    case output
    case stdinError = "stdin_error"
}

/// Point-in-time metadata for a detached job.
public struct JobInfo: Sendable, Codable, Equatable {
    public let id: String
    public let runtimeBootId: String
    public let command: [String]
    public let state: JobState
    public let tty: Bool
    public let stdinClosed: Bool
    public let pid: Int?
    public let createdAt: Int64
    public let startedAt: Int64?
    public let finishedAt: Int64?
    public let exitCode: Int?
    public let timedOut: Bool
    public let error: String?

    public init(
        id: String,
        runtimeBootId: String,
        command: [String],
        state: JobState,
        tty: Bool = false,
        stdinClosed: Bool = false,
        pid: Int? = nil,
        createdAt: Int64,
        startedAt: Int64? = nil,
        finishedAt: Int64? = nil,
        exitCode: Int? = nil,
        timedOut: Bool = false,
        error: String? = nil
    ) {
        self.id = id
        self.runtimeBootId = runtimeBootId
        self.command = command
        self.state = state
        self.tty = tty
        self.stdinClosed = stdinClosed
        self.pid = pid
        self.createdAt = createdAt
        self.startedAt = startedAt
        self.finishedAt = finishedAt
        self.exitCode = exitCode
        self.timedOut = timedOut
        self.error = error
    }
}

/// Paginated list of detached jobs.
public struct JobPage: Sendable, Codable, Equatable {
    public let items: [JobInfo]
    public let nextCursor: String?

    public init(items: [JobInfo], nextCursor: String? = nil) {
        self.items = items
        self.nextCursor = nextCursor
    }
}

/// Terminal exit summary for a detached job.
public struct JobExit: Sendable, Codable, Equatable {
    public let code: Int
    public let success: Bool
    public let timedOut: Bool

    public init(code: Int, success: Bool? = nil, timedOut: Bool = false) {
        self.code = code
        self.success = success ?? (code == 0)
        self.timedOut = timedOut
    }
}

/// One output chunk logged by a detached job.
public struct JobLogEntry: Sendable, Equatable {
    public let timestamp: Int64
    public let source: JobOutputSource
    public let data: Data
    public let cursor: String

    public init(timestamp: Int64, source: JobOutputSource, data: Data, cursor: String) {
        self.timestamp = timestamp
        self.source = source
        self.data = data
        self.cursor = cursor
    }

    public func text() -> String {
        String(decoding: data, as: UTF8.self)
    }
}

/// Filtering options for ``Job/logs(_:)``.
public struct JobLogOptions: Sendable, Codable, Equatable {
    public var tail: Int?
    public var since: Int64?
    public var until: Int64?
    public var sources: [JobOutputSource]?
    public var fromCursor: String?

    public init(
        tail: Int? = nil,
        since: Int64? = nil,
        until: Int64? = nil,
        sources: [JobOutputSource]? = nil,
        fromCursor: String? = nil
    ) {
        self.tail = tail
        self.since = since
        self.until = until
        self.sources = sources
        self.fromCursor = fromCursor
    }
}

/// Builder for filtering detached job listings.
public final class JobListBuilder {
    public private(set) var includeAll = false
    public private(set) var pageSize = 50
    public private(set) var after: String?

    public init() {}

    @discardableResult public func all(_ value: Bool = true) -> Self { includeAll = value; return self }
    @discardableResult public func limit(_ value: Int) -> Self { pageSize = value; return self }
    @discardableResult public func cursor(_ value: String) -> Self { after = value; return self }
}

/// Builder for job attachment options.
public final class JobAttachOptionsBuilder {
    public private(set) var observer = false
    public private(set) var bytes: Int?
    public private(set) var after: String?

    public init() {}

    @discardableResult public func readOnly(_ value: Bool = true) -> Self { observer = value; return self }
    @discardableResult public func replayRecent(_ maxBytes: Int) -> Self {
        bytes = maxBytes
        after = nil
        return self
    }
    @discardableResult public func replayAfter(_ cursor: String) -> Self {
        after = cursor
        bytes = nil
        return self
    }
}

/// Handle to a detached background job running inside a ``Sandbox``.
public final class Job: Sendable {
    public let id: String
    private let sandboxId: String
    private let engine: any SandboxEngine
    private let handleLease: SandboxHandleLease?

    public convenience init(id: String, sandboxId: String, engine: any SandboxEngine) {
        self.init(id: id, sandboxId: sandboxId, engine: engine, handleLease: nil)
    }

    internal init(
        id: String,
        sandboxId: String,
        engine: any SandboxEngine,
        handleLease: SandboxHandleLease?
    ) {
        self.id = id
        self.sandboxId = sandboxId
        self.engine = engine
        self.handleLease = handleLease
    }

    public func inspect() async throws -> JobInfo {
        try await engine.inspectJob(sandboxId: sandboxId, jobId: id)
    }

    public func wait() async throws -> JobExit {
        try await engine.waitJob(sandboxId: sandboxId, jobId: id)
    }

    public func signal(_ signal: Int) async throws {
        try await engine.signalJob(sandboxId: sandboxId, jobId: id, signal: signal)
    }

    public func kill() async throws {
        try await engine.killJob(sandboxId: sandboxId, jobId: id)
    }

    public func logs(_ options: JobLogOptions = JobLogOptions()) async throws -> [JobLogEntry] {
        try await engine.jobLogs(sandboxId: sandboxId, jobId: id, options: options)
    }
}

// MARK: - Observability & Sandbox Status

/// Log entry origin stream.
public enum LogSource: String, Sendable, Codable, Hashable {
    case console
    case stdout
    case stderr
    case output
    case system
}

/// Single log line emitted by a sandbox.
public struct LogEntry: Sendable, Codable, Equatable {
    public let timestamp: Int64
    public let source: LogSource
    public let line: String
    public let sessionId: Int?
    public let cursor: String?

    public init(
        timestamp: Int64,
        source: LogSource,
        line: String,
        sessionId: Int? = nil,
        cursor: String? = nil
    ) {
        self.timestamp = timestamp
        self.source = source
        self.line = line
        self.sessionId = sessionId
        self.cursor = cursor
    }
}

/// Options for reading historical sandbox logs.
public struct LogReadOptions: Sendable, Codable, Equatable {
    public var tail: Int?
    public var since: Int64?
    public var until: Int64?
    public var sources: [LogSource]?

    public init(
        tail: Int? = nil,
        since: Int64? = nil,
        until: Int64? = nil,
        sources: [LogSource]? = nil
    ) {
        self.tail = tail
        self.since = since
        self.until = until
        self.sources = sources
    }
}

/// Options for streaming sandbox logs.
public struct LogStreamOptions: Sendable, Codable, Equatable {
    public var sources: [LogSource]?
    public var since: Int64?
    public var fromCursor: String?
    public var until: Int64?
    public var follow: Bool

    public init(
        sources: [LogSource]? = nil,
        since: Int64? = nil,
        fromCursor: String? = nil,
        until: Int64? = nil,
        follow: Bool = false
    ) {
        self.sources = sources
        self.since = since
        self.fromCursor = fromCursor
        self.until = until
        self.follow = follow
    }
}

/// Resource utilization metrics sampled from a sandbox.
public struct SandboxMetrics: Sendable, Codable, Equatable {
    public let cpuPercent: Double
    public let vcpuTimeNs: Int64
    public let memoryBytes: Int64
    public let memoryLimitBytes: Int64
    public let diskReadBytes: Int64
    public let diskWriteBytes: Int64
    public let netRxBytes: Int64
    public let netTxBytes: Int64
    public let uptimeMs: Int64
    public let timestampMs: Int64

    public init(
        cpuPercent: Double = 0,
        vcpuTimeNs: Int64 = 0,
        memoryBytes: Int64 = 0,
        memoryLimitBytes: Int64 = 0,
        diskReadBytes: Int64 = 0,
        diskWriteBytes: Int64 = 0,
        netRxBytes: Int64 = 0,
        netTxBytes: Int64 = 0,
        uptimeMs: Int64 = 0,
        timestampMs: Int64 = 0
    ) {
        self.cpuPercent = cpuPercent
        self.vcpuTimeNs = vcpuTimeNs
        self.memoryBytes = memoryBytes
        self.memoryLimitBytes = memoryLimitBytes
        self.diskReadBytes = diskReadBytes
        self.diskWriteBytes = diskWriteBytes
        self.netRxBytes = netRxBytes
        self.netTxBytes = netTxBytes
        self.uptimeMs = uptimeMs
        self.timestampMs = timestampMs
    }
}

/// Lifecycle state of a sandbox (matching desktop `SandboxStatus`).
public enum SandboxStatus: String, Sendable, Codable, Hashable {
    case created
    case starting
    case running
    case draining
    case paused
    case stopped
    case crashed
}

/// Summary metadata for a sandbox.
public struct SandboxInfo: Sendable, Codable, Equatable {
    public let id: String
    public let name: String
    public let status: SandboxStatus
    public let runtime: String
    public let inWorker: Bool
    public let cpus: Int
    public let memoryMib: Int
    public let hostname: String
    public let labels: [String: String]
    public let createdAt: Date

    public init(
        id: String,
        name: String,
        status: SandboxStatus,
        runtime: String = "wasm",
        inWorker: Bool = false,
        cpus: Int,
        memoryMib: Int,
        hostname: String,
        labels: [String: String] = [:],
        createdAt: Date = Date()
    ) {
        self.id = id
        self.name = name
        self.status = status
        self.runtime = runtime
        self.inWorker = inWorker
        self.cpus = cpus
        self.memoryMib = memoryMib
        self.hostname = hostname
        self.labels = labels
        self.createdAt = createdAt
    }
}

/// Paginated sandbox list response.
public struct SandboxPage: Sendable, Codable, Equatable {
    public let items: [SandboxInfo]
    public let nextCursor: String?

    public init(items: [SandboxInfo], nextCursor: String? = nil) {
        self.items = items
        self.nextCursor = nextCursor
    }
}

/// Options for live-modifying a running sandbox's resource limits.
public struct ModifyOptions: Sendable, Codable, Equatable {
    public var cpus: Int?
    public var memory: Mebibytes?

    public init(cpus: Int? = nil, memory: Mebibytes? = nil) {
        self.cpus = cpus
        self.memory = memory
    }
}

/// Applied resource modification plan returned by ``Sandbox/modify(_:)``.
public struct SandboxModificationPlan: Sendable, Codable, Equatable {
    public let cpus: Int?
    public let memoryMib: Int?

    public init(cpus: Int? = nil, memoryMib: Int? = nil) {
        self.cpus = cpus
        self.memoryMib = memoryMib
    }

    private struct ResizeStatusPayload: Decodable {
        let cpus: Int?
        let memoryMib: Int?
    }

    private enum CodingKeys: String, CodingKey {
        case cpus
        case memoryMib
        case resizeStatus
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let nested = try container.decodeIfPresent(ResizeStatusPayload.self, forKey: .resizeStatus)
        self.cpus = try container.decodeIfPresent(Int.self, forKey: .cpus) ?? nested?.cpus
        self.memoryMib = try container.decodeIfPresent(Int.self, forKey: .memoryMib) ?? nested?.memoryMib
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encodeIfPresent(cpus, forKey: .cpus)
        try container.encodeIfPresent(memoryMib, forKey: .memoryMib)
    }
}

/// Liveness probe response returned by ``Sandbox/ping()``.
public struct SandboxPingResult: Sendable, Codable, Equatable {
    public let name: String
    public let latencyMs: Double

    public init(name: String, latencyMs: Double) {
        self.name = name
        self.latencyMs = latencyMs
    }
}

/// Idle-timer keepalive response returned by ``Sandbox/touch()``.
public struct SandboxTouchResult: Sendable, Codable, Equatable {
    public let name: String
    public let activitySeq: Int

    public init(name: String, activitySeq: Int) {
        self.name = name
        self.activitySeq = activitySeq
    }
}

// MARK: - Cloud Services

/// Routing state of a Managed Cloud ``Service``.
public enum ServiceStatus: String, Sendable, Codable, Hashable {
    case enabled
    case disabled
    case detached
    case unknown

    public init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(String.self)
        self = ServiceStatus(rawValue: raw) ?? .unknown
    }
}

/// Target sandbox and port exposed by a Managed Cloud ``Service``.
public struct ServiceTarget: Sendable, Codable, Equatable, Hashable {
    public let sandbox: String
    public let port: Int

    public init(sandbox: String, port: Int) {
        self.sandbox = sandbox
        self.port = port
    }
}

/// Point-in-time metadata describing a Managed Cloud ``Service``.
public struct ServiceInfo: Sendable, Codable, Equatable {
    public let slug: String
    public let url: String
    public let status: ServiceStatus
    public let target: ServiceTarget?
    public let createdAt: String
    public let updatedAt: String

    public init(
        slug: String,
        url: String,
        status: ServiceStatus,
        target: ServiceTarget? = nil,
        createdAt: String = "",
        updatedAt: String = ""
    ) {
        self.slug = slug
        self.url = url
        self.status = status
        self.target = target
        self.createdAt = createdAt
        self.updatedAt = updatedAt
    }
}

/// Pagination and filtering options for ``Service/list(options:engine:)``.
public struct ServiceListOptions: Sendable, Codable, Equatable {
    public var sandbox: String?
    public var limit: Int?
    public var cursor: String?

    public init(
        sandbox: String? = nil,
        limit: Int? = nil,
        cursor: String? = nil
    ) {
        self.sandbox = sandbox
        self.limit = limit
        self.cursor = cursor
    }
}

/// Wire-level paginated list of Cloud Service metadata returned by ``SandboxEngine/listServices(options:)``.
public struct ServiceInfoPage: Sendable, Codable, Equatable {
    public let services: [ServiceInfo]
    public let nextCursor: String?

    public init(services: [ServiceInfo], nextCursor: String? = nil) {
        self.services = services
        self.nextCursor = nextCursor
    }
}

/// One page of Managed Cloud ``Service`` handles.
public struct ServicePage: Sendable {
    public let services: [Service]
    public let nextCursor: String?

    public init(services: [Service], nextCursor: String? = nil) {
        self.services = services
        self.nextCursor = nextCursor
    }
}

/// Fluent builder for creating a Managed Cloud ``Service``.
public final class ServiceBuilder: @unchecked Sendable {
    private let lock = NSLock()
    private let _slug: String
    private var _target: ServiceTarget?
    private var _engine: (any SandboxEngine)?

    public init(_ slug: String) {
        self._slug = slug
    }

    private func withLock<T>(_ body: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }

    /// Set the target sandbox name and port that receive requests.
    @discardableResult public func target(_ sandbox: String, _ port: Int) -> Self {
        withLock { _target = ServiceTarget(sandbox: sandbox, port: port) }
        return self
    }

    /// Bind this builder to a specific ``SandboxEngine``.
    @discardableResult public func engine(_ engine: any SandboxEngine) -> Self {
        withLock { _engine = engine }
        return self
    }

    /// Create the Cloud Service without retrying.
    public func create() async throws -> Service {
        let (slug, target, explicitEngine) = withLock { (_slug, _target, _engine) }
        guard let target else {
            throw MicrosandboxError.invalidConfig("service \(slug) requires a target")
        }
        guard target.port >= 1 && target.port <= Int(UInt16.max) else {
            throw MicrosandboxError.invalidConfig(
                "service target port must be between 1 and 65535 (got \(target.port))"
            )
        }
        let resolved = try explicitEngine ?? Sandbox.requireDefaultEngine()
        let info = try await resolved.createService(
            slug: slug,
            sandbox: target.sandbox,
            port: target.port
        )
        return Service(info: info, engine: resolved)
    }
}

/// Handle to a Managed Cloud Service exposing a sandbox port over HTTPS.
public final class Service: Sendable {
    public let slug: String
    public let url: String
    public let status: ServiceStatus
    public let target: ServiceTarget?
    public let createdAt: String
    public let updatedAt: String
    public let cachedInfo: ServiceInfo
    private let engine: any SandboxEngine

    public init(info: ServiceInfo, engine: any SandboxEngine) {
        self.slug = info.slug
        self.url = info.url
        self.status = info.status
        self.target = info.target
        self.createdAt = info.createdAt
        self.updatedAt = info.updatedAt
        self.cachedInfo = info
        self.engine = engine
    }

    /// Create a fluent ``ServiceBuilder`` for a new Cloud Service with the given slug.
    public static func builder(_ slug: String) -> ServiceBuilder {
        ServiceBuilder(slug)
    }

    /// Look up an existing Cloud Service by slug.
    public static func get(_ slug: String, engine: (any SandboxEngine)? = nil) async throws -> Service {
        let resolved = try engine ?? Sandbox.requireDefaultEngine()
        let info = try await resolved.getService(slug: slug)
        return Service(info: info, engine: resolved)
    }

    /// List one page of Cloud Services.
    public static func list(
        options: ServiceListOptions = ServiceListOptions(),
        engine: (any SandboxEngine)? = nil
    ) async throws -> ServicePage {
        let resolved = try engine ?? Sandbox.requireDefaultEngine()
        let page = try await resolved.listServices(options: options)
        return ServicePage(
            services: page.services.map { Service(info: $0, engine: resolved) },
            nextCursor: page.nextCursor
        )
    }

    /// Remove a Cloud Service by slug and release its slug.
    public static func remove(_ slug: String, engine: (any SandboxEngine)? = nil) async throws {
        let resolved = try engine ?? Sandbox.requireDefaultEngine()
        try await resolved.removeService(slug: slug)
    }

    /// Update the Cloud Service's target to `sandbox:port` and return the updated handle.
    public func update(sandbox: String, port: Int) async throws -> Service {
        guard port >= 1 && port <= Int(UInt16.max) else {
            throw MicrosandboxError.invalidConfig(
                "service target port must be between 1 and 65535 (got \(port))"
            )
        }
        let info = try await engine.updateService(slug: slug, sandbox: sandbox, port: port)
        return Service(info: info, engine: engine)
    }

    /// Enable a disabled Cloud Service and return the updated handle.
    public func enable() async throws -> Service {
        let info = try await engine.enableService(slug: slug)
        return Service(info: info, engine: engine)
    }

    /// Disable a Cloud Service while retaining its target and return the updated handle.
    public func disable() async throws -> Service {
        let info = try await engine.disableService(slug: slug)
        return Service(info: info, engine: engine)
    }

    /// Fetch the latest state of this Cloud Service and return a refreshed handle.
    public func refresh() async throws -> Service {
        let info = try await engine.getService(slug: slug)
        return Service(info: info, engine: engine)
    }

    /// Remove this Cloud Service and release its slug.
    public func destroy() async throws {
        try await engine.removeService(slug: slug)
    }
}
