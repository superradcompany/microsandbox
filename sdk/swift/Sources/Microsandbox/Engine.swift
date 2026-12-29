import Foundation

/// Record returned when a sandbox is created, resumed, restarted, or looked up.
public struct SandboxCreatedRecord: Sendable, Codable, Equatable {
    public let sandboxId: String
    public let name: String
    public let agentVersion: String
    public let inWorker: Bool

    public init(
        sandboxId: String,
        name: String,
        agentVersion: String = "0.0.0",
        inWorker: Bool = false
    ) {
        self.sandboxId = sandboxId
        self.name = name
        self.agentVersion = agentVersion
        self.inWorker = inWorker
    }
}

/// Result returned when forking a sandbox.
public struct SandboxForkResult: Sendable, Codable, Equatable {
    public let sandboxId: String
    public let name: String

    public init(sandboxId: String, name: String) {
        self.sandboxId = sandboxId
        self.name = name
    }
}

/// Result returned when starting a streaming execution session.
public struct ExecStreamSession: Sendable {
    public let stream: AsyncThrowingStream<ExecEvent, any Error>
    public let control: ExecStreamControl

    public init(
        stream: AsyncThrowingStream<ExecEvent, any Error>,
        control: ExecStreamControl
    ) {
        self.stream = stream
        self.control = control
    }
}

/// Pluggable backend abstraction powering ``Sandbox``, ``Volume``, ``Snapshot``, and ``Job``.
///
/// The default on-device engine is ``WKWebViewEngine`` (which runs `@microsandbox/wasm`
/// inside a headless `WKWebView` over the `msb.v1` JSON-RPC bridge). A future Cloud engine
/// or an in-process test mock can implement this protocol with zero public API changes.
public protocol SandboxEngine: Sendable {
    // MARK: Sandbox Lifecycle
    func createSandbox(config: SandboxConfig) async throws -> SandboxCreatedRecord
    func findSandbox(name: String) async throws -> SandboxCreatedRecord?
    func findRunningSandbox(name: String) async throws -> SandboxCreatedRecord?
    func listSandboxes() async throws -> SandboxPage
    func startSandbox(name: String) async throws -> SandboxCreatedRecord
    func removeSandbox(name: String) async throws

    func sandboxInfo(sandboxId: String) async throws -> SandboxInfo
    func sandboxStatus(sandboxId: String) async throws -> SandboxStatus
    func sandboxConfig(sandboxId: String) async throws -> SandboxConfig
    func sandboxMetrics(sandboxId: String) async throws -> SandboxMetrics
    func sandboxMetricsStream(sandboxId: String, intervalMs: Int) async throws -> AsyncThrowingStream<SandboxMetrics, any Error>
    func sandboxLogs(sandboxId: String, options: LogReadOptions) async throws -> [LogEntry]
    func sandboxLogStream(sandboxId: String, options: LogStreamOptions) async throws -> AsyncThrowingStream<LogEntry, any Error>
    func sandboxEventStream(sandboxId: String, options: EventStreamOptions) async throws -> AsyncThrowingStream<SandboxEvent, any Error>
    func sandboxPing(sandboxId: String) async throws -> SandboxPingResult
    func sandboxTouch(sandboxId: String) async throws -> SandboxTouchResult
    func sandboxModify(sandboxId: String, options: ModifyOptions) async throws -> SandboxModificationPlan
    func sandboxSnapshot(
        sandboxId: String,
        group: String,
        options: SnapshotCaptureOptions
    ) async throws -> SnapshotMetadata
    func sandboxFork(sandboxId: String, newName: String) async throws -> SandboxForkResult
    func sandboxPause(sandboxId: String) async throws
    func sandboxResume(sandboxId: String) async throws
    func sandboxRestart(sandboxId: String) async throws -> SandboxCreatedRecord
    func sandboxStop(sandboxId: String, timeoutMs: Int?) async throws
    func sandboxKill(sandboxId: String) async throws
    func sandboxDestroy(sandboxId: String) async throws

    // MARK: Command Execution & Streaming PTY
    func execRun(
        sandboxId: String,
        cmd: String,
        args: [String],
        options: ExecWireOptions?
    ) async throws -> ExecOutput
    func execDefault(sandboxId: String, options: ExecWireOptions?) async throws -> ExecOutput
    func execStreamStart(
        sandboxId: String,
        cmd: String,
        args: [String],
        options: ExecWireOptions?
    ) async throws -> ExecStreamSession
    func sshExec(
        sandboxId: String,
        command: String,
        inactivityTimeoutSecs: Int?
    ) async throws -> ExecOutput

    // MARK: Detached Jobs
    func startJob(
        sandboxId: String,
        cmd: String,
        args: [String],
        options: ExecWireOptions?
    ) async throws -> JobInfo
    func listJobs(sandboxId: String, includeAll: Bool, limit: Int, cursor: String?) async throws -> JobPage
    func inspectJob(sandboxId: String, jobId: String) async throws -> JobInfo
    func waitJob(sandboxId: String, jobId: String) async throws -> JobExit
    func signalJob(sandboxId: String, jobId: String, signal: Int) async throws
    func killJob(sandboxId: String, jobId: String) async throws
    func jobLogs(sandboxId: String, jobId: String, options: JobLogOptions) async throws -> [JobLogEntry]

    // MARK: Guest Filesystem
    func fsRead(sandboxId: String, path: String) async throws -> Data
    func fsWrite(sandboxId: String, path: String, data: Data) async throws
    func fsList(sandboxId: String, path: String) async throws -> [FsEntry]
    func fsMkdir(sandboxId: String, path: String) async throws
    func fsRemoveDir(sandboxId: String, path: String) async throws
    func fsRemove(sandboxId: String, path: String) async throws
    func fsCopy(sandboxId: String, from: String, to: String) async throws
    func fsRename(sandboxId: String, from: String, to: String) async throws
    func fsStat(sandboxId: String, path: String) async throws -> FsMetadata
    func fsExists(sandboxId: String, path: String) async throws -> Bool

    // MARK: Volumes
    func createVolume(_ request: VolumeCreateRequest) async throws -> VolumeInfo
    func listVolumes() async throws -> [VolumeInfo]
    func getVolume(name: String) async throws -> VolumeInfo
    func removeVolume(name: String) async throws

    // MARK: Snapshots
    func listSnapshots() async throws -> [SnapshotMetadata]
    func getSnapshot(name: String) async throws -> SnapshotMetadata
    func removeSnapshot(name: String) async throws
    func removeSnapshotById(id: String) async throws
    func restoreSnapshot(snapshot: String, overrides: RestoreOverrides) async throws -> SandboxCreatedRecord

    // MARK: Cloud Services
    func createService(slug: String, sandbox: String, port: Int) async throws -> ServiceInfo
    func getService(slug: String) async throws -> ServiceInfo
    func listServices(options: ServiceListOptions) async throws -> ServiceInfoPage
    func updateService(slug: String, sandbox: String, port: Int) async throws -> ServiceInfo
    func enableService(slug: String) async throws -> ServiceInfo
    func disableService(slug: String) async throws -> ServiceInfo
    func removeService(slug: String) async throws
}

public extension SandboxEngine {
    func removeSnapshotById(id: String) async throws {
        try await removeSnapshot(name: id)
    }

    func sandboxLogStream(
        sandboxId: String,
        options: LogStreamOptions
    ) async throws -> AsyncThrowingStream<LogEntry, any Error> {
        let initial = try await sandboxLogs(
            sandboxId: sandboxId,
            options: LogReadOptions(
                since: options.since,
                until: options.until,
                sources: options.sources
            )
        )
        return AsyncThrowingStream { continuation in
            for entry in initial {
                continuation.yield(entry)
            }
            continuation.finish()
        }
    }

    func sandboxMetricsStream(
        sandboxId: String,
        intervalMs: Int
    ) async throws -> AsyncThrowingStream<SandboxMetrics, any Error> {
        let clampedMs = max(10, intervalMs)
        return AsyncThrowingStream { continuation in
            let task = Task {
                do {
                    while !Task.isCancelled {
                        let sample = try await self.sandboxMetrics(sandboxId: sandboxId)
                        continuation.yield(sample)
                        try await Task.sleep(nanoseconds: UInt64(clampedMs) * 1_000_000)
                    }
                    continuation.finish()
                } catch is CancellationError {
                    continuation.finish()
                } catch {
                    continuation.finish(throwing: error)
                }
            }
            continuation.onTermination = { _ in
                task.cancel()
            }
        }
    }

    func sshExec(
        sandboxId: String,
        command: String,
        inactivityTimeoutSecs: Int?
    ) async throws -> ExecOutput {
        throw MicrosandboxError.unsupportedOperation(
            "Native SSH sessions require a desktop (macOS/Linux) or Cloud runtime."
        )
    }

    func sandboxEventStream(
        sandboxId: String,
        options: EventStreamOptions
    ) async throws -> AsyncThrowingStream<SandboxEvent, any Error> {
        throw MicrosandboxError.unsupportedOperation(
            "Sandbox eventStream requires a local Linux or macOS native runtime."
        )
    }

    func createService(slug: String, sandbox: String, port: Int) async throws -> ServiceInfo {
        throw MicrosandboxError.unsupportedOperation("Cloud Services require a Cloud runtime.")
    }

    func getService(slug: String) async throws -> ServiceInfo {
        throw MicrosandboxError.unsupportedOperation("Cloud Services require a Cloud runtime.")
    }

    func listServices(options: ServiceListOptions) async throws -> ServiceInfoPage {
        throw MicrosandboxError.unsupportedOperation("Cloud Services require a Cloud runtime.")
    }

    func updateService(slug: String, sandbox: String, port: Int) async throws -> ServiceInfo {
        throw MicrosandboxError.unsupportedOperation("Cloud Services require a Cloud runtime.")
    }

    func enableService(slug: String) async throws -> ServiceInfo {
        throw MicrosandboxError.unsupportedOperation("Cloud Services require a Cloud runtime.")
    }

    func disableService(slug: String) async throws -> ServiceInfo {
        throw MicrosandboxError.unsupportedOperation("Cloud Services require a Cloud runtime.")
    }

    func removeService(slug: String) async throws {
        throw MicrosandboxError.unsupportedOperation("Cloud Services require a Cloud runtime.")
    }
}

/// Internal protocol for engines that retain per-handle native sandbox tokens
/// and support single-lookup running checks.
internal protocol HandleLifecycleEngine: SandboxEngine {
    func releaseSandboxHandle(_ sandboxId: String)
    func lookupRunningSandbox(name: String) async throws -> SandboxCreatedRecord
}

/// Thread-safe global storage for the default ``SandboxEngine``.
final class SandboxEngineRegistry: @unchecked Sendable {
    static let shared = SandboxEngineRegistry()

    private let lock = NSLock()
    private var engine: (any SandboxEngine)?

    private init() {}

    func set(_ engine: (any SandboxEngine)?) {
        lock.lock()
        defer { lock.unlock() }
        self.engine = engine
    }

    func get() -> (any SandboxEngine)? {
        lock.lock()
        defer { lock.unlock() }
        return engine
    }
}
