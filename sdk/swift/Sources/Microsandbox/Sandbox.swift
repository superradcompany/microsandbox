import Foundation

/// Shared reference-counted lease that retains a native sandbox handle until both
/// the owning ``Sandbox`` and every derived handle (`SandboxFsOps`, `Job`,
/// `ExecHandle`, `ExecSink`) have been deallocated.
internal final class SandboxHandleLease: @unchecked Sendable {
    let id: String
    private let engine: any SandboxEngine

    init(id: String, engine: any SandboxEngine) {
        self.id = id
        self.engine = engine
    }

    deinit {
        (engine as? any HandleLifecycleEngine)?.releaseSandboxHandle(id)
    }
}

/// High-level handle to a running or managed Microsandbox.
public final class Sandbox: Sendable {
    /// Unique runtime sandbox identifier.
    public let id: String

    /// Sandbox name.
    public let name: String

    /// Guest `agentd` protocol/version string reported at boot.
    public let agentVersion: String

    /// Whether the underlying wasm VM runs in a dedicated worker thread.
    public let inWorker: Bool

    /// Backing ``SandboxEngine`` powering this sandbox.
    public let engine: any SandboxEngine

    internal let handleLease: SandboxHandleLease

    public init(
        id: String,
        name: String,
        agentVersion: String = "0.0.0",
        inWorker: Bool = false,
        engine: any SandboxEngine
    ) {
        self.id = id
        self.name = name
        self.agentVersion = agentVersion
        self.inWorker = inWorker
        self.engine = engine
        self.handleLease = SandboxHandleLease(id: id, engine: engine)
    }

    // MARK: - Default Engine Registry

    /// Configure the default ``SandboxEngine`` used when no explicit engine is passed.
    public static func setDefaultEngine(_ engine: (any SandboxEngine)?) {
        SandboxEngineRegistry.shared.set(engine)
    }

    /// Currently configured default ``SandboxEngine``, if any.
    public static var defaultEngine: (any SandboxEngine)? {
        SandboxEngineRegistry.shared.get()
    }

    internal static func requireDefaultEngine() throws -> any SandboxEngine {
        if let engine = SandboxEngineRegistry.shared.get() {
            return engine
        }

        // Auto-select the platform's default runtime with zero startup boilerplate:
        // - macOS / Linux desktop: native LocalContext (`vm` by default, or `.runtime(.wasm)`)
        // - iOS: auto-discover `WebViewBundle` from `Bundle.main` if bundled
        #if os(macOS) || os(Linux)
        if RustCore.hasLocalRuntime {
            let local = try NativeRuntimeEngine.local()
            SandboxEngineRegistry.shared.set(local)
            return local
        }
        #elseif os(iOS)
        if let assetsURL = Bundle.main.url(forResource: "WebViewBundle", withExtension: nil) {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? FileManager.default.temporaryDirectory
            let engine = WKWebViewEngine(configuration: WKWebViewEngineConfiguration(
                assetsDirectory: assetsURL,
                shareRootDirectory: appSupport.appendingPathComponent("msb-shares"),
                snapshotDirectory: appSupport.appendingPathComponent("msb-snapshots")
            ))
            SandboxEngineRegistry.shared.set(engine)
            return engine
        }
        #endif

        throw MicrosandboxError.invalidConfig(
            "No default SandboxEngine configured. On desktop, link the local runtime slice; on iOS, bundle WebViewBundle or call Sandbox.setDefaultEngine(...)."
        )
    }

    // MARK: - Static Factory & Lifecycle Methods

    /// Create a fluent ``SandboxBuilder`` for a new sandbox.
    public static func builder(_ name: String = "sandbox") -> SandboxBuilder {
        SandboxBuilder(name)
    }

    /// Look up an existing sandbox by name.
    public static func get(_ name: String, engine: (any SandboxEngine)? = nil) async throws -> Sandbox {
        let resolved = try engine ?? requireDefaultEngine()
        guard let rec = try await resolved.findSandbox(name: name) else {
            throw MicrosandboxError.sandboxNotFound(name)
        }
        return Sandbox(
            id: rec.sandboxId,
            name: rec.name,
            agentVersion: rec.agentVersion,
            inWorker: rec.inWorker,
            engine: resolved
        )
    }

    /// Look up an existing running sandbox by name.
    public static func getRunning(_ name: String, engine: (any SandboxEngine)? = nil) async throws -> Sandbox {
        let resolved = try engine ?? requireDefaultEngine()
        let rec: SandboxCreatedRecord
        if let lifecycleEngine = resolved as? any HandleLifecycleEngine {
            rec = try await lifecycleEngine.lookupRunningSandbox(name: name)
        } else {
            guard let found = try await resolved.findRunningSandbox(name: name) else {
                if try await resolved.findSandbox(name: name) != nil {
                    throw MicrosandboxError.sandboxNotRunning(name)
                }
                throw MicrosandboxError.sandboxNotFound(name)
            }
            rec = found
        }
        return Sandbox(
            id: rec.sandboxId,
            name: rec.name,
            agentVersion: rec.agentVersion,
            inWorker: rec.inWorker,
            engine: resolved
        )
    }

    /// List known sandboxes.
    public static func list(engine: (any SandboxEngine)? = nil) async throws -> SandboxPage {
        let resolved = try engine ?? requireDefaultEngine()
        return try await resolved.listSandboxes()
    }

    /// Start a stopped sandbox by name.
    public static func start(_ name: String, engine: (any SandboxEngine)? = nil) async throws -> Sandbox {
        let resolved = try engine ?? requireDefaultEngine()
        let rec = try await resolved.startSandbox(name: name)
        return Sandbox(
            id: rec.sandboxId,
            name: rec.name,
            agentVersion: rec.agentVersion,
            inWorker: rec.inWorker,
            engine: resolved
        )
    }

    /// Remove a sandbox by name.
    public static func remove(_ name: String, engine: (any SandboxEngine)? = nil) async throws {
        let resolved = try engine ?? requireDefaultEngine()
        try await resolved.removeSandbox(name: name)
    }

    /// Create a ``RestoreBuilder`` to boot a new sandbox from a ``Snapshot``.
    public static func restore(_ snapshot: Snapshot, engine: (any SandboxEngine)? = nil) -> RestoreBuilder {
        let resolved = engine ?? snapshot.engine
        return RestoreBuilder(snapshot: snapshot, engine: resolved)
    }

    /// Create a ``RestoreBuilder`` to boot a new sandbox from a snapshot name or ID.
    public static func restore(_ snapshotNameOrId: String, engine: (any SandboxEngine)? = nil) throws -> RestoreBuilder {
        let resolved = try engine ?? requireDefaultEngine()
        return RestoreBuilder(snapshotId: snapshotNameOrId, engine: resolved)
    }

    // MARK: - Command Execution

    /// Run a command inside the sandbox and collect its stdout, stderr, and exit code.
    public func exec(_ cmd: String, args: [String] = []) async throws -> ExecOutput {
        try await engine.execRun(sandboxId: id, cmd: cmd, args: args, options: nil)
    }

    /// Run a command with fluent ``ExecOptionsBuilder`` configuration.
    public func execWith(
        _ cmd: String,
        _ configure: @Sendable (ExecOptionsBuilder) -> ExecOptionsBuilder
    ) async throws -> ExecOutput {
        let opts = configure(ExecOptionsBuilder()).build()
        return try await engine.execRun(sandboxId: id, cmd: cmd, args: opts.args ?? [], options: opts)
    }

    /// Start a streaming command execution session.
    public func execStream(_ cmd: String, args: [String] = []) async throws -> ExecHandle {
        let session = try await engine.execStreamStart(sandboxId: id, cmd: cmd, args: args, options: nil)
        return ExecHandle(stream: session.stream, control: session.control, handleLease: handleLease)
    }

    /// Start a streaming command execution session with fluent ``ExecOptionsBuilder`` configuration.
    public func execStreamWith(
        _ cmd: String,
        _ configure: @Sendable (ExecOptionsBuilder) -> ExecOptionsBuilder
    ) async throws -> ExecHandle {
        let opts = configure(ExecOptionsBuilder()).build()
        let session = try await engine.execStreamStart(
            sandboxId: id,
            cmd: cmd,
            args: opts.args ?? [],
            options: opts
        )
        return ExecHandle(stream: session.stream, control: session.control, handleLease: handleLease)
    }

    /// Execute the sandbox's default entrypoint/cmd.
    public func execDefault() async throws -> ExecOutput {
        try await engine.execDefault(sandboxId: id, options: nil)
    }

    /// Execute the sandbox's default entrypoint/cmd with fluent ``ExecOptionsBuilder`` configuration.
    public func execDefaultWith(
        _ configure: @Sendable (ExecOptionsBuilder) -> ExecOptionsBuilder
    ) async throws -> ExecOutput {
        let opts = configure(ExecOptionsBuilder()).build()
        return try await engine.execDefault(sandboxId: id, options: opts)
    }

    /// Stream the sandbox's default entrypoint/cmd.
    public func execDefaultStream() async throws -> ExecHandle {
        try await execDefaultStreamWith { $0 }
    }

    /// Stream the sandbox's default entrypoint/cmd with fluent ``ExecOptionsBuilder`` configuration.
    public func execDefaultStreamWith(
        _ configure: @Sendable (ExecOptionsBuilder) -> ExecOptionsBuilder
    ) async throws -> ExecHandle {
        let cfg = try await config()
        let argv = (cfg.entrypoint ?? []) + (cfg.cmd ?? [])
        guard let cmd = argv.first else {
            throw MicrosandboxError.noDefaultCommand()
        }
        let defaultArgs = Array(argv.dropFirst())
        let builder = ExecOptionsBuilder().args(defaultArgs)
        let opts = configure(builder).build()
        let session = try await engine.execStreamStart(
            sandboxId: id,
            cmd: cmd,
            args: opts.args ?? defaultArgs,
            options: opts
        )
        return ExecHandle(stream: session.stream, control: session.control, handleLease: handleLease)
    }

    /// Run a shell script via the sandbox's configured shell (`-c`).
    public func shell(_ script: String) async throws -> ExecOutput {
        let shellPath = (try? await config().shell) ?? "/bin/sh"
        return try await exec(shellPath, args: ["-c", script])
    }

    /// Run a shell script as a streaming execution handle.
    public func shellStream(_ script: String) async throws -> ExecHandle {
        let shellPath = (try? await config().shell) ?? "/bin/sh"
        return try await execStream(shellPath, args: ["-c", script])
    }

    /// Execute a command over a native in-process SSH session (Desktop & Server or Cloud).
    ///
    /// Pass `inactivityTimeoutSecs: 0` to disable the inactivity timeout.
    public func sshExec(_ command: String, inactivityTimeoutSecs: Int? = nil) async throws -> ExecOutput {
        try await engine.sshExec(
            sandboxId: id,
            command: command,
            inactivityTimeoutSecs: inactivityTimeoutSecs
        )
    }

    // MARK: - Detached Jobs

    /// Launch a detached background job inside the sandbox.
    public func execDetached(_ cmd: String, args: [String] = []) async throws -> Job {
        let info = try await engine.startJob(sandboxId: id, cmd: cmd, args: args, options: nil)
        return Job(id: info.id, sandboxId: id, engine: engine, handleLease: handleLease)
    }

    /// Launch a detached background job with fluent ``ExecOptionsBuilder`` configuration.
    public func execDetachedWith(
        _ cmd: String,
        _ configure: @Sendable (ExecOptionsBuilder) -> ExecOptionsBuilder
    ) async throws -> Job {
        let opts = configure(ExecOptionsBuilder()).build()
        let info = try await engine.startJob(
            sandboxId: id,
            cmd: cmd,
            args: opts.args ?? [],
            options: opts
        )
        return Job(id: info.id, sandboxId: id, engine: engine, handleLease: handleLease)
    }

    /// Look up a detached job by ID.
    public func getJob(_ jobId: String) async throws -> Job {
        _ = try await engine.inspectJob(sandboxId: id, jobId: jobId)
        return Job(id: jobId, sandboxId: id, engine: engine, handleLease: handleLease)
    }

    /// List detached jobs in this sandbox.
    public func listJobs() async throws -> JobPage {
        try await engine.listJobs(sandboxId: id, includeAll: false, limit: 50, cursor: nil)
    }

    /// List detached jobs using a fluent ``JobListBuilder``.
    public func listJobsWith(_ configure: @Sendable (JobListBuilder) -> JobListBuilder) async throws -> JobPage {
        let built = configure(JobListBuilder())
        return try await engine.listJobs(
            sandboxId: id,
            includeAll: built.includeAll,
            limit: built.pageSize,
            cursor: built.after
        )
    }

    // MARK: - Filesystem

    /// Access guest filesystem operations.
    public func fs() -> SandboxFsOps {
        SandboxFsOps(sandboxId: id, engine: engine, handleLease: handleLease)
    }

    // MARK: - Observability & Live Modification

    public func info() async throws -> SandboxInfo {
        try await engine.sandboxInfo(sandboxId: id)
    }

    public func status() async throws -> SandboxStatus {
        try await engine.sandboxStatus(sandboxId: id)
    }

    public func config() async throws -> SandboxConfig {
        try await engine.sandboxConfig(sandboxId: id)
    }

    public func logs(_ options: LogReadOptions = LogReadOptions()) async throws -> [LogEntry] {
        try await engine.sandboxLogs(sandboxId: id, options: options)
    }

    public func logStream(
        _ options: LogStreamOptions = LogStreamOptions()
    ) async throws -> AsyncThrowingStream<LogEntry, any Error> {
        try await engine.sandboxLogStream(sandboxId: id, options: options)
    }

    public func metrics() async throws -> SandboxMetrics {
        try await engine.sandboxMetrics(sandboxId: id)
    }

    public func metricsStream(
        intervalMs: Int = 1000
    ) async throws -> AsyncThrowingStream<SandboxMetrics, any Error> {
        try await engine.sandboxMetricsStream(sandboxId: id, intervalMs: intervalMs)
    }

    public func eventStream(
        _ options: EventStreamOptions = EventStreamOptions()
    ) async throws -> AsyncThrowingStream<SandboxEvent, any Error> {
        try await engine.sandboxEventStream(sandboxId: id, options: options)
    }

    public func ping() async throws -> SandboxPingResult {
        try await engine.sandboxPing(sandboxId: id)
    }

    public func touch() async throws -> SandboxTouchResult {
        try await engine.sandboxTouch(sandboxId: id)
    }

    public func modify(_ options: ModifyOptions) async throws -> SandboxModificationPlan {
        try await engine.sandboxModify(sandboxId: id, options: options)
    }

    // MARK: - Snapshots, Fork & Lifecycle

    public func snapshot(_ group: String) async throws -> SnapshotCreateResult {
        try await snapshotWith(group, options: SnapshotCaptureOptions())
    }

    public func snapshotWith(
        _ group: String,
        _ configure: @Sendable () -> SnapshotCaptureOptions
    ) async throws -> SnapshotCreateResult {
        try await snapshotWith(group, options: configure())
    }

    public func snapshotWith(
        _ group: String,
        options: SnapshotCaptureOptions
    ) async throws -> SnapshotCreateResult {
        let meta = try await engine.sandboxSnapshot(sandboxId: id, group: group, options: options)
        let snap = Snapshot(metadata: meta, engine: engine)
        return SnapshotCreateResult(
            group: meta.group,
            name: meta.name,
            sizeBytes: meta.sizeBytes,
            snapshot: snap
        )
    }

    public func fork(_ newName: String) async throws -> Sandbox {
        let forked = try await engine.sandboxFork(sandboxId: id, newName: newName)
        return Sandbox(
            id: forked.sandboxId,
            name: forked.name,
            agentVersion: agentVersion,
            inWorker: inWorker,
            engine: engine
        )
    }

    public func pause() async throws {
        try await engine.sandboxPause(sandboxId: id)
    }

    public func resume() async throws {
        try await engine.sandboxResume(sandboxId: id)
    }

    public func restart() async throws -> Sandbox {
        let restarted = try await engine.sandboxRestart(sandboxId: id)
        return Sandbox(
            id: restarted.sandboxId,
            name: restarted.name,
            agentVersion: restarted.agentVersion,
            inWorker: restarted.inWorker,
            engine: engine
        )
    }

    public func stop(timeoutMs: Int? = nil) async throws {
        try await engine.sandboxStop(sandboxId: id, timeoutMs: timeoutMs)
    }

    public func kill() async throws {
        try await engine.sandboxKill(sandboxId: id)
    }

    public func destroy() async throws {
        try await engine.sandboxDestroy(sandboxId: id)
    }
}
