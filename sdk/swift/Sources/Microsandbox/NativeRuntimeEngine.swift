import Foundation
import MicrosandboxUniFFI

/// Options for configuring a desktop ``LocalContext`` (`msb` + `vm` / `wasm`).
public struct LocalContextOptions: Sendable, Codable, Equatable {
    public var home: String?
    public var sandboxesDir: String?
    public var volumesDir: String?
    public var snapshotsDir: String?
    public var cacheDir: String?
    public var defaultCpus: Int?
    public var defaultMemoryMib: Int?

    public init(
        home: String? = nil,
        sandboxesDir: String? = nil,
        volumesDir: String? = nil,
        snapshotsDir: String? = nil,
        cacheDir: String? = nil,
        defaultCpus: Int? = nil,
        defaultMemoryMib: Int? = nil
    ) {
        self.home = home
        self.sandboxesDir = sandboxesDir
        self.volumesDir = volumesDir
        self.snapshotsDir = snapshotsDir
        self.cacheDir = cacheDir
        self.defaultCpus = defaultCpus
        self.defaultMemoryMib = defaultMemoryMib
    }
}

/// Options for configuring a Managed Cloud ``RemoteContext``.
public struct RemoteContextOptions: Sendable, Codable, Equatable {
    public var apiKey: String?
    public var url: String?
    public var profile: String?
    public var requestTimeoutMs: Int?
    public var userAgent: String?

    public init(
        apiKey: String? = nil,
        url: String? = nil,
        profile: String? = nil,
        requestTimeoutMs: Int? = nil,
        userAgent: String? = nil
    ) {
        self.apiKey = apiKey
        self.url = url
        self.profile = profile
        self.requestTimeoutMs = requestTimeoutMs
        self.userAgent = userAgent
    }
}

/// Native Rust-backed ``SandboxEngine`` driving either:
/// - desktop `LocalContext` (`msb` + `vm` HVF/KVM/WHP or `.runtime(.wasm)`)
/// - Managed Cloud `RemoteContext` (HTTPS / WebSocket)
///
/// Shares the exact same ``Sandbox``, ``Volume``, and ``SandboxFsOps`` API as
/// ``WKWebViewEngine`` with zero caller code changes.
public final class NativeRuntimeEngine: SandboxEngine, @unchecked Sendable {
    private let client: NativeBridgeClient
    private let kind: String
    private let handleLock = NSLock()
    private var handleNames: [String: String] = [:]

    private func rememberHandle(_ sandboxId: String, name: String) {
        handleLock.lock()
        handleNames[sandboxId] = name
        handleLock.unlock()
    }

    private func resolvedName(for sandboxId: String) -> String {
        handleLock.lock()
        let name = handleNames[sandboxId]
        handleLock.unlock()
        return name ?? sandboxId
    }

    private func forgetHandle(_ sandboxId: String) {
        handleLock.lock()
        handleNames.removeValue(forKey: sandboxId)
        handleLock.unlock()
    }

    private init(client: NativeBridgeClient, kind: String) {
        self.client = client
        self.kind = kind
    }

    /// Create a desktop local VM engine (`vm` by default, or `.runtime(.wasm)`).
    public static func local(_ options: LocalContextOptions = LocalContextOptions()) throws -> NativeRuntimeEngine {
        let json = try encodeOptionalJSON(options)
        do {
            let client = try NativeBridgeClient.newLocal(optionsJson: json)
            return NativeRuntimeEngine(client: client, kind: "local")
        } catch {
            throw mapNativeRuntimeError(error)
        }
    }

    /// Create a Managed Cloud engine from explicit options or `MSB_API_KEY` / `MSB_API_URL`.
    public static func cloud(_ options: RemoteContextOptions = RemoteContextOptions()) throws -> NativeRuntimeEngine {
        let json = try encodeOptionalJSON(options)
        do {
            let client = try NativeBridgeClient.newCloud(optionsJson: json)
            return NativeRuntimeEngine(client: client, kind: "cloud")
        } catch {
            throw mapNativeRuntimeError(error)
        }
    }

    private func runBlocking<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    cont.resume(returning: try work())
                } catch {
                    cont.resume(throwing: mapNativeRuntimeError(error))
                }
            }
        }
    }

    // MARK: - Sandbox Lifecycle

    public func createSandbox(config: SandboxConfig) async throws -> SandboxCreatedRecord {
        let data = try JSONEncoder().encode(config)
        guard let specJson = String(data: data, encoding: .utf8) else {
            throw MicrosandboxError.invalidConfig("Failed to encode SandboxConfig as UTF-8 JSON")
        }
        let replyJson = try await runBlocking { [client] in
            try client.createSandbox(specJson: specJson)
        }
        let obj = try parseJSONObject(replyJson)
        let resolvedName = (obj["name"] as? String) ?? config.name
        let sandboxId = (obj["sandboxId"] as? String) ?? resolvedName
        rememberHandle(sandboxId, name: resolvedName)
        return SandboxCreatedRecord(
            sandboxId: sandboxId,
            name: resolvedName,
            agentVersion: RustCore.sdkVersion,
            inWorker: false
        )
    }

    public func resumeSandbox(config: SandboxConfig, snapshotId: String) async throws -> SandboxCreatedRecord {
        let overrides = RestoreOverrides(
            name: config.name,
            env: config.env,
            labels: config.labels,
            disableNetwork: !config.network.enabled
        )
        return try await restoreSnapshot(snapshot: snapshotId, overrides: overrides)
    }

    public func findSandbox(name: String) async throws -> SandboxCreatedRecord? {
        do {
            let replyJson = try await runBlocking { [client] in
                try client.getSandbox(name: name)
            }
            let obj = try parseJSONObject(replyJson)
            let resolvedName = (obj["name"] as? String) ?? name
            let sandboxId = (obj["sandboxId"] as? String) ?? resolvedName
            rememberHandle(sandboxId, name: resolvedName)
            return SandboxCreatedRecord(sandboxId: sandboxId, name: resolvedName)
        } catch let err as MicrosandboxError where err.code == .sandboxNotFound {
            return nil
        }
    }

    public func findRunningSandbox(name: String) async throws -> SandboxCreatedRecord? {
        do {
            return try await lookupRunningSandbox(name: name)
        } catch let err as MicrosandboxError
            where err.code == .sandboxNotFound || err.code == .sandboxNotRunning {
            return nil
        }
    }

    public func listSandboxes() async throws -> SandboxPage {
        let replyJson = try await runBlocking { [client] in
            try client.listSandboxes()
        }
        let obj = try parseJSONObject(replyJson)
        let rawItems = (obj["items"] as? [[String: Any]]) ?? []
        let items = rawItems.compactMap { item -> SandboxInfo? in
            decodeSandboxInfo(item, defaultRuntime: kind)
        }
        return SandboxPage(items: items, nextCursor: obj["nextCursor"] as? String)
    }

    public func startSandbox(name: String) async throws -> SandboxCreatedRecord {
        let replyJson = try await runBlocking { [client] in
            try client.startSandbox(name: name)
        }
        let obj = try parseJSONObject(replyJson)
        let resolvedName = (obj["name"] as? String) ?? name
        let sandboxId = (obj["sandboxId"] as? String) ?? resolvedName
        rememberHandle(sandboxId, name: resolvedName)
        return SandboxCreatedRecord(sandboxId: sandboxId, name: resolvedName)
    }

    public func removeSandbox(name: String) async throws {
        try await runBlocking { [client] in
            try client.removeSandbox(name: name)
        }
    }

    public func sandboxInfo(sandboxId: String) async throws -> SandboxInfo {
        let replyJson = try await runBlocking { [client] in
            try client.sandboxInfo(name: sandboxId)
        }
        let obj = try parseJSONObject(replyJson)
        if let info = decodeSandboxInfo(obj, defaultRuntime: kind) {
            return info
        }
        throw MicrosandboxError.protocol("Invalid sandbox_info payload from native runtime")
    }

    public func sandboxStatus(sandboxId: String) async throws -> SandboxStatus {
        let raw = try await runBlocking { [client] in
            try client.sandboxStatus(name: sandboxId)
        }
        return SandboxStatus(rawValue: raw) ?? .stopped
    }

    public func sandboxConfig(sandboxId: String) async throws -> SandboxConfig {
        let replyJson = try await runBlocking { [client] in
            try client.sandboxConfig(name: sandboxId)
        }
        let obj = try parseJSONObject(replyJson)
        return decodeSandboxConfig(obj, fallbackName: sandboxId, defaultRuntime: kind)
    }

    public func sandboxMetrics(sandboxId: String) async throws -> SandboxMetrics {
        let replyJson = try await runBlocking { [client] in
            try client.sandboxMetrics(name: sandboxId)
        }
        return try JSONDecoder().decode(SandboxMetrics.self, from: Data(replyJson.utf8))
    }

    public func sandboxLogs(sandboxId: String, options: LogReadOptions) async throws -> [LogEntry] {
        let tail = options.tail.map { UInt32(max(0, $0)) }
        let replyJson = try await runBlocking { [client] in
            try client.sandboxLogs(name: sandboxId, tail: tail, sinceMs: options.since)
        }
        let arr = try parseJSONArray(replyJson)
        return arr.map { item in
            LogEntry(
                timestamp: (item["timestampMs"] as? NSNumber)?.int64Value ?? 0,
                source: .console,
                line: (item["line"] as? String) ?? ""
            )
        }
    }

    public func sandboxPing(sandboxId: String) async throws -> SandboxPingResult {
        let replyJson = try await runBlocking { [client] in
            try client.sandboxPing(name: sandboxId)
        }
        let obj = try parseJSONObject(replyJson)
        return SandboxPingResult(
            name: resolvedName(for: sandboxId),
            latencyMs: (obj["latencyMs"] as? NSNumber)?.doubleValue ?? 0
        )
    }

    public func sandboxTouch(sandboxId: String) async throws -> SandboxTouchResult {
        try await runBlocking { [client] in
            try client.sandboxTouch(name: sandboxId)
        }
        return SandboxTouchResult(name: resolvedName(for: sandboxId), activitySeq: 1)
    }

    public func sandboxModify(sandboxId: String, options: ModifyOptions) async throws -> SandboxModificationPlan {
        var payload: [String: Any] = [:]
        if let cpus = options.cpus { payload["cpus"] = cpus }
        if let mem = options.memory?.mib { payload["memoryMib"] = mem }
        let data = try JSONSerialization.data(withJSONObject: payload)
        let optsJson = String(decoding: data, as: UTF8.self)
        let replyJson = try await runBlocking { [client] in
            try client.sandboxModify(name: sandboxId, optionsJson: optsJson)
        }
        let obj = try parseJSONObject(replyJson)
        return SandboxModificationPlan(
            cpus: (obj["cpus"] as? NSNumber)?.intValue ?? options.cpus,
            memoryMib: (obj["memoryMib"] as? NSNumber)?.intValue ?? options.memory?.mib
        )
    }

    public func sandboxSnapshot(
        sandboxId: String,
        group: String,
        options: SnapshotCaptureOptions
    ) async throws -> SnapshotMetadata {
        let optsJson = try encodeOptionalJSON(options)
        let replyJson = try await runBlocking { [client] in
            try client.sandboxSnapshot(name: sandboxId, group: group, optionsJson: optsJson)
        }
        return try decodeSnapshotMetadata(replyJson, defaultRuntime: kind)
    }

    public func sandboxFork(sandboxId: String, newName: String) async throws -> SandboxForkResult {
        let replyJson = try await runBlocking { [client] in
            try client.sandboxFork(name: sandboxId, newName: newName)
        }
        let obj = try parseJSONObject(replyJson)
        let resolvedName = (obj["name"] as? String) ?? newName
        let resolvedId = (obj["sandboxId"] as? String) ?? resolvedName
        rememberHandle(resolvedId, name: resolvedName)
        return SandboxForkResult(sandboxId: resolvedId, name: resolvedName)
    }

    public func sandboxSuspend(sandboxId: String, snapshotId: String?) async throws -> SuspendResult {
        let replyJson = try await runBlocking { [client] in
            try client.sandboxSuspend(name: sandboxId, snapshotId: snapshotId)
        }
        let fallbackName = resolvedName(for: sandboxId)
        forgetHandle(sandboxId)
        let obj = try parseJSONObject(replyJson)
        return SuspendResult(
            snapshotId: (obj["snapshotId"] as? String) ?? snapshotId ?? fallbackName,
            bytes: (obj["bytes"] as? NSNumber)?.intValue ?? 0
        )
    }

    public func sandboxRestart(sandboxId: String) async throws -> SandboxCreatedRecord {
        let replyJson = try await runBlocking { [client] in
            try client.restartSandbox(name: sandboxId)
        }
        let obj = try parseJSONObject(replyJson)
        let resolvedName = (obj["name"] as? String) ?? resolvedName(for: sandboxId)
        let newSandboxId = (obj["sandboxId"] as? String) ?? resolvedName
        rememberHandle(newSandboxId, name: resolvedName)
        return SandboxCreatedRecord(sandboxId: newSandboxId, name: resolvedName)
    }

    public func sandboxStop(sandboxId: String, timeoutMs: Int?) async throws {
        try await runBlocking { [client] in
            try client.stopSandbox(name: sandboxId)
        }
    }

    public func sandboxDestroy(sandboxId: String) async throws {
        try await runBlocking { [client] in
            try client.destroySandbox(name: sandboxId)
        }
        forgetHandle(sandboxId)
    }

    // MARK: - Command Execution

    public func execRun(
        sandboxId: String,
        cmd: String,
        args: [String],
        options: ExecWireOptions?
    ) async throws -> ExecOutput {
        let optsJson = try encodeExecOptions(args: args, options: options)
        let replyJson = try await runBlocking { [client] in
            try client.execSandbox(name: sandboxId, cmd: cmd, optionsJson: optsJson)
        }
        return try decodeExecOutput(replyJson)
    }

    public func execDefault(sandboxId: String, options: ExecWireOptions?) async throws -> ExecOutput {
        let optsJson = try encodeExecOptions(args: [], options: options)
        let replyJson = try await runBlocking { [client] in
            try client.execDefaultSandbox(name: sandboxId, optionsJson: optsJson)
        }
        return try decodeExecOutput(replyJson)
    }

    public func execStreamStart(
        sandboxId: String,
        cmd: String,
        args: [String],
        options: ExecWireOptions?
    ) async throws -> ExecStreamSession {
        let output = try await execRun(sandboxId: sandboxId, cmd: cmd, args: args, options: options)
        let stream = AsyncThrowingStream<ExecEvent, any Error> { continuation in
            if !output.stdoutBytes.isEmpty {
                continuation.yield(.stdout(output.stdoutBytes))
            }
            if !output.stderrBytes.isEmpty {
                continuation.yield(.stderr(output.stderrBytes))
            }
            continuation.yield(.exited(code: output.status.code))
            continuation.finish()
        }
        let control = ExecStreamControl(
            streamId: UUID().uuidString,
            writeStdin: { _ in },
            closeStdin: {},
            resize: { _, _ in },
            signal: { _ in },
            kill: {}
        )
        return ExecStreamSession(stream: stream, control: control)
    }

    public func sshExec(
        sandboxId: String,
        command: String,
        inactivityTimeoutSecs: Int?
    ) async throws -> ExecOutput {
        let timeout: UInt64? = inactivityTimeoutSecs.map { UInt64(max(0, $0)) }
        let raw = try await runBlocking { [client] in
            try client.sshExec(name: sandboxId, command: command, inactivityTimeoutSecs: timeout)
        }
        return try decodeExecOutput(raw)
    }

    // MARK: - Detached Jobs

    public func startJob(sandboxId: String, cmd: String, args: [String], options: ExecWireOptions?) async throws -> JobInfo {
        let optsJson = try encodeExecOptions(args: args, options: options)
        let replyJson = try await runBlocking { [client] in
            try client.startJob(sandboxName: sandboxId, cmd: cmd, optionsJson: optsJson)
        }
        return try JSONDecoder().decode(JobInfo.self, from: Data(replyJson.utf8))
    }

    public func listJobs(sandboxId: String, includeAll: Bool, limit: Int, cursor: String?) async throws -> JobPage {
        let clampedLimit = UInt32(max(1, min(100, limit)))
        let replyJson = try await runBlocking { [client] in
            try client.listJobs(
                sandboxName: sandboxId,
                includeAll: includeAll,
                limit: clampedLimit,
                cursor: cursor
            )
        }
        return try JSONDecoder().decode(JobPage.self, from: Data(replyJson.utf8))
    }

    public func inspectJob(sandboxId: String, jobId: String) async throws -> JobInfo {
        let replyJson = try await runBlocking { [client] in
            try client.inspectJob(sandboxName: sandboxId, jobId: jobId)
        }
        return try JSONDecoder().decode(JobInfo.self, from: Data(replyJson.utf8))
    }

    public func waitJob(sandboxId: String, jobId: String) async throws -> JobExit {
        let replyJson = try await runBlocking { [client] in
            try client.waitJob(sandboxName: sandboxId, jobId: jobId)
        }
        return try JSONDecoder().decode(JobExit.self, from: Data(replyJson.utf8))
    }

    public func signalJob(sandboxId: String, jobId: String, signal: Int) async throws {
        try await runBlocking { [client] in
            try client.signalJob(sandboxName: sandboxId, jobId: jobId, signal: Int32(signal))
        }
    }

    public func killJob(sandboxId: String, jobId: String) async throws {
        try await runBlocking { [client] in
            try client.killJob(sandboxName: sandboxId, jobId: jobId)
        }
    }

    public func jobLogs(sandboxId: String, jobId: String, options: JobLogOptions) async throws -> [JobLogEntry] {
        let optsJson = try encodeOptionalJSON(options)
        let replyJson = try await runBlocking { [client] in
            try client.jobLogs(sandboxName: sandboxId, jobId: jobId, optionsJson: optsJson)
        }
        let arr = try parseJSONArray(replyJson)
        return arr.map { item in
            let ts = (item["timestamp"] as? NSNumber)?.int64Value ?? 0
            let src = JobOutputSource(rawValue: (item["source"] as? String) ?? "output") ?? .output
            let b64 = (item["dataBase64"] as? String) ?? ""
            let cursor = (item["cursor"] as? String) ?? "0"
            return JobLogEntry(
                timestamp: ts,
                source: src,
                data: Data(base64Encoded: b64) ?? Data(),
                cursor: cursor
            )
        }
    }

    // MARK: - Guest Filesystem

    public func fsRead(sandboxId: String, path: String) async throws -> Data {
        let replyJson = try await runBlocking { [client] in
            try client.fsRead(name: sandboxId, path: path)
        }
        let obj = try parseJSONObject(replyJson)
        guard let b64 = obj["dataBase64"] as? String, let data = Data(base64Encoded: b64) else {
            throw MicrosandboxError.sandboxFsOps("Invalid base64 response from fs_read")
        }
        return data
    }

    public func fsWrite(sandboxId: String, path: String, data: Data) async throws {
        let b64 = data.base64EncodedString()
        try await runBlocking { [client] in
            try client.fsWrite(name: sandboxId, path: path, dataBase64: b64)
        }
    }

    public func fsList(sandboxId: String, path: String) async throws -> [FsEntry] {
        let replyJson = try await runBlocking { [client] in
            try client.fsList(name: sandboxId, path: path)
        }
        let arr = try parseJSONArray(replyJson)
        return arr.map { item in
            FsEntry(
                path: (item["path"] as? String) ?? "",
                kind: FsEntryKind(rawValue: (item["kind"] as? String) ?? "other") ?? .other,
                size: (item["size"] as? NSNumber)?.int64Value ?? 0,
                mode: (item["mode"] as? NSNumber)?.intValue ?? 0
            )
        }
    }

    public func fsMkdir(sandboxId: String, path: String) async throws {
        try await runBlocking { [client] in try client.fsMkdir(name: sandboxId, path: path) }
    }

    public func fsRemoveDir(sandboxId: String, path: String) async throws {
        try await runBlocking { [client] in try client.fsRemoveDir(name: sandboxId, path: path) }
    }

    public func fsRemove(sandboxId: String, path: String) async throws {
        try await runBlocking { [client] in try client.fsRemove(name: sandboxId, path: path) }
    }

    public func fsCopy(sandboxId: String, from: String, to: String) async throws {
        try await runBlocking { [client] in try client.fsCopy(name: sandboxId, from: from, to: to) }
    }

    public func fsRename(sandboxId: String, from: String, to: String) async throws {
        try await runBlocking { [client] in try client.fsRename(name: sandboxId, from: from, to: to) }
    }

    public func fsStat(sandboxId: String, path: String) async throws -> FsMetadata {
        let replyJson = try await runBlocking { [client] in
            try client.fsStat(name: sandboxId, path: path)
        }
        let obj = try parseJSONObject(replyJson)
        return FsMetadata(
            kind: FsEntryKind(rawValue: (obj["kind"] as? String) ?? "other") ?? .other,
            size: (obj["size"] as? NSNumber)?.int64Value ?? 0,
            mode: (obj["mode"] as? NSNumber)?.intValue ?? 0
        )
    }

    public func fsExists(sandboxId: String, path: String) async throws -> Bool {
        try await runBlocking { [client] in
            try client.fsExists(name: sandboxId, path: path)
        }
    }

    // MARK: - Volumes

    public func createVolume(_ request: VolumeCreateRequest) async throws -> VolumeInfo {
        let data = try JSONEncoder().encode(request)
        guard let specJson = String(data: data, encoding: .utf8) else {
            throw MicrosandboxError.invalidConfig("Failed to encode VolumeCreateRequest")
        }
        let replyJson = try await runBlocking { [client] in
            try client.createVolume(specJson: specJson)
        }
        let obj = try parseJSONObject(replyJson)
        let name = (obj["name"] as? String) ?? request.name
        return VolumeInfo(id: name, name: name, kind: request.kind)
    }

    public func listVolumes() async throws -> [VolumeInfo] {
        let replyJson = try await runBlocking { [client] in
            try client.listVolumes()
        }
        let obj = try parseJSONObject(replyJson)
        let items = (obj["items"] as? [[String: Any]]) ?? []
        return items.compactMap { item in
            guard let name = item["name"] as? String else { return nil }
            return VolumeInfo(id: name, name: name, kind: .dir)
        }
    }

    public func getVolume(name: String) async throws -> VolumeInfo {
        let replyJson = try await runBlocking { [client] in
            try client.getVolume(name: name)
        }
        let obj = try parseJSONObject(replyJson)
        let resolved = (obj["name"] as? String) ?? name
        return VolumeInfo(id: resolved, name: resolved, kind: .dir)
    }

    public func removeVolume(name: String) async throws {
        try await runBlocking { [client] in
            try client.removeVolume(name: name)
        }
    }

    // MARK: - Snapshots

    public func listSnapshots() async throws -> [SnapshotMetadata] {
        let replyJson = try await runBlocking { [client] in
            try client.listSnapshots()
        }
        let obj = try parseJSONObject(replyJson)
        let items = (obj["items"] as? [[String: Any]]) ?? []
        return items.map { decodeSnapshotMetadata(from: $0, defaultRuntime: kind) }
    }

    public func getSnapshot(name: String) async throws -> SnapshotMetadata {
        let replyJson = try await runBlocking { [client] in
            try client.getSnapshot(name: name)
        }
        return try decodeSnapshotMetadata(replyJson, defaultRuntime: kind)
    }

    public func removeSnapshot(name: String) async throws {
        try await runBlocking { [client] in
            try client.removeSnapshot(name: name)
        }
    }

    public func removeSnapshotById(id: String) async throws {
        try await runBlocking { [client] in
            try client.removeSnapshotById(id: id)
        }
    }

    public func restoreSnapshot(snapshot: String, overrides: RestoreOverrides) async throws -> SandboxCreatedRecord {
        let overridesJson = try encodeOptionalJSON(overrides)
        let replyJson = try await runBlocking { [client] in
            try client.restoreSnapshot(snapshot: snapshot, overridesJson: overridesJson)
        }
        let obj = try parseJSONObject(replyJson)
        let resolvedName = (obj["name"] as? String) ?? overrides.name ?? snapshot
        let sandboxId = (obj["sandboxId"] as? String) ?? resolvedName
        rememberHandle(sandboxId, name: resolvedName)
        return SandboxCreatedRecord(
            sandboxId: sandboxId,
            name: resolvedName,
            agentVersion: RustCore.sdkVersion,
            inWorker: false
        )
    }

    // MARK: - Cloud Services

    public func createService(slug: String, sandbox: String, port: Int) async throws -> ServiceInfo {
        let u16Port = try validateServicePort(port)
        let replyJson = try await runBlocking { [client] in
            try client.createService(slug: slug, sandbox: sandbox, port: u16Port)
        }
        return try decodeServiceInfo(replyJson)
    }

    public func getService(slug: String) async throws -> ServiceInfo {
        let replyJson = try await runBlocking { [client] in
            try client.getService(slug: slug)
        }
        return try decodeServiceInfo(replyJson)
    }

    public func listServices(options: ServiceListOptions) async throws -> ServiceInfoPage {
        let optsJson: String? = (options.sandbox == nil && options.limit == nil && options.cursor == nil)
            ? nil
            : try encodeOptionalJSON(options)
        let replyJson = try await runBlocking { [client] in
            try client.listServices(optionsJson: optsJson)
        }
        return try JSONDecoder().decode(ServiceInfoPage.self, from: Data(replyJson.utf8))
    }

    public func updateService(slug: String, sandbox: String, port: Int) async throws -> ServiceInfo {
        let u16Port = try validateServicePort(port)
        let replyJson = try await runBlocking { [client] in
            try client.updateService(slug: slug, sandbox: sandbox, port: u16Port)
        }
        return try decodeServiceInfo(replyJson)
    }

    public func enableService(slug: String) async throws -> ServiceInfo {
        let replyJson = try await runBlocking { [client] in
            try client.enableService(slug: slug)
        }
        return try decodeServiceInfo(replyJson)
    }

    public func disableService(slug: String) async throws -> ServiceInfo {
        let replyJson = try await runBlocking { [client] in
            try client.disableService(slug: slug)
        }
        return try decodeServiceInfo(replyJson)
    }

    public func removeService(slug: String) async throws {
        try await runBlocking { [client] in
            try client.removeService(slug: slug)
        }
    }
}

extension NativeRuntimeEngine: HandleLifecycleEngine {
    internal func releaseSandboxHandle(_ sandboxId: String) {
        forgetHandle(sandboxId)
        client.releaseSandboxHandle(handleId: sandboxId)
    }

    internal func lookupRunningSandbox(name: String) async throws -> SandboxCreatedRecord {
        let replyJson: String
        do {
            replyJson = try await runBlocking { [client] in
                try client.getSandbox(name: name)
            }
        } catch let err as MicrosandboxError where err.code == .sandboxNotFound {
            throw MicrosandboxError.sandboxNotFound(name)
        }

        let obj = try parseJSONObject(replyJson)
        let resolvedName = (obj["name"] as? String) ?? name
        let sandboxId = (obj["sandboxId"] as? String) ?? resolvedName

        let isRunning: Bool
        if let info = obj["info"] as? [String: Any],
           let statusRaw = info["status"] as? String {
            isRunning = (statusRaw == SandboxStatus.running.rawValue)
        } else {
            do {
                isRunning = try await sandboxStatus(sandboxId: sandboxId) == .running
            } catch {
                releaseSandboxHandle(sandboxId)
                throw error
            }
        }

        guard isRunning else {
            releaseSandboxHandle(sandboxId)
            throw MicrosandboxError.sandboxNotRunning(name)
        }

        rememberHandle(sandboxId, name: resolvedName)
        return SandboxCreatedRecord(sandboxId: sandboxId, name: resolvedName)
    }
}

/// High-level desktop local context (`vm` KVM/HVF/WHP by default, or `.runtime(.wasm)`).
public final class LocalContext: Sendable {
    public let engine: NativeRuntimeEngine

    public init(_ options: LocalContextOptions = LocalContextOptions()) throws {
        self.engine = try NativeRuntimeEngine.local(options)
    }

    /// Create a fluent ``SandboxBuilder`` bound to this local desktop context.
    public func sandbox(_ name: String = "sandbox") -> SandboxBuilder {
        Sandbox.builder(name).engine(engine)
    }
}

/// High-level Managed Cloud context (works from macOS, Linux, and iOS when built with `cloud`).
public final class RemoteContext: Sendable {
    public let engine: NativeRuntimeEngine

    public init(apiKey: String, url: String? = nil, requestTimeoutMs: Int? = nil) throws {
        self.engine = try NativeRuntimeEngine.cloud(
            RemoteContextOptions(apiKey: apiKey, url: url, requestTimeoutMs: requestTimeoutMs)
        )
    }

    public init(_ options: RemoteContextOptions) throws {
        self.engine = try NativeRuntimeEngine.cloud(options)
    }

    /// Construct from `MSB_API_KEY` and optional `MSB_API_URL`.
    public static func fromEnv() throws -> RemoteContext {
        try RemoteContext(RemoteContextOptions())
    }

    /// Construct from a named profile in `~/.microsandbox/config.json`.
    public static func fromProfile(_ name: String) throws -> RemoteContext {
        try RemoteContext(RemoteContextOptions(profile: name))
    }

    /// Create a fluent ``SandboxBuilder`` bound to this Managed Cloud context.
    public func sandbox(_ name: String = "sandbox") -> SandboxBuilder {
        Sandbox.builder(name).engine(engine)
    }

    /// Create a fluent ``ServiceBuilder`` bound to this Managed Cloud context.
    public func service(_ slug: String) -> ServiceBuilder {
        Service.builder(slug).engine(engine)
    }

    /// Create a fluent ``VolumeBuilder`` bound to this Managed Cloud context.
    public func volume(_ name: String) -> VolumeBuilder {
        Volume.builder(name).engine(engine)
    }
}

// MARK: - Private Helpers

private func encodeOptionalJSON<T: Encodable>(_ value: T) throws -> String? {
    let data = try JSONEncoder().encode(value)
    return String(data: data, encoding: .utf8)
}

private func encodeExecOptions(args: [String], options: ExecWireOptions?) throws -> String? {
    var payload: [String: Any] = [:]
    var allArgs = args
    if let optArgs = options?.args {
        allArgs.append(contentsOf: optArgs)
    }
    if !allArgs.isEmpty { payload["args"] = allArgs }
    if let cwd = options?.cwd { payload["cwd"] = cwd }
    if let user = options?.user { payload["user"] = user }
    if let env = options?.env, !env.isEmpty { payload["env"] = env }
    if let timeoutMs = options?.timeoutMs { payload["timeoutMs"] = timeoutMs }
    if let stdinB64 = options?.stdinBase64 { payload["stdinBase64"] = stdinB64 }
    guard !payload.isEmpty else { return nil }
    let data = try JSONSerialization.data(withJSONObject: payload)
    return String(data: data, encoding: .utf8)
}

private func decodeExecOutput(_ json: String) throws -> ExecOutput {
    let obj = try parseJSONObject(json)
    let statusObj = (obj["status"] as? [String: Any]) ?? [:]
    let code = (statusObj["code"] as? NSNumber)?.intValue ?? 0
    let stdoutB64 = (obj["stdoutBase64"] as? String) ?? ""
    let stderrB64 = (obj["stderrBase64"] as? String) ?? ""
    return ExecOutput(
        code: code,
        stdoutBytes: Data(base64Encoded: stdoutB64) ?? Data(),
        stderrBytes: Data(base64Encoded: stderrB64) ?? Data()
    )
}

private func decodeSandboxInfo(_ obj: [String: Any], defaultRuntime: String) -> SandboxInfo? {
    guard let name = obj["name"] as? String else { return nil }
    let id = (obj["id"] as? String) ?? name
    let statusRaw = (obj["status"] as? String) ?? "stopped"
    let status = SandboxStatus(rawValue: statusRaw) ?? .stopped
    let runtime = (obj["runtime"] as? String) ?? defaultRuntime
    let inWorker = (obj["inWorker"] as? Bool) ?? false
    let cpus = (obj["cpus"] as? NSNumber)?.intValue ?? 1
    let memoryMib = (obj["memoryMib"] as? NSNumber)?.intValue ?? 256
    let hostname = (obj["hostname"] as? String) ?? name
    let labels = (obj["labels"] as? [String: String]) ?? [:]
    let createdAt: Date = {
        if let iso = obj["createdAt"] as? String,
           let parsed = ISO8601DateFormatter().date(from: iso) {
            return parsed
        }
        return Date()
    }()
    return SandboxInfo(
        id: id,
        name: name,
        status: status,
        runtime: runtime,
        inWorker: inWorker,
        cpus: cpus,
        memoryMib: memoryMib,
        hostname: hostname,
        labels: labels,
        createdAt: createdAt
    )
}

private func decodeSandboxConfig(
    _ obj: [String: Any],
    fallbackName: String,
    defaultRuntime: String
) -> SandboxConfig {
    let name = (obj["name"] as? String) ?? fallbackName
    let image = obj["image"] as? String
    let runtimeRaw = (obj["runtime"] as? String) ?? (defaultRuntime == "local" ? "vm" : defaultRuntime)
    let runtime = SandboxRuntimeName(rawValue: runtimeRaw) ?? .vm
    let cpus = (obj["cpus"] as? NSNumber)?.intValue ?? 1
    let maxCpus = (obj["maxCpus"] as? NSNumber)?.intValue
    let memoryMib = (obj["memoryMib"] as? NSNumber)?.intValue ?? 256
    let maxMemoryMib = (obj["maxMemoryMib"] as? NSNumber)?.intValue
    let hostname = (obj["hostname"] as? String) ?? name
    let workdir = obj["workdir"] as? String
    let shell = (obj["shell"] as? String) ?? "/bin/sh"
    let user = obj["user"] as? String
    let env = (obj["env"] as? [String: String]) ?? [:]
    let labels = (obj["labels"] as? [String: String]) ?? [:]
    let entrypoint = obj["entrypoint"] as? [String]
    let cmd = obj["cmd"] as? [String]
    let scripts = (obj["scripts"] as? [String: String]) ?? [:]
    let netObj = obj["network"] as? [String: Any]
    let netEnabled = (netObj?["enabled"] as? Bool) ?? true
    let netStrict = (netObj?["strict"] as? Bool) ?? false
    let netTrustHostCAs = (netObj?["trustHostCAs"] as? Bool) ?? false
    let netMaxTcp = (netObj?["maxTcpConnections"] as? NSNumber)?.intValue
    let netMaxUdp = (netObj?["maxUdpConnections"] as? NSNumber)?.intValue
    let netPolicy: BuiltNetworkPolicy? = {
        guard let rawPolicy = netObj?["policy"],
              JSONSerialization.isValidJSONObject(rawPolicy),
              let data = try? JSONSerialization.data(withJSONObject: rawPolicy) else { return nil }
        return try? JSONDecoder().decode(BuiltNetworkPolicy.self, from: data)
    }()
    let netDns: DnsConfig? = {
        guard let dnsObj = netObj?["dns"] as? [String: Any], !dnsObj.isEmpty else {
            return nil
        }
        let rebindProtection = (dnsObj["rebindProtection"] as? Bool) ?? true
        let nameservers = (dnsObj["nameservers"] as? [String]) ?? []
        let queryTimeoutMs = (dnsObj["queryTimeoutMs"] as? NSNumber)?.intValue ?? 5000
        return DnsConfig(
            rebindProtection: rebindProtection,
            nameservers: nameservers,
            queryTimeoutMs: queryTimeoutMs
        )
    }()
    let netTls: TlsConfig? = {
        guard let tlsObj = netObj?["tls"] as? [String: Any], !tlsObj.isEmpty else {
            return nil
        }
        let enabled = (tlsObj["enabled"] as? Bool) ?? (tlsObj["intercept"] as? Bool) ?? true
        let bypass = (tlsObj["bypass"] as? [String]) ?? []
        let verifyUpstream = (tlsObj["verifyUpstream"] as? Bool) ?? true
        let interceptedPorts = (tlsObj["interceptedPorts"] as? [NSNumber])?.map(\.intValue) ?? [443]
        let blockQuic = (tlsObj["blockQuic"] as? Bool) ?? true
        let upstreamCaCertPaths = (tlsObj["upstreamCaCertPaths"] as? [String]) ?? []
        let interceptCaCertPath = tlsObj["interceptCaCertPath"] as? String
        let interceptCaKeyPath = tlsObj["interceptCaKeyPath"] as? String
        return TlsConfig(
            enabled: enabled,
            bypass: bypass,
            verifyUpstream: verifyUpstream,
            interceptedPorts: interceptedPorts,
            blockQuic: blockQuic,
            upstreamCaCertPaths: upstreamCaCertPaths,
            interceptCaCertPath: interceptCaCertPath,
            interceptCaKeyPath: interceptCaKeyPath
        )
    }()
    let netProxy: OutboundProxy? = {
        guard let rawProxy = netObj?["proxy"],
              JSONSerialization.isValidJSONObject(rawProxy),
              let data = try? JSONSerialization.data(withJSONObject: rawProxy) else { return nil }
        return try? JSONDecoder().decode(OutboundProxy.self, from: data)
    }()
    let securityRaw = (obj["security"] as? String) ?? "default"
    let security = SecurityProfile(rawValue: securityRaw) ?? .default
    let logLevel = (obj["logLevel"] as? String).flatMap(LogLevel.init(rawValue:))
    let quietLogs = (obj["quietLogs"] as? Bool) ?? false
    let ephemeral = (obj["ephemeral"] as? Bool) ?? false
    let metricsSampleIntervalMs = (obj["metricsSampleIntervalMs"] as? NSNumber)?.intValue
    let metricsSampleDisabled = (obj["metricsSampleDisabled"] as? Bool) ?? false
    let maxDurationSeconds = (obj["maxDurationSeconds"] as? NSNumber)?.intValue
    let idleTimeoutSeconds = (obj["idleTimeoutSeconds"] as? NSNumber)?.intValue

    return SandboxConfig(
        name: name,
        image: image,
        runtime: runtime,
        cpus: cpus,
        maxCpus: maxCpus,
        memoryMib: memoryMib,
        maxMemoryMib: maxMemoryMib,
        hostname: hostname,
        workdir: workdir,
        shell: shell,
        user: user,
        env: env,
        labels: labels,
        entrypoint: entrypoint,
        cmd: cmd,
        scripts: scripts,
        network: NetworkConfig(
            enabled: netEnabled,
            policy: netPolicy,
            dns: netDns,
            tls: netTls,
            maxTcpConnections: netMaxTcp,
            maxUdpConnections: netMaxUdp,
            strict: netStrict,
            trustHostCAs: netTrustHostCAs,
            proxy: netProxy
        ),
        security: security,
        logLevel: logLevel,
        quietLogs: quietLogs,
        ephemeral: ephemeral,
        metricsSampleIntervalMs: metricsSampleIntervalMs,
        metricsSampleDisabled: metricsSampleDisabled,
        maxDurationSeconds: maxDurationSeconds,
        idleTimeoutSeconds: idleTimeoutSeconds
    )
}

private func decodeSnapshotMetadata(
    _ raw: String,
    defaultRuntime: String = "vm"
) throws -> SnapshotMetadata {
    let obj = try parseJSONObject(raw)
    return decodeSnapshotMetadata(from: obj, defaultRuntime: defaultRuntime)
}

private func decodeSnapshotMetadata(
    from obj: [String: Any],
    defaultRuntime: String = "vm"
) -> SnapshotMetadata {
    let id = (obj["id"] as? String)
        ?? (obj["reference"] as? String)
        ?? (obj["checkpointId"] as? String)
        ?? ""
    let name = (obj["name"] as? String) ?? id
    let group = (obj["group"] as? String) ?? name
    let sourceSandbox = (obj["sourceSandbox"] as? String) ?? ""
    let sizeBytes = (obj["sizeBytes"] as? NSNumber)?.int64Value ?? 0
    let scope = SnapshotScope(rawValue: (obj["scope"] as? String) ?? "disk") ?? .disk
    let labels: [String: String] = {
        if let direct = obj["labels"] as? [String: String] {
            return direct
        }
        if let raw = obj["labels"] as? [String: Any] {
            return raw.compactMapValues { $0 as? String }
        }
        return [:]
    }()
    let createdAt = (obj["createdAt"] as? String) ?? ""
    var cfgObj = (obj["config"] as? [String: Any]) ?? [:]
    if cfgObj["image"] == nil, let imageRef = obj["imageRef"] as? String {
        cfgObj["image"] = imageRef
    }
    let fallbackName = sourceSandbox.isEmpty ? (name.isEmpty ? group : name) : sourceSandbox
    let config = decodeSandboxConfig(cfgObj, fallbackName: fallbackName, defaultRuntime: defaultRuntime)
    return SnapshotMetadata(
        id: id,
        group: group,
        name: name,
        sourceSandbox: sourceSandbox,
        sizeBytes: sizeBytes,
        scope: scope,
        labels: labels,
        createdAt: createdAt,
        config: config
    )
}

private func validateServicePort(_ port: Int) throws -> UInt16 {
    guard port >= 1 && port <= Int(UInt16.max) else {
        throw MicrosandboxError.invalidConfig(
            "service target port must be between 1 and 65535 (got \(port))"
        )
    }
    return UInt16(port)
}

private func decodeServiceInfo(_ raw: String) throws -> ServiceInfo {
    try JSONDecoder().decode(ServiceInfo.self, from: Data(raw.utf8))
}

private func parseJSONObject(_ raw: String) throws -> [String: Any] {
    guard let obj = try JSONSerialization.jsonObject(with: Data(raw.utf8)) as? [String: Any] else {
        throw MicrosandboxError.protocol("Expected JSON object from native runtime")
    }
    return obj
}

private func parseJSONArray(_ raw: String) throws -> [[String: Any]] {
    guard let arr = try JSONSerialization.jsonObject(with: Data(raw.utf8)) as? [[String: Any]] else {
        throw MicrosandboxError.protocol("Expected JSON array from native runtime")
    }
    return arr
}

private func mapNativeRuntimeError(_ error: any Error) -> MicrosandboxError {
    if let err = error as? MicrosandboxError { return err }
    if let native = error as? NativeBridgeError {
        switch native {
        case .InvalidConfig(let detail): return .invalidConfig(detail)
        case .NetworkBuilder(let detail): return .networkBuilder(detail)
        case .SandboxNotFound(let detail): return MicrosandboxError(code: .sandboxNotFound, message: detail)
        case .SandboxAlreadyExists(let detail): return MicrosandboxError(code: .sandboxAlreadyExists, message: detail)
        case .SandboxNotRunning(let detail): return MicrosandboxError(code: .sandboxNotRunning, message: detail)
        case .VolumeNotFound(let detail): return MicrosandboxError(code: .volumeNotFound, message: detail)
        case .VolumeAlreadyExists(let detail): return MicrosandboxError(code: .volumeAlreadyExists, message: detail)
        case .SnapshotNotFound(let detail): return MicrosandboxError(code: .snapshotNotFound, message: detail)
        case .SnapshotAlreadyExists(let detail): return MicrosandboxError(code: .snapshotAlreadyExists, message: detail)
        case .ServiceNotFound(let detail): return MicrosandboxError(code: .serviceNotFound, message: detail)
        case .ServiceAlreadyExists(let detail): return MicrosandboxError(code: .serviceAlreadyExists, message: detail)
        case .ServiceError(let metadataJson, let detail):
            return MicrosandboxError(
                code: .serviceError,
                message: detail,
                serviceError: ServiceErrorDetails.decode(metadataJson: metadataJson)
            )
        case .Unsupported(let detail): return .unsupportedOperation(detail)
        case .ConnectFailed(let detail): return .connectFailed(detail)
        case .Transport(let detail): return .runtime(detail)
        }
    }
    return .runtime(error.localizedDescription)
}
