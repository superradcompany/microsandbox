import Foundation
import MicrosandboxUniFFI

/// Resolved local runtime paths (`bundled == true` on iOS where the Wasm runtime ships in the app).
public struct ResolvedRuntime: Sendable, Codable, Equatable {
    public let msbPath: String?
    public let libkrunfwPath: String?
    public let bundled: Bool

    public init(msbPath: String?, libkrunfwPath: String?, bundled: Bool) {
        self.msbPath = msbPath
        self.libkrunfwPath = libkrunfwPath
        self.bundled = bundled
    }
}

/// Check whether the local runtime is installed (always `true` on iOS where the Wasm runtime is bundled).
public func isRuntimeInstalled() -> Bool {
    RustCore.isRuntimeInstalled
}

/// Reuse an existing desktop runtime or install one if missing.
/// On iOS, returns immediately with `bundled == true`.
public func ensureRuntime() async throws -> ResolvedRuntime {
    try await withCheckedThrowingContinuation { cont in
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                cont.resume(returning: try RustCore.ensureRuntime())
            } catch {
                cont.resume(throwing: error)
            }
        }
    }
}

/// Swift facade over the compiled `sdk/rust` (`microsandbox-uniffi`) portable core.
///
/// Delegates sandbox name validation, RFC 2181 `NetworkPolicy` validation,
/// `SandboxConfig` / `VolumeConfig` building, and `BridgeContext` lifecycle
/// orchestration directly to Rust so Swift, Kotlin, Dart, and `/web` share one
/// single source of truth.
public enum RustCore {
    /// Compiled `sdk/rust` (`microsandbox-uniffi`) crate version.
    public static var sdkVersion: String {
        MicrosandboxUniFFI.sdkVersion()
    }

    /// Whether this target slice includes the desktop local VM runtime (`msb` + `vm` / `wasm`).
    public static var hasLocalRuntime: Bool {
        MicrosandboxUniFFI.hasLocalRuntime()
    }

    /// Whether this target slice includes the Managed Cloud backend (`RemoteContext`).
    public static var hasCloudRuntime: Bool {
        MicrosandboxUniFFI.hasCloudRuntime()
    }

    /// Whether the local runtime is installed (or bundled on iOS).
    public static var isRuntimeInstalled: Bool {
        MicrosandboxUniFFI.isRuntimeInstalled()
    }

    /// Reuse an existing desktop runtime or install one if missing.
    public static func ensureRuntime() throws -> ResolvedRuntime {
        do {
            let raw = try MicrosandboxUniFFI.ensureRuntime()
            return try JSONDecoder().decode(ResolvedRuntime.self, from: Data(raw.utf8))
        } catch {
            throw mapNativeBridgeError(error)
        }
    }

    /// Validate a sandbox name using the canonical `sdk/rust` validator.
    public static func validateSandboxName(_ name: String) throws {
        do {
            try MicrosandboxUniFFI.validateSandboxName(name: name)
        } catch {
            throw mapNativeBridgeError(error)
        }
    }

    /// Validate a ``BuiltNetworkPolicy`` using `microsandbox-network`'s pure-Rust
    /// RFC 2181 DNS validator, CIDR/IP parser, and port-range checks.
    public static func validateNetworkPolicy(_ policy: BuiltNetworkPolicy) throws -> String {
        let data = try JSONEncoder().encode(policy)
        guard let json = String(data: data, encoding: .utf8) else {
            throw MicrosandboxError.invalidConfig("Failed to encode NetworkPolicy as UTF-8 JSON")
        }
        do {
            return try MicrosandboxUniFFI.validateNetworkPolicyJson(policyJson: json)
        } catch {
            throw mapNativeBridgeError(error)
        }
    }

    /// Validate and build a ``SandboxConfig`` through the real `sdk/rust` `SandboxBuilder`.
    /// Returns the canonical `sdk/rust` `SandboxConfig` JSON string.
    public static func buildSandboxConfig(_ config: SandboxConfig) throws -> String {
        let data = try JSONEncoder().encode(config)
        guard let json = String(data: data, encoding: .utf8) else {
            throw MicrosandboxError.invalidConfig("Failed to encode SandboxConfig as UTF-8 JSON")
        }
        do {
            return try MicrosandboxUniFFI.buildSandboxConfigJson(specJson: json)
        } catch {
            throw mapNativeBridgeError(error)
        }
    }

    /// Validate and normalize a volume specification JSON through `sdk/rust`.
    public static func buildVolumeConfig(specJSON: String) throws -> String {
        do {
            return try MicrosandboxUniFFI.buildVolumeConfigJson(specJson: specJSON)
        } catch {
            throw mapNativeBridgeError(error)
        }
    }

    /// Validate and normalize a ``VolumeCreateRequest`` through `sdk/rust`.
    public static func buildVolumeConfig(_ request: VolumeCreateRequest) throws -> String {
        let data = try JSONEncoder().encode(request)
        guard let json = String(data: data, encoding: .utf8) else {
            throw MicrosandboxError.invalidConfig("Failed to encode VolumeCreateRequest as UTF-8 JSON")
        }
        return try buildVolumeConfig(specJSON: json)
    }
}

/// Callback closure invoked by Rust's `BridgeContext` for lifecycle RPCs.
public typealias RustBridgeRpcHandler = @Sendable (_ method: String, _ paramsJSON: String) throws -> String

private final class ClosureNativeBridgeTransport: NativeBridgeTransport, @unchecked Sendable {
    private let handler: RustBridgeRpcHandler

    init(handler: @escaping RustBridgeRpcHandler) {
        self.handler = handler
    }

    func call(method: String, paramsJson: String) throws -> String {
        do {
            return try handler(method, paramsJson)
        } catch let err as MicrosandboxError {
            throw mapToNativeError(err)
        } catch {
            throw NativeBridgeError.Transport(detail: error.localizedDescription)
        }
    }
}

/// Swift wrapper around `sdk/rust`'s `BridgeContext` (`NativeBridgeClient`).
///
/// Drives sandbox and volume lifecycle operations through `sdk/rust`, calling
/// back into the supplied Swift transport (e.g. ``WKWebViewEngine``) only for
/// host VM lifecycle RPCs.
public final class RustBridgeClient: @unchecked Sendable {
    private let client: NativeBridgeClient

    /// Create a Rust-backed bridge client over a Swift RPC handler.
    public init(rpcHandler: @escaping RustBridgeRpcHandler) throws {
        do {
            self.client = try NativeBridgeClient(
                transport: ClosureNativeBridgeTransport(handler: rpcHandler)
            )
        } catch {
            throw mapNativeBridgeError(error)
        }
    }

    public func createSandbox(_ config: SandboxConfig) throws -> String {
        let data = try JSONEncoder().encode(config)
        guard let json = String(data: data, encoding: .utf8) else {
            throw MicrosandboxError.invalidConfig("Failed to encode SandboxConfig as UTF-8 JSON")
        }
        return try callRust { try client.createSandbox(specJson: json) }
    }

    public func getSandbox(name: String) throws -> String {
        try callRust { try client.getSandbox(name: name) }
    }

    public func listSandboxes() throws -> String {
        try callRust { try client.listSandboxes() }
    }

    public func startSandbox(name: String) throws -> String {
        try callRust { try client.startSandbox(name: name) }
    }

    public func releaseSandboxHandle(_ handleId: String) {
        client.releaseSandboxHandle(handleId: handleId)
    }

    public func stopSandbox(name: String) throws {
        try callRust { try client.stopSandbox(name: name) }
    }

    public func killSandbox(name: String) throws {
        try callRust { try client.killSandbox(name: name) }
    }

    public func removeSandbox(name: String) throws {
        try callRust { try client.removeSandbox(name: name) }
    }

    public func sandboxMetrics(name: String) throws -> String {
        try callRust { try client.sandboxMetrics(name: name) }
    }

    public func sandboxLogs(name: String, tail: UInt32? = nil, sinceMs: Int64? = nil) throws -> String {
        try callRust { try client.sandboxLogs(name: name, tail: tail, sinceMs: sinceMs) }
    }

    public func createVolume(specJSON: String) throws -> String {
        try callRust { try client.createVolume(specJson: specJSON) }
    }

    public func getVolume(name: String) throws -> String {
        try callRust { try client.getVolume(name: name) }
    }

    public func listVolumes() throws -> String {
        try callRust { try client.listVolumes() }
    }

    public func removeVolume(name: String) throws {
        try callRust { try client.removeVolume(name: name) }
    }

    private func callRust<T>(_ body: () throws -> T) throws -> T {
        do {
            return try body()
        } catch {
            throw mapNativeBridgeError(error)
        }
    }
}

private final class BlockingResultBox<V>: @unchecked Sendable {
    var result: Result<V, Error>?
}

/// Bridge an `async throws` Swift operation onto a Rust `spawn_blocking` thread.
internal func blockingAwait<T: Sendable>(
    _ operation: @escaping @Sendable () async throws -> T
) throws -> T {
    if Thread.isMainThread {
        throw MicrosandboxError.runtime(
            "Synchronous Rust bridge RPC cannot block the main thread; invoke from a background task or use RustBackedSandboxEngine"
        )
    }
    let box = BlockingResultBox<T>()
    let semaphore = DispatchSemaphore(value: 0)
    Task.detached {
        do {
            box.result = .success(try await operation())
        } catch {
            box.result = .failure(error)
        }
        semaphore.signal()
    }
    semaphore.wait()
    switch box.result {
    case .success(let value):
        return value
    case .failure(let error):
        throw error
    case .none:
        throw MicrosandboxError(code: .runtime, message: "Async bridge operation ended without result")
    }
}

private actor AsyncCallGate {
    private var locked = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    func withLock<T: Sendable>(_ operation: @Sendable () async throws -> T) async throws -> T {
        if locked {
            await withCheckedContinuation { cont in
                waiters.append(cont)
            }
        } else {
            locked = true
        }
        defer { release() }
        return try await operation()
    }

    private func release() {
        if let next = waiters.first {
            waiters.removeFirst()
            next.resume()
        } else {
            locked = false
        }
    }
}

private final class CallCaptureBox<T: Sendable>: @unchecked Sendable {
    var value: T?
}

private enum ActiveBridgeCall: @unchecked Sendable {
    case createSandbox(config: SandboxConfig, result: CallCaptureBox<SandboxCreatedRecord>)
    case startSandbox(result: CallCaptureBox<SandboxCreatedRecord>)
    case listSandboxes(result: CallCaptureBox<SandboxPage>)
    case createVolume(request: VolumeCreateRequest, result: CallCaptureBox<VolumeInfo>)
    case getVolume(result: CallCaptureBox<VolumeInfo>)
    case listVolumes(result: CallCaptureBox<[VolumeInfo]>)
}

/// ``SandboxEngine`` adapter routing sandbox and volume lifecycle calls through
/// `sdk/rust`'s `BridgeContext` (`RustBridgeClient`), which calls back into the
/// wrapped host engine (e.g. ``WKWebViewEngine``) via `NativeBridgeTransport`.
public final class RustBackedSandboxEngine: SandboxEngine, @unchecked Sendable {
    public let underlying: any SandboxEngine
    internal let rustClient: RustBridgeClient
    private let stateLock = NSLock()
    private let bridgeGate = AsyncCallGate()
    private var activeCall: ActiveBridgeCall?
    private var sandboxIdToName: [String: String] = [:]

    public init(wrapping engine: any SandboxEngine) throws {
        self.underlying = engine
        final class WeakRef: @unchecked Sendable {
            weak var target: RustBackedSandboxEngine?
        }
        let ref = WeakRef()
        self.rustClient = try RustBridgeClient { method, paramsJSON in
            guard let owner = ref.target else {
                throw MicrosandboxError(code: .runtime, message: "RustBackedSandboxEngine deallocated")
            }
            return try owner.handleRustTransportRPC(method: method, paramsJSON: paramsJSON)
        }
        ref.target = self
    }

    private func withLock<T>(_ body: () -> T) -> T {
        stateLock.lock()
        defer { stateLock.unlock() }
        return body()
    }

    private func withScopedBridgeCall<T: Sendable>(
        _ call: ActiveBridgeCall,
        _ operation: @escaping @Sendable () throws -> T
    ) async throws -> T {
        try await bridgeGate.withLock { [self] in
            self.withLock { self.activeCall = call }
            defer { self.withLock { self.activeCall = nil } }
            return try await Task.detached(priority: .userInitiated) {
                try operation()
            }.value
        }
    }

    private func handleRustTransportRPC(method: String, paramsJSON: String) throws -> String {
        let paramsData = Data(paramsJSON.utf8)
        let params = (try? JSONSerialization.jsonObject(with: paramsData)) as? [String: Any] ?? [:]

        switch method {
        case "msb.sandbox.create":
            let configObj = params["config"] as? [String: Any]
            let name = (configObj?["name"] as? String) ?? "sandbox"
            let current = withLock { activeCall }
            let cfg: SandboxConfig
            let captureBox: CallCaptureBox<SandboxCreatedRecord>?
            if case let .createSandbox(pendingCfg, box) = current, pendingCfg.name == name {
                cfg = pendingCfg
                captureBox = box
            } else {
                cfg = Sandbox.builder(name).build()
                captureBox = nil
            }
            let created = try blockingAwait { try await self.underlying.createSandbox(config: cfg) }
            captureBox?.value = created
            withLock {
                sandboxIdToName[created.sandboxId] = created.name
            }
            return try encodeJSON([
                "sandboxId": created.sandboxId,
                "name": created.name,
                "createdAt": ISO8601DateFormatter().string(from: Date()),
            ])

        case "msb.sandbox.info":
            let name = (params["name"] as? String) ?? ""
            guard let found = try blockingAwait({ try await self.underlying.findSandbox(name: name) }) else {
                throw MicrosandboxError(code: .sandboxNotFound, message: "sandbox `\(name)` not found")
            }
            defer {
                (self.underlying as? any HandleLifecycleEngine)?.releaseSandboxHandle(found.sandboxId)
            }
            let info = try blockingAwait { try await self.underlying.sandboxInfo(sandboxId: found.sandboxId) }
            return try encodeJSON([
                "id": found.sandboxId,
                "name": info.name,
                "status": info.status.rawValue,
                "createdAt": ISO8601DateFormatter().string(from: Date()),
            ])

        case "msb.sandbox.list":
            let page = try blockingAwait { try await self.underlying.listSandboxes() }
            if case let .listSandboxes(box) = withLock({ activeCall }) {
                box.value = page
            }
            let items: [[String: Any]] = page.items.map { item in
                [
                    "id": item.id,
                    "name": item.name,
                    "status": item.status.rawValue,
                ]
            }
            return try encodeJSON(["items": items])

        case "msb.sandbox.start":
            let name = (params["name"] as? String) ?? ""
            let started = try blockingAwait { try await self.underlying.startSandbox(name: name) }
            if case let .startSandbox(box) = withLock({ activeCall }) {
                box.value = started
            }
            withLock {
                sandboxIdToName[started.sandboxId] = started.name
            }
            return try encodeJSON([
                "sandboxId": started.sandboxId,
                "name": started.name,
                "createdAt": ISO8601DateFormatter().string(from: Date()),
            ])

        case "msb.sandbox.stop":
            let name = (params["name"] as? String) ?? ""
            let timeoutMs = params["timeoutMs"] as? Int
            if let found = try blockingAwait({ try await self.underlying.findSandbox(name: name) }) {
                defer {
                    (self.underlying as? any HandleLifecycleEngine)?.releaseSandboxHandle(found.sandboxId)
                }
                try blockingAwait { try await self.underlying.sandboxStop(sandboxId: found.sandboxId, timeoutMs: timeoutMs) }
            }
            return "{}"

        case "msb.sandbox.remove":
            let name = (params["name"] as? String) ?? ""
            try blockingAwait { try await self.underlying.removeSandbox(name: name) }
            return "{}"

        case "msb.sandbox.metrics":
            let name = (params["name"] as? String) ?? ""
            guard let found = try blockingAwait({ try await self.underlying.findSandbox(name: name) }) else {
                throw MicrosandboxError(code: .sandboxNotFound, message: "sandbox `\(name)` not found")
            }
            defer {
                (self.underlying as? any HandleLifecycleEngine)?.releaseSandboxHandle(found.sandboxId)
            }
            let metrics = try blockingAwait { try await self.underlying.sandboxMetrics(sandboxId: found.sandboxId) }
            return try encodeJSON([
                "cpuPercent": metrics.cpuPercent,
                "vcpuTimeNs": metrics.vcpuTimeNs,
                "memoryBytes": metrics.memoryBytes,
                "memoryLimitBytes": metrics.memoryLimitBytes,
                "diskReadBytes": metrics.diskReadBytes,
                "diskWriteBytes": metrics.diskWriteBytes,
                "netRxBytes": metrics.netRxBytes,
                "netTxBytes": metrics.netTxBytes,
                "uptimeMs": metrics.uptimeMs,
                "timestampMs": metrics.timestampMs,
            ])

        case "msb.volume.create":
            let name = (params["name"] as? String) ?? "volume"
            let current = withLock { activeCall }
            let req: VolumeCreateRequest
            let captureBox: CallCaptureBox<VolumeInfo>?
            if case let .createVolume(pendingReq, box) = current, pendingReq.name == name {
                req = pendingReq
                captureBox = box
            } else {
                req = VolumeCreateRequest(name: name)
                captureBox = nil
            }
            let info = try blockingAwait { try await self.underlying.createVolume(req) }
            captureBox?.value = info
            return try encodeJSON([
                "id": info.id,
                "name": info.name,
                "kind": info.kind.rawValue,
                "quotaMib": info.quotaMib as Any,
            ])

        case "msb.volume.get":
            let name = (params["name"] as? String) ?? ""
            let info = try blockingAwait { try await self.underlying.getVolume(name: name) }
            if case let .getVolume(box) = withLock({ activeCall }) {
                box.value = info
            }
            return try encodeJSON([
                "id": info.id,
                "name": info.name,
                "kind": info.kind.rawValue,
            ])

        case "msb.volume.list":
            let list = try blockingAwait { try await self.underlying.listVolumes() }
            if case let .listVolumes(box) = withLock({ activeCall }) {
                box.value = list
            }
            let items: [[String: Any]] = list.map { v in
                ["id": v.id, "name": v.name, "kind": v.kind.rawValue]
            }
            return try encodeJSON(["items": items])

        case "msb.volume.remove":
            let name = (params["name"] as? String) ?? ""
            try blockingAwait { try await self.underlying.removeVolume(name: name) }
            return "{}"

        default:
            return "{}"
        }
    }

    private func encodeJSON(_ obj: [String: Any]) throws -> String {
        let filtered = obj.compactMapValues { val -> Any? in
            if case Optional<Any>.none = val { return nil }
            return val
        }
        let data = try JSONSerialization.data(withJSONObject: filtered)
        return String(decoding: data, as: UTF8.self)
    }

    private static func releaseDiscardedOuterHandle(
        from replyJSON: String,
        on client: RustBridgeClient
    ) {
        guard let data = replyJSON.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let outerId = obj["sandboxId"] as? String else {
            return
        }
        client.releaseSandboxHandle(outerId)
    }

    // MARK: - SandboxEngine Lifecycle (Driven by sdk/rust BridgeContext)

    public func createSandbox(config: SandboxConfig) async throws -> SandboxCreatedRecord {
        let box = CallCaptureBox<SandboxCreatedRecord>()
        try await withScopedBridgeCall(.createSandbox(config: config, result: box)) { [rustClient] in
            let replyJSON = try rustClient.createSandbox(config)
            Self.releaseDiscardedOuterHandle(from: replyJSON, on: rustClient)
        }
        return box.value ?? SandboxCreatedRecord(sandboxId: config.name, name: config.name)
    }

    public func findSandbox(name: String) async throws -> SandboxCreatedRecord? {
        try await underlying.findSandbox(name: name)
    }

    public func findRunningSandbox(name: String) async throws -> SandboxCreatedRecord? {
        try await underlying.findRunningSandbox(name: name)
    }

    public func listSandboxes() async throws -> SandboxPage {
        let box = CallCaptureBox<SandboxPage>()
        _ = try await withScopedBridgeCall(.listSandboxes(result: box)) { [rustClient] in
            try rustClient.listSandboxes()
        }
        if let page = box.value {
            return page
        }
        return try await underlying.listSandboxes()
    }

    public func startSandbox(name: String) async throws -> SandboxCreatedRecord {
        let box = CallCaptureBox<SandboxCreatedRecord>()
        try await withScopedBridgeCall(.startSandbox(result: box)) { [rustClient] in
            let replyJSON = try rustClient.startSandbox(name: name)
            Self.releaseDiscardedOuterHandle(from: replyJSON, on: rustClient)
        }
        return box.value ?? SandboxCreatedRecord(sandboxId: name, name: name)
    }

    public func removeSandbox(name: String) async throws {
        try await Task.detached(priority: .userInitiated) { [rustClient] in
            try rustClient.removeSandbox(name: name)
        }.value
    }

    public func sandboxInfo(sandboxId: String) async throws -> SandboxInfo {
        try await underlying.sandboxInfo(sandboxId: sandboxId)
    }

    public func sandboxStatus(sandboxId: String) async throws -> SandboxStatus {
        try await underlying.sandboxStatus(sandboxId: sandboxId)
    }

    public func sandboxConfig(sandboxId: String) async throws -> SandboxConfig {
        try await underlying.sandboxConfig(sandboxId: sandboxId)
    }

    public func sandboxMetrics(sandboxId: String) async throws -> SandboxMetrics {
        if let name = withLock({ sandboxIdToName[sandboxId] }) {
            let replyJSON = try await Task.detached(priority: .userInitiated) { [rustClient] in
                try rustClient.sandboxMetrics(name: name)
            }.value
            if let decoded = try? JSONDecoder().decode(SandboxMetrics.self, from: Data(replyJSON.utf8)) {
                return decoded
            }
        }
        return try await underlying.sandboxMetrics(sandboxId: sandboxId)
    }

    public func sandboxLogs(sandboxId: String, options: LogReadOptions) async throws -> [LogEntry] {
        try await underlying.sandboxLogs(sandboxId: sandboxId, options: options)
    }

    public func sandboxLogStream(
        sandboxId: String,
        options: LogStreamOptions
    ) async throws -> AsyncThrowingStream<LogEntry, any Error> {
        try await underlying.sandboxLogStream(sandboxId: sandboxId, options: options)
    }

    public func sandboxMetricsStream(
        sandboxId: String,
        intervalMs: Int
    ) async throws -> AsyncThrowingStream<SandboxMetrics, any Error> {
        try await underlying.sandboxMetricsStream(sandboxId: sandboxId, intervalMs: intervalMs)
    }

    public func sandboxPing(sandboxId: String) async throws -> SandboxPingResult {
        try await underlying.sandboxPing(sandboxId: sandboxId)
    }

    public func sandboxTouch(sandboxId: String) async throws -> SandboxTouchResult {
        try await underlying.sandboxTouch(sandboxId: sandboxId)
    }

    public func sandboxModify(sandboxId: String, options: ModifyOptions) async throws -> SandboxModificationPlan {
        try await underlying.sandboxModify(sandboxId: sandboxId, options: options)
    }

    public func sandboxSnapshot(
        sandboxId: String,
        group: String,
        options: SnapshotCaptureOptions
    ) async throws -> SnapshotMetadata {
        try await underlying.sandboxSnapshot(sandboxId: sandboxId, group: group, options: options)
    }

    public func sandboxFork(sandboxId: String, newName: String) async throws -> SandboxForkResult {
        try RustCore.validateSandboxName(newName)
        let res = try await underlying.sandboxFork(sandboxId: sandboxId, newName: newName)
        withLock { sandboxIdToName[res.sandboxId] = res.name }
        return res
    }

    public func sandboxPause(sandboxId: String) async throws {
        try await underlying.sandboxPause(sandboxId: sandboxId)
    }

    public func sandboxResume(sandboxId: String) async throws {
        try await underlying.sandboxResume(sandboxId: sandboxId)
    }

    public func sandboxKill(sandboxId: String) async throws {
        try await underlying.sandboxKill(sandboxId: sandboxId)
        withLock { _ = sandboxIdToName.removeValue(forKey: sandboxId) }
    }

    public func sandboxRestart(sandboxId: String) async throws -> SandboxCreatedRecord {
        let res = try await underlying.sandboxRestart(sandboxId: sandboxId)
        withLock {
            _ = sandboxIdToName.removeValue(forKey: sandboxId)
            sandboxIdToName[res.sandboxId] = res.name
        }
        return res
    }

    public func sandboxStop(sandboxId: String, timeoutMs: Int?) async throws {
        if let name = withLock({ sandboxIdToName[sandboxId] }), timeoutMs == nil {
            try await Task.detached(priority: .userInitiated) { [rustClient] in
                try rustClient.stopSandbox(name: name)
            }.value
            return
        }
        try await underlying.sandboxStop(sandboxId: sandboxId, timeoutMs: timeoutMs)
    }

    public func sandboxDestroy(sandboxId: String) async throws {
        try await underlying.sandboxDestroy(sandboxId: sandboxId)
        withLock { _ = sandboxIdToName.removeValue(forKey: sandboxId) }
    }

    // MARK: - Exec, Jobs, FS, Snapshots (Delegated to Underlying Engine)

    public func execRun(
        sandboxId: String,
        cmd: String,
        args: [String],
        options: ExecWireOptions?
    ) async throws -> ExecOutput {
        try await underlying.execRun(sandboxId: sandboxId, cmd: cmd, args: args, options: options)
    }

    public func execDefault(sandboxId: String, options: ExecWireOptions?) async throws -> ExecOutput {
        try await underlying.execDefault(sandboxId: sandboxId, options: options)
    }

    public func execStreamStart(
        sandboxId: String,
        cmd: String,
        args: [String],
        options: ExecWireOptions?
    ) async throws -> ExecStreamSession {
        try await underlying.execStreamStart(sandboxId: sandboxId, cmd: cmd, args: args, options: options)
    }

    public func sshExec(
        sandboxId: String,
        command: String,
        inactivityTimeoutSecs: Int?
    ) async throws -> ExecOutput {
        try await underlying.sshExec(
            sandboxId: sandboxId,
            command: command,
            inactivityTimeoutSecs: inactivityTimeoutSecs
        )
    }

    public func startJob(
        sandboxId: String,
        cmd: String,
        args: [String],
        options: ExecWireOptions?
    ) async throws -> JobInfo {
        try await underlying.startJob(sandboxId: sandboxId, cmd: cmd, args: args, options: options)
    }

    public func listJobs(sandboxId: String, includeAll: Bool, limit: Int, cursor: String?) async throws -> JobPage {
        try await underlying.listJobs(sandboxId: sandboxId, includeAll: includeAll, limit: limit, cursor: cursor)
    }

    public func inspectJob(sandboxId: String, jobId: String) async throws -> JobInfo {
        try await underlying.inspectJob(sandboxId: sandboxId, jobId: jobId)
    }

    public func waitJob(sandboxId: String, jobId: String) async throws -> JobExit {
        try await underlying.waitJob(sandboxId: sandboxId, jobId: jobId)
    }

    public func signalJob(sandboxId: String, jobId: String, signal: Int) async throws {
        try await underlying.signalJob(sandboxId: sandboxId, jobId: jobId, signal: signal)
    }

    public func killJob(sandboxId: String, jobId: String) async throws {
        try await underlying.killJob(sandboxId: sandboxId, jobId: jobId)
    }

    public func jobLogs(sandboxId: String, jobId: String, options: JobLogOptions) async throws -> [JobLogEntry] {
        try await underlying.jobLogs(sandboxId: sandboxId, jobId: jobId, options: options)
    }

    public func fsRead(sandboxId: String, path: String) async throws -> Data {
        try await underlying.fsRead(sandboxId: sandboxId, path: path)
    }

    public func fsWrite(sandboxId: String, path: String, data: Data) async throws {
        try await underlying.fsWrite(sandboxId: sandboxId, path: path, data: data)
    }

    public func fsList(sandboxId: String, path: String) async throws -> [FsEntry] {
        try await underlying.fsList(sandboxId: sandboxId, path: path)
    }

    public func fsMkdir(sandboxId: String, path: String) async throws {
        try await underlying.fsMkdir(sandboxId: sandboxId, path: path)
    }

    public func fsRemoveDir(sandboxId: String, path: String) async throws {
        try await underlying.fsRemoveDir(sandboxId: sandboxId, path: path)
    }

    public func fsRemove(sandboxId: String, path: String) async throws {
        try await underlying.fsRemove(sandboxId: sandboxId, path: path)
    }

    public func fsCopy(sandboxId: String, from: String, to: String) async throws {
        try await underlying.fsCopy(sandboxId: sandboxId, from: from, to: to)
    }

    public func fsRename(sandboxId: String, from: String, to: String) async throws {
        try await underlying.fsRename(sandboxId: sandboxId, from: from, to: to)
    }

    public func fsStat(sandboxId: String, path: String) async throws -> FsMetadata {
        try await underlying.fsStat(sandboxId: sandboxId, path: path)
    }

    public func fsExists(sandboxId: String, path: String) async throws -> Bool {
        try await underlying.fsExists(sandboxId: sandboxId, path: path)
    }

    // MARK: - Volumes (Driven by sdk/rust BridgeContext)

    public func createVolume(_ request: VolumeCreateRequest) async throws -> VolumeInfo {
        let data = try JSONEncoder().encode(request)
        let json = String(decoding: data, as: UTF8.self)
        let box = CallCaptureBox<VolumeInfo>()
        _ = try await withScopedBridgeCall(.createVolume(request: request, result: box)) { [rustClient] in
            try rustClient.createVolume(specJSON: json)
        }
        return box.value ?? VolumeInfo(id: request.name, name: request.name, kind: request.kind)
    }

    public func listVolumes() async throws -> [VolumeInfo] {
        let box = CallCaptureBox<[VolumeInfo]>()
        _ = try await withScopedBridgeCall(.listVolumes(result: box)) { [rustClient] in
            try rustClient.listVolumes()
        }
        if let list = box.value {
            return list
        }
        return try await underlying.listVolumes()
    }

    public func getVolume(name: String) async throws -> VolumeInfo {
        let box = CallCaptureBox<VolumeInfo>()
        _ = try await withScopedBridgeCall(.getVolume(result: box)) { [rustClient] in
            try rustClient.getVolume(name: name)
        }
        if let info = box.value {
            return info
        }
        return try await underlying.getVolume(name: name)
    }

    public func removeVolume(name: String) async throws {
        try await Task.detached(priority: .userInitiated) { [rustClient] in
            try rustClient.removeVolume(name: name)
        }.value
    }

    // MARK: - Snapshots

    public func listSnapshots() async throws -> [SnapshotMetadata] {
        try await underlying.listSnapshots()
    }

    public func getSnapshot(name: String) async throws -> SnapshotMetadata {
        try await underlying.getSnapshot(name: name)
    }

    public func removeSnapshot(name: String) async throws {
        try await underlying.removeSnapshot(name: name)
    }

    public func removeSnapshotById(id: String) async throws {
        try await underlying.removeSnapshotById(id: id)
    }

    public func restoreSnapshot(snapshot: String, overrides: RestoreOverrides) async throws -> SandboxCreatedRecord {
        if let newName = overrides.name {
            try RustCore.validateSandboxName(newName)
        }
        let rec = try await underlying.restoreSnapshot(snapshot: snapshot, overrides: overrides)
        withLock { sandboxIdToName[rec.sandboxId] = rec.name }
        return rec
    }

    // MARK: - Cloud Services (Delegated to Underlying Engine)

    public func createService(slug: String, sandbox: String, port: Int) async throws -> ServiceInfo {
        try await underlying.createService(slug: slug, sandbox: sandbox, port: port)
    }

    public func getService(slug: String) async throws -> ServiceInfo {
        try await underlying.getService(slug: slug)
    }

    public func listServices(options: ServiceListOptions) async throws -> ServiceInfoPage {
        try await underlying.listServices(options: options)
    }

    public func updateService(slug: String, sandbox: String, port: Int) async throws -> ServiceInfo {
        try await underlying.updateService(slug: slug, sandbox: sandbox, port: port)
    }

    public func enableService(slug: String) async throws -> ServiceInfo {
        try await underlying.enableService(slug: slug)
    }

    public func disableService(slug: String) async throws -> ServiceInfo {
        try await underlying.disableService(slug: slug)
    }

    public func removeService(slug: String) async throws {
        try await underlying.removeService(slug: slug)
    }
}

extension RustBackedSandboxEngine: HandleLifecycleEngine {
    internal func releaseSandboxHandle(_ sandboxId: String) {
        withLock { _ = sandboxIdToName.removeValue(forKey: sandboxId) }
        (underlying as? any HandleLifecycleEngine)?.releaseSandboxHandle(sandboxId)
    }

    internal func lookupRunningSandbox(name: String) async throws -> SandboxCreatedRecord {
        if let lifecycleEngine = underlying as? any HandleLifecycleEngine {
            return try await lifecycleEngine.lookupRunningSandbox(name: name)
        }
        guard let rec = try await underlying.findRunningSandbox(name: name) else {
            if try await underlying.findSandbox(name: name) != nil {
                throw MicrosandboxError.sandboxNotRunning(name)
            }
            throw MicrosandboxError.sandboxNotFound(name)
        }
        return rec
    }
}

internal func mapNativeBridgeError(_ error: any Error) -> MicrosandboxError {
    if let msb = error as? MicrosandboxError {
        return msb
    }
    if let native = error as? NativeBridgeError {
        switch native {
        case .InvalidConfig(let message):
            return .invalidConfig(message)
        case .NetworkBuilder(let message):
            return .networkBuilder(message)
        case .SandboxNotFound(let message):
            return MicrosandboxError(code: .sandboxNotFound, message: message)
        case .SandboxAlreadyExists(let message):
            return MicrosandboxError(code: .sandboxAlreadyExists, message: message)
        case .SandboxNotRunning(let message):
            return MicrosandboxError(code: .sandboxNotRunning, message: message)
        case .VolumeNotFound(let message):
            return MicrosandboxError(code: .volumeNotFound, message: message)
        case .VolumeAlreadyExists(let message):
            return MicrosandboxError(code: .volumeAlreadyExists, message: message)
        case .SnapshotNotFound(let message):
            return MicrosandboxError(code: .snapshotNotFound, message: message)
        case .SnapshotAlreadyExists(let message):
            return MicrosandboxError(code: .snapshotAlreadyExists, message: message)
        case .ServiceNotFound(let message):
            return MicrosandboxError(code: .serviceNotFound, message: message)
        case .ServiceAlreadyExists(let message):
            return MicrosandboxError(code: .serviceAlreadyExists, message: message)
        case .ServiceError(let metadataJson, let message):
            return MicrosandboxError(
                code: .serviceError,
                message: message,
                serviceError: ServiceErrorDetails.decode(metadataJson: metadataJson)
            )
        case .Unsupported(let message):
            return MicrosandboxError(code: .unsupported, message: message)
        case .ConnectFailed(let detail):
            return .connectFailed(detail)
        case .Transport(let message):
            return MicrosandboxError(code: .runtime, message: message)
        }
    }
    return MicrosandboxError(code: .runtime, message: error.localizedDescription)
}

private func mapToNativeError(_ error: MicrosandboxError) -> NativeBridgeError {
    switch error.code {
    case .invalidConfig:
        return .InvalidConfig(detail: error.message)
    case .networkBuilder:
        return .NetworkBuilder(detail: error.message)
    case .sandboxNotFound:
        return .SandboxNotFound(detail: error.message)
    case .sandboxAlreadyExists:
        return .SandboxAlreadyExists(detail: error.message)
    case .sandboxNotRunning:
        return .SandboxNotRunning(detail: error.message)
    case .volumeNotFound:
        return .VolumeNotFound(detail: error.message)
    case .volumeAlreadyExists:
        return .VolumeAlreadyExists(detail: error.message)
    case .snapshotNotFound:
        return .SnapshotNotFound(detail: error.message)
    case .snapshotAlreadyExists:
        return .SnapshotAlreadyExists(detail: error.message)
    case .serviceNotFound:
        return .ServiceNotFound(detail: error.message)
    case .serviceAlreadyExists:
        return .ServiceAlreadyExists(detail: error.message)
    case .serviceError:
        let metadataJson: String = {
            if let details = error.serviceError,
               let data = try? JSONEncoder().encode(details),
               let encoded = String(data: data, encoding: .utf8) {
                return encoded
            }
            return "{}"
        }()
        return .ServiceError(metadataJson: metadataJson, detail: error.message)
    case .unsupported, .unsupportedOperation:
        return .Unsupported(detail: error.message)
    case .connectFailed:
        return .ConnectFailed(detail: error.message)
    default:
        return .Transport(detail: error.message)
    }
}
