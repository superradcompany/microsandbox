import Foundation
import MicrosandboxUniFFI
import WebKit
#if canImport(UIKit)
import UIKit
#endif

// MARK: - WKWebViewEngine Configuration

/// Configuration for ``WKWebViewEngine``.
public struct WKWebViewEngineConfiguration: Sendable {
    /// Directory containing bundled `index.html`, `@microsandbox/wasm` JS/Wasm, `agentd-aarch64`, and optional images.
    public let assetsDirectory: URL

    /// Root directory exposed for 9P2000.L host shares (`fs.*`).
    public let shareRootDirectory: URL

    /// Directory used for native disk snapshot persistence (`store.*`).
    public let snapshotDirectory: URL?

    /// Custom URL scheme for COOP/COEP-isolated asset loading (default `"msb-app"`).
    public let scheme: String

    /// Virtual host for custom scheme URLs (default `"local"`).
    public let host: String

    /// Entry HTML path (default `"/index.html"`).
    public let entryPath: String

    /// Enable native `NWConnection` host networking (`net.*`).
    public let useNativeNet: Bool

    /// Automatically suspend active sandboxes on iOS background / memory warning notifications.
    public let autoSuspendOnBackground: Bool

    public init(
        assetsDirectory: URL,
        shareRootDirectory: URL,
        snapshotDirectory: URL? = nil,
        scheme: String = MsbAssetSchemeHandler.defaultScheme,
        host: String = MsbAssetSchemeHandler.defaultHost,
        entryPath: String = "/index.html",
        useNativeNet: Bool = true,
        autoSuspendOnBackground: Bool = true
    ) {
        self.assetsDirectory = assetsDirectory
        self.shareRootDirectory = shareRootDirectory
        self.snapshotDirectory = snapshotDirectory
        self.scheme = scheme
        self.host = host
        self.entryPath = entryPath
        self.useNativeNet = useNativeNet
        self.autoSuspendOnBackground = autoSuspendOnBackground
    }

    public var entryURL: URL {
        let normalized = entryPath.hasPrefix("/") ? entryPath : "/\(entryPath)"
        return URL(string: "\(scheme)://\(host)\(normalized)")!
    }
}

// MARK: - Weak WKScriptMessageHandler & WKNavigationDelegate Trampolines

private final class WeakScriptMessageHandler: NSObject, WKScriptMessageHandler {
    private let onMessage: @MainActor (WKScriptMessage) -> Void

    init(onMessage: @escaping @MainActor (WKScriptMessage) -> Void) {
        self.onMessage = onMessage
        super.init()
    }

    func userContentController(
        _ userContentController: WKUserContentController,
        didReceive message: WKScriptMessage
    ) {
        onMessage(message)
    }
}

private final class WeakNavigationDelegate: NSObject, WKNavigationDelegate {
    private let allowedScheme: String
    private let allowedHost: String
    private let onFailure: @MainActor (any Error) -> Void

    init(
        allowedScheme: String,
        allowedHost: String,
        onFailure: @escaping @MainActor (any Error) -> Void
    ) {
        self.allowedScheme = allowedScheme
        self.allowedHost = allowedHost
        self.onFailure = onFailure
        super.init()
    }

    func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        decisionHandler: @escaping @MainActor (WKNavigationActionPolicy) -> Void
    ) {
        guard let url = navigationAction.request.url,
              url.scheme == allowedScheme,
              url.host == allowedHost else {
            decisionHandler(.cancel)
            return
        }
        decisionHandler(.allow)
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: any Error) {
        onFailure(MicrosandboxError.runtime("WKWebView navigation failed: \(error.localizedDescription)"))
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: any Error) {
        onFailure(MicrosandboxError.runtime("WKWebView provisional navigation failed: \(error.localizedDescription)"))
    }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        onFailure(MicrosandboxError.runtime("WKWebView WebContent process terminated (likely memory pressure / Jetsam)"))
    }
}

// MARK: - Synchronous FIFO Exec Stream Registry

/// Synchronously-ordered registry for `msb.exec.event` streams.
///
/// Buffers events that arrive before `registerStream` completes (fast commands)
/// and yields events strictly in IPC arrival order so `.exited` can never
/// overtake `.stdout` / `.stderr`.
private final class ExecStreamRegistry: @unchecked Sendable {
    private enum PendingOutcome {
        case finished
        case failed(any Error)
    }

    private let lock = NSLock()
    private var active: [String: AsyncThrowingStream<ExecEvent, any Error>.Continuation] = [:]
    private var bufferedEvents: [String: [ExecEvent]] = [:]
    private var bufferedOutcome: [String: PendingOutcome] = [:]

    func register(
        streamId: String,
        continuation: AsyncThrowingStream<ExecEvent, any Error>.Continuation
    ) {
        lock.lock()
        let queued = bufferedEvents.removeValue(forKey: streamId) ?? []
        let outcome = bufferedOutcome.removeValue(forKey: streamId)
        if outcome == nil {
            active[streamId] = continuation
        }
        lock.unlock()

        for ev in queued {
            continuation.yield(ev)
        }
        if let outcome {
            switch outcome {
            case .finished:
                continuation.finish()
            case .failed(let err):
                continuation.finish(throwing: err)
            }
        }
    }

    func yield(streamId: String, event: ExecEvent) {
        lock.lock()
        if let cont = active[streamId] {
            let isExit: Bool
            if case .exited = event {
                isExit = true
                active.removeValue(forKey: streamId)
            } else {
                isExit = false
            }
            lock.unlock()
            cont.yield(event)
            if isExit {
                cont.finish()
            }
            return
        }
        bufferedEvents[streamId, default: []].append(event)
        if case .exited = event {
            bufferedOutcome[streamId] = .finished
        }
        lock.unlock()
    }

    func fail(streamId: String, message: String) {
        let error = MicrosandboxError.execFailed(message)
        lock.lock()
        if let cont = active.removeValue(forKey: streamId) {
            lock.unlock()
            cont.finish(throwing: error)
            return
        }
        bufferedOutcome[streamId] = .failed(error)
        lock.unlock()
    }

    func failAll(error: any Error) {
        lock.lock()
        let current = active
        active.removeAll()
        bufferedEvents.removeAll()
        bufferedOutcome.removeAll()
        lock.unlock()
        for (_, cont) in current {
            cont.finish(throwing: error)
        }
    }
}

/// Generic synchronously-ordered registry for WebView-pushed event streams (`msb.log.event`, `msb.metrics.event`).
private final class BufferedStreamRegistry<Element: Sendable>: @unchecked Sendable {
    private enum PendingOutcome {
        case finished
        case failed(any Error)
    }

    private let lock = NSLock()
    private var active: [String: AsyncThrowingStream<Element, any Error>.Continuation] = [:]
    private var buffered: [String: [Element]] = [:]
    private var bufferedOutcome: [String: PendingOutcome] = [:]

    func register(
        streamId: String,
        continuation: AsyncThrowingStream<Element, any Error>.Continuation
    ) {
        lock.lock()
        let queued = buffered.removeValue(forKey: streamId) ?? []
        let outcome = bufferedOutcome.removeValue(forKey: streamId)
        if outcome == nil {
            active[streamId] = continuation
        }
        lock.unlock()

        for item in queued {
            continuation.yield(item)
        }
        if let outcome {
            switch outcome {
            case .finished:
                continuation.finish()
            case .failed(let error):
                continuation.finish(throwing: error)
            }
        }
    }

    func yield(streamId: String, value: Element) {
        lock.lock()
        if let cont = active[streamId] {
            lock.unlock()
            cont.yield(value)
            return
        }
        buffered[streamId, default: []].append(value)
        lock.unlock()
    }

    func finish(streamId: String) {
        lock.lock()
        if let cont = active.removeValue(forKey: streamId) {
            lock.unlock()
            cont.finish()
            return
        }
        bufferedOutcome[streamId] = .finished
        lock.unlock()
    }

    func fail(streamId: String, error: any Error) {
        lock.lock()
        if let cont = active.removeValue(forKey: streamId) {
            lock.unlock()
            cont.finish(throwing: error)
            return
        }
        bufferedOutcome[streamId] = .failed(error)
        lock.unlock()
    }

    func remove(streamId: String) {
        lock.lock()
        active.removeValue(forKey: streamId)
        buffered.removeValue(forKey: streamId)
        bufferedOutcome.removeValue(forKey: streamId)
        lock.unlock()
    }

    func failAll(error: any Error) {
        lock.lock()
        let current = active
        active.removeAll()
        buffered.removeAll()
        bufferedOutcome.removeAll()
        lock.unlock()
        for (_, cont) in current {
            cont.finish(throwing: error)
        }
    }
}

// MARK: - Internal RPC State Actor

private actor WKBridgeState {
    private var nextRpcId = 1
    private var isReady = false
    private var readyWaiters: [CheckedContinuation<Void, any Error>] = []
    private var pendingRpc: [Int: CheckedContinuation<Data, any Error>] = [:]
    private var activeSandboxIds: [String: String] = [:] // sandboxId -> name
    private var suspendedSnapshots: [String: String] = [:] // name -> snapshotId

    func allocateRpcId() -> Int {
        defer { nextRpcId += 1 }
        return nextRpcId
    }

    func markReady() {
        isReady = true
        let waiters = readyWaiters
        readyWaiters.removeAll()
        for w in waiters {
            w.resume()
        }
    }

    func waitUntilReady() async throws {
        if isReady { return }
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, any Error>) in
            if isReady {
                cont.resume()
            } else {
                readyWaiters.append(cont)
            }
        }
    }

    func registerPending(id: Int, continuation: CheckedContinuation<Data, any Error>) {
        pendingRpc[id] = continuation
    }

    func resolvePending(id: Int, data: Data) {
        pendingRpc.removeValue(forKey: id)?.resume(returning: data)
    }

    func rejectPending(id: Int, error: any Error) {
        pendingRpc.removeValue(forKey: id)?.resume(throwing: error)
    }

    func trackSandbox(id: String, name: String) {
        activeSandboxIds[id] = name
    }

    func untrackSandbox(id: String) {
        activeSandboxIds.removeValue(forKey: id)
    }

    func untrackSandbox(name: String) {
        activeSandboxIds = activeSandboxIds.filter { $0.key != name && $0.value != name }
    }

    func trackedSandboxes() -> [(id: String, name: String)] {
        activeSandboxIds.map { ($0.key, $0.value) }
    }

    @discardableResult
    func recordSuspended(name: String, snapshotId: String) -> String? {
        let previous = suspendedSnapshots[name]
        suspendedSnapshots[name] = snapshotId
        return previous
    }

    func failAll(error: any Error) {
        isReady = false
        for w in readyWaiters { w.resume(throwing: error) }
        readyWaiters.removeAll()
        for (_, cont) in pendingRpc { cont.resume(throwing: error) }
        pendingRpc.removeAll()
    }
}

// MARK: - In-Process Rust `SmoltcpNetwork` L2 Frame Manager (`net.openSession` / `net.txFrames`)

/// Manages in-process Rust `SmoltcpNetwork` sessions backing `unkernel`'s `kwnet` L2 device.
///
/// Reuses the full `crates/network` engine (smoltcp, NetworkPolicy, DNS interception,
/// HTTP CONNECT / SOCKS4 / SOCKS5 proxies, TLS MITM, and secret placeholder substitution)
/// directly inside iOS and macOS apps.
final class NativeFrameNetworkManager: @unchecked Sendable {
    typealias FrameEventEmitter = @Sendable (_ event: String, _ payloadData: Data) -> Void

    private final class SessionFrameSink: NativeNetworkFrameSink, @unchecked Sendable {
        let sessionId: Int
        let emit: FrameEventEmitter

        init(sessionId: Int, emit: @escaping FrameEventEmitter) {
            self.sessionId = sessionId
            self.emit = emit
        }

        func onRxFrames(frames: [Data]) {
            guard !frames.isEmpty else { return }
            let payload: [String: Any] = [
                "sessionId": sessionId,
                "frames": frames.map { $0.base64EncodedString() },
            ]
            guard let data = try? JSONSerialization.data(withJSONObject: payload) else { return }
            emit("net.rxFrames", data)
        }
    }

    private let lock = NSLock()
    private var nextSessionId = 1
    private var sessions: [Int: NativeNetworkSession] = [:]
    private let emit: FrameEventEmitter

    init(emit: @escaping FrameEventEmitter) {
        self.emit = emit
    }

    deinit {
        closeAll()
    }

    func openSession(configJSON: String) throws -> (sessionId: Int, bootstrapJSON: String) {
        let sessionId: Int = lock.withLock {
            let id = nextSessionId
            nextSessionId += 1
            return id
        }

        let sink = SessionFrameSink(sessionId: sessionId, emit: emit)
        let session: NativeNetworkSession
        do {
            session = try NativeNetworkSession(networkConfigJson: configJSON, sink: sink)
        } catch {
            throw MicrosandboxError.invalidConfig(error.localizedDescription)
        }

        let bootstrapJSON = session.guestBootstrapJson()
        lock.withLock {
            sessions[sessionId] = session
        }
        return (sessionId, bootstrapJSON)
    }

    func pushTxFrames(sessionId: Int, frames: [Data]) {
        guard !frames.isEmpty else { return }
        let session: NativeNetworkSession? = lock.withLock { sessions[sessionId] }
        session?.pushTxFrames(frames: frames)
    }

    func closeSession(sessionId: Int) {
        let session: NativeNetworkSession? = lock.withLock { sessions.removeValue(forKey: sessionId) }
        session?.shutdown()
    }

    func rotateSecret(sessionId: Int, name: String, value: String) throws {
        guard let session: NativeNetworkSession = lock.withLock({ sessions[sessionId] }) else {
            throw MicrosandboxError.invalidConfig("unknown network session \(sessionId)")
        }
        do {
            try session.rotateSecret(name: name, value: value)
        } catch {
            throw MicrosandboxError.invalidConfig(error.localizedDescription)
        }
    }

    func removeSecret(sessionId: Int, name: String) {
        let session: NativeNetworkSession? = lock.withLock { sessions[sessionId] }
        session?.removeSecret(name: name)
    }

    func setSecretAllowedHosts(sessionId: Int, name: String, hosts: [String]) throws {
        guard let session: NativeNetworkSession = lock.withLock({ sessions[sessionId] }) else {
            throw MicrosandboxError.invalidConfig("unknown network session \(sessionId)")
        }
        do {
            try session.setSecretAllowedHosts(name: name, hosts: hosts)
        } catch {
            throw MicrosandboxError.invalidConfig(error.localizedDescription)
        }
    }

    func closeAll() {
        let active: [NativeNetworkSession] = lock.withLock {
            let values = Array(sessions.values)
            sessions.removeAll()
            return values
        }
        for session in active {
            session.shutdown()
        }
    }
}

// MARK: - Production Headless WKWebViewEngine

/// Production on-device ``SandboxEngine`` hosting `@microsandbox/wasm` inside
/// a headless `WKWebView` over the `msb.v1` bidirectional JSON-RPC bridge.
public final class WKWebViewEngine: SandboxEngine, @unchecked Sendable {
    public static let bridgeMessageHandlerName = "msbBridge"

    public let configuration: WKWebViewEngineConfiguration
    public let schemeHandler: MsbAssetSchemeHandler
    public let filesystemBridge: HostFilesystemBridge
    public let snapshotStore: DiskSnapshotStore

    private let state = WKBridgeState()
    private let streamRegistry = ExecStreamRegistry()
    private let logStreamRegistry = BufferedStreamRegistry<LogEntry>()
    private let metricsStreamRegistry = BufferedStreamRegistry<SandboxMetrics>()
    private let rawEventLock = NSLock()
    private var rawEventListener: (@Sendable (_ event: String, _ paramsJSON: String) -> Void)?
    private let hostWorkQueue = DispatchQueue(label: "dev.microsandbox.host.dispatch", qos: .userInitiated)
    private let dnsQueue = DispatchQueue(label: "dev.microsandbox.net.dns", qos: .userInitiated, attributes: .concurrent)
    private var networkBridge: HostNetworkBridge!
    private var frameNetworkManager: NativeFrameNetworkManager!

    @MainActor
    private var webView: WKWebView?
    @MainActor
    private var navigationDelegate: WeakNavigationDelegate?
    @MainActor
    private var lifecycleObservers: [NSObjectProtocol] = []

    private let decoder: JSONDecoder = {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .custom { decoder in
            let container = try decoder.singleValueContainer()
            let str = try container.decode(String.self)
            let isoFrac = ISO8601DateFormatter()
            isoFrac.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            if let date = isoFrac.date(from: str) { return date }
            let iso = ISO8601DateFormatter()
            iso.formatOptions = [.withInternetDateTime]
            if let date = iso.date(from: str) { return date }
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Invalid ISO8601 date: \(str)"
            )
        }
        return d
    }()

    public init(configuration: WKWebViewEngineConfiguration) {
        self.configuration = configuration
        self.schemeHandler = MsbAssetSchemeHandler(
            assetsRoot: configuration.assetsDirectory,
            scheme: configuration.scheme
        )
        self.filesystemBridge = HostFilesystemBridge(shareRoot: configuration.shareRootDirectory)
        self.snapshotStore = DiskSnapshotStore(directory: configuration.snapshotDirectory)
        self.networkBridge = HostNetworkBridge { [weak self] event, payloadData, completion in
            guard let self else {
                completion(false)
                return
            }
            self.sendHostEvent(event: event, paramsData: payloadData, completion: completion)
        }
        self.frameNetworkManager = NativeFrameNetworkManager { [weak self] event, payloadData in
            self?.sendHostEvent(event: event, paramsData: payloadData)
        }
    }

    deinit {
        frameNetworkManager?.closeAll()
        networkBridge.closeAll()
        filesystemBridge.closeAll()
    }

    /// Boot the hidden `WKWebView` and load the bundled `@microsandbox/wasm` runtime page.
    public func start() async throws {
        await ensureWebViewLoaded()
        try await state.waitUntilReady()
    }

    /// Tear down the hidden `WKWebView`, cancel all sockets/file handles, and reject pending RPCs.
    public func shutdown() async {
        frameNetworkManager.closeAll()
        networkBridge.closeAll()
        filesystemBridge.closeAll()
        let err = MicrosandboxError.runtime("WKWebViewEngine shut down")
        streamRegistry.failAll(error: err)
        logStreamRegistry.failAll(error: err)
        metricsStreamRegistry.failAll(error: err)
        await state.failAll(error: err)
        await MainActor.run {
            for observer in lifecycleObservers {
                NotificationCenter.default.removeObserver(observer)
            }
            lifecycleObservers.removeAll()
            if let wv = webView {
                wv.navigationDelegate = nil
                wv.configuration.userContentController.removeScriptMessageHandler(
                    forName: Self.bridgeMessageHandlerName
                )
                wv.stopLoading()
                #if canImport(UIKit)
                wv.removeFromSuperview()
                #endif
                webView = nil
            }
            navigationDelegate = nil
        }
    }

    /// Capture snapshots and stop active sandboxes into ``snapshotStore`` (invoked automatically on iOS background/memory warning).
    public func suspendAllActiveSandboxes() async {
        let active = await state.trackedSandboxes()
        for entry in active {
            let group = "autopark-\(entry.name)"
            let uniqueName = "\(entry.name)-\(Int(Date().timeIntervalSince1970 * 1000))-\(UUID().uuidString.prefix(8))"
            if let meta = try? await sandboxSnapshot(
                sandboxId: entry.id,
                group: group,
                options: SnapshotCaptureOptions(name: uniqueName)
            ) {
                let previousId = await state.recordSuspended(name: entry.name, snapshotId: meta.id)
                if let previousId, previousId != meta.id {
                    try? await removeSnapshot(name: previousId)
                }
                try? await sandboxStop(sandboxId: entry.id, timeoutMs: 2_000)
            }
        }
    }

    @MainActor
    private func ensureWebViewLoaded() {
        if webView != nil { return }

        let config = WKWebViewConfiguration()
        config.setURLSchemeHandler(schemeHandler, forURLScheme: configuration.scheme)
        let handler = WeakScriptMessageHandler { [weak self] message in
            self?.handleScriptMessage(message)
        }
        config.userContentController.add(handler, name: Self.bridgeMessageHandlerName)

        let wv = WKWebView(frame: CGRect(x: 0, y: 0, width: 1, height: 1), configuration: config)
        let navDelegate = WeakNavigationDelegate(
            allowedScheme: configuration.scheme,
            allowedHost: configuration.host
        ) { [weak self] error in
            guard let self else { return }
            self.networkBridge.closeAll()
            self.streamRegistry.failAll(error: error)
            Task { await self.state.failAll(error: error) }
            if let current = self.webView {
                current.navigationDelegate = nil
                #if canImport(UIKit)
                current.removeFromSuperview()
                #endif
                self.webView = nil
            }
            self.navigationDelegate = nil
        }
        wv.navigationDelegate = navDelegate
        self.navigationDelegate = navDelegate
        #if canImport(UIKit)
        wv.isUserInteractionEnabled = false
        wv.alpha = 0.01
        if let scene = UIApplication.shared.connectedScenes
            .compactMap({ $0 as? UIWindowScene })
            .first(where: { $0.activationState == .foregroundActive })
            ?? UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene }).first,
           let window = scene.windows.first(where: { $0.isKeyWindow }) ?? scene.windows.first {
            window.insertSubview(wv, at: 0)
        }
        #endif
        self.webView = wv
        wv.load(URLRequest(url: configuration.entryURL))

        #if canImport(UIKit)
        if configuration.autoSuspendOnBackground {
            let bgObserver = NotificationCenter.default.addObserver(
                forName: UIApplication.didEnterBackgroundNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                guard let self else { return }
                Task { @MainActor in
                    var taskId: UIBackgroundTaskIdentifier = .invalid
                    let endTask: @MainActor () -> Void = {
                        if taskId != .invalid {
                            let id = taskId
                            taskId = .invalid
                            UIApplication.shared.endBackgroundTask(id)
                        }
                    }
                    taskId = UIApplication.shared.beginBackgroundTask(withName: "microsandbox.autopark") {
                        Task { @MainActor in endTask() }
                    }
                    await self.suspendAllActiveSandboxes()
                    endTask()
                }
            }
            let memObserver = NotificationCenter.default.addObserver(
                forName: UIApplication.didReceiveMemoryWarningNotification,
                object: nil,
                queue: nil
            ) { [weak self] _ in
                guard let self else { return }
                Task { await self.suspendAllActiveSandboxes() }
            }
            lifecycleObservers = [bgObserver, memObserver]
        }
        #endif
    }

    // MARK: - Bidirectional `msb.v1` JSON-RPC Transport

    @MainActor
    private func handleScriptMessage(_ message: WKScriptMessage) {
        let origin = message.frameInfo.securityOrigin
        guard message.frameInfo.isMainFrame,
              origin.protocol == configuration.scheme,
              origin.host == configuration.host else {
            return
        }
        guard JSONSerialization.isValidJSONObject(message.body),
              let data = try? JSONSerialization.data(withJSONObject: message.body) else {
            return
        }
        handleIncomingMessageData(data)
    }

    /// Process a raw JSON message received from the WebView runtime (internal/testable entry point).
    internal func handleIncomingMessageData(_ data: Data) {
        guard let envelope = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let dir = envelope["dir"] as? String else {
            return
        }

        switch dir {
        case "host":
            guard let id = envelope["id"] as? Int,
                  let method = envelope["method"] as? String else {
                return
            }
            let paramsObj = envelope["params"] ?? [String: Any]()
            let paramsData = (try? JSONSerialization.data(withJSONObject: paramsObj)) ?? Data("{}".utf8)
            hostWorkQueue.async { [weak self] in
                self?.dispatchHostService(id: id, method: method, paramsData: paramsData)
            }

        case "sdk-reply":
            guard let id = envelope["id"] as? Int else { return }
            if let errObj = envelope["error"] as? [String: Any] {
                let code = errObj["code"] as? String
                let msg = errObj["message"] as? String ?? "unknown RPC error"
                let error = MicrosandboxError.fromRPC(code: code, message: msg)
                Task { await state.rejectPending(id: id, error: error) }
            } else {
                let resultObj = envelope["result"] ?? [String: Any]()
                let resultData: Data
                if JSONSerialization.isValidJSONObject(resultObj),
                   let serialized = try? JSONSerialization.data(withJSONObject: resultObj) {
                    resultData = serialized
                } else {
                    resultData = Data("{}".utf8)
                }
                Task { await state.resolvePending(id: id, data: resultData) }
            }

        case "sdk-event":
            guard let event = envelope["event"] as? String else { return }
            let params = envelope["params"] as? [String: Any] ?? [:]
            if let listener = rawEventLock.withLock({ rawEventListener }) {
                let paramsJSON: String
                if JSONSerialization.isValidJSONObject(params),
                   let serialized = try? JSONSerialization.data(withJSONObject: params) {
                    paramsJSON = String(decoding: serialized, as: UTF8.self)
                } else {
                    paramsJSON = "{}"
                }
                listener(event, paramsJSON)
            }
            switch event {
            case "msb.host.ready":
                Task { await state.markReady() }

            case "msb.exec.event":
                guard let streamId = params["streamId"] as? String,
                      let kind = params["kind"] as? String else { return }
                switch kind {
                case "started":
                    let pid = params["pid"] as? Int ?? 0
                    streamRegistry.yield(streamId: streamId, event: .started(pid: pid))
                case "stdout":
                    let chunk = (params["dataBase64"] as? String).flatMap { Data(base64Encoded: $0) } ?? Data()
                    streamRegistry.yield(streamId: streamId, event: .stdout(chunk))
                case "stderr":
                    let chunk = (params["dataBase64"] as? String).flatMap { Data(base64Encoded: $0) } ?? Data()
                    streamRegistry.yield(streamId: streamId, event: .stderr(chunk))
                case "exited":
                    let code = params["code"] as? Int ?? -1
                    streamRegistry.yield(streamId: streamId, event: .exited(code: code))
                case "error":
                    let message = params["message"] as? String ?? "exec stream error"
                    streamRegistry.fail(streamId: streamId, message: message)
                default:
                    break
                }

            case "msb.log.event":
                guard let streamId = params["streamId"] as? String,
                      let kind = params["kind"] as? String else { return }
                switch kind {
                case "entry":
                    if let entryObj = params["entry"],
                       let entryData = try? JSONSerialization.data(withJSONObject: entryObj),
                       let entry = try? decoder.decode(LogEntry.self, from: entryData) {
                        logStreamRegistry.yield(streamId: streamId, value: entry)
                    }
                case "end":
                    logStreamRegistry.finish(streamId: streamId)
                case "error":
                    let message = params["message"] as? String ?? "log stream error"
                    logStreamRegistry.fail(streamId: streamId, error: MicrosandboxError.runtime(message))
                default:
                    break
                }

            case "msb.metrics.event":
                guard let streamId = params["streamId"] as? String,
                      let kind = params["kind"] as? String else { return }
                switch kind {
                case "sample":
                    if let metricsObj = params["metrics"],
                       let metricsData = try? JSONSerialization.data(withJSONObject: metricsObj),
                       let sample = try? decoder.decode(SandboxMetrics.self, from: metricsData) {
                        metricsStreamRegistry.yield(streamId: streamId, value: sample)
                    }
                case "end":
                    metricsStreamRegistry.finish(streamId: streamId)
                case "error":
                    let message = params["message"] as? String ?? "metrics stream error"
                    metricsStreamRegistry.fail(streamId: streamId, error: MicrosandboxError.runtime(message))
                default:
                    break
                }

            default:
                break
            }

        default:
            break
        }
    }

    private func dispatchHostService(id: Int, method: String, paramsData: Data) {
        let params = (try? JSONSerialization.jsonObject(with: paramsData) as? [String: Any]) ?? [:]
        do {
            switch method {
            // -- Native Network (`net.*`) --
            case "net.openSession":
                let configObj = params["config"] ?? [String: Any]()
                let configData = try JSONSerialization.data(withJSONObject: configObj)
                let configJSON = String(decoding: configData, as: UTF8.self)
                let opened = try frameNetworkManager.openSession(configJSON: configJSON)
                sendHostReplyRaw(
                    id: id,
                    resultJSON: "{\"sessionId\":\(opened.sessionId),\"bootstrap\":\(opened.bootstrapJSON)}"
                )

            case "net.txFrames":
                guard let sessionId = params["sessionId"] as? Int else {
                    throw MicrosandboxError.invalidConfig("net.txFrames requires sessionId")
                }
                let encodedFrames = params["frames"] as? [String] ?? []
                let frames = encodedFrames.compactMap { Data(base64Encoded: $0) }
                frameNetworkManager.pushTxFrames(sessionId: sessionId, frames: frames)
                sendHostReply(id: id, resultObject: [:])

            case "net.closeSession":
                if let sessionId = params["sessionId"] as? Int {
                    frameNetworkManager.closeSession(sessionId: sessionId)
                }
                sendHostReply(id: id, resultObject: [:])

            case "net.rotateSecret":
                guard let sessionId = params["sessionId"] as? Int,
                      let name = params["name"] as? String,
                      let value = params["value"] as? String else {
                    throw MicrosandboxError.invalidConfig("net.rotateSecret requires sessionId, name, and value")
                }
                try frameNetworkManager.rotateSecret(sessionId: sessionId, name: name, value: value)
                sendHostReply(id: id, resultObject: [:])

            case "net.removeSecret":
                guard let sessionId = params["sessionId"] as? Int,
                      let name = params["name"] as? String else {
                    throw MicrosandboxError.invalidConfig("net.removeSecret requires sessionId and name")
                }
                frameNetworkManager.removeSecret(sessionId: sessionId, name: name)
                sendHostReply(id: id, resultObject: [:])

            case "net.setSecretAllowedHosts":
                guard let sessionId = params["sessionId"] as? Int,
                      let name = params["name"] as? String,
                      let hosts = params["hosts"] as? [String] else {
                    throw MicrosandboxError.invalidConfig("net.setSecretAllowedHosts requires sessionId, name, and hosts")
                }
                try frameNetworkManager.setSecretAllowedHosts(sessionId: sessionId, name: name, hosts: hosts)
                sendHostReply(id: id, resultObject: [:])

            case "net.lookup":
                let host = (params["name"] as? String) ?? (params["host"] as? String) ?? ""
                dnsQueue.async { [weak self] in
                    guard let self else { return }
                    let addresses = self.networkBridge.lookup(host: host)
                    self.sendHostReply(id: id, resultObject: ["addresses": addresses])
                }

            case "net.connect":
                guard let host = params["host"] as? String,
                      let portNum = params["port"] as? Int,
                      portNum > 0, portNum <= 65535 else {
                    throw MicrosandboxError.invalidConfig("net.connect requires valid host and port")
                }
                let connId = networkBridge.prepareConnect(host: host, port: UInt16(portNum))
                sendHostReply(
                    id: id,
                    resultObject: [
                        "connId": connId,
                        "connected": false,
                        "asyncDrain": true,
                    ]
                ) { [weak self] delivered in
                    guard let self else { return }
                    if delivered {
                        self.networkBridge.startConnection(connId: connId)
                    } else {
                        self.networkBridge.destroy(connId: connId)
                    }
                }

            case "net.write":
                guard let connId = params["connId"] as? Int,
                      let b64 = params["data"] as? String,
                      let data = Data(base64Encoded: b64) else {
                    throw MicrosandboxError.invalidConfig("net.write requires connId and base64 data")
                }
                try networkBridge.write(connId: connId, data: data)
                sendHostReply(id: id, resultObject: [:])

            case "net.end":
                if let connId = params["connId"] as? Int { networkBridge.end(connId: connId) }
                sendHostReply(id: id, resultObject: [:])

            case "net.pause":
                if let connId = params["connId"] as? Int { networkBridge.pause(connId: connId) }
                sendHostReply(id: id, resultObject: [:])

            case "net.resume":
                if let connId = params["connId"] as? Int { networkBridge.resume(connId: connId) }
                sendHostReply(id: id, resultObject: [:])

            case "net.destroy":
                if let connId = params["connId"] as? Int { networkBridge.destroy(connId: connId) }
                sendHostReply(id: id, resultObject: [:])

            // -- Contained 9P2000.L Host Share (`fs.*`) --
            case "fs.stat":
                let shareId = params["shareId"] as? String
                let parts = params["parts"] as? [String] ?? []
                let st = try filesystemBridge.stat(parts: parts, shareId: shareId)
                let encoded = try JSONEncoder().encode(st)
                sendHostReplyRaw(id: id, resultJSON: String(decoding: encoded, as: UTF8.self))

            case "fs.readdir":
                let shareId = params["shareId"] as? String
                let parts = params["parts"] as? [String] ?? []
                let entries = try filesystemBridge.readdir(parts: parts, shareId: shareId)
                let encoded = try JSONEncoder().encode(entries)
                sendHostReplyRaw(id: id, resultJSON: String(decoding: encoded, as: UTF8.self))

            case "fs.open":
                let shareId = params["shareId"] as? String
                let parts = params["parts"] as? [String] ?? []
                let opts = params["opts"] as? [String: Any] ?? [:]
                let handleId = try filesystemBridge.open(
                    parts: parts,
                    read: opts["read"] as? Bool ?? true,
                    write: opts["write"] as? Bool ?? false,
                    create: opts["create"] as? Bool ?? false,
                    truncate: opts["truncate"] as? Bool ?? false,
                    append: opts["append"] as? Bool ?? false,
                    mode: opts["mode"] as? Int,
                    shareId: shareId
                )
                sendHostReply(id: id, resultObject: ["handleId": handleId])

            case "fs.read":
                guard let handleId = params["handleId"] as? Int else {
                    throw MicrosandboxError.sandboxFsOps("fs.read requires handleId")
                }
                let offset = UInt64(max(0, params["offset"] as? Int ?? 0))
                let length = params["length"] as? Int ?? 0
                let data = try filesystemBridge.read(handleId: handleId, offset: offset, length: length)
                sendHostReply(id: id, resultObject: ["data": data.base64EncodedString()])

            case "fs.write":
                guard let handleId = params["handleId"] as? Int,
                      let b64 = params["data"] as? String,
                      let data = Data(base64Encoded: b64) else {
                    throw MicrosandboxError.sandboxFsOps("fs.write requires handleId and base64 data")
                }
                let offset = UInt64(max(0, params["offset"] as? Int ?? 0))
                let written = try filesystemBridge.write(handleId: handleId, offset: offset, data: data)
                sendHostReply(id: id, resultObject: ["bytesWritten": written])

            case "fs.close":
                if let handleId = params["handleId"] as? Int {
                    filesystemBridge.close(handleId: handleId)
                }
                sendHostReply(id: id, resultObject: [:])

            case "fs.mkdir":
                let shareId = params["shareId"] as? String
                let parts = params["parts"] as? [String] ?? []
                try filesystemBridge.mkdir(parts: parts, mode: params["mode"] as? Int, shareId: shareId)
                sendHostReply(id: id, resultObject: [:])

            case "fs.unlink":
                let shareId = params["shareId"] as? String
                let parts = params["parts"] as? [String] ?? []
                let isDir = params["isDir"] as? Bool ?? false
                try filesystemBridge.unlink(parts: parts, isDir: isDir, shareId: shareId)
                sendHostReply(id: id, resultObject: [:])

            case "fs.rename":
                let shareId = params["shareId"] as? String
                let oldParts = (params["oldParts"] as? [String]) ?? (params["from"] as? [String]) ?? []
                let newParts = (params["newParts"] as? [String]) ?? (params["to"] as? [String]) ?? []
                try filesystemBridge.rename(oldParts: oldParts, newParts: newParts, shareId: shareId)
                sendHostReply(id: id, resultObject: [:])

            // -- Native Disk Snapshot Store (`store.*`) --
            case "store.save":
                guard let snapId = params["id"] as? String,
                      let b64 = params["data"] as? String,
                      let data = Data(base64Encoded: b64) else {
                    throw MicrosandboxError.invalidConfig("store.save requires id and base64 data")
                }
                try snapshotStore.save(id: snapId, data: data)
                sendHostReply(id: id, resultObject: [:])

            case "store.load":
                guard let snapId = params["id"] as? String else {
                    throw MicrosandboxError.invalidConfig("store.load requires id")
                }
                if let data = try snapshotStore.load(id: snapId) {
                    sendHostReply(id: id, resultObject: ["data": data.base64EncodedString()])
                } else {
                    sendHostReplyRaw(id: id, resultJSON: "{\"data\":null}")
                }

            case "store.remove":
                guard let snapId = params["id"] as? String else {
                    throw MicrosandboxError.invalidConfig("store.remove requires id")
                }
                try snapshotStore.remove(id: snapId)
                sendHostReply(id: id, resultObject: [:])

            default:
                sendHostError(id: id, message: "unsupported native bridge method: \(method)")
            }
        } catch {
            sendHostError(id: id, message: error.localizedDescription, code: Self.posixErrno(for: error))
        }
    }

    private static func posixErrno(for error: any Error) -> Int? {
        if let posix = error as? POSIXError {
            return Int(posix.code.rawValue)
        }
        let ns = error as NSError
        if ns.domain == NSPOSIXErrorDomain {
            return ns.code
        }
        if ns.domain == NSCocoaErrorDomain {
            switch ns.code {
            case NSFileNoSuchFileError, NSFileReadNoSuchFileError:
                return Int(ENOENT)
            case NSFileWriteFileExistsError:
                return Int(EEXIST)
            case NSFileReadNoPermissionError, NSFileWriteNoPermissionError:
                return Int(EACCES)
            case NSFileWriteVolumeReadOnlyError:
                return Int(EROFS)
            default:
                if let underlying = ns.userInfo[NSUnderlyingErrorKey] as? NSError,
                   underlying.domain == NSPOSIXErrorDomain {
                    return underlying.code
                }
            }
        }
        return nil
    }

    private func sendHostReply(
        id: Int,
        resultObject: Any,
        completion: (@Sendable (Bool) -> Void)? = nil
    ) {
        guard let data = try? JSONSerialization.data(withJSONObject: resultObject),
              let resultJSON = String(data: data, encoding: .utf8) else {
            completion?(false)
            return
        }
        sendHostReplyRaw(id: id, resultJSON: resultJSON, completion: completion)
    }

    private func sendHostReplyRaw(
        id: Int,
        resultJSON: String,
        completion: (@Sendable (Bool) -> Void)? = nil
    ) {
        let json = "{\"dir\":\"host-reply\",\"id\":\(id),\"result\":\(resultJSON)}"
        deliverToWebView(json: json, completion: completion)
    }

    private func sendHostError(id: Int, message: String, code: Int? = nil) {
        var errObj: [String: Any] = ["message": message]
        if let code { errObj["code"] = code }
        let payload: [String: Any] = [
            "dir": "host-reply",
            "id": id,
            "error": errObj,
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: payload),
              let json = String(data: data, encoding: .utf8) else { return }
        deliverToWebView(json: json)
    }

    private func sendHostEvent(
        event: String,
        paramsData: Data,
        completion: (@Sendable (Bool) -> Void)? = nil
    ) {
        let paramsJSON = String(decoding: paramsData, as: UTF8.self)
        guard let eventJSON = try? JSONEncoder().encode(event) else {
            completion?(false)
            return
        }
        let eventStr = String(decoding: eventJSON, as: UTF8.self)
        let json = "{\"dir\":\"host-event\",\"event\":\(eventStr),\"params\":\(paramsJSON)}"
        deliverToWebView(json: json, completion: completion)
    }

    /// Deliver JSON to `window.__msbReceive` strictly in FIFO order on the main thread
    /// and report whether WebKit accepted the JavaScript evaluation.
    private func deliverToWebView(json: String, completion: (@Sendable (Bool) -> Void)? = nil) {
        DispatchQueue.main.async { [weak self] in
            guard let self, let wv = self.webView else {
                completion?(false)
                return
            }
            wv.evaluateJavaScript("window.__msbReceive(\(json));") { _, error in
                completion?(error == nil)
            }
        }
    }

    private func callRPC<Params: Encodable>(method: String, params: Params) async throws -> Data {
        try await start()
        let id = await state.allocateRpcId()
        let envelope = RPCRequestEnvelope(id: id, method: method, params: params)
        let encoded = try JSONEncoder().encode(envelope)
        let json = String(decoding: encoded, as: UTF8.self)

        return try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Data, any Error>) in
            Task { [weak self] in
                guard let self else {
                    cont.resume(throwing: MicrosandboxError.runtime("WKWebViewEngine deallocated"))
                    return
                }
                await self.state.registerPending(id: id, continuation: cont)
                self.deliverToWebView(json: json) { [weak self] delivered in
                    if !delivered {
                        Task {
                            await self?.state.rejectPending(
                                id: id,
                                error: MicrosandboxError.runtime("WKWebView failed to deliver RPC `\(method)`")
                            )
                        }
                    }
                }
            }
        }
    }

    private func callRPC<Params: Encodable, Result: Decodable>(
        method: String,
        params: Params,
        as type: Result.Type
    ) async throws -> Result {
        let data = try await callRPC(method: method, params: params)
        return try decoder.decode(Result.self, from: data)
    }

    /// Register an optional raw `msb.v1` SDK event listener (used by the
    /// Flutter iOS plugin to stream `msb.exec.event` payloads to Dart).
    public func setRawEventListener(_ listener: (@Sendable (_ event: String, _ paramsJSON: String) -> Void)?) {
        rawEventLock.withLock {
            rawEventListener = listener
        }
    }

    /// Send a raw `msb.v1` JSON-RPC request with pre-encoded JSON params and
    /// return the raw JSON result string. Used by ``RustBridgeClient`` when
    /// `sdk/rust`'s `BridgeContext` drives this ``WKWebViewEngine``.
    public func callRawRPC(method: String, paramsJSON: String) async throws -> String {
        try await start()
        let id = await state.allocateRpcId()
        let methodBytes = try JSONEncoder().encode(method)
        let methodLit = String(decoding: methodBytes, as: UTF8.self)
        let trimmed = paramsJSON.trimmingCharacters(in: .whitespacesAndNewlines)
        let paramsLit = trimmed.isEmpty ? "{}" : trimmed
        let json = "{\"id\":\(id),\"method\":\(methodLit),\"params\":\(paramsLit)}"

        let data: Data = try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Data, any Error>) in
            Task { [weak self] in
                guard let self else {
                    cont.resume(throwing: MicrosandboxError.runtime("WKWebViewEngine deallocated"))
                    return
                }
                await self.state.registerPending(id: id, continuation: cont)
                self.deliverToWebView(json: json) { [weak self] delivered in
                    if !delivered {
                        Task {
                            await self?.state.rejectPending(
                                id: id,
                                error: MicrosandboxError.runtime("WKWebView failed to deliver RPC `\(method)`")
                            )
                        }
                    }
                }
            }
        }
        await trackSandboxLifecycleFromRawRPC(method: method, paramsJSON: paramsLit, replyData: data)
        return String(decoding: data, as: UTF8.self)
    }

    private func trackSandboxLifecycleFromRawRPC(method: String, paramsJSON: String, replyData: Data) async {
        let replyObj = (try? JSONSerialization.jsonObject(with: replyData)) as? [String: Any]
        let paramsObj = (try? JSONSerialization.jsonObject(with: Data(paramsJSON.utf8))) as? [String: Any]
        switch method {
        case "msb.sandbox.create", "msb.sandbox.start", "msb.sandbox.fork", "msb.snapshot.restore":
            let id = (replyObj?["sandboxId"] as? String)
                ?? (replyObj?["name"] as? String)
                ?? (paramsObj?["name"] as? String)
            let name = (replyObj?["name"] as? String)
                ?? (paramsObj?["name"] as? String)
                ?? id
            if let id, let name {
                await state.trackSandbox(id: id, name: name)
            }
        case "msb.sandbox.restart":
            if let oldId = paramsObj?["sandboxId"] as? String {
                await state.untrackSandbox(id: oldId)
            }
            if let oldName = paramsObj?["name"] as? String {
                await state.untrackSandbox(name: oldName)
            }
            let id = (replyObj?["sandboxId"] as? String)
                ?? (replyObj?["name"] as? String)
                ?? (paramsObj?["name"] as? String)
            let name = (replyObj?["name"] as? String)
                ?? (paramsObj?["name"] as? String)
                ?? id
            if let id, let name {
                await state.trackSandbox(id: id, name: name)
            }
        case "msb.sandbox.stop", "msb.sandbox.kill", "msb.sandbox.destroy", "msb.sandbox.remove":
            if let oldId = paramsObj?["sandboxId"] as? String {
                await state.untrackSandbox(id: oldId)
            }
            if let oldName = paramsObj?["name"] as? String {
                await state.untrackSandbox(name: oldName)
            }
        default:
            break
        }
    }

    /// Create a ``RustBridgeClient`` whose `sdk/rust` `BridgeContext` calls
    /// directly into this ``WKWebViewEngine`` over `NativeBridgeTransport`.
    public func makeRustBridgeClient() throws -> RustBridgeClient {
        try RustBridgeClient { [self] method, paramsJSON in
            try blockingAwait {
                try await self.callRawRPC(method: method, paramsJSON: paramsJSON)
            }
        }
    }

    /// Wrap this ``WKWebViewEngine`` in a ``RustBackedSandboxEngine`` so
    /// sandbox and volume lifecycle calls run through `sdk/rust`'s `BridgeContext`.
    public func makeRustBackedEngine() throws -> RustBackedSandboxEngine {
        try RustBackedSandboxEngine(wrapping: self)
    }

    // MARK: - SandboxEngine Conformance

    public func createSandbox(config: SandboxConfig) async throws -> SandboxCreatedRecord {
        if config.runtime == .vm {
            throw MicrosandboxError.unsupportedOperation(
                "runtime(.vm) requires desktop NativeRuntimeEngine.local(); WKWebViewEngine runs .wasm"
            )
        }
        try filesystemBridge.registerBindMounts(for: config.volumes)
        struct Params: Encodable {
            let config: SandboxConfig
            let useNativeNet: Bool
        }
        let rec = try await callRPC(
            method: "msb.sandbox.create",
            params: Params(config: config, useNativeNet: configuration.useNativeNet),
            as: SandboxCreatedRecord.self
        )
        await state.trackSandbox(id: rec.sandboxId, name: rec.name)
        return rec
    }

    public func findSandbox(name: String) async throws -> SandboxCreatedRecord? {
        let page = try await listSandboxes()
        guard let info = page.items.first(where: { $0.name == name }) else { return nil }
        return SandboxCreatedRecord(sandboxId: info.id, name: info.name, inWorker: info.inWorker)
    }

    public func findRunningSandbox(name: String) async throws -> SandboxCreatedRecord? {
        let page = try await listSandboxes()
        guard let info = page.items.first(where: { $0.name == name && $0.status == .running }) else {
            return nil
        }
        return SandboxCreatedRecord(sandboxId: info.id, name: info.name, inWorker: info.inWorker)
    }

    public func listSandboxes() async throws -> SandboxPage {
        try await callRPC(method: "msb.sandbox.list", params: EmptyParams(), as: SandboxPage.self)
    }

    public func startSandbox(name: String) async throws -> SandboxCreatedRecord {
        struct Params: Encodable { let name: String }
        let rec = try await callRPC(
            method: "msb.sandbox.start",
            params: Params(name: name),
            as: SandboxCreatedRecord.self
        )
        await state.trackSandbox(id: rec.sandboxId, name: rec.name)
        return rec
    }

    public func removeSandbox(name: String) async throws {
        struct Params: Encodable { let name: String }
        _ = try await callRPC(method: "msb.sandbox.remove", params: Params(name: name))
    }

    public func sandboxInfo(sandboxId: String) async throws -> SandboxInfo {
        try await callRPC(
            method: "msb.sandbox.info",
            params: SandboxIdParams(sandboxId: sandboxId),
            as: SandboxInfo.self
        )
    }

    public func sandboxStatus(sandboxId: String) async throws -> SandboxStatus {
        struct Reply: Decodable { let status: SandboxStatus }
        return try await callRPC(
            method: "msb.sandbox.status",
            params: SandboxIdParams(sandboxId: sandboxId),
            as: Reply.self
        ).status
    }

    public func sandboxConfig(sandboxId: String) async throws -> SandboxConfig {
        try await callRPC(
            method: "msb.sandbox.config",
            params: SandboxIdParams(sandboxId: sandboxId),
            as: SandboxConfig.self
        )
    }

    public func sandboxMetrics(sandboxId: String) async throws -> SandboxMetrics {
        try await callRPC(
            method: "msb.sandbox.metrics",
            params: SandboxIdParams(sandboxId: sandboxId),
            as: SandboxMetrics.self
        )
    }

    public func sandboxMetricsStream(
        sandboxId: String,
        intervalMs: Int
    ) async throws -> AsyncThrowingStream<SandboxMetrics, any Error> {
        struct StartParams: Encodable {
            let sandboxId: String
            let intervalMs: Int
        }
        struct CancelParams: Encodable {
            let streamId: String
        }
        struct Reply: Decodable { let streamId: String }
        let reply = try await callRPC(
            method: "msb.sandbox.metricsStreamStart",
            params: StartParams(sandboxId: sandboxId, intervalMs: intervalMs),
            as: Reply.self
        )
        let streamId = reply.streamId
        return AsyncThrowingStream { continuation in
            self.metricsStreamRegistry.register(streamId: streamId, continuation: continuation)
            continuation.onTermination = { [weak self] _ in
                self?.metricsStreamRegistry.remove(streamId: streamId)
                Task { [weak self] in
                    _ = try? await self?.callRPC(
                        method: "msb.sandbox.metricsStreamCancel",
                        params: CancelParams(streamId: streamId)
                    )
                }
            }
        }
    }

    public func sandboxLogs(sandboxId: String, options: LogReadOptions) async throws -> [LogEntry] {
        struct Params: Encodable {
            let sandboxId: String
            let tail: Int?
            let since: Int64?
            let until: Int64?
            let sources: [LogSource]?
        }
        struct Reply: Decodable { let entries: [LogEntry] }
        let entries = try await callRPC(
            method: "msb.sandbox.logs",
            params: Params(
                sandboxId: sandboxId,
                tail: options.tail,
                since: options.since,
                until: options.until,
                sources: options.sources
            ),
            as: Reply.self
        ).entries
        if let sources = options.sources, !sources.isEmpty {
            let allowed = Set(sources)
            return entries.filter { allowed.contains($0.source) }
        }
        return entries
    }

    public func sandboxLogStream(
        sandboxId: String,
        options: LogStreamOptions
    ) async throws -> AsyncThrowingStream<LogEntry, any Error> {
        struct StartParams: Encodable {
            let sandboxId: String
            let sources: [LogSource]?
            let since: Int64?
            let fromCursor: String?
            let until: Int64?
            let follow: Bool
        }
        struct CancelParams: Encodable {
            let streamId: String
        }
        struct Reply: Decodable { let streamId: String }
        let reply = try await callRPC(
            method: "msb.sandbox.logStreamStart",
            params: StartParams(
                sandboxId: sandboxId,
                sources: options.sources,
                since: options.since,
                fromCursor: options.fromCursor,
                until: options.until,
                follow: options.follow
            ),
            as: Reply.self
        )
        let streamId = reply.streamId
        return AsyncThrowingStream { continuation in
            self.logStreamRegistry.register(streamId: streamId, continuation: continuation)
            continuation.onTermination = { [weak self] _ in
                self?.logStreamRegistry.remove(streamId: streamId)
                Task { [weak self] in
                    _ = try? await self?.callRPC(
                        method: "msb.sandbox.logStreamCancel",
                        params: CancelParams(streamId: streamId)
                    )
                }
            }
        }
    }

    public func sandboxPing(sandboxId: String) async throws -> SandboxPingResult {
        try await callRPC(
            method: "msb.sandbox.ping",
            params: SandboxIdParams(sandboxId: sandboxId),
            as: SandboxPingResult.self
        )
    }

    public func sandboxTouch(sandboxId: String) async throws -> SandboxTouchResult {
        try await callRPC(
            method: "msb.sandbox.touch",
            params: SandboxIdParams(sandboxId: sandboxId),
            as: SandboxTouchResult.self
        )
    }

    public func sandboxModify(sandboxId: String, options: ModifyOptions) async throws -> SandboxModificationPlan {
        struct Params: Encodable {
            let sandboxId: String
            let cpus: Int?
            let memoryMib: Int?
        }
        return try await callRPC(
            method: "msb.sandbox.modify",
            params: Params(sandboxId: sandboxId, cpus: options.cpus, memoryMib: options.memory?.mib),
            as: SandboxModificationPlan.self
        )
    }

    public func sandboxSnapshot(
        sandboxId: String,
        group: String,
        options: SnapshotCaptureOptions
    ) async throws -> SnapshotMetadata {
        struct Params: Encodable {
            let sandboxId: String
            let group: String
            let options: SnapshotCaptureOptions
        }
        struct Reply: Decodable {
            let metadata: SnapshotMetadata
        }
        return try await callRPC(
            method: "msb.sandbox.snapshot",
            params: Params(sandboxId: sandboxId, group: group, options: options),
            as: Reply.self
        ).metadata
    }

    public func sandboxFork(sandboxId: String, newName: String) async throws -> SandboxForkResult {
        struct Params: Encodable {
            let sandboxId: String
            let newName: String
        }
        let res = try await callRPC(
            method: "msb.sandbox.fork",
            params: Params(sandboxId: sandboxId, newName: newName),
            as: SandboxForkResult.self
        )
        await state.trackSandbox(id: res.sandboxId, name: res.name)
        return res
    }

    public func sandboxPause(sandboxId: String) async throws {
        _ = try await callRPC(
            method: "msb.sandbox.pause",
            params: SandboxIdParams(sandboxId: sandboxId)
        )
    }

    public func sandboxResume(sandboxId: String) async throws {
        _ = try await callRPC(
            method: "msb.sandbox.resume",
            params: SandboxIdParams(sandboxId: sandboxId)
        )
    }

    public func sandboxRestart(sandboxId: String) async throws -> SandboxCreatedRecord {
        let res = try await callRPC(
            method: "msb.sandbox.restart",
            params: SandboxIdParams(sandboxId: sandboxId),
            as: SandboxCreatedRecord.self
        )
        await state.untrackSandbox(id: sandboxId)
        await state.trackSandbox(id: res.sandboxId, name: res.name)
        return res
    }

    public func sandboxStop(sandboxId: String, timeoutMs: Int?) async throws {
        struct Params: Encodable {
            let sandboxId: String
            let timeoutMs: Int?
        }
        _ = try await callRPC(
            method: "msb.sandbox.stop",
            params: Params(sandboxId: sandboxId, timeoutMs: timeoutMs)
        )
    }

    public func sandboxKill(sandboxId: String) async throws {
        _ = try await callRPC(
            method: "msb.sandbox.kill",
            params: SandboxIdParams(sandboxId: sandboxId)
        )
        await state.untrackSandbox(id: sandboxId)
    }

    public func sandboxDestroy(sandboxId: String) async throws {
        _ = try await callRPC(
            method: "msb.sandbox.destroy",
            params: SandboxIdParams(sandboxId: sandboxId)
        )
        await state.untrackSandbox(id: sandboxId)
    }

    public func execRun(
        sandboxId: String,
        cmd: String,
        args: [String],
        options: ExecWireOptions?
    ) async throws -> ExecOutput {
        struct Params: Encodable {
            let sandboxId: String
            let cmd: String
            let args: [String]
            let options: ExecWireOptions?
        }
        let reply = try await callRPC(
            method: "msb.exec.run",
            params: Params(sandboxId: sandboxId, cmd: cmd, args: args, options: options),
            as: WireExecOutput.self
        )
        return reply.toExecOutput()
    }

    public func execDefault(sandboxId: String, options: ExecWireOptions?) async throws -> ExecOutput {
        struct Params: Encodable {
            let sandboxId: String
            let options: ExecWireOptions?
        }
        let reply = try await callRPC(
            method: "msb.exec.default",
            params: Params(sandboxId: sandboxId, options: options),
            as: WireExecOutput.self
        )
        return reply.toExecOutput()
    }

    public func execStreamStart(
        sandboxId: String,
        cmd: String,
        args: [String],
        options: ExecWireOptions?
    ) async throws -> ExecStreamSession {
        struct Params: Encodable {
            let sandboxId: String
            let cmd: String
            let args: [String]
            let options: ExecWireOptions?
        }
        struct Reply: Decodable { let streamId: String }

        let reply = try await callRPC(
            method: "msb.exec.streamStart",
            params: Params(sandboxId: sandboxId, cmd: cmd, args: args, options: options),
            as: Reply.self
        )
        let streamId = reply.streamId

        var capturedCont: AsyncThrowingStream<ExecEvent, any Error>.Continuation?
        let stream = AsyncThrowingStream<ExecEvent, any Error> { cont in
            capturedCont = cont
        }
        if let cont = capturedCont {
            streamRegistry.register(streamId: streamId, continuation: cont)
        }

        let control = ExecStreamControl(
            streamId: streamId,
            writeStdin: { [weak self] data in
                guard let self else { return }
                struct StdinParams: Encodable {
                    let streamId: String
                    let dataBase64: String
                }
                _ = try await self.callRPC(
                    method: "msb.exec.stdin",
                    params: StdinParams(streamId: streamId, dataBase64: data.base64EncodedString())
                )
            },
            closeStdin: { [weak self] in
                guard let self else { return }
                struct CloseParams: Encodable { let streamId: String }
                _ = try await self.callRPC(
                    method: "msb.exec.stdinClose",
                    params: CloseParams(streamId: streamId)
                )
            },
            resize: { [weak self] rows, cols in
                guard let self else { return }
                struct ResizeParams: Encodable {
                    let streamId: String
                    let rows: Int
                    let cols: Int
                }
                _ = try await self.callRPC(
                    method: "msb.exec.resize",
                    params: ResizeParams(streamId: streamId, rows: rows, cols: cols)
                )
            },
            signal: { [weak self] sig in
                guard let self else { return }
                struct SigParams: Encodable {
                    let streamId: String
                    let signal: Int
                }
                _ = try await self.callRPC(
                    method: "msb.exec.signal",
                    params: SigParams(streamId: streamId, signal: sig)
                )
            },
            kill: { [weak self] in
                guard let self else { return }
                struct KillParams: Encodable { let streamId: String }
                _ = try await self.callRPC(
                    method: "msb.exec.kill",
                    params: KillParams(streamId: streamId)
                )
            }
        )

        return ExecStreamSession(stream: stream, control: control)
    }

    public func startJob(
        sandboxId: String,
        cmd: String,
        args: [String],
        options: ExecWireOptions?
    ) async throws -> JobInfo {
        struct Params: Encodable {
            let sandboxId: String
            let cmd: String
            let args: [String]
            let options: ExecWireOptions?
        }
        struct Reply: Decodable {
            let jobId: String
            let info: JobInfo
        }
        return try await callRPC(
            method: "msb.job.start",
            params: Params(sandboxId: sandboxId, cmd: cmd, args: args, options: options),
            as: Reply.self
        ).info
    }

    public func listJobs(sandboxId: String, includeAll: Bool, limit: Int, cursor: String?) async throws -> JobPage {
        struct Params: Encodable {
            let sandboxId: String
            let all: Bool
            let limit: Int
            let cursor: String?
        }
        return try await callRPC(
            method: "msb.job.list",
            params: Params(sandboxId: sandboxId, all: includeAll, limit: limit, cursor: cursor),
            as: JobPage.self
        )
    }

    public func inspectJob(sandboxId: String, jobId: String) async throws -> JobInfo {
        try await callRPC(
            method: "msb.job.inspect",
            params: JobIdParams(sandboxId: sandboxId, jobId: jobId),
            as: JobInfo.self
        )
    }

    public func waitJob(sandboxId: String, jobId: String) async throws -> JobExit {
        try await callRPC(
            method: "msb.job.wait",
            params: JobIdParams(sandboxId: sandboxId, jobId: jobId),
            as: JobExit.self
        )
    }

    public func signalJob(sandboxId: String, jobId: String, signal: Int) async throws {
        struct Params: Encodable {
            let sandboxId: String
            let jobId: String
            let signal: Int
        }
        _ = try await callRPC(
            method: "msb.job.signal",
            params: Params(sandboxId: sandboxId, jobId: jobId, signal: signal)
        )
    }

    public func killJob(sandboxId: String, jobId: String) async throws {
        _ = try await callRPC(
            method: "msb.job.kill",
            params: JobIdParams(sandboxId: sandboxId, jobId: jobId)
        )
    }

    public func jobLogs(sandboxId: String, jobId: String, options: JobLogOptions) async throws -> [JobLogEntry] {
        struct Params: Encodable {
            let sandboxId: String
            let jobId: String
            let tail: Int?
        }
        struct WireEntry: Decodable {
            let timestamp: Int64
            let source: JobOutputSource
            let cursor: String
            let dataBase64: String
        }
        struct Reply: Decodable { let entries: [WireEntry] }
        let reply = try await callRPC(
            method: "msb.job.logs",
            params: Params(sandboxId: sandboxId, jobId: jobId, tail: options.tail),
            as: Reply.self
        )
        return reply.entries.map {
            JobLogEntry(
                timestamp: $0.timestamp,
                source: $0.source,
                data: Data(base64Encoded: $0.dataBase64) ?? Data(),
                cursor: $0.cursor
            )
        }
    }

    public func fsRead(sandboxId: String, path: String) async throws -> Data {
        struct Params: Encodable {
            let sandboxId: String
            let path: String
        }
        struct Reply: Decodable { let dataBase64: String }
        let reply = try await callRPC(
            method: "msb.fs.read",
            params: Params(sandboxId: sandboxId, path: path),
            as: Reply.self
        )
        return Data(base64Encoded: reply.dataBase64) ?? Data()
    }

    public func fsWrite(sandboxId: String, path: String, data: Data) async throws {
        struct Params: Encodable {
            let sandboxId: String
            let path: String
            let dataBase64: String
        }
        _ = try await callRPC(
            method: "msb.fs.write",
            params: Params(sandboxId: sandboxId, path: path, dataBase64: data.base64EncodedString())
        )
    }

    public func fsList(sandboxId: String, path: String) async throws -> [FsEntry] {
        struct Params: Encodable {
            let sandboxId: String
            let path: String
        }
        struct Reply: Decodable { let entries: [FsEntry] }
        return try await callRPC(
            method: "msb.fs.list",
            params: Params(sandboxId: sandboxId, path: path),
            as: Reply.self
        ).entries
    }

    public func fsMkdir(sandboxId: String, path: String) async throws {
        struct Params: Encodable {
            let sandboxId: String
            let path: String
        }
        _ = try await callRPC(method: "msb.fs.mkdir", params: Params(sandboxId: sandboxId, path: path))
    }

    public func fsRemoveDir(sandboxId: String, path: String) async throws {
        struct Params: Encodable {
            let sandboxId: String
            let path: String
        }
        _ = try await callRPC(method: "msb.fs.removeDir", params: Params(sandboxId: sandboxId, path: path))
    }

    public func fsRemove(sandboxId: String, path: String) async throws {
        struct Params: Encodable {
            let sandboxId: String
            let path: String
        }
        _ = try await callRPC(method: "msb.fs.remove", params: Params(sandboxId: sandboxId, path: path))
    }

    public func fsCopy(sandboxId: String, from: String, to: String) async throws {
        struct Params: Encodable {
            let sandboxId: String
            let from: String
            let to: String
        }
        _ = try await callRPC(method: "msb.fs.copy", params: Params(sandboxId: sandboxId, from: from, to: to))
    }

    public func fsRename(sandboxId: String, from: String, to: String) async throws {
        struct Params: Encodable {
            let sandboxId: String
            let from: String
            let to: String
        }
        _ = try await callRPC(method: "msb.fs.rename", params: Params(sandboxId: sandboxId, from: from, to: to))
    }

    public func fsStat(sandboxId: String, path: String) async throws -> FsMetadata {
        struct Params: Encodable {
            let sandboxId: String
            let path: String
        }
        return try await callRPC(
            method: "msb.fs.stat",
            params: Params(sandboxId: sandboxId, path: path),
            as: FsMetadata.self
        )
    }

    public func fsExists(sandboxId: String, path: String) async throws -> Bool {
        struct Params: Encodable {
            let sandboxId: String
            let path: String
        }
        struct Reply: Decodable { let exists: Bool }
        return try await callRPC(
            method: "msb.fs.exists",
            params: Params(sandboxId: sandboxId, path: path),
            as: Reply.self
        ).exists
    }

    public func createVolume(_ request: VolumeCreateRequest) async throws -> VolumeInfo {
        try await callRPC(method: "msb.volume.create", params: request, as: VolumeInfo.self)
    }

    public func listVolumes() async throws -> [VolumeInfo] {
        struct Reply: Decodable { let items: [VolumeInfo] }
        return try await callRPC(method: "msb.volume.list", params: EmptyParams(), as: Reply.self).items
    }

    public func getVolume(name: String) async throws -> VolumeInfo {
        struct Params: Encodable { let name: String }
        return try await callRPC(method: "msb.volume.get", params: Params(name: name), as: VolumeInfo.self)
    }

    public func removeVolume(name: String) async throws {
        struct Params: Encodable { let name: String }
        _ = try await callRPC(method: "msb.volume.remove", params: Params(name: name))
    }

    public func listSnapshots() async throws -> [SnapshotMetadata] {
        struct Reply: Decodable { let items: [SnapshotMetadata] }
        return try await callRPC(method: "msb.snapshot.list", params: EmptyParams(), as: Reply.self).items
    }

    public func getSnapshot(name: String) async throws -> SnapshotMetadata {
        struct Params: Encodable { let name: String }
        return try await callRPC(method: "msb.snapshot.get", params: Params(name: name), as: SnapshotMetadata.self)
    }

    public func removeSnapshot(name: String) async throws {
        struct Params: Encodable { let name: String }
        _ = try await callRPC(method: "msb.snapshot.remove", params: Params(name: name))
    }

    public func restoreSnapshot(
        snapshot: String,
        overrides: RestoreOverrides
    ) async throws -> SandboxCreatedRecord {
        if overrides.runtime == .vm {
            throw MicrosandboxError.unsupportedOperation(
                "WKWebViewEngine only supports .wasm / .auto runtimes; use LocalContext on desktop for .vm"
            )
        }
        struct Params: Encodable {
            let snapshot: String
            let name: String?
            let hostname: String?
            let workdir: String?
            let shell: String?
            let entrypoint: [String]?
            let cmd: [String]?
            let env: [String: String]
            let labels: [String: String]
            let cpus: Int?
            let memoryMib: Int?
            let maxCpus: Int?
            let maxMemoryMib: Int?
            let runtime: SandboxRuntimeName?
            let disableNetwork: Bool?
            let networkPolicy: BuiltNetworkPolicy?
            let proxy: OutboundProxy?
            let security: SecurityProfile?
            let maxDurationSeconds: Int?
            let idleTimeoutSeconds: Int?
            let diskOnly: Bool?
        }
        let rec = try await callRPC(
            method: "msb.snapshot.restore",
            params: Params(
                snapshot: snapshot,
                name: overrides.name,
                hostname: overrides.hostname,
                workdir: overrides.workdir,
                shell: overrides.shell,
                entrypoint: overrides.entrypoint,
                cmd: overrides.cmd,
                env: overrides.env,
                labels: overrides.labels,
                cpus: overrides.cpus,
                memoryMib: overrides.memoryMib,
                maxCpus: overrides.maxCpus,
                maxMemoryMib: overrides.maxMemoryMib,
                runtime: overrides.runtime,
                disableNetwork: overrides.disableNetwork,
                networkPolicy: overrides.networkPolicy,
                proxy: overrides.proxy,
                security: overrides.security,
                maxDurationSeconds: overrides.maxDurationSeconds,
                idleTimeoutSeconds: overrides.idleTimeoutSeconds,
                diskOnly: overrides.diskOnly
            ),
            as: SandboxCreatedRecord.self
        )
        await state.trackSandbox(id: rec.sandboxId, name: rec.name)
        return rec
    }

    // MARK: - Wire Envelopes

    private struct EmptyParams: Encodable {}

    private struct SandboxIdParams: Encodable {
        let sandboxId: String
    }

    private struct JobIdParams: Encodable {
        let sandboxId: String
        let jobId: String
    }

    private struct RPCRequestEnvelope<Params: Encodable>: Encodable {
        let id: Int
        let method: String
        let params: Params
    }

    private struct WireExecOutput: Decodable {
        let code: Int
        let stdoutBase64: String
        let stderrBase64: String

        func toExecOutput() -> ExecOutput {
            ExecOutput(
                code: code,
                stdoutBytes: Data(base64Encoded: stdoutBase64) ?? Data(),
                stderrBytes: Data(base64Encoded: stderrBase64) ?? Data()
            )
        }
    }
}
