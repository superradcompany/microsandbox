import Flutter
import Foundation
import Microsandbox

/// Flutter iOS plugin wrapping ``WKWebViewEngine`` so Flutter apps run on-device
/// Wasm sandboxes with zero manual `webview_flutter` setup.
public final class MicrosandboxFlutterPlugin: NSObject, FlutterPlugin, FlutterStreamHandler {
    private static let rpcChannelName = "dev.microsandbox/rpc"
    private static let eventsChannelName = "dev.microsandbox/events"

    private let lock = NSLock()
    private var engine: WKWebViewEngine?
    private var pendingConfig: PendingConfig = PendingConfig()
    private var eventSink: FlutterEventSink?

    private struct PendingConfig {
        var assetsDirectory: URL?
        var shareRootDirectory: URL?
        var snapshotDirectory: URL?
        var autoSuspendOnBackground: Bool = true
    }

    public static func register(with registrar: FlutterPluginRegistrar) {
        let instance = MicrosandboxFlutterPlugin()
        let rpcChannel = FlutterMethodChannel(
            name: rpcChannelName,
            binaryMessenger: registrar.messenger()
        )
        registrar.addMethodCallDelegate(instance, channel: rpcChannel)

        let eventChannel = FlutterEventChannel(
            name: eventsChannelName,
            binaryMessenger: registrar.messenger()
        )
        eventChannel.setStreamHandler(instance)
    }

    public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        switch call.method {
        case "configure":
            let args = call.arguments as? [String: Any] ?? [:]
            lock.withLock {
                if let dir = args["assetsDirectory"] as? String {
                    pendingConfig.assetsDirectory = URL(fileURLWithPath: dir, isDirectory: true)
                }
                if let dir = args["shareRootDirectory"] as? String {
                    pendingConfig.shareRootDirectory = URL(fileURLWithPath: dir, isDirectory: true)
                }
                if let dir = args["snapshotDirectory"] as? String {
                    pendingConfig.snapshotDirectory = URL(fileURLWithPath: dir, isDirectory: true)
                }
                if let autoSuspend = args["autoSuspendOnBackground"] as? Bool {
                    pendingConfig.autoSuspendOnBackground = autoSuspend
                }
            }
            result(nil)

        case "call":
            guard let args = call.arguments as? [String: Any],
                  let method = args["method"] as? String else {
                result(FlutterError(code: "INVALID_CONFIG", message: "Missing RPC method", details: nil))
                return
            }
            let paramsJSON = args["paramsJson"] as? String ?? "{}"
            let activeEngine: WKWebViewEngine
            do {
                activeEngine = try getOrCreateEngine()
            } catch {
                result(FlutterError(code: "RUNTIME", message: error.localizedDescription, details: nil))
                return
            }

            Task {
                do {
                    let reply = try await activeEngine.callRawRPC(method: method, paramsJSON: paramsJSON)
                    DispatchQueue.main.async {
                        result(reply)
                    }
                } catch let err as MicrosandboxError {
                    DispatchQueue.main.async {
                        result(FlutterError(code: Self.errorCode(err), message: err.localizedDescription, details: nil))
                    }
                } catch {
                    DispatchQueue.main.async {
                        result(FlutterError(code: "RUNTIME", message: error.localizedDescription, details: nil))
                    }
                }
            }

        case "shutdown":
            let existing: WKWebViewEngine? = lock.withLock {
                let current = engine
                engine = nil
                return current
            }
            Task {
                await existing?.shutdown()
                DispatchQueue.main.async {
                    result(nil)
                }
            }

        default:
            result(FlutterMethodNotImplemented)
        }
    }

    // MARK: - FlutterStreamHandler

    public func onListen(withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink) -> FlutterError? {
        lock.withLock {
            eventSink = events
        }
        return nil
    }

    public func onCancel(withArguments arguments: Any?) -> FlutterError? {
        lock.withLock {
            eventSink = nil
        }
        return nil
    }

    // MARK: - Helpers

    private func getOrCreateEngine() throws -> WKWebViewEngine {
        return try lock.withLock {
            if let existing = engine {
                return existing
            }
            let assetsDir = try pendingConfig.assetsDirectory ?? Self.resolveDefaultAssetsDirectory()
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? FileManager.default.temporaryDirectory
            let baseDir = appSupport.appendingPathComponent("microsandbox", isDirectory: true)
            let shareRoot = pendingConfig.shareRootDirectory ?? baseDir.appendingPathComponent("shares", isDirectory: true)
            let snapshotDir = pendingConfig.snapshotDirectory ?? baseDir.appendingPathComponent("snapshots", isDirectory: true)

            let config = WKWebViewEngineConfiguration(
                assetsDirectory: assetsDir,
                shareRootDirectory: shareRoot,
                snapshotDirectory: snapshotDir,
                autoSuspendOnBackground: pendingConfig.autoSuspendOnBackground
            )
            let created = WKWebViewEngine(configuration: config)
            created.setRawEventListener { [weak self] event, paramsJSON in
                guard let self else { return }
                let sink = self.lock.withLock { self.eventSink }
                guard let sink else { return }
                DispatchQueue.main.async {
                    sink([
                        "event": event,
                        "paramsJson": paramsJSON,
                    ])
                }
            }
            engine = created
            return created
        }
    }

    private static func resolveDefaultAssetsDirectory() throws -> URL {
        let fm = FileManager.default
        if let resURL = Bundle.main.resourceURL {
            let candidates = [
                resURL.appendingPathComponent("WebViewBundle", isDirectory: true),
                resURL.appendingPathComponent("msb-runtime", isDirectory: true),
                resURL.appendingPathComponent("Frameworks/App.framework/flutter_assets/assets/msb-runtime", isDirectory: true),
            ]
            for dir in candidates {
                if fm.fileExists(atPath: dir.appendingPathComponent("index.html").path) {
                    return dir
                }
            }
        }
        throw MicrosandboxError.invalidConfig(
            "Unable to locate bundled Wasm runtime assets (`WebViewBundle` or `msb-runtime`). "
            + "Bundle the assets or call MicrosandboxFlutter.configure(assetsDirectory: ...)."
        )
    }

    private static func errorCode(_ error: MicrosandboxError) -> String {
        error.code.rawValue
    }
}
