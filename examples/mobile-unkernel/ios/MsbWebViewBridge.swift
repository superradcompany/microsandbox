import Foundation
import Network
import WebKit

/// Minimal iOS `WKScriptMessageHandler` host for `@microsandbox/unkernel-runtime`'s
/// `NativeBridgeClient`.
///
/// Register on your `WKWebViewConfiguration`:
/// ```swift
/// let bridge = MsbWebViewBridge(webView: webView, shareRoot: appSandboxWorkspaceURL)
/// webView.configuration.userContentController.add(bridge, name: "msbBridge")
/// ```
public final class MsbWebViewBridge: NSObject, WKScriptMessageHandler {
    private weak var webView: WKWebView?
    private let shareRoot: URL
    private let queue = DispatchQueue(label: "dev.microsandbox.mobile.bridge")

    private var nextId: Int = 1
    private var connections: [Int: NWConnection] = [:]
    private var fileHandles: [Int: FileHandle] = [:]

    public init(webView: WKWebView, shareRoot: URL) {
        self.webView = webView
        self.shareRoot = shareRoot.standardizedFileURL.resolvingSymlinksInPath()
        super.init()
        try? FileManager.default.createDirectory(at: self.shareRoot, withIntermediateDirectories: true)
    }

    public func userContentController(
        _ userContentController: WKUserContentController,
        didReceive message: WKScriptMessage
    ) {
        guard let body = message.body as? [String: Any],
              let id = body["id"] as? Int,
              let method = body["method"] as? String else {
            return
        }
        let params = body["params"] as? [String: Any] ?? [:]
        queue.async { [weak self] in
            self?.dispatch(id: id, method: method, params: params)
        }
    }

    private func dispatch(id: Int, method: String, params: [String: Any]) {
        do {
            switch method {
            case "net.lookup":
                let host = params["host"] as? String ?? ""
                let addresses = resolveIPv4(host: host)
                reply(id: id, result: ["addresses": addresses])

            case "net.connect":
                guard let host = params["host"] as? String,
                      let portNum = params["port"] as? Int,
                      let port = NWEndpoint.Port(rawValue: UInt16(portNum)) else {
                    throw BridgeError.invalidParams("net.connect requires host and port")
                }
                let connId = allocateId()
                let conn = NWConnection(host: NWEndpoint.Host(host), port: port, using: .tcp)
                connections[connId] = conn
                conn.stateUpdateHandler = { [weak self] state in
                    guard let self else { return }
                    switch state {
                    case .ready:
                        self.startReceiveLoop(connId: connId, conn: conn)
                    case .failed(let err):
                        self.connections.removeValue(forKey: connId)
                        self.emit(event: "net.close", params: ["connId": connId, "error": err.localizedDescription])
                    case .cancelled:
                        self.connections.removeValue(forKey: connId)
                        self.emit(event: "net.close", params: ["connId": connId])
                    default:
                        break
                    }
                }
                conn.start(queue: queue)
                reply(id: id, result: ["connId": connId])

            case "net.write":
                guard let connId = params["connId"] as? Int,
                      let b64 = params["data"] as? String,
                      let data = Data(base64Encoded: b64),
                      let conn = connections[connId] else {
                    throw BridgeError.invalidParams("invalid net.write target")
                }
                conn.send(content: data, completion: .contentProcessed { [weak self] err in
                    if let err {
                        self?.emit(event: "net.close", params: ["connId": connId, "error": err.localizedDescription])
                    } else {
                        self?.emit(event: "net.drain", params: ["connId": connId])
                    }
                })
                reply(id: id, result: [:])

            case "net.end", "net.destroy":
                if let connId = params["connId"] as? Int, let conn = connections.removeValue(forKey: connId) {
                    conn.cancel()
                }
                reply(id: id, result: [:])

            case "fs.stat":
                let url = try containedURL(parts: params["parts"] as? [String] ?? [])
                reply(id: id, result: try statDict(url: url))

            case "fs.readdir":
                let url = try containedURL(parts: params["parts"] as? [String] ?? [])
                let names = try FileManager.default.contentsOfDirectory(atPath: url.path)
                let entries = try names.map { name -> [String: Any] in
                    let child = url.appendingPathComponent(name)
                    return ["name": name, "stat": try statDict(url: child)]
                }
                reply(id: id, result: ["entries": entries])

            case "fs.open":
                let url = try containedURL(parts: params["parts"] as? [String] ?? [])
                let opts = params["opts"] as? [String: Any] ?? [:]
                let create = opts["create"] as? Bool ?? false
                let truncate = opts["truncate"] as? Bool ?? false
                let write = opts["write"] as? Bool ?? false
                if create && !FileManager.default.fileExists(atPath: url.path) {
                    FileManager.default.createFile(atPath: url.path, contents: nil)
                }
                let fh = write ? try FileHandle(forUpdating: url) : try FileHandle(forReadingFrom: url)
                if truncate { try fh.truncate(atOffset: 0) }
                let handleId = allocateId()
                fileHandles[handleId] = fh
                reply(id: id, result: ["handleId": handleId])

            case "fs.read":
                guard let handleId = params["handleId"] as? Int,
                      let fh = fileHandles[handleId] else {
                    throw BridgeError.invalidParams("unknown file handle")
                }
                let offset = UInt64(params["offset"] as? Int ?? 0)
                let length = params["length"] as? Int ?? 0
                try fh.seek(toOffset: offset)
                let data = try fh.read(upToCount: length) ?? Data()
                reply(id: id, result: ["data": data.base64EncodedString()])

            case "fs.write":
                guard let handleId = params["handleId"] as? Int,
                      let fh = fileHandles[handleId],
                      let b64 = params["data"] as? String,
                      let data = Data(base64Encoded: b64) else {
                    throw BridgeError.invalidParams("invalid fs.write")
                }
                let offset = UInt64(params["offset"] as? Int ?? 0)
                try fh.seek(toOffset: offset)
                try fh.write(contentsOf: data)
                reply(id: id, result: ["written": data.count])

            case "fs.close":
                if let handleId = params["handleId"] as? Int, let fh = fileHandles.removeValue(forKey: handleId) {
                    try? fh.close()
                }
                reply(id: id, result: [:])

            case "fs.mkdir":
                let url = try containedURL(parts: params["parts"] as? [String] ?? [])
                try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
                reply(id: id, result: [:])

            case "fs.unlink":
                let url = try containedURL(parts: params["parts"] as? [String] ?? [])
                try FileManager.default.removeItem(at: url)
                reply(id: id, result: [:])

            case "fs.rename":
                let from = try containedURL(parts: params["from"] as? [String] ?? [])
                let to = try containedURL(parts: params["to"] as? [String] ?? [])
                try FileManager.default.moveItem(at: from, to: to)
                reply(id: id, result: [:])

            default:
                replyError(id: id, message: "unsupported bridge method: \(method)")
            }
        } catch {
            replyError(id: id, message: error.localizedDescription)
        }
    }

    private func startReceiveLoop(connId: Int, conn: NWConnection) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, err in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.emit(event: "net.data", params: ["connId": connId, "data": data.base64EncodedString()])
            }
            if isComplete {
                self.emit(event: "net.end", params: ["connId": connId])
            } else if let err {
                self.connections.removeValue(forKey: connId)
                self.emit(event: "net.close", params: ["connId": connId, "error": err.localizedDescription])
            } else {
                self.startReceiveLoop(connId: connId, conn: conn)
            }
        }
    }

    private func containedURL(parts: [String]) throws -> URL {
        var url = shareRoot
        for part in parts {
            guard !part.isEmpty, part != ".", part != "..", !part.contains("/"), !part.contains("\0") else {
                throw BridgeError.invalidParams("invalid path component: \(part)")
            }
            url.appendPathComponent(part)
        }
        let parent = url.deletingLastPathComponent().resolvingSymlinksInPath()
        let rootPath = shareRoot.path
        guard parent.path == rootPath || parent.path.hasPrefix(rootPath + "/") || url.path == rootPath else {
            throw BridgeError.accessDenied("path escapes share root")
        }
        return url
    }

    private func statDict(url: URL) throws -> [String: Any] {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        let type = attrs[.type] as? FileAttributeType
        let kind = type == .typeDirectory ? "dir" : (type == .typeSymbolicLink ? "symlink" : "file")
        let size = (attrs[.size] as? NSNumber)?.intValue ?? 0
        let mode = (attrs[.posixPermissions] as? NSNumber)?.intValue ?? (kind == "dir" ? 0o755 : 0o644)
        let mtime = ((attrs[.modificationDate] as? Date)?.timeIntervalSince1970 ?? 0) * 1000
        let ino = (attrs[.systemFileNumber] as? NSNumber)?.intValue ?? 1
        return ["kind": kind, "mode": mode, "size": size, "mtimeMs": mtime, "ino": ino]
    }

    private func resolveIPv4(host: String) -> [String] {
        var hints = addrinfo(
            ai_flags: 0, ai_family: AF_INET, ai_socktype: SOCK_STREAM,
            ai_protocol: 0, ai_addrlen: 0, ai_canonname: nil, ai_addr: nil, ai_next: nil
        )
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &res) == 0, let first = res else { return [] }
        defer { freeaddrinfo(first) }
        var out: [String] = []
        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let node = cur {
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            if let sa = node.pointee.ai_addr {
                var sin = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
                if inet_ntop(AF_INET, &sin, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                    out.append(String(cString: buf))
                }
            }
            cur = node.pointee.ai_next
        }
        return out
    }

    private func allocateId() -> Int {
        defer { nextId += 1 }
        return nextId
    }

    private func reply(id: Int, result: [String: Any]) {
        sendToWeb(["id": id, "result": result])
    }

    private func replyError(id: Int, message: String) {
        sendToWeb(["id": id, "error": ["message": message]])
    }

    private func emit(event: String, params: [String: Any]) {
        sendToWeb(["event": event, "params": params])
    }

    private func sendToWeb(_ payload: [String: Any]) {
        guard let data = try? JSONSerialization.data(withJSONObject: payload),
              let json = String(data: data, encoding: .utf8) else { return }
        DispatchQueue.main.async { [weak self] in
            self?.webView?.evaluateJavaScript("window.__msbNativeReceive(\(json));", completionHandler: nil)
        }
    }

    private enum BridgeError: LocalizedError {
        case invalidParams(String)
        case accessDenied(String)
        var errorDescription: String? {
            switch self {
            case .invalidParams(let msg), .accessDenied(let msg): return msg
            }
        }
    }
}
