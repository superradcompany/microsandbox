import Foundation
import Network
import WebKit
#if canImport(UIKit)
import UIKit
#endif

// MARK: - Asset Scheme Handler (`msb-app://local/*`)

/// HTTP response produced by ``MsbAssetSchemeHandler``.
public struct AssetResponse: Sendable, Equatable {
    public let statusCode: Int
    public let headers: [String: String]
    public let body: Data

    public init(statusCode: Int, headers: [String: String], body: Data) {
        self.statusCode = statusCode
        self.headers = headers
        self.body = body
    }
}

/// `WKURLSchemeHandler` serving bundled web/Wasm assets over `msb-app://local/*`
/// with strict COOP/COEP/CORP isolation headers, real `206 Partial Content` byte-Range
/// serving, and strict path containment checks.
public final class MsbAssetSchemeHandler: NSObject, WKURLSchemeHandler, @unchecked Sendable {
    public nonisolated static let defaultScheme = "msb-app"
    public nonisolated static let defaultHost = "local"

    private let assetsRoot: URL
    private let scheme: String

    public nonisolated init(assetsRoot: URL, scheme: String = MsbAssetSchemeHandler.defaultScheme) {
        self.assetsRoot = assetsRoot.standardizedFileURL.resolvingSymlinksInPath()
        self.scheme = scheme
        super.init()
    }

    /// Resolve a `URLRequest` into an ``AssetResponse`` with COOP/COEP/CORP headers,
    /// path-containment enforcement, and HTTP byte-range slicing.
    public nonisolated func resolveRequest(_ request: URLRequest) -> AssetResponse {
        guard let url = request.url else {
            return errorResponse(statusCode: 404)
        }

        guard let components = Self.extractSafePathComponents(from: url) else {
            return errorResponse(statusCode: 404)
        }

        let effectiveParts = components.isEmpty ? ["index.html"] : components
        var candidate = assetsRoot
        for part in effectiveParts {
            candidate.appendPathComponent(part)
        }

        let resolved = candidate.standardizedFileURL.resolvingSymlinksInPath()
        let rootPath = assetsRoot.path
        guard resolved.path == rootPath || resolved.path.hasPrefix(rootPath + "/") else {
            return errorResponse(statusCode: 404)
        }

        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: resolved.path, isDirectory: &isDir),
              !isDir.boolValue,
              let data = try? Data(contentsOf: resolved) else {
            return errorResponse(statusCode: 404)
        }

        var headers = Self.isolationHeaders()
        headers["Content-Type"] = Self.mimeType(for: resolved.pathExtension.lowercased())
        headers["Accept-Ranges"] = "bytes"
        headers["Cache-Control"] = "no-cache"

        if let rangeHeader = request.value(forHTTPHeaderField: "Range") {
            switch Self.parseByteRange(rangeHeader, totalLength: data.count) {
            case let .valid(start, end):
                let slice = data.subdata(in: start..<(end + 1))
                headers["Content-Range"] = "bytes \(start)-\(end)/\(data.count)"
                headers["Content-Length"] = String(slice.count)
                return AssetResponse(statusCode: 206, headers: headers, body: slice)
            case .unsatisfiable:
                headers["Content-Range"] = "bytes */\(data.count)"
                headers["Content-Length"] = "0"
                return AssetResponse(statusCode: 416, headers: headers, body: Data())
            case .ignore:
                break
            }
        }

        headers["Content-Length"] = String(data.count)
        return AssetResponse(statusCode: 200, headers: headers, body: data)
    }

    public func webView(_ webView: WKWebView, start urlSchemeTask: any WKURLSchemeTask) {
        guard let url = urlSchemeTask.request.url else {
            urlSchemeTask.didFailWithError(URLError(.badURL))
            return
        }
        let asset = resolveRequest(urlSchemeTask.request)
        guard let response = HTTPURLResponse(
            url: url,
            statusCode: asset.statusCode,
            httpVersion: "HTTP/1.1",
            headerFields: asset.headers
        ) else {
            urlSchemeTask.didFailWithError(URLError(.cannotParseResponse))
            return
        }
        urlSchemeTask.didReceive(response)
        if !asset.body.isEmpty {
            urlSchemeTask.didReceive(asset.body)
        }
        urlSchemeTask.didFinish()
    }

    public func webView(_ webView: WKWebView, stop urlSchemeTask: any WKURLSchemeTask) {
        // Local asset reads complete synchronously.
    }

    private nonisolated func errorResponse(statusCode: Int) -> AssetResponse {
        var headers = Self.isolationHeaders()
        headers["Content-Type"] = "text/plain; charset=utf-8"
        headers["Accept-Ranges"] = "bytes"
        headers["Content-Length"] = "0"
        return AssetResponse(statusCode: statusCode, headers: headers, body: Data())
    }

    private nonisolated static func isolationHeaders() -> [String: String] {
        [
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Embedder-Policy": "require-corp",
            "Cross-Origin-Resource-Policy": "cross-origin",
        ]
    }

    /// Extract and validate raw path segments before Foundation normalizes `..`.
    private nonisolated static func extractSafePathComponents(from url: URL) -> [String]? {
        // Inspect the raw percent-encoded path from URLComponents so `..` or `%2e%2e`
        // cannot be silently collapsed prior to validation.
        guard let comps = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            return nil
        }
        let encodedPath = comps.percentEncodedPath
        if encodedPath.isEmpty || encodedPath == "/" {
            return []
        }

        let rawSegments = encodedPath.split(separator: "/", omittingEmptySubsequences: false)
        var decoded: [String] = []
        for (index, raw) in rawSegments.enumerated() {
            if index == 0 && raw.isEmpty { continue }
            if index == rawSegments.count - 1 && raw.isEmpty { continue }
            guard let segment = String(raw).removingPercentEncoding else {
                return nil
            }
            if segment.isEmpty || segment == "." || segment == ".."
                || segment.contains("/") || segment.contains("\\") || segment.contains("\0")
            {
                return nil
            }
            decoded.append(segment)
        }
        return decoded
    }

    private enum RangeParseResult {
        case valid(Int, Int)
        case unsatisfiable
        case ignore
    }

    private nonisolated static func parseByteRange(_ header: String, totalLength: Int) -> RangeParseResult {
        let trimmed = header.trimmingCharacters(in: .whitespaces)
        guard trimmed.hasPrefix("bytes=") else { return .ignore }
        guard totalLength > 0 else { return .unsatisfiable }

        let spec = String(trimmed.dropFirst("bytes=".count))
        // Multi-range not needed; handle single range cleanly.
        if spec.contains(",") { return .ignore }
        let parts = spec.split(separator: "-", omittingEmptySubsequences: false)
        guard parts.count == 2 else { return .unsatisfiable }

        let startStr = String(parts[0]).trimmingCharacters(in: .whitespaces)
        let endStr = String(parts[1]).trimmingCharacters(in: .whitespaces)

        if startStr.isEmpty {
            // Suffix range: bytes=-N
            guard let suffixLen = Int(endStr), suffixLen > 0 else { return .unsatisfiable }
            let start = max(0, totalLength - suffixLen)
            return .valid(start, totalLength - 1)
        }

        guard let start = Int(startStr), start >= 0 else { return .unsatisfiable }
        if start >= totalLength { return .unsatisfiable }

        if endStr.isEmpty {
            return .valid(start, totalLength - 1)
        }

        guard let rawEnd = Int(endStr), rawEnd >= start else { return .unsatisfiable }
        return .valid(start, min(rawEnd, totalLength - 1))
    }

    private nonisolated static func mimeType(for ext: String) -> String {
        switch ext {
        case "html", "htm": return "text/html; charset=utf-8"
        case "js", "mjs": return "application/javascript; charset=utf-8"
        case "wasm": return "application/wasm"
        case "json": return "application/json; charset=utf-8"
        case "css": return "text/css; charset=utf-8"
        default: return "application/octet-stream"
        }
    }
}

// MARK: - Strictly Contained Host Filesystem Bridge (9P2000.L `fs.*`)

/// Metadata returned by ``HostFilesystemBridge/stat(parts:)``.
public struct HostFsStat: Sendable, Codable, Equatable {
    public let kind: String
    public let mode: Int
    public let size: Int64
    public let mtimeMs: Double
    public let ino: Int64
}

/// Directory entry returned by ``HostFilesystemBridge/readdir(parts:)``.
public struct HostFsDirEntry: Sendable, Codable, Equatable {
    public let name: String
    public let stat: HostFsStat
}

/// Strictly contained host filesystem backend for 9P2000.L guest shares (`fs.*`).
///
/// Rejects path traversal (`..`, `.`, `/`, `\0`) and any symlink component or leaf
/// resolving outside `shareRoot`.
public final class HostFilesystemBridge: @unchecked Sendable {
    public let shareRoot: URL

    private let lock = NSLock()
    private var nextHandleId = 1
    private var fileHandles: [Int: FileHandle] = [:]

    public init(shareRoot: URL) {
        try? FileManager.default.createDirectory(at: shareRoot, withIntermediateDirectories: true)
        self.shareRoot = shareRoot.standardizedFileURL.resolvingSymlinksInPath()
    }

    deinit {
        closeAll()
    }

    /// Resolve relative `parts` strictly within ``shareRoot``, rejecting traversal and symlink escape.
    public func containedURL(parts: [String]) throws -> URL {
        let rootPath = shareRoot.path
        var current = shareRoot

        for part in parts {
            guard !part.isEmpty,
                  part != ".",
                  part != "..",
                  !part.contains("/"),
                  !part.contains("\0") else {
                throw MicrosandboxError.sandboxFsOps("invalid path component: \(part)")
            }
            current.appendPathComponent(part)

            // Reject any existing symlink component (or target) that escapes shareRoot.
            var st = Darwin.stat()
            if lstat(current.path, &st) == 0 {
                let isSymlink = (st.st_mode & S_IFMT) == S_IFLNK
                let resolved = current.standardizedFileURL.resolvingSymlinksInPath()
                if isSymlink && !Self.isContained(path: resolved.path, inside: rootPath) {
                    throw MicrosandboxError.sandboxFsOps("symlink escapes share root")
                }
                if !Self.isContained(path: resolved.path, inside: rootPath) {
                    throw MicrosandboxError.sandboxFsOps("path escapes share root")
                }
            }
        }

        let parentResolved = current.deletingLastPathComponent().standardizedFileURL.resolvingSymlinksInPath()
        if current.path != rootPath && !Self.isContained(path: parentResolved.path, inside: rootPath) {
            throw MicrosandboxError.sandboxFsOps("parent path escapes share root")
        }

        let finalResolved = current.standardizedFileURL.resolvingSymlinksInPath()
        if !Self.isContained(path: finalResolved.path, inside: rootPath) {
            throw MicrosandboxError.sandboxFsOps("path escapes share root")
        }

        return current
    }

    public func stat(parts: [String]) throws -> HostFsStat {
        let url = try containedURL(parts: parts)
        return try statURL(url)
    }

    public func readdir(parts: [String]) throws -> [HostFsDirEntry] {
        let url = try containedURL(parts: parts)
        let names = try FileManager.default.contentsOfDirectory(atPath: url.path)
        var entries: [HostFsDirEntry] = []
        for name in names.sorted() {
            let child = try containedURL(parts: parts + [name])
            entries.append(HostFsDirEntry(name: name, stat: try statURL(child)))
        }
        return entries
    }

    public func open(
        parts: [String],
        read: Bool,
        write: Bool,
        create: Bool,
        truncate: Bool,
        append: Bool,
        mode: Int? = nil
    ) throws -> Int {
        let url = try containedURL(parts: parts)
        if create && !FileManager.default.fileExists(atPath: url.path) {
            var attrs: [FileAttributeKey: Any]?
            if let mode { attrs = [.posixPermissions: mode] }
            guard FileManager.default.createFile(atPath: url.path, contents: nil, attributes: attrs) else {
                throw MicrosandboxError.sandboxFsOps("failed to create file at \(url.path)")
            }
        }
        // Re-verify containment after creation to prevent symlink races.
        _ = try containedURL(parts: parts)

        let fh: FileHandle
        if write || append {
            fh = try FileHandle(forUpdating: url)
        } else {
            fh = try FileHandle(forReadingFrom: url)
        }
        if truncate {
            try fh.truncate(atOffset: 0)
        }
        if append {
            _ = try fh.seekToEnd()
        }

        lock.lock()
        let handleId = nextHandleId
        nextHandleId += 1
        fileHandles[handleId] = fh
        lock.unlock()
        return handleId
    }

    public func read(handleId: Int, offset: UInt64, length: Int) throws -> Data {
        guard let fh = withLock({ fileHandles[handleId] }) else {
            throw MicrosandboxError.sandboxFsOps("unknown file handle \(handleId)")
        }
        try fh.seek(toOffset: offset)
        return try fh.read(upToCount: max(0, length)) ?? Data()
    }

    public func write(handleId: Int, offset: UInt64, data: Data) throws -> Int {
        guard let fh = withLock({ fileHandles[handleId] }) else {
            throw MicrosandboxError.sandboxFsOps("unknown file handle \(handleId)")
        }
        try fh.seek(toOffset: offset)
        try fh.write(contentsOf: data)
        return data.count
    }

    public func close(handleId: Int) {
        let fh = withLock { fileHandles.removeValue(forKey: handleId) }
        try? fh?.close()
    }

    public func mkdir(parts: [String], mode: Int? = nil) throws {
        let url = try containedURL(parts: parts)
        var attrs: [FileAttributeKey: Any]?
        if let mode { attrs = [.posixPermissions: mode] }
        try FileManager.default.createDirectory(
            at: url,
            withIntermediateDirectories: false,
            attributes: attrs
        )
    }

    public func unlink(parts: [String], isDir: Bool) throws {
        let url = try containedURL(parts: parts)
        if url.path == shareRoot.path {
            throw MicrosandboxError.sandboxFsOps("cannot unlink share root")
        }
        try FileManager.default.removeItem(at: url)
    }

    public func rename(oldParts: [String], newParts: [String]) throws {
        let from = try containedURL(parts: oldParts)
        let to = try containedURL(parts: newParts)
        if FileManager.default.fileExists(atPath: to.path) {
            try FileManager.default.removeItem(at: to)
        }
        try FileManager.default.moveItem(at: from, to: to)
    }

    public func closeAll() {
        let all = withLock {
            let copy = fileHandles
            fileHandles.removeAll()
            return copy
        }
        for (_, fh) in all {
            try? fh.close()
        }
    }

    private func withLock<T>(_ body: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }

    private func statURL(_ url: URL) throws -> HostFsStat {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        let fileType = attrs[.type] as? FileAttributeType
        let kind: String
        if fileType == .typeDirectory {
            kind = "dir"
        } else if fileType == .typeSymbolicLink {
            kind = "symlink"
        } else {
            kind = "file"
        }
        let size = (attrs[.size] as? NSNumber)?.int64Value ?? 0
        let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue ?? (kind == "dir" ? 0o755 : 0o644)
        let typeBits = kind == "dir" ? 0o040000 : (kind == "symlink" ? 0o120000 : 0o100000)
        let mode = typeBits | (perms & 0o7777)
        let mtimeMs = ((attrs[.modificationDate] as? Date)?.timeIntervalSince1970 ?? 0) * 1000
        let ino = (attrs[.systemFileNumber] as? NSNumber)?.int64Value ?? 1
        return HostFsStat(kind: kind, mode: mode, size: size, mtimeMs: mtimeMs, ino: ino)
    }

    private static func isContained(path: String, inside rootPath: String) -> Bool {
        path == rootPath || path.hasPrefix(rootPath + "/")
    }
}

// MARK: - Native Disk Snapshot Persistence (`store.*`)

/// Native disk snapshot persistence outside WebView/OPFS storage (`store.save`, `store.load`, `store.remove`).
public final class DiskSnapshotStore: Sendable {
    public let directory: URL

    public init(directory: URL? = nil) {
        let base: URL
        if let directory {
            base = directory
        } else {
            let appSupport = FileManager.default.urls(
                for: .applicationSupportDirectory,
                in: .userDomainMask
            ).first ?? FileManager.default.temporaryDirectory
            base = appSupport
                .appendingPathComponent("dev.microsandbox", isDirectory: true)
                .appendingPathComponent("snapshots", isDirectory: true)
        }
        try? FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        self.directory = base.standardizedFileURL.resolvingSymlinksInPath()
    }

    public func save(id: String, data: Data) throws {
        let url = try snapshotFileURL(for: id)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try data.write(to: url, options: .atomic)
    }

    public func load(id: String) throws -> Data? {
        let url = try snapshotFileURL(for: id)
        guard FileManager.default.fileExists(atPath: url.path) else {
            return nil
        }
        return try Data(contentsOf: url)
    }

    public func remove(id: String) throws {
        let url = try snapshotFileURL(for: id)
        if FileManager.default.fileExists(atPath: url.path) {
            try FileManager.default.removeItem(at: url)
        }
    }

    public func listIds() throws -> [String] {
        guard FileManager.default.fileExists(atPath: directory.path) else { return [] }
        let files = try FileManager.default.contentsOfDirectory(atPath: directory.path)
        return files
            .filter { $0.hasSuffix(".msbsnap") }
            .map { String($0.dropLast(".msbsnap".count)) }
            .sorted()
    }

    private func snapshotFileURL(for id: String) throws -> URL {
        guard !id.isEmpty,
              id != ".",
              id != "..",
              !id.contains("/"),
              !id.contains("\\"),
              !id.contains("\0") else {
            throw MicrosandboxError.invalidConfig("invalid snapshot id: \"\(id)\"")
        }
        let url = directory.appendingPathComponent("\(id).msbsnap")
        let resolved = url.deletingLastPathComponent().standardizedFileURL.resolvingSymlinksInPath()
        guard resolved.path == directory.path else {
            throw MicrosandboxError.io("snapshot path escapes store directory")
        }
        return url
    }
}

// MARK: - Native Network Bridge (`net.*`)

/// Native `Network.NWConnection` TCP + DNS host bridge (`net.*`).
final class HostNetworkBridge: @unchecked Sendable {
    private let queue = DispatchQueue(label: "dev.microsandbox.net.bridge")
    private var nextConnId = 1
    private var connections: [Int: NWConnection] = [:]
    private var paused: Set<Int> = []
    private let emitEvent: @Sendable (String, Data) -> Void

    init(emitEvent: @escaping @Sendable (String, Data) -> Void) {
        self.emitEvent = emitEvent
    }

    func lookup(host: String) -> [String] {
        var hints = addrinfo(
            ai_flags: 0,
            ai_family: AF_INET,
            ai_socktype: SOCK_STREAM,
            ai_protocol: 0,
            ai_addrlen: 0,
            ai_canonname: nil,
            ai_addr: nil,
            ai_next: nil
        )
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &res) == 0, let first = res else {
            return []
        }
        defer { freeaddrinfo(first) }
        var out: [String] = []
        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let node = cur {
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            if let sa = node.pointee.ai_addr {
                var sin = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
                if inet_ntop(AF_INET, &sin, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                    let bytes = buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
                    out.append(String(decoding: bytes, as: UTF8.self))
                }
            }
            cur = node.pointee.ai_next
        }
        return out
    }

    func connect(host: String, port: UInt16) -> Int {
        var assignedId = 0
        queue.sync {
            let connId = nextConnId
            nextConnId += 1
            assignedId = connId
            let nwPort = NWEndpoint.Port(rawValue: port) ?? .http
            let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)
            connections[connId] = conn
            conn.stateUpdateHandler = { [weak self] state in
                guard let self else { return }
                switch state {
                case .ready:
                    self.startReceiveLoop(connId: connId, conn: conn)
                case let .failed(err):
                    self.connections.removeValue(forKey: connId)
                    self.paused.remove(connId)
                    self.emitNetEvent("net.close", payload: NetClosePayload(connId: connId, error: err.localizedDescription))
                case .cancelled:
                    self.connections.removeValue(forKey: connId)
                    self.paused.remove(connId)
                    self.emitNetEvent("net.close", payload: NetClosePayload(connId: connId, error: nil))
                default:
                    break
                }
            }
            conn.start(queue: queue)
        }
        return assignedId
    }

    func write(connId: Int, data: Data) throws {
        var found: NWConnection?
        queue.sync { found = connections[connId] }
        guard let conn = found else {
            throw MicrosandboxError.io("unknown network connection \(connId)")
        }
        conn.send(content: data, completion: .contentProcessed { [weak self] err in
            guard let self else { return }
            if let err {
                self.emitNetEvent("net.close", payload: NetClosePayload(connId: connId, error: err.localizedDescription))
            } else {
                self.emitNetEvent("net.drain", payload: NetConnPayload(connId: connId))
            }
        })
    }

    func end(connId: Int) {
        destroy(connId: connId)
    }

    func pause(connId: Int) {
        queue.async { [weak self] in
            self?.paused.insert(connId)
        }
    }

    func resume(connId: Int) {
        queue.async { [weak self] in
            guard let self else { return }
            let wasPaused = self.paused.remove(connId) != nil
            if wasPaused, let conn = self.connections[connId] {
                self.startReceiveLoop(connId: connId, conn: conn)
            }
        }
    }

    func destroy(connId: Int) {
        queue.async { [weak self] in
            guard let self else { return }
            self.paused.remove(connId)
            if let conn = self.connections.removeValue(forKey: connId) {
                conn.cancel()
            }
        }
    }

    func closeAll() {
        queue.sync {
            paused.removeAll()
            for (_, conn) in connections {
                conn.cancel()
            }
            connections.removeAll()
        }
    }

    private func startReceiveLoop(connId: Int, conn: NWConnection) {
        guard !paused.contains(connId) else { return }
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, err in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.emitNetEvent(
                    "net.data",
                    payload: NetDataPayload(connId: connId, data: data.base64EncodedString())
                )
            }
            if isComplete {
                self.emitNetEvent("net.end", payload: NetConnPayload(connId: connId))
            } else if let err {
                self.connections.removeValue(forKey: connId)
                self.paused.remove(connId)
                self.emitNetEvent("net.close", payload: NetClosePayload(connId: connId, error: err.localizedDescription))
            } else if !self.paused.contains(connId) {
                self.startReceiveLoop(connId: connId, conn: conn)
            }
        }
    }

    private func emitNetEvent<T: Encodable>(_ event: String, payload: T) {
        guard let data = try? JSONEncoder().encode(payload) else { return }
        emitEvent(event, data)
    }

    private struct NetConnPayload: Encodable {
        let connId: Int
    }

    private struct NetClosePayload: Encodable {
        let connId: Int
        let error: String?
    }

    private struct NetDataPayload: Encodable {
        let connId: Int
        let data: String
    }
}

// MARK: - WKWebViewEngine Configuration

/// Configuration for ``WKWebViewEngine``.
public struct WKWebViewEngineConfiguration: Sendable {
    /// Directory containing bundled `index.html`, `@microsandbox/unkernel` JS/Wasm, `agentd-aarch64`, and optional images.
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

// MARK: - Weak WKScriptMessageHandler Trampoline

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

// MARK: - Internal RPC State Actor

private actor WKBridgeState {
    private var nextRpcId = 1
    private var isReady = false
    private var readyWaiters: [CheckedContinuation<Void, any Error>] = []
    private var pendingRpc: [Int: CheckedContinuation<Data, any Error>] = [:]
    private var activeStreams: [String: AsyncThrowingStream<ExecEvent, any Error>.Continuation] = [:]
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

    func registerStream(
        streamId: String,
        continuation: AsyncThrowingStream<ExecEvent, any Error>.Continuation
    ) {
        activeStreams[streamId] = continuation
    }

    func yieldStreamEvent(streamId: String, event: ExecEvent) {
        guard let cont = activeStreams[streamId] else { return }
        cont.yield(event)
        if case .exited = event {
            cont.finish()
            activeStreams.removeValue(forKey: streamId)
        }
    }

    func failStream(streamId: String, message: String) {
        guard let cont = activeStreams.removeValue(forKey: streamId) else { return }
        cont.finish(throwing: MicrosandboxError.execFailed(message))
    }

    func trackSandbox(id: String, name: String) {
        activeSandboxIds[id] = name
    }

    func untrackSandbox(id: String) {
        activeSandboxIds.removeValue(forKey: id)
    }

    func trackedSandboxes() -> [(id: String, name: String)] {
        activeSandboxIds.map { ($0.key, $0.value) }
    }

    func recordSuspended(name: String, snapshotId: String) {
        suspendedSnapshots[name] = snapshotId
    }

    func failAll(error: any Error) {
        for w in readyWaiters { w.resume(throwing: error) }
        readyWaiters.removeAll()
        for (_, cont) in pendingRpc { cont.resume(throwing: error) }
        pendingRpc.removeAll()
        for (_, cont) in activeStreams { cont.finish(throwing: error) }
        activeStreams.removeAll()
    }
}

// MARK: - Production Headless WKWebViewEngine

/// Production on-device ``SandboxEngine`` hosting `@microsandbox/unkernel` inside
/// a headless `WKWebView` over the `msb.v1` bidirectional JSON-RPC bridge.
public final class WKWebViewEngine: SandboxEngine, @unchecked Sendable {
    public static let bridgeMessageHandlerName = "msbBridge"

    public let configuration: WKWebViewEngineConfiguration
    public let schemeHandler: MsbAssetSchemeHandler
    public let filesystemBridge: HostFilesystemBridge
    public let snapshotStore: DiskSnapshotStore

    private let state = WKBridgeState()
    private let hostWorkQueue = DispatchQueue(label: "dev.microsandbox.host.dispatch", qos: .userInitiated)
    private var networkBridge: HostNetworkBridge!

    @MainActor
    private var webView: WKWebView?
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
        self.networkBridge = HostNetworkBridge { [weak self] event, payloadData in
            self?.sendHostEvent(event: event, paramsData: payloadData)
        }
    }

    deinit {
        networkBridge.closeAll()
        filesystemBridge.closeAll()
    }

    /// Boot the hidden `WKWebView` and load the bundled `@microsandbox/unkernel` runtime page.
    public func start() async throws {
        await ensureWebViewLoaded()
        try await state.waitUntilReady()
    }

    /// Tear down the hidden `WKWebView`, cancel all sockets/file handles, and reject pending RPCs.
    public func shutdown() async {
        networkBridge.closeAll()
        filesystemBridge.closeAll()
        await state.failAll(error: MicrosandboxError.runtime("WKWebViewEngine shut down"))
        await MainActor.run {
            for observer in lifecycleObservers {
                NotificationCenter.default.removeObserver(observer)
            }
            lifecycleObservers.removeAll()
            if let wv = webView {
                wv.configuration.userContentController.removeScriptMessageHandler(
                    forName: Self.bridgeMessageHandlerName
                )
                wv.stopLoading()
                webView = nil
            }
        }
    }

    /// Suspend all active sandboxes into ``snapshotStore`` (invoked automatically on iOS background/memory warning).
    public func suspendAllActiveSandboxes() async {
        let active = await state.trackedSandboxes()
        for entry in active {
            let snapId = "autosuspend-\(entry.name)"
            if (try? await sandboxSuspend(sandboxId: entry.id, snapshotId: snapId)) != nil {
                await state.recordSuspended(name: entry.name, snapshotId: snapId)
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

        let wv = WKWebView(frame: .zero, configuration: config)
        self.webView = wv
        wv.load(URLRequest(url: configuration.entryURL))

        #if canImport(UIKit)
        if configuration.autoSuspendOnBackground {
            let bgObserver = NotificationCenter.default.addObserver(
                forName: UIApplication.didEnterBackgroundNotification,
                object: nil,
                queue: nil
            ) { [weak self] _ in
                guard let self else { return }
                Task { await self.suspendAllActiveSandboxes() }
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
            switch event {
            case "msb.host.ready":
                Task { await state.markReady() }

            case "msb.exec.event":
                guard let streamId = params["streamId"] as? String,
                      let kind = params["kind"] as? String else { return }
                switch kind {
                case "started":
                    let pid = params["pid"] as? Int ?? 0
                    Task { await state.yieldStreamEvent(streamId: streamId, event: .started(pid: pid)) }
                case "stdout":
                    let chunk = (params["dataBase64"] as? String).flatMap { Data(base64Encoded: $0) } ?? Data()
                    Task { await state.yieldStreamEvent(streamId: streamId, event: .stdout(chunk)) }
                case "stderr":
                    let chunk = (params["dataBase64"] as? String).flatMap { Data(base64Encoded: $0) } ?? Data()
                    Task { await state.yieldStreamEvent(streamId: streamId, event: .stderr(chunk)) }
                case "exited":
                    let code = params["code"] as? Int ?? -1
                    Task { await state.yieldStreamEvent(streamId: streamId, event: .exited(code: code)) }
                case "error":
                    let message = params["message"] as? String ?? "exec stream error"
                    Task { await state.failStream(streamId: streamId, message: message) }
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
            case "net.lookup":
                let host = (params["name"] as? String) ?? (params["host"] as? String) ?? ""
                let addresses = networkBridge.lookup(host: host)
                sendHostReply(id: id, resultObject: ["addresses": addresses])

            case "net.connect":
                guard let host = params["host"] as? String,
                      let portNum = params["port"] as? Int,
                      portNum > 0, portNum <= 65535 else {
                    throw MicrosandboxError.invalidConfig("net.connect requires valid host and port")
                }
                let connId = networkBridge.connect(host: host, port: UInt16(portNum))
                sendHostReply(id: id, resultObject: ["connId": connId])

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
                let parts = params["parts"] as? [String] ?? []
                let st = try filesystemBridge.stat(parts: parts)
                let encoded = try JSONEncoder().encode(st)
                sendHostReplyRaw(id: id, resultJSON: String(decoding: encoded, as: UTF8.self))

            case "fs.readdir":
                let parts = params["parts"] as? [String] ?? []
                let entries = try filesystemBridge.readdir(parts: parts)
                let encoded = try JSONEncoder().encode(entries)
                sendHostReplyRaw(id: id, resultJSON: String(decoding: encoded, as: UTF8.self))

            case "fs.open":
                let parts = params["parts"] as? [String] ?? []
                let opts = params["opts"] as? [String: Any] ?? [:]
                let handleId = try filesystemBridge.open(
                    parts: parts,
                    read: opts["read"] as? Bool ?? true,
                    write: opts["write"] as? Bool ?? false,
                    create: opts["create"] as? Bool ?? false,
                    truncate: opts["truncate"] as? Bool ?? false,
                    append: opts["append"] as? Bool ?? false,
                    mode: opts["mode"] as? Int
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
                let parts = params["parts"] as? [String] ?? []
                try filesystemBridge.mkdir(parts: parts, mode: params["mode"] as? Int)
                sendHostReply(id: id, resultObject: [:])

            case "fs.unlink":
                let parts = params["parts"] as? [String] ?? []
                let isDir = params["isDir"] as? Bool ?? false
                try filesystemBridge.unlink(parts: parts, isDir: isDir)
                sendHostReply(id: id, resultObject: [:])

            case "fs.rename":
                let oldParts = (params["oldParts"] as? [String]) ?? (params["from"] as? [String]) ?? []
                let newParts = (params["newParts"] as? [String]) ?? (params["to"] as? [String]) ?? []
                try filesystemBridge.rename(oldParts: oldParts, newParts: newParts)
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

    private func sendHostReply(id: Int, resultObject: Any) {
        guard let data = try? JSONSerialization.data(withJSONObject: resultObject),
              let resultJSON = String(data: data, encoding: .utf8) else { return }
        sendHostReplyRaw(id: id, resultJSON: resultJSON)
    }

    private func sendHostReplyRaw(id: Int, resultJSON: String) {
        let json = "{\"dir\":\"host-reply\",\"id\":\(id),\"result\":\(resultJSON)}"
        deliverToWebView(json: json)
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

    private func sendHostEvent(event: String, paramsData: Data) {
        let paramsJSON = String(decoding: paramsData, as: UTF8.self)
        guard let eventJSON = try? JSONEncoder().encode(event) else { return }
        let eventStr = String(decoding: eventJSON, as: UTF8.self)
        let json = "{\"dir\":\"host-event\",\"event\":\(eventStr),\"params\":\(paramsJSON)}"
        deliverToWebView(json: json)
    }

    private func deliverToWebView(json: String) {
        Task { @MainActor [weak self] in
            _ = try? await self?.webView?.evaluateJavaScript("window.__msbReceive(\(json));")
        }
    }

    private func callRPC<Params: Encodable>(method: String, params: Params) async throws -> Data {
        try await start()
        let id = await state.allocateRpcId()
        let envelope = RPCRequestEnvelope(id: id, method: method, params: params)
        let encoded = try JSONEncoder().encode(envelope)
        let json = String(decoding: encoded, as: UTF8.self)

        return try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Data, any Error>) in
            Task {
                await state.registerPending(id: id, continuation: cont)
                deliverToWebView(json: json)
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

    // MARK: - SandboxEngine Conformance

    public func createSandbox(config: SandboxConfig) async throws -> SandboxCreatedRecord {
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

    public func resumeSandbox(config: SandboxConfig, snapshotId: String) async throws -> SandboxCreatedRecord {
        struct Params: Encodable {
            let config: SandboxConfig
            let snapshotId: String
            let useNativeNet: Bool
        }
        let rec = try await callRPC(
            method: "msb.sandbox.resume",
            params: Params(
                config: config,
                snapshotId: snapshotId,
                useNativeNet: configuration.useNativeNet
            ),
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

    public func sandboxLogs(sandboxId: String, options: LogReadOptions) async throws -> [LogEntry] {
        struct Params: Encodable {
            let sandboxId: String
            let tail: Int?
            let since: Int64?
        }
        struct Reply: Decodable { let entries: [LogEntry] }
        let entries = try await callRPC(
            method: "msb.sandbox.logs",
            params: Params(sandboxId: sandboxId, tail: options.tail, since: options.since),
            as: Reply.self
        ).entries
        if let sources = options.sources, !sources.isEmpty {
            let allowed = Set(sources)
            return entries.filter { allowed.contains($0.source) }
        }
        return entries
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

    public func sandboxSuspend(sandboxId: String, snapshotId: String?) async throws -> SuspendResult {
        struct Params: Encodable {
            let sandboxId: String
            let snapshotId: String?
        }
        let res = try await callRPC(
            method: "msb.sandbox.suspend",
            params: Params(sandboxId: sandboxId, snapshotId: snapshotId),
            as: SuspendResult.self
        )
        await state.untrackSandbox(id: sandboxId)
        return res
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
            await state.registerStream(streamId: streamId, continuation: cont)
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
