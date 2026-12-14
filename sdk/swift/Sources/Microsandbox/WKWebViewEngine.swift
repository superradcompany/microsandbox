import Foundation
import MicrosandboxUniFFI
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
              let attrs = try? FileManager.default.attributesOfItem(atPath: resolved.path),
              let fileSizeNum = attrs[.size] as? NSNumber else {
            return errorResponse(statusCode: 404)
        }
        let totalLength = fileSizeNum.intValue

        var headers = Self.isolationHeaders()
        headers["Content-Type"] = Self.mimeType(for: resolved.pathExtension.lowercased())
        headers["Accept-Ranges"] = "bytes"
        headers["Cache-Control"] = "no-cache"

        if let rangeHeader = request.value(forHTTPHeaderField: "Range") {
            switch Self.parseByteRange(rangeHeader, totalLength: totalLength) {
            case let .valid(start, end):
                let length = end - start + 1
                guard let fh = try? FileHandle(forReadingFrom: resolved) else {
                    return errorResponse(statusCode: 404)
                }
                defer { try? fh.close() }
                do {
                    try fh.seek(toOffset: UInt64(start))
                    let slice = try fh.read(upToCount: length) ?? Data()
                    headers["Content-Range"] = "bytes \(start)-\(end)/\(totalLength)"
                    headers["Content-Length"] = String(slice.count)
                    return AssetResponse(statusCode: 206, headers: headers, body: slice)
                } catch {
                    return errorResponse(statusCode: 500)
                }
            case .unsatisfiable:
                headers["Content-Range"] = "bytes */\(totalLength)"
                headers["Content-Length"] = "0"
                return AssetResponse(statusCode: 416, headers: headers, body: Data())
            case .ignore:
                break
            }
        }

        guard let data = try? Data(contentsOf: resolved, options: .mappedIfSafe) else {
            return errorResponse(statusCode: 404)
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

    private struct ShareConfig {
        let root: URL
        let readonly: Bool
    }

    private struct OpenHandleRecord {
        let handle: FileHandle
        let readonly: Bool
    }

    private let lock = NSLock()
    private var nextHandleId = 1
    private var fileHandles: [Int: OpenHandleRecord] = [:]
    private var shares: [String: ShareConfig] = [:]

    public init(shareRoot: URL) {
        try? FileManager.default.createDirectory(at: shareRoot, withIntermediateDirectories: true)
        self.shareRoot = shareRoot.standardizedFileURL.resolvingSymlinksInPath()
    }

    deinit {
        closeAll()
    }

    /// Register a named host share root with explicit read-only enforcement.
    public func registerShare(id: String, root: URL, readonly: Bool = false) {
        try? FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let resolved = root.standardizedFileURL.resolvingSymlinksInPath()
        withLock {
            shares[id] = ShareConfig(root: resolved, readonly: readonly)
        }
    }

    private func resolveShare(_ shareId: String?) throws -> ShareConfig {
        try withLock {
            if let shareId, !shareId.isEmpty {
                if let cfg = shares[shareId] {
                    return cfg
                }
                if !shares.isEmpty {
                    throw POSIXError(.EACCES)
                }
            }
            return ShareConfig(root: shareRoot, readonly: false)
        }
    }

    /// Resolve relative `parts` strictly within ``shareRoot``, rejecting traversal and symlink escape.
    public func containedURL(parts: [String]) throws -> URL {
        try containedURL(parts: parts, inside: shareRoot)
    }

    private func containedURL(parts: [String], inside root: URL) throws -> URL {
        let rootPath = root.path
        var current = root

        for part in parts {
            guard !part.isEmpty,
                  part != ".",
                  part != "..",
                  !part.contains("/"),
                  !part.contains("\0") else {
                throw MicrosandboxError.sandboxFsOps("invalid path component: \(part)")
            }
            current.appendPathComponent(part)

            // Reject any existing symlink component (or target) that escapes root.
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

    public func stat(parts: [String], shareId: String? = nil) throws -> HostFsStat {
        let share = try resolveShare(shareId)
        let url = try containedURL(parts: parts, inside: share.root)
        return try statURL(url)
    }

    public func readdir(parts: [String], shareId: String? = nil) throws -> [HostFsDirEntry] {
        let share = try resolveShare(shareId)
        let url = try containedURL(parts: parts, inside: share.root)
        let names = try FileManager.default.contentsOfDirectory(atPath: url.path)
        var entries: [HostFsDirEntry] = []
        for name in names.sorted() {
            let child = try containedURL(parts: parts + [name], inside: share.root)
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
        mode: Int? = nil,
        shareId: String? = nil
    ) throws -> Int {
        let share = try resolveShare(shareId)
        let wantsMutation = write || create || truncate || append
        if share.readonly && wantsMutation {
            throw POSIXError(.EROFS)
        }
        let url = try containedURL(parts: parts, inside: share.root)

        var oflags: Int32 = O_NOFOLLOW | O_CLOEXEC
        if write || append {
            oflags |= read ? O_RDWR : O_WRONLY
        } else {
            oflags |= O_RDONLY
        }
        if create { oflags |= O_CREAT }
        if truncate && (write || append) { oflags |= O_TRUNC }
        if append { oflags |= O_APPEND }

        let perm: mode_t = mode_t((mode ?? 0o644) & 0o777)
        let fd = url.path.withCString { cPath in
            Darwin.open(cPath, oflags, perm)
        }
        guard fd >= 0 else {
            let errCode = POSIXErrorCode(rawValue: errno) ?? .EIO
            throw POSIXError(errCode)
        }

        // Verify the opened descriptor is not a directory if writing.
        var st = Darwin.stat()
        if fstat(fd, &st) == 0 && (st.st_mode & S_IFMT) == S_IFDIR && (write || append) {
            Darwin.close(fd)
            throw POSIXError(.EISDIR)
        }

        let fh = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        lock.lock()
        let handleId = nextHandleId
        nextHandleId += 1
        fileHandles[handleId] = OpenHandleRecord(handle: fh, readonly: share.readonly || !(write || append))
        lock.unlock()
        return handleId
    }

    public func read(handleId: Int, offset: UInt64, length: Int) throws -> Data {
        guard let rec = withLock({ fileHandles[handleId] }) else {
            throw MicrosandboxError.sandboxFsOps("unknown file handle \(handleId)")
        }
        try rec.handle.seek(toOffset: offset)
        return try rec.handle.read(upToCount: max(0, length)) ?? Data()
    }

    public func write(handleId: Int, offset: UInt64, data: Data) throws -> Int {
        guard let rec = withLock({ fileHandles[handleId] }) else {
            throw MicrosandboxError.sandboxFsOps("unknown file handle \(handleId)")
        }
        if rec.readonly {
            throw POSIXError(.EROFS)
        }
        try rec.handle.seek(toOffset: offset)
        try rec.handle.write(contentsOf: data)
        return data.count
    }

    public func close(handleId: Int) {
        let rec = withLock { fileHandles.removeValue(forKey: handleId) }
        try? rec?.handle.close()
    }

    public func mkdir(parts: [String], mode: Int? = nil, shareId: String? = nil) throws {
        let share = try resolveShare(shareId)
        if share.readonly {
            throw POSIXError(.EROFS)
        }
        let url = try containedURL(parts: parts, inside: share.root)
        let perm = mode_t((mode ?? 0o755) & 0o777)
        let rc = url.path.withCString { Darwin.mkdir($0, perm) }
        if rc != 0 {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
    }

    public func unlink(parts: [String], isDir: Bool, shareId: String? = nil) throws {
        let share = try resolveShare(shareId)
        if share.readonly {
            throw POSIXError(.EROFS)
        }
        let url = try containedURL(parts: parts, inside: share.root)
        if url.path == share.root.path {
            throw MicrosandboxError.sandboxFsOps("cannot unlink share root")
        }
        let rc: Int32 = url.path.withCString { cPath in
            isDir ? Darwin.rmdir(cPath) : Darwin.unlink(cPath)
        }
        if rc != 0 {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
    }

    public func rename(oldParts: [String], newParts: [String], shareId: String? = nil) throws {
        let share = try resolveShare(shareId)
        if share.readonly {
            throw POSIXError(.EROFS)
        }
        let from = try containedURL(parts: oldParts, inside: share.root)
        let to = try containedURL(parts: newParts, inside: share.root)
        if from.path == share.root.path || to.path == share.root.path {
            throw MicrosandboxError.sandboxFsOps("cannot rename share root")
        }
        let rc = from.path.withCString { cFrom in
            to.path.withCString { cTo in
                Darwin.rename(cFrom, cTo)
            }
        }
        if rc != 0 {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
    }

    public func closeAll() {
        let all = withLock {
            let copy = fileHandles
            fileHandles.removeAll()
            return copy
        }
        for (_, rec) in all {
            try? rec.handle.close()
        }
    }

    private func withLock<T>(_ body: () throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body()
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
        try rejectIfSymlink(url)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try data.write(to: url, options: .atomic)
    }

    public func load(id: String) throws -> Data? {
        let url = try snapshotFileURL(for: id)
        try rejectIfSymlink(url)
        guard FileManager.default.fileExists(atPath: url.path) else {
            return nil
        }
        let fd = url.path.withCString { Darwin.open($0, O_RDONLY | O_NOFOLLOW | O_CLOEXEC) }
        guard fd >= 0 else {
            if errno == ENOENT { return nil }
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        let fh = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        return try fh.readToEnd() ?? Data()
    }

    public func remove(id: String) throws {
        let url = try snapshotFileURL(for: id)
        try rejectIfSymlink(url)
        if FileManager.default.fileExists(atPath: url.path) {
            try FileManager.default.removeItem(at: url)
        }
    }

    private func rejectIfSymlink(_ url: URL) throws {
        var st = Darwin.stat()
        if lstat(url.path, &st) == 0 && (st.st_mode & S_IFMT) == S_IFLNK {
            throw MicrosandboxError.io("refusing to follow symlink snapshot file")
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

/// Native non-blocking POSIX TCP + DNS host bridge (`net.*`).
///
/// Uses non-blocking Darwin sockets driven by `DispatchSourceRead` /
/// `DispatchSourceWrite` on a single serial queue so:
/// - At most one `net.data` chunk is in flight to WebKit per connection across
///   arbitrary `pause`/`resume` interleavings.
/// - `net.end` performs a true TCP write half-close (`shutdown(fd, SHUT_WR)`)
///   without disturbing the read half (avoiding `NWConnection.finalMessage`
///   mid-stream `ENETDOWN` aborts).
/// - `net.connected` and `net.drain` reflect real kernel connect/send completion.
final class HostNetworkBridge: @unchecked Sendable {
    private final class ConnectionState: @unchecked Sendable {
        let connId: Int
        let host: String
        let port: UInt16
        var fd: Int32 = -1
        var readSource: DispatchSourceRead?
        var writeSource: DispatchSourceWrite?
        var readSuspended = true
        var writeSuspended = true
        var connecting = false
        var ready = false
        var paused = false
        var deliveryInFlight = false
        var remoteEnded = false
        var localWriteEnded = false
        var closed = false
        var writeQueue: [(data: Data, offset: Int)] = []
        var connectTimeout: DispatchWorkItem?

        init(connId: Int, host: String, port: UInt16) {
            self.connId = connId
            self.host = host
            self.port = port
        }
    }

    private let queue = DispatchQueue(label: "dev.microsandbox.net.bridge")
    private let resolveQueue = DispatchQueue(label: "dev.microsandbox.net.resolve", qos: .userInitiated, attributes: .concurrent)
    private let connectTimeoutSeconds: TimeInterval = 15.0
    private var nextConnId = 1
    private var states: [Int: ConnectionState] = [:]
    private let emitEvent: @Sendable (String, Data, @escaping @Sendable (Bool) -> Void) -> Void

    init(emitEvent: @escaping @Sendable (String, Data, @escaping @Sendable (Bool) -> Void) -> Void) {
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

    /// Allocate a connection ID without starting I/O yet.
    /// Call ``startConnection(connId:)`` only after the `net.connect` reply is enqueued.
    func prepareConnect(host: String, port: UInt16) -> Int {
        queue.sync {
            let connId = nextConnId
            nextConnId += 1
            states[connId] = ConnectionState(connId: connId, host: host, port: port)
            return connId
        }
    }

    /// Start non-blocking DNS resolution + TCP connect after `net.connect` reply delivery is queued.
    func startConnection(connId: Int) {
        queue.async { [weak self] in
            guard let self, let st = self.states[connId], !st.closed else { return }
            let host = st.host
            let port = st.port

            let timeoutWork = DispatchWorkItem { [weak self] in
                guard let self, let cur = self.states[connId], cur === st, !cur.closed else { return }
                self.closeConnectionLocked(st: cur, error: "connection timed out")
            }
            st.connectTimeout = timeoutWork
            self.queue.asyncAfter(deadline: .now() + self.connectTimeoutSeconds, execute: timeoutWork)

            self.resolveQueue.async { [weak self] in
                guard let self else { return }
                let resolved = Self.resolveEndpoint(host: host, port: port)
                self.queue.async {
                    guard let cur = self.states[connId], cur === st, !cur.closed else { return }
                    switch resolved {
                    case .failure(let err):
                        self.closeConnectionLocked(st: cur, error: err.message)
                    case .success(let addr):
                        self.openSocketLocked(st: cur, addr: addr)
                    }
                }
            }
        }
    }

    func write(connId: Int, data: Data) throws {
        var exists = false
        queue.sync {
            if let st = states[connId], !st.closed {
                exists = true
                if data.isEmpty {
                    emitNetEvent("net.drain", payload: NetConnPayload(connId: connId))
                } else {
                    st.writeQueue.append((data: data, offset: 0))
                    if st.ready {
                        self.flushWritesLocked(st: st)
                    }
                }
            }
        }
        if !exists {
            throw MicrosandboxError.io("unknown network connection \(connId)")
        }
    }

    /// True TCP write half-close (`shutdown(fd, SHUT_WR)`) once queued writes flush.
    func end(connId: Int) {
        queue.async { [weak self] in
            guard let self, let st = self.states[connId], !st.closed else { return }
            st.localWriteEnded = true
            if st.ready && st.writeQueue.isEmpty && st.fd >= 0 {
                _ = Darwin.shutdown(st.fd, SHUT_WR)
            }
        }
    }

    func pause(connId: Int) {
        queue.async { [weak self] in
            guard let self, let st = self.states[connId], !st.closed else { return }
            st.paused = true
            self.updateReadSourceLocked(st: st)
        }
    }

    func resume(connId: Int) {
        queue.async { [weak self] in
            guard let self, let st = self.states[connId], !st.closed else { return }
            st.paused = false
            self.updateReadSourceLocked(st: st)
        }
    }

    func destroy(connId: Int) {
        queue.async { [weak self] in
            guard let self, let st = self.states.removeValue(forKey: connId) else { return }
            self.teardownStateLocked(st: st)
        }
    }

    func closeAll() {
        queue.sync {
            let all = Array(states.values)
            states.removeAll()
            for st in all {
                teardownStateLocked(st: st)
            }
        }
    }

    // MARK: - Internal POSIX Socket Mechanics (must run on `queue`)

    private struct ResolvedSockAddr {
        let family: Int32
        let socktype: Int32
        let proto: Int32
        let storage: Data
    }

    private struct ResolveError: Error {
        let message: String
    }

    private static func resolveEndpoint(host: String, port: UInt16) -> Result<ResolvedSockAddr, ResolveError> {
        var hints = addrinfo(
            ai_flags: 0,
            ai_family: AF_UNSPEC,
            ai_socktype: SOCK_STREAM,
            ai_protocol: IPPROTO_TCP,
            ai_addrlen: 0,
            ai_canonname: nil,
            ai_addr: nil,
            ai_next: nil
        )
        var res: UnsafeMutablePointer<addrinfo>?
        let portStr = String(port)
        let rc = getaddrinfo(host, portStr, &hints, &res)
        guard rc == 0, let first = res else {
            let msg = String(cString: gai_strerror(rc))
            return .failure(ResolveError(message: "DNS resolution failed for \(host): \(msg)"))
        }
        defer { freeaddrinfo(first) }
        guard let sa = first.pointee.ai_addr, first.pointee.ai_addrlen > 0 else {
            return .failure(ResolveError(message: "no address returned for \(host)"))
        }
        let storage = Data(bytes: sa, count: Int(first.pointee.ai_addrlen))
        return .success(
            ResolvedSockAddr(
                family: first.pointee.ai_family,
                socktype: first.pointee.ai_socktype,
                proto: first.pointee.ai_protocol,
                storage: storage
            )
        )
    }

    private func openSocketLocked(st: ConnectionState, addr: ResolvedSockAddr) {
        let fd = Darwin.socket(addr.family, addr.socktype, addr.proto)
        guard fd >= 0 else {
            closeConnectionLocked(st: st, error: Self.errnoString(errno))
            return
        }

        // Non-blocking + close-on-exec + disable SIGPIPE + TCP_NODELAY.
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        var one: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        _ = setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, socklen_t(MemoryLayout<Int32>.size))

        st.fd = fd

        let readSource = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        readSource.setEventHandler { [weak self, weak st] in
            guard let self, let st, !st.closed else { return }
            self.handleReadableLocked(st: st)
        }
        st.readSource = readSource
        st.readSuspended = true

        let writeSource = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: queue)
        writeSource.setEventHandler { [weak self, weak st] in
            guard let self, let st, !st.closed else { return }
            self.handleWritableLocked(st: st)
        }
        st.writeSource = writeSource
        st.writeSuspended = true

        let connectRc: Int32 = addr.storage.withUnsafeBytes { raw in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: sockaddr.self) else { return -1 }
            return Darwin.connect(fd, base, socklen_t(addr.storage.count))
        }

        if connectRc == 0 {
            markConnectedLocked(st: st)
        } else if errno == EINPROGRESS {
            st.connecting = true
            resumeWriteSourceLocked(st: st)
        } else {
            closeConnectionLocked(st: st, error: Self.errnoString(errno))
        }
    }

    private func markConnectedLocked(st: ConnectionState) {
        guard !st.closed, !st.ready else { return }
        st.connecting = false
        st.ready = true
        st.connectTimeout?.cancel()
        st.connectTimeout = nil
        emitNetEvent("net.connected", payload: NetConnPayload(connId: st.connId))
        flushWritesLocked(st: st)
        updateReadSourceLocked(st: st)
    }

    private func handleWritableLocked(st: ConnectionState) {
        guard !st.closed, st.fd >= 0 else { return }
        if st.connecting {
            var soErr: Int32 = 0
            var len = socklen_t(MemoryLayout<Int32>.size)
            if getsockopt(st.fd, SOL_SOCKET, SO_ERROR, &soErr, &len) != 0 {
                closeConnectionLocked(st: st, error: Self.errnoString(errno))
                return
            }
            if soErr != 0 {
                closeConnectionLocked(st: st, error: Self.errnoString(soErr))
                return
            }
            suspendWriteSourceLocked(st: st)
            markConnectedLocked(st: st)
            return
        }
        flushWritesLocked(st: st)
    }

    private func flushWritesLocked(st: ConnectionState) {
        guard !st.closed, st.ready, st.fd >= 0 else { return }

        while !st.writeQueue.isEmpty {
            let item = st.writeQueue[0]
            let remaining = item.data.count - item.offset
            let written: Int = item.data.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return 0 }
                return Darwin.send(st.fd, base.advanced(by: item.offset), remaining, 0)
            }
            if written > 0 {
                let nextOffset = item.offset + written
                if nextOffset >= item.data.count {
                    st.writeQueue.removeFirst()
                    emitNetEvent("net.drain", payload: NetConnPayload(connId: st.connId))
                } else {
                    st.writeQueue[0] = (data: item.data, offset: nextOffset)
                    resumeWriteSourceLocked(st: st)
                    return
                }
            } else if written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                resumeWriteSourceLocked(st: st)
                return
            } else if written < 0 && errno == EINTR {
                continue
            } else {
                closeConnectionLocked(st: st, error: Self.errnoString(errno))
                return
            }
        }

        suspendWriteSourceLocked(st: st)
        if st.localWriteEnded {
            _ = Darwin.shutdown(st.fd, SHUT_WR)
        }
    }

    private func handleReadableLocked(st: ConnectionState) {
        guard !st.closed, st.ready, !st.paused, !st.deliveryInFlight, !st.remoteEnded, st.fd >= 0 else {
            updateReadSourceLocked(st: st)
            return
        }

        var buffer = [UInt8](repeating: 0, count: 65536)
        let n = Darwin.recv(st.fd, &buffer, buffer.count, 0)
        if n > 0 {
            st.deliveryInFlight = true
            updateReadSourceLocked(st: st)
            let chunk = Data(buffer[0..<n])
            let connId = st.connId
            emitNetEvent(
                "net.data",
                payload: NetDataPayload(connId: connId, data: chunk.base64EncodedString())
            ) { [weak self, weak st] delivered in
                guard let self, let target = st else { return }
                self.queue.async {
                    guard self.states[connId] === target, !target.closed else { return }
                    target.deliveryInFlight = false
                    if !delivered {
                        self.closeConnectionLocked(st: target, error: "WebKit failed to deliver TCP data")
                        return
                    }
                    self.updateReadSourceLocked(st: target)
                }
            }
        } else if n == 0 {
            st.remoteEnded = true
            updateReadSourceLocked(st: st)
            emitNetEvent("net.end", payload: NetConnPayload(connId: st.connId))
        } else if errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR {
            return
        } else {
            closeConnectionLocked(st: st, error: Self.errnoString(errno))
        }
    }

    private func updateReadSourceLocked(st: ConnectionState) {
        guard let rs = st.readSource, !st.closed else { return }
        let shouldRead = st.ready && !st.paused && !st.deliveryInFlight && !st.remoteEnded
        if shouldRead && st.readSuspended {
            st.readSuspended = false
            rs.resume()
        } else if !shouldRead && !st.readSuspended {
            st.readSuspended = true
            rs.suspend()
        }
    }

    private func resumeWriteSourceLocked(st: ConnectionState) {
        guard let ws = st.writeSource, !st.closed, st.writeSuspended else { return }
        st.writeSuspended = false
        ws.resume()
    }

    private func suspendWriteSourceLocked(st: ConnectionState) {
        guard let ws = st.writeSource, !st.closed, !st.writeSuspended else { return }
        st.writeSuspended = true
        ws.suspend()
    }

    private func closeConnectionLocked(st: ConnectionState, error: String?) {
        guard !st.closed else { return }
        let connId = st.connId
        states.removeValue(forKey: connId)
        teardownStateLocked(st: st)
        emitNetEvent("net.close", payload: NetClosePayload(connId: connId, error: error))
    }

    private func teardownStateLocked(st: ConnectionState) {
        guard !st.closed else { return }
        st.closed = true
        st.connectTimeout?.cancel()
        st.connectTimeout = nil
        st.writeQueue.removeAll()

        let fdToClose = st.fd
        st.fd = -1

        // DispatchSource must be resumed before cancellation if currently suspended.
        let group = DispatchGroup()
        if let rs = st.readSource {
            st.readSource = nil
            group.enter()
            rs.setCancelHandler { group.leave() }
            if st.readSuspended {
                st.readSuspended = false
                rs.resume()
            }
            rs.cancel()
        }
        if let ws = st.writeSource {
            st.writeSource = nil
            group.enter()
            ws.setCancelHandler { group.leave() }
            if st.writeSuspended {
                st.writeSuspended = false
                ws.resume()
            }
            ws.cancel()
        }
        if fdToClose >= 0 {
            group.notify(queue: queue) {
                Darwin.close(fdToClose)
            }
        }
    }

    private static func errnoString(_ code: Int32) -> String {
        String(cString: strerror(code))
    }

    private func emitNetEvent<T: Encodable>(
        _ event: String,
        payload: T,
        completion: (@Sendable (Bool) -> Void)? = nil
    ) {
        guard let data = try? JSONEncoder().encode(payload) else {
            completion?(false)
            return
        }
        emitEvent(event, data, completion ?? { _ in })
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

    func recordSuspended(name: String, snapshotId: String) {
        suspendedSnapshots[name] = snapshotId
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
        case "msb.sandbox.create", "msb.sandbox.start", "msb.sandbox.resume", "msb.sandbox.fork", "msb.snapshot.restore":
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
        case "msb.sandbox.suspend", "msb.sandbox.stop", "msb.sandbox.destroy", "msb.sandbox.remove":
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
        if config.runtime == .vm {
            throw MicrosandboxError.unsupportedOperation(
                "runtime(.vm) requires desktop NativeRuntimeEngine.local(); WKWebViewEngine runs .wasm"
            )
        }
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
