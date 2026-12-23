import Foundation
import WebKit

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
