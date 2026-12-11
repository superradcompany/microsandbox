import Foundation
import Testing
@testable import Microsandbox

@Suite("Native Bridge: Scheme Handler, Host Filesystem Containment & Disk Snapshot Store")
struct NativeBridgeTests {
    private func makeTempDir(_ prefix: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    @Test("MsbAssetSchemeHandler serves COOP/COEP headers, 206 Range slices, and rejects traversal with 404")
    func assetSchemeHandlerHeadersRangeAndTraversalRejection() throws {
        let root = try makeTempDir("msb-assets")
        let outside = try makeTempDir("msb-outside")
        defer {
            try? FileManager.default.removeItem(at: root)
            try? FileManager.default.removeItem(at: outside)
        }

        let indexBytes = Data("<html><body>unkernel</body></html>".utf8)
        let payloadBytes = Data("0123456789ABCDEF".utf8)
        let secretBytes = Data("TOP_SECRET".utf8)

        try indexBytes.write(to: root.appendingPathComponent("index.html"))
        try payloadBytes.write(to: root.appendingPathComponent("rootfs.erofs"))
        try Data([0x00, 0x61, 0x73, 0x6D]).write(to: root.appendingPathComponent("unkernel.wasm"))
        let secretFile = outside.appendingPathComponent("secret.txt")
        try secretBytes.write(to: secretFile)
        try FileManager.default.createSymbolicLink(
            at: root.appendingPathComponent("escape.txt"),
            withDestinationURL: secretFile
        )

        let handler = MsbAssetSchemeHandler(assetsRoot: root)

        // 1. Default root path serves index.html with strict COOP/COEP/CORP headers.
        let indexResp = handler.resolveRequest(URLRequest(url: URL(string: "msb-app://local/")!))
        #expect(indexResp.statusCode == 200)
        #expect(indexResp.body == indexBytes)
        #expect(indexResp.headers["Cross-Origin-Opener-Policy"] == "same-origin")
        #expect(indexResp.headers["Cross-Origin-Embedder-Policy"] == "require-corp")
        #expect(indexResp.headers["Cross-Origin-Resource-Policy"] == "cross-origin")
        #expect(indexResp.headers["Accept-Ranges"] == "bytes")
        #expect(indexResp.headers["Content-Type"] == "text/html; charset=utf-8")

        // 2. Wasm MIME type check.
        let wasmResp = handler.resolveRequest(URLRequest(url: URL(string: "msb-app://local/unkernel.wasm")!))
        #expect(wasmResp.statusCode == 200)
        #expect(wasmResp.headers["Content-Type"] == "application/wasm")

        // 3. Explicit byte-Range serving -> 206 Partial Content.
        var rangeReq = URLRequest(url: URL(string: "msb-app://local/rootfs.erofs")!)
        rangeReq.setValue("bytes=4-9", forHTTPHeaderField: "Range")
        let rangeResp = handler.resolveRequest(rangeReq)
        #expect(rangeResp.statusCode == 206)
        #expect(rangeResp.headers["Content-Range"] == "bytes 4-9/16")
        #expect(rangeResp.headers["Content-Length"] == "6")
        #expect(String(decoding: rangeResp.body, as: UTF8.self) == "456789")

        // 4. Open-ended Range (`bytes=12-`) & suffix Range (`bytes=-4`).
        var openEndReq = URLRequest(url: URL(string: "msb-app://local/rootfs.erofs")!)
        openEndReq.setValue("bytes=12-", forHTTPHeaderField: "Range")
        let openEndResp = handler.resolveRequest(openEndReq)
        #expect(openEndResp.statusCode == 206)
        #expect(String(decoding: openEndResp.body, as: UTF8.self) == "CDEF")

        var suffixReq = URLRequest(url: URL(string: "msb-app://local/rootfs.erofs")!)
        suffixReq.setValue("bytes=-4", forHTTPHeaderField: "Range")
        let suffixResp = handler.resolveRequest(suffixReq)
        #expect(suffixResp.statusCode == 206)
        #expect(String(decoding: suffixResp.body, as: UTF8.self) == "CDEF")

        // 5. Out-of-bounds Range -> 416.
        var oobReq = URLRequest(url: URL(string: "msb-app://local/rootfs.erofs")!)
        oobReq.setValue("bytes=999-1000", forHTTPHeaderField: "Range")
        let oobResp = handler.resolveRequest(oobReq)
        #expect(oobResp.statusCode == 416)
        #expect(oobResp.headers["Content-Range"] == "bytes */16")

        // 6. Path traversal (`../`, `%2e%2e`, symlink escape) -> 404.
        let traversalURLs = [
            "msb-app://local/../secret.txt",
            "msb-app://local/sub/../../secret.txt",
            "msb-app://local/%2e%2e/secret.txt",
            "msb-app://local/escape.txt",
        ]
        for raw in traversalURLs {
            let resp = handler.resolveRequest(URLRequest(url: URL(string: raw)!))
            #expect(resp.statusCode == 404, "Expected 404 for \(raw)")
            #expect(resp.body.isEmpty)
        }
    }

    @Test("HostFilesystemBridge performs contained 9P operations and blocks .. and symlink escapes")
    func hostFilesystemBridgeOperationsAndContainment() throws {
        let root = try makeTempDir("msb-share")
        let outside = try makeTempDir("msb-outside-share")
        defer {
            try? FileManager.default.removeItem(at: root)
            try? FileManager.default.removeItem(at: outside)
        }

        let outsideSecret = outside.appendingPathComponent("secret.txt")
        try Data("do-not-read".utf8).write(to: outsideSecret)

        let bridge = HostFilesystemBridge(shareRoot: root)

        // Normal contained operations: mkdir, open/write/read/close, stat, readdir, rename, unlink.
        try bridge.mkdir(parts: ["sub"], mode: 0o755)
        let fh = try bridge.open(
            parts: ["sub", "note.txt"],
            read: true,
            write: true,
            create: true,
            truncate: true,
            append: false
        )
        let written = try bridge.write(handleId: fh, offset: 0, data: Data("hello-9p".utf8))
        #expect(written == 8)
        let readBack = try bridge.read(handleId: fh, offset: 0, length: 64)
        #expect(String(decoding: readBack, as: UTF8.self) == "hello-9p")
        bridge.close(handleId: fh)

        let st = try bridge.stat(parts: ["sub", "note.txt"])
        #expect(st.kind == "file")
        #expect(st.size == 8)

        let entries = try bridge.readdir(parts: ["sub"])
        #expect(entries.map(\.name) == ["note.txt"])

        try bridge.rename(oldParts: ["sub", "note.txt"], newParts: ["sub", "renamed.txt"])
        #expect(try bridge.readdir(parts: ["sub"]).map(\.name) == ["renamed.txt"])
        try bridge.unlink(parts: ["sub", "renamed.txt"], isDir: false)
        #expect(try bridge.readdir(parts: ["sub"]).isEmpty)

        // Path traversal rejection (`..`, `.`, `/`, `\0`).
        #expect(throws: MicrosandboxError.self) { try bridge.containedURL(parts: [".."]) }
        #expect(throws: MicrosandboxError.self) { try bridge.containedURL(parts: ["sub", "..", "..", "etc"]) }
        #expect(throws: MicrosandboxError.self) { try bridge.containedURL(parts: ["."]) }
        #expect(throws: MicrosandboxError.self) { try bridge.containedURL(parts: ["a/b"]) }
        #expect(throws: MicrosandboxError.self) { try bridge.containedURL(parts: ["bad\0name"]) }

        // Symlink escape rejection (both leaf symlink and intermediate directory symlink).
        try FileManager.default.createSymbolicLink(
            at: root.appendingPathComponent("evil-file"),
            withDestinationURL: outsideSecret
        )
        try FileManager.default.createSymbolicLink(
            at: root.appendingPathComponent("evil-dir"),
            withDestinationURL: outside
        )

        #expect(throws: MicrosandboxError.self) { try bridge.stat(parts: ["evil-file"]) }
        #expect(throws: MicrosandboxError.self) {
            try bridge.open(
                parts: ["evil-file"],
                read: true,
                write: false,
                create: false,
                truncate: false,
                append: false
            )
        }
        #expect(throws: MicrosandboxError.self) { try bridge.stat(parts: ["evil-dir", "secret.txt"]) }
        #expect(throws: MicrosandboxError.self) {
            try bridge.open(
                parts: ["evil-dir", "new.txt"],
                read: false,
                write: true,
                create: true,
                truncate: true,
                append: false
            )
        }
    }

    @Test("DiskSnapshotStore round-trips binary payloads and rejects traversal IDs")
    func diskSnapshotStoreRoundTripAndValidation() throws {
        let dir = try makeTempDir("msb-snapshots")
        defer { try? FileManager.default.removeItem(at: dir) }

        let store = DiskSnapshotStore(directory: dir)
        let payload = Data((0..<4096).map { UInt8($0 & 0xFF) })

        #expect(try store.load(id: "missing") == nil)
        try store.save(id: "snap-1", data: payload)
        try store.save(id: "snap-2", data: Data("second".utf8))

        #expect(try store.load(id: "snap-1") == payload)
        #expect(try store.listIds() == ["snap-1", "snap-2"])

        try store.remove(id: "snap-1")
        #expect(try store.load(id: "snap-1") == nil)
        #expect(try store.listIds() == ["snap-2"])

        #expect(throws: MicrosandboxError.self) { try store.save(id: "../escape", data: payload) }
        #expect(throws: MicrosandboxError.self) { try store.save(id: "a/b", data: payload) }
        #expect(throws: MicrosandboxError.self) { try store.save(id: "", data: payload) }
    }

    @Test("WKWebViewEngine processes host store.* RPCs and msb.host.ready lifecycle")
    func webViewEngineHostStoreAndReadyDispatch() async throws {
        let assets = try makeTempDir("msb-engine-assets")
        let share = try makeTempDir("msb-engine-share")
        let snaps = try makeTempDir("msb-engine-snaps")
        defer {
            try? FileManager.default.removeItem(at: assets)
            try? FileManager.default.removeItem(at: share)
            try? FileManager.default.removeItem(at: snaps)
        }

        let cfg = WKWebViewEngineConfiguration(
            assetsDirectory: assets,
            shareRootDirectory: share,
            snapshotDirectory: snaps
        )
        #expect(cfg.entryURL.absoluteString == "msb-app://local/index.html")

        let engine = WKWebViewEngine(configuration: cfg)

        // Simulate WebView -> Native `store.save` message over `msbBridge`.
        let payload = Data("vm-state-bytes".utf8)
        let saveMsg: [String: Any] = [
            "dir": "host",
            "id": 1,
            "method": "store.save",
            "params": ["id": "rpc-snap", "data": payload.base64EncodedString()],
        ]
        let saveData = try JSONSerialization.data(withJSONObject: saveMsg)
        engine.handleIncomingMessageData(saveData)

        // Wait briefly for hostWorkQueue to persist atomically.
        var loaded: Data?
        for _ in 0..<20 {
            if let data = try engine.snapshotStore.load(id: "rpc-snap") {
                loaded = data
                break
            }
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        #expect(loaded == payload)

        // Simulate `msb.host.ready` event.
        let readyMsg: [String: Any] = [
            "dir": "sdk-event",
            "event": "msb.host.ready",
            "params": ["protocol": "msb.v1"],
        ]
        engine.handleIncomingMessageData(try JSONSerialization.data(withJSONObject: readyMsg))

        await engine.shutdown()
    }
}
