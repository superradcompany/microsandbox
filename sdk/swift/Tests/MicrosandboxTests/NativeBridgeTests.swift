import Foundation
import Network
import Testing
@testable import Microsandbox

@Suite("Native Bridge: Scheme Handler, Host Filesystem Containment & Disk Snapshot Store")
struct NativeBridgeTests {
    private func makeTempDir(_ prefix: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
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

    @Test("DiskSnapshotStore refuses unprotected directories and directory links")
    func diskStoreProtection() throws {
        let root = try makeTempDir("store-protection")
        defer { try? FileManager.default.removeItem(at: root) }
        let dir = root.appendingPathComponent("private")
        try DiskSnapshotStore(directory: dir).save(id: "new", data: Data())
        let attrs = try FileManager.default.attributesOfItem(atPath: dir.path)
        #expect(attrs[.posixPermissions] as? Int == 0o700)
        let link = root.appendingPathComponent("link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: dir)
        #expect(throws: (any Error).self) { try DiskSnapshotStore(directory: link).listIds() }
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: dir.path)
        #expect(throws: MicrosandboxError.self) { try DiskSnapshotStore(directory: dir).listIds() }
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

        let attrs = try FileManager.default.attributesOfItem(atPath: dir.appendingPathComponent("snap-1.msbsnap").path)
        #expect(attrs[.posixPermissions] as? Int == 0o600)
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

    @Test("HostFilesystemBridge enforces per-share readonly permissions, non-destructive rename, and strict unlink")
    func hostFilesystemBridgeReadonlyAndShareIsolation() throws {
        let defaultRoot = try makeTempDir("msb-default-share")
        let roRoot = try makeTempDir("msb-ro-share")
        let snapDir = try makeTempDir("msb-snap-symlink")
        let outside = try makeTempDir("msb-snap-outside")
        defer {
            try? FileManager.default.removeItem(at: defaultRoot)
            try? FileManager.default.removeItem(at: roRoot)
            try? FileManager.default.removeItem(at: snapDir)
            try? FileManager.default.removeItem(at: outside)
        }

        try Data("readonly-seed".utf8).write(to: roRoot.appendingPathComponent("seed.txt"))
        let bridge = HostFilesystemBridge(shareRoot: defaultRoot)
        bridge.registerShare(id: "ro", root: roRoot, readonly: true)
        bridge.registerShare(id: "rw", root: defaultRoot, readonly: false)

        // Read succeeds on ro share, while all mutating operations fail with EROFS.
        #expect(try bridge.stat(parts: ["seed.txt"], shareId: "ro").size == 13)
        #expect(throws: POSIXError.self) { try bridge.mkdir(parts: ["sub"], shareId: "ro") }
        #expect(throws: POSIXError.self) { try bridge.unlink(parts: ["seed.txt"], isDir: false, shareId: "ro") }
        #expect(throws: POSIXError.self) { try bridge.rename(oldParts: ["seed.txt"], newParts: ["x.txt"], shareId: "ro") }
        #expect(throws: POSIXError.self) {
            try bridge.open(
                parts: ["new.txt"],
                read: false,
                write: true,
                create: true,
                truncate: false,
                append: false,
                shareId: "ro"
            )
        }
        // Unknown shareId is rejected once shares are registered.
        #expect(throws: POSIXError.self) { try bridge.stat(parts: [], shareId: "unregistered") }

        // Failed rename must not destroy destination data.
        try Data("keep-me".utf8).write(to: defaultRoot.appendingPathComponent("dest.txt"))
        #expect(throws: POSIXError.self) {
            try bridge.rename(oldParts: ["missing-src.txt"], newParts: ["dest.txt"], shareId: "rw")
        }
        #expect(try Data(contentsOf: defaultRoot.appendingPathComponent("dest.txt")) == Data("keep-me".utf8))

        // unlink with isDir=false must not recursively delete a directory.
        try bridge.mkdir(parts: ["keepdir"], shareId: "rw")
        #expect(throws: POSIXError.self) { try bridge.unlink(parts: ["keepdir"], isDir: false, shareId: "rw") }
        try bridge.unlink(parts: ["keepdir"], isDir: true, shareId: "rw")

        // DiskSnapshotStore refuses symlinked snapshot files.
        let secret = outside.appendingPathComponent("secret.bin")
        try Data("secret".utf8).write(to: secret)
        try FileManager.default.createSymbolicLink(
            at: snapDir.appendingPathComponent("evil.msbsnap"),
            withDestinationURL: secret
        )
        let store = DiskSnapshotStore(directory: snapDir)
        #expect(throws: MicrosandboxError.self) { try store.load(id: "evil") }

        // Unregistered non-empty shareId is rejected even when no shares are registered yet.
        let freshRoot = try makeTempDir("msb-bind-root")
        defer { try? FileManager.default.removeItem(at: freshRoot) }
        let freshBridge = HostFilesystemBridge(shareRoot: freshRoot)
        #expect(throws: POSIXError.self) { try freshBridge.stat(parts: [], shareId: "workspace") }

        // registerBindMounts resolves distinct folders with distinct rw/ro permissions and rejects escapes.
        let cfg = Sandbox.builder("bind-test")
            .image("alpine")
            .volume("/workspace") { $0.bind("workspace") }
            .volume("/assets") { $0.bind("assets").readonly() }
            .build()
        try freshBridge.registerBindMounts(for: cfg.volumes)

        let wsHandle = try freshBridge.open(
            parts: ["hello.txt"],
            read: false,
            write: true,
            create: true,
            truncate: true,
            append: false,
            shareId: "workspace"
        )
        _ = try freshBridge.write(handleId: wsHandle, offset: 0, data: Data("ws".utf8))
        freshBridge.close(handleId: wsHandle)

        // File written to "workspace" must not appear in "assets", and "assets" must reject writes.
        #expect(try freshBridge.readdir(parts: [], shareId: "workspace").map(\.name) == ["hello.txt"])
        #expect(try freshBridge.readdir(parts: [], shareId: "assets").isEmpty)
        #expect(throws: POSIXError.self) { try freshBridge.mkdir(parts: ["blocked"], shareId: "assets") }
        #expect(throws: MicrosandboxError.self) {
            try freshBridge.registerBindMount(hostPath: "../outside", readonly: false)
        }
        #expect(throws: MicrosandboxError.self) {
            try freshBridge.registerBindMount(hostPath: "/etc", readonly: true)
        }
        // Conflicting reuse of an existing share in EITHER direction (rw -> ro or ro -> rw) must fail.
        #expect(throws: MicrosandboxError.self) {
            try freshBridge.registerBindMount(hostPath: "workspace", readonly: true)
        }
        #expect(throws: MicrosandboxError.self) {
            try freshBridge.registerBindMount(hostPath: "assets", readonly: false)
        }
    }

    @Test("HostNetworkBridge preserves byte-exact order under heavy pause/resume jitter and supports half-close")
    func hostNetworkBridgePauseResumeStressAndHalfClose() async throws {
        // Deterministic 2 MiB payload to stress multi-chunk TCP flow control + pause/resume.
        let totalSize = 2 * 1024 * 1024
        let expected: Data = {
            var buf = Data(count: totalSize)
            buf.withUnsafeMutableBytes { raw in
                let ptr = raw.bindMemory(to: UInt8.self)
                for i in 0..<totalSize {
                    ptr[i] = UInt8((i &* 31 &+ (i >> 8)) & 0xFF)
                }
            }
            return buf
        }()

        // Start a real loopback TCP server that waits for client half-close ("GET\n" + FIN),
        // then streams the full 2 MiB payload and sends a clean TCP FIN.
        final class ServerHolder: @unchecked Sendable {
            private let lock = NSLock()
            private var conns: [NWConnection] = []
            func retain(_ conn: NWConnection) { lock.withLock { conns.append(conn) } }
            func cancelAll() {
                let all = lock.withLock { () -> [NWConnection] in
                    let c = conns
                    conns.removeAll()
                    return c
                }
                for c in all { c.cancel() }
            }
        }
        let serverHolder = ServerHolder()
        defer { serverHolder.cancelAll() }

        let serverQueue = DispatchQueue(label: "test.msb.tcp.server")
        let listener = try NWListener(using: .tcp, on: .any)
        let portReady = AsyncStream<UInt16> { cont in
            listener.stateUpdateHandler = { state in
                if case .ready = state, let port = listener.port?.rawValue {
                    cont.yield(port)
                    cont.finish()
                }
            }
            listener.newConnectionHandler = { serverConn in
                serverHolder.retain(serverConn)
                serverConn.start(queue: serverQueue)
                @Sendable func readUntilFin(acc: Data) {
                    serverConn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, isComplete, _ in
                        var next = acc
                        if let data { next.append(data) }
                        if isComplete {
                            // Half-close worked! Now stream the entire 2 MiB payload + clean FIN (no premature RST).
                            serverConn.send(content: expected, completion: .contentProcessed { _ in
                                serverConn.send(
                                    content: nil,
                                    contentContext: .finalMessage,
                                    isComplete: true,
                                    completion: .contentProcessed { _ in }
                                )
                            })
                        } else {
                            readUntilFin(acc: next)
                        }
                    }
                }
                readUntilFin(acc: Data())
            }
            listener.start(queue: serverQueue)
        }
        defer { listener.cancel() }

        var listenPort: UInt16 = 0
        for await p in portReady { listenPort = p; break }
        #expect(listenPort > 0)

        final class Collector: @unchecked Sendable {
            private let lock = NSLock()
            private var received = Data()
            private var connected = false
            private var ended = false
            private var drained = 0
            private var chunkCount = 0
            private var bridgeRef: HostNetworkBridge?
            private var doneContinuation: AsyncStream<Void>.Continuation?

            func setBridge(_ bridge: HostNetworkBridge) {
                lock.withLock { bridgeRef = bridge }
            }

            func setDoneContinuation(_ cont: AsyncStream<Void>.Continuation) {
                lock.withLock { doneContinuation = cont }
            }

            func markConnected() { lock.withLock { connected = true } }
            func markDrained() { lock.withLock { drained += 1 } }
            func markEnded() {
                let cont = lock.withLock { () -> AsyncStream<Void>.Continuation? in
                    ended = true
                    let c = doneContinuation
                    doneContinuation = nil
                    return c
                }
                cont?.yield(())
                cont?.finish()
            }
            func markClosed() {
                let cont = lock.withLock { () -> AsyncStream<Void>.Continuation? in
                    let c = doneContinuation
                    doneContinuation = nil
                    return c
                }
                cont?.yield(())
                cont?.finish()
            }
            func appendChunk(_ chunk: Data) -> (Int, HostNetworkBridge?) {
                lock.withLock {
                    received.append(chunk)
                    chunkCount += 1
                    return (chunkCount, bridgeRef)
                }
            }
            func snapshot() -> (connected: Bool, ended: Bool, drained: Int, data: Data) {
                lock.withLock { (connected, ended, drained, received) }
            }
        }
        let collector = Collector()
        let doneStream = AsyncStream<Void> { cont in
            collector.setDoneContinuation(cont)
        }
        let deliveryQueue = DispatchQueue(label: "test.msb.fake.webview")

        let bridge = HostNetworkBridge { event, payloadData, completion in
            // Simulate asynchronous WebKit evaluateJavaScript delivery + aggressive pause/resume cycling!
            deliveryQueue.async {
                let obj = (try? JSONSerialization.jsonObject(with: payloadData) as? [String: Any]) ?? [:]
                let connId = obj["connId"] as? Int ?? 0
                switch event {
                case "net.connected":
                    collector.markConnected()
                    completion(true)
                case "net.drain":
                    collector.markDrained()
                    completion(true)
                case "net.data":
                    if let b64 = obj["data"] as? String, let chunk = Data(base64Encoded: b64) {
                        let (c, b) = collector.appendChunk(chunk)
                        // Trigger rapid overlapping pause + resume BEFORE completion fires!
                        if c % 3 == 0 {
                            b?.pause(connId: connId)
                            deliveryQueue.asyncAfter(deadline: .now() + .milliseconds(1)) {
                                b?.resume(connId: connId)
                            }
                        }
                    }
                    // Simulate slight async completion delay like WKWebView.evaluateJavaScript.
                    deliveryQueue.asyncAfter(deadline: .now() + .microseconds(200)) {
                        completion(true)
                    }
                case "net.end":
                    completion(true)
                    collector.markEnded()
                case "net.close":
                    completion(true)
                    collector.markClosed()
                default:
                    completion(true)
                }
            }
        }
        collector.setBridge(bridge)
        defer { bridge.closeAll() }

        let connId = bridge.prepareConnect(host: "127.0.0.1", port: listenPort)
        bridge.startConnection(connId: connId)
        try bridge.write(connId: connId, data: Data("GET\n".utf8))
        // Half-close write side; server must detect EOF and stream 2 MiB back!
        bridge.end(connId: connId)

        let finishedInTime = await withTaskGroup(of: Bool.self) { group in
            group.addTask {
                for await _ in doneStream { return true }
                return true
            }
            group.addTask {
                try? await Task.sleep(nanoseconds: 15_000_000_000)
                return false
            }
            let first = await group.next() ?? false
            group.cancelAll()
            return first
        }
        #expect(finishedInTime, "HostNetworkBridge stalled during 2 MiB pause/resume download")

        let snap = collector.snapshot()
        #expect(snap.connected)
        #expect(snap.ended)
        #expect(snap.drained >= 1)
        #expect(snap.data.count == expected.count)
        #expect(snap.data == expected, "Received TCP stream had corrupted or out-of-order bytes")
    }
}
