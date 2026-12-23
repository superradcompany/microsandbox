import Foundation
import Network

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
