import Foundation

/// Exit status of a guest command.
public struct ExitStatus: Sendable, Codable, Equatable, Hashable {
    public let code: Int
    public let success: Bool

    public init(code: Int, success: Bool? = nil) {
        self.code = code
        self.success = success ?? (code == 0)
    }
}

/// Collected output of a completed guest command execution.
public struct ExecOutput: Sendable, Equatable {
    public let code: Int
    public let stdoutBytes: Data
    public let stderrBytes: Data

    public var success: Bool { code == 0 }
    public var status: ExitStatus { ExitStatus(code: code, success: success) }

    public init(code: Int, stdoutBytes: Data, stderrBytes: Data) {
        self.code = code
        self.stdoutBytes = stdoutBytes
        self.stderrBytes = stderrBytes
    }

    /// Decode stdout as UTF-8 (lossy on invalid byte sequences).
    public func stdout() -> String {
        String(decoding: stdoutBytes, as: UTF8.self)
    }

    /// Decode stderr as UTF-8 (lossy on invalid byte sequences).
    public func stderr() -> String {
        String(decoding: stderrBytes, as: UTF8.self)
    }
}

/// Streaming execution event emitted by ``ExecHandle``.
public enum ExecEvent: Sendable, Equatable {
    case started(pid: Int)
    case stdout(Data)
    case stderr(Data)
    case exited(code: Int)
}

/// Stdin delivery mode for guest command execution.
public enum ExecStdinMode: String, Sendable, Codable, Hashable {
    case null
    case pipe
    case bytes
}

/// Wire-serializable exec options matching `ExecWireOptions` in `webview-host.ts`.
public struct ExecWireOptions: Sendable, Codable, Equatable {
    public let args: [String]?
    public let cwd: String?
    public let user: String?
    public let env: [String: String]?
    public let timeoutMs: Int?
    public let stdinBase64: String?
    public let tty: Bool?
    public let rows: Int?
    public let cols: Int?
    public let rlimits: [ExecRlimit]?

    public init(
        args: [String]? = nil,
        cwd: String? = nil,
        user: String? = nil,
        env: [String: String]? = nil,
        timeoutMs: Int? = nil,
        stdinBase64: String? = nil,
        tty: Bool? = nil,
        rows: Int? = nil,
        cols: Int? = nil,
        rlimits: [ExecRlimit]? = nil
    ) {
        self.args = args
        self.cwd = cwd
        self.user = user
        self.env = env
        self.timeoutMs = timeoutMs
        self.stdinBase64 = stdinBase64
        self.tty = tty
        self.rows = rows
        self.cols = cols
        self.rlimits = rlimits
    }
}

/// Fluent command execution options builder matching `ExecOptionsBuilder` in `exec.ts`.
public final class ExecOptionsBuilder {
    private var _args: [String] = []
    private var _cwd: String?
    private var _user: String?
    private var _env: [String: String] = [:]
    private var _timeoutMs: Int?
    private var _stdinMode: ExecStdinMode = .null
    private var _stdinBytes: Data?
    private var _tty: Bool?
    private var _rows: Int?
    private var _cols: Int?
    private var _rlimits: [ExecRlimit] = []

    public init() {}

    @discardableResult
    public func arg(_ arg: String) -> Self {
        _args.append(arg)
        return self
    }

    @discardableResult
    public func args(_ args: [String]) -> Self {
        _args.append(contentsOf: args)
        return self
    }

    @discardableResult
    public func cwd(_ cwd: String) -> Self {
        _cwd = cwd
        return self
    }

    @discardableResult
    public func user(_ user: String) -> Self {
        _user = user
        return self
    }

    @discardableResult
    public func env(_ key: String, _ value: String) -> Self {
        _env[key] = value
        return self
    }

    @discardableResult
    public func envs(_ vars: [String: String]) -> Self {
        for (k, v) in vars { _env[k] = v }
        return self
    }

    @discardableResult
    public func timeoutMilliseconds(_ ms: Int) -> Self {
        _timeoutMs = ms
        return self
    }

    @discardableResult
    public func stdinNull() -> Self {
        _stdinMode = .null
        _stdinBytes = nil
        return self
    }

    @discardableResult
    public func stdinPipe() -> Self {
        _stdinMode = .pipe
        _stdinBytes = nil
        return self
    }

    @discardableResult
    public func stdinBytes(_ data: Data) -> Self {
        _stdinMode = .bytes
        _stdinBytes = data
        return self
    }

    @discardableResult
    public func stdinBytes(_ text: String) -> Self {
        _stdinMode = .bytes
        _stdinBytes = Data(text.utf8)
        return self
    }

    @discardableResult
    public func tty(_ enabled: Bool) -> Self {
        _tty = enabled
        return self
    }

    @discardableResult
    public func ttySize(rows: Int, cols: Int) -> Self {
        _rows = max(1, min(65535, rows))
        _cols = max(1, min(65535, cols))
        return self
    }

    @discardableResult
    public func rlimit(_ resource: String, _ limit: Int) -> Self {
        _rlimits.append(ExecRlimit(resource: resource.lowercased(), soft: limit, hard: limit))
        return self
    }

    @discardableResult
    public func rlimitRange(_ resource: String, soft: Int, hard: Int) -> Self {
        _rlimits.append(ExecRlimit(resource: resource.lowercased(), soft: soft, hard: hard))
        return self
    }

    public func build() -> ExecWireOptions {
        ExecWireOptions(
            args: _args.isEmpty ? nil : _args,
            cwd: _cwd,
            user: _user,
            env: _env.isEmpty ? nil : _env,
            timeoutMs: _timeoutMs,
            stdinBase64: _stdinMode == .bytes ? _stdinBytes?.base64EncodedString() : nil,
            tty: _tty,
            rows: _rows,
            cols: _cols,
            rlimits: _rlimits.isEmpty ? nil : _rlimits
        )
    }
}

/// Control channel callbacks supplied by a ``SandboxEngine`` for a live streaming exec session.
public struct ExecStreamControl: Sendable {
    public let streamId: String
    public let writeStdin: @Sendable (Data) async throws -> Void
    public let closeStdin: @Sendable () async throws -> Void
    public let resize: @Sendable (Int, Int) async throws -> Void
    public let signal: @Sendable (Int) async throws -> Void
    public let kill: @Sendable () async throws -> Void

    public init(
        streamId: String,
        writeStdin: @escaping @Sendable (Data) async throws -> Void,
        closeStdin: @escaping @Sendable () async throws -> Void,
        resize: @escaping @Sendable (Int, Int) async throws -> Void,
        signal: @escaping @Sendable (Int) async throws -> Void,
        kill: @escaping @Sendable () async throws -> Void
    ) {
        self.streamId = streamId
        self.writeStdin = writeStdin
        self.closeStdin = closeStdin
        self.resize = resize
        self.signal = signal
        self.kill = kill
    }
}

/// Writable stdin handle returned by ``ExecHandle/takeStdin()``.
public final class ExecSink: Sendable {
    private actor State {
        var closed = false

        func markClosedIfNeeded() -> Bool {
            if closed { return false }
            closed = true
            return true
        }

        func isClosed() -> Bool { closed }
    }

    private let state = State()
    private let writeFn: @Sendable (Data) async throws -> Void
    private let closeFn: @Sendable () async throws -> Void
    private let handleLease: SandboxHandleLease?

    public convenience init(
        write: @escaping @Sendable (Data) async throws -> Void,
        close: @escaping @Sendable () async throws -> Void
    ) {
        self.init(write: write, close: close, handleLease: nil)
    }

    internal init(
        write: @escaping @Sendable (Data) async throws -> Void,
        close: @escaping @Sendable () async throws -> Void,
        handleLease: SandboxHandleLease?
    ) {
        self.writeFn = write
        self.closeFn = close
        self.handleLease = handleLease
    }

    /// Write raw bytes to the process's stdin.
    public func write(_ data: Data) async throws {
        guard !(await state.isClosed()), !data.isEmpty else { return }
        try await writeFn(data)
    }

    /// Write UTF-8 text to the process's stdin.
    public func write(_ text: String) async throws {
        try await write(Data(text.utf8))
    }

    /// Close stdin (sends EOF in pipe mode). Idempotent.
    public func close() async throws {
        guard await state.markClosedIfNeeded() else { return }
        try await closeFn()
    }
}

/// Streaming execution handle returned by ``Sandbox/execStream(_:args:)`` and friends.
public final class ExecHandle: AsyncSequence, Sendable {
    public typealias Element = ExecEvent

    private actor State {
        private var buffer: [ExecEvent] = []
        private var waiters: [CheckedContinuation<ExecEvent?, any Error>] = []
        private var streamClosed = false
        private var streamError: (any Error)?
        private var stdinTaken = false
        private var ended = false
        private var terminalStatus: ExitStatus?

        func push(_ event: ExecEvent) {
            guard !streamClosed else { return }
            if !waiters.isEmpty {
                let waiter = waiters.removeFirst()
                if case let .exited(code) = event {
                    terminalStatus = ExitStatus(code: code, success: code == 0)
                    ended = true
                }
                waiter.resume(returning: event)
            } else {
                buffer.append(event)
            }
        }

        func finish(error: (any Error)? = nil) {
            guard !streamClosed else { return }
            streamClosed = true
            streamError = error
            if error != nil {
                ended = true
            }
            let pending = waiters
            waiters.removeAll()
            for waiter in pending {
                if let error {
                    waiter.resume(throwing: error)
                } else {
                    ended = true
                    waiter.resume(returning: nil)
                }
            }
        }

        func nextEvent() async throws -> ExecEvent? {
            if !buffer.isEmpty {
                let event = buffer.removeFirst()
                if case let .exited(code) = event {
                    terminalStatus = ExitStatus(code: code, success: code == 0)
                    ended = true
                }
                return event
            }
            if streamClosed {
                ended = true
                if let err = streamError {
                    streamError = nil
                    throw err
                }
                return nil
            }
            return try await withCheckedThrowingContinuation { cont in
                waiters.append(cont)
            }
        }

        func takeStdinOnce() -> Bool {
            if stdinTaken { return false }
            stdinTaken = true
            return true
        }

        func isEnded() -> Bool { ended }
        func getTerminalStatus() -> ExitStatus? { terminalStatus }
    }

    /// Stream identifier assigned by the underlying engine.
    public let streamId: String

    private let state: State
    private let control: ExecStreamControl
    private let pumpTask: Task<Void, Never>
    private let handleLease: SandboxHandleLease?

    public convenience init(
        stream: AsyncThrowingStream<ExecEvent, any Error>,
        control: ExecStreamControl
    ) {
        self.init(stream: stream, control: control, handleLease: nil)
    }

    internal init(
        stream: AsyncThrowingStream<ExecEvent, any Error>,
        control: ExecStreamControl,
        handleLease: SandboxHandleLease?
    ) {
        self.streamId = control.streamId
        let state = State()
        self.state = state
        self.control = control
        self.handleLease = handleLease
        self.pumpTask = Task {
            do {
                for try await event in stream {
                    await state.push(event)
                }
                await state.finish(error: nil)
            } catch {
                await state.finish(error: error)
            }
        }
    }

    deinit {
        pumpTask.cancel()
    }

    /// Receive the next ``ExecEvent``, or `nil` once the stream ends.
    public func recv() async throws -> ExecEvent? {
        try await state.nextEvent()
    }

    /// Take exclusive ownership of the stdin writer. Subsequent calls return `nil`.
    public func takeStdin() async -> ExecSink? {
        guard await state.takeStdinOnce() else { return nil }
        let control = self.control
        return ExecSink(
            write: control.writeStdin,
            close: control.closeStdin,
            handleLease: handleLease
        )
    }

    /// Wait for the command to exit and return its ``ExitStatus``.
    public func wait() async throws -> ExitStatus {
        if let status = await state.getTerminalStatus() {
            return status
        }
        while try await recv() != nil {}
        return await state.getTerminalStatus() ?? ExitStatus(code: -1, success: false)
    }

    /// Drain all remaining stdout and stderr events until exit and return ``ExecOutput``.
    public func collect() async throws -> ExecOutput {
        var stdout = Data()
        var stderr = Data()
        while let event = try await recv() {
            switch event {
            case let .stdout(chunk):
                stdout.append(chunk)
            case let .stderr(chunk):
                stderr.append(chunk)
            case .started, .exited:
                break
            }
        }
        let code = await state.getTerminalStatus()?.code ?? -1
        return ExecOutput(code: code, stdoutBytes: stdout, stderrBytes: stderr)
    }

    /// Send a POSIX signal number (e.g., `2` for SIGINT, `15` for SIGTERM, `9` for SIGKILL).
    public func signal(_ signal: Int) async throws {
        guard !(await state.isEnded()) else { return }
        try await control.signal(signal)
    }

    /// Terminate the guest process (`SIGKILL`).
    public func kill() async throws {
        guard !(await state.isEnded()) else { return }
        try await control.kill()
    }

    /// Resize the pseudo-terminal attached to this execution session.
    public func resize(rows: Int, cols: Int) async throws {
        guard !(await state.isEnded()) else { return }
        let safeRows = Swift.max(1, Swift.min(65535, rows))
        let safeCols = Swift.max(1, Swift.min(65535, cols))
        try await control.resize(safeRows, safeCols)
    }

    public struct AsyncIterator: AsyncIteratorProtocol {
        private let handle: ExecHandle

        fileprivate init(handle: ExecHandle) {
            self.handle = handle
        }

        public mutating func next() async throws -> ExecEvent? {
            try await handle.recv()
        }
    }

    public func makeAsyncIterator() -> AsyncIterator {
        AsyncIterator(handle: self)
    }
}
