import Foundation

/// Guest filesystem entry kind.
public enum FsEntryKind: String, Sendable, Codable, Hashable {
    case file
    case directory
    case symlink
    case other

    public init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(String.self)
        switch raw {
        case "file": self = .file
        case "dir", "directory": self = .directory
        case "symlink": self = .symlink
        default: self = .other
        }
    }
}

/// Directory listing entry returned by ``SandboxFsOps/list(_:)``.
public struct FsEntry: Sendable, Codable, Equatable {
    public let path: String
    public let kind: FsEntryKind
    public let size: Int64
    public let mode: Int
    public let modified: Date?

    public init(path: String, kind: FsEntryKind, size: Int64, mode: Int, modified: Date? = nil) {
        self.path = path
        self.kind = kind
        self.size = size
        self.mode = mode
        self.modified = modified
    }
}

/// File or directory metadata returned by ``SandboxFsOps/stat(_:)``.
public struct FsMetadata: Sendable, Codable, Equatable {
    public let kind: FsEntryKind
    public let size: Int64
    public let mode: Int
    public let readonly: Bool
    public let modified: Date?
    public let created: Date?

    public init(
        kind: FsEntryKind,
        size: Int64,
        mode: Int,
        readonly: Bool = false,
        modified: Date? = nil,
        created: Date? = nil
    ) {
        self.kind = kind
        self.size = size
        self.mode = mode
        self.readonly = readonly
        self.modified = modified
        self.created = created
    }
}

/// Guest filesystem operations returned by ``Sandbox/fs()``.
public final class SandboxFsOps: Sendable {
    private let sandboxId: String
    private let engine: any SandboxEngine
    private let handleLease: SandboxHandleLease?

    public convenience init(sandboxId: String, engine: any SandboxEngine) {
        self.init(sandboxId: sandboxId, engine: engine, handleLease: nil)
    }

    internal init(
        sandboxId: String,
        engine: any SandboxEngine,
        handleLease: SandboxHandleLease?
    ) {
        self.sandboxId = sandboxId
        self.engine = engine
        self.handleLease = handleLease
    }

    public func read(_ path: String) async throws -> Data {
        try await engine.fsRead(sandboxId: sandboxId, path: path)
    }

    public func readToString(_ path: String) async throws -> String {
        let data = try await read(path)
        return String(decoding: data, as: UTF8.self)
    }

    public func write(_ path: String, data: Data) async throws {
        try await engine.fsWrite(sandboxId: sandboxId, path: path, data: data)
    }

    public func write(_ path: String, text: String) async throws {
        try await write(path, data: Data(text.utf8))
    }

    public func list(_ path: String) async throws -> [FsEntry] {
        try await engine.fsList(sandboxId: sandboxId, path: path)
    }

    public func mkdir(_ path: String) async throws {
        try await engine.fsMkdir(sandboxId: sandboxId, path: path)
    }

    public func removeDir(_ path: String) async throws {
        try await engine.fsRemoveDir(sandboxId: sandboxId, path: path)
    }

    public func remove(_ path: String) async throws {
        try await engine.fsRemove(sandboxId: sandboxId, path: path)
    }

    public func copy(from: String, to: String) async throws {
        try await engine.fsCopy(sandboxId: sandboxId, from: from, to: to)
    }

    public func rename(from: String, to: String) async throws {
        try await engine.fsRename(sandboxId: sandboxId, from: from, to: to)
    }

    public func stat(_ path: String) async throws -> FsMetadata {
        try await engine.fsStat(sandboxId: sandboxId, path: path)
    }

    public func exists(_ path: String) async throws -> Bool {
        try await engine.fsExists(sandboxId: sandboxId, path: path)
    }

    /// Copy a local host file or directory into the sandbox at `guestPath`.
    public func copyFromHost(hostPath: URL, guestPath: String) async throws {
        let resolved = Self.resolveHostURL(hostPath)
        try await copyFromResolvedHost(hostURL: resolved, guestPath: guestPath)
    }

    private func copyFromResolvedHost(hostURL: URL, guestPath: String) async throws {
        let mode = try Self.lstatMode(at: hostURL.path)
        let fileType = mode & S_IFMT
        if fileType == S_IFLNK {
            throw MicrosandboxError.io("refusing to follow symlink at host path: \(hostURL.path)")
        }

        if fileType == S_IFDIR {
            try await mkdir(guestPath)
            let children: [String]
            do {
                children = try FileManager.default.contentsOfDirectory(atPath: hostURL.path)
            } catch {
                throw MicrosandboxError.io("failed to list host directory \(hostURL.path): \(error.localizedDescription)")
            }
            for child in children.sorted() {
                let childHost = hostURL.appendingPathComponent(child)
                let childGuest = Self.joinGuestPath(guestPath, child)
                try await copyFromResolvedHost(hostURL: childHost, guestPath: childGuest)
            }
        } else {
            let data = try Self.readHostFileNoFollow(at: hostURL.path)
            try await write(guestPath, data: data)
        }
    }

    /// Copy a local host path string into the sandbox at `guestPath`.
    public func copyFromHost(hostPath: String, guestPath: String) async throws {
        let url = Self.resolveHostURL(hostPath)
        try await copyFromResolvedHost(hostURL: url, guestPath: guestPath)
    }

    /// Copy a guest file or directory out of the sandbox to `hostPath`.
    public func copyToHost(guestPath: String, hostPath: URL) async throws {
        let resolved = Self.resolveHostURL(hostPath)
        try await copyToResolvedHost(guestPath: guestPath, hostURL: resolved)
    }

    private func copyToResolvedHost(guestPath: String, hostURL: URL) async throws {
        let fm = FileManager.default
        let meta = try await stat(guestPath)
        try Self.rejectExistingSymlink(at: hostURL.path)
        if meta.kind == .directory {
            do {
                try fm.createDirectory(at: hostURL, withIntermediateDirectories: true)
            } catch {
                throw MicrosandboxError.io("failed to create host directory \(hostURL.path): \(error.localizedDescription)")
            }
            let entries = try await list(guestPath)
            for entry in entries {
                let name = Self.guestBaseName(entry.path)
                guard !name.isEmpty, name != ".", name != ".." else { continue }
                let targetHost = hostURL.appendingPathComponent(name)
                try await copyToResolvedHost(guestPath: entry.path, hostURL: targetHost)
            }
        } else {
            let parent = hostURL.deletingLastPathComponent()
            do {
                try fm.createDirectory(at: parent, withIntermediateDirectories: true)
                let data = try await read(guestPath)
                try Self.rejectExistingSymlink(at: hostURL.path)
                try data.write(to: hostURL, options: .atomic)
            } catch let error as MicrosandboxError {
                throw error
            } catch {
                throw MicrosandboxError.io("failed to write host file \(hostURL.path): \(error.localizedDescription)")
            }
        }
    }

    /// Copy a guest file or directory out of the sandbox to a host path string.
    public func copyToHost(guestPath: String, hostPath: String) async throws {
        let url = Self.resolveHostURL(hostPath)
        try await copyToResolvedHost(guestPath: guestPath, hostURL: url)
    }

    private static func resolveHostURL(_ url: URL) -> URL {
        if url.isFileURL && url.path.hasPrefix("/") && url.baseURL == nil {
            return url
        }
        return resolveHostURL(url.path)
    }

    private static func resolveHostURL(_ path: String) -> URL {
        if path.hasPrefix("/") {
            return URL(fileURLWithPath: path)
        }
        let cwd = URL(fileURLWithPath: FileManager.default.currentDirectoryPath, isDirectory: true)
        return URL(fileURLWithPath: path, relativeTo: cwd).absoluteURL
    }

    private static func lstatMode(at path: String) throws -> mode_t {
        var st = Darwin.stat()
        guard lstat(path, &st) == 0 else {
            if errno == ENOENT {
                throw MicrosandboxError.io("host path does not exist: \(path)")
            }
            throw MicrosandboxError.io("failed to stat host path \(path): \(String(cString: strerror(errno)))")
        }
        return st.st_mode
    }

    private static func rejectExistingSymlink(at path: String) throws {
        var st = Darwin.stat()
        if lstat(path, &st) == 0 && (st.st_mode & S_IFMT) == S_IFLNK {
            throw MicrosandboxError.io("refusing to follow symlink at host path: \(path)")
        }
    }

    private static func readHostFileNoFollow(at path: String) throws -> Data {
        let fd = path.withCString { Darwin.open($0, O_RDONLY | O_NOFOLLOW | O_CLOEXEC) }
        guard fd >= 0 else {
            if errno == ELOOP {
                throw MicrosandboxError.io("refusing to follow symlink at host path: \(path)")
            }
            throw MicrosandboxError.io("failed to read host file \(path): \(String(cString: strerror(errno)))")
        }
        let fh = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        do {
            return try fh.readToEnd() ?? Data()
        } catch {
            throw MicrosandboxError.io("failed to read host file \(path): \(error.localizedDescription)")
        }
    }

    private static func joinGuestPath(_ base: String, _ component: String) -> String {
        if base.hasSuffix("/") {
            return base + component
        }
        return base + "/" + component
    }

    private static func guestBaseName(_ path: String) -> String {
        let trimmed = path.hasSuffix("/") ? String(path.dropLast()) : path
        if let idx = trimmed.lastIndex(of: "/") {
            return String(trimmed[trimmed.index(after: idx)...])
        }
        return trimmed
    }
}
