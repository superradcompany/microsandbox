import Foundation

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

    /// Resolve and register a bind mount identifier strictly as a contained subdirectory
    /// under ``shareRoot`` (or validate an existing explicit share registration).
    public func registerBindMount(hostPath: String, readonly: Bool) throws {
        if let existing = withLock({ shares[hostPath] }) {
            if existing.readonly != readonly {
                let existingMode = existing.readonly ? "read-only" : "read-write"
                let requestedMode = readonly ? "read-only" : "read-write"
                throw MicrosandboxError.invalidConfig(
                    "host share '\(hostPath)' is already registered \(existingMode) and cannot be mounted \(requestedMode)"
                )
            }
            return
        }

        guard !hostPath.isEmpty,
              !hostPath.hasPrefix("/"),
              !hostPath.hasSuffix("/"),
              !hostPath.contains("\\"),
              !hostPath.contains("\0") else {
            throw MicrosandboxError.invalidConfig(
                "bind mount host path '\(hostPath)' must be a relative path inside shareRoot"
            )
        }
        let parts = hostPath.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard !parts.isEmpty else {
            throw MicrosandboxError.invalidConfig("bind mount host path cannot be empty")
        }

        let target: URL
        do {
            target = try containedURL(parts: parts, inside: shareRoot)
        } catch {
            throw MicrosandboxError.invalidConfig(
                "bind mount host path '\(hostPath)' escapes shareRoot: \(error.localizedDescription)"
            )
        }
        try FileManager.default.createDirectory(at: target, withIntermediateDirectories: true)
        let resolved = target.standardizedFileURL.resolvingSymlinksInPath()
        guard Self.isContained(path: resolved.path, inside: shareRoot.path) else {
            throw MicrosandboxError.invalidConfig("bind mount host path '\(hostPath)' escapes shareRoot")
        }
        withLock {
            shares[hostPath] = ShareConfig(root: resolved, readonly: readonly)
        }
    }

    /// Validate and register every bind volume mount in `volumes` before launching a sandbox.
    public func registerBindMounts(for volumes: [VolumeMount]) throws {
        for vol in volumes where vol.kind == .bind {
            guard let host = vol.host, !host.isEmpty else {
                throw MicrosandboxError.invalidConfig("bind mount at '\(vol.guest)' requires a host path")
            }
            try registerBindMount(hostPath: host, readonly: vol.readonly)
        }
    }

    private func resolveShare(_ shareId: String?) throws -> ShareConfig {
        try withLock {
            if let shareId, !shareId.isEmpty {
                guard let cfg = shares[shareId] else {
                    throw POSIXError(.EACCES)
                }
                return cfg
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
