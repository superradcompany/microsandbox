import Foundation

// MARK: - Native Disk Snapshot Persistence (`store.*`)

/// Native disk snapshot persistence outside WebView/OPFS storage (`store.save`, `store.load`, `store.remove`).
public final class DiskSnapshotStore: Sendable {
    /// Private directory used for snapshot files.
    public let directory: URL

    /// Select a location. The first store operation creates and validates it.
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
        self.directory = base
    }

    /// Publish a private snapshot atomically, preserving the old file on failure.
    public func save(id: String, data: Data) throws {
        let name = try filename(id)
        let dir = try openDirectory()
        defer { Darwin.close(dir) }
        try rejectSymlink(dir, name)
        let temp = ".snapshot-" + UUID().uuidString
        let fd = openat(dir, temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw posixError() }
        defer { unlinkat(dir, temp, 0) }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        try file.write(contentsOf: data)
        try file.close()
        guard renameat(dir, temp, dir, name) == 0 else { throw posixError() }
    }

    /// Read a private, regular snapshot file, returning nil if it is absent.
    public func load(id: String) throws -> Data? {
        let name = try filename(id)
        let dir = try openDirectory()
        defer { Darwin.close(dir) }
        try rejectSymlink(dir, name)
        let fd = openat(dir, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else {
            if errno == ENOENT { return nil }
            throw posixError()
        }
        defer { Darwin.close(fd) }
        var info = Darwin.stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              info.st_uid == geteuid(), info.st_mode & 0o077 == 0, info.st_nlink == 1 else {
            throw MicrosandboxError.io("snapshot must be a private regular file")
        }
        return try FileHandle(fileDescriptor: fd, closeOnDealloc: false).readToEnd() ?? Data()
    }

    /// Remove a snapshot if present without following links.
    public func remove(id: String) throws {
        let name = try filename(id)
        let dir = try openDirectory()
        defer { Darwin.close(dir) }
        try rejectSymlink(dir, name)
        if unlinkat(dir, name, 0) != 0 && errno != ENOENT { throw posixError() }
    }

    /// Return snapshot identifiers in sorted order.
    public func listIds() throws -> [String] {
        let fd = try openDirectory()
        guard let dir = fdopendir(fd) else {
            let error = posixError()
            Darwin.close(fd)
            throw error
        }
        defer { closedir(dir) }
        var ids: [String] = []
        while true {
            errno = 0
            guard let entry = readdir(dir) else {
                if errno != 0 { throw posixError() }
                break
            }
            let name = withUnsafeBytes(of: entry.pointee.d_name) {
                String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self)
            }
            if name.hasSuffix(".msbsnap") { ids.append(String(name.dropLast(8))) }
        }
        return ids.sorted()
    }

    private func posixError() -> POSIXError {
        POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }

    private func openDirectory() throws -> Int32 {
        try FileManager.default.createDirectory(
            at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]
        )
        let fd = Darwin.open(directory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw posixError() }
        var info = Darwin.stat()
        guard fstat(fd, &info) == 0, info.st_uid == geteuid(), info.st_mode & 0o777 == 0o700 else {
            Darwin.close(fd)
            throw MicrosandboxError.io("snapshot directory must be owner-only (0700)")
        }
        return fd
    }

    private func rejectSymlink(_ dir: Int32, _ name: String) throws {
        var info = Darwin.stat()
        guard fstatat(dir, name, &info, AT_SYMLINK_NOFOLLOW) == 0 else {
            if errno == ENOENT { return }
            throw posixError()
        }
        if info.st_mode & S_IFMT == S_IFLNK {
            throw MicrosandboxError.io("refusing to follow symlink snapshot file")
        }
    }

    private func filename(_ id: String) throws -> String {
        guard !id.isEmpty,
              id != ".",
              id != "..",
              !id.contains("/"),
              !id.contains("\\"),
              !id.contains("\0") else {
            throw MicrosandboxError.invalidConfig("invalid snapshot id: \"\(id)\"")
        }
        return "\(id).msbsnap"
    }
}
