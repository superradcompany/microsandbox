import Foundation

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
