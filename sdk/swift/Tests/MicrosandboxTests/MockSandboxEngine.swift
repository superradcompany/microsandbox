import Foundation
@testable import Microsandbox

/// Full in-process `SandboxEngine` mock for deterministic unit testing of every SDK API.
actor MockSandboxEngine: SandboxEngine {
    struct StoredSandbox {
        let id: String
        var config: SandboxConfig
        var status: SandboxStatus
        var createdAt: Date
        var activitySeq: Int = 0
        var files: [String: Data] = [:]
        var dirs: Set<String> = ["/"]
        var logs: [LogEntry] = []
    }

    struct StoredJob {
        var info: JobInfo
        var logs: [JobLogEntry]
        var signals: [Int] = []
        var killed = false
    }

    struct StreamRecord: Sendable {
        var stdinChunks: [Data] = []
        var stdinClosed = false
        var resizes: [(Int, Int)] = []
        var signals: [Int] = []
        var killed = false
    }

    private var seq = 1
    private var sandboxesById: [String: StoredSandbox] = [:]
    private var sandboxIdByName: [String: String] = [:]
    private var volumes: [String: VolumeInfo] = [:]
    private var snapshots: [String: SnapshotMetadata] = [:]
    private var suspendedPayloads: [String: (config: SandboxConfig, files: [String: Data], dirs: Set<String>)] = [:]
    private var jobs: [String: StoredJob] = [:]
    private var streamRecords: [String: StreamRecord] = [:]

    func getStreamRecord(_ streamId: String) -> StreamRecord? {
        streamRecords[streamId]
    }

    func getJobSignals(_ jobId: String) -> [Int] {
        jobs[jobId]?.signals ?? []
    }

    // MARK: - Sandbox Lifecycle

    func createSandbox(config: SandboxConfig) async throws -> SandboxCreatedRecord {
        if let existingId = sandboxIdByName[config.name],
           let existing = sandboxesById[existingId],
           existing.status == .running {
            if config.replace {
                sandboxesById[existingId]?.status = .stopped
            } else {
                throw MicrosandboxError.sandboxAlreadyExists(config.name)
            }
        }
        let id = "sbx-\(seq)"
        seq += 1
        var stored = StoredSandbox(id: id, config: config, status: .running, createdAt: Date())
        stored.logs.append(LogEntry(timestamp: 1000, source: .system, line: "booted \(config.name)"))
        sandboxesById[id] = stored
        sandboxIdByName[config.name] = id
        return SandboxCreatedRecord(sandboxId: id, name: config.name, agentVersion: "1.0.0-mock", inWorker: false)
    }

    func resumeSandbox(config: SandboxConfig, snapshotId: String) async throws -> SandboxCreatedRecord {
        guard let saved = suspendedPayloads[snapshotId] else {
            throw MicrosandboxError.snapshotNotFound(snapshotId)
        }
        let id = "sbx-\(seq)"
        seq += 1
        var stored = StoredSandbox(id: id, config: config, status: .running, createdAt: Date())
        stored.files = saved.files
        stored.dirs = saved.dirs
        sandboxesById[id] = stored
        sandboxIdByName[config.name] = id
        return SandboxCreatedRecord(sandboxId: id, name: config.name, agentVersion: "1.0.0-mock", inWorker: false)
    }

    func findSandbox(name: String) async throws -> SandboxCreatedRecord? {
        guard let id = sandboxIdByName[name], let sb = sandboxesById[id] else { return nil }
        return SandboxCreatedRecord(sandboxId: sb.id, name: sb.config.name, agentVersion: "1.0.0-mock", inWorker: false)
    }

    func findRunningSandbox(name: String) async throws -> SandboxCreatedRecord? {
        guard let id = sandboxIdByName[name], let sb = sandboxesById[id], sb.status == .running else { return nil }
        return SandboxCreatedRecord(sandboxId: sb.id, name: sb.config.name, agentVersion: "1.0.0-mock", inWorker: false)
    }

    func listSandboxes() async throws -> SandboxPage {
        let items = sandboxesById.values.map { sb in
            SandboxInfo(
                id: sb.id,
                name: sb.config.name,
                status: sb.status,
                runtime: sb.config.runtime?.rawValue ?? "wasm",
                inWorker: false,
                cpus: sb.config.cpus,
                memoryMib: sb.config.memoryMib,
                hostname: sb.config.hostname,
                labels: sb.config.labels,
                createdAt: sb.createdAt
            )
        }.sorted { $0.name < $1.name }
        return SandboxPage(items: items, nextCursor: nil)
    }

    func startSandbox(name: String) async throws -> SandboxCreatedRecord {
        guard let id = sandboxIdByName[name], var sb = sandboxesById[id] else {
            throw MicrosandboxError.sandboxNotFound(name)
        }
        sb.status = .running
        sandboxesById[id] = sb
        return SandboxCreatedRecord(sandboxId: sb.id, name: sb.config.name, agentVersion: "1.0.0-mock", inWorker: false)
    }

    func removeSandbox(name: String) async throws {
        guard let id = sandboxIdByName.removeValue(forKey: name) else {
            throw MicrosandboxError.sandboxNotFound(name)
        }
        sandboxesById.removeValue(forKey: id)
    }

    private func requireSandbox(_ sandboxId: String) throws -> StoredSandbox {
        guard let sb = sandboxesById[sandboxId] else {
            throw MicrosandboxError.sandboxNotFound(sandboxId)
        }
        return sb
    }

    func sandboxInfo(sandboxId: String) async throws -> SandboxInfo {
        let sb = try requireSandbox(sandboxId)
        return SandboxInfo(
            id: sb.id,
            name: sb.config.name,
            status: sb.status,
            runtime: sb.config.runtime?.rawValue ?? "wasm",
            inWorker: false,
            cpus: sb.config.cpus,
            memoryMib: sb.config.memoryMib,
            hostname: sb.config.hostname,
            labels: sb.config.labels,
            createdAt: sb.createdAt
        )
    }

    func sandboxStatus(sandboxId: String) async throws -> SandboxStatus {
        try requireSandbox(sandboxId).status
    }

    func sandboxConfig(sandboxId: String) async throws -> SandboxConfig {
        try requireSandbox(sandboxId).config
    }

    func sandboxMetrics(sandboxId: String) async throws -> SandboxMetrics {
        let sb = try requireSandbox(sandboxId)
        return SandboxMetrics(
            cpuPercent: 12.5,
            vcpuTimeNs: 5_000_000,
            memoryBytes: 64 * 1024 * 1024,
            memoryLimitBytes: Int64(sb.config.memoryMib) * 1024 * 1024,
            diskReadBytes: 4096,
            diskWriteBytes: 2048,
            netRxBytes: 1024,
            netTxBytes: 512,
            uptimeMs: 1234,
            timestampMs: 9999
        )
    }

    func sandboxLogs(sandboxId: String, options: LogReadOptions) async throws -> [LogEntry] {
        let sb = try requireSandbox(sandboxId)
        var entries = sb.logs
        if let sources = options.sources, !sources.isEmpty {
            let allowed = Set(sources)
            entries = entries.filter { allowed.contains($0.source) }
        }
        if let since = options.since {
            entries = entries.filter { $0.timestamp >= since }
        }
        if let tail = options.tail {
            entries = Array(entries.suffix(tail))
        }
        return entries
    }

    func sandboxPing(sandboxId: String) async throws -> SandboxPingResult {
        let sb = try requireSandbox(sandboxId)
        return SandboxPingResult(name: sb.config.name, latencyMs: 0.42)
    }

    func sandboxTouch(sandboxId: String) async throws -> SandboxTouchResult {
        var sb = try requireSandbox(sandboxId)
        sb.activitySeq += 1
        sandboxesById[sandboxId] = sb
        return SandboxTouchResult(name: sb.config.name, activitySeq: sb.activitySeq)
    }

    func sandboxModify(sandboxId: String, options: ModifyOptions) async throws -> SandboxModificationPlan {
        var sb = try requireSandbox(sandboxId)
        let newCpus = options.cpus ?? sb.config.cpus
        let newMem = options.memory?.mib ?? sb.config.memoryMib
        sb.config = SandboxConfig(
            name: sb.config.name,
            image: sb.config.image,
            cpus: newCpus,
            maxCpus: sb.config.maxCpus,
            memoryMib: newMem,
            maxMemoryMib: sb.config.maxMemoryMib,
            hostname: sb.config.hostname,
            workdir: sb.config.workdir,
            shell: sb.config.shell,
            env: sb.config.env,
            labels: sb.config.labels,
            entrypoint: sb.config.entrypoint,
            cmd: sb.config.cmd
        )
        sandboxesById[sandboxId] = sb
        return SandboxModificationPlan(cpus: options.cpus, memoryMib: options.memory?.mib)
    }

    func sandboxSnapshot(
        sandboxId: String,
        group: String,
        options: SnapshotCaptureOptions
    ) async throws -> SnapshotMetadata {
        let sb = try requireSandbox(sandboxId)
        let snapName = options.name ?? "ckpt-\(seq)"
        seq += 1
        let fullId = "\(group)/\(snapName)"
        if snapshots[fullId] != nil {
            throw MicrosandboxError.snapshotAlreadyExists(fullId)
        }
        let meta = SnapshotMetadata(
            id: fullId,
            group: group,
            name: snapName,
            sourceSandbox: sb.config.name,
            sizeBytes: 4096,
            scope: options.full == false ? .disk : .full,
            labels: options.labels ?? [:],
            createdAt: "2026-12-11T00:00:00Z",
            config: sb.config
        )
        snapshots[fullId] = meta
        suspendedPayloads[fullId] = (sb.config, sb.files, sb.dirs)
        return meta
    }

    func sandboxFork(sandboxId: String, newName: String) async throws -> SandboxForkResult {
        let sb = try requireSandbox(sandboxId)
        let newId = "sbx-\(seq)"
        seq += 1
        var forked = sb
        forked = StoredSandbox(
            id: newId,
            config: SandboxConfig(
                name: newName,
                image: sb.config.image,
                cpus: sb.config.cpus,
                memoryMib: sb.config.memoryMib,
                hostname: newName,
                shell: sb.config.shell,
                env: sb.config.env,
                labels: sb.config.labels
            ),
            status: .running,
            createdAt: Date(),
            files: sb.files,
            dirs: sb.dirs
        )
        sandboxesById[newId] = forked
        sandboxIdByName[newName] = newId
        return SandboxForkResult(sandboxId: newId, name: newName)
    }

    func sandboxSuspend(sandboxId: String, snapshotId: String?) async throws -> SuspendResult {
        var sb = try requireSandbox(sandboxId)
        let snapId = snapshotId ?? sb.config.name
        suspendedPayloads[snapId] = (sb.config, sb.files, sb.dirs)
        sb.status = .suspended
        sandboxesById[sandboxId] = sb
        return SuspendResult(snapshotId: snapId, bytes: 8192)
    }

    func sandboxRestart(sandboxId: String) async throws -> SandboxCreatedRecord {
        let sb = try requireSandbox(sandboxId)
        let newId = "sbx-\(seq)"
        seq += 1
        var restarted = sb
        restarted = StoredSandbox(
            id: newId,
            config: sb.config,
            status: .running,
            createdAt: Date(),
            files: sb.files,
            dirs: sb.dirs
        )
        sandboxesById.removeValue(forKey: sandboxId)
        sandboxesById[newId] = restarted
        sandboxIdByName[sb.config.name] = newId
        return SandboxCreatedRecord(sandboxId: newId, name: sb.config.name, agentVersion: "1.0.0-mock", inWorker: false)
    }

    func sandboxStop(sandboxId: String, timeoutMs: Int?) async throws {
        var sb = try requireSandbox(sandboxId)
        sb.status = .stopped
        sandboxesById[sandboxId] = sb
    }

    func sandboxDestroy(sandboxId: String) async throws {
        let sb = try requireSandbox(sandboxId)
        sandboxesById.removeValue(forKey: sandboxId)
        if sandboxIdByName[sb.config.name] == sandboxId {
            sandboxIdByName.removeValue(forKey: sb.config.name)
        }
    }

    // MARK: - Execution

    func execRun(
        sandboxId: String,
        cmd: String,
        args: [String],
        options: ExecWireOptions?
    ) async throws -> ExecOutput {
        let sb = try requireSandbox(sandboxId)
        guard sb.status == .running else {
            throw MicrosandboxError.sandboxNotRunning(sb.config.name)
        }
        let line = ([cmd] + args).joined(separator: " ")
        return ExecOutput(code: 0, stdoutBytes: Data("ran:\(line)\n".utf8), stderrBytes: Data())
    }

    func execDefault(sandboxId: String, options: ExecWireOptions?) async throws -> ExecOutput {
        let sb = try requireSandbox(sandboxId)
        let argv = (sb.config.entrypoint ?? []) + (sb.config.cmd ?? [])
        guard let cmd = argv.first else {
            throw MicrosandboxError.noDefaultCommand()
        }
        return try await execRun(sandboxId: sandboxId, cmd: cmd, args: Array(argv.dropFirst()), options: options)
    }

    func execStreamStart(
        sandboxId: String,
        cmd: String,
        args: [String],
        options: ExecWireOptions?
    ) async throws -> ExecStreamSession {
        _ = try requireSandbox(sandboxId)
        let streamId = "stream-\(seq)"
        seq += 1
        streamRecords[streamId] = StreamRecord()

        let stream = AsyncThrowingStream<ExecEvent, any Error> { cont in
            cont.yield(.started(pid: 42))
            cont.yield(.stdout(Data("out:\(cmd) \(args.joined(separator: " "))\n".utf8)))
            cont.yield(.stderr(Data("err:warn\n".utf8)))
            cont.yield(.exited(code: 0))
            cont.finish()
        }

        let control = ExecStreamControl(
            streamId: streamId,
            writeStdin: { data in
                await self.recordStdin(streamId: streamId, data: data)
            },
            closeStdin: {
                await self.recordStdinClose(streamId: streamId)
            },
            resize: { rows, cols in
                await self.recordResize(streamId: streamId, rows: rows, cols: cols)
            },
            signal: { sig in
                await self.recordSignal(streamId: streamId, signal: sig)
            },
            kill: {
                await self.recordKill(streamId: streamId)
            }
        )

        return ExecStreamSession(stream: stream, control: control)
    }

    private func recordStdin(streamId: String, data: Data) {
        streamRecords[streamId]?.stdinChunks.append(data)
    }

    private func recordStdinClose(streamId: String) {
        streamRecords[streamId]?.stdinClosed = true
    }

    private func recordResize(streamId: String, rows: Int, cols: Int) {
        streamRecords[streamId]?.resizes.append((rows, cols))
    }

    private func recordSignal(streamId: String, signal: Int) {
        streamRecords[streamId]?.signals.append(signal)
    }

    private func recordKill(streamId: String) {
        streamRecords[streamId]?.killed = true
    }

    // MARK: - Detached Jobs

    func startJob(
        sandboxId: String,
        cmd: String,
        args: [String],
        options: ExecWireOptions?
    ) async throws -> JobInfo {
        _ = try requireSandbox(sandboxId)
        let jobId = "job-\(seq)"
        seq += 1
        let info = JobInfo(
            id: jobId,
            runtimeBootId: "boot-\(sandboxId)",
            command: [cmd] + args,
            state: .exited,
            tty: options?.tty ?? false,
            stdinClosed: false,
            pid: 100 + seq,
            createdAt: 1000,
            startedAt: 1001,
            finishedAt: 1010,
            exitCode: 0,
            timedOut: false,
            error: nil
        )
        let logEntry = JobLogEntry(
            timestamp: 1005,
            source: .stdout,
            data: Data("job-output:\(cmd)\n".utf8),
            cursor: "1"
        )
        jobs[jobId] = StoredJob(info: info, logs: [logEntry])
        return info
    }

    func listJobs(sandboxId: String, includeAll: Bool, limit: Int, cursor: String?) async throws -> JobPage {
        _ = try requireSandbox(sandboxId)
        let list = jobs.values.map(\.info).sorted { $0.id < $1.id }
        return JobPage(items: Array(list.prefix(limit)), nextCursor: nil)
    }

    func inspectJob(sandboxId: String, jobId: String) async throws -> JobInfo {
        guard let job = jobs[jobId] else {
            throw MicrosandboxError.custom("job \(jobId) not found")
        }
        return job.info
    }

    func waitJob(sandboxId: String, jobId: String) async throws -> JobExit {
        guard let job = jobs[jobId] else {
            throw MicrosandboxError.custom("job \(jobId) not found")
        }
        return JobExit(code: job.info.exitCode ?? 0, success: (job.info.exitCode ?? 0) == 0, timedOut: false)
    }

    func signalJob(sandboxId: String, jobId: String, signal: Int) async throws {
        guard jobs[jobId] != nil else { throw MicrosandboxError.custom("job \(jobId) not found") }
        jobs[jobId]?.signals.append(signal)
    }

    func killJob(sandboxId: String, jobId: String) async throws {
        guard jobs[jobId] != nil else { throw MicrosandboxError.custom("job \(jobId) not found") }
        jobs[jobId]?.killed = true
        jobs[jobId]?.signals.append(9)
    }

    func jobLogs(sandboxId: String, jobId: String, options: JobLogOptions) async throws -> [JobLogEntry] {
        guard let job = jobs[jobId] else { throw MicrosandboxError.custom("job \(jobId) not found") }
        if let tail = options.tail {
            return Array(job.logs.suffix(tail))
        }
        return job.logs
    }

    // MARK: - Guest Filesystem

    private func normalizePath(_ path: String) -> String {
        if path == "/" { return "/" }
        var p = path.hasPrefix("/") ? path : "/\(path)"
        while p.count > 1 && p.hasSuffix("/") { p.removeLast() }
        return p
    }

    func fsRead(sandboxId: String, path: String) async throws -> Data {
        let sb = try requireSandbox(sandboxId)
        let norm = normalizePath(path)
        guard let data = sb.files[norm] else {
            throw MicrosandboxError.sandboxFsOps("file not found: \(norm)")
        }
        return data
    }

    func fsWrite(sandboxId: String, path: String, data: Data) async throws {
        var sb = try requireSandbox(sandboxId)
        let norm = normalizePath(path)
        sb.files[norm] = data
        // Ensure parent dirs exist
        var comps = norm.split(separator: "/").dropLast()
        while !comps.isEmpty {
            sb.dirs.insert("/" + comps.joined(separator: "/"))
            comps = comps.dropLast()
        }
        sandboxesById[sandboxId] = sb
    }

    func fsList(sandboxId: String, path: String) async throws -> [FsEntry] {
        let sb = try requireSandbox(sandboxId)
        let base = normalizePath(path)
        guard sb.dirs.contains(base) else {
            throw MicrosandboxError.sandboxFsOps("directory not found: \(base)")
        }
        let prefix = base == "/" ? "/" : base + "/"
        var entries: [FsEntry] = []
        var seen: Set<String> = []

        for (filePath, data) in sb.files where filePath.hasPrefix(prefix) {
            let rest = String(filePath.dropFirst(prefix.count))
            if !rest.contains("/") && seen.insert(filePath).inserted {
                entries.append(FsEntry(path: filePath, kind: .file, size: Int64(data.count), mode: 0o644))
            }
        }
        for dirPath in sb.dirs where dirPath != base && dirPath.hasPrefix(prefix) {
            let rest = String(dirPath.dropFirst(prefix.count))
            if !rest.contains("/") && seen.insert(dirPath).inserted {
                entries.append(FsEntry(path: dirPath, kind: .directory, size: 0, mode: 0o755))
            }
        }
        return entries.sorted { $0.path < $1.path }
    }

    func fsMkdir(sandboxId: String, path: String) async throws {
        var sb = try requireSandbox(sandboxId)
        let norm = normalizePath(path)
        sb.dirs.insert(norm)
        sandboxesById[sandboxId] = sb
    }

    func fsRemoveDir(sandboxId: String, path: String) async throws {
        var sb = try requireSandbox(sandboxId)
        let norm = normalizePath(path)
        sb.dirs.remove(norm)
        let prefix = norm + "/"
        sb.dirs = sb.dirs.filter { !$0.hasPrefix(prefix) }
        sb.files = sb.files.filter { !$0.key.hasPrefix(prefix) }
        sandboxesById[sandboxId] = sb
    }

    func fsRemove(sandboxId: String, path: String) async throws {
        var sb = try requireSandbox(sandboxId)
        let norm = normalizePath(path)
        guard sb.files.removeValue(forKey: norm) != nil else {
            throw MicrosandboxError.sandboxFsOps("file not found: \(norm)")
        }
        sandboxesById[sandboxId] = sb
    }

    func fsCopy(sandboxId: String, from: String, to: String) async throws {
        let data = try await fsRead(sandboxId: sandboxId, path: from)
        try await fsWrite(sandboxId: sandboxId, path: to, data: data)
    }

    func fsRename(sandboxId: String, from: String, to: String) async throws {
        try await fsCopy(sandboxId: sandboxId, from: from, to: to)
        try await fsRemove(sandboxId: sandboxId, path: from)
    }

    func fsStat(sandboxId: String, path: String) async throws -> FsMetadata {
        let sb = try requireSandbox(sandboxId)
        let norm = normalizePath(path)
        if let data = sb.files[norm] {
            return FsMetadata(kind: .file, size: Int64(data.count), mode: 0o644, readonly: false)
        }
        if sb.dirs.contains(norm) {
            return FsMetadata(kind: .directory, size: 0, mode: 0o755, readonly: false)
        }
        throw MicrosandboxError.sandboxFsOps("path not found: \(norm)")
    }

    func fsExists(sandboxId: String, path: String) async throws -> Bool {
        let sb = try requireSandbox(sandboxId)
        let norm = normalizePath(path)
        return sb.files[norm] != nil || sb.dirs.contains(norm)
    }

    // MARK: - Volumes

    func createVolume(_ request: VolumeCreateRequest) async throws -> VolumeInfo {
        if volumes[request.name] != nil {
            throw MicrosandboxError.volumeAlreadyExists(request.name)
        }
        let info = VolumeInfo(
            id: "vol-\(seq)",
            name: request.name,
            kind: request.kind,
            isDefault: false,
            quotaMib: request.quotaMib,
            usedBytes: 0,
            capacityBytes: request.sizeMib.map { Int64($0) * 1024 * 1024 },
            diskFormat: request.format,
            diskFstype: request.fstype,
            labels: request.labels,
            createdAt: Date()
        )
        seq += 1
        volumes[request.name] = info
        return info
    }

    func listVolumes() async throws -> [VolumeInfo] {
        volumes.values.sorted { $0.name < $1.name }
    }

    func getVolume(name: String) async throws -> VolumeInfo {
        guard let info = volumes[name] else {
            throw MicrosandboxError.volumeNotFound(name)
        }
        return info
    }

    func removeVolume(name: String) async throws {
        guard volumes.removeValue(forKey: name) != nil else {
            throw MicrosandboxError.volumeNotFound(name)
        }
    }

    // MARK: - Snapshots

    func listSnapshots() async throws -> [SnapshotMetadata] {
        snapshots.values.sorted { $0.id < $1.id }
    }

    func getSnapshot(name: String) async throws -> SnapshotMetadata {
        if let direct = snapshots[name] { return direct }
        if let byGroup = snapshots.values.first(where: { $0.group == name }) { return byGroup }
        throw MicrosandboxError.snapshotNotFound(name)
    }

    func removeSnapshot(name: String) async throws {
        let meta = try await getSnapshot(name: name)
        snapshots.removeValue(forKey: meta.id)
        suspendedPayloads.removeValue(forKey: meta.id)
    }

    func restoreSnapshot(snapshot: String, overrides: RestoreOverrides) async throws -> SandboxCreatedRecord {
        let meta = try await getSnapshot(name: snapshot)
        let newName = overrides.name ?? "\(meta.config.name)-restored"
        let merged = SandboxConfig(
            name: newName,
            image: meta.config.image,
            cpus: overrides.cpus ?? meta.config.cpus,
            memoryMib: overrides.memoryMib ?? meta.config.memoryMib,
            hostname: overrides.hostname ?? newName,
            workdir: overrides.workdir ?? meta.config.workdir,
            shell: overrides.shell ?? meta.config.shell,
            env: meta.config.env.merging(overrides.env) { _, new in new },
            labels: meta.config.labels.merging(overrides.labels) { _, new in new },
            entrypoint: overrides.entrypoint ?? meta.config.entrypoint,
            cmd: overrides.cmd ?? meta.config.cmd,
            security: overrides.security ?? meta.config.security
        )
        return try await resumeSandbox(config: merged, snapshotId: meta.id)
    }
}
