import 'dart:convert';
import 'dart:typed_data';

import 'builders.dart';
import 'sandbox.dart';

/// Sandbox runtime status (matching desktop `SandboxStatus`).
enum SandboxStatus {
  created('created'),
  starting('starting'),
  running('running'),
  draining('draining'),
  paused('paused'),
  stopped('stopped'),
  crashed('crashed');

  final String wireValue;
  const SandboxStatus(this.wireValue);

  static SandboxStatus fromWire(String? raw) {
    for (final s in values) {
      if (s.wireValue == raw) return s;
    }
    return SandboxStatus.stopped;
  }
}

/// Summary metadata for a sandbox.
class SandboxInfo {
  final String id;
  final String name;
  final SandboxStatus status;
  final int cpus;
  final int memoryMib;
  final String hostname;
  final Map<String, String> labels;

  const SandboxInfo({
    required this.id,
    required this.name,
    required this.status,
    required this.cpus,
    required this.memoryMib,
    required this.hostname,
    required this.labels,
  });

  factory SandboxInfo.fromJson(Map<String, dynamic> json) => SandboxInfo(
        id: (json['id'] as String?) ?? '',
        name: (json['name'] as String?) ?? '',
        status: SandboxStatus.fromWire(json['status'] as String?),
        cpus: (json['cpus'] as num?)?.toInt() ?? 1,
        memoryMib: (json['memoryMib'] as num?)?.toInt() ?? 256,
        hostname: (json['hostname'] as String?) ?? '',
        labels: (json['labels'] as Map<String, dynamic>?)
                ?.map((k, v) => MapEntry(k, v.toString())) ??
            const {},
      );
}

/// Log entry origin stream.
enum LogSource {
  console('console'),
  stdout('stdout'),
  stderr('stderr'),
  output('output'),
  system('system');

  final String wireValue;
  const LogSource(this.wireValue);

  static LogSource fromWire(String? raw) {
    final lower = raw?.toLowerCase();
    for (final s in values) {
      if (s.wireValue == lower) return s;
    }
    return LogSource.console;
  }
}

/// Single log line emitted by a sandbox.
class LogEntry {
  final int timestamp;
  final LogSource source;
  final String line;
  final int? sessionId;
  final String? cursor;

  const LogEntry({
    required this.timestamp,
    required this.source,
    required this.line,
    this.sessionId,
    this.cursor,
  });

  factory LogEntry.fromJson(Map<String, dynamic> json) => LogEntry(
        timestamp: (json['timestamp'] as num?)?.toInt() ?? 0,
        source: LogSource.fromWire(json['source'] as String?),
        line: (json['line'] as String?) ?? (json['text'] as String?) ?? '',
        sessionId: (json['sessionId'] as num?)?.toInt(),
        cursor: json['cursor'] as String?,
      );
}

/// Options for reading historical sandbox logs.
class LogReadOptions {
  final int? tail;
  final int? since;
  final int? until;
  final List<LogSource>? sources;

  const LogReadOptions({
    this.tail,
    this.since,
    this.until,
    this.sources,
  });

  Map<String, dynamic> toJson() => {
        if (tail != null) 'tail': tail,
        if (since != null) 'since': since,
        if (until != null) 'until': until,
        if (sources != null) 'sources': sources!.map((s) => s.wireValue).toList(),
      };
}

/// Options for streaming sandbox logs.
class LogStreamOptions {
  final List<LogSource>? sources;
  final int? since;
  final String? fromCursor;
  final int? until;
  final bool follow;

  const LogStreamOptions({
    this.sources,
    this.since,
    this.fromCursor,
    this.until,
    this.follow = false,
  });

  Map<String, dynamic> toJson() => {
        if (sources != null) 'sources': sources!.map((s) => s.wireValue).toList(),
        if (since != null) 'since': since,
        if (fromCursor != null) 'fromCursor': fromCursor,
        if (until != null) 'until': until,
        'follow': follow,
      };
}

/// Result returned by [Sandbox.ping].
class SandboxPingResult {
  final String name;
  final double latencyMs;

  const SandboxPingResult({required this.name, required this.latencyMs});

  factory SandboxPingResult.fromJson(Map<String, dynamic> json) => SandboxPingResult(
        name: (json['name'] as String?) ?? '',
        latencyMs: (json['latencyMs'] as num?)?.toDouble() ?? 0.0,
      );
}

/// Result returned by [Sandbox.touch].
class SandboxTouchResult {
  final String name;
  final int activitySeq;

  const SandboxTouchResult({required this.name, required this.activitySeq});

  factory SandboxTouchResult.fromJson(Map<String, dynamic> json) => SandboxTouchResult(
        name: (json['name'] as String?) ?? '',
        activitySeq: (json['activitySeq'] as num?)?.toInt() ?? 0,
      );
}

/// Live resource metrics for a running sandbox.
class SandboxMetrics {
  final double cpuPercent;
  final int vcpuTimeNs;
  final int memoryBytes;
  final int memoryLimitBytes;
  final int diskReadBytes;
  final int diskWriteBytes;
  final int netRxBytes;
  final int netTxBytes;
  final int uptimeMs;
  final int timestampMs;

  const SandboxMetrics({
    required this.cpuPercent,
    this.vcpuTimeNs = 0,
    required this.memoryBytes,
    required this.memoryLimitBytes,
    this.diskReadBytes = 0,
    this.diskWriteBytes = 0,
    this.netRxBytes = 0,
    this.netTxBytes = 0,
    required this.uptimeMs,
    this.timestampMs = 0,
  });

  factory SandboxMetrics.fromJson(Map<String, dynamic> json) => SandboxMetrics(
        cpuPercent: (json['cpuPercent'] as num?)?.toDouble() ?? 0.0,
        vcpuTimeNs: (json['vcpuTimeNs'] as num?)?.toInt() ?? 0,
        memoryBytes: (json['memoryBytes'] as num?)?.toInt() ?? 0,
        memoryLimitBytes: (json['memoryLimitBytes'] as num?)?.toInt() ?? 0,
        diskReadBytes: (json['diskReadBytes'] as num?)?.toInt() ?? 0,
        diskWriteBytes: (json['diskWriteBytes'] as num?)?.toInt() ?? 0,
        netRxBytes: (json['netRxBytes'] as num?)?.toInt() ?? 0,
        netTxBytes: (json['netTxBytes'] as num?)?.toInt() ?? 0,
        uptimeMs: (json['uptimeMs'] as num?)?.toInt() ?? 0,
        timestampMs: (json['timestampMs'] as num?)?.toInt() ?? 0,
      );
}

/// Guest directory entry returned by [SandboxFsOps.list].
class FsEntry {
  final String name;
  final String kind;
  final int size;
  final int mode;

  const FsEntry({
    required this.name,
    required this.kind,
    required this.size,
    required this.mode,
  });

  factory FsEntry.fromJson(Map<String, dynamic> json) => FsEntry(
        name: (json['path'] as String?) ?? (json['name'] as String?) ?? '',
        kind: (json['kind'] as String?) ?? 'file',
        size: (json['size'] as num?)?.toInt() ?? 0,
        mode: (json['mode'] as num?)?.toInt() ?? 0,
      );
}

/// Guest filesystem metadata returned by [SandboxFsOps.stat].
class FsMetadata {
  final String kind;
  final int size;
  final int mode;

  const FsMetadata({
    required this.kind,
    required this.size,
    required this.mode,
  });

  factory FsMetadata.fromJson(Map<String, dynamic> json) => FsMetadata(
        kind: (json['kind'] as String?) ?? 'file',
        size: (json['size'] as num?)?.toInt() ?? 0,
        mode: (json['mode'] as num?)?.toInt() ?? 0,
      );
}

/// Streaming execution event emitted by [ExecHandle].
class ExecEvent {
  final String kind;
  final Uint8List? data;
  final int? code;
  final int? pid;
  final String? message;

  const ExecEvent({
    required this.kind,
    this.data,
    this.code,
    this.pid,
    this.message,
  });

  bool get isStarted => kind == 'started';
  bool get isStdout => kind == 'stdout';
  bool get isStderr => kind == 'stderr';
  bool get isExited => kind == 'exited';
  bool get isError => kind == 'error';

  String? get text => data != null ? utf8.decode(data!, allowMalformed: true) : null;

  factory ExecEvent.fromJson(Map<String, dynamic> json) => ExecEvent(
        kind: (json['kind'] as String?) ?? 'error',
        data: json['dataBase64'] is String ? base64Decode(json['dataBase64'] as String) : null,
        code: (json['code'] as num?)?.toInt(),
        pid: (json['pid'] as num?)?.toInt(),
        message: json['message'] as String?,
      );
}

/// Fluent options builder for `execWith` / `execStreamWith` / `execDetachedWith`.
class ExecOptionsBuilder {
  final List<String> _args = [];
  String? _cwd;
  String? _user;
  final Map<String, String> _env = {};
  int? _timeoutMs;
  String? _stdinMode;
  String? _stdinBase64;
  bool _tty = false;
  int? _rows;
  int? _cols;
  final List<Map<String, dynamic>> _rlimits = [];

  ExecOptionsBuilder arg(String value) {
    _args.add(value);
    return this;
  }

  ExecOptionsBuilder args(List<String> values) {
    _args.addAll(values);
    return this;
  }

  ExecOptionsBuilder cwd(String path) {
    _cwd = path;
    return this;
  }

  ExecOptionsBuilder user(String value) {
    _user = value;
    return this;
  }

  ExecOptionsBuilder env(String key, String value) {
    _env[key] = value;
    return this;
  }

  ExecOptionsBuilder envs(Map<String, String> values) {
    _env.addAll(values);
    return this;
  }

  ExecOptionsBuilder timeoutMilliseconds(int ms) {
    _timeoutMs = ms;
    return this;
  }

  ExecOptionsBuilder stdinNull() {
    _stdinMode = 'null';
    _stdinBase64 = null;
    return this;
  }

  ExecOptionsBuilder stdinPipe() {
    _stdinMode = 'pipe';
    _stdinBase64 = null;
    return this;
  }

  ExecOptionsBuilder stdinBytes(Uint8List bytes) {
    _stdinMode = 'bytes';
    _stdinBase64 = base64Encode(bytes);
    return this;
  }

  ExecOptionsBuilder tty([bool enabled = true]) {
    _tty = enabled;
    return this;
  }

  ExecOptionsBuilder ttySize(int rows, int cols) {
    _rows = rows;
    _cols = cols;
    return this;
  }

  ExecOptionsBuilder rlimit(String resource, int limit) {
    _rlimits.add({'resource': resource.toLowerCase(), 'soft': limit, 'hard': limit});
    return this;
  }

  ExecOptionsBuilder rlimitRange(String resource, int soft, int hard) {
    _rlimits.add({'resource': resource.toLowerCase(), 'soft': soft, 'hard': hard});
    return this;
  }

  Map<String, dynamic> toJson() => {
        if (_args.isNotEmpty) 'args': _args,
        if (_cwd != null) 'cwd': _cwd,
        if (_user != null) 'user': _user,
        if (_env.isNotEmpty) 'env': _env,
        if (_timeoutMs != null) 'timeoutMs': _timeoutMs,
        if (_stdinMode != null) 'stdinMode': _stdinMode,
        if (_stdinBase64 != null) 'stdinBase64': _stdinBase64,
        if (_tty) 'tty': true,
        if (_rows != null) 'rows': _rows,
        if (_cols != null) 'cols': _cols,
        if (_rlimits.isNotEmpty) 'rlimits': _rlimits,
      };
}

/// Named volume metadata.
class VolumeInfo {
  final String id;
  final String name;
  final String kind;
  final int? quotaMib;

  const VolumeInfo({
    required this.id,
    required this.name,
    required this.kind,
    this.quotaMib,
  });

  factory VolumeInfo.fromJson(Map<String, dynamic> json) => VolumeInfo(
        id: (json['id'] as String?) ?? (json['name'] as String?) ?? '',
        name: (json['name'] as String?) ?? '',
        kind: (json['kind'] as String?) ?? 'dir',
        quotaMib: (json['quotaMib'] as num?)?.toInt(),
      );
}

/// Specification for creating a named [Volume].
class VolumeCreateSpec {
  final String name;
  final String kind;
  final int? quotaMib;
  final int? sizeMib;
  final Map<String, String> labels;

  const VolumeCreateSpec({
    required this.name,
    this.kind = 'dir',
    this.quotaMib,
    this.sizeMib,
    this.labels = const {},
  });

  Map<String, dynamic> toJson() => {
        'name': name,
        'kind': kind,
        if (quotaMib != null) 'quotaMib': quotaMib,
        if (sizeMib != null) 'sizeMib': sizeMib,
        if (labels.isNotEmpty) 'labels': labels,
      };
}

/// Fluent builder for creating a named [Volume].
class VolumeBuilder {
  final String _name;
  String _kind = 'dir';
  int? _quotaMib;
  int? _sizeMib;
  final Map<String, String> _labels = {};

  VolumeBuilder(this._name);

  VolumeBuilder kind(String value) {
    _kind = value;
    return this;
  }

  VolumeBuilder quota(Size size) {
    _quotaMib = size.mib;
    return this;
  }

  VolumeBuilder size(Size size) {
    _sizeMib = size.mib;
    return this;
  }

  VolumeBuilder label(String key, String value) {
    _labels[key] = value;
    return this;
  }

  VolumeBuilder labels(Map<String, String> entries) {
    _labels.addAll(entries);
    return this;
  }

  VolumeCreateSpec build() => VolumeCreateSpec(
        name: _name,
        kind: _kind,
        quotaMib: _quotaMib,
        sizeMib: _sizeMib,
        labels: Map.unmodifiable(_labels),
      );

  Map<String, dynamic> toJson() => build().toJson();

  Future<Volume> create([WebViewBridgeEngine? engine]) =>
      (engine ?? Microsandbox.requireDefaultEngine()).createVolume(toJson());
}

/// Handle to a named Microsandbox volume.
class Volume {
  final VolumeInfo info;
  final WebViewBridgeEngine engine;

  const Volume({required this.info, required this.engine});

  String get id => info.id;
  String get name => info.name;

  static VolumeBuilder builder(String name) => VolumeBuilder(name);
  static Future<List<Volume>> list([WebViewBridgeEngine? engine]) =>
      (engine ?? Microsandbox.requireDefaultEngine()).listVolumes();
  static Future<Volume> get(String name, [WebViewBridgeEngine? engine]) =>
      (engine ?? Microsandbox.requireDefaultEngine()).getVolume(name);
  static Future<void> remove(String name, [WebViewBridgeEngine? engine]) =>
      (engine ?? Microsandbox.requireDefaultEngine()).removeVolume(name);

  Future<void> destroy() => engine.removeVolume(name);
}

/// Snapshot metadata returned by `sandbox.snapshot(...)`.
class SnapshotMetadata {
  final String id;
  final String group;
  final String name;
  final int sizeBytes;

  const SnapshotMetadata({
    required this.id,
    required this.group,
    required this.name,
    required this.sizeBytes,
  });

  factory SnapshotMetadata.fromJson(Map<String, dynamic> json) {
    final nested = json['metadata'];
    final meta = nested is Map<String, dynamic> ? nested : json;
    final group = (meta['group'] as String?) ?? (json['group'] as String?) ?? '';
    final name = (meta['name'] as String?) ?? (json['name'] as String?) ?? '';
    final id = (meta['id'] as String?) ??
        (json['id'] as String?) ??
        (group.isNotEmpty && name.isNotEmpty ? '$group/$name' : name);
    final sizeBytes = (meta['sizeBytes'] as num?)?.toInt() ??
        (json['sizeBytes'] as num?)?.toInt() ??
        0;
    return SnapshotMetadata(
      id: id,
      group: group,
      name: name,
      sizeBytes: sizeBytes,
    );
  }
}

/// Static snapshot catalog helpers.
abstract final class Snapshot {
  static Future<List<SnapshotMetadata>> list([WebViewBridgeEngine? engine]) =>
      (engine ?? Microsandbox.requireDefaultEngine()).listSnapshots();

  static Future<SnapshotMetadata> get(String nameOrGroup, [WebViewBridgeEngine? engine]) =>
      (engine ?? Microsandbox.requireDefaultEngine()).getSnapshot(nameOrGroup);

  static Future<void> remove(String nameOrGroup, [WebViewBridgeEngine? engine]) =>
      (engine ?? Microsandbox.requireDefaultEngine()).removeSnapshot(nameOrGroup);
}

/// Detached job metadata.
class JobInfo {
  final String id;
  final String state;
  final int? exitCode;

  const JobInfo({required this.id, required this.state, this.exitCode});

  factory JobInfo.fromJson(Map<String, dynamic> json) => JobInfo(
        id: (json['id'] as String?) ?? '',
        state: (json['state'] as String?) ?? 'running',
        exitCode: (json['exitCode'] as num?)?.toInt(),
      );
}

/// Paginated list of detached jobs.
class JobPage {
  final List<JobInfo> jobs;
  final String? nextCursor;

  const JobPage({required this.jobs, this.nextCursor});

  factory JobPage.fromJson(Map<String, dynamic> json) {
    final raw = (json['jobs'] as List<dynamic>?) ?? (json['items'] as List<dynamic>?) ?? const [];
    return JobPage(
      jobs: raw.map((e) => JobInfo.fromJson(e as Map<String, dynamic>)).toList(),
      nextCursor: json['nextCursor'] as String?,
    );
  }
}

/// Builder for `sandbox.listJobsWith(...)`.
class JobListBuilder {
  bool _includeAll = false;
  int _limit = 50;
  String? _cursor;

  JobListBuilder all([bool includeAll = true]) {
    _includeAll = includeAll;
    return this;
  }

  JobListBuilder limit(int value) {
    _limit = value;
    return this;
  }

  JobListBuilder cursor(String value) {
    _cursor = value;
    return this;
  }

  bool get includeAll => _includeAll;
  int get limitValue => _limit;
  String? get cursorValue => _cursor;
}

/// Options for reading detached job logs.
class JobLogOptions {
  final int? tail;
  final int? since;

  const JobLogOptions({this.tail, this.since});

  Map<String, dynamic> toJson() => {
        if (tail != null) 'tail': tail,
        if (since != null) 'since': since,
      };
}

/// Single log entry from a detached job.
class JobLogEntry {
  final String stream;
  final int timestamp;
  final String line;

  const JobLogEntry({required this.stream, required this.timestamp, required this.line});

  factory JobLogEntry.fromJson(Map<String, dynamic> json) => JobLogEntry(
        stream: (json['stream'] as String?) ?? (json['source'] as String?) ?? 'stdout',
        timestamp: (json['timestamp'] as num?)?.toInt() ?? 0,
        line: (json['line'] as String?) ?? (json['text'] as String?) ?? '',
      );
}

/// Handle to a detached background job inside a [Sandbox].
class Job {
  final JobInfo info;
  final String sandboxId;
  final WebViewBridgeEngine engine;

  const Job({required this.info, required this.sandboxId, required this.engine});

  String get id => info.id;

  Future<JobInfo> inspect() => engine.inspectJob(sandboxId, id);
  Future<int> wait() => engine.waitJob(sandboxId, id);
  Future<void> signal(int sig) => engine.signalJob(sandboxId, id, sig);
  Future<void> kill() => engine.killJob(sandboxId, id);
  Future<List<JobLogEntry>> logs([JobLogOptions options = const JobLogOptions()]) =>
      engine.jobLogs(sandboxId, id, options);
}

/// Cloud Service status.
enum ServiceStatus {
  enabled('enabled'),
  disabled('disabled'),
  detached('detached'),
  unknown('unknown');

  final String wireValue;
  const ServiceStatus(this.wireValue);

  static ServiceStatus fromWire(String? raw) {
    for (final s in values) {
      if (s.wireValue == raw) return s;
    }
    return ServiceStatus.unknown;
  }
}

/// Target sandbox and port for a Cloud Service.
class ServiceTarget {
  final String sandbox;
  final int port;

  const ServiceTarget({required this.sandbox, required this.port});

  factory ServiceTarget.fromJson(Map<String, dynamic> json) => ServiceTarget(
        sandbox: (json['sandbox'] as String?) ?? '',
        port: (json['port'] as num?)?.toInt() ?? 0,
      );

  Map<String, dynamic> toJson() => {
        'sandbox': sandbox,
        'port': port,
      };
}

/// Metadata for a Managed Cloud Service.
class ServiceInfo {
  final String slug;
  final String url;
  final ServiceStatus status;
  final ServiceTarget? target;
  final String createdAt;
  final String updatedAt;

  const ServiceInfo({
    required this.slug,
    required this.url,
    required this.status,
    required this.target,
    required this.createdAt,
    required this.updatedAt,
  });

  factory ServiceInfo.fromJson(Map<String, dynamic> json) {
    final rawTarget = json['target'];
    return ServiceInfo(
      slug: (json['slug'] as String?) ?? '',
      url: (json['url'] as String?) ?? '',
      status: ServiceStatus.fromWire(json['status'] as String?),
      target: rawTarget is Map<String, dynamic> ? ServiceTarget.fromJson(rawTarget) : null,
      createdAt: (json['createdAt'] as String?) ?? '',
      updatedAt: (json['updatedAt'] as String?) ?? '',
    );
  }
}

/// Paginated list of Cloud Services.
class ServicePage {
  final List<ServiceInfo> services;
  final String? nextCursor;

  const ServicePage({
    required this.services,
    this.nextCursor,
  });

  factory ServicePage.fromJson(Map<String, dynamic> json) {
    final rawServices = (json['services'] as List<dynamic>?) ?? const [];
    return ServicePage(
      services: rawServices
          .map((e) => ServiceInfo.fromJson(e as Map<String, dynamic>))
          .toList(),
      nextCursor: json['nextCursor'] as String?,
    );
  }
}
