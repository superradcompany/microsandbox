import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'builders.dart';
import 'resources.dart';
import 'rust_ffi.dart';

/// Result of a completed command execution inside a sandbox.
class ExecOutput {
  final int code;
  final Uint8List stdoutBytes;
  final Uint8List stderrBytes;

  const ExecOutput({
    required this.code,
    required this.stdoutBytes,
    required this.stderrBytes,
  });

  bool get success => code == 0;
  String stdout() => utf8.decode(stdoutBytes);
  String stderr() => utf8.decode(stderrBytes);
}

/// Low-level `msb.v1` JSON-RPC bridge transport implemented by Flutter WebView
/// plugins (`webview_flutter`, `flutter_inappwebview`) or in-memory test doubles.
abstract interface class WebViewRpcChannel {
  Future<Map<String, dynamic>> call(String method, Map<String, dynamic> params);
}

/// Pluggable engine backing [Sandbox], [Volume], [SnapshotMetadata], and [Job]
/// in Dart / Flutter.
///
/// Validates sandbox and volume configs through [RustCore] (`sdk/rust`) before
/// dispatching `msb.v1` RPCs to the embedded WebView runtime.
class WebViewBridgeEngine {
  final WebViewRpcChannel channel;
  final RustCore? rustCore;

  WebViewBridgeEngine(this.channel, {this.rustCore});

  Future<Sandbox> create(SandboxConfig config) async {
    rustCore?.buildSandboxConfig(config);
    final reply = await channel.call('msb.sandbox.create', {'config': config.toJson()});
    return Sandbox(
      id: (reply['sandboxId'] as String?) ?? config.name,
      name: (reply['name'] as String?) ?? config.name,
      engine: this,
    );
  }

  Future<List<SandboxInfo>> listSandboxes() async {
    final reply = await channel.call('msb.sandbox.list', const {});
    final items = (reply['items'] as List<dynamic>?) ?? const [];
    return items.map((e) => SandboxInfo.fromJson(e as Map<String, dynamic>)).toList();
  }

  Future<void> removeSandbox(String name) async {
    await channel.call('msb.sandbox.remove', {'name': name});
  }

  Future<SandboxInfo> sandboxInfo(String sandboxId) async {
    final reply = await channel.call('msb.sandbox.info', {'sandboxId': sandboxId});
    return SandboxInfo.fromJson(reply);
  }

  Future<SandboxMetrics> sandboxMetrics(String sandboxId) async {
    final reply = await channel.call('msb.sandbox.metrics', {'sandboxId': sandboxId});
    return SandboxMetrics.fromJson(reply);
  }

  Future<SnapshotMetadata> snapshot(String sandboxId, String group) async {
    final reply = await channel.call('msb.sandbox.snapshot', {
      'sandboxId': sandboxId,
      'group': group,
    });
    return SnapshotMetadata.fromJson(reply);
  }

  Future<Sandbox> fork(String sandboxId, String newName) async {
    rustCore?.validateSandboxName(newName);
    final reply = await channel.call('msb.sandbox.fork', {
      'sandboxId': sandboxId,
      'newName': newName,
    });
    return Sandbox(
      id: (reply['sandboxId'] as String?) ?? newName,
      name: (reply['name'] as String?) ?? newName,
      engine: this,
    );
  }

  Future<ExecOutput> exec(
    String sandboxId,
    String cmd, [
    List<String> args = const [],
    Map<String, dynamic>? options,
  ]) async {
    final reply = await channel.call('msb.exec.run', {
      'sandboxId': sandboxId,
      'cmd': cmd,
      'args': args,
      if (options != null) 'options': options,
    });
    return ExecOutput(
      code: (reply['code'] as num?)?.toInt() ?? 0,
      stdoutBytes: base64Decode((reply['stdoutBase64'] as String?) ?? ''),
      stderrBytes: base64Decode((reply['stderrBase64'] as String?) ?? ''),
    );
  }

  Future<ExecOutput> execDefault(String sandboxId, [Map<String, dynamic>? options]) async {
    final reply = await channel.call('msb.exec.default', {
      'sandboxId': sandboxId,
      if (options != null) 'options': options,
    });
    return ExecOutput(
      code: (reply['code'] as num?)?.toInt() ?? 0,
      stdoutBytes: base64Decode((reply['stdoutBase64'] as String?) ?? ''),
      stderrBytes: base64Decode((reply['stderrBase64'] as String?) ?? ''),
    );
  }

  Future<Job> startJob(
    String sandboxId,
    String cmd, [
    List<String> args = const [],
    Map<String, dynamic>? options,
  ]) async {
    final reply = await channel.call('msb.job.start', {
      'sandboxId': sandboxId,
      'cmd': cmd,
      'args': args,
      if (options != null) 'options': options,
    });
    return Job(info: JobInfo.fromJson(reply), sandboxId: sandboxId, engine: this);
  }

  Future<JobInfo> inspectJob(String sandboxId, String jobId) async {
    final reply = await channel.call('msb.job.inspect', {'sandboxId': sandboxId, 'jobId': jobId});
    return JobInfo.fromJson(reply);
  }

  Future<int> waitJob(String sandboxId, String jobId) async {
    final reply = await channel.call('msb.job.wait', {'sandboxId': sandboxId, 'jobId': jobId});
    return (reply['code'] as num?)?.toInt() ?? 0;
  }

  Future<void> signalJob(String sandboxId, String jobId, int sig) async {
    await channel.call('msb.job.signal', {'sandboxId': sandboxId, 'jobId': jobId, 'signal': sig});
  }

  Future<void> killJob(String sandboxId, String jobId) async {
    await channel.call('msb.job.kill', {'sandboxId': sandboxId, 'jobId': jobId});
  }

  Future<Uint8List> fsRead(String sandboxId, String path) async {
    final reply = await channel.call('msb.fs.read', {'sandboxId': sandboxId, 'path': path});
    return base64Decode((reply['dataBase64'] as String?) ?? '');
  }

  Future<void> fsWrite(String sandboxId, String path, Uint8List data) async {
    await channel.call('msb.fs.write', {
      'sandboxId': sandboxId,
      'path': path,
      'dataBase64': base64Encode(data),
    });
  }

  Future<List<FsEntry>> fsList(String sandboxId, String path) async {
    final reply = await channel.call('msb.fs.list', {'sandboxId': sandboxId, 'path': path});
    final items = (reply['entries'] as List<dynamic>?) ?? const [];
    return items.map((e) => FsEntry.fromJson(e as Map<String, dynamic>)).toList();
  }

  Future<void> fsMkdir(String sandboxId, String path) async {
    await channel.call('msb.fs.mkdir', {'sandboxId': sandboxId, 'path': path});
  }

  Future<void> fsRemove(String sandboxId, String path) async {
    await channel.call('msb.fs.remove', {'sandboxId': sandboxId, 'path': path});
  }

  Future<void> fsRemoveDir(String sandboxId, String path) async {
    await channel.call('msb.fs.removeDir', {'sandboxId': sandboxId, 'path': path});
  }

  Future<void> fsCopy(String sandboxId, String from, String to) async {
    await channel.call('msb.fs.copy', {'sandboxId': sandboxId, 'from': from, 'to': to});
  }

  Future<void> fsRename(String sandboxId, String from, String to) async {
    await channel.call('msb.fs.rename', {'sandboxId': sandboxId, 'from': from, 'to': to});
  }

  Future<FsMetadata> fsStat(String sandboxId, String path) async {
    final reply = await channel.call('msb.fs.stat', {'sandboxId': sandboxId, 'path': path});
    return FsMetadata.fromJson(reply);
  }

  Future<bool> fsExists(String sandboxId, String path) async {
    final reply = await channel.call('msb.fs.exists', {'sandboxId': sandboxId, 'path': path});
    return (reply['exists'] as bool?) ?? false;
  }

  Future<Volume> createVolume(Map<String, dynamic> spec) async {
    rustCore?.buildVolumeConfig(spec);
    final reply = await channel.call('msb.volume.create', spec);
    return Volume(info: VolumeInfo.fromJson(reply), engine: this);
  }

  Future<List<Volume>> listVolumes() async {
    final reply = await channel.call('msb.volume.list', const {});
    final items = (reply['items'] as List<dynamic>?) ?? const [];
    return items
        .map((e) => Volume(info: VolumeInfo.fromJson(e as Map<String, dynamic>), engine: this))
        .toList();
  }

  Future<void> removeVolume(String name) async {
    await channel.call('msb.volume.remove', {'name': name});
  }

  Future<void> stop(String sandboxId) async {
    await channel.call('msb.sandbox.stop', {'sandboxId': sandboxId});
  }

  Future<void> destroy(String sandboxId) async {
    await channel.call('msb.sandbox.destroy', {'sandboxId': sandboxId});
  }
}

/// Guest filesystem operations for a running [Sandbox].
class SandboxFsOps {
  final String _sandboxId;
  final WebViewBridgeEngine _engine;

  const SandboxFsOps(this._sandboxId, this._engine);

  Future<Uint8List> read(String path) => _engine.fsRead(_sandboxId, path);
  Future<String> readToString(String path) async => utf8.decode(await read(path));
  Future<void> write(String path, Uint8List data) => _engine.fsWrite(_sandboxId, path, data);
  Future<void> writeString(String path, String text) =>
      write(path, Uint8List.fromList(utf8.encode(text)));
  Future<List<FsEntry>> list(String path) => _engine.fsList(_sandboxId, path);
  Future<void> mkdir(String path) => _engine.fsMkdir(_sandboxId, path);
  Future<void> remove(String path) => _engine.fsRemove(_sandboxId, path);
  Future<void> removeDir(String path) => _engine.fsRemoveDir(_sandboxId, path);
  Future<void> copy(String from, String to) => _engine.fsCopy(_sandboxId, from, to);
  Future<void> rename(String from, String to) => _engine.fsRename(_sandboxId, from, to);
  Future<FsMetadata> stat(String path) => _engine.fsStat(_sandboxId, path);
  Future<bool> exists(String path) => _engine.fsExists(_sandboxId, path);
}

/// High-level handle to a running Microsandbox in Dart / Flutter.
class Sandbox {
  final String id;
  final String name;
  final WebViewBridgeEngine engine;

  const Sandbox({
    required this.id,
    required this.name,
    required this.engine,
  });

  static SandboxBuilder builder([String name = 'sandbox']) => SandboxBuilder(name);
  static Future<List<SandboxInfo>> list(WebViewBridgeEngine engine) => engine.listSandboxes();
  static Future<void> remove(String name, WebViewBridgeEngine engine) => engine.removeSandbox(name);

  Future<ExecOutput> exec(String cmd, [List<String> args = const []]) =>
      engine.exec(id, cmd, args);

  Future<ExecOutput> execWith(
    String cmd,
    ExecOptionsBuilder Function(ExecOptionsBuilder) configure,
  ) {
    final opts = configure(ExecOptionsBuilder()).toJson();
    final args = (opts['args'] as List<dynamic>?)?.cast<String>() ?? const <String>[];
    return engine.exec(id, cmd, args, opts);
  }

  Future<ExecOutput> execDefault() => engine.execDefault(id);

  Future<ExecOutput> shell(String script) => engine.exec(id, '/bin/sh', ['-c', script]);

  Future<Job> execDetached(String cmd, [List<String> args = const []]) =>
      engine.startJob(id, cmd, args);

  SandboxFsOps fs() => SandboxFsOps(id, engine);

  Future<SandboxInfo> info() => engine.sandboxInfo(id);
  Future<SandboxMetrics> metrics() => engine.sandboxMetrics(id);
  Future<SnapshotMetadata> snapshot(String group) => engine.snapshot(id, group);
  Future<Sandbox> fork(String newName) => engine.fork(id, newName);

  Future<void> stop() => engine.stop(id);
  Future<void> destroy() => engine.destroy(id);
}
