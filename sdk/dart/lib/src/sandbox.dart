import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'builders.dart';
import 'errors.dart';
import 'resources.dart';
import 'rust_ffi_stub.dart' if (dart.library.ffi) 'rust_ffi.dart';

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
  String stdout() => utf8.decode(stdoutBytes, allowMalformed: true);
  String stderr() => utf8.decode(stderrBytes, allowMalformed: true);
}

/// Unsolicited server-to-client notification pushed over `msb.v1`
/// (e.g. `msb.exec.event` for streaming PTY stdout/stderr/exit events).
class WebViewRpcEvent {
  final String event;
  final Map<String, dynamic> payload;

  const WebViewRpcEvent({required this.event, required this.payload});
}

/// Low-level `msb.v1` JSON-RPC bridge transport implemented by `microsandbox_flutter`
/// native platform plugins (iOS `WKWebViewEngine`, Android `AndroidWebViewEngine`,
/// Flutter Web `@microsandbox/wasm`) or in-memory test doubles.
abstract class WebViewRpcChannel {
  Future<Map<String, dynamic>> call(String method, Map<String, dynamic> params);

  /// Optional push-event stream for streaming PTY execution (`msb.exec.event`).
  Stream<WebViewRpcEvent> get events => const Stream.empty();
}

/// Handle to an interactive streaming execution or PTY session.
class ExecHandle {
  final String streamId;
  final Stream<ExecEvent> events;
  final Future<int> _exitFuture;
  final WebViewBridgeEngine _engine;

  ExecHandle({
    required this.streamId,
    required this.events,
    required Future<int> exitFuture,
    required WebViewBridgeEngine engine,
  })  : _exitFuture = exitFuture,
        _engine = engine;

  Future<void> writeStdin(Uint8List data) => _engine.execStdin(streamId, data);

  Future<void> writeStdinString(String text) =>
      writeStdin(Uint8List.fromList(utf8.encode(text)));

  Future<void> closeStdin() => _engine.execStdinClose(streamId);

  Future<void> resize(int rows, int cols) => _engine.execResize(streamId, rows, cols);

  Future<void> signal(int sig) => _engine.execSignal(streamId, sig);

  Future<void> kill() => _engine.execKill(streamId);

  /// Wait for the command to finish and return its exit code.
  /// Safe to call alongside listening to [events].
  Future<int> wait() => _exitFuture;
}

/// Global default engine holder so callers can use `Sandbox.builder(...).create()`,
/// `Sandbox.builder(...).create()`, `Sandbox.restore(...)`, and `Volume.builder(...).create()` without
/// manually threading a [WebViewBridgeEngine] everywhere.
abstract final class Microsandbox {
  static WebViewBridgeEngine? _defaultEngine;
  static WebViewBridgeEngine Function()? _defaultEngineFactory;

  static WebViewBridgeEngine? get defaultEngine => _defaultEngine;

  static void setDefaultEngine(WebViewBridgeEngine? engine) {
    _defaultEngine = engine;
  }

  /// Register a lazy factory used when no explicit engine has been configured
  /// (used by `microsandbox_flutter` auto-initialization on iOS, Android, and Web).
  static void registerDefaultEngineFactory(WebViewBridgeEngine Function()? factory) {
    _defaultEngineFactory = factory;
  }

  static WebViewBridgeEngine requireDefaultEngine() {
    final existing = _defaultEngine;
    if (existing != null) return existing;
    final factory = _defaultEngineFactory;
    if (factory != null) {
      final created = factory();
      _defaultEngine = created;
      return created;
    }
    throw const MicrosandboxException(
      MicrosandboxErrorCode.invalidConfig,
      'No default WebViewBridgeEngine configured. In Flutter apps, import package:microsandbox_flutter/microsandbox_flutter.dart (auto-registered on iOS, Android, and Web), or call Microsandbox.setDefaultEngine(...).',
    );
  }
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
      defaultShell: config.shell,
    );
  }

  Future<void> pause(String sandboxId) async {
    await channel.call('msb.sandbox.pause', {'sandboxId': sandboxId});
  }

  Future<void> resume(String sandboxId) async {
    await channel.call('msb.sandbox.resume', {'sandboxId': sandboxId});
  }

  Future<void> kill(String sandboxId) async {
    await channel.call('msb.sandbox.kill', {'sandboxId': sandboxId});
  }

  Future<Map<String, dynamic>> modify(
    String sandboxId,
    Map<String, dynamic> options,
  ) async {
    return channel.call('msb.sandbox.modify', {
      'sandboxId': sandboxId,
      ...options,
    });
  }

  Future<Sandbox> restoreSnapshot(
    String snapshotId, {
    String? name,
    String? image,
    Map<String, String>? env,
    Map<String, String>? labels,
    bool disableNetwork = false,
  }) async {
    final reply = await channel.call('msb.snapshot.restore', {
      'snapshot': snapshotId,
      if (name != null) 'name': name,
      if (image != null) 'image': image,
      if (env != null && env.isNotEmpty) 'env': env,
      if (labels != null && labels.isNotEmpty) 'labels': labels,
      if (disableNetwork) 'disableNetwork': true,
    });
    return Sandbox(
      id: (reply['sandboxId'] as String?) ?? name ?? snapshotId,
      name: (reply['name'] as String?) ?? name ?? snapshotId,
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

  Future<Sandbox> fork(String sandboxId, String newName, {String? defaultShell}) async {
    rustCore?.validateSandboxName(newName);
    final reply = await channel.call('msb.sandbox.fork', {
      'sandboxId': sandboxId,
      'newName': newName,
    });
    return Sandbox(
      id: (reply['sandboxId'] as String?) ?? newName,
      name: (reply['name'] as String?) ?? newName,
      engine: this,
      defaultShell: defaultShell,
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

  Future<ExecHandle> execStream(
    String sandboxId,
    String cmd, [
    List<String> args = const [],
    Map<String, dynamic>? options,
  ]) async {
    final controller = StreamController<ExecEvent>();
    final exitCompleter = Completer<int>();
    String? activeStreamId;
    var eventsCancelled = false;
    final buffered = <Map<String, dynamic>>[];
    StreamSubscription<WebViewRpcEvent>? sub;

    void handlePayload(Map<String, dynamic> payload) {
      final ev = ExecEvent.fromJson(payload);
      if (!eventsCancelled && !controller.isClosed) {
        controller.add(ev);
      }
      if (ev.kind == 'exited') {
        if (!exitCompleter.isCompleted) {
          exitCompleter.complete(ev.code ?? 0);
        }
        sub?.cancel();
        if (!controller.isClosed) {
          controller.close();
        }
      } else if (ev.kind == 'error') {
        if (!exitCompleter.isCompleted) {
          exitCompleter.completeError(
            MicrosandboxException(
              MicrosandboxErrorCode.execFailed,
              ev.message ?? 'exec stream failed',
            ),
          );
        }
        sub?.cancel();
        if (!controller.isClosed) {
          controller.close();
        }
      }
    }

    // Subscribe BEFORE invoking `msb.exec.streamStart` so fast commands cannot
    // lose early events between reply and listener registration.
    sub = channel.events.listen(
      (msg) {
        if (msg.event != 'msb.exec.event') return;
        if (activeStreamId == null) {
          buffered.add(msg.payload);
          return;
        }
        if (msg.payload['streamId'] == activeStreamId) {
          handlePayload(msg.payload);
        }
      },
      onDone: () {
        if (!exitCompleter.isCompleted) {
          exitCompleter.completeError(
            const MicrosandboxException(
              MicrosandboxErrorCode.runtime,
              'exec event stream closed before process exited',
            ),
          );
        }
        if (!controller.isClosed) {
          controller.close();
        }
      },
    );

    try {
      final reply = await channel.call('msb.exec.streamStart', {
        'sandboxId': sandboxId,
        'cmd': cmd,
        'args': args,
        if (options != null) 'options': options,
      });
      final streamId = (reply['streamId'] as String?) ?? '';
      if (streamId.isEmpty) {
        throw const MicrosandboxException(
          MicrosandboxErrorCode.protocol,
          'msb.exec.streamStart reply missing streamId',
        );
      }
      activeStreamId = streamId;
      for (final payload in buffered) {
        if (payload['streamId'] == streamId) {
          handlePayload(payload);
        }
      }
      buffered.clear();
      // Keep `sub` alive even if the caller stops listening to `events` so
      // `wait()` still observes the terminal `exited` / `error` event.
      controller.onCancel = () {
        eventsCancelled = true;
      };
      return ExecHandle(
        streamId: streamId,
        events: controller.stream,
        exitFuture: exitCompleter.future,
        engine: this,
      );
    } catch (_) {
      await sub.cancel();
      await controller.close();
      rethrow;
    }
  }

  Future<void> execStdin(String streamId, Uint8List data) async {
    await channel.call('msb.exec.stdin', {
      'streamId': streamId,
      'dataBase64': base64Encode(data),
    });
  }

  Future<void> execStdinClose(String streamId) async {
    await channel.call('msb.exec.stdinClose', {'streamId': streamId});
  }

  Future<void> execResize(String streamId, int rows, int cols) async {
    await channel.call('msb.exec.resize', {
      'streamId': streamId,
      'rows': rows,
      'cols': cols,
    });
  }

  Future<void> execSignal(String streamId, int sig) async {
    await channel.call('msb.exec.signal', {'streamId': streamId, 'signal': sig});
  }

  Future<void> execKill(String streamId) async {
    await channel.call('msb.exec.kill', {'streamId': streamId});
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
    final infoJson = (reply['info'] as Map<String, dynamic>?) ?? reply;
    return Job(info: JobInfo.fromJson(infoJson), sandboxId: sandboxId, engine: this);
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
  Future<String> readToString(String path) async =>
      utf8.decode(await read(path), allowMalformed: true);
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
  final String? defaultShell;

  const Sandbox({
    required this.id,
    required this.name,
    required this.engine,
    this.defaultShell,
  });

  static SandboxBuilder builder([String name = 'sandbox']) => SandboxBuilder(name);
  static Future<List<SandboxInfo>> list([WebViewBridgeEngine? engine]) =>
      (engine ?? Microsandbox.requireDefaultEngine()).listSandboxes();
  static Future<void> remove(String name, [WebViewBridgeEngine? engine]) =>
      (engine ?? Microsandbox.requireDefaultEngine()).removeSandbox(name);
  static Future<Sandbox> restore(
    String snapshotId, {
    String? name,
    String? image,
    Map<String, String>? env,
    Map<String, String>? labels,
    bool disableNetwork = false,
    WebViewBridgeEngine? engine,
  }) =>
      (engine ?? Microsandbox.requireDefaultEngine()).restoreSnapshot(
        snapshotId,
        name: name,
        image: image,
        env: env,
        labels: labels,
        disableNetwork: disableNetwork,
      );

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

  Future<ExecHandle> execStream(String cmd, [List<String> args = const []]) =>
      engine.execStream(id, cmd, args);

  Future<ExecHandle> execStreamWith(
    String cmd,
    ExecOptionsBuilder Function(ExecOptionsBuilder) configure,
  ) {
    final opts = configure(ExecOptionsBuilder()).toJson();
    final args = (opts['args'] as List<dynamic>?)?.cast<String>() ?? const <String>[];
    return engine.execStream(id, cmd, args, opts);
  }

  Future<ExecOutput> shell(String script) {
    final configured = defaultShell;
    final sh = (configured != null && configured.isNotEmpty) ? configured : '/bin/sh';
    return engine.exec(id, sh, ['-c', script]);
  }

  Future<Job> execDetached(String cmd, [List<String> args = const []]) =>
      engine.startJob(id, cmd, args);

  SandboxFsOps fs() => SandboxFsOps(id, engine);

  Future<SandboxInfo> info() => engine.sandboxInfo(id);
  Future<SandboxMetrics> metrics() => engine.sandboxMetrics(id);
  Future<SnapshotMetadata> snapshot(String group) => engine.snapshot(id, group);
  Future<Sandbox> fork(String newName) => engine.fork(id, newName, defaultShell: defaultShell);
  Future<void> pause() => engine.pause(id);
  Future<void> resume() => engine.resume(id);
  Future<Map<String, dynamic>> modify(Map<String, dynamic> options) =>
      engine.modify(id, options);

  Future<void> stop() => engine.stop(id);
  Future<void> kill() => engine.kill(id);
  Future<void> destroy() => engine.destroy(id);
}
