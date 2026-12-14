import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:microsandbox/microsandbox.dart';
import 'package:test/test.dart';

/// Spawns a Node subprocess hosting `@microsandbox/wasm`'s real
/// `WebViewRuntimeHost` backed by a live Alpine Linux Wasm VM, speaking
/// newline-delimited JSON over stdio.
class _LiveNodeWebViewRpcChannel extends WebViewRpcChannel {
  final Process _proc;
  final Map<int, Completer<Map<String, dynamic>>> _pending = {};
  final StreamController<WebViewRpcEvent> _events =
      StreamController<WebViewRpcEvent>.broadcast();
  final Completer<void> _ready = Completer<void>();
  int _nextId = 1;

  _LiveNodeWebViewRpcChannel._(this._proc) {
    _proc.stdout
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .listen(_onLine, onDone: _onDone);
    _proc.stderr
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .listen((line) {
      stderr.writeln('[wasm-host] $line');
    });
  }

  static Future<_LiveNodeWebViewRpcChannel> start(String repoRoot) async {
    const bridgeScript = r'''
import readline from "node:readline";
import { fetchDistro, openDistroDisk } from "unkernel";
import { WebViewRuntimeHost } from "./dist/webview-host.js";
import "./dist/node.js";

const distroPath = await fetchDistro("alpine", {
  releaseUrl:
    process.env.UNKERNEL_RELEASE_URL ||
    "https://github.com/pithings/unkernel/releases/download/v0.3.0-261208-e33fa0c/",
});
const rootDisk = await openDistroDisk(distroPath);
const snapshotDisk = new Map();
let hostListener = null;

const channel = {
  sendToNative(msg) {
    if (msg.dir === "host") {
      const { id, method, params = {} } = msg;
      queueMicrotask(() => {
        if (method === "store.save") {
          snapshotDisk.set(params.id, params.data);
          hostListener?.({ dir: "host-reply", id, result: {} });
        } else if (method === "store.load") {
          hostListener?.({
            dir: "host-reply",
            id,
            result: { data: snapshotDisk.get(params.id) ?? null },
          });
        } else if (method === "store.remove") {
          snapshotDisk.delete(params.id);
          hostListener?.({ dir: "host-reply", id, result: {} });
        } else {
          hostListener?.({ dir: "host-reply", id, result: {} });
        }
      });
      return;
    }
    if (msg.dir === "sdk-reply" || msg.dir === "sdk-event") {
      process.stdout.write(JSON.stringify(msg) + "\n");
    }
  },
  onFromNative(handler) {
    hostListener = handler;
    return () => {
      if (hostListener === handler) hostListener = null;
    };
  },
};

const host = new WebViewRuntimeHost(channel, {
  rootDiskResolver: () => rootDisk,
});

process.stdout.write(JSON.stringify({ dir: "ready" }) + "\n");

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  if (!line.trim()) return;
  const req = JSON.parse(line);
  hostListener?.(req);
});
rl.on("close", () => {
  host.close();
  process.exit(0);
});
''';

    final proc = await Process.start(
      'node',
      ['--input-type=module', '-e', bridgeScript],
      workingDirectory: '$repoRoot/packages/wasm',
    );
    final channel = _LiveNodeWebViewRpcChannel._(proc);
    await channel._ready.future.timeout(const Duration(seconds: 60));
    return channel;
  }

  void _onLine(String line) {
    if (line.trim().isEmpty) return;
    final dynamic decoded;
    try {
      decoded = jsonDecode(line);
    } catch (_) {
      return;
    }
    if (decoded is! Map) return;
    final msg = Map<String, dynamic>.from(decoded);
    final dir = msg['dir'];
    if (dir == 'ready') {
      if (!_ready.isCompleted) _ready.complete();
      return;
    }
    if (dir == 'sdk-reply') {
      final id = msg['id'] as int?;
      if (id == null) return;
      final completer = _pending.remove(id);
      if (completer == null) return;
      final err = msg['error'];
      if (err is Map) {
        completer.completeError(
          MicrosandboxException.fromWire(
            err['code'] as String?,
            err['message'] as String? ?? 'RPC error',
          ),
        );
      } else {
        final result = msg['result'];
        completer.complete(
          result is Map
              ? Map<String, dynamic>.from(result)
              : <String, dynamic>{},
        );
      }
      return;
    }
    if (dir == 'sdk-event') {
      final event = msg['event'] as String? ?? '';
      final params = msg['params'];
      if (event.isNotEmpty) {
        _events.add(
          WebViewRpcEvent(
            event: event,
            payload: params is Map
                ? Map<String, dynamic>.from(params)
                : const <String, dynamic>{},
          ),
        );
      }
    }
  }

  void _onDone() {
    if (!_ready.isCompleted) {
      _ready.completeError(StateError('wasm host exited before ready'));
    }
    for (final c in _pending.values) {
      if (!c.isCompleted) {
        c.completeError(StateError('wasm host closed'));
      }
    }
    _pending.clear();
    _events.close();
  }

  @override
  Future<Map<String, dynamic>> call(
    String method,
    Map<String, dynamic> params,
  ) {
    final id = _nextId++;
    final completer = Completer<Map<String, dynamic>>();
    _pending[id] = completer;
    _proc.stdin.writeln(jsonEncode({
      'id': id,
      'method': method,
      'params': params,
    }));
    return completer.future;
  }

  @override
  Stream<WebViewRpcEvent> get events => _events.stream;

  Future<void> close() async {
    await _proc.stdin.close();
    _proc.kill();
    await _proc.exitCode;
  }
}

void main() {
  test(
    'live E2E: Dart SDK drives real Alpine Linux Wasm VM (default engine, exec, fs, streaming PTY, suspend/resume)',
    () async {
      final repoRoot = Directory.current.parent.parent.path;
      final wasmDist = File('$repoRoot/packages/wasm/dist/webview-host.js');
      if (!wasmDist.existsSync()) {
        fail('Run `cd packages/wasm && npm run build` before running live E2E');
      }

      final channel = await _LiveNodeWebViewRpcChannel.start(repoRoot);
      final engine = WebViewBridgeEngine(channel);
      Microsandbox.setDefaultEngine(engine);

      Sandbox? active;
      try {
        // 1. Zero-explicit-engine creation via Microsandbox global default engine.
        final sb = await Sandbox.builder('dart-live-e2e')
            .image('alpine')
            .memory(128.mib)
            .disableNetwork()
            .create();
        active = sb;

        // 2. Buffered exec on real Linux kernel.
        final uname = await sb.exec('uname', ['-a']);
        expect(uname.success, isTrue);
        expect(uname.stdout(), contains('Linux'));
        expect(uname.stdout(), contains('aarch64'));

        // 3. Guest filesystem read/write/exists.
        final fs = sb.fs();
        await fs.writeString('/tmp/dart-e2e.txt', 'hello-from-live-dart');
        expect(await fs.exists('/tmp/dart-e2e.txt'), isTrue);
        expect(await fs.readToString('/tmp/dart-e2e.txt'), 'hello-from-live-dart');

        // 4. Live streaming PTY session (stdin + resize + stdout events + wait).
        final pty = await sb.execStreamWith(
          'sh',
          (e) => e.tty(true).ttySize(24, 80),
        );
        final outBuf = StringBuffer();
        final sub = pty.events.listen((ev) {
          if (ev.isStdout && ev.text != null) {
            outBuf.write(ev.text);
          }
        });
        await pty.resize(30, 100);
        await pty.writeStdinString('echo DART_LIVE_PTY_OK\nexit 0\n');
        final exitCode = await pty.wait().timeout(const Duration(seconds: 20));
        await sub.cancel();
        expect(exitCode, 0);
        expect(outBuf.toString(), contains('DART_LIVE_PTY_OK'));

        // 4b. Cancelling the events listener early must NOT prevent wait() from resolving.
        final ptyCancel = await sb.execStreamWith(
          'sh',
          (e) => e.tty(true).ttySize(24, 80),
        );
        final earlySub = ptyCancel.events.listen((_) {});
        await earlySub.cancel();
        await ptyCancel.writeStdinString('exit 7\n');
        final earlyExit = await ptyCancel.wait().timeout(const Duration(seconds: 20));
        expect(earlyExit, 7);

        // 5. Live suspend + resume preserving guest state across VM restart.
        await fs.writeString('/tmp/survived.txt', 'checkpoint-state-42');
        final suspended = await sb.suspend(snapshotId: 'dart-e2e-snap');
        expect(suspended.snapshotId, 'dart-e2e-snap');
        expect(suspended.bytes, greaterThan(0));
        active = null;

        final resumed = await Sandbox.builder('dart-live-e2e')
            .image('alpine')
            .memory(128.mib)
            .disableNetwork()
            .resume(snapshotId: 'dart-e2e-snap');
        active = resumed;

        expect(
          await resumed.fs().readToString('/tmp/survived.txt'),
          'checkpoint-state-42',
        );
        final check = await resumed.exec('echo', ['resumed-ok']);
        expect(check.stdout().trim(), 'resumed-ok');
      } finally {
        if (active != null) {
          await active.destroy();
        }
        Microsandbox.setDefaultEngine(null);
        await channel.close();
      }
    },
    timeout: const Timeout(Duration(seconds: 90)),
  );
}
