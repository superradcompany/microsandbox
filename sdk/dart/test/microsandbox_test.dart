import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:microsandbox/microsandbox.dart';
import 'package:test/test.dart';

class _MockChannel extends WebViewRpcChannel {
  final List<String> methods = [];
  final List<Map<String, dynamic>> calls = [];
  final StreamController<WebViewRpcEvent> _events = StreamController<WebViewRpcEvent>.broadcast();

  @override
  Stream<WebViewRpcEvent> get events => _events.stream;

  @override
  Future<Map<String, dynamic>> call(String method, Map<String, dynamic> params) async {
    methods.add(method);
    calls.add({'method': method, 'params': params});
    switch (method) {
      case 'msb.sandbox.create':
        final cfg = params['config'] as Map<String, dynamic>;
        return {'sandboxId': 'sbx-dart-1', 'name': cfg['name']};
      case 'msb.sandbox.resume':
        final cfg = params['config'] as Map<String, dynamic>;
        return {'sandboxId': 'sbx-dart-resumed', 'name': cfg['name']};
      case 'msb.sandbox.suspend':
        return {'snapshotId': params['snapshotId'] ?? 'dart-demo', 'bytes': 65536};
      case 'msb.exec.run':
        return {'code': 0, 'stdoutBase64': base64Encode(utf8.encode('hello-dart\n')), 'stderrBase64': ''};
      case 'msb.exec.streamStart':
        Future.microtask(() {
          _events.add(const WebViewRpcEvent(
            event: 'msb.exec.event',
            payload: {'streamId': 'stream-1', 'kind': 'started', 'pid': 42},
          ));
          _events.add(WebViewRpcEvent(
            event: 'msb.exec.event',
            payload: {
              'streamId': 'stream-1',
              'kind': 'stdout',
              'dataBase64': base64Encode(utf8.encode('pty-ready\n')),
            },
          ));
        });
        return {'streamId': 'stream-1'};
      case 'msb.exec.stdinClose':
        Future.microtask(() {
          _events.add(const WebViewRpcEvent(
            event: 'msb.exec.event',
            payload: {'streamId': 'stream-1', 'kind': 'exited', 'code': 0},
          ));
        });
        return {};
      case 'msb.fs.read':
        return {'dataBase64': base64Encode(utf8.encode('content'))};
      case 'msb.volume.create':
        return {'id': 'vol-dart-1', 'name': params['name'], 'kind': params['kind']};
      default:
        return {};
    }
  }

  Future<void> close() => _events.close();
}

void main() {
  test('portable network policy defaults', () {
    final file = File('../../packages/protocol-fixtures/portable-v1.json');
    final fixture = jsonDecode(file.readAsStringSync());
    final job = JobInfo.fromJson(fixture['job']);
    expect(job.id, 'job-1');
    expect(job.state, 'running');
    final defaults = fixture['policies'][0];
    final policy = NetworkPolicy.builder().build();
    expect(policy.defaultIngress, defaults['defaultIngress']);
    expect(policy.defaultEgress, defaults['defaultEgress']);
  });

  test('SandboxBuilder serializes msb.v1 wire JSON and drives WebViewBridgeEngine', () async {
    final cfg = Sandbox.builder('dart-demo')
        .image('alpine')
        .cpus(2)
        .memory(Size.mib(256))
        .network((n) => n.policy(
              NetworkPolicy.builder()
                  .defaultDeny()
                  .egress((r) => r.tcp().port(443).allowDomain('pub.dev')),
            ))
        .build();

    final json = cfg.toJson();
    expect(json['name'], equals('dart-demo'));
    expect(json['cpus'], equals(2));
    expect(json['memoryMib'], equals(256));

    final channel = _MockChannel();
    final engine = WebViewBridgeEngine(channel);
    final sb = await engine.create(cfg);
    final out = await sb.exec('echo', ['hello-dart']);
    expect(out.success, isTrue);
    expect(out.stdout().trim(), equals('hello-dart'));
    final vol = await Volume.builder('dart-vol').quota(Size.mib(32)).create(engine);
    expect(vol.name, equals('dart-vol'));
    await sb.destroy();
    expect(channel.methods, containsAll(['msb.sandbox.create', 'msb.exec.run', 'msb.volume.create', 'msb.sandbox.destroy']));
    await channel.close();
  });

  test('Dart SDK supports default engine, suspend/resume, streaming PTY, and live secret rotation', () async {
    final channel = _MockChannel();
    Microsandbox.registerDefaultEngineFactory(() => WebViewBridgeEngine(channel));
    try {
      final sb = await Sandbox.builder('pty-demo').image('alpine').create();

      // Interactive streaming PTY session (stdout events, stdin, resize, signal, closeStdin, wait).
      final handle = await sb.execStreamWith('/bin/sh', (e) => e.tty().ttySize(24, 80));
      final chunks = <String>[];
      final done = Completer<int>();
      handle.events.listen((ev) {
        if (ev.kind == 'stdout' && ev.text != null) chunks.add(ev.text!);
        if (ev.kind == 'exited') done.complete(ev.code ?? -1);
      });
      await handle.writeStdinString('uname -a\n');
      await handle.resize(40, 120);
      await handle.signal(15);
      await handle.closeStdin();
      expect(await done.future, equals(0));
      expect(chunks.join(), contains('pty-ready'));

      // Live secret rotation.
      await sb.rotateSecret('API_KEY', 'sk-rotated');
      await sb.setSecretAllowedHosts('API_KEY', ['api.example.com']);
      await sb.removeSecret('API_KEY');

      // Suspend & resume via SandboxBuilder without passing engine explicitly.
      final susp = await sb.suspend();
      expect(susp.snapshotId, equals('pty-demo'));
      expect(susp.bytes, equals(65536));

      final resumed = await Sandbox.builder('pty-demo').image('alpine').resume();
      expect(resumed.id, equals('sbx-dart-resumed'));

      expect(
        channel.methods,
        containsAll([
          'msb.sandbox.create',
          'msb.exec.streamStart',
          'msb.exec.stdin',
          'msb.exec.resize',
          'msb.exec.signal',
          'msb.exec.stdinClose',
          'msb.sandbox.rotateSecret',
          'msb.sandbox.setSecretAllowedHosts',
          'msb.sandbox.removeSecret',
          'msb.sandbox.suspend',
          'msb.sandbox.resume',
        ]),
      );
    } finally {
      Microsandbox.setDefaultEngine(null);
      Microsandbox.registerDefaultEngineFactory(null);
      await channel.close();
    }
  });

  test('RustCore and RustBridgeClient drive sdk/rust BridgeContext via dart:ffi', () {
    final envPath = Platform.environment['MSB_FFI_LIB'];
    final libName = Platform.isMacOS
        ? 'libmicrosandbox_uniffi.dylib'
        : Platform.isWindows
            ? 'microsandbox_uniffi.dll'
            : 'libmicrosandbox_uniffi.so';
    final candidates = <String>[
      if (envPath != null && envPath.isNotEmpty) envPath,
      '../../target/release-small/$libName',
      '../../target/debug/$libName',
    ];
    File? dylib;
    for (final candidate in candidates) {
      final f = File(candidate);
      if (f.existsSync()) {
        dylib = f;
        break;
      }
    }
    if (dylib == null) return;

    final rust = RustCore.load(libraryPath: dylib.path);
    expect(rust.sdkVersion(), isNotEmpty);
    rust.validateSandboxName('flutter-demo');
    expect(() => rust.validateSandboxName(''), throwsA(isA<MicrosandboxException>()));

    final validPolicy = NetworkPolicy.builder()
        .defaultDeny()
        .egress((r) => r.tcp().port(443).allowDomain('pub.dev'))
        .build();
    expect(rust.validateNetworkPolicy(validPolicy)['default_egress'], equals('deny'));

    final badPolicy = NetworkPolicy.builder()
        .defaultDeny()
        .egress((r) => r.tcp().port(443).allowDomain('bad..domain!'))
        .build();
    expect(() => rust.validateNetworkPolicy(badPolicy), throwsA(isA<MicrosandboxException>()));

    final recorded = <String>[];
    final client = rust.createBridgeClient((method, paramsJson) {
      recorded.add(method);
      switch (method) {
        case 'msb.sandbox.create':
          return jsonEncode({'sandboxId': 'sbx-ffi-1', 'name': 'flutter-demo'});
        case 'msb.sandbox.info':
          return jsonEncode({
            'id': 'sbx-ffi-1',
            'name': 'flutter-demo',
            'status': 'running',
          });
        case 'msb.sandbox.list':
          return jsonEncode({
            'items': [
              {'id': 'sbx-ffi-1', 'name': 'flutter-demo', 'status': 'running'},
            ],
            'nextCursor': null,
          });
        case 'msb.volume.create':
          return jsonEncode({'id': 'vol-ffi-1', 'name': 'cache', 'kind': 'dir', 'quotaMib': 64});
        default:
          return '{}';
      }
    });
    try {
      final cfg = Sandbox.builder('flutter-demo').image('alpine').disableNetwork().build();
      final created = client.createSandbox(cfg);
      expect(created['name'], equals('flutter-demo'));
      final createdHandle = created['sandboxId'] as String?;
      expect(createdHandle, isNotNull);
      expect(createdHandle, startsWith('__msb_handle:'));

      final fetched = client.getSandbox('flutter-demo');
      expect(fetched['name'], equals('flutter-demo'));
      final fetchedHandle = fetched['sandboxId'] as String?;
      expect(fetchedHandle, isNotNull);
      expect(fetchedHandle, startsWith('__msb_handle:'));
      expect(fetchedHandle, isNot(equals(createdHandle)));

      client.releaseSandboxHandle(createdHandle!);
      client.releaseSandboxHandle(fetchedHandle!);

      final rpcCountBeforeReleasedCall = recorded.length;
      expect(
        () => client.stopSandbox(fetchedHandle),
        throwsA(
          isA<MicrosandboxException>().having(
            (e) => e.code,
            'code',
            MicrosandboxErrorCode.sandboxNotFound,
          ),
        ),
      );
      expect(recorded.length, equals(rpcCountBeforeReleasedCall));

      expect((client.listSandboxes()['items'] as List).length, equals(1));
      expect(client.createVolume({'name': 'cache', 'kind': 'dir', 'quotaMib': 64})['name'], equals('cache'));
      expect(
        recorded,
        containsAll(['msb.sandbox.create', 'msb.sandbox.info', 'msb.sandbox.list', 'msb.volume.create']),
      );
    } finally {
      client.close();
    }

    expect(
      () => client.releaseSandboxHandle('__msb_handle:1'),
      throwsA(
        isA<MicrosandboxException>().having(
          (e) => e.code,
          'code',
          MicrosandboxErrorCode.runtime,
        ),
      ),
    );

    expect(rust.hasLocalRuntime(), isTrue);
    expect(rust.hasCloudRuntime(), isTrue);
    expect(isRuntimeInstalled(core: rust), isA<bool>());

    final local = LocalContext(core: rust);
    try {
      expect(local.client.listSandboxes()['items'], isA<List>());
    } finally {
      local.close();
    }

    expect(
      () => LocalContext(options: {'defaultCpus': 258}, core: rust),
      throwsA(
        isA<MicrosandboxException>().having(
          (e) => e.code,
          'code',
          MicrosandboxErrorCode.invalidConfig,
        ),
      ),
    );

    final cloud = RemoteContext(
      apiKey: 'msb_test_key_123',
      url: 'https://api.microsandbox.invalid',
      core: rust,
    );
    cloud.close();
  });
}
