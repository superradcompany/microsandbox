import 'dart:convert';
import 'dart:io';

import 'package:microsandbox/microsandbox.dart';
import 'package:test/test.dart';

class _MockChannel implements WebViewRpcChannel {
  final List<String> methods = [];

  @override
  Future<Map<String, dynamic>> call(String method, Map<String, dynamic> params) async {
    methods.add(method);
    switch (method) {
      case 'msb.sandbox.create':
        final cfg = params['config'] as Map<String, dynamic>;
        return {'sandboxId': 'sbx-dart-1', 'name': cfg['name']};
      case 'msb.exec.run':
        return {'code': 0, 'stdoutBase64': base64Encode(utf8.encode('hello-dart\n')), 'stderrBase64': ''};
      case 'msb.fs.read':
        return {'dataBase64': base64Encode(utf8.encode('content'))};
      case 'msb.volume.create':
        return {'id': 'vol-dart-1', 'name': params['name'], 'kind': params['kind']};
      default:
        return {};
    }
  }
}

void main() {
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
  });

  test('RustCore and RustBridgeClient drive sdk/rust BridgeContext via dart:ffi', () {
    final dylib = File('../../target/release-small/libmicrosandbox_uniffi.dylib');
    if (!dylib.existsSync()) return;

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
      expect(client.createSandbox(cfg)['name'], equals('flutter-demo'));
      expect((client.listSandboxes()['items'] as List).length, equals(1));
      expect(client.createVolume({'name': 'cache', 'kind': 'dir', 'quotaMib': 64})['name'], equals('cache'));
      expect(recorded, containsAll(['msb.sandbox.create', 'msb.sandbox.list', 'msb.volume.create']));
    } finally {
      client.close();
    }
  });
}
