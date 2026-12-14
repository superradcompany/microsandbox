import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:microsandbox_flutter/microsandbox_flutter.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const rpcChannel = MethodChannel('dev.microsandbox/rpc');
  const eventsChannelName = 'dev.microsandbox/events';
  const codec = StandardMethodCodec();

  setUp(() {
    Microsandbox.setDefaultEngine(null);
    Microsandbox.registerDefaultEngineFactory(null);
  });

  tearDown(() async {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(rpcChannel, null);
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMessageHandler(eventsChannelName, null);
    Microsandbox.setDefaultEngine(null);
    Microsandbox.registerDefaultEngineFactory(null);
  });

  test('MicrosandboxFlutter auto-registers platform channels for create, streaming PTY events, suspend/resume, and configure', () async {
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    final recordedCalls = <String>[];
    Map<String, dynamic>? configuredArgs;
    final savedSnapshots = <String, String>{};

    // Mock EventChannel ('dev.microsandbox/events') listen/cancel handler.
    messenger.setMockMessageHandler(eventsChannelName, (ByteData? message) async {
      final call = codec.decodeMethodCall(message);
      if (call.method == 'listen' || call.method == 'cancel') {
        return codec.encodeSuccessEnvelope(null);
      }
      return null;
    });

    Future<void> pushNativeEvent(String event, Map<String, dynamic> params) async {
      final encoded = codec.encodeSuccessEnvelope(<String, dynamic>{
        'event': event,
        'paramsJson': jsonEncode(params),
      });
      await messenger.handlePlatformMessage(
        eventsChannelName,
        encoded,
        (_) {},
      );
    }

    // Mock MethodChannel ('dev.microsandbox/rpc') acting as native iOS/Android plugin.
    messenger.setMockMethodCallHandler(rpcChannel, (MethodCall call) async {
      if (call.method == 'configure') {
        configuredArgs = Map<String, dynamic>.from(call.arguments as Map);
        return null;
      }
      if (call.method == 'shutdown') {
        recordedCalls.add('shutdown');
        return null;
      }
      if (call.method == 'call') {
        final args = Map<String, dynamic>.from(call.arguments as Map);
        final method = args['method'] as String;
        final params = jsonDecode(args['paramsJson'] as String) as Map<String, dynamic>;
        recordedCalls.add(method);

        switch (method) {
          case 'msb.sandbox.create':
            final cfg = params['config'] as Map<String, dynamic>;
            return jsonEncode({'sandboxId': 'sb-flutter-1', 'name': cfg['name']});
          case 'msb.exec.run':
            return jsonEncode({
              'code': 0,
              'stdoutBase64': base64Encode(utf8.encode('Linux flutter-sandbox\n')),
              'stderrBase64': '',
            });
          case 'msb.exec.streamStart':
            Future<void>.microtask(() async {
              await pushNativeEvent('msb.exec.event', {
                'streamId': 'stream-42',
                'kind': 'started',
                'pid': 101,
              });
              await pushNativeEvent('msb.exec.event', {
                'streamId': 'stream-42',
                'kind': 'stdout',
                'dataBase64': base64Encode(utf8.encode('FLUTTER_EVENT_CHANNEL_OK\n')),
              });
              await pushNativeEvent('msb.exec.event', {
                'streamId': 'stream-42',
                'kind': 'exited',
                'code': 0,
              });
            });
            return jsonEncode({'streamId': 'stream-42'});
          case 'msb.exec.stdin':
          case 'msb.exec.resize':
          case 'msb.sandbox.destroy':
            return jsonEncode({});
          case 'msb.sandbox.suspend':
            final snapId = params['snapshotId'] as String;
            savedSnapshots[snapId] = 'checkpoint-bytes';
            return jsonEncode({'snapshotId': snapId, 'bytes': 4096});
          case 'msb.sandbox.resume':
            final snapId = params['snapshotId'] as String;
            if (!savedSnapshots.containsKey(snapId)) {
              throw PlatformException(code: 'SNAPSHOT_NOT_FOUND', message: 'missing $snapId');
            }
            final cfg = params['config'] as Map<String, dynamic>;
            return jsonEncode({'sandboxId': 'sb-flutter-2', 'name': cfg['name']});
          default:
            return jsonEncode({});
        }
      }
      return null;
    });

    // 1. Register federated plugin and pass native configuration.
    MicrosandboxFlutter.registerWith();
    await MicrosandboxFlutter.configure(
      assetPrefix: 'custom-runtime',
      autoSuspendOnBackground: true,
    );
    expect(configuredArgs?['assetPrefix'], 'custom-runtime');
    expect(configuredArgs?['autoSuspendOnBackground'], isTrue);

    // 2. Zero-config Sandbox.builder().create() uses the registered Flutter plugin.
    final sb = await Sandbox.builder('flutter-app')
        .image('alpine')
        .memory(256.mib)
        .create();

    final out = await sb.exec('uname', ['-a']);
    expect(out.stdout(), contains('flutter-sandbox'));

    // 3. Streaming PTY receives live push events over EventChannel('dev.microsandbox/events').
    final handle = await sb.execStreamWith(
      'sh',
      (e) => e.tty(true).ttySize(24, 80),
    );
    final chunks = <String>[];
    final sub = handle.events.listen((ev) {
      if (ev.isStdout && ev.text != null) {
        chunks.add(ev.text!);
      }
    });
    await handle.resize(30, 100);
    await handle.writeStdinString('echo hi\n');
    final exitCode = await handle.wait();
    await sub.cancel();
    expect(exitCode, 0);
    expect(chunks.join(), contains('FLUTTER_EVENT_CHANNEL_OK'));

    // 4. Suspend and resume round-trip.
    final suspended = await sb.suspend(snapshotId: 'primary');
    expect(suspended.snapshotId, 'primary');
    expect(suspended.bytes, 4096);

    final resumed = await Sandbox.builder('flutter-app')
        .image('alpine')
        .memory(256.mib)
        .resume(snapshotId: 'primary');
    expect(resumed.id, 'sb-flutter-2');

    await resumed.destroy();
    await MicrosandboxFlutter.shutdown();
    expect(recordedCalls, containsAll([
      'msb.sandbox.create',
      'msb.exec.run',
      'msb.exec.streamStart',
      'msb.exec.resize',
      'msb.exec.stdin',
      'msb.sandbox.suspend',
      'msb.sandbox.resume',
      'msb.sandbox.destroy',
      'shutdown',
    ]));
  });
}
