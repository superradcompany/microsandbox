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
      case 'msb.sandbox.pause':
      case 'msb.sandbox.resume':
      case 'msb.sandbox.kill':
      case 'msb.sandbox.modify':
      case 'msb.sandbox.logStreamCancel':
      case 'msb.sandbox.metricsStreamCancel':
        return {};
      case 'msb.sandbox.info':
        return {'id': 'sbx-dart-1', 'name': params['sandboxId'], 'status': 'running', 'cpus': 2, 'memoryMib': 256};
      case 'msb.sandbox.status':
        return {'status': 'running'};
      case 'msb.sandbox.config':
        return {'name': 'dart-full', 'cpus': 2};
      case 'msb.sandbox.ping':
        return {'name': 'dart-full', 'latencyMs': 1.5};
      case 'msb.sandbox.touch':
        return {'name': 'dart-full', 'activitySeq': 2};
      case 'msb.sandbox.logs':
        return {
          'entries': [
            {'timestamp': 1000, 'source': 'stdout', 'line': 'hello-log\n', 'cursor': 'c1'},
          ],
        };
      case 'msb.sandbox.logStreamStart':
        Future.microtask(() {
          _events.add(const WebViewRpcEvent(
            event: 'msb.log.event',
            payload: {
              'streamId': 'log-1',
              'kind': 'entry',
              'entry': {'timestamp': 1001, 'source': 'stdout', 'line': 'stream-log\n', 'cursor': 'c2'},
            },
          ));
          _events.add(const WebViewRpcEvent(
            event: 'msb.log.event',
            payload: {'streamId': 'log-1', 'kind': 'end'},
          ));
        });
        return {'streamId': 'log-1'};
      case 'msb.sandbox.metricsStreamStart':
        Future.microtask(() {
          _events.add(const WebViewRpcEvent(
            event: 'msb.metrics.event',
            payload: {
              'streamId': 'metrics-1',
              'kind': 'sample',
              'metrics': {'cpuPercent': 12.5, 'memoryBytes': 1024, 'memoryLimitBytes': 4096, 'uptimeMs': 500},
            },
          ));
          _events.add(const WebViewRpcEvent(
            event: 'msb.metrics.event',
            payload: {'streamId': 'metrics-1', 'kind': 'end'},
          ));
        });
        return {'streamId': 'metrics-1'};
      case 'msb.job.start':
        return {'info': {'id': 'job-1', 'state': 'running'}};
      case 'msb.job.inspect':
        return {'id': params['jobId'], 'state': 'exited', 'exitCode': 0};
      case 'msb.job.list':
        return {
          'jobs': [
            {'id': 'job-1', 'state': 'exited', 'exitCode': 0},
          ],
        };
      case 'msb.job.logs':
        return {
          'entries': [
            {'stream': 'stdout', 'timestamp': 1000, 'line': 'job-out\n'},
          ],
        };
      case 'msb.snapshot.restore':
        return {'sandboxId': 'sbx-dart-restored', 'name': params['name'] ?? params['snapshot']};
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

  test('Dart SDK supports default engine, pause/resume, modify, restore, and streaming PTY', () async {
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

      // Live modification (including secret updates/removals).
      await sb.modify({
        'secrets': [
          {
            'envVar': 'API_KEY',
            'value': 'sk-rotated',
            'allowedHosts': ['api.example.com'],
          },
        ],
        'secretsRemove': ['OLD_KEY'],
      });

      // Resident pause/resume + desktop-aligned snapshot restore.
      await sb.pause();
      await sb.resume();
      final restored = await Sandbox.restore('pty-demo', name: 'pty-restored');
      expect(restored.id, equals('sbx-dart-restored'));

      expect(
        channel.methods,
        containsAll([
          'msb.sandbox.create',
          'msb.exec.streamStart',
          'msb.exec.stdin',
          'msb.exec.resize',
          'msb.exec.signal',
          'msb.exec.stdinClose',
          'msb.sandbox.modify',
          'msb.sandbox.pause',
          'msb.sandbox.resume',
          'msb.snapshot.restore',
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

  test('Dart SDK extended builders, observability streams, jobs, fs transfers, and events parity', () async {
    final cfg = Sandbox.builder('dart-full')
        .imageWith((i) => i.oci('alpine:3.20').rootDisk((r) => r.tmpfs(Size.mib(64))))
        .cpus(2)
        .memory(Size.mib(256))
        .envs({'A': '1'})
        .labels({'team': 'core'})
        .rlimit('nofile', 1024)
        .initWith('/sbin/init', (i) => i.arg('--quiet').env('INIT', '1'))
        .scripts({'run.sh': 'echo hi'})
        .patch((p) => p.text('/etc/motd', 'hi').mkdir('/opt/app'))
        .volume('/data', (m) => m.owned(quota: Size.mib(32)).noexec().nodev())
        .interceptTls()
        .proxy((p) => p.socks5('127.0.0.1:1080', (s) => s.credentials('u', 'p')))
        .portBind('127.0.0.1', 8080, 80)
        .portUdp(5353, 5353)
        .secret((s) => s.env('API_KEY').value('sk-123').allowHost('api.example.com'))
        .network((n) => n
            .dns((d) => d.nameserver('1.1.1.1').rebindProtection(true))
            .http((h) => h.denyResponse('json'))
            .interface((i) => i.mtu(1400))
            .rateLimiter((r) => r.rx((b) => b.bytesPerSec(1024 * 1024)))
            .nat64Prefix('2001:db8:64::/96'))
        .registry((r) => r.auth('user', 'pass').insecure())
        .pullPolicy('if-missing')
        .logLevel('info')
        .metricsSampleIntervalMs(500)
        .replaceWithTimeout(2000)
        .maxDurationSeconds(60)
        .idleTimeoutSeconds(30)
        .recordEventFilters([
          const EventRecordingSelector.category(EventCategory.network),
          const EventRecordingSelector.filter(
            NetworkEventFilter(
              kind: NetworkEventKind.dns,
              outcomes: [NetworkEventOutcome.denied],
              directions: [NetworkEventDirection.egress],
            ),
          ),
        ])
        .build();

    final wire = cfg.toJson();
    expect(wire['rlimits'], hasLength(1));
    expect((wire['init'] as Map)['cmd'], equals('/sbin/init'));
    expect(wire['patches'], hasLength(2));
    expect((wire['network'] as Map)['proxy']['protocol'], equals('socks5'));
    expect((wire['network'] as Map)['http']['denyResponse'], equals('json'));
    expect((wire['network'] as Map)['nat64Prefix'], equals('2001:db8:64::/96'));
    expect((wire['env'] as Map)['API_KEY'], equals(r'$MSB_API_KEY'));
    expect(wire['pullPolicy'], equals('if-missing'));
    expect(wire['logLevel'], equals('info'));
    expect(wire['metricsSampleIntervalMs'], equals(500));
    expect(wire['maxDurationSeconds'], equals(60));
    expect(wire['idleTimeoutSeconds'], equals(30));
    expect(wire['recordEvents'], hasLength(2));

    final channel = _MockChannel();
    final engine = WebViewBridgeEngine(channel);
    try {
      final sb = await Sandbox.builder('dart-full').image('alpine').connectOrCreate(engine);
      expect(await Sandbox.getRunning('dart-full', engine), isNotNull);
      expect(await sb.status(), equals(SandboxStatus.running));
      expect((await sb.ping()).latencyMs, equals(1.5));
      expect((await sb.touch()).activitySeq, equals(2));

      final logs = await sb.logs(const LogReadOptions(tail: 10, sources: [LogSource.stdout]));
      expect(logs.single.line, equals('hello-log\n'));

      final streamedLogs = await (await sb.logStream(const LogStreamOptions(follow: true))).toList();
      expect(streamedLogs.single.line, equals('stream-log\n'));

      final streamedMetrics = await (await sb.metricsStream(intervalMs: 100)).toList();
      expect(streamedMetrics.single.cpuPercent, equals(12.5));

      expect(
        () => sb.eventStream(),
        throwsA(
          isA<MicrosandboxException>().having(
            (e) => e.code,
            'code',
            MicrosandboxErrorCode.unsupportedOperation,
          ),
        ),
      );

      final job = await sb.execDetachedWith('sleep', (e) => e.arg('1').rlimit('nofile', 64));
      expect((await sb.getJob(job.id)).id, equals('job-1'));
      expect((await sb.listJobsWith((j) => j.all().limit(10))).jobs, hasLength(1));
      expect((await job.logs()).single.line, equals('job-out\n'));

      final tmpDir = Directory.systemTemp.createTempSync('msb-dart-fs-');
      try {
        final hostSrc = File('${tmpDir.path}/src.txt')..writeAsStringSync('host-data');
        final hostDst = File('${tmpDir.path}/dst.txt');
        await sb.fs().copyFromHost(hostSrc.path, '/tmp/src.txt');
        await sb.fs().copyToHost('/tmp/src.txt', hostDst.path);
        expect(hostDst.readAsStringSync(), equals('content'));
        final readChunks = await sb.fs().readStream('/tmp/src.txt', chunkSize: 4).toList();
        expect(readChunks.expand((c) => c).toList(), equals(utf8.encode('content')));
      } finally {
        tmpDir.deleteSync(recursive: true);
      }
    } finally {
      await channel.close();
    }
  });
}
