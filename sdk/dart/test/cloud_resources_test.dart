import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';

import 'package:microsandbox/microsandbox.dart';
import 'package:test/test.dart';

/// Canonical schema-1 Cloud snapshot manifest matching `cloud_manifest::Manifest`
/// serialization order, plus its precomputed SHA-256 digest.
const _wireManifestJson =
    '{"schema":1,"artifact":"snapshot","scope":"disk","created_at":"2026-06-01T12:00:00Z",'
    '"parent":null,"image":{"ref":"docker.io/library/python:3.12",'
    '"manifest_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},'
    '"source_sandbox":"workshop","state":{"kind":"file","format":"raw","fstype":"ext4",'
    '"upper":{"file":"upper.ext4","size_bytes":4096,"integrity":null}},'
    '"labels":{"env":"ci"},"extensions":{},"requires":[]}';

const _wireManifestDigest =
    'sha256:86d24ec86b847adc431927fbbc845b7fa9df4c45389cd44d9a58b47ff9a51140';

/// Background isolate hosting a `dart:io` `HttpServer` so synchronous `dart:ffi`
/// calls on the test isolate never deadlock the mock Cloud API server.
Future<void> _mockCloudServerMain(SendPort initPort) async {
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  final controlPort = ReceivePort();
  final recorded = <Map<String, dynamic>>[];

  final wireManifest = jsonDecode(_wireManifestJson) as Map<String, dynamic>;

  Map<String, dynamic> serviceBody(
    String slug,
    String status, {
    String? sandbox,
    int? port,
  }) =>
      {
        'slug': slug,
        'url': 'https://$slug.msb.run',
        'status': status,
        'target': sandbox != null && port != null ? {'sandbox': sandbox, 'port': port} : null,
        'created_at': '2026-06-01T12:00:00Z',
        'updated_at': '2026-06-01T12:05:00Z',
      };

  final snapshotBody = <String, dynamic>{
    'kind': 'disk',
    'name': 'workshop-base',
    'location': {'type': 'managed', 'id': 'snap-uuid-1'},
    'sandbox_id': 'sb-uuid-1',
    'digest': _wireManifestDigest,
    'size_bytes': 4096,
    'labels': {'env': 'ci'},
    'created_at': '2026-06-01T12:00:00Z',
    'manifest': wireManifest,
  };

  Map<String, dynamic> volumeBody(String name, {int? capacityBytes, Map<String, dynamic>? labels}) =>
      {
        'id': 'vol-uuid-1',
        'name': name,
        'kind': 'managed',
        'status': 'active',
        if (capacityBytes != null) 'capacity_bytes': capacityBytes,
        'labels': labels ?? const <String, dynamic>{},
        'created_at': '2026-06-01T12:00:00Z',
        'updated_at': '2026-06-01T12:00:00Z',
      };

  Map<String, dynamic> sandboxBody(
    String name, {
    String id = 'sb-uuid-1',
    String status = 'running',
  }) =>
      {
        'id': id,
        'org_id': 'org-uuid-1',
        'name': name,
        'slug': name,
        'status': status,
        'ephemeral': false,
        'created_at': '2026-06-01T12:00:00Z',
      };

  var uncachedTargetLookups = 0;
  var uncachedTargetStopped = false;

  final sub = server.listen((HttpRequest req) async {
    final rawBody = await utf8.decoder.bind(req).join();
    final path = req.uri.path;
    final query = req.uri.queryParameters;

    recorded.add({
      'method': req.method,
      'path': path,
      'query': query,
      'auth': req.headers.value(HttpHeaders.authorizationHeader),
      'body': rawBody,
    });

    void sendJson(int statusCode, Object? body, {Map<String, String>? headers}) {
      req.response.statusCode = statusCode;
      headers?.forEach((k, v) => req.response.headers.set(k, v));
      if (body != null) {
        req.response.headers.contentType = ContentType.json;
        req.response.write(jsonEncode(body));
      }
      req.response.close();
    }

    // Volumes
    if (req.method == 'POST' && path == '/v1/volumes') {
      final payload = jsonDecode(rawBody) as Map<String, dynamic>;
      final name = payload['name'] as String;
      final capGib = (payload['capacity_gib'] as num?)?.toInt();
      sendJson(
        HttpStatus.created,
        volumeBody(
          name,
          capacityBytes: capGib != null ? capGib * 1024 * 1024 * 1024 : null,
          labels: payload['labels'] as Map<String, dynamic>?,
        ),
      );
      return;
    }
    if (req.method == 'GET' && path == '/v1/volumes/by-name/cache') {
      sendJson(HttpStatus.ok, volumeBody('cache', capacityBytes: 1024 * 1024 * 1024));
      return;
    }
    if (req.method == 'GET' && path == '/v1/volumes') {
      sendJson(HttpStatus.ok, [volumeBody('cache', capacityBytes: 1024 * 1024 * 1024)]);
      return;
    }
    if (req.method == 'DELETE' && path == '/v1/volumes/by-name/cache') {
      sendJson(HttpStatus.ok, {'message': 'volume deleted'});
      return;
    }

    // Sandboxes (used by snapshot create + restore; Cloud capture requires a stopped sandbox)
    if (req.method == 'GET' && path == '/v1/sandboxes/by-name/workshop') {
      sendJson(HttpStatus.ok, sandboxBody('workshop', status: 'stopped'));
      return;
    }
    if (req.method == 'GET' && path == '/v1/sandboxes/by-name/uncached-target') {
      uncachedTargetLookups += 1;
      if (uncachedTargetLookups == 1) {
        sendJson(HttpStatus.ok, sandboxBody('uncached-target', id: 'sb-old', status: 'running'));
      } else {
        sendJson(HttpStatus.ok, sandboxBody('uncached-target', id: 'sb-new', status: 'stopped'));
      }
      return;
    }
    if (req.method == 'GET' && path == '/v1/sandboxes/sb-old') {
      sendJson(
        HttpStatus.ok,
        sandboxBody(
          'uncached-target',
          id: 'sb-old',
          status: uncachedTargetStopped ? 'stopped' : 'running',
        ),
      );
      return;
    }
    if (req.method == 'POST' && path == '/v1/sandboxes/sb-old/stop') {
      uncachedTargetStopped = true;
      sendJson(HttpStatus.ok, sandboxBody('uncached-target', id: 'sb-old', status: 'stopped'));
      return;
    }
    if (req.method == 'POST' && path == '/v1/sandboxes') {
      final payload = jsonDecode(rawBody) as Map<String, dynamic>;
      final name = (payload['name'] as String?) ??
          ((payload['spec'] as Map<String, dynamic>?)?['name'] as String?) ??
          'workshop-restored';
      sendJson(HttpStatus.created, sandboxBody(name));
      return;
    }

    // Snapshots
    if (req.method == 'POST' && path == '/v1/snapshots') {
      sendJson(HttpStatus.created, {
        'id': 'snap-op-1',
        'kind': 'disk',
        'status': 'succeeded',
        'result': snapshotBody,
        'created_at': '2026-06-01T12:00:00Z',
        'updated_at': '2026-06-01T12:00:01Z',
        'completed_at': '2026-06-01T12:00:01Z',
      });
      return;
    }
    if (req.method == 'GET' &&
        (path == '/v1/snapshots/by-name/workshop-base' || path == '/v1/snapshots/snap-uuid-1')) {
      sendJson(HttpStatus.ok, snapshotBody);
      return;
    }
    if (req.method == 'GET' && path == '/v1/snapshots') {
      sendJson(HttpStatus.ok, {
        'data': [snapshotBody],
        'next_cursor': null,
        'has_more': false,
      });
      return;
    }
    if (req.method == 'DELETE' &&
        (path == '/v1/snapshots/by-name/workshop-base' || path == '/v1/snapshots/snap-uuid-1')) {
      sendJson(HttpStatus.noContent, null);
      return;
    }
    if (req.method == 'DELETE' && path == '/v1/snapshots/snap-missing-uuid') {
      sendJson(HttpStatus.notFound, {
        'error': {'code': 'snapshot_not_found', 'message': 'snapshot not found'},
      });
      return;
    }

    // Cloud Services
    if (req.method == 'POST' && path == '/v1/services') {
      final payload = jsonDecode(rawBody) as Map<String, dynamic>;
      final target = payload['target'] as Map<String, dynamic>;
      sendJson(
        HttpStatus.created,
        serviceBody(
          payload['slug'] as String,
          'enabled',
          sandbox: target['sandbox'] as String,
          port: (target['port'] as num).toInt(),
        ),
      );
      return;
    }
    if (req.method == 'GET' && path == '/v1/services/missing') {
      sendJson(HttpStatus.notFound, {
        'error': {'code': 'service_not_found', 'message': 'service not found'},
      });
      return;
    }
    if (req.method == 'POST' && path == '/v1/services/unreachable-app/enable') {
      sendJson(
        HttpStatus.unprocessableEntity,
        {
          'error': {'code': 'target_unreachable', 'message': 'target unreachable'},
        },
        headers: {'Retry-After': '5'},
      );
      return;
    }
    if (req.method == 'POST' && path == '/v1/services/paused-app/enable') {
      sendJson(
        HttpStatus.serviceUnavailable,
        {
          'error': {'code': 'service_changes_paused', 'message': 'service changes paused'},
        },
        headers: {'Retry-After': '12'},
      );
      return;
    }
    if (req.method == 'POST' && path == '/v1/services/unknown-app/enable') {
      sendJson(HttpStatus.serviceUnavailable, {
        'error': {'code': 'internal_error', 'message': 'upstream timeout'},
      });
      return;
    }
    if (req.method == 'GET' && path == '/v1/services/my-app') {
      sendJson(HttpStatus.ok, serviceBody('my-app', 'enabled', sandbox: 'web-1', port: 8080));
      return;
    }
    if (req.method == 'GET' && path == '/v1/services/detached-app') {
      sendJson(HttpStatus.ok, serviceBody('detached-app', 'detached'));
      return;
    }
    if (req.method == 'GET' && path == '/v1/services') {
      sendJson(HttpStatus.ok, {
        'data': [
          serviceBody('my-app', 'enabled', sandbox: query['sandbox'] ?? 'web-1', port: 8080),
        ],
        'next_cursor': 'cursor-2',
        'has_more': true,
      });
      return;
    }
    if (req.method == 'PATCH' && path == '/v1/services/my-app') {
      final payload = jsonDecode(rawBody) as Map<String, dynamic>;
      final target = payload['target'] as Map<String, dynamic>;
      sendJson(
        HttpStatus.ok,
        serviceBody(
          'my-app',
          'enabled',
          sandbox: target['sandbox'] as String,
          port: (target['port'] as num).toInt(),
        ),
      );
      return;
    }
    if (req.method == 'POST' && path == '/v1/services/my-app/disable') {
      sendJson(HttpStatus.ok, serviceBody('my-app', 'disabled', sandbox: 'web-2', port: 9090));
      return;
    }
    if (req.method == 'POST' && path == '/v1/services/my-app/enable') {
      sendJson(HttpStatus.ok, serviceBody('my-app', 'enabled', sandbox: 'web-2', port: 9090));
      return;
    }
    if (req.method == 'DELETE' && path == '/v1/services/my-app') {
      sendJson(HttpStatus.noContent, null);
      return;
    }

    sendJson(HttpStatus.notFound, {
      'error': {'code': 'not_found', 'message': 'unhandled ${req.method} $path'},
    });
  });

  initPort.send({
    'port': server.port,
    'control': controlPort.sendPort,
  });

  await for (final msg in controlPort) {
    if (msg is Map && msg['cmd'] == 'requests') {
      (msg['reply'] as SendPort).send(List<Map<String, dynamic>>.from(recorded));
    } else if (msg is Map && msg['cmd'] == 'stop') {
      await sub.cancel();
      await server.close(force: true);
      controlPort.close();
      (msg['reply'] as SendPort).send(true);
      break;
    }
  }
}

class _MockCloudServer {
  final int port;
  final SendPort _control;
  final Isolate _isolate;
  bool _closed = false;

  _MockCloudServer._(this.port, this._control, this._isolate);

  String get url => 'http://127.0.0.1:$port';

  static Future<_MockCloudServer> start() async {
    final initPort = ReceivePort();
    final isolate = await Isolate.spawn(_mockCloudServerMain, initPort.sendPort);
    final info = await initPort.first as Map<dynamic, dynamic>;
    initPort.close();
    return _MockCloudServer._(
      info['port'] as int,
      info['control'] as SendPort,
      isolate,
    );
  }

  Future<List<Map<String, dynamic>>> requests() async {
    final reply = ReceivePort();
    _control.send({'cmd': 'requests', 'reply': reply.sendPort});
    final res = await reply.first as List<dynamic>;
    reply.close();
    return res.cast<Map<String, dynamic>>();
  }

  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    final reply = ReceivePort();
    _control.send({'cmd': 'stop', 'reply': reply.sendPort});
    await reply.first;
    reply.close();
    _isolate.kill(priority: Isolate.immediate);
  }
}

class _ClosingJsonValue {
  final void Function() onSerialize;

  _ClosingJsonValue(this.onSerialize);

  Object toJson() {
    onSerialize();
    return 'closed-during-json';
  }
}

String? _resolveNativeLibraryPath() {
  final envPath = Platform.environment['MSB_FFI_LIB'];
  if (envPath != null && envPath.isNotEmpty) {
    final envFile = File(envPath);
    return envFile.existsSync() ? envFile.path : null;
  }

  final String libName;
  if (Platform.isMacOS) {
    libName = 'libmicrosandbox_uniffi.dylib';
  } else if (Platform.isLinux) {
    libName = 'libmicrosandbox_uniffi.so';
  } else if (Platform.isWindows) {
    libName = 'microsandbox_uniffi.dll';
  } else {
    return null;
  }

  for (final dir in const ['../../target/release-small', '../../target/debug']) {
    final candidate = File('$dir/$libName');
    if (candidate.existsSync()) return candidate.path;
  }
  return null;
}

void main() {
  test('Service models, error codes, and VolumeCreateSpec parse and serialize wire JSON', () {
    expect(MicrosandboxErrorCode.fromWire('SERVICE_NOT_FOUND'), MicrosandboxErrorCode.serviceNotFound);
    expect(
      MicrosandboxErrorCode.fromWire('SERVICE_ALREADY_EXISTS'),
      MicrosandboxErrorCode.serviceAlreadyExists,
    );
    expect(MicrosandboxErrorCode.fromWire('SERVICE_ERROR'), MicrosandboxErrorCode.serviceError);
    expect(MicrosandboxErrorCode.fromWire('serviceNotFound'), MicrosandboxErrorCode.serviceNotFound);
    expect(MicrosandboxErrorCode.fromWire('CONNECT_FAILED'), MicrosandboxErrorCode.connectFailed);
    expect(MicrosandboxErrorCode.fromWire('connectFailed'), MicrosandboxErrorCode.connectFailed);

    final details = ServiceErrorDetails.fromJson({
      'slug': 'my-app',
      'reason': 'target_unreachable',
      'changeState': 'unchanged',
      'retryAfterMs': 5000,
      'rawCode': 'target_unreachable',
      'httpStatus': 422,
    });
    expect(details.slug, 'my-app');
    expect(details.reason, 'target_unreachable');
    expect(details.changeState, 'unchanged');
    expect(details.retryAfterMs, 5000);
    expect(details.rawCode, 'target_unreachable');
    expect(details.httpStatus, 422);

    expect(
      MicrosandboxException(
        MicrosandboxErrorCode.serviceError,
        'target unreachable',
        serviceError: details,
      ).changed,
      ChangeState.unchanged,
    );
    expect(
      MicrosandboxException(
        MicrosandboxErrorCode.serviceError,
        'outcome unknown',
        serviceError: const ServiceErrorDetails(
          slug: 'unknown-app',
          reason: 'outcome_unknown',
          changeState: 'unknown',
        ),
      ).changed,
      ChangeState.unknown,
    );
    for (final unchangedCode in const [
      MicrosandboxErrorCode.connectFailed,
      MicrosandboxErrorCode.invalidConfig,
      MicrosandboxErrorCode.networkBuilder,
      MicrosandboxErrorCode.serviceNotFound,
      MicrosandboxErrorCode.serviceAlreadyExists,
      MicrosandboxErrorCode.sandboxNotFound,
      MicrosandboxErrorCode.unsupported,
    ]) {
      expect(MicrosandboxException(unchangedCode, 'msg').changed, ChangeState.unchanged);
    }
    for (final unknownCode in const [
      MicrosandboxErrorCode.runtime,
      MicrosandboxErrorCode.io,
      MicrosandboxErrorCode.execTimeout,
      MicrosandboxErrorCode.snapshotNotFound,
      MicrosandboxErrorCode.serviceError,
    ]) {
      expect(MicrosandboxException(unknownCode, 'msg').changed, ChangeState.unknown);
    }

    expect(ServiceStatus.fromWire('enabled'), ServiceStatus.enabled);
    expect(ServiceStatus.fromWire('disabled'), ServiceStatus.disabled);
    expect(ServiceStatus.fromWire('detached'), ServiceStatus.detached);
    expect(ServiceStatus.fromWire('unknown'), ServiceStatus.unknown);
    expect(ServiceStatus.fromWire('future_state'), ServiceStatus.unknown);
    expect(ServiceStatus.fromWire(null), ServiceStatus.unknown);

    final target = ServiceTarget.fromJson({'sandbox': 'web-1', 'port': 8080});
    expect(target.sandbox, 'web-1');
    expect(target.port, 8080);
    expect(target.toJson(), {'sandbox': 'web-1', 'port': 8080});

    final info = ServiceInfo.fromJson({
      'slug': 'shop',
      'url': 'https://shop.msb.run',
      'status': 'enabled',
      'target': {'sandbox': 'web-1', 'port': 8080},
      'createdAt': '2026-06-01T12:00:00Z',
      'updatedAt': '2026-06-01T12:05:00Z',
    });
    expect(info.slug, 'shop');
    expect(info.url, 'https://shop.msb.run');
    expect(info.status, ServiceStatus.enabled);
    expect(info.target?.sandbox, 'web-1');
    expect(info.target?.port, 8080);
    expect(info.createdAt, '2026-06-01T12:00:00Z');
    expect(info.updatedAt, '2026-06-01T12:05:00Z');

    final detached = ServiceInfo.fromJson({
      'slug': 'orphan',
      'url': 'https://orphan.msb.run',
      'status': 'detached',
      'target': null,
      'createdAt': '2026-06-01T12:00:00Z',
      'updatedAt': '2026-06-01T12:05:00Z',
    });
    expect(detached.status, ServiceStatus.detached);
    expect(detached.target, isNull);

    final page = ServicePage.fromJson({
      'services': [
        {
          'slug': 'shop',
          'url': 'https://shop.msb.run',
          'status': 'enabled',
          'target': {'sandbox': 'web-1', 'port': 8080},
          'createdAt': '2026-06-01T12:00:00Z',
          'updatedAt': '2026-06-01T12:05:00Z',
        },
      ],
      'nextCursor': 'cursor-2',
    });
    expect(page.services, hasLength(1));
    expect(page.services.first.slug, 'shop');
    expect(page.nextCursor, 'cursor-2');

    final spec = Volume.builder('cache').quota(1.gib).label('env', 'ci').build();
    expect(spec.toJson(), {
      'name': 'cache',
      'kind': 'dir',
      'quotaMib': 1024,
      'labels': {'env': 'ci'},
    });
  });

  final nativeLibPath = _resolveNativeLibraryPath();

  group(
    'RemoteContext native FFI integration',
    () {
      test(
        'Volumes, Snapshots, Cloud Services CRUD and structured errors round-trip through libmicrosandbox_uniffi',
        () async {
          final rust = RustCore.load(libraryPath: nativeLibPath!);
          if (!rust.hasCloudRuntime()) {
            markTestSkipped('Loaded libmicrosandbox_uniffi was built without the cloud feature');
            return;
          }

          final server = await _MockCloudServer.start();
          addTearDown(server.close);
          final cloud = RemoteContext(
            apiKey: 'msb_test_key_123',
            url: server.url,
            core: rust,
          );
          addTearDown(cloud.close);

          // 1. Volumes CRUD
          final volSpec = Volume.builder('cache').quota(1.gib).label('env', 'ci').build();
          final createdVol = cloud.client.createVolume(volSpec);
          expect(createdVol['name'], 'cache');

          final fetchedVol = cloud.client.getVolume('cache');
          expect(fetchedVol['name'], 'cache');

          final listedVols = cloud.client.listVolumes();
          expect(listedVols, hasLength(1));
          expect(listedVols.first['name'], 'cache');

          cloud.client.removeVolume('cache');

          // 2. Snapshots CRUD + restore + ID-only deletion
          final createdSnap = cloud.client.createSnapshot(
            'workshop',
            'workshop-base',
            options: {
              'labels': {'env': 'ci'},
            },
          );
          expect(createdSnap['id'], 'snap-uuid-1');
          expect(createdSnap['name'], 'workshop-base');
          expect(createdSnap['scope'], 'disk');
          expect(createdSnap['sourceSandbox'], 'workshop');

          final listedSnaps = cloud.client.listSnapshots();
          expect(listedSnaps, hasLength(1));
          expect(listedSnaps.first['id'], 'snap-uuid-1');
          expect(listedSnaps.first['name'], 'workshop-base');
          expect(listedSnaps.first['sourceSandbox'], 'workshop');

          final fetchedSnap = cloud.client.getSnapshot('workshop-base');
          expect(fetchedSnap['id'], 'snap-uuid-1');
          expect(fetchedSnap['sourceSandbox'], 'workshop');

          expect(
            () => cloud.client.removeSnapshot('data/subdir'),
            throwsA(
              isA<MicrosandboxException>().having(
                (e) => e.code,
                'code',
                MicrosandboxErrorCode.invalidConfig,
              ),
            ),
          );

          final restored = cloud.client.restoreSnapshot(
            'snap-uuid-1',
            overrides: {'name': 'workshop-restored', 'cpus': 2, 'memoryMib': 512},
          );
          expect(restored['name'], 'workshop-restored');
          expect(restored['sandboxId'], startsWith('__msb_handle:'));

          cloud.client.removeSnapshot('workshop-base');

          expect(
            () => cloud.client.removeSnapshotById('snap-missing-uuid'),
            throwsA(
              isA<MicrosandboxException>().having(
                (e) => e.code,
                'code',
                MicrosandboxErrorCode.snapshotNotFound,
              ),
            ),
          );

          // 3. Cloud Services CRUD
          final createdSvc = cloud.client.createService('my-app', sandbox: 'web-1', port: 8080);
          expect(createdSvc.slug, 'my-app');
          expect(createdSvc.url, 'https://my-app.msb.run');
          expect(createdSvc.status, ServiceStatus.enabled);
          expect(createdSvc.target?.sandbox, 'web-1');
          expect(createdSvc.target?.port, 8080);
          expect(createdSvc.createdAt, isNotEmpty);
          expect(createdSvc.updatedAt, isNotEmpty);

          final fetchedSvc = cloud.client.getService('my-app');
          expect(fetchedSvc.slug, 'my-app');
          expect(fetchedSvc.target?.port, 8080);

          final detachedSvc = cloud.client.getService('detached-app');
          expect(detachedSvc.status, ServiceStatus.detached);
          expect(detachedSvc.target, isNull);

          final page = cloud.client.listServices(sandbox: 'web-1', limit: 10, cursor: 'c1');
          expect(page.services, hasLength(1));
          expect(page.services.first.slug, 'my-app');
          expect(page.nextCursor, 'cursor-2');

          final updatedSvc = cloud.client.updateService('my-app', sandbox: 'web-2', port: 9090);
          expect(updatedSvc.target?.sandbox, 'web-2');
          expect(updatedSvc.target?.port, 9090);

          final disabledSvc = cloud.client.disableService('my-app');
          expect(disabledSvc.status, ServiceStatus.disabled);

          final enabledSvc = cloud.client.enableService('my-app');
          expect(enabledSvc.status, ServiceStatus.enabled);

          cloud.client.removeService('my-app');

          // 4. Structured Cloud Service errors
          expect(
            () => cloud.client.getService('missing'),
            throwsA(
              isA<MicrosandboxException>()
                  .having((e) => e.code, 'code', MicrosandboxErrorCode.serviceNotFound)
                  .having((e) => e.changed, 'changed', ChangeState.unchanged),
            ),
          );

          expect(
            () => cloud.client.enableService('unreachable-app'),
            throwsA(
              isA<MicrosandboxException>()
                  .having((e) => e.code, 'code', MicrosandboxErrorCode.serviceError)
                  .having((e) => e.serviceError?.slug, 'slug', 'unreachable-app')
                  .having((e) => e.serviceError?.reason, 'reason', 'target_unreachable')
                  .having((e) => e.serviceError?.changeState, 'changeState', 'unchanged')
                  .having((e) => e.serviceError?.retryAfterMs, 'retryAfterMs', 5000)
                  .having((e) => e.changed, 'changed', ChangeState.unchanged),
            ),
          );

          expect(
            () => cloud.client.enableService('paused-app'),
            throwsA(
              isA<MicrosandboxException>()
                  .having((e) => e.code, 'code', MicrosandboxErrorCode.serviceError)
                  .having((e) => e.serviceError?.slug, 'slug', 'paused-app')
                  .having((e) => e.serviceError?.reason, 'reason', 'service_changes_paused')
                  .having((e) => e.serviceError?.changeState, 'changeState', 'unchanged')
                  .having((e) => e.serviceError?.retryAfterMs, 'retryAfterMs', 12000)
                  .having((e) => e.changed, 'changed', ChangeState.unchanged),
            ),
          );

          expect(
            () => cloud.client.enableService('unknown-app'),
            throwsA(
              isA<MicrosandboxException>()
                  .having((e) => e.code, 'code', MicrosandboxErrorCode.serviceError)
                  .having((e) => e.serviceError?.slug, 'slug', 'unknown-app')
                  .having((e) => e.serviceError?.reason, 'reason', 'outcome_unknown')
                  .having((e) => e.serviceError?.changeState, 'changeState', 'unknown')
                  .having((e) => e.changed, 'changed', ChangeState.unknown),
            ),
          );

          // 5. Out-of-range ports must be rejected in Dart before Uint16 FFI or HTTP.
          final countBeforeInvalid = (await server.requests()).length;
          for (final badPort in [0, -1, 65536, 70000]) {
            expect(
              () => cloud.client.createService('my-app', sandbox: 'web-1', port: badPort),
              throwsA(
                isA<MicrosandboxException>()
                    .having((e) => e.code, 'code', MicrosandboxErrorCode.invalidConfig)
                    .having((e) => e.changed, 'changed', ChangeState.unchanged),
              ),
            );
            expect(
              () => cloud.client.updateService('my-app', sandbox: 'web-1', port: badPort),
              throwsA(
                isA<MicrosandboxException>()
                    .having((e) => e.code, 'code', MicrosandboxErrorCode.invalidConfig)
                    .having((e) => e.changed, 'changed', ChangeState.unchanged),
              ),
            );
          }

          final reqs = await server.requests();
          expect(reqs.length, countBeforeInvalid);
          expect(reqs.every((r) => r['auth'] == 'Bearer msb_test_key_123'), isTrue);

          final listSvcReq = reqs.firstWhere(
            (r) => r['method'] == 'GET' && r['path'] == '/v1/services',
          );
          expect(listSvcReq['query'], {'sandbox': 'web-1', 'cursor': 'c1', 'limit': '10'});

          final routes = reqs.map((r) => '${r['method']} ${r['path']}').toList();
          expect(
            routes,
            containsAll([
              'POST /v1/volumes',
              'GET /v1/volumes/by-name/cache',
              'GET /v1/volumes',
              'DELETE /v1/volumes/by-name/cache',
              'POST /v1/snapshots',
              'GET /v1/snapshots',
              'GET /v1/snapshots/by-name/workshop-base',
              'POST /v1/sandboxes',
              'DELETE /v1/snapshots/snap-uuid-1',
              'DELETE /v1/snapshots/snap-missing-uuid',
              'POST /v1/services',
              'GET /v1/services/my-app',
              'GET /v1/services/detached-app',
              'GET /v1/services/missing',
              'GET /v1/services',
              'PATCH /v1/services/my-app',
              'POST /v1/services/my-app/disable',
              'POST /v1/services/my-app/enable',
              'POST /v1/services/unreachable-app/enable',
              'POST /v1/services/paused-app/enable',
              'POST /v1/services/unknown-app/enable',
              'DELETE /v1/services/my-app',
            ]),
          );
          expect(
            routes.where((r) => r.contains('/v1/snapshots/by-name/snap-missing-uuid')),
            isEmpty,
          );

          // 6. Closed client rejects subsequent calls cleanly.
          cloud.close();
          expect(
            () => cloud.client.listVolumes(),
            throwsA(
              isA<MicrosandboxException>().having(
                (e) => e.code,
                'code',
                MicrosandboxErrorCode.runtime,
              ),
            ),
          );
        },
      );

      test(
        're-entrant close() inside custom toJson() never passes a freed handle to Rust',
        () async {
          final rust = RustCore.load(libraryPath: nativeLibPath!);
          if (!rust.hasCloudRuntime()) {
            markTestSkipped('Loaded libmicrosandbox_uniffi was built without the cloud feature');
            return;
          }

          final server = await _MockCloudServer.start();
          addTearDown(server.close);

          final snapCloud = RemoteContext(
            apiKey: 'msb_test_key_123',
            url: server.url,
            core: rust,
          );
          addTearDown(snapCloud.close);

          expect(
            () => snapCloud.client.createSnapshot(
              'workshop',
              'reentrant-snap',
              options: {'trigger': _ClosingJsonValue(snapCloud.close)},
            ),
            throwsA(
              isA<MicrosandboxException>().having(
                (e) => e.code,
                'code',
                MicrosandboxErrorCode.runtime,
              ),
            ),
          );

          final restoreCloud = RemoteContext(
            apiKey: 'msb_test_key_123',
            url: server.url,
            core: rust,
          );
          addTearDown(restoreCloud.close);

          expect(
            () => restoreCloud.client.restoreSnapshot(
              'snap-uuid-1',
              overrides: {'trigger': _ClosingJsonValue(restoreCloud.close)},
            ),
            throwsA(
              isA<MicrosandboxException>().having(
                (e) => e.code,
                'code',
                MicrosandboxErrorCode.runtime,
              ),
            ),
          );

          expect(await server.requests(), isEmpty);
        },
      );

      test(
        'connection refusal on enableService maps to connectFailed with ChangeState.unchanged',
        () async {
          final rust = RustCore.load(libraryPath: nativeLibPath!);
          if (!rust.hasCloudRuntime()) {
            markTestSkipped('Loaded libmicrosandbox_uniffi was built without the cloud feature');
            return;
          }

          final socket = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
          final closedPort = socket.port;
          await socket.close();

          final cloud = RemoteContext(
            apiKey: 'msb_test_key_123',
            url: 'http://127.0.0.1:$closedPort',
            core: rust,
          );
          addTearDown(cloud.close);

          expect(
            () => cloud.client.enableService('my-app'),
            throwsA(
              isA<MicrosandboxException>()
                  .having((e) => e.code, 'code', MicrosandboxErrorCode.connectFailed)
                  .having((e) => e.changed, 'changed', ChangeState.unchanged),
            ),
          );
        },
      );

      test(
        'uncached stopSandbox retains sandbox identity and blocks createSnapshot if replaced',
        () async {
          final rust = RustCore.load(libraryPath: nativeLibPath!);
          if (!rust.hasCloudRuntime()) {
            markTestSkipped('Loaded libmicrosandbox_uniffi was built without the cloud feature');
            return;
          }

          final server = await _MockCloudServer.start();
          addTearDown(server.close);
          final cloud = RemoteContext(
            apiKey: 'msb_test_key_123',
            url: server.url,
            core: rust,
          );
          addTearDown(cloud.close);

          cloud.client.stopSandbox('uncached-target');

          expect(
            () => cloud.client.createSnapshot('uncached-target', 'should-fail'),
            throwsA(
              isA<MicrosandboxException>().having(
                (e) => e.message,
                'message',
                contains('replaced'),
              ),
            ),
          );

          final reqs = await server.requests();
          final routes = reqs.map((r) => '${r['method']} ${r['path']}').toList();
          expect(routes, contains('POST /v1/sandboxes/sb-old/stop'));
          expect(routes, isNot(contains('POST /v1/snapshots')));
        },
      );

      test(
        'releaseSandboxHandle drops retained per-handle tokens so subsequent calls fail locally',
        () async {
          final rust = RustCore.load(libraryPath: nativeLibPath!);
          if (!rust.hasCloudRuntime()) {
            markTestSkipped('Loaded libmicrosandbox_uniffi was built without the cloud feature');
            return;
          }

          final server = await _MockCloudServer.start();
          addTearDown(server.close);
          final cloud = RemoteContext(
            apiKey: 'msb_test_key_123',
            url: server.url,
            core: rust,
          );
          addTearDown(cloud.close);

          final handles = <String>[];
          for (var i = 0; i < 64; i++) {
            final sandbox = cloud.client.getSandbox('workshop');
            final handleId = sandbox['sandboxId'] as String?;
            expect(handleId, isNotNull);
            expect(handleId, startsWith('__msb_handle:'));
            handles.add(handleId!);
          }
          expect(handles.toSet(), hasLength(64));

          final requestsAfterGets = (await server.requests()).length;
          expect(requestsAfterGets, 64);

          for (final handleId in handles) {
            cloud.client.releaseSandboxHandle(handleId);
          }

          for (final handleId in handles) {
            expect(
              () => cloud.client.sandboxStatus(handleId),
              throwsA(
                isA<MicrosandboxException>().having(
                  (e) => e.code,
                  'code',
                  MicrosandboxErrorCode.sandboxNotFound,
                ),
              ),
            );
          }

          expect((await server.requests()).length, requestsAfterGets);
        },
      );
    },
    skip: nativeLibPath == null
        ? 'Native library libmicrosandbox_uniffi not built (set MSB_FFI_LIB or build target/release-small or target/debug)'
        : false,
  );
}
