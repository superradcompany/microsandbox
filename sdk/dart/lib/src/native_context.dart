import 'dart:convert';
import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'builders.dart';
import 'errors.dart';
import 'resources.dart';
import 'rust_ffi.dart';
import 'sandbox.dart';

typedef _ClientFreeNative = Void Function(Pointer<Void>);
typedef _ClientFreeDart = void Function(Pointer<Void>);
typedef _ClientNullaryNative = Pointer<Utf8> Function(Pointer<Void>);
typedef _ClientNullaryDart = Pointer<Utf8> Function(Pointer<Void>);
typedef _ClientUnaryNative = Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>);
typedef _ClientUnaryDart = Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>);
typedef _ClientBinaryNative = Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>, Pointer<Utf8>);
typedef _ClientBinaryDart = Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>, Pointer<Utf8>);
typedef _ClientTernaryNative = Pointer<Utf8> Function(
  Pointer<Void>,
  Pointer<Utf8>,
  Pointer<Utf8>,
  Pointer<Utf8>,
);
typedef _ClientTernaryDart = Pointer<Utf8> Function(
  Pointer<Void>,
  Pointer<Utf8>,
  Pointer<Utf8>,
  Pointer<Utf8>,
);
typedef _ClientServiceMutateNative = Pointer<Utf8> Function(
  Pointer<Void>,
  Pointer<Utf8>,
  Pointer<Utf8>,
  Uint16,
);
typedef _ClientServiceMutateDart = Pointer<Utf8> Function(
  Pointer<Void>,
  Pointer<Utf8>,
  Pointer<Utf8>,
  int,
);

/// Direct `dart:ffi` wrapper over `LocalContext` (`msb` + `vm` / `wasm`)
/// and `RemoteContext` (Managed Cloud) compiled into `libmicrosandbox_uniffi`.
class RustNativeClient {
  final RustCore _core;
  final Pointer<Void> _handle;
  bool _closed = false;

  final _ClientFreeDart _clientFree;
  final _ClientUnaryDart _createSandbox;
  final _ClientUnaryDart _getSandbox;
  final _ClientNullaryDart _listSandboxes;
  final _ClientUnaryDart _startSandbox;
  final _ClientUnaryDart _stopSandbox;
  final _ClientUnaryDart _destroySandbox;
  final _ClientUnaryDart _removeSandbox;
  final _ClientUnaryDart _sandboxStatus;
  final _ClientTernaryDart _execSandbox;
  final _ClientBinaryDart _shellSandbox;
  final Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>, Pointer<Utf8>, int) _sshExec;
  final _ClientBinaryDart _fsRead;
  final _ClientTernaryDart _fsWrite;
  final _ClientBinaryDart _fsList;
  final Map<String, Function> _optionalSymbols = {};

  RustNativeClient._(this._core, this._handle, this._clientFree)
      : _createSandbox = _core.library.lookupFunction<_ClientUnaryNative, _ClientUnaryDart>(
          'msb_ffi_client_create_sandbox',
        ),
        _getSandbox = _core.library.lookupFunction<_ClientUnaryNative, _ClientUnaryDart>(
          'msb_ffi_client_get_sandbox',
        ),
        _listSandboxes = _core.library.lookupFunction<_ClientNullaryNative, _ClientNullaryDart>(
          'msb_ffi_client_list_sandboxes',
        ),
        _startSandbox = _core.library.lookupFunction<_ClientUnaryNative, _ClientUnaryDart>(
          'msb_ffi_client_start_sandbox',
        ),
        _stopSandbox = _core.library.lookupFunction<_ClientUnaryNative, _ClientUnaryDart>(
          'msb_ffi_client_stop_sandbox',
        ),
        _destroySandbox = _core.library.lookupFunction<_ClientUnaryNative, _ClientUnaryDart>(
          'msb_ffi_client_destroy_sandbox',
        ),
        _removeSandbox = _core.library.lookupFunction<_ClientUnaryNative, _ClientUnaryDart>(
          'msb_ffi_client_remove_sandbox',
        ),
        _sandboxStatus = _core.library.lookupFunction<_ClientUnaryNative, _ClientUnaryDart>(
          'msb_ffi_client_sandbox_status',
        ),
        _execSandbox = _core.library.lookupFunction<_ClientTernaryNative, _ClientTernaryDart>(
          'msb_ffi_client_exec_sandbox',
        ),
        _shellSandbox = _core.library.lookupFunction<_ClientBinaryNative, _ClientBinaryDart>(
          'msb_ffi_client_shell_sandbox',
        ),
        _sshExec = _core.library.lookupFunction<
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>, Pointer<Utf8>, Int64),
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>, Pointer<Utf8>, int)>(
          'msb_ffi_client_ssh_exec',
        ),
        _fsRead = _core.library.lookupFunction<_ClientBinaryNative, _ClientBinaryDart>(
          'msb_ffi_client_fs_read',
        ),
        _fsWrite = _core.library.lookupFunction<_ClientTernaryNative, _ClientTernaryDart>(
          'msb_ffi_client_fs_write',
        ),
        _fsList = _core.library.lookupFunction<_ClientBinaryNative, _ClientBinaryDart>(
          'msb_ffi_client_fs_list',
        );

  static RustNativeClient open(RustCore core, String symbol, Map<String, dynamic>? options) {
    final optsJson = options != null ? jsonEncode(options) : null;
    final clientFree = core.library.lookupFunction<_ClientFreeNative, _ClientFreeDart>(
      'msb_ffi_client_free',
    );
    Pointer<Utf8> cOpts = nullptr;
    Pointer<Pointer<Utf8>> outErr = nullptr;
    try {
      if (optsJson != null) {
        cOpts = optsJson.toNativeUtf8();
      }
      outErr = calloc<Pointer<Utf8>>();
      Pointer<Void> handle;
      try {
        final ctorWithErr = core.library.lookupFunction<
            Pointer<Void> Function(Pointer<Utf8>, Pointer<Pointer<Utf8>>),
            Pointer<Void> Function(Pointer<Utf8>, Pointer<Pointer<Utf8>>)>('${symbol}_with_error');
        handle = ctorWithErr(cOpts, outErr);
      } on ArgumentError {
        final Pointer<Void> Function(Pointer<Utf8>) ctor;
        try {
          ctor = core.library.lookupFunction<
              Pointer<Void> Function(Pointer<Utf8>),
              Pointer<Void> Function(Pointer<Utf8>)>(symbol);
        } on ArgumentError catch (e) {
          throw MicrosandboxException(
            MicrosandboxErrorCode.unsupported,
            'Loaded libmicrosandbox_uniffi does not export $symbol ($e)',
          );
        }
        handle = ctor(cOpts);
      }
      if (handle == nullptr) {
        if (outErr.value != nullptr) {
          core.decodeEnvelope(outErr.value);
        }
        throw MicrosandboxException(
          MicrosandboxErrorCode.unsupported,
          'Native runtime $symbol unavailable or invalid configuration',
        );
      }
      try {
        return RustNativeClient._(core, handle, clientFree);
      } catch (_) {
        clientFree(handle);
        rethrow;
      }
    } finally {
      if (cOpts != nullptr) malloc.free(cOpts);
      if (outErr != nullptr) calloc.free(outErr);
    }
  }

  Map<String, dynamic> createSandbox(SandboxConfig config) {
    _ensureOpen();
    final specJson = jsonEncode(config.toJson());
    _ensureOpen();
    final raw = _callUnary(_createSandbox, specJson);
    return jsonDecode(raw!) as Map<String, dynamic>;
  }

  Map<String, dynamic> getSandbox(String name) {
    _ensureOpen();
    final raw = _callUnary(_getSandbox, name);
    return jsonDecode(raw!) as Map<String, dynamic>;
  }

  /// Release a retained per-handle sandbox token (`__msb_handle:...`) returned by
  /// [createSandbox], [getSandbox], [startSandbox], or [restoreSnapshot].
  void releaseSandboxHandle(String handleId) {
    _ensureOpen();
    final fn = _lookupOptionalUnary('msb_ffi_client_release_sandbox_handle');
    _callUnary(fn, handleId);
  }

  Map<String, dynamic> listSandboxes() {
    _ensureOpen();
    final raw = _core.decodeEnvelope(_listSandboxes(_handle));
    return jsonDecode(raw!) as Map<String, dynamic>;
  }

  Map<String, dynamic> startSandbox(String name) {
    _ensureOpen();
    final raw = _callUnary(_startSandbox, name);
    return jsonDecode(raw!) as Map<String, dynamic>;
  }

  void stopSandbox(String name) {
    _ensureOpen();
    _callUnary(_stopSandbox, name);
  }

  void destroySandbox(String name) {
    _ensureOpen();
    _callUnary(_destroySandbox, name);
  }

  void removeSandbox(String name) {
    _ensureOpen();
    _callUnary(_removeSandbox, name);
  }

  String sandboxStatus(String name) {
    _ensureOpen();
    return _callUnary(_sandboxStatus, name) ?? 'stopped';
  }

  ExecOutput exec(String name, String cmd, [List<String> args = const [], Map<String, dynamic>? options]) {
    _ensureOpen();
    final merged = <String, dynamic>{...?options};
    if (args.isNotEmpty) {
      merged['args'] = [...args, ...?(merged['args'] as List<dynamic>?)];
    }
    final optsJson = merged.isEmpty ? null : jsonEncode(merged);
    _ensureOpen();
    Pointer<Utf8> cName = nullptr;
    Pointer<Utf8> cCmd = nullptr;
    Pointer<Utf8> cOpts = nullptr;
    try {
      cName = name.toNativeUtf8();
      cCmd = cmd.toNativeUtf8();
      if (optsJson != null) cOpts = optsJson.toNativeUtf8();
      final raw = _core.decodeEnvelope(_execSandbox(_handle, cName, cCmd, cOpts))!;
      return _decodeExecOutput(raw);
    } finally {
      if (cName != nullptr) malloc.free(cName);
      if (cCmd != nullptr) malloc.free(cCmd);
      if (cOpts != nullptr) malloc.free(cOpts);
    }
  }

  ExecOutput shell(String name, String script) {
    _ensureOpen();
    Pointer<Utf8> cName = nullptr;
    Pointer<Utf8> cScript = nullptr;
    try {
      cName = name.toNativeUtf8();
      cScript = script.toNativeUtf8();
      final raw = _core.decodeEnvelope(_shellSandbox(_handle, cName, cScript))!;
      return _decodeExecOutput(raw);
    } finally {
      if (cName != nullptr) malloc.free(cName);
      if (cScript != nullptr) malloc.free(cScript);
    }
  }

  /// Execute a command over a native in-process SSH session (Desktop or Cloud).
  /// Pass `inactivityTimeoutSecs: 0` to disable the inactivity timeout.
  ExecOutput sshExec(String name, String command, {int? inactivityTimeoutSecs}) {
    _ensureOpen();
    Pointer<Utf8> cName = nullptr;
    Pointer<Utf8> cCommand = nullptr;
    try {
      cName = name.toNativeUtf8();
      cCommand = command.toNativeUtf8();
      final raw = _core.decodeEnvelope(
        _sshExec(_handle, cName, cCommand, inactivityTimeoutSecs ?? -1),
      )!;
      return _decodeExecOutput(raw);
    } finally {
      if (cName != nullptr) malloc.free(cName);
      if (cCommand != nullptr) malloc.free(cCommand);
    }
  }

  Uint8List fsRead(String name, String path) {
    _ensureOpen();
    Pointer<Utf8> cName = nullptr;
    Pointer<Utf8> cPath = nullptr;
    try {
      cName = name.toNativeUtf8();
      cPath = path.toNativeUtf8();
      final raw = _core.decodeEnvelope(_fsRead(_handle, cName, cPath))!;
      final obj = jsonDecode(raw) as Map<String, dynamic>;
      return base64Decode((obj['dataBase64'] as String?) ?? '');
    } finally {
      if (cName != nullptr) malloc.free(cName);
      if (cPath != nullptr) malloc.free(cPath);
    }
  }

  void fsWrite(String name, String path, Uint8List data) {
    _ensureOpen();
    final encoded = base64Encode(data);
    _ensureOpen();
    Pointer<Utf8> cName = nullptr;
    Pointer<Utf8> cPath = nullptr;
    Pointer<Utf8> cData = nullptr;
    try {
      cName = name.toNativeUtf8();
      cPath = path.toNativeUtf8();
      cData = encoded.toNativeUtf8();
      _core.decodeEnvelope(_fsWrite(_handle, cName, cPath, cData));
    } finally {
      if (cName != nullptr) malloc.free(cName);
      if (cPath != nullptr) malloc.free(cPath);
      if (cData != nullptr) malloc.free(cData);
    }
  }

  List<Map<String, dynamic>> fsList(String name, String path) {
    _ensureOpen();
    Pointer<Utf8> cName = nullptr;
    Pointer<Utf8> cPath = nullptr;
    try {
      cName = name.toNativeUtf8();
      cPath = path.toNativeUtf8();
      final raw = _core.decodeEnvelope(_fsList(_handle, cName, cPath))!;
      return (jsonDecode(raw) as List<dynamic>).cast<Map<String, dynamic>>();
    } finally {
      if (cName != nullptr) malloc.free(cName);
      if (cPath != nullptr) malloc.free(cPath);
    }
  }

  // Volumes

  Map<String, dynamic> createVolume(VolumeCreateSpec spec) {
    _ensureOpen();
    final fn = _lookupOptionalUnary('msb_ffi_client_create_volume');
    final specJson = jsonEncode(spec.toJson());
    _ensureOpen();
    final raw = _callUnary(fn, specJson);
    return jsonDecode(raw!) as Map<String, dynamic>;
  }

  Map<String, dynamic> getVolume(String name) {
    _ensureOpen();
    final fn = _lookupOptionalUnary('msb_ffi_client_get_volume');
    final raw = _callUnary(fn, name);
    return jsonDecode(raw!) as Map<String, dynamic>;
  }

  List<Map<String, dynamic>> listVolumes() {
    _ensureOpen();
    final fn = _lookupOptionalNullary('msb_ffi_client_list_volumes');
    final raw = _core.decodeEnvelope(fn(_handle))!;
    final obj = jsonDecode(raw) as Map<String, dynamic>;
    final items = (obj['items'] as List<dynamic>?) ?? const [];
    return items.map((e) => Map<String, dynamic>.from(e as Map)).toList();
  }

  void removeVolume(String name) {
    _ensureOpen();
    final fn = _lookupOptionalUnary('msb_ffi_client_remove_volume');
    _callUnary(fn, name);
  }

  // Snapshots

  Map<String, dynamic> createSnapshot(
    String sandboxName,
    String name, {
    Map<String, dynamic>? options,
  }) {
    _ensureOpen();
    final fn = _lookupOptionalTernary('msb_ffi_client_sandbox_snapshot');
    final optsJson = options != null ? jsonEncode(options) : null;
    _ensureOpen();
    Pointer<Utf8> cSandbox = nullptr;
    Pointer<Utf8> cName = nullptr;
    Pointer<Utf8> cOpts = nullptr;
    try {
      cSandbox = sandboxName.toNativeUtf8();
      cName = name.toNativeUtf8();
      if (optsJson != null) cOpts = optsJson.toNativeUtf8();
      final raw = _core.decodeEnvelope(fn(_handle, cSandbox, cName, cOpts))!;
      return jsonDecode(raw) as Map<String, dynamic>;
    } finally {
      if (cSandbox != nullptr) malloc.free(cSandbox);
      if (cName != nullptr) malloc.free(cName);
      if (cOpts != nullptr) malloc.free(cOpts);
    }
  }

  List<Map<String, dynamic>> listSnapshots() {
    _ensureOpen();
    final fn = _lookupOptionalNullary('msb_ffi_client_list_snapshots');
    final raw = _core.decodeEnvelope(fn(_handle))!;
    final obj = jsonDecode(raw) as Map<String, dynamic>;
    final items = (obj['items'] as List<dynamic>?) ?? const [];
    return items.map((e) => Map<String, dynamic>.from(e as Map)).toList();
  }

  Map<String, dynamic> getSnapshot(String nameOrId) {
    _ensureOpen();
    final fn = _lookupOptionalUnary('msb_ffi_client_get_snapshot');
    final raw = _callUnary(fn, nameOrId);
    return jsonDecode(raw!) as Map<String, dynamic>;
  }

  void removeSnapshot(String nameOrId) {
    _ensureOpen();
    final fn = _lookupOptionalUnary('msb_ffi_client_remove_snapshot');
    _callUnary(fn, nameOrId);
  }

  void removeSnapshotById(String id) {
    _ensureOpen();
    final fn = _lookupOptionalUnary('msb_ffi_client_remove_snapshot_by_id');
    _callUnary(fn, id);
  }

  Map<String, dynamic> restoreSnapshot(String snapshot, {Map<String, dynamic>? overrides}) {
    _ensureOpen();
    final fn = _lookupOptionalBinary('msb_ffi_client_restore_snapshot');
    final overridesJson = overrides != null ? jsonEncode(overrides) : null;
    _ensureOpen();
    Pointer<Utf8> cSnapshot = nullptr;
    Pointer<Utf8> cOverrides = nullptr;
    try {
      cSnapshot = snapshot.toNativeUtf8();
      if (overridesJson != null) cOverrides = overridesJson.toNativeUtf8();
      final raw = _core.decodeEnvelope(fn(_handle, cSnapshot, cOverrides))!;
      return jsonDecode(raw) as Map<String, dynamic>;
    } finally {
      if (cSnapshot != nullptr) malloc.free(cSnapshot);
      if (cOverrides != nullptr) malloc.free(cOverrides);
    }
  }

  // Cloud Services

  ServiceInfo createService(String slug, {required String sandbox, required int port}) {
    _ensureOpen();
    _validateServicePort(port);
    final fn = _lookupOptionalServiceMutate('msb_ffi_client_create_service');
    Pointer<Utf8> cSlug = nullptr;
    Pointer<Utf8> cSandbox = nullptr;
    try {
      cSlug = slug.toNativeUtf8();
      cSandbox = sandbox.toNativeUtf8();
      final raw = _core.decodeEnvelope(fn(_handle, cSlug, cSandbox, port))!;
      return ServiceInfo.fromJson(jsonDecode(raw) as Map<String, dynamic>);
    } finally {
      if (cSlug != nullptr) malloc.free(cSlug);
      if (cSandbox != nullptr) malloc.free(cSandbox);
    }
  }

  ServiceInfo getService(String slug) {
    _ensureOpen();
    final fn = _lookupOptionalUnary('msb_ffi_client_get_service');
    final raw = _callUnary(fn, slug)!;
    return ServiceInfo.fromJson(jsonDecode(raw) as Map<String, dynamic>);
  }

  ServicePage listServices({String? sandbox, int? limit, String? cursor}) {
    _ensureOpen();
    final fn = _lookupOptionalUnary('msb_ffi_client_list_services');
    final opts = <String, dynamic>{
      if (sandbox != null) 'sandbox': sandbox,
      if (limit != null) 'limit': limit,
      if (cursor != null) 'cursor': cursor,
    };
    final optsJson = opts.isEmpty ? null : jsonEncode(opts);
    _ensureOpen();
    Pointer<Utf8> cOpts = nullptr;
    try {
      if (optsJson != null) cOpts = optsJson.toNativeUtf8();
      final raw = _core.decodeEnvelope(fn(_handle, cOpts))!;
      return ServicePage.fromJson(jsonDecode(raw) as Map<String, dynamic>);
    } finally {
      if (cOpts != nullptr) malloc.free(cOpts);
    }
  }

  ServiceInfo updateService(String slug, {required String sandbox, required int port}) {
    _ensureOpen();
    _validateServicePort(port);
    final fn = _lookupOptionalServiceMutate('msb_ffi_client_update_service');
    Pointer<Utf8> cSlug = nullptr;
    Pointer<Utf8> cSandbox = nullptr;
    try {
      cSlug = slug.toNativeUtf8();
      cSandbox = sandbox.toNativeUtf8();
      final raw = _core.decodeEnvelope(fn(_handle, cSlug, cSandbox, port))!;
      return ServiceInfo.fromJson(jsonDecode(raw) as Map<String, dynamic>);
    } finally {
      if (cSlug != nullptr) malloc.free(cSlug);
      if (cSandbox != nullptr) malloc.free(cSandbox);
    }
  }

  ServiceInfo enableService(String slug) {
    _ensureOpen();
    final fn = _lookupOptionalUnary('msb_ffi_client_enable_service');
    final raw = _callUnary(fn, slug)!;
    return ServiceInfo.fromJson(jsonDecode(raw) as Map<String, dynamic>);
  }

  ServiceInfo disableService(String slug) {
    _ensureOpen();
    final fn = _lookupOptionalUnary('msb_ffi_client_disable_service');
    final raw = _callUnary(fn, slug)!;
    return ServiceInfo.fromJson(jsonDecode(raw) as Map<String, dynamic>);
  }

  void removeService(String slug) {
    _ensureOpen();
    final fn = _lookupOptionalUnary('msb_ffi_client_remove_service');
    _callUnary(fn, slug);
  }

  void close() {
    if (_closed) return;
    _closed = true;
    _clientFree(_handle);
  }

  T _lookupOptional<T extends Function>(String symbol, T Function() lookup) {
    final cached = _optionalSymbols[symbol];
    if (cached != null) return cached as T;
    try {
      final fn = lookup();
      _optionalSymbols[symbol] = fn;
      return fn;
    } on ArgumentError catch (e) {
      throw MicrosandboxException(
        MicrosandboxErrorCode.unsupported,
        'Loaded libmicrosandbox_uniffi does not export $symbol; upgrade the native library ($e)',
      );
    }
  }

  _ClientNullaryDart _lookupOptionalNullary(String symbol) => _lookupOptional(
        symbol,
        () => _core.library.lookupFunction<_ClientNullaryNative, _ClientNullaryDart>(symbol),
      );

  _ClientUnaryDart _lookupOptionalUnary(String symbol) => _lookupOptional(
        symbol,
        () => _core.library.lookupFunction<_ClientUnaryNative, _ClientUnaryDart>(symbol),
      );

  _ClientBinaryDart _lookupOptionalBinary(String symbol) => _lookupOptional(
        symbol,
        () => _core.library.lookupFunction<_ClientBinaryNative, _ClientBinaryDart>(symbol),
      );

  _ClientTernaryDart _lookupOptionalTernary(String symbol) => _lookupOptional(
        symbol,
        () => _core.library.lookupFunction<_ClientTernaryNative, _ClientTernaryDart>(symbol),
      );

  _ClientServiceMutateDart _lookupOptionalServiceMutate(String symbol) => _lookupOptional(
        symbol,
        () => _core.library.lookupFunction<_ClientServiceMutateNative, _ClientServiceMutateDart>(
          symbol,
        ),
      );

  String? _callUnary(Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>) fn, String arg) {
    _ensureOpen();
    final cArg = arg.toNativeUtf8();
    try {
      return _core.decodeEnvelope(fn(_handle, cArg));
    } finally {
      malloc.free(cArg);
    }
  }

  void _ensureOpen() {
    if (_closed) {
      throw const MicrosandboxException(MicrosandboxErrorCode.runtime, 'RustNativeClient is closed');
    }
  }

  static void _validateServicePort(int port) {
    if (port < 1 || port > 65535) {
      throw MicrosandboxException(
        MicrosandboxErrorCode.invalidConfig,
        'service target port must be between 1 and 65535 (got $port)',
      );
    }
  }

  static ExecOutput _decodeExecOutput(String raw) {
    final obj = jsonDecode(raw) as Map<String, dynamic>;
    final status = (obj['status'] as Map<String, dynamic>?) ?? const {};
    return ExecOutput(
      code: (status['code'] as num?)?.toInt() ?? 0,
      stdoutBytes: base64Decode((obj['stdoutBase64'] as String?) ?? ''),
      stderrBytes: base64Decode((obj['stderrBase64'] as String?) ?? ''),
    );
  }
}

/// High-level desktop Dart context (`msb` + `vm` KVM/HVF/WHP or `--runtime wasm`).
class LocalContext {
  final RustNativeClient client;

  LocalContext({RustCore? core, Map<String, dynamic>? options})
      : client = RustNativeClient.open(core ?? RustCore.load(), 'msb_ffi_client_new_local', options);

  void close() => client.close();
}

/// High-level Managed Cloud context (works from desktop Dart and mobile Flutter when built with `cloud`).
class RemoteContext {
  final RustNativeClient client;

  RemoteContext({
    required String apiKey,
    String? url,
    int? requestTimeoutMs,
    RustCore? core,
  }) : client = RustNativeClient.open(
          core ?? RustCore.load(),
          'msb_ffi_client_new_cloud',
          {
            'apiKey': apiKey,
            if (url != null) 'url': url,
            if (requestTimeoutMs != null) 'requestTimeoutMs': requestTimeoutMs,
          },
        );

  RemoteContext.fromEnv({RustCore? core})
      : client = RustNativeClient.open(core ?? RustCore.load(), 'msb_ffi_client_new_cloud', null);

  void close() => client.close();
}

/// Resolved local runtime paths (`bundled == true` on mobile targets).
class ResolvedRuntime {
  final String? msbPath;
  final String? libkrunfwPath;
  final bool bundled;

  const ResolvedRuntime({
    required this.msbPath,
    required this.libkrunfwPath,
    required this.bundled,
  });
}

/// Return `true` when the local runtime is installed (or bundled on mobile).
bool isRuntimeInstalled({RustCore? core}) => (core ?? RustCore.load()).isRuntimeInstalled();

/// Reuse an existing desktop runtime or install one if missing.
Future<ResolvedRuntime> ensureRuntime({RustCore? core}) async {
  final raw = (core ?? RustCore.load()).ensureRuntime();
  return ResolvedRuntime(
    msbPath: raw['msbPath'] as String?,
    libkrunfwPath: raw['libkrunfwPath'] as String?,
    bundled: (raw['bundled'] as bool?) ?? false,
  );
}
