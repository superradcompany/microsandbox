import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';

import 'builders.dart';
import 'errors.dart';
import 'native_context.dart';

typedef _VersionNative = Pointer<Utf8> Function();
typedef _VersionDart = Pointer<Utf8> Function();

typedef _BoolProbeNative = Int32 Function();
typedef _BoolProbeDart = int Function();

typedef _UnaryStrNative = Pointer<Utf8> Function(Pointer<Utf8>);
typedef _UnaryStrDart = Pointer<Utf8> Function(Pointer<Utf8>);

typedef _FreeStrNative = Void Function(Pointer<Utf8>);
typedef _FreeStrDart = void Function(Pointer<Utf8>);

typedef _RpcCallbackNative = Pointer<Utf8> Function(
  Pointer<Void> userData,
  Pointer<Utf8> method,
  Pointer<Utf8> paramsJson,
);
typedef _FreeReplyNative = Void Function(Pointer<Utf8> ptr);

typedef _ClientNewNative = Pointer<Void> Function(
  Pointer<NativeFunction<_RpcCallbackNative>> callback,
  Pointer<NativeFunction<_FreeReplyNative>> freeReply,
  Pointer<Void> userData,
);
typedef _ClientNewDart = Pointer<Void> Function(
  Pointer<NativeFunction<_RpcCallbackNative>> callback,
  Pointer<NativeFunction<_FreeReplyNative>> freeReply,
  Pointer<Void> userData,
);

typedef _ClientFreeNative = Void Function(Pointer<Void> client);
typedef _ClientFreeDart = void Function(Pointer<Void> client);

typedef _ClientNullaryNative = Pointer<Utf8> Function(Pointer<Void> client);
typedef _ClientNullaryDart = Pointer<Utf8> Function(Pointer<Void> client);

typedef _ClientUnaryNative = Pointer<Utf8> Function(Pointer<Void> client, Pointer<Utf8> arg);
typedef _ClientUnaryDart = Pointer<Utf8> Function(Pointer<Void> client, Pointer<Utf8> arg);

typedef _ClientLogsNative = Pointer<Utf8> Function(
  Pointer<Void> client,
  Pointer<Utf8> name,
  Int32 tail,
  Int64 sinceMs,
);
typedef _ClientLogsDart = Pointer<Utf8> Function(
  Pointer<Void> client,
  Pointer<Utf8> name,
  int tail,
  int sinceMs,
);

/// Callback invoked by `sdk/rust`'s `BridgeContext` for host lifecycle RPCs.
typedef RustBridgeRpcHandler = String Function(String method, String paramsJson);

/// Direct `dart:ffi` binding to `libmicrosandbox_uniffi` (`sdk/uniffi/lib/c_abi.rs`).
///
/// Reuses the exact same ARM64/x86_64 native library shipped for Swift and Kotlin
/// (0 KB extra native binary footprint for Flutter / Dart apps).
class RustCore {
  final DynamicLibrary _lib;
  final _VersionDart _version;
  final _BoolProbeDart _hasLocalRuntime;
  final _BoolProbeDart _hasCloudRuntime;
  final _BoolProbeDart _isRuntimeInstalled;
  final _VersionDart _ensureRuntime;
  final _UnaryStrDart _validateSandboxName;
  final _UnaryStrDart _validateNetworkPolicy;
  final _UnaryStrDart _buildSandboxConfig;
  final _UnaryStrDart _buildVolumeConfig;
  final _FreeStrDart _freeString;

  RustCore._(this._lib)
      : _version = _lib.lookupFunction<_VersionNative, _VersionDart>('msb_ffi_version'),
        _hasLocalRuntime = _lib.lookupFunction<_BoolProbeNative, _BoolProbeDart>(
          'msb_ffi_has_local_runtime',
        ),
        _hasCloudRuntime = _lib.lookupFunction<_BoolProbeNative, _BoolProbeDart>(
          'msb_ffi_has_cloud_runtime',
        ),
        _isRuntimeInstalled = _lib.lookupFunction<_BoolProbeNative, _BoolProbeDart>(
          'msb_ffi_is_runtime_installed',
        ),
        _ensureRuntime = _lib.lookupFunction<_VersionNative, _VersionDart>(
          'msb_ffi_ensure_runtime',
        ),
        _validateSandboxName = _lib.lookupFunction<_UnaryStrNative, _UnaryStrDart>(
          'msb_ffi_validate_sandbox_name',
        ),
        _validateNetworkPolicy = _lib.lookupFunction<_UnaryStrNative, _UnaryStrDart>(
          'msb_ffi_validate_network_policy',
        ),
        _buildSandboxConfig = _lib.lookupFunction<_UnaryStrNative, _UnaryStrDart>(
          'msb_ffi_build_sandbox_config',
        ),
        _buildVolumeConfig = _lib.lookupFunction<_UnaryStrNative, _UnaryStrDart>(
          'msb_ffi_build_volume_config',
        ),
        _freeString = _lib.lookupFunction<_FreeStrNative, _FreeStrDart>('msb_ffi_free_string');

  /// Open `libmicrosandbox_uniffi` for the current platform (or an explicit path).
  factory RustCore.load({String? libraryPath}) {
    final DynamicLibrary lib;
    if (libraryPath != null) {
      lib = DynamicLibrary.open(libraryPath);
    } else if (Platform.isIOS) {
      lib = DynamicLibrary.process();
    } else if (Platform.isMacOS) {
      lib = DynamicLibrary.open('libmicrosandbox_uniffi.dylib');
    } else if (Platform.isAndroid || Platform.isLinux) {
      lib = DynamicLibrary.open('libmicrosandbox_uniffi.so');
    } else if (Platform.isWindows) {
      lib = DynamicLibrary.open('microsandbox_uniffi.dll');
    } else {
      throw const MicrosandboxException(
        MicrosandboxErrorCode.unsupported,
        'Unsupported platform for libmicrosandbox_uniffi',
      );
    }
    return RustCore._(lib);
  }

  /// Return the compiled `sdk/rust` crate version.
  String sdkVersion() {
    final ptr = _version();
    if (ptr == nullptr) return '';
    try {
      return ptr.toDartString();
    } finally {
      _freeString(ptr);
    }
  }

  /// Return `true` when this native library includes the desktop local VM runtime (`msb` + `vm` / `wasm`).
  bool hasLocalRuntime() => _hasLocalRuntime() != 0;

  /// Return `true` when this native library includes the Managed Cloud backend (`RemoteContext`).
  bool hasCloudRuntime() => _hasCloudRuntime() != 0;

  /// Return `true` when the local runtime is installed (or bundled on mobile).
  bool isRuntimeInstalled() => _isRuntimeInstalled() != 0;

  /// Reuse an existing desktop runtime or install one if missing.
  Map<String, dynamic> ensureRuntime() {
    final raw = _decodeEnvelope(_ensureRuntime())!;
    return jsonDecode(raw) as Map<String, dynamic>;
  }

  /// Underlying loaded `libmicrosandbox_uniffi` handle.
  DynamicLibrary get library => _lib;

  /// Decode an `msb_ffi_*` JSON envelope and free the native string.
  String? decodeEnvelope(Pointer<Utf8> raw) => _decodeEnvelope(raw);

  /// Create a native desktop `LocalContext` client (`msb` + `vm` / `wasm`).
  RustNativeClient createLocalClient({Map<String, dynamic>? options}) {
    return RustNativeClient.open(this, 'msb_ffi_client_new_local', options);
  }

  /// Create a native Managed Cloud `RemoteContext` client.
  RustNativeClient createCloudClient({Map<String, dynamic>? options}) {
    return RustNativeClient.open(this, 'msb_ffi_client_new_cloud', options);
  }

  /// Validate a sandbox name using the canonical `sdk/rust` validator.
  void validateSandboxName(String name) {
    _invokeUnary(_validateSandboxName, name);
  }

  /// Validate a [BuiltNetworkPolicy] using `microsandbox-network`'s pure-Rust
  /// RFC 2181 DNS validator, CIDR/IP parser, and port-range checks.
  Map<String, dynamic> validateNetworkPolicy(BuiltNetworkPolicy policy) {
    final canonical = _invokeUnary(_validateNetworkPolicy, jsonEncode(policy.toJson()));
    return jsonDecode(canonical!) as Map<String, dynamic>;
  }

  /// Validate and build a [SandboxConfig] through the real `sdk/rust` `SandboxBuilder`.
  Map<String, dynamic> buildSandboxConfig(SandboxConfig config) {
    final canonical = _invokeUnary(_buildSandboxConfig, jsonEncode(config.toJson()));
    return jsonDecode(canonical!) as Map<String, dynamic>;
  }

  /// Validate and build a portable volume specification through `sdk/rust`.
  Map<String, dynamic> buildVolumeConfig(Map<String, dynamic> spec) {
    final canonical = _invokeUnary(_buildVolumeConfig, jsonEncode(spec));
    return jsonDecode(canonical!) as Map<String, dynamic>;
  }

  /// Create a [RustBridgeClient] driving `sdk/rust`'s `BridgeContext` over a
  /// Dart RPC handler callback (`msb_ffi_client_*`).
  RustBridgeClient createBridgeClient(RustBridgeRpcHandler handler) {
    return RustBridgeClient._(this, handler);
  }

  String? _invokeUnary(_UnaryStrDart fn, String arg) {
    final cArg = arg.toNativeUtf8();
    try {
      return _decodeEnvelope(fn(cArg));
    } finally {
      malloc.free(cArg);
    }
  }

  String? _decodeEnvelope(Pointer<Utf8> raw) {
    if (raw == nullptr) {
      throw const MicrosandboxException(
        MicrosandboxErrorCode.runtime,
        'Native Rust FFI returned null response',
      );
    }
    try {
      final decoded = jsonDecode(raw.toDartString()) as Map<String, dynamic>;
      if (decoded['ok'] == true) {
        return decoded['result'] as String?;
      }
      final rawServiceError = decoded['serviceError'];
      final serviceError = rawServiceError is Map
          ? ServiceErrorDetails.fromJson(Map<String, dynamic>.from(rawServiceError))
          : null;
      throw MicrosandboxException.fromWire(
        decoded['code'] as String?,
        (decoded['message'] as String?) ?? 'Unknown Rust FFI error',
        serviceError: serviceError,
      );
    } finally {
      _freeString(raw);
    }
  }
}

/// Dart wrapper around `sdk/rust`'s `BridgeContext` (`msb_ffi_client_*`).
///
/// Drives sandbox and volume lifecycle operations through `sdk/rust`, invoking
/// the supplied Dart [RustBridgeRpcHandler] whenever `BridgeContext` performs
/// a host VM RPC.
class RustBridgeClient {
  final RustCore _core;
  final NativeCallable<_RpcCallbackNative> _rpcCallable;
  final NativeCallable<_FreeReplyNative> _freeCallable;
  bool _closed = false;

  final _ClientFreeDart _clientFree;
  final _ClientUnaryDart _createSandbox;
  final _ClientUnaryDart _getSandbox;
  final _ClientNullaryDart _listSandboxes;
  final _ClientUnaryDart _startSandbox;
  final _ClientUnaryDart _stopSandbox;
  final _ClientUnaryDart _killSandbox;
  final _ClientUnaryDart _removeSandbox;
  final _ClientUnaryDart _sandboxMetrics;
  final _ClientLogsDart _sandboxLogs;
  final _ClientUnaryDart _createVolume;
  final _ClientUnaryDart _getVolume;
  final _ClientNullaryDart _listVolumes;
  final _ClientUnaryDart _removeVolume;
  final Map<String, Function> _optionalSymbols = {};

  RustBridgeClient._(this._core, RustBridgeRpcHandler handler)
      : _rpcCallable = NativeCallable<_RpcCallbackNative>.isolateLocal(
          (Pointer<Void> _, Pointer<Utf8> methodPtr, Pointer<Utf8> paramsPtr) {
            try {
              final method = methodPtr.toDartString();
              final params = paramsPtr.toDartString();
              return handler(method, params).toNativeUtf8();
            } on MicrosandboxException catch (err) {
              return jsonEncode({
                'ok': false,
                'code': err.code.wireCode,
                'message': err.message,
              }).toNativeUtf8();
            } catch (err) {
              return jsonEncode({
                'ok': false,
                'code': 'TRANSPORT_ERROR',
                'message': err.toString(),
              }).toNativeUtf8();
            }
          },
        ),
        _freeCallable = NativeCallable<_FreeReplyNative>.isolateLocal(
          (Pointer<Utf8> ptr) {
            if (ptr != nullptr) malloc.free(ptr);
          },
        ),
        _clientFree = _core._lib.lookupFunction<_ClientFreeNative, _ClientFreeDart>('msb_ffi_client_free'),
        _createSandbox = _core._lib.lookupFunction<_ClientUnaryNative, _ClientUnaryDart>(
          'msb_ffi_client_create_sandbox',
        ),
        _getSandbox = _core._lib.lookupFunction<_ClientUnaryNative, _ClientUnaryDart>(
          'msb_ffi_client_get_sandbox',
        ),
        _listSandboxes = _core._lib.lookupFunction<_ClientNullaryNative, _ClientNullaryDart>(
          'msb_ffi_client_list_sandboxes',
        ),
        _startSandbox = _core._lib.lookupFunction<_ClientUnaryNative, _ClientUnaryDart>(
          'msb_ffi_client_start_sandbox',
        ),
        _stopSandbox = _core._lib.lookupFunction<_ClientUnaryNative, _ClientUnaryDart>(
          'msb_ffi_client_stop_sandbox',
        ),
        _killSandbox = _core._lib.lookupFunction<_ClientUnaryNative, _ClientUnaryDart>(
          'msb_ffi_client_kill_sandbox',
        ),
        _removeSandbox = _core._lib.lookupFunction<_ClientUnaryNative, _ClientUnaryDart>(
          'msb_ffi_client_remove_sandbox',
        ),
        _sandboxMetrics = _core._lib.lookupFunction<_ClientUnaryNative, _ClientUnaryDart>(
          'msb_ffi_client_sandbox_metrics',
        ),
        _sandboxLogs = _core._lib.lookupFunction<_ClientLogsNative, _ClientLogsDart>(
          'msb_ffi_client_sandbox_logs',
        ),
        _createVolume = _core._lib.lookupFunction<_ClientUnaryNative, _ClientUnaryDart>(
          'msb_ffi_client_create_volume',
        ),
        _getVolume = _core._lib.lookupFunction<_ClientUnaryNative, _ClientUnaryDart>(
          'msb_ffi_client_get_volume',
        ),
        _listVolumes = _core._lib.lookupFunction<_ClientNullaryNative, _ClientNullaryDart>(
          'msb_ffi_client_list_volumes',
        ),
        _removeVolume = _core._lib.lookupFunction<_ClientUnaryNative, _ClientUnaryDart>(
          'msb_ffi_client_remove_volume',
        ) {
    final clientNew = _core._lib.lookupFunction<_ClientNewNative, _ClientNewDart>('msb_ffi_client_new');
    final ptr = clientNew(_rpcCallable.nativeFunction, _freeCallable.nativeFunction, nullptr);
    if (ptr == nullptr) {
      _rpcCallable.close();
      _freeCallable.close();
      throw const MicrosandboxException(
        MicrosandboxErrorCode.runtime,
        'Failed to initialize Rust BridgeContext client',
      );
    }
    // Store in late-style mutable handle field via helper below.
    _activeHandle = ptr;
  }

  Pointer<Void> _activeHandle = nullptr;

  Pointer<Void> _requireHandle() {
    if (_closed || _activeHandle == nullptr) {
      throw const MicrosandboxException(
        MicrosandboxErrorCode.runtime,
        'RustBridgeClient has been closed',
      );
    }
    return _activeHandle;
  }

  Map<String, dynamic> _callUnaryMap(_ClientUnaryDart fn, String arg) {
    final h = _requireHandle();
    final cArg = arg.toNativeUtf8();
    try {
      final res = _core._decodeEnvelope(fn(h, cArg));
      return jsonDecode(res!) as Map<String, dynamic>;
    } finally {
      malloc.free(cArg);
    }
  }

  void _callUnaryVoid(_ClientUnaryDart fn, String arg) {
    final h = _requireHandle();
    final cArg = arg.toNativeUtf8();
    try {
      _core._decodeEnvelope(fn(h, cArg));
    } finally {
      malloc.free(cArg);
    }
  }

  _ClientUnaryDart _lookupOptionalUnary(String symbol) {
    final cached = _optionalSymbols[symbol];
    if (cached != null) return cached as _ClientUnaryDart;
    try {
      final fn = _core._lib.lookupFunction<_ClientUnaryNative, _ClientUnaryDart>(symbol);
      _optionalSymbols[symbol] = fn;
      return fn;
    } on ArgumentError catch (e) {
      throw MicrosandboxException(
        MicrosandboxErrorCode.unsupported,
        'Loaded libmicrosandbox_uniffi does not export $symbol; upgrade the native library ($e)',
      );
    }
  }

  Map<String, dynamic> createSandbox(SandboxConfig config) =>
      _callUnaryMap(_createSandbox, jsonEncode(config.toJson()));

  Map<String, dynamic> getSandbox(String name) => _callUnaryMap(_getSandbox, name);

  /// Release a retained per-handle sandbox token (`__msb_handle:...`) returned by
  /// [createSandbox], [getSandbox], or [startSandbox].
  void releaseSandboxHandle(String handleId) {
    _requireHandle();
    final fn = _lookupOptionalUnary('msb_ffi_client_release_sandbox_handle');
    _callUnaryVoid(fn, handleId);
  }

  Map<String, dynamic> listSandboxes() {
    final h = _requireHandle();
    final res = _core._decodeEnvelope(_listSandboxes(h));
    return jsonDecode(res!) as Map<String, dynamic>;
  }

  Map<String, dynamic> startSandbox(String name) => _callUnaryMap(_startSandbox, name);

  void stopSandbox(String name) => _callUnaryVoid(_stopSandbox, name);

  void killSandbox(String name) => _callUnaryVoid(_killSandbox, name);

  void removeSandbox(String name) => _callUnaryVoid(_removeSandbox, name);

  Map<String, dynamic> sandboxMetrics(String name) => _callUnaryMap(_sandboxMetrics, name);

  List<dynamic> sandboxLogs(String name, {int? tail, int? sinceMs}) {
    final h = _requireHandle();
    final cName = name.toNativeUtf8();
    try {
      final res = _core._decodeEnvelope(_sandboxLogs(h, cName, tail ?? -1, sinceMs ?? -1));
      return jsonDecode(res!) as List<dynamic>;
    } finally {
      malloc.free(cName);
    }
  }

  Map<String, dynamic> createVolume(Map<String, dynamic> spec) =>
      _callUnaryMap(_createVolume, jsonEncode(spec));

  Map<String, dynamic> getVolume(String name) => _callUnaryMap(_getVolume, name);

  Map<String, dynamic> listVolumes() {
    final h = _requireHandle();
    final res = _core._decodeEnvelope(_listVolumes(h));
    return jsonDecode(res!) as Map<String, dynamic>;
  }

  void removeVolume(String name) => _callUnaryVoid(_removeVolume, name);

  void close() {
    if (_closed) return;
    _closed = true;
    if (_activeHandle != nullptr) {
      _clientFree(_activeHandle);
      _activeHandle = nullptr;
    }
    _rpcCallable.close();
    _freeCallable.close();
  }
}
