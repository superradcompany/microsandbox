import 'dart:convert';
import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'builders.dart';
import 'errors.dart';
import 'rust_ffi.dart';
import 'sandbox.dart';

/// Direct `dart:ffi` wrapper over `LocalContext` (`msb` + `libkrun` / `unkernel`)
/// and `RemoteContext` (Managed Cloud) compiled into `libmicrosandbox_uniffi`.
class RustNativeClient {
  final RustCore _core;
  final Pointer<Void> _handle;
  bool _closed = false;

  final void Function(Pointer<Void>) _clientFree;
  final Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>) _createSandbox;
  final Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>) _getSandbox;
  final Pointer<Utf8> Function(Pointer<Void>) _listSandboxes;
  final Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>) _startSandbox;
  final Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>) _stopSandbox;
  final Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>) _destroySandbox;
  final Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>) _removeSandbox;
  final Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>) _sandboxStatus;
  final Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>) _execSandbox;
  final Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>, Pointer<Utf8>) _shellSandbox;
  final Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>, Pointer<Utf8>, int) _sshExec;
  final Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>, Pointer<Utf8>) _fsRead;
  final Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>) _fsWrite;
  final Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>, Pointer<Utf8>) _fsList;

  RustNativeClient._(this._core, this._handle)
      : _clientFree = _core.library.lookupFunction<Void Function(Pointer<Void>), void Function(Pointer<Void>)>(
          'msb_ffi_client_free',
        ),
        _createSandbox = _core.library.lookupFunction<
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>),
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>)>('msb_ffi_client_create_sandbox'),
        _getSandbox = _core.library.lookupFunction<
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>),
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>)>('msb_ffi_client_get_sandbox'),
        _listSandboxes = _core.library.lookupFunction<
            Pointer<Utf8> Function(Pointer<Void>),
            Pointer<Utf8> Function(Pointer<Void>)>('msb_ffi_client_list_sandboxes'),
        _startSandbox = _core.library.lookupFunction<
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>),
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>)>('msb_ffi_client_start_sandbox'),
        _stopSandbox = _core.library.lookupFunction<
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>),
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>)>('msb_ffi_client_stop_sandbox'),
        _destroySandbox = _core.library.lookupFunction<
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>),
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>)>('msb_ffi_client_destroy_sandbox'),
        _removeSandbox = _core.library.lookupFunction<
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>),
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>)>('msb_ffi_client_remove_sandbox'),
        _sandboxStatus = _core.library.lookupFunction<
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>),
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>)>('msb_ffi_client_sandbox_status'),
        _execSandbox = _core.library.lookupFunction<
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>),
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>)>(
          'msb_ffi_client_exec_sandbox',
        ),
        _shellSandbox = _core.library.lookupFunction<
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>, Pointer<Utf8>),
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>, Pointer<Utf8>)>(
          'msb_ffi_client_shell_sandbox',
        ),
        _sshExec = _core.library.lookupFunction<
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>, Pointer<Utf8>, Int64),
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>, Pointer<Utf8>, int)>(
          'msb_ffi_client_ssh_exec',
        ),
        _fsRead = _core.library.lookupFunction<
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>, Pointer<Utf8>),
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>, Pointer<Utf8>)>('msb_ffi_client_fs_read'),
        _fsWrite = _core.library.lookupFunction<
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>),
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>, Pointer<Utf8>, Pointer<Utf8>)>(
          'msb_ffi_client_fs_write',
        ),
        _fsList = _core.library.lookupFunction<
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>, Pointer<Utf8>),
            Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>, Pointer<Utf8>)>('msb_ffi_client_fs_list');

  static RustNativeClient open(RustCore core, String symbol, Map<String, dynamic>? options) {
    final cOpts = options != null ? jsonEncode(options).toNativeUtf8() : nullptr;
    final outErr = calloc<Pointer<Utf8>>();
    try {
      Pointer<Void> handle;
      try {
        final ctorWithErr = core.library.lookupFunction<
            Pointer<Void> Function(Pointer<Utf8>, Pointer<Pointer<Utf8>>),
            Pointer<Void> Function(Pointer<Utf8>, Pointer<Pointer<Utf8>>)>('${symbol}_with_error');
        handle = ctorWithErr(cOpts, outErr);
      } on ArgumentError {
        final ctor = core.library.lookupFunction<
            Pointer<Void> Function(Pointer<Utf8>),
            Pointer<Void> Function(Pointer<Utf8>)>(symbol);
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
      return RustNativeClient._(core, handle);
    } finally {
      if (cOpts != nullptr) malloc.free(cOpts);
      calloc.free(outErr);
    }
  }

  Map<String, dynamic> createSandbox(SandboxConfig config) {
    _ensureOpen();
    final raw = _callUnary(_createSandbox, jsonEncode(config.toJson()));
    return jsonDecode(raw!) as Map<String, dynamic>;
  }

  Map<String, dynamic> getSandbox(String name) {
    _ensureOpen();
    final raw = _callUnary(_getSandbox, name);
    return jsonDecode(raw!) as Map<String, dynamic>;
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
    final cName = name.toNativeUtf8();
    final cCmd = cmd.toNativeUtf8();
    final cOpts = merged.isEmpty ? nullptr : jsonEncode(merged).toNativeUtf8();
    try {
      final raw = _core.decodeEnvelope(_execSandbox(_handle, cName, cCmd, cOpts))!;
      return _decodeExecOutput(raw);
    } finally {
      malloc.free(cName);
      malloc.free(cCmd);
      if (cOpts != nullptr) malloc.free(cOpts);
    }
  }

  ExecOutput shell(String name, String script) {
    _ensureOpen();
    final cName = name.toNativeUtf8();
    final cScript = script.toNativeUtf8();
    try {
      final raw = _core.decodeEnvelope(_shellSandbox(_handle, cName, cScript))!;
      return _decodeExecOutput(raw);
    } finally {
      malloc.free(cName);
      malloc.free(cScript);
    }
  }

  /// Execute a command over a native in-process SSH session (Desktop or Cloud).
  /// Pass `inactivityTimeoutSecs: 0` to disable the inactivity timeout.
  ExecOutput sshExec(String name, String command, {int? inactivityTimeoutSecs}) {
    _ensureOpen();
    final cName = name.toNativeUtf8();
    final cCommand = command.toNativeUtf8();
    try {
      final raw = _core.decodeEnvelope(
        _sshExec(_handle, cName, cCommand, inactivityTimeoutSecs ?? -1),
      )!;
      return _decodeExecOutput(raw);
    } finally {
      malloc.free(cName);
      malloc.free(cCommand);
    }
  }

  Uint8List fsRead(String name, String path) {
    _ensureOpen();
    final cName = name.toNativeUtf8();
    final cPath = path.toNativeUtf8();
    try {
      final raw = _core.decodeEnvelope(_fsRead(_handle, cName, cPath))!;
      final obj = jsonDecode(raw) as Map<String, dynamic>;
      return base64Decode((obj['dataBase64'] as String?) ?? '');
    } finally {
      malloc.free(cName);
      malloc.free(cPath);
    }
  }

  void fsWrite(String name, String path, Uint8List data) {
    _ensureOpen();
    final cName = name.toNativeUtf8();
    final cPath = path.toNativeUtf8();
    final cData = base64Encode(data).toNativeUtf8();
    try {
      _core.decodeEnvelope(_fsWrite(_handle, cName, cPath, cData));
    } finally {
      malloc.free(cName);
      malloc.free(cPath);
      malloc.free(cData);
    }
  }

  List<Map<String, dynamic>> fsList(String name, String path) {
    _ensureOpen();
    final cName = name.toNativeUtf8();
    final cPath = path.toNativeUtf8();
    try {
      final raw = _core.decodeEnvelope(_fsList(_handle, cName, cPath))!;
      return (jsonDecode(raw) as List<dynamic>).cast<Map<String, dynamic>>();
    } finally {
      malloc.free(cName);
      malloc.free(cPath);
    }
  }

  void close() {
    if (_closed) return;
    _closed = true;
    _clientFree(_handle);
  }

  String? _callUnary(Pointer<Utf8> Function(Pointer<Void>, Pointer<Utf8>) fn, String arg) {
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

/// High-level desktop Dart context (`msb` + `libkrun` KVM/HVF/WHP or `--runtime unkernel`).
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
