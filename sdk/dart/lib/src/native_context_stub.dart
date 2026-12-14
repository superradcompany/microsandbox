import 'dart:typed_data';

import 'builders.dart';
import 'errors.dart';
import 'rust_ffi_stub.dart';
import 'sandbox.dart';

/// Web stub for [RustNativeClient]. Native `dart:ffi` desktop/cloud clients are
/// only available when `dart.library.ffi` is present.
class RustNativeClient {
  static Never _unsupported() {
    throw const MicrosandboxException(
      MicrosandboxErrorCode.unsupported,
      'RustNativeClient is unavailable on web targets; use WebViewBridgeEngine / MicrosandboxFlutterWeb.',
    );
  }

  void close() {}

  Map<String, dynamic> createSandbox(SandboxConfig config) => _unsupported();
  Map<String, dynamic> getSandbox(String name) => _unsupported();
  Map<String, dynamic> listSandboxes() => _unsupported();
  Map<String, dynamic> startSandbox(String name) => _unsupported();
  void stopSandbox(String name) => _unsupported();
  void destroySandbox(String name) => _unsupported();
  void removeSandbox(String name) => _unsupported();
  String sandboxStatus(String name) => _unsupported();
  ExecOutput exec(String name, String cmd, [List<String> args = const [], Map<String, dynamic>? options]) =>
      _unsupported();
  ExecOutput shell(String name, String script) => _unsupported();
  ExecOutput sshExec(String name, String command, {int? inactivityTimeoutSecs}) => _unsupported();
  Uint8List fsRead(String name, String path) => _unsupported();
  void fsWrite(String name, String path, Uint8List data) => _unsupported();
  List<dynamic> fsList(String name, String path) => _unsupported();
}

/// Web stub for [LocalContext].
class LocalContext {
  RustNativeClient get client => _unsupported();

  LocalContext({RustCore? core, Map<String, dynamic>? options}) {
    _unsupported();
  }

  void close() {}

  static Never _unsupported() {
    throw const MicrosandboxException(
      MicrosandboxErrorCode.unsupported,
      'LocalContext is unavailable on web targets.',
    );
  }
}

/// Web stub for [RemoteContext].
class RemoteContext {
  RustNativeClient get client => _unsupported();

  RemoteContext({
    required String apiKey,
    String? url,
    int? requestTimeoutMs,
    RustCore? core,
  }) {
    _unsupported();
  }

  RemoteContext.fromEnv({RustCore? core}) {
    _unsupported();
  }

  void close() {}

  static Never _unsupported() {
    throw const MicrosandboxException(
      MicrosandboxErrorCode.unsupported,
      'RemoteContext FFI is unavailable on web targets.',
    );
  }
}

/// Resolved local runtime paths (`bundled == true` on mobile/web targets).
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

/// Return `true` when the local runtime is installed (or bundled on mobile/web).
bool isRuntimeInstalled({RustCore? core}) => true;

/// Reuse an existing desktop runtime or install one if missing.
Future<ResolvedRuntime> ensureRuntime({RustCore? core}) async =>
    const ResolvedRuntime(msbPath: null, libkrunfwPath: null, bundled: true);
