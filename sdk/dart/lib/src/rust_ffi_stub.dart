import 'builders.dart';
import 'errors.dart';
import 'native_context_stub.dart';

/// Callback invoked by `sdk/rust`'s `BridgeContext` for host lifecycle RPCs.
typedef RustBridgeRpcHandler = String Function(String method, String paramsJson);

/// Web stub for [RustCore]. On Dart web targets (`dart:ffi` unavailable),
/// sandboxes run directly through `@microsandbox/wasm` in the browser.
class RustCore {
  static Never _unsupported() {
    throw const MicrosandboxException(
      MicrosandboxErrorCode.unsupported,
      'RustCore FFI is unavailable on web targets; use the Wasm browser runtime instead.',
    );
  }

  factory RustCore.load({String? libraryPath}) => _unsupported();

  String sdkVersion() => '';
  bool hasLocalRuntime() => false;
  bool hasCloudRuntime() => false;
  bool isRuntimeInstalled() => true;

  Map<String, dynamic> ensureRuntime() => const {'installed': true, 'bundled': true};

  RustNativeClient createLocalClient({Map<String, dynamic>? options}) => _unsupported();

  RustNativeClient createCloudClient({Map<String, dynamic>? options}) => _unsupported();

  void validateSandboxName(String name) {}

  Map<String, dynamic> validateNetworkPolicy(BuiltNetworkPolicy policy) => policy.toJson();

  Map<String, dynamic> buildSandboxConfig(SandboxConfig config) => config.toJson();

  Map<String, dynamic> buildVolumeConfig(Map<String, dynamic> spec) => spec;

  RustBridgeClient createBridgeClient(RustBridgeRpcHandler handler) => _unsupported();
}

/// Web stub for [RustBridgeClient].
class RustBridgeClient {
  static Never _unsupported() {
    throw const MicrosandboxException(
      MicrosandboxErrorCode.unsupported,
      'RustBridgeClient FFI is unavailable on web targets.',
    );
  }

  Map<String, dynamic> createSandbox(SandboxConfig config) => _unsupported();
  Map<String, dynamic> getSandbox(String name) => _unsupported();
  void releaseSandboxHandle(String handleId) => _unsupported();
  Map<String, dynamic> listSandboxes() => _unsupported();
  Map<String, dynamic> startSandbox(String name) => _unsupported();
  void stopSandbox(String name) => _unsupported();
  void killSandbox(String name) => _unsupported();
  void removeSandbox(String name) => _unsupported();
  Map<String, dynamic> sandboxMetrics(String name) => _unsupported();
  List<dynamic> sandboxLogs(String name, {int? tail, int? sinceMs}) => _unsupported();
  Map<String, dynamic> createVolume(Map<String, dynamic> spec) => _unsupported();
  Map<String, dynamic> getVolume(String name) => _unsupported();
  Map<String, dynamic> listVolumes() => _unsupported();
  void removeVolume(String name) => _unsupported();
  void close() {}
}
