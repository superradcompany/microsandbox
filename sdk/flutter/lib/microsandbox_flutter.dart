/// Federated Flutter entry point for Microsandbox.
///
/// Re-exports the unified `microsandbox` Dart SDK while keeping runtime
/// binaries strictly separated per build target:
/// - macOS / Linux / Windows: native desktop `LocalContext` (`msb` + `vm` / `wasm`)
/// - iOS: headless `WKWebViewEngine` via `MicrosandboxFlutterPlugin` (0 bytes of `vm`)
/// - Android: headless `AndroidWebViewEngine` via `MicrosandboxFlutterPlugin` (0 bytes of `vm`)
/// - Web: in-browser `@microsandbox/wasm` runtime via `MicrosandboxFlutterWeb`
library microsandbox_flutter;

import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:microsandbox/microsandbox.dart';

export 'package:microsandbox/microsandbox.dart';

const MethodChannel _rpcMethodChannel = MethodChannel('dev.microsandbox/rpc');
const EventChannel _rpcEventChannel = EventChannel('dev.microsandbox/events');

/// [WebViewRpcChannel] backed by the native iOS (`WKWebViewEngine`) and Android
/// (`AndroidWebViewEngine`) Flutter platform plugins.
///
/// Apps do not need to install `webview_flutter` or mount any WebView widget;
/// the native plugin manages a headless WebView, native L2 networking, 9P
/// shares, and disk snapshot persistence automatically.
class FlutterPlatformRpcChannel extends WebViewRpcChannel {
  final MethodChannel _methods;
  final EventChannel _events;
  Stream<WebViewRpcEvent>? _broadcastEvents;

  FlutterPlatformRpcChannel({
    MethodChannel methods = _rpcMethodChannel,
    EventChannel events = _rpcEventChannel,
  })  : _methods = methods,
        _events = events;

  @override
  Future<Map<String, dynamic>> call(String method, Map<String, dynamic> params) async {
    try {
      final raw = await _methods.invokeMethod<String>('call', <String, dynamic>{
        'method': method,
        'paramsJson': jsonEncode(params),
      });
      if (raw == null || raw.isEmpty) {
        return const <String, dynamic>{};
      }
      final decoded = jsonDecode(raw);
      if (decoded is Map<String, dynamic>) {
        return decoded;
      }
      if (decoded is Map) {
        return Map<String, dynamic>.from(decoded);
      }
      return <String, dynamic>{'value': decoded};
    } on PlatformException catch (e) {
      throw MicrosandboxException.fromWire(e.code, e.message ?? 'native plugin RPC failed');
    }
  }

  @override
  Stream<WebViewRpcEvent> get events {
    return _broadcastEvents ??= _events.receiveBroadcastStream().map((dynamic raw) {
      if (raw is Map) {
        final eventName = raw['event'] as String? ?? '';
        final paramsJson = raw['paramsJson'] as String?;
        final Map<String, dynamic> payload;
        if (paramsJson != null && paramsJson.isNotEmpty) {
          final decoded = jsonDecode(paramsJson);
          payload = decoded is Map
              ? Map<String, dynamic>.from(decoded)
              : const <String, dynamic>{};
        } else if (raw['params'] is Map) {
          payload = Map<String, dynamic>.from(raw['params'] as Map);
        } else {
          payload = const <String, dynamic>{};
        }
        return WebViewRpcEvent(event: eventName, payload: payload);
      }
      return const WebViewRpcEvent(event: '', payload: <String, dynamic>{});
    }).where((ev) => ev.event.isNotEmpty).asBroadcastStream();
  }
}

/// Mobile Flutter plugin registrar and configuration entry point (iOS / Android).
///
/// Automatically registered by Flutter's `GeneratedPluginRegistrant` via
/// `dartPluginClass` in `pubspec.yaml`, wiring [FlutterPlatformRpcChannel] as
/// the default [Microsandbox] engine so `Sandbox.builder('app').create()` works
/// with zero manual WebView setup.
class MicrosandboxFlutter {
  static WebViewBridgeEngine? _sharedEngine;

  /// Automatically invoked by Flutter on iOS and Android startup.
  static void registerWith() {
    ensureInitialized();
  }

  /// Ensure the native mobile platform engine is registered as [Microsandbox]'s
  /// default engine. Safe to call multiple times.
  static void ensureInitialized() {
    Microsandbox.registerDefaultEngineFactory(() {
      return _sharedEngine ??= WebViewBridgeEngine(FlutterPlatformRpcChannel());
    });
  }

  /// Optional native host configuration called before the first sandbox starts.
  ///
  /// - [assetsDirectory]: iOS path to the bundled `WebViewBundle` directory.
  /// - [assetPrefix]: Android asset subfolder inside `src/main/assets/` (default `msb-runtime`).
  /// - [imagesDirectory]: optional directory containing local `.erofs` images.
  /// - [shareRootDirectory]: host root directory for 9P guest shares.
  /// - [snapshotDirectory]: host directory for disk snapshot / suspend storage.
  /// - [autoSuspendOnBackground]: automatically suspend active sandboxes when the app backgrounds.
  static Future<void> configure({
    String? assetsDirectory,
    String? assetPrefix,
    String? imagesDirectory,
    String? shareRootDirectory,
    String? snapshotDirectory,
    bool? autoSuspendOnBackground,
  }) async {
    ensureInitialized();
    final args = <String, dynamic>{
      if (assetsDirectory != null) 'assetsDirectory': assetsDirectory,
      if (assetPrefix != null) 'assetPrefix': assetPrefix,
      if (imagesDirectory != null) 'imagesDirectory': imagesDirectory,
      if (shareRootDirectory != null) 'shareRootDirectory': shareRootDirectory,
      if (snapshotDirectory != null) 'snapshotDirectory': snapshotDirectory,
      if (autoSuspendOnBackground != null)
        'autoSuspendOnBackground': autoSuspendOnBackground,
    };
    await _rpcMethodChannel.invokeMethod<void>('configure', args);
  }

  /// Shut down the underlying native WebView engine and release active sandboxes.
  static Future<void> shutdown() async {
    _sharedEngine = null;
    Microsandbox.setDefaultEngine(null);
    await _rpcMethodChannel.invokeMethod<void>('shutdown');
  }
}

/// Desktop Flutter platform registrar (macOS / Linux / Windows).
///
/// Desktop builds delegate directly to `microsandbox`'s `LocalContext` FFI
/// runtime (`vm` / `wasm` via `msb`) with zero WebView overhead.
class MicrosandboxFlutterDesktop {
  static void registerWith() {
    // No-op: `LocalContext` / `RustCore.load()` resolves the host desktop library on demand.
  }
}
