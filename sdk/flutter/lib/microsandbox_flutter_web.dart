/// Flutter Web federated plugin registrar for Microsandbox.
///
/// Bridges `WebViewBridgeEngine` directly to `@microsandbox/wasm`'s in-browser
/// `WebViewRuntimeHost` (exposed on `globalThis.__msbWebBridge`) using
/// `dart:js_interop`, with zero `dart:ffi` or WebView plugin dependencies.
library microsandbox_flutter_web;

import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';

import 'package:flutter_web_plugins/flutter_web_plugins.dart';
import 'package:microsandbox/microsandbox.dart';

extension type _MsbWebBridge._(JSObject _) implements JSObject {
  external JSPromise<JSString> call(JSString method, JSString paramsJson);
  external void onEvent(JSFunction callback);
}

/// [WebViewRpcChannel] backed by `@microsandbox/wasm` in the browser.
///
/// Expects `globalThis.__msbWebBridge` to provide:
/// - `call(method: string, paramsJson: string): Promise<string>`
/// - `onEvent(cb: (event: string, paramsJson: string) => void): void`
///
/// `@microsandbox/wasm`'s `WebViewRuntimeHost` exposes this helper when loaded
/// in a Flutter Web page (`web/index.html`).
class BrowserRpcChannel extends WebViewRpcChannel {
  final StreamController<WebViewRpcEvent> _eventController =
      StreamController<WebViewRpcEvent>.broadcast();
  bool _listenerAttached = false;

  _MsbWebBridge _requireBridge() {
    final raw = globalContext.getProperty<JSAny?>('__msbWebBridge'.toJS);
    if (raw == null || raw.isUndefinedOrNull) {
      throw const MicrosandboxException(
        MicrosandboxErrorCode.runtime,
        'Microsandbox browser bridge (`window.__msbWebBridge`) is not loaded. '
        'Include `@microsandbox/wasm` bootstrap script in `web/index.html`.',
      );
    }
    final bridge = raw as _MsbWebBridge;
    if (!_listenerAttached) {
      _listenerAttached = true;
      bridge.onEvent(
        ((JSString eventName, JSString paramsJson) {
          final decoded = paramsJson.toDart.isEmpty
              ? const <String, dynamic>{}
              : Map<String, dynamic>.from(jsonDecode(paramsJson.toDart) as Map);
          _eventController.add(
            WebViewRpcEvent(event: eventName.toDart, payload: decoded),
          );
        }).toJS,
      );
    }
    return bridge;
  }

  static MicrosandboxException _mapJsError(Object error) {
    if (error.isA<JSObject>()) {
      final jsObj = error as JSObject;
      final rawCode = jsObj.getProperty<JSAny?>('code'.toJS);
      final rawMessage = jsObj.getProperty<JSAny?>('message'.toJS);
      final code = rawCode != null && rawCode.isA<JSString>()
          ? (rawCode as JSString).toDart
          : null;
      final message = rawMessage != null && rawMessage.isA<JSString>()
          ? (rawMessage as JSString).toDart
          : error.toString();
      return MicrosandboxException.fromWire(code, message);
    }
    return MicrosandboxException.fromWire(null, error.toString());
  }

  @override
  Future<Map<String, dynamic>> call(String method, Map<String, dynamic> params) async {
    final bridge = _requireBridge();
    final JSString replyJs;
    try {
      replyJs = await bridge.call(method.toJS, jsonEncode(params).toJS).toDart;
    } on MicrosandboxException {
      rethrow;
    } catch (err) {
      throw _mapJsError(err);
    }
    final reply = replyJs.toDart;
    if (reply.isEmpty) return const <String, dynamic>{};
    final decoded = jsonDecode(reply);
    if (decoded is Map<String, dynamic>) return decoded;
    if (decoded is Map) return Map<String, dynamic>.from(decoded);
    return <String, dynamic>{'value': decoded};
  }

  @override
  Stream<WebViewRpcEvent> get events => _eventController.stream;
}

/// Flutter Web plugin registrar (`pubspec.yaml` `web.pluginClass`).
class MicrosandboxFlutterWeb {
  static WebViewBridgeEngine? _sharedEngine;

  static void registerWith(Registrar registrar) {
    Microsandbox.registerDefaultEngineFactory(() {
      return _sharedEngine ??= WebViewBridgeEngine(BrowserRpcChannel());
    });
  }
}
