# Microsandbox on Mobile (`unkernel` + `agentd` + `NativeBridgeClient`)

Minimal starter showing how to run a real Linux Microsandbox (`agentd` PID 1 +
`unkernel` Wasm Linux) inside an **iOS `WKWebView`** or **Android `WebView`**:

- `web/` — Shared browser/WebView entrypoint built on `@microsandbox/unkernel-runtime`:
  - Detects iOS (`window.webkit.messageHandlers.msbBridge`), Android (`window.MsbBridge`), or pure-browser fallback.
  - Mounts host files over 9P2000.L (`createNativeBridgeShare`) and outbound TCP/DNS (`createNativeBridgeNet`).
  - Automatically suspends to OPFS (`OpfsSnapshotStore` + `attachPageLifecycle`) before iOS Jetsam or Android reclaims a backgrounded WebView, and resumes with all guest RAM and 9P mounts preserved.
- `ios/MsbWebViewBridge.swift` — Swift `WKScriptMessageHandler` bridging `NativeBridgeClient` to `Network.framework` (`NWConnection`) and a strictly contained app-sandbox directory.
- `android/MsbWebViewBridge.kt` — Kotlin `@JavascriptInterface` bridging `NativeBridgeClient` to JVM sockets and a strictly contained `context.filesDir` share.

## Cross-Origin Isolation & Multi-vCPU SMP

Both native starters ship built-in COOP/COEP asset handlers so the WebView runs with `window.crossOriginIsolated === true`, unlocking `SharedArrayBuffer` and multi-vCPU (`cpus > 1`) worker threads automatically (`web/src/main.ts` detects `crossOriginIsolated` and scales up to 4 vCPUs):

- **iOS (`WKWebView`):**
  ```swift
  let config = MsbWebViewBridge.makeIsolatedConfiguration(assetsRoot: bundledWebURL)
  let webView = WKWebView(frame: .zero, configuration: config)
  let bridge = MsbWebViewBridge(webView: webView, shareRoot: workspaceURL)
  config.userContentController.add(bridge, name: "msbBridge")
  webView.load(URLRequest(url: URL(string: "msb-app://localhost/index.html")!))
  ```
- **Android (`WebView`):**
  ```kotlin
  webView.settings.javaScriptEnabled = true
  webView.webViewClient = MsbIsolatedWebViewClient(context.assets, assetPrefix = "msb-web")
  webView.addJavascriptInterface(MsbWebViewBridge(webView, workspaceDir), "MsbBridge")
  webView.loadUrl("https://appassets.androidplatform.net/index.html")
  ```

## Assets

Place alongside `index.html`:
- `agentd` — static `aarch64-unknown-linux-musl` `agentd` binary (`build/agentd`)
- `alpine.erofs` — `aarch64` Alpine EROFS rootfs image (`fetchDistro("alpine")`)
- `unkernel.wasm` — from `node_modules/unkernel/dist/unkernel.wasm`

## Type-checking the web harness

```bash
cd examples/mobile-unkernel/web
npm install
npm run typecheck
```
