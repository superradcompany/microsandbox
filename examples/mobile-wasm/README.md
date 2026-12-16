# Microsandbox on mobile

Run Linux in an iOS WKWebView or an Android WebView. The Wasm SDK starts a Wakrun VM and connects to the guest agent over vsock.

- `web/` — Shared browser/WebView entrypoint built on `@microsandbox/wasm`:
  - Detects iOS (`window.webkit.messageHandlers.msbBridge`), Android (`window.MsbBridge`), or pure-browser fallback.
  - Mounts host files over 9P2000.L (`createNativeBridgeShare`) and outbound TCP/DNS (`createNativeBridgeNet`).
  - Automatically suspends to OPFS (`OpfsSnapshotStore` + `attachPageLifecycle`) before iOS Jetsam or Android reclaims a backgrounded WebView, and resumes with all guest RAM and 9P mounts preserved.
- `ios/MsbWebViewBridge.swift` — Swift `WKScriptMessageHandler` bridging `NativeBridgeClient` to `Network.framework` (`NWConnection`) and a strictly contained app-sandbox directory.
- `android/MsbWebViewBridge.kt` — Kotlin `@JavascriptInterface` bridging `NativeBridgeClient` to JVM sockets and a strictly contained `context.filesDir` share.

## CPU count and isolation

Both native starters set COOP and COEP headers. The sample passes live disk and native bridge objects to the SDK, so it runs inline. A WebView main thread that cannot wait on shared memory uses one vCPU. To use multiple vCPUs, create the sandbox and its live adapters in a dedicated worker and check `detectBrowserCapabilities().recommendedCpus` there.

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
cd examples/mobile-wasm/web
npm install
npm run typecheck
```
