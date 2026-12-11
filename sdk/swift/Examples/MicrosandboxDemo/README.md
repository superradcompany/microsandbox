# MicrosandboxDemo (iOS & macOS SwiftUI App)

Native SwiftUI demo app powered by the `Microsandbox` Swift SDK (`sdk/swift`) — boots Alpine Linux + `agentd` on-device inside a hidden `WKWebView` with native 9P host shares and disk suspend/resume.

## 1. Stage the offline WebView bundle

```bash
chmod +x prepare-bundle.sh
./prepare-bundle.sh
```

This creates `WebViewBundle/` (`index.html`, `runtime.mjs`, `unkernel.wasm`, `agentd-aarch64`, and `images/alpine.erofs`).

## 2. Run on macOS right now (Command Line Tools or Xcode)

```bash
swift run
```

## 3. Run on your iPhone (requires Xcode.app)

1. Open `Xcode` → **File → New → Project → iOS App** (`MicrosandboxDemo`, SwiftUI, iOS 16+).
2. Add local Swift Package `sdk/swift` (`Microsandbox`).
3. Drag `Sources/MicrosandboxDemo/*.swift` and the generated `WebViewBundle` folder (choose **Create folder references** so `WebViewBundle/index.html` stays intact in the app bundle) into the target.
4. Under **Signing & Capabilities**, pick your Apple ID team, select your connected iPhone, and press **⌘R**.
