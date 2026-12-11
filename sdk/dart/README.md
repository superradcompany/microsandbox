# Microsandbox Dart / Flutter SDK (`microsandbox`)

Dart and Flutter SDK backed by the portable **`sdk/rust`** core (`sdk/uniffi` -> `libmicrosandbox_uniffi` via `dart:ffi`, **0 KB extra native binary size** over the Swift/Kotlin artifacts) and the shared **`msb.v1`** WebView runtime (`@microsandbox/unkernel`).

## Architecture

```text
Flutter / Dart app (Sandbox.builder(...), NetworkPolicy, Volume)
        │
        ├── dart:ffi ──► libmicrosandbox_uniffi (sdk/rust: validation, builders, NetworkPolicy)
        │
        └── WebViewBridgeEngine (msb.v1 JSON-RPC) ──► WKWebView / Android WebView ──► unkernel.wasm
```

## Quick Start

```dart
import 'package:microsandbox/microsandbox.dart';

final config = Sandbox.builder('demo')
    .image('alpine')
    .cpus(2)
    .memory(Size.mib(256))
    .network((n) => n.policy(
          NetworkPolicy.builder()
              .defaultDeny()
              .egress((r) => r.tcp().port(443).allowDomain('api.example.com')),
        ))
    .build();

// Validate against the compiled sdk/rust core (libmicrosandbox_uniffi):
RustCore.load().buildSandboxConfig(config);
```

## Building the Native Core

```bash
cargo build -p microsandbox-uniffi --profile release-small
```

Dart automatically locates `libmicrosandbox_uniffi.dylib` (macOS), `libmicrosandbox_uniffi.so` (Android / Linux), or `DynamicLibrary.process()` (iOS static link), or an explicit path via `RustCore.load(libraryPath: ...)`.
