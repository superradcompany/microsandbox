# Microsandbox Swift SDK

Swift 6 / Swift Package Manager SDK for running Microsandbox Linux VMs on **iOS 16+** and **macOS 13+** with zero third-party dependencies.

## Features

- Full fluent builder API matching `@microsandbox/unkernel` (`msb.v1` JSON contract): `SandboxBuilder`, `ImageBuilder`, `RootDiskBuilder`, `InitOptionsBuilder`, `MountBuilder`, `PatchBuilder`, `RegistryConfigBuilder`, `NetworkBuilder`, `NetworkPolicy`, `DnsBuilder`, `TlsBuilder`, `HttpBuilder`, `SecretBuilder`, `RateLimiterBuilder`, `OutboundProxyBuilder`, `ExecOptionsBuilder`, `VolumeBuilder`, and `RestoreBuilder`.
- Pluggable `SandboxEngine` protocol: defaults to on-device headless `WKWebViewEngine` today, while allowing a remote Cloud engine or mock engine to plug in without changing call sites.
- Production `WKWebViewEngine` with `MsbAssetSchemeHandler` (`msb-app://local/*`, COOP/COEP/CORP headers, HTTP `206 Partial Content` byte-Range serving, strict path containment), native `NWConnection` TCP/DNS (`net.*`), strictly contained 9P2000.L host shares (`fs.*`), native disk snapshot persistence (`store.*`), and automatic iOS background/memory-warning suspend hooks.
- Full Swift 6 strict concurrency (`Sendable`, `AsyncSequence`) with zero warnings.

## Installation

Add the package to your `Package.swift`:

```swift
dependencies: [
    .package(path: "../sdk/swift"),
]
```

And add `"Microsandbox"` to your target's dependencies.

## Quick Start

```swift
import Microsandbox

// 1. Configure the on-device WKWebView engine once at app launch.
let engine = WKWebViewEngine(
    configuration: WKWebViewEngineConfiguration(
        assetsDirectory: Bundle.main.resourceURL!.appendingPathComponent("unkernel-assets"),
        shareRootDirectory: FileManager.default.temporaryDirectory.appendingPathComponent("msb-share")
    )
)
Sandbox.setDefaultEngine(engine)

// 2. Create a sandbox and run a command.
let sandbox = try await Sandbox.builder("demo")
    .image("alpine")
    .cpus(2)
    .memory(Size.mib(256))
    .workdir("/workspace")
    .env("APP_ENV", "mobile")
    .create()

let output = try await sandbox.exec("/bin/sh", args: ["-c", "echo hello from ios"])
print(output.stdout())

// 3. Stream interactive output with AsyncSequence.
let handle = try await sandbox.execStreamWith("/bin/sh") {
    $0.args(["-c", "cat"]).stdinPipe()
}
if let stdin = await handle.takeStdin() {
    try await stdin.write("ping\n")
    try await stdin.close()
}
for try await event in handle {
    if case let .stdout(chunk) = event {
        print(String(decoding: chunk, as: UTF8.self))
    }
}

// 4. Suspend to native disk snapshot storage and resume later.
let suspended = try await sandbox.suspend(snapshotId: "demo-checkpoint")
let resumed = try await Sandbox.builder("demo")
    .image("alpine")
    .resume(snapshotId: suspended.snapshotId)

try await resumed.destroy()
```

## Testing

```bash
cd sdk/swift
swift test
```

If running on macOS with Xcode Command Line Tools only (without full Xcode installed), pass the Command Line Tools `Testing.framework` paths:

```bash
swift test \
  -Xswiftc -F -Xswiftc /Library/Developer/CommandLineTools/Library/Developer/Frameworks \
  -Xlinker -F -Xlinker /Library/Developer/CommandLineTools/Library/Developer/Frameworks \
  -Xlinker -rpath -Xlinker /Library/Developer/CommandLineTools/Library/Developer/Frameworks \
  -Xlinker -rpath -Xlinker /Library/Developer/CommandLineTools/Library/Developer/usr/lib
```
