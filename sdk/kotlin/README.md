# Microsandbox Kotlin / Android SDK

On-device Linux microsandboxes for Android (API 26+) and pure-Kotlin JVM consumers, with full `sdk/MOBILE_PARITY.md` builder parity, Kotlin coroutines, and `Flow<ExecEvent>` streaming over the shared `msb.v1` JSON-RPC bridge.

## Modules

| Module | Maven Coordinates | Purpose |
|---|---|---|
| `:core` | `dev.microsandbox:microsandbox-core` | Pure-Kotlin API (`Sandbox`, `SandboxBuilder`, `ExecHandle`, `SandboxFsOps`, `Volume`, `Snapshot`, `Job`, `SandboxEngine`, `HostFsBridge`, `DiskSnapshotStore`). Zero Android dependencies; JVM unit tests run anywhere. |
| `:android` | `dev.microsandbox:microsandbox` | Android library (`minSdk = 26`) bundling `AndroidWebViewEngine`, `MsbAssetRequestHandler` (COOP/COEP/CORP + HTTP `206 Partial Content` Range serving), native `Socket`/`InetAddress` TCP+DNS bridge, and `ProcessLifecycleOwner` background auto-suspend. |

## Gradle Setup

```kotlin
dependencies {
    implementation("dev.microsandbox:microsandbox:0.1.0")
}
```

Package the `@microsandbox/wasm` WebView bundle (`index.html`, `webview-host.js`, `unkernel.wasm`, `agentd-aarch64`) under `src/main/assets/msb-runtime/` (and add `androidResources.noCompress += listOf("erofs", "wasm")` so `.erofs` / `.wasm` assets support direct zero-copy Range seeks).

## Quick Start (Android)

```kotlin
import dev.microsandbox.*
import dev.microsandbox.android.AndroidWebViewEngine

// Initialize once (e.g., in Application.onCreate or a DI singleton)
val engine = AndroidWebViewEngine(applicationContext)
Microsandbox.setDefaultEngine(engine)

// Boot an Alpine microsandbox on-device with DSL builders
val sandbox = Sandbox.builder("agent-1")
    .image("alpine")
    .cpus(2)
    .memory(256.MiB)
    .workdir("/app")
    .script("greet.sh", "#!/bin/sh\necho hello from microsandbox\n")
    .patch {
        mkdir("/app")
        text("/app/config.json", """{"env":"mobile"}""")
    }
    .network {
        policy(NetworkPolicy.publicOnly())
    }
    .create()

// Run a command
val out = sandbox.exec("greet.sh")
println(out.stdout())

// Stream output via Kotlin Flow<ExecEvent>
sandbox.execStreamWith("/bin/sh") {
    args("-c", "for i in 1 2 3; do echo tick-\$i; sleep 1; done")
    tty(true)
    ttySize(24, 80)
}.use { handle ->
    handle.events.collect { ev ->
        when (ev) {
            is ExecEvent.Started -> println("pid=${ev.pid}")
            is ExecEvent.Stdout -> print(ev.text())
            is ExecEvent.Stderr -> System.err.print(ev.text())
            is ExecEvent.Exited -> println("exit=${ev.code}")
        }
    }
}

// Guest filesystem & host transfers
sandbox.fs().write("/app/hello.txt", "from android")
sandbox.fs().copyToHost("/app/hello.txt", File(cacheDir, "hello.txt"))

// Snapshot to native disk storage (also runs automatically on background via ProcessLifecycleOwner)
sandbox.snapshot("session-1")
sandbox.stop()

// Restore later
val resumed = Sandbox.restore("session-1").name("agent-1").restore()
resumed.destroy()
```

## Running Tests

Pure-Kotlin unit tests in `:core` require only a JDK 17+ and Gradle (no Android SDK needed):

```bash
cd sdk/kotlin
gradle :core:test
```
