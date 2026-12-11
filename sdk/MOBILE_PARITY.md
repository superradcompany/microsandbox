# Mobile & Wasm SDK API Parity Matrix

Single source of truth tracking full API parity across `@microsandbox/unkernel` (JS/TS), `Microsandbox` (`sdk/swift`, iOS 16+ / macOS 13+), `dev.microsandbox:microsandbox` (`sdk/kotlin`, Android API 26+), and `microsandbox` (`sdk/dart`, Flutter — Phase 2).

Legend:
- `[x]` Implemented & tested
- `[~]` Implemented (awaiting toolchain/CI run)
- `[ ]` Not yet implemented (Phase 2)
- `N/A` Excluded on Wasm / mobile (see [Excluded Hardware/Desktop-Only Items](#excluded-hardwaredesktop-only-items))

> **Verification status (Rust-backed core via `sdk/rust` `BridgeContext`):**
> - `sdk/wasm` (`microsandbox-wasm`, `wasm32-unknown-unknown`, `opt-level = "z"`, `wasm-opt -Oz`): **1.77 MiB** raw / **659.5 KiB** gzipped; wired into `@microsandbox/unkernel` — **19/19 tests PASS** (Node 24+, live Linux + `agentd` + `worker: true` + `attachXterm` + `msb.v1` WebView bridge + `sdk/wasm` validation & `WasmBridgeClient`).
> - `sdk/uniffi` (`microsandbox-uniffi`, ARM64 `release-small`): **1.97 MiB** raw / **1.00 MiB (1,020.2 KiB)** gzipped; compiles cleanly for `aarch64-apple-darwin`, `aarch64-apple-ios`, and `aarch64-linux-android`, exporting both UniFFI (Swift/Kotlin) and full `BridgeContext` C-ABI (`dart:ffi`, **0 KB extra binary size**).
> - `sdk/swift` (`Microsandbox` + generated `MicrosandboxUniFFI` statically linked to `libmicrosandbox_uniffi.a`): **15/15 tests PASS** (`swift build -c release` + `swift test` on Apple Swift 6.3.2, 0 warnings in `Microsandbox`, including single-path `Sandbox.builder` → `RustBackedSandboxEngine` → `sdk/rust` `BridgeContext`).
> - `sdk/kotlin` (`dev.microsandbox:microsandbox`): Full `:core` + `:android` + generated `uniffi.microsandbox_uniffi` bindings + `RustBackedSandboxEngine` + `AndroidWebViewEngine.makeRustBackedEngine()` implemented (marked `[~]` until compiled/run in CI or a host with Gradle + Android SDK).
> - `sdk/dart` (`microsandbox`): `dart:ffi` bindings over `libmicrosandbox_uniffi` (`msb_ffi_client_*` full `BridgeContext` C-ABI verified end-to-end via `ctypes`) + `Sandbox`, `Volume`, `Snapshot`, `Job`, `SandboxFsOps`, and `WebViewBridgeEngine` implemented (marked `[~]` until `dart test` runs in CI).

---

## 1. `SandboxBuilder` (every field & builder)

| Builder / Field | `@microsandbox/unkernel` | Bridge RPC (`msb.v1`) | Swift (`sdk/swift`) | Kotlin (`sdk/kotlin`) | Dart (`sdk/dart`, P2) |
|---|---|---|---|---|---|
| `Sandbox.builder(name)` / `SandboxBuilder(name)` | [x] | [x] | [x] | [~] | [ ] |
| `.image(ref)` | [x] | [x] | [x] | [~] | [ ] |
| `.imageWith(b -> ImageBuilder)` (`oci`, `rootDisk`, `disk`, `bind`, `fstype`) | [x] | [x] | [x] | [~] | [ ] |
| `.rootDisk(sizeMiB \| b -> RootDiskBuilder)` (`size`, `tmpfs`, `flat`, `disk`, `format`, `fstype`, `cloneStrategy`) | [x] | [x] | [x] | [~] | [ ] |
| `.cpus(n)` / `.maxCpus(n)` | [x] | [x] | [x] | [~] | [ ] |
| `.memory(MiB(n))` / `.maxMemory(MiB(n))` (`KiB`, `MiB`, `GiB`, `TiB`) | [x] | [x] | [x] | [~] | [ ] |
| `.runtime("unkernel" \| "auto")` | [x] | [x] | [x] | [~] | [ ] |
| `.hostname(name)` | [x] | [x] | [x] | [~] | [ ] |
| `.workdir(path)` | [x] | [x] | [x] | [~] | [ ] |
| `.shell(path)` | [x] | [x] | [x] | [~] | [ ] |
| `.user(user)` | [x] | [x] | [x] | [~] | [ ] |
| `.env(k, v)` / `.envs(map)` | [x] | [x] | [x] | [~] | [ ] |
| `.label(k, v)` / `.labels(map)` | [x] | [x] | [x] | [~] | [ ] |
| `.rlimit(resource, limit)` / `.rlimitRange(resource, soft, hard)` | [x] | [x] | [x] | [~] | [ ] |
| `.entrypoint(argv)` / `.cmd(argv)` | [x] | [x] | [x] | [~] | [ ] |
| `.init(cmd, args)` / `.initWith(cmd, InitOptionsBuilder)` | [x] | [x] | [x] | [~] | [ ] |
| `.script(name, content)` / `.scripts(map)` (served at `/.msb/scripts`) | [x] | [x] | [x] | [~] | [ ] |
| `.patch(PatchBuilder)` (`text`, `file`, `copyFile`, `copyDir`, `symlink`, `mkdir`, `remove`, `append`) | [x] | [x] | [x] | [~] | [ ] |
| `.volume(guestPath, MountBuilder)` (`bind`, `named`, `namedWith`, `owned`, `tmpfs`, `disk`, `format`, `fstype`, `readonly`, `noexec`, `nosuid`, `nodev`, `size`, `quota`, `owner`, `statVirtualization`, `hostPermissions`) | [x] | [x] | [x] | [~] | [ ] |
| `.disableNetwork()` | [x] | [x] | [x] | [~] | [ ] |
| `.interceptTls()` | [x] | [x] | [x] | [~] | [ ] |
| `.network(NetworkBuilder)` (`enabled`, `port`, `portBind`, `portUdp`, `portUdpBind`, `policy`, `dns`, `tls`, `secret`, `secretEnv`, `interface`, `secretViolationAction`, `maxConnections`, `maxTcpConnections`, `maxUdpConnections`, `tcpAcceptQueueSize`, `maxInboundTcpConnections`, `strict`, `ipv4Pool`, `ipv6Pool`, `nat64Prefix`, `trustHostCAs`, `http`, `rateLimiter`) | [x] | [x] | [x] | [~] | [ ] |
| `.proxy(OutboundProxyBuilder)` (`httpConnect`, `socks4`, `socks5`, `credentials`, `userId`) | [x] | [x] | [x] | [~] | [ ] |
| `.port(host, guest)` / `.portBind(bind, host, guest)` / `.portUdp(...)` / `.portUdpBind(...)` | [x] | [x] | [x] | [~] | [ ] |
| `.secret(SecretBuilder)` / `.secretEnv(envVar, value, allowedHost)` | [x] | [x] | [x] | [~] | [ ] |
| `.registry(RegistryConfigBuilder)` (`auth`, `insecure`, `caCerts`, `caCertsPath`) | [x] | [x] | [x] | [~] | [ ] |
| `.pullPolicy(policy)` | [x] | [x] | [x] | [~] | [ ] |
| `.security("default" \| "restricted")` | [x] | [x] | [x] | [~] | [ ] |
| `.logLevel(level)` / `.quietLogs()` | [x] | [x] | [x] | [~] | [ ] |
| `.ephemeral(bool)` | [x] | [x] | [x] | [~] | [ ] |
| `.metricsSampleIntervalMs(ms)` / `.disableMetricsSample()` | [x] | [x] | [x] | [~] | [ ] |
| `.replace()` / `.replaceWithTimeout(ms)` | [x] | [x] | [x] | [~] | [ ] |
| `.maxDurationSeconds(secs)` / `.idleTimeoutSeconds(secs)` | [x] | [x] | [x] | [~] | [ ] |
| `.build()` -> `SandboxConfig` | [x] | [x] | [x] | [~] | [ ] |
| `.create()` / `.connectOrCreate()` / `.resume(...)` | [x] | [x] | [x] | [~] | [ ] |

---

## 2. Companion Builders

| Builder | `@microsandbox/unkernel` | Bridge RPC | Swift | Kotlin | Dart (P2) |
|---|---|---|---|---|---|
| `ExecOptionsBuilder` (`arg`, `args`, `cwd`, `user`, `env`, `envs`, `timeoutMilliseconds`, `stdinNull`, `stdinPipe`, `stdinBytes`, `tty`, `ttySize`, `rlimit`, `rlimitRange`) | [x] | [x] | [x] | [~] | [ ] |
| `InitOptionsBuilder` (`arg`, `args`, `env`, `envs`) | [x] | [x] | [x] | [~] | [ ] |
| `ImageBuilder` & `RootDiskBuilder` | [x] | [x] | [x] | [~] | [ ] |
| `MountBuilder` (`VolumeMount`) | [x] | [x] | [x] | [~] | [ ] |
| `PatchBuilder` (`BuiltPatch`) | [x] | [x] | [x] | [~] | [ ] |
| `NetworkBuilder`, `DnsBuilder`, `TlsBuilder`, `HttpBuilder`, `InterfaceOverridesBuilder`, `RateLimiterBuilder`, `NetworkRateLimiterBuilder` | [x] | [x] | [x] | [~] | [ ] |
| `NetworkPolicy`, `NetworkPolicyBuilder`, `RuleBuilder`, `RuleDestinationBuilder` | [x] | [x] | [x] | [~] | [ ] |
| `SecretBuilder` (`SecretEntry`, `SecretSubstitution`, `ViolationAction`) | [x] | [x] | [x] | [~] | [ ] |
| `OutboundProxyBuilder` (`HttpConnectProxyBuilder`, `Socks4ProxyBuilder`, `Socks5ProxyBuilder`) | [x] | [x] | [x] | [~] | [ ] |
| `RegistryConfigBuilder` (`RegistryAuth`) | [x] | [x] | [x] | [~] | [ ] |
| `Volume` + `VolumeBuilder` (`size`, `quota`, `kind`, `format`, `fstype`, `label`, `labels`, `create`, `get`, `list`, `remove`, `info`, `destroy`) | [x] | [x] | [x] | [~] | [ ] |
| `Snapshot` + `SnapshotCaptureOptions` + `RestoreBuilder` | [x] | [x] | [x] | [~] | [ ] |
| `Job` + `JobListBuilder` + `JobAttachOptionsBuilder` | [x] | [x] | [x] | [~] | [ ] |

---

## 3. `Sandbox` Lifecycle, Execution, Filesystem & Observability

| API | `@microsandbox/unkernel` | Bridge RPC | Swift | Kotlin | Dart (P2) |
|---|---|---|---|---|---|
| Static: `Sandbox.get`, `getRunning`, `list`, `start`, `remove`, `restoreFrom` | [x] | [x] | [x] | [~] | [ ] |
| Exec: `exec`, `execWith`, `execStream`, `execStreamWith` | [x] | [x] | [x] | [~] | [ ] |
| Exec default: `execDefault`, `execDefaultWith`, `execDefaultStream`, `execDefaultStreamWith` | [x] | [x] | [x] | [~] | [ ] |
| Shell: `shell(script)`, `shellStream(script)` | [x] | [x] | [x] | [~] | [ ] |
| Detached jobs: `execDetached`, `execDetachedWith`, `getJob`, `listJobs`, `listJobsWith` | [x] | [x] | [x] | [~] | [ ] |
| `ExecOutput` (`code`, `success`, `status`, `stdout()`, `stderr()`, `stdoutBytes()`, `stderrBytes()`) | [x] | [x] | [x] | [~] | [ ] |
| `ExecHandle` (`recv`, `takeStdin`, `wait`, `collect`, `signal`, `kill`, `resize(rows, cols)`, async iteration/dispose) | [x] | [x] | [x] | [~] | [ ] |
| `ExecSink` (`write`, `close`, async dispose) | [x] | [x] | [x] | [~] | [ ] |
| `fs()` -> `SandboxFsOps`: `read`, `readToString`, `readStream`, `write`, `writeStream`, `list`, `mkdir`, `removeDir`, `remove`, `copy`, `rename`, `stat`, `exists` | [x] | [x] | [x] | [~] | [ ] |
| `fs()` host transfer: `copyFromHost`, `copyToHost` | N/A (browser) | [x] | [x] | [~] | [ ] |
| Observability: `info`, `status`, `config`, `logs`, `logStream`, `metrics`, `metricsStream`, `ping`, `touch` | [x] | [x] | [x] | [~] | [ ] |
| Live resize: `modify({ cpus, memory })`, `setCpus`, `setMemory` | [x] | [x] | [x] | [~] | [ ] |
| Snapshots & Fork: `snapshot(group)`, `snapshotWith`, `fork(name)` | [x] | [x] | [x] | [~] | [ ] |
| Lifecycle: `stop`, `restart`, `destroy`, async dispose / `Closeable` | [x] | [x] | [x] | [~] | [ ] |
| Native WebView host: Range/COOP/COEP handler, contained 9P host FS, native TCP/DNS, disk snapshot store, background auto-suspend | [x] | [x] | [x] | [~] | [ ] |
| Typed `MicrosandboxError` / `MicrosandboxException` hierarchy (24 codes) | [x] | [x] | [x] | [~] | [ ] |

---

## 4. Shared WebView JSON-RPC Bridge Contract (`msb.v1`)

Implemented in [packages/unkernel-runtime/src/webview-host.ts](../packages/unkernel-runtime/src/webview-host.ts) and bundled via [packages/unkernel-runtime/scripts/build-webview-bundle.mjs](../packages/unkernel-runtime/scripts/build-webview-bundle.mjs):

- **Native → WebView (`msb.*`):** `msb.host.capabilities`, `msb.sandbox.{create,resume,info,status,config,metrics,logs,ping,touch,modify,snapshot,fork,suspend,restart,stop,destroy,list,remove}`, `msb.exec.{run,default,streamStart,stdin,stdinClose,resize,signal,kill}`, `msb.job.{start,list,inspect,wait,signal,kill,logs}`, `msb.fs.{read,write,list,mkdir,remove,removeDir,copy,rename,stat,exists}`, `msb.volume.{create,list,get,remove}`, `msb.snapshot.{list,get,remove,restore}`.
- **WebView → Native:** `net.{lookup,connect,write,end,pause,resume,destroy}` (+ `net.{data,end,close,drain}` events), `fs.{stat,readdir,open,read,write,close,mkdir,unlink,rename}`, `store.{save,load,remove}`, plus SDK events `msb.host.ready`, `msb.exec.event`, `msb.console.output`, `msb.boot.progress`.

---

## Excluded Hardware/Desktop-Only Items

Explicitly excluded (or throw `UnsupportedError`) because Wasm / iOS / Android sandboxes cannot host hardware virtualization or Unix host daemons:

- `nestedVirt` (requires KVM/HVF/WHP nested hardware virtualization)
- `thp` (Linux host Transparent Huge Pages)
- `cpuPlacement` / `placementProfile` (host physical CPU pinning)
- `libkrunfwPath` (libkrun kernel firmware path)
- `detached` (mobile OS owns app process lifetime; backgrounded sandboxes auto-suspend instead)
- `vsock` / `vsockDgram` Unix socket host paths (no host Unix sockets on iOS / browser)
- `deploymentProfile("multi-tenant")` (multi-tenant host isolation)
- `ssh()` / `SshServer` (inbound SSH server; deferred / not needed on mobile)
