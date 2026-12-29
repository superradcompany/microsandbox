# Mobile & Wasm SDK API Parity Matrix

Single source of truth tracking API parity across `@microsandbox/wasm` (JS/TS), `Microsandbox` (`sdk/swift`, iOS 16+ / macOS 13+), `dev.microsandbox:microsandbox` (`sdk/kotlin`, Android API 26+ / JVM), and `microsandbox` (`sdk/dart` + `sdk/flutter`).

Legend:
- `[x]` Implemented & verified
- `[~]` Implemented (partial surface or awaiting device/Android SDK CI run)
- `[ ]` Not yet implemented
- `N/A` Excluded on Wasm / mobile (see [Excluded Hardware/Desktop-Only Items](#excluded-hardwaredesktop-only-items))

> **Verification status (Rust-backed core via `sdk/rust` `BridgeContext` + desktop `LocalContext` / Cloud `RemoteContext`):**
> - `@microsandbox/wasm` + `sdk/wasm` (`microsandbox-wasm`, `wasm32-unknown-unknown`): **70/70 tests PASS** across 8 suites (Node 24+, live Linux + `agentd`, `worker: true`, `attachXterm`, `msb.v1` WebView host, `CatalogStore` persistence, TLS MITM + secrets, and `WasmBridgeClient`).
> - `sdk/uniffi` (`microsandbox-uniffi`): compiles cleanly for desktop (`local,cloud`) and mobile (`--no-default-features --features cloud`), exporting both UniFFI (Swift/Kotlin) and C-ABI (`dart:ffi`).
> - `sdk/swift` (`Microsandbox` + `MicrosandboxUniFFI`): **37/37 tests PASS** (`swift test` on macOS, covering `WKWebViewEngine` with iOS `beginBackgroundTask` auto-checkpointing, `NativeRuntimeEngine`, `LocalContext`, `RemoteContext`, and Cloud `Service` CRUD).
> - `sdk/kotlin` (`dev.microsandbox:microsandbox`): **`:core:test` PASS** (JVM 17, covering builders, wire JSON, `RustCoreBridge`, `CloudResourcesTest`, and `SandboxApiTest`). `:android` (`AndroidWebViewEngine`) is implemented and marked `[~]` until compiled/run in CI with an Android SDK/emulator.
> - `sdk/dart` + `sdk/flutter` (`microsandbox` / `microsandbox_flutter`): **`dart analyze` clean, 11/11 `dart test` PASS** (including native `dart:ffi` `LocalContext`, `RemoteContext`, and Cloud `Service` tests) + **`flutter test` PASS**. Core lifecycle/exec/fs/snapshot/volume/job APIs are complete; extended builder options and secondary helpers remain open (tracked below).

---

## 1. `SandboxBuilder` (create-only, aligned with desktop)

| Builder / Field | `@microsandbox/wasm` | Bridge RPC (`msb.v1`) | Swift (`sdk/swift`) | Kotlin (`sdk/kotlin`) | Dart (`sdk/dart`) |
|---|---|---|---|---|---|
| `Sandbox.builder(name)` / `SandboxBuilder(name)` | [x] | [x] | [x] | [x] | [x] |
| `.image(ref)` | [x] | [x] | [x] | [x] | [x] |
| `.imageWith(b -> ImageBuilder)` (`oci`, `rootDisk`, `disk`, `bind`, `fstype`) | [x] | [x] | [x] | [x] | [ ] |
| `.rootDisk(sizeMiB \| b -> RootDiskBuilder)` (`size`, `tmpfs`, `flat`, `disk`, `format`, `fstype`, `cloneStrategy`) | [x] | [x] | [x] | [x] | [ ] |
| `.cpus(n)` / `.maxCpus(n)` | [x] | [x] | [x] | [x] | [x] |
| `.memory(MiB(n))` / `.maxMemory(MiB(n))` (`KiB`, `MiB`, `GiB`, `TiB`) | [x] | [x] | [x] | [x] | [x] |
| `.runtime("wasm" \| "vm" \| "auto")` | [x] | [x] | [x] | [x] | [x] |
| `.hostname(name)` | [x] | [x] | [x] | [x] | [x] |
| `.workdir(path)` | [x] | [x] | [x] | [x] | [x] |
| `.shell(path)` | [x] | [x] | [x] | [x] | [x] |
| `.user(user)` | [x] | [x] | [x] | [x] | [x] |
| `.env(k, v)` / `.envs(map)` | [x] | [x] | [x] | [x] | [x] |
| `.label(k, v)` / `.labels(map)` | [x] | [x] | [x] | [x] | [x] |
| `.rlimit(resource, limit)` / `.rlimitRange(resource, soft, hard)` | [x] | [x] | [x] | [x] | [ ] |
| `.entrypoint(argv)` / `.cmd(argv)` | [x] | [x] | [x] | [x] | [x] |
| `.init(cmd, args)` / `.initWith(cmd, InitOptionsBuilder)` | [x] | [x] | [x] | [x] | [ ] |
| `.script(name, content)` / `.scripts(map)` (served at `/.msb/scripts`) | [x] | [x] | [x] | [x] | [x] |
| `.patch(PatchBuilder)` (`text`, `file`, `copyFile`, `copyDir`, `symlink`, `mkdir`, `remove`, `append`) | [x] | [x] | [x] | [x] | [ ] |
| `.volume(guestPath, MountBuilder)` (`bind`, `named`, `namedWith`, `owned`, `tmpfs`, `disk`, `format`, `fstype`, `readonly`, `noexec`, `nosuid`, `nodev`, `size`, `quota`, `owner`, `statVirtualization`, `hostPermissions`) | [x] | [x] | [x] | [x] | [~] (`named`, `bind`, `tmpfs`, `readonly`, `size`) |
| `.disableNetwork()` | [x] | [x] | [x] | [x] | [x] |
| `.interceptTls()` | [x] | [x] | [x] | [x] | [ ] |
| `.network(NetworkBuilder)` (`enabled`, `port`, `portBind`, `portUdp`, `portUdpBind`, `policy`, `dns`, `tls`, `secret`, `secretEnv`, `interface`, `secretViolationAction`, `maxConnections`, `maxTcpConnections`, `maxUdpConnections`, `tcpAcceptQueueSize`, `maxInboundTcpConnections`, `strict`, `ipv4Pool`, `ipv6Pool`, `nat64Prefix`, `trustHostCAs`, `http`, `rateLimiter`) | [x] | [x] | [x] | [x] | [~] (`enabled`, `policy`, `port`, `secretEnv`, `strict`, `trustHostCAs`) |
| `.proxy(OutboundProxyBuilder)` (`httpConnect`, `socks4`, `socks5`, `credentials`, `userId`) | [x] | [x] | [x] | [x] | [ ] |
| `.port(host, guest)` / `.portBind(bind, host, guest)` / `.portUdp(...)` / `.portUdpBind(...)` | [x] | [x] | [x] | [x] | [~] (`.network(n -> n.port(...))`) |
| `.secret(SecretBuilder)` / `.secretEnv(envVar, value, allowedHost)` | [x] | [x] | [x] | [x] | [~] (`.network(n -> n.secretEnv(...))`) |
| `.registry(RegistryConfigBuilder)` (`auth`, `insecure`, `caCerts`, `caCertsPath`) | [x] | [x] | [x] | [x] | [ ] |
| `.pullPolicy(policy)` | [x] | [x] | [x] | [x] | [ ] |
| `.security("default" \| "restricted")` | [x] | [x] | [x] | [x] | [x] |
| `.logLevel(level)` / `.quietLogs()` | [x] | [x] | [x] | [x] | [ ] |
| `.ephemeral(bool)` | [x] | [x] | [x] | [x] | [x] |
| `.metricsSampleIntervalMs(ms)` / `.disableMetricsSample()` | [x] | [x] | [x] | [x] | [ ] |
| `.replace()` / `.replaceWithTimeout(ms)` | [x] | [x] | [x] | [x] | [~] (`.replace()`) |
| `.maxDurationSeconds(secs)` / `.idleTimeoutSeconds(secs)` | [x] | [x] | [x] | [x] | [ ] |
| `.build()` -> `SandboxConfig` | [x] | [x] | [x] | [x] | [x] |
| `.create()` / `.connectOrCreate()` | [x] | [x] | [x] | [x] | [~] (`.create()`) |

---

## 2. Companion Builders & Resources

| Builder / Resource | `@microsandbox/wasm` | Bridge RPC | Swift | Kotlin | Dart |
|---|---|---|---|---|---|
| `ExecOptionsBuilder` (`arg`, `args`, `cwd`, `user`, `env`, `envs`, `timeoutMilliseconds`, `stdinNull`, `stdinPipe`, `stdinBytes`, `tty`, `ttySize`, `rlimit`, `rlimitRange`) | [x] | [x] | [x] | [x] | [~] (`arg`, `args`, `cwd`, `user`, `env`, `timeoutMilliseconds`, `tty`, `ttySize`) |
| `InitOptionsBuilder` (`arg`, `args`, `env`, `envs`) | [x] | [x] | [x] | [x] | [ ] |
| `ImageBuilder` & `RootDiskBuilder` | [x] | [x] | [x] | [x] | [ ] |
| `MountBuilder` (`VolumeMount`) | [x] | [x] | [x] | [x] | [~] |
| `PatchBuilder` (`BuiltPatch`) | [x] | [x] | [x] | [x] | [ ] |
| `NetworkBuilder`, `DnsBuilder`, `TlsBuilder`, `HttpBuilder`, `InterfaceOverridesBuilder`, `RateLimiterBuilder`, `NetworkRateLimiterBuilder` | [x] | [x] | [x] | [x] | [~] (`NetworkBuilder` core) |
| `NetworkPolicy`, `NetworkPolicyBuilder`, `RuleBuilder`, `RuleDestinationBuilder` | [x] | [x] | [x] | [x] | [x] |
| `SecretBuilder` (`SecretEntry`, `SecretSubstitution`, `ViolationAction`) | [x] | [x] | [x] | [x] | [ ] |
| `OutboundProxyBuilder` (`HttpConnectProxyBuilder`, `Socks4ProxyBuilder`, `Socks5ProxyBuilder`) | [x] | [x] | [x] | [x] | [ ] |
| `RegistryConfigBuilder` (`RegistryAuth`) | [x] | [x] | [x] | [x] | [ ] |
| `Volume` + `VolumeBuilder` (`size`, `quota`, `kind`, `format`, `fstype`, `label`, `labels`, `create`, `get`, `list`, `remove`, `info`, `destroy`) | [x] | [x] | [x] | [x] | [x] |
| `Snapshot` groups + `Checkpoint` artifacts + `Sandbox.restore(...)` | [x] | [x] | [x] | [x] | [x] |
| `Job` + `JobListBuilder` + `JobAttachOptionsBuilder` | [x] | [x] | [x] | [x] | [~] (`Job`: `inspect`, `wait`, `signal`, `kill`) |
| Cloud `Service` CRUD (`create`, `get`, `list`, `update`, `enable`, `disable`, `remove`) | N/A (local Wasm) | N/A (`RemoteContext`) | [x] | [x] | [x] |

---

## 3. `Sandbox` Lifecycle, Execution, Filesystem & Observability

| API | `@microsandbox/wasm` | Bridge RPC | Swift | Kotlin | Dart |
|---|---|---|---|---|---|
| Static: `Sandbox.get`, `getRunning`, `list`, `start`, `remove`, `restore` | [x] | [x] | [x] | [x] | [~] (missing `getRunning`) |
| Exec: `exec`, `execWith`, `execStream`, `execStreamWith` | [x] | [x] | [x] | [x] | [x] |
| Exec default: `execDefault`, `execDefaultWith`, `execDefaultStream`, `execDefaultStreamWith` | [x] | [x] | [x] | [x] | [~] (`execDefault` only) |
| Shell: `shell(script)`, `shellStream(script)` | [x] | [x] | [x] | [x] | [~] (`shell` only) |
| Detached jobs: `execDetached`, `execDetachedWith`, `getJob`, `listJobs`, `listJobsWith` | [x] | [x] | [x] | [x] | [~] (`execDetached` only) |
| `ExecOutput` (`code`, `success`, `status`, `stdout()`, `stderr()`, `stdoutBytes()`, `stderrBytes()`) | [x] | [x] | [x] | [x] | [x] |
| `ExecHandle` (`recv`, `takeStdin`, `wait`, `collect`, `signal`, `kill`, `resize(rows, cols)`, async iteration/dispose) | [x] | [x] | [x] | [x] | [x] |
| `ExecSink` (`write`, `close`, async dispose) | [x] | [x] | [x] | [x] | [x] |
| `fs()` -> `SandboxFsOps`: `read`, `readToString`, `readStream`, `write`, `writeStream`, `list`, `mkdir`, `removeDir`, `remove`, `copy`, `rename`, `stat`, `exists` | [x] | [x] | [x] | [x] | [~] (missing `readStream`, `writeStream`) |
| `fs()` host transfer: `copyFromHost`, `copyToHost` | N/A (browser) | [x] | [x] | [x] | [ ] |
| Observability snapshots: `info`, `status`, `config`, `logs`, `metrics`, `ping`, `touch` | [x] | [x] | [x] | [x] | [~] (`info`, `status`, `config`, `metrics`; missing `logs`, `ping`, `touch`) |
| Observability streams: `logStream`, `metricsStream` | [x] | [ ] | [ ] | [ ] | [ ] |
| Live modify: `modify({ cpus, memory, secrets, secretsRemove, ... })` | [x] | [x] | [x] | [x] | [x] |
| Snapshots & Fork: `snapshot(group)`, `snapshotWith`, `fork(name)` | [x] | [x] | [x] | [x] | [x] |
| Lifecycle: `pause`, `resume`, `stop`, `stopWithTimeout`, `kill`, `restart`, `destroy` | [x] | [x] | [x] | [x] | [x] |
| Persistent catalog across reloads / restarts (`CatalogStore` in IndexedDB/OPFS & native `store.*`) | [x] | [x] | [x] | [~] | [x] |
| Native WebView host: Range/COOP/COEP handler, contained 9P host FS, native TCP/DNS, disk snapshot store, background auto-checkpoint (`beginBackgroundTask` on iOS / `ProcessLifecycleOwner` on Android) | [x] | [x] | [x] | [~] (Android SDK CI pending) | [x] (`sdk/flutter`) |
| Typed `MicrosandboxError` / `MicrosandboxException` hierarchy | [x] | [x] | [x] | [x] | [x] |

---

## 4. Shared WebView JSON-RPC Bridge Contract (`msb.v1`)

Implemented in [packages/wasm/src/webview-host.ts](../packages/wasm/src/webview-host.ts) and bundled via [packages/wasm/scripts/build-webview-bundle.mjs](../packages/wasm/scripts/build-webview-bundle.mjs):

- **Native → WebView (`msb.*`):** `msb.host.capabilities`, `msb.sandbox.{create,start,pause,resume,info,status,config,metrics,logs,ping,touch,modify,snapshot,fork,restart,stop,kill,destroy,list,remove}`, `msb.exec.{run,default,streamStart,stdin,stdinClose,resize,signal,kill}`, `msb.job.{start,list,inspect,wait,signal,kill,logs}`, `msb.fs.{read,write,list,mkdir,remove,removeDir,copy,rename,stat,exists}`, `msb.volume.{create,list,get,remove}`, `msb.snapshot.{list,get,remove,restore}`.
- **WebView → Native:** `net.{lookup,connect,write,end,pause,resume,destroy}` (+ `net.{data,end,close,drain}` events), `fs.{stat,readdir,open,read,write,close,mkdir,unlink,rename}`, `store.{save,load,remove}`, plus SDK events `msb.host.ready`, `msb.exec.event`, `msb.console.output`, `msb.boot.progress`.

---

## Excluded Hardware/Desktop-Only Items

Explicitly excluded (or throw `UnsupportedError`) because Wasm / iOS / Android sandboxes cannot host hardware virtualization or Unix host daemons:

- `nestedVirt` (requires KVM/HVF/WHP nested hardware virtualization)
- `thp` (Linux host Transparent Huge Pages)
- `cpuPlacement` / `placementProfile` (host physical CPU pinning)
- `libkrunfwPath` (libkrun kernel firmware path)
- `detached` (mobile OS owns app process lifetime; backgrounded sandboxes auto-checkpoint instead)
- `vsock` / `vsockDgram` Unix socket host paths (no host Unix sockets on iOS / browser)
- `deploymentProfile("multi-tenant")` (multi-tenant host isolation)
- `ssh()` / `SshServer` (inbound SSH server; deferred / not needed on mobile)
- `recordEvents()` / `eventStream()` (host-local Linux/macOS policy event journal; not yet exposed on mobile/Wasm SDKs)
