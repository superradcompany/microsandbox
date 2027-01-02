import type { PublishedPortModification, NetworkInterfaceModificationNative, DnsModificationNative, TlsModificationNative, NetworkRateLimitModificationNative, HttpModificationNative } from "../modify.js";
import type { OutboundProxy } from "../network-config.js";
import type { ViolationAction as SecretViolationAction } from "../violation-action.js";
import { createRequire } from "node:module";
import type { LogLevel } from "../log-level.js";
import type { PullPolicy } from "../pull-policy.js";
import type { RegistryAuth } from "../registry.js";
import type { NetworkConfig, SecretSubstitution } from "../network-config.js";
import type { NetworkPolicy } from "../policy/types.js";
import { msbPath } from "./resolve-binary.js";

import { configureNative } from "./configure-native.js";
import { registerFallback, defaultBinding } from "./provider.js";

// The full distribution retains its packaged loader. The shared core contains
// no native files; lean entry points register only their selected provider.
registerFallback(() => {
  const require = createRequire(import.meta.url);
  const native = require("../../native/index.cjs") as NativeBindings;
  const resolvedMsbPath = msbPath();
  if (resolvedMsbPath) native.setPackagedMsbPath(resolvedMsbPath);
  return native;
}, configureNative);

// Factories resolve the configured destination lazily. Importing shared resource classes
// never loads a native library or changes the selected destination.
export const napi = new Proxy({} as NativeBindings, {
  get: (_target, property) => Reflect.get(defaultBinding(), property),
});

// The native binding's true types are emitted into native/index.d.ts. We
// declare a hand-rolled subset of what the TS layer actually calls so we
// can keep the FFI boundary cleanly typed without introducing a circular
// dependency on the generated d.ts.

export interface NativeBindings {
  readonly configuredContext: () => NapiContext;
  readonly configuredProviderKind: () => "local" | "remote";
  readonly providerInfo: () => string;
  readonly Context: new (optionsJson: string) => NapiContext;
  readonly supportsCacheDirImagePrune?: () => boolean;
  readonly supportsDanglingOnlyImagePrune?: () => boolean;
  readonly supportsPortModification?: () => boolean;
  readonly supportsNetworkModification?: () => boolean;
  readonly supportsSecretPolicyModification?: () => boolean;
  readonly supportsModifyMounts?: () => boolean;
  readonly setPackagedMsbPath: (path: string) => void;
  readonly setRuntimeMsbPath?: (path: string) => void;
  readonly setRuntimeLibkrunfwPath?: (path: string) => void;
  readonly snapshotArchiveCompatibilityTargets?: () => string[];
  readonly Sandbox: NapiSandboxStatic;
  readonly SandboxBuilder: NapiSandboxBuilderCtor;
  readonly RestoreBuilder: new (snapshot: string, referenceKind?: "auto" | "id" | "path") => NapiRestoreBuilder;
  readonly RestoreNetworkBuilder?: NapiBuilderCtor<NapiRestoreNetworkBuilder>;
  readonly Volume: NapiVolumeStatic;
  readonly VolumeBuilder: NapiVolumeBuilderCtor;
  readonly Service: NapiServiceStatic;
  readonly Snapshot: NapiSnapshotStatic;
  readonly SnapshotGroup: NapiSnapshotGroupStatic;
  readonly SnapshotBuilder: NapiSnapshotBuilderCtor;
  readonly ExecOptionsBuilder: NapiExecOptionsBuilderCtor;
  readonly InitOptionsBuilder: NapiInitOptionsBuilderCtor;
  readonly AttachOptionsBuilder: NapiAttachOptionsBuilderCtor;
  readonly DnsBuilder: NapiBuilderCtor<NapiDnsBuilder>;
  readonly HttpBuilder: NapiBuilderCtor<NapiHttpBuilder>;
  readonly TlsBuilder: NapiBuilderCtor<NapiTlsBuilder>;
  readonly SecretBuilder: NapiBuilderCtor<NapiSecretBuilder>;
  readonly NetworkBuilder: NapiBuilderCtor<NapiNetworkBuilder>;
  readonly OutboundProxyBuilder: NapiBuilderCtor<NapiOutboundProxyBuilder>;
  readonly HttpConnectProxyBuilder: { prototype: NapiHttpConnectProxyBuilder };
  readonly Socks4ProxyBuilder: { prototype: NapiSocks4ProxyBuilder };
  readonly Socks5ProxyBuilder: { prototype: NapiSocks5ProxyBuilder };
  readonly NetworkPolicyBuilder: NapiBuilderCtor<NapiNetworkPolicyBuilder>;
  readonly RuleBuilder: NapiBuilderCtor<NapiRuleBuilder>;
  readonly RuleDestinationBuilder: NapiBuilderCtor<NapiRuleDestinationBuilder>;
  readonly InterfaceOverridesBuilder: NapiBuilderCtor<NapiInterfaceOverridesBuilder>;
  readonly NetworkRateLimiterBuilder: NapiBuilderCtor<NapiNetworkRateLimiterBuilder>;
  readonly RateLimiterBuilder: NapiBuilderCtor<NapiRateLimiterBuilder>;
  readonly PullProgressStream: { prototype: NapiPullProgressStream };
  readonly PullProgressCreate: { prototype: NapiPullProgressCreate };
  readonly MountBuilder: new (guestPath: string) => NapiMountBuilder;
  readonly PatchBuilder: NapiBuilderCtor<NapiPatchBuilder>;
  readonly RegistryConfigBuilder: NapiBuilderCtor<NapiRegistryConfigBuilder>;
  readonly ImageBuilder: NapiBuilderCtor<NapiImageBuilder>;
  readonly RootDiskBuilder: NapiBuilderCtor<NapiRootDiskBuilder>;
  readonly imageGet: (reference: string) => Promise<NapiImageHandle>;
  readonly imageList: () => Promise<NapiImageInfo[]>;
  readonly imageInspect: (reference: string) => Promise<NapiImageDetail>;
  readonly imageRemove: (reference: string, force?: boolean) => Promise<void>;
  readonly imagePrune: (danglingOnly?: boolean, cacheDir?: string) => Promise<NapiImagePruneReport>;
  readonly storageUsage?: () => Promise<NapiStorageUsage>;
  readonly storagePrune?: (dryRun?: boolean, olderThanSeconds?: number) => Promise<NapiMemoryCacheReport>;
  readonly imageLoad: (
    inputPath: string,
    tag?: string,
  ) => Promise<NapiImageInfo[]>;
  readonly imageSave: (
    references: string[],
    outputPath: string,
    format?: string,
  ) => Promise<void>;
  readonly diagnoseStorage?: (configJson: string, selectionJson: string) => Promise<string>;
  readonly resolveRuntimeVersion: (executable: string) => Promise<string | null>;
  readonly resolveRuntime: (configJson: string) => string;
  readonly isRuntimeInstalled: (configJson: string) => boolean;
  readonly installRuntime: (configJson: string, optionsJson: string) => Promise<string>;
  readonly ensureRuntime: (configJson: string, optionsJson: string) => Promise<string>;
  readonly allSandboxMetrics: () => Promise<Record<string, NapiSandboxMetrics>>;
  readonly AgentClient: NapiAgentClientStatic;
}

export interface NapiAgentClientStatic {
  connectSandbox(name: string, opts?: AgentConnectOptions): Promise<NapiAgentClient>;
  connect(path: string, opts?: AgentConnectOptions): Promise<NapiAgentClient>;
  socketPath(name: string): string;
}

export interface AgentConnectOptions {
  timeoutMs?: number;
}

export interface NapiRawFrame {
  id: number;
  flags: number;
  body: Buffer;
}

export interface NapiStreamOpenResult {
  id: number;
  handle: bigint;
}

export interface NapiAgentClient {
  request(flags: number, body: Buffer): Promise<NapiRawFrame>;
  streamOpen(flags: number, body: Buffer): Promise<NapiStreamOpenResult>;
  streamNext(handle: bigint): Promise<NapiRawFrame | null>;
  streamClose(handle: bigint): Promise<void>;
  send(id: number, flags: number, body: Buffer): Promise<void>;
  readyBytes(): Buffer;
  close(): Promise<void>;
}

export type NapiBuilderCtor<T> = new () => T;
export type NapiSandboxConfig = Record<string, unknown>;

export interface NapiSandboxListOptions {
  cursor?: string;
  limit?: number;
  labels?: Record<string, string>;
}

export interface NapiSandboxPage {
  sandboxes: NapiSandbox[];
  nextCursor?: string;
}

export interface NapiSandboxStatic {
  recoverStorage?(name: string, optionsJson: string): Promise<string>;
  start(name: string): Promise<NapiSandbox>;
  startDetached(name: string): Promise<NapiSandbox>;
  get(name: string): Promise<NapiSandbox>;
  getRunning(name: string): Promise<NapiSandbox>;
  list(): Promise<NapiSandboxPage>;
  listWith(options: NapiSandboxListOptions): Promise<NapiSandboxPage>;
  remove(name: string): Promise<void>;
}

export type NapiSandboxBuilderCtor = new (name: string) => NapiSandboxBuilder;
export type NapiSnapshotSeed =
  | string
  | {
      readonly reference: string;
      readonly referenceKind: "id" | "path";
    };

/** The auto-generated native SandboxBuilder class. Each setter mutates
 * in place and returns `this`; closure-callback sub-builders are typed
 * with their seed and required return type, matching the native callback.
 *
 * Split intentionally into a setters-only base and a terminals
 * interface. The TS-side `SandboxBuilder` (in `src/sandbox.ts`)
 * extends the setters base directly so polymorphic `this` rebinds to
 * the wrapper type through chained calls — `Omit<...> & {...}` would
 * not preserve `this` correctly. */
export interface NapiSandboxBuilderSetters {
  image(s: string): this;
  imageWith(configure: (b: NapiImageBuilder) => NapiImageBuilder): this;
  /** Managed root disk of the given size in MiB. Requires an OCI image. */
  rootDisk(sizeMiB: number): this;
  /** Configure the root disk (managed size, tmpfs, or disk image). Requires an OCI image. */
  rootDisk(configure: (d: NapiRootDiskBuilder) => NapiRootDiskBuilder): this;
  cpus(n: number): this;
  maxCpus(n: number): this;
  cpuPlacement(policy: "inherit" | "auto" | "spread" | "compact"): this;
  placementProfile(profile: string): this;
  memory(mib: number): this;
  maxMemory(mib: number): this;
  /** Enable or disable nested virtualization for local sandboxes. */
  nestedVirt(enabled: boolean): this;
  thp(policy: "always" | "madvise" | "never"): this;
  logLevel(level: LogLevel): this;
  quietLogs(): this;
  detached(enabled: boolean): this;
  ephemeral(enabled: boolean): this;
  metricsSampleIntervalMs(ms: number): this;
  disableMetricsSample(): this;
  workdir(path: string): this;
  shell(shell: string): this;
  security(profile: "default" | "restricted"): this;
  deploymentProfile(profile: "single-tenant" | "multi-tenant"): this;
  /** @deprecated Use setRuntimeLibkrunfwPath(path) before creating local sandboxes. */
  libkrunfwPath(path: string): this;
  registry(configure: (b: NapiRegistryConfigBuilder) => NapiRegistryConfigBuilder): this;
  replace(): this;
  replaceWithTimeout(timeoutMs: number): this;
  entrypoint(cmd: string[]): this;
  cmd(cmd: string[]): this;
  init(cmd: string, args?: string[]): this;
  initWith(cmd: string, configure: (b: NapiInitOptionsBuilder) => NapiInitOptionsBuilder): this;
  hostname(name: string): this;
  user(user: string): this;
  pullPolicy(policy: PullPolicy): this;
  disableNetwork(): this;
  /** Enable TLS interception, preserving existing network and TLS settings. */
  interceptTls(): this;
  network(configure: (b: NapiNetworkBuilder) => NapiNetworkBuilder): this;
  proxy(
    configure: (
      b: NapiOutboundProxyBuilder,
    ) => NapiHttpConnectProxyBuilder | NapiSocks4ProxyBuilder | NapiSocks5ProxyBuilder,
  ): this;
  port(host: number, guest: number): this;
  portBind(bind: string, host: number, guest: number): this;
  portUdp(host: number, guest: number): this;
  portUdpBind(bind: string, host: number, guest: number): this;
  vsock(hostPath: string, port: number): this;
  vsockDgram(hostPath: string, port: number): this;
  secret(configure: (b: NapiSecretBuilder) => NapiSecretBuilder): this;
  secrets(configure: (b: NapiSecretsBuilder) => NapiSecretsBuilder): this;
  secretEnv(envVar: string, value: string, allowedHost: string): this;
  env(key: string, value: string): this;
  envs(vars: Record<string, string>): this;
  label(key: string, value: string): this;
  labels(labels: Record<string, string>): this;
  rlimit(resource: string, limit: number): this;
  rlimitRange(resource: string, soft: number, hard: number): this;
  script(name: string, content: string): this;
  scripts(scripts: Record<string, string>): this;
  maxDurationSeconds(secs: number): this;
  idleTimeoutSeconds(secs: number): this;
  volume(guest: string, configure: (b: NapiMountBuilder) => NapiMountBuilder): this;
  patch(configure: (b: NapiPatchBuilder) => NapiPatchBuilder): this;
  build(): Promise<NapiSandboxConfig>;
}

export interface NapiSandboxBuilder extends NapiSandboxBuilderSetters {
  create(): Promise<NapiSandbox>;
  connectOrCreate(): Promise<NapiSandbox>;
  createWithPullProgress(): Promise<NapiPullProgressCreate>;
  createWithProgress(): Promise<NapiPullProgressCreate>;
}

/** Restore exposes destination controls, never image or startup-command selection. */
export interface NapiRestoreBuilderSetters {
  /** Control retrieval of the snapshot's pinned base image. */
  pullPolicy(policy: string): this;
  /** Select the destination proxy before disk boot or full resume. */
  proxy(configure: (arg: NapiOutboundProxyBuilder) => NapiHttpConnectProxyBuilder | NapiSocks4ProxyBuilder | NapiSocks5ProxyBuilder): this;
  /** Defaults for new commands only; no startup execution or modification of captured processes. */
  workdir(path: string): this;
  shell(shell: string): this;
  entrypoint(argv: string[]): this;
  cmd(argv: string[]): this;
  env(key: string, value: string): this;
  envs(values: Record<string, string>): this;
  guestClock(mode: string): this;
  name(name: string): this;
  /** Full execution restore requires captured CPU and memory geometry. */
  cpus(count: number): this;
  memory(mib: number): this;
  /** Disk-boot ceilings; full resume requires the captured maxima. */
  maxCpus(count: number): this;
  maxMemory(mib: number): this;
  /** Disk boot only; full resume rejects every explicit policy. */
  /** Destination labels; source snapshot labels are unchanged. */
  label(key: string, value: string): this;
  labels(labels: Record<string, string>): this;
  init(cmd: string, args?: string[]): this;
  /** Guest PID 1 with arguments and environment, for disk boot only. */
  initWith(cmd: string, configure: (b: NapiInitOptionsBuilder) => NapiInitOptionsBuilder): this;
  /** Disk boot only; must be nonempty and fit within 64 UTF-8 bytes. */
  hostname(name: string): this;
  /** Host policy only: does not configure DNS, TLS, or guest bootstrap. */
  networkPolicy(policy: NetworkPolicy | NapiNetworkPolicyBuilder): this;
  /** @deprecated Use maxTcpConnections instead. */
  maxConnections(count: number): this;
  /** Zero selects unlimited; omission retains destination defaults. */
  maxTcpConnections(count: number): this;
  /** Zero selects unlimited; omission retains destination defaults. */
  maxUdpConnections(count: number): this;
  /** Destination network overrides in one scope; the flat setters set the same values. */
  network(configure: (n: NapiRestoreNetworkBuilderSetters) => NapiRestoreNetworkBuilderSetters): this;
  /** Full execution restore rejects removing a captured NIC. */
  disableNetwork(): this;
  /** Requires disk scope or diskOnly(); full execution rejects even explicit default. */
  security(profile: "default" | "restricted"): this;
  maxDurationSeconds(secs: number): this;
  idleTimeoutSeconds(secs: number): this;
  cowMemory(): this;
  /** @deprecated Use cowMemory() instead. */
  forked(): this;
  diskOnly(): this;
  snapshotBase(base: string): this;
  logLevel(level: LogLevel): this;
  user(user: string): this;
  externalMountPolicy(policy: "strict" | "relaxed"): this;
  dangerouslyInheritResources(): this;
  allowMissingResources(): this;
  volume(guest: string, configure: (mount: NapiMountBuilder) => NapiMountBuilder): this;
  port(host: number, guest: number): this;
  portBind(bind: string, host: number, guest: number): this;
  portUdp(host: number, guest: number): this;
  portUdpBind(bind: string, host: number, guest: number): this;
  /** 1..=2147483647; omission keeps the default, 1024. */
  tcpAcceptQueueSize(size: number): this;
  /** Set the active inbound TCP cap; zero is unlimited. Omitted uses the runtime default. */
  maxInboundTcpConnections(value: number): this;
  vsock(path: string, port: number): this;
  vsockDgram(path: string, port: number): this;
}

/** The destination network settings a restore can change. */
export interface NapiRestoreNetworkBuilderSetters {
  /** Host policy only: does not configure DNS, TLS, or guest bootstrap. */
  policy(policy: NetworkPolicy | NapiNetworkPolicyBuilder): this;
  /** Zero selects unlimited; omission retains destination defaults. */
  maxTcpConnections(count: number): this;
  /** Zero selects unlimited; omission retains destination defaults. */
  maxUdpConnections(count: number): this;
  /** Full restores use the destination default (enabled) when omitted. */
  dnsRebindProtection(enabled: boolean): this;
}

export interface NapiRestoreNetworkBuilder extends NapiRestoreNetworkBuilderSetters {
  policyJson(json: string): this;
  policyFromBuilder(builder: NapiNetworkPolicyBuilder): this;
}

export interface NapiRestoreBuilder extends NapiRestoreBuilderSetters {
  networkPolicyJson(json: string): this;
  networkPolicyFromBuilder(builder: NapiNetworkPolicyBuilder): this;
  restore(): Promise<NapiSandbox>;
  restoreWithProgress(): Promise<NapiPullProgressCreate>;
}

export interface NapiSandboxRestartOptions {
  force?: boolean;
  timeoutMs?: number;
  detached?: boolean;
}

export interface NapiSandboxDestroyOptions {
  force?: boolean;
  timeoutMs?: number;
}

export interface NapiSandbox {
  snapshot(group: string, options?: NapiSnapshotCaptureOptions): Promise<NapiSnapshotCreateResult>;
  checkpoint(name: string): Promise<NapiSnapshot>;
  storageUsage?(): Promise<NapiStorageItemUsage>;
  context(): NapiContext;
  readonly name: string;
  execDetached(cmd: string, args?: string[]): Promise<NapiJob>;
  execDetachedWithBuilder(cmd: string, builder: NapiExecOptionsBuilder): Promise<NapiJob>;
  getJob(id: string): Promise<NapiJob>;
  listJobs(all: boolean, limit: number, cursor?: string): Promise<string>;
  readonly backendKind: "local" | "remote" | "cloud";
  readonly id: string;
  readonly ownsLifecycle: boolean;
  configJson(): Promise<string>;
  infoJson(): Promise<string>;
  ensureRunning(): Promise<void>;
  execDefault(): Promise<NapiExecOutput>;
  execDefaultWithBuilder(builder: NapiExecOptionsBuilder): Promise<NapiExecOutput>;
  execDefaultStream(): Promise<NapiExecHandle>;
  execDefaultStreamWithBuilder(builder: NapiExecOptionsBuilder): Promise<NapiExecHandle>;
  exec(cmd: string, args?: string[]): Promise<NapiExecOutput>;
  execWithBuilder(cmd: string, builder: NapiExecOptionsBuilder): Promise<NapiExecOutput>;
  execStream(cmd: string, args?: string[]): Promise<NapiExecHandle>;
  execStreamWithBuilder(cmd: string, builder: NapiExecOptionsBuilder): Promise<NapiExecHandle>;
  shell(script: string): Promise<NapiExecOutput>;
  shellStream(script: string): Promise<NapiExecHandle>;
  fs(): NapiSandboxFsOps;
  ssh(): NapiSandboxSshOps;
  metrics(): Promise<NapiSandboxMetrics>;
  metricsStream(intervalMs: number): Promise<NapiMetricsStream>;
  ping(): Promise<NapiSandboxPingResult>;
  touch(): Promise<NapiSandboxTouchResult>;
  modify(opts?: NapiSandboxModifyOptions): Promise<string>;
  modifyWithResizeTracking?(opts?: NapiSandboxModifyOptions): Promise<string>;
  resizeOperations?(): Promise<string>;
  waitForResizeOperations?(operationsJson: string, timeoutMs?: number): Promise<string>;
  resizeStatus(): Promise<string>;
  waitUntilResized(timeoutMs?: number): Promise<string>;
  compact(layers?: number, dryRun?: boolean, disk?: string, rootDiskOnly?: boolean): Promise<string>;
  attach(cmd: string, args?: string[]): Promise<number>;
  attachDefault(): Promise<number>;
  attachDefaultWithBuilder(builder: NapiAttachOptionsBuilder): Promise<number>;
  attachWithBuilder(cmd: string, builder: NapiAttachOptionsBuilder): Promise<number>;
  attachShell(): Promise<number>;
  restoreWarnings(): Promise<Array<{ guestPath: string; reason: string; staleInodes: bigint[] }>>;
  stop(): Promise<void>;
  fork(name: string, recordIntegrity?: boolean, guestFlush?: string, volumes?: NapiMountBuilder[]): Promise<NapiSandbox>;
  /** @deprecated Use fork() instead. */
  branch(name: string, recordIntegrity?: boolean, guestFlush?: string, volumes?: NapiMountBuilder[]): Promise<NapiSandbox>;
  forkMany(names: string[], recordIntegrity?: boolean, guestFlush?: string, volumes?: NapiMountBuilder[]): Promise<{name: string; sandbox?: NapiSandbox; error?: string}[]>;
  /** @deprecated Use forkMany() instead. */
  branchMany(names: string[], recordIntegrity?: boolean, guestFlush?: string, volumes?: NapiMountBuilder[]): Promise<{name: string; sandbox?: NapiSandbox; error?: string}[]>;
  pause(guestFlush?: string): Promise<void>;
  resume(): Promise<void>;
  requestStop(): Promise<void>;
  stopWithTimeout(timeoutMs: number): Promise<void>;
  kill(): Promise<void>;
  requestKill(): Promise<void>;
  killWithTimeout(timeoutMs: number): Promise<void>;
  requestDrain(): Promise<void>;
  waitForStatus(status: string): Promise<void>;
  restart(options?: NapiSandboxRestartOptions): Promise<NapiSandbox>;
  destroy(options?: NapiSandboxDestroyOptions): Promise<void>;
  waitUntilStopped(): Promise<NapiSandboxStopResult>;
  shutdownOwned(): Promise<void>;
  detach(): Promise<void>;
  logs(opts?: LogOptions): Promise<LogEntry[]>;
  logStream(opts?: LogStreamOptions): Promise<NapiLogStream>;
}

export interface NapiSandboxStopResult {
  readonly name: string;
  readonly status: string;
  readonly exitCode: number | null;
  readonly signal: number | null;
  readonly observedAt: number;
  readonly source: string | null;
}

export interface NapiSandboxPingResult {
  readonly name: string;
  readonly latencyMs: number;
}

export interface NapiSandboxTouchResult {
  readonly name: string;
  readonly activitySeq: number;
}

export interface NapiNetworkModifyOptions {
  enabled?: boolean;
  interface?: NetworkInterfaceModificationNative;
  portsReplace?: readonly PublishedPortModification[];
  portsAdd?: readonly PublishedPortModification[];
  portsRemove?: readonly PublishedPortModification[];
  dns?: DnsModificationNative;
  tls?: TlsModificationNative;
  strict?: boolean;
  maxTcpConnections?: number;
  clearMaxTcpConnections?: boolean;
  maxInboundTcpConnections?: number;
  maxUdpConnections?: number;
  clearMaxInboundTcpConnections?: boolean;
  clearMaxUdpConnections?: boolean;
  tcpAcceptQueueSize?: number;
  clearTcpAcceptQueueSize?: boolean;
  rateLimiter?: NetworkRateLimitModificationNative;
  clearRateLimiter?: boolean;
  nat64Prefixes?: readonly string[];
  trustHostCAs?: boolean;
  http?: HttpModificationNative;
  outboundProxy?: OutboundProxy;
  clearOutboundProxy?: boolean;
  secretViolationAction?: SecretViolationAction;

  replace?: NapiBuiltNetworkPolicy;
  rulesReplace?: readonly NapiBuiltNetworkPolicyRule[];
  rulesAdd?: readonly NapiBuiltNetworkPolicyRule[];
  rulesPrepend?: readonly NapiBuiltNetworkPolicyRule[];
  rulesRemove?: readonly NapiBuiltNetworkPolicyRule[];
  defaultEgress?: string;
  defaultIngress?: string;
}

/** Native option object accepted by `modify()`. */
export interface NapiSandboxModifyOptions {
  ports?: import("../modify.js").ModifyPort[];
  portsRemove?: import("../modify.js").ModifyPortEndpoint[];
  network?: NapiNetworkModifyOptions;
  cpus?: number;
  maxCpus?: number;
  memoryMib?: number;
  maxMemoryMib?: number;
  rootDiskSizeMib?: number;
  env?: Record<string, string>;
  envRemove?: string[];
  labels?: Record<string, string>;
  labelsRemove?: string[];
  workdir?: string;
  secrets?: Record<string, NapiSecretModifySpec>;
  secretsRemove?: string[];
  mounts?: NapiVolumeMount[];
  mountsRemove?: string[];
  policy?: string;
  dryRun?: boolean;
}

/** Native secret spec inside `NapiSandboxModifyOptions.secrets`. */
export interface NapiSecretModifySpec {
  env?: string;
  value?: string;
  store?: string;
  placeholder?: string;
  allowedHosts?: string[];
  substitution?: SecretSubstitution;
  violationAction?: string;
  requireTlsIdentity?: boolean;
  allowPlaceholderFor?: string[];
}

/** Native shape returned by `Sandbox.logs()` / `Sandbox.logs()`. */
export interface LogEntry {
  readonly timestampMs: number;
  readonly source: string;
  readonly sessionId: number | null;
  readonly data: Buffer;
  readonly cursor: string;
}

/** Native filter object accepted by `logs()`. */
export interface LogOptions {
  tail?: number;
  sinceMs?: number;
  untilMs?: number;
  sources?: string[];
}

/** Native option object accepted by `logStream()`. */
export interface LogStreamOptions {
  sources?: string[];
  sinceMs?: number;
  fromCursor?: string;
  untilMs?: number;
  follow?: boolean;
}

/** Native stream returned by `logStream()`. */
export interface NapiLogStream extends AsyncIterable<LogEntry> {
  recv(): Promise<LogEntry | null>;
}

export interface NapiSandboxSshOps {
  openClient(opts?: NapiSshClientOptions): Promise<NapiSshClient>;
  prepareServer(opts?: NapiSshServerOptions): Promise<NapiSshServer>;
}

export interface NapiSshOutput {
  readonly status: number;
  readonly stdout: Buffer;
  readonly stderr: Buffer;
}

export interface NapiSshClientOptions {
  user?: string;
  term?: string;
  sftp?: boolean;
  inactivityTimeoutSecs?: number;
}

export interface NapiSshExecOptions {
  tty?: boolean;
}

export interface NapiSshAttachOptions {
  term?: string;
  detachKeys?: string;
}

export interface NapiSshServerOptions {
  hostKeyPath?: string;
  authorizedKeysPath?: string;
  user?: string;
  sftp?: boolean;
  inactivityTimeoutSecs?: number;
}

export interface NapiSshClient {
  exec(command: string, opts?: NapiSshExecOptions): Promise<NapiSshOutput>;
  attach(opts?: NapiSshAttachOptions): Promise<number>;
  sftp(): Promise<NapiSftpClient>;
  close(): Promise<void>;
}

export interface NapiSftpClient {
  read(path: string): Promise<Buffer>;
  write(path: string, data: Buffer): Promise<void>;
  mkdir(path: string): Promise<void>;
  removeFile(path: string): Promise<void>;
  removeDir(path: string): Promise<void>;
  rename(oldPath: string, newPath: string): Promise<void>;
  realPath(path: string): Promise<string>;
  readLink(path: string): Promise<string>;
  symlink(target: string, linkPath: string): Promise<void>;
  close(): Promise<void>;
}

export interface NapiSshServer {
  serveConnection(): Promise<void>;
  close(): Promise<void>;
}

export interface NapiVolumeStatic {
  get(name: string): Promise<NapiVolume>;
  getDefault(): Promise<NapiVolume>;
  list(): Promise<NapiVolume[]>;
  remove(name: string): Promise<void>;
}

export type NapiVolumeBuilderCtor = new (name: string) => NapiVolumeBuilder;

// Same setters/terminal split as `NapiSandboxBuilder` — see comment
// there for why.
export interface NapiVolumeBuilderSetters {
  directory(): this;
  disk(): this;
  quota(mib: number): this;
  size(mib: number): this;
  label(key: string, value: string): this;
  build(): NapiVolumeConfig;
}

export interface NapiVolumeBuilder extends NapiVolumeBuilderSetters {
  create(): Promise<NapiVolume>;
}

export interface NapiVolume {
  context(): NapiContext;
  readonly id: string;
  readonly path: string;
  readonly name: string;
  readonly isDefault: boolean;
  readonly kind: string;
  readonly diskFormat: string | null | undefined;
  readonly diskFstype: string | null | undefined;
  readonly createdAt: number | null | undefined;
  info(): Promise<string>;
  fs(): NapiVolumeFs;
  destroy(): Promise<void>;
}

export interface NapiVolumeConfig {
  readonly name: string;
  readonly kind: string;
  readonly quotaMib?: number | null;
  readonly capacityMib?: number | null;
  readonly labels: Record<string, string>;
}

export interface NapiVolumeFs {
  read(path: string): Promise<Buffer>;
  readString(path: string): Promise<string>;
  readStream(path: string): Promise<NapiVolumeFsReadStream>;
  write(path: string, data: Buffer): Promise<void>;
  writeStream(path: string): Promise<NapiVolumeFsWriteSink>;
  list(path: string): Promise<NapiFsEntry[]>;
  mkdir(path: string): Promise<void>;
  removeDir(path: string): Promise<void>;
  remove(path: string): Promise<void>;
  copy(from: string, to: string): Promise<void>;
  rename(from: string, to: string): Promise<void>;
  stat(path: string): Promise<NapiFsMetadata>;
  exists(path: string): Promise<boolean>;
}

export interface NapiVolumeFsReadStream extends AsyncIterable<Buffer> {
  recv(): Promise<Buffer | null>;
}

export interface NapiVolumeFsWriteSink {
  write(data: Buffer): Promise<void>;
  close(): Promise<void>;
}

//-----------------------------------------------------------------------------
// Service
//-----------------------------------------------------------------------------

export interface NapiServiceTarget {
  sandbox: string;
  port: number;
}

export interface NapiServiceUpdateOptions {
  target: NapiServiceTarget;
}

export interface NapiServiceListOptions {
  sandbox?: string;
  cursor?: string;
  limit?: number;
}

export interface NapiServicePage {
  services: NapiService[];
  nextCursor?: string;
}

export interface NapiServiceStatic {
  create(slug: string, target?: NapiServiceTarget): Promise<NapiService>;
  get(slug: string): Promise<NapiService>;
  list(): Promise<NapiServicePage>;
  listWith(options: NapiServiceListOptions): Promise<NapiServicePage>;
}

export interface NapiService {
  readonly slug: string;
  readonly url: string;
  readonly status: string;
  readonly target: NapiServiceTarget | null | undefined;
  readonly createdAt: number;
  readonly updatedAt: number;
  update(options: NapiServiceUpdateOptions): Promise<NapiService>;
  enable(): Promise<NapiService>;
  disable(): Promise<NapiService>;
  remove(): Promise<void>;
  refresh(): Promise<NapiService>;
}

//-----------------------------------------------------------------------------
// Snapshot
//-----------------------------------------------------------------------------

export interface NapiSnapshotStatic {
  supportsImportBudget?(): boolean;
  open(pathOrName: string): Promise<NapiSnapshot>;
  get(nameOrDigest: string): Promise<NapiSnapshot>;
  list(): Promise<NapiSnapshot[]>;
  listDir(dir: string): Promise<NapiSnapshot[]>;
  remove(pathOrName: string, opts?: NapiSnapshotRemoveOptions): Promise<void>;
  reindex(dir?: string): Promise<number>;
  save(name: string, out: string, opts?: NapiSaveOpts): Promise<void>;
  load(archive: string, dest?: string, base?: string): Promise<NapiSnapshot>;
  loadWithOptions(archive: string, opts?: NapiLoadOpts): Promise<NapiSnapshot>;
  loadMany(archives: string[], opts?: NapiLoadOpts): Promise<NapiSnapshot[]>;
  groupHead(selector: string): Promise<NapiHeadUpdate>;
  readGroupHead(group: string): Promise<string | null>;
  setGroupHead(group: string, id: string): Promise<NapiHeadUpdate>;
}

export interface NapiLoadOpts {
  dest?: string;
  base?: string;
  group?: string;
  setHead?: boolean;
  maximumDiskBytes?: number;
}

export interface NapiHeadUpdate {
  readonly group: string;
  readonly previous: string | null | undefined;
  readonly head: string | null;
  readonly reason: string;
  readonly changed: boolean;
}

export type NapiSnapshotBuilderCtor = new (name: string) => NapiSnapshotBuilder;

export interface NapiSnapshotBuilderSetters {
  guestFlush(policy: import("../snapshot.js").GuestFlush): this;
  fromSandbox(sourceSandbox: string): this;
  destDir(destDir: string): this;
  group(group: string): this;
  label(key: string, value: string): this;
  force(): this;
  recordIntegrity(): this;
  full(): this;
}


export interface NapiSnapshotBuilder extends NapiSnapshotBuilderSetters {
  create(): Promise<NapiSnapshot>;
  createArchive(out: string, plainTar?: boolean): Promise<NapiSnapshotArchive>;
}

export interface NapiSnapshotArchive {
  readonly id: string;
  readonly descriptorDigest: string;
  readonly path: string;
}

export interface NapiSnapshotCopyBuilderSetters {
  labels(labels: Record<string, string>): this;
  recordIntegrity(enabled: boolean): this;
}

export interface NapiSnapshotCopyBuilder
  extends NapiSnapshotCopyBuilderSetters {
  save(): Promise<void>;
}

export interface NapiSnapshot {
  removeCheckpoint?(force: boolean): Promise<string>;
  spawnSandboxWithBuilder(builder: NapiRestoreBuilder): Promise<NapiSandbox>;
  spawnSandboxWithProgressBuilder(builder: NapiRestoreBuilder): Promise<NapiPullProgressCreate>;
  context(): NapiContext;
  storageUsage?(): Promise<NapiStorageItemUsage>;
  readonly id: string;
  readonly path: string;
  readonly headUpdate: NapiHeadUpdate | null | undefined;
  readonly reference: string;
  readonly referenceKind: "id" | "path";
  readonly digest: string;
  readonly sizeBytes: bigint | null | undefined;
  readonly imageRef: string;
  readonly stateKind: string; // "file" | "checkpoint"
  readonly format: string | null | undefined; // "raw" | "qcow2"
  readonly fstype: string | null | undefined;
  readonly checkpointManifestDigest: string | null | undefined;
  readonly parent: string | null | undefined;
  readonly scope: string; // "disk" | "full"
  readonly createdAt: string; // RFC 3339 UTC
  labels(): Promise<Record<string, string>>;
  metadata(): Promise<NapiSnapshotMetadata>;
  manifest(): Promise<string>;
  destroy(opts?: NapiSnapshotRemoveOptions): Promise<void>;
  readonly name: string | null | undefined;
  readonly group: string | null | undefined;
  readonly parentDigest: string | null | undefined;
  readonly locality: string;
  readonly availability: string;
  readonly migrationState: string;
  readonly migrationErrorCode: string | null | undefined;
  copyTo(outputArchivePath: string): NapiSnapshotCopyBuilder;
  saveTo(out: string, opts?: NapiSaveOpts): Promise<void>;
  verify(): Promise<NapiSnapshotVerifyReport>;
}

export interface NapiSnapshotMetadata {
  readonly sizeBytes: bigint | null | undefined;
  readonly imageRef: string;
  readonly imageManifestDigest: string;
  readonly stateKind: string; // "file" | "checkpoint"
  readonly format: string | null | undefined; // "raw" | "qcow2"
  readonly fstype: string | null | undefined;
  readonly upperFile: string | null | undefined;
  readonly upperIntegrityAlgorithm: string | null | undefined;
  readonly upperIntegrityDigest: string | null | undefined;
  readonly upperIntegrityLogicalSize: bigint | null | undefined;
  readonly upperIntegrityLeafSize: number | null | undefined;
  readonly checkpointId: string | null | undefined;
  readonly checkpointManifestDigest: string | null | undefined;
  readonly parent: string | null | undefined;
  readonly scope: string; // "disk" | "full"
  readonly createdAt: string; // RFC 3339 UTC
  readonly sourceSandbox: string | null | undefined;
}

export interface NapiSaveOpts {
  compatibility?: "current" | "0.7.8";
  since?: string;
  lastLayers?: number;
  withParents?: boolean;
  withImage?: boolean;
  plainTar?: boolean;
}

export interface NapiSnapshotRemoveOptions {
  force?: boolean;
}

export interface NapiSnapshotVerifyReport {
  readonly digest: string;
  readonly path: string;
  readonly upperKind: string; // "notRecorded" | "verified"
  readonly upperAlgorithm: string | null | undefined;
  readonly upperDigest: string | null | undefined;
  readonly checkpointRoot: string | null | undefined;
  readonly coverageKind?: string;
  readonly unrecorded?: readonly string[];
}

export interface NapiImageHandle {
  readonly reference: string;
  readonly sizeBytes: number | null | undefined;
  readonly manifestDigest: string | null | undefined;
  readonly architecture: string | null | undefined;
  readonly os: string | null | undefined;
  readonly layerCount: number;
  readonly lastUsedAt: number | null | undefined;
  readonly createdAt: number | null | undefined;
}

export interface NapiImageInfo {
  readonly reference: string;
  readonly manifestDigest: string | null | undefined;
  readonly architecture: string | null | undefined;
  readonly os: string | null | undefined;
  readonly layerCount: number;
  readonly sizeBytes: number | null | undefined;
  readonly createdAt: number | null | undefined;
  readonly lastUsedAt: number | null | undefined;
}

export interface NapiImageConfigDetail {
  readonly digest: string;
  readonly env: string[];
  readonly cmd: string[] | null | undefined;
  readonly entrypoint: string[] | null | undefined;
  readonly workingDir: string | null | undefined;
  readonly user: string | null | undefined;
  readonly labelsJson: string | null | undefined;
  readonly stopSignal: string | null | undefined;
}

export interface NapiImageLayerDetail {
  readonly diffId: string;
  readonly blobDigest: string;
  readonly mediaType: string | null | undefined;
  readonly compressedSizeBytes: number | null | undefined;
  readonly erofsSizeBytes: number | null | undefined;
  readonly position: number;
}

export interface NapiImageDetail extends NapiImageInfo {
  readonly config: NapiImageConfigDetail | null | undefined;
  readonly layers: NapiImageLayerDetail[];
}

export interface NapiImagePruneReport {
  readonly skippedInUse?: number;
  readonly imageRefsRemoved: number;
  readonly manifestsRemoved: number;
  readonly layersRemoved: number;
  readonly fsmetaRemoved: number;
  readonly vmdkRemoved: number;
  readonly flatRefsRemoved?: number;
  readonly flatBlobsRemoved?: number;
  readonly bytesReclaimed: number | null | undefined;
}

export interface NapiExecHandle extends AsyncIterable<NapiExecEvent> {
  readonly id: Promise<string>;
  recv(): Promise<NapiExecEvent | null>;
  takeStdin(): Promise<NapiExecSink | null>;
  wait(): Promise<NapiExitStatus>;
  collect(): Promise<NapiExecOutput>;
  signal(signal: number): Promise<void>;
  kill(): Promise<void>;
  resize(rows: number, cols: number): Promise<void>;
}

export interface NapiExecOutput {
  readonly code: number;
  readonly success: boolean;
  stdout(): string;
  stderr(): string;
  stdoutBytes(): Buffer;
  stderrBytes(): Buffer;
  status(): NapiExitStatus;
}

export interface NapiExecSink {
  write(data: Buffer): Promise<void>;
  close(): Promise<void>;
}

export interface NapiExecEvent {
  readonly eventType: "started" | "stdout" | "stderr" | "exited";
  readonly pid?: number;
  readonly data?: Buffer;
  readonly code?: number;
}

export interface NapiExitStatus {
  readonly code: number;
  readonly success: boolean;
}

export interface NapiSandboxFsOps {
  read(path: string): Promise<Buffer>;
  readString(path: string): Promise<string>;
  write(path: string, data: Buffer): Promise<void>;
  list(path: string): Promise<NapiFsEntry[]>;
  mkdir(path: string): Promise<void>;
  removeDir(path: string): Promise<void>;
  remove(path: string): Promise<void>;
  copy(from: string, to: string): Promise<void>;
  rename(from: string, to: string): Promise<void>;
  stat(path: string): Promise<NapiFsMetadata>;
  exists(path: string): Promise<boolean>;
  copyFromHost(hostPath: string, guestPath: string): Promise<void>;
  copyToHost(guestPath: string, hostPath: string): Promise<void>;
  readStream(path: string): Promise<NapiFsReadStream>;
  writeStream(path: string): Promise<NapiFsWriteSink>;
}

export interface NapiFsReadStream extends AsyncIterable<Buffer> {
  recv(): Promise<Buffer | null>;
}

export interface NapiFsWriteSink {
  write(data: Buffer): Promise<void>;
  close(): Promise<void>;
}

export interface NapiFsEntry {
  readonly path: string;
  readonly kind: string;
  readonly size: number;
  readonly mode: number;
  readonly modified?: number;
}

export interface NapiFsMetadata {
  readonly kind: string;
  readonly size: number;
  readonly mode: number;
  readonly readonly: boolean;
  readonly modified?: number;
  readonly created?: number;
}

export interface NapiSandboxMetrics {
  readonly cpuPercent: number;
  readonly vcpuTimeNs: number;
  readonly memoryBytes: number;
  readonly memoryAvailableBytes?: number;
  readonly memoryHostResidentBytes?: number;
  readonly memoryLimitBytes: number;
  readonly diskReadBytes: number;
  readonly diskWriteBytes: number;
  readonly netRxBytes: number;
  readonly netTxBytes: number;
  readonly upperUsedBytes?: number;
  readonly upperFreeBytes?: number;
  readonly upperHostAllocatedBytes?: number;
  readonly uptimeMs: number;
  readonly timestampMs: number;
}

export interface NapiMetricsStream extends AsyncIterable<NapiSandboxMetrics> {
  recv(): Promise<NapiSandboxMetrics | null>;
}

// Builder classes — opaque from the TS layer's POV. Setters return
// `this`. The full method shapes are in `native/index.d.ts`; we use
// loose typing here to keep this file decoupled from the generated d.ts.

export type NapiExecOptionsBuilderCtor = new () => NapiExecOptionsBuilder;
export interface NapiExecOptionsBuilder {
  arg(arg: string): this;
  args(args: string[]): this;
  cwd(cwd: string): this;
  user(user: string): this;
  env(key: string, value: string): this;
  envs(vars: Record<string, string>): this;
  timeoutMilliseconds(ms: number): this;
  stdinNull(): this;
  stdinPipe(): this;
  stdinBytes(data: Buffer): this;
  tty(enabled: boolean): this;
  rlimit(resource: string, limit: number): this;
  rlimitRange(resource: string, soft: number, hard: number): this;
}

export type NapiInitOptionsBuilderCtor = new () => NapiInitOptionsBuilder;
export interface NapiInitOptionsBuilder {
  arg(arg: string): this;
  args(args: string[]): this;
  env(key: string, value: string): this;
  envs(vars: Record<string, string>): this;
}

export type NapiAttachOptionsBuilderCtor = new () => NapiAttachOptionsBuilder;
export interface NapiAttachOptionsBuilder {
  arg(arg: string): this;
  args(args: string[]): this;
  cwd(cwd: string): this;
  user(user: string): this;
  env(key: string, value: string): this;
  envs(vars: Record<string, string>): this;
  detachKeys(spec: string): this;
  rlimit(resource: string, limit: number): this;
  rlimitRange(resource: string, soft: number, hard: number): this;
}

export interface NapiDnsBuilder {
  rebindProtection(enabled: boolean): this;
  nameservers(servers: string[]): this;
  queryTimeoutMs(ms: number): this;
  build(): NapiDnsConfig;
}

export interface NapiDnsConfig {
  readonly rebindProtection: boolean;
  readonly nameservers: string[];
  readonly queryTimeoutMs: number;
}

export interface NapiHttpBuilder {
  denyResponse(enabled: boolean): this;
  denyResponseFormat(format: 'text' | 'json'): this;
  /** @deprecated Legacy text message with {host} substitution. */
  denyMessage(message: string): this;
  networkDenyMessage(message: string): this;
  /** Set the literal secret-denial JSON message. */
  secretDenyMessage(message: string): this;
}

export interface NapiTlsBuilder {
  bypass(pattern: string): this;
  verifyUpstream(verify: boolean): this;
  verifyUpstreamFor(pattern: string, verify: boolean): this;
  interceptedPorts(ports: number[]): this;
  blockQuic(block: boolean): this;
  upstreamCaCert(path: string): this;
  upstreamCaCertFor(pattern: string, path: string): this;
  interceptCaCert(path: string): this;
  interceptCaKey(path: string): this;
  build(): NapiTlsConfig;
}

export interface NapiScopedUpstreamCaCert {
  readonly pattern: string;
  readonly path: string;
}

export interface NapiScopedVerifyUpstream {
  readonly pattern: string;
  readonly verify: boolean;
}

export interface NapiTlsConfig {
  readonly enabled: boolean;
  readonly bypass: string[];
  readonly verifyUpstream: boolean;
  readonly interceptedPorts: number[];
  readonly blockQuic: boolean;
  readonly upstreamCaCertPaths: string[];
  readonly scopedUpstreamCaCerts: NapiScopedUpstreamCaCert[];
  readonly scopedVerifyUpstream: NapiScopedVerifyUpstream[];
  readonly interceptCaCertPath: string | null;
  readonly interceptCaKeyPath: string | null;
}

export interface NapiSecretBuilder {
  env(varName: string): this;
  value(value: string): this;
  placeholder(placeholder: string): this;
  allow(host: string): this;
  allowAnyHostDangerous(iUnderstand: boolean): this;
  allowPlaceholderFor(host: string): this;
  /** @deprecated Use allowPlaceholderFor instead. */
  allowPassthroughFor(host: string): this;
  requireTlsIdentity(enabled: boolean): this;
  substituteInHeaders(enabled: boolean): this;
  substituteInHeaderFields(fields: string[]): this;
  substituteInQuery(enabled: boolean): this;
  substituteInBody(enabled: boolean): this;
  violationAction(action: string): this;
  build(): NapiSecretEntry;
}

export interface NapiSecretsBuilder {
  allowPlaceholdersFor(host: string): this;
  violationAction(action: string): this;
}

export interface NapiSecretEntry {
  readonly envVar: string;
  readonly value: string;
  readonly placeholder: string;
  readonly allowedHosts: string[];
  readonly allowedHostPatterns: string[];
  readonly allowAnyHost: boolean;
  readonly passthroughHosts: string[];
  readonly violationAction?: string;
  readonly requireTlsIdentity: boolean;
  readonly substitution: NapiSecretSubstitution;
}

export interface NapiSecretSubstitution {
  readonly headers: boolean;
  readonly headerFields: string[];
  readonly query: boolean;
  readonly body: boolean;
}

export interface NapiNetworkBuilder {
  enabled(enabled: boolean): this;
  port(host: number, guest: number): this;
  portBind(bind: string, host: number, guest: number): this;
  portUdp(host: number, guest: number): this;
  portUdpBind(bind: string, host: number, guest: number): this;
  policy(policy: NetworkPolicy | NapiNetworkPolicyBuilder): this;
  policyJson(json: string): this;
  policyFromBuilder(builder: NapiNetworkPolicyBuilder): this;
  dns(configure: (b: NapiDnsBuilder) => NapiDnsBuilder): this;
  tls(configure: (b: NapiTlsBuilder) => NapiTlsBuilder): this;
  secret(configure: (b: NapiSecretBuilder) => NapiSecretBuilder): this;
  secretEnv(envVar: string, value: string, placeholder: string, allowedHost: string): this;
  secretEnvSimple(envVar: string, value: string, allowedHost: string): this;
  interface(
    configure: (b: NapiInterfaceOverridesBuilder) => NapiInterfaceOverridesBuilder,
  ): this;
  secretViolationAction(action: string): this;
  /** @deprecated Use maxTcpConnections instead. */
  maxConnections(max: number): this;
  maxTcpConnections(max: number): this;
  maxUdpConnections(max: number): this;
  tcpAcceptQueueSize(size: number): this;
  /** Set the active inbound TCP cap; zero is unlimited. Omitted uses the runtime default. */
  maxInboundTcpConnections(value: number): this;
  strict(enabled: boolean): this;
  ipv4Pool(pool: string): this;
  ipv6Pool(pool: string): this;
  nat64Prefix(prefix: string): this;
  trustHostCAs(enabled: boolean): this;
  http(configure: (h: NapiHttpBuilder) => NapiHttpBuilder): this;
  rateLimiter(
    configure: (b: NapiNetworkRateLimiterBuilder) => NapiNetworkRateLimiterBuilder,
  ): this;
  build(): NetworkConfig;
}

export interface NapiOutboundProxyBuilder {
  httpConnect(address: string): NapiHttpConnectProxyBuilder;
  socks4(address: string): NapiSocks4ProxyBuilder;
  socks5(address: string): NapiSocks5ProxyBuilder;
}

export interface NapiHttpConnectProxyBuilder {
  credentials(
    username: string,
    password: { kind: "env"; var: string },
  ): this;
}

export interface NapiSocks4ProxyBuilder {
  userId(userId: string): this;
}

export interface NapiSocks5ProxyBuilder {
  credentials(
    username: string,
    password: { kind: "env"; var: string },
  ): this;
}

export interface NapiRateLimiterBuilder {
  bandwidth(sizeBytes: number, refillTimeMs: number): this;
  bandwidthBurst(sizeBytes: number): this;
  ops(count: number, refillTimeMs: number): this;
  opsBurst(count: number): this;
}

export interface NapiNetworkRateLimiterBuilder {
  egress(configure: (b: NapiRateLimiterBuilder) => NapiRateLimiterBuilder): this;
  ingress(configure: (b: NapiRateLimiterBuilder) => NapiRateLimiterBuilder): this;
}


export interface NapiInterfaceOverridesBuilder {
  mac(mac: string): this;
  mtu(mtu: number): this;
  ipv4(address: string): this;
  ipv6(address: string): this;
}

export interface NapiPullProgressEvent {
  readonly kind: string;
  readonly phase?: string;
  readonly completedBytes?: number;
  readonly reference?: string;
  readonly manifestDigest?: string;
  readonly layerCount?: number;
  readonly totalDownloadBytes?: number;
  readonly layerIndex?: number;
  readonly digest?: string;
  readonly diffId?: string;
  readonly downloadedBytes?: number;
  readonly totalBytes?: number;
  readonly bytesRead?: number;
}

export interface NapiPullProgressStream extends AsyncIterable<NapiPullProgressEvent> {
  recv(): Promise<NapiPullProgressEvent | null>;
}

export interface NapiPullProgressCreate {
  cancel(): void;
  readonly progress: NapiPullProgressStream;
  awaitSandbox(): Promise<NapiSandbox>;
}

export interface NapiNetworkPolicyBuilder {
  defaultAllow(): this;
  defaultDeny(): this;
  defaultEgress(action: string): this;
  defaultIngress(action: string): this;
  rule(configure: (rb: NapiRuleBuilder) => NapiRuleBuilder): this;
  egress(configure: (rb: NapiRuleBuilder) => NapiRuleBuilder): this;
  ingress(configure: (rb: NapiRuleBuilder) => NapiRuleBuilder): this;
  any(configure: (rb: NapiRuleBuilder) => NapiRuleBuilder): this;
  build(): NapiBuiltNetworkPolicy;
}

export interface NapiRuleBuilder {
  egress(): this;
  ingress(): this;
  any(): this;
  tcp(): this;
  udp(): this;
  icmpv4(): this;
  icmpv6(): this;
  port(port: number): this;
  portRange(lo: number, hi: number): this;
  ports(ports: number[]): this;
  allowPublic(): this;
  denyPublic(): this;
  allowPrivate(): this;
  denyPrivate(): this;
  allowLoopback(): this;
  denyLoopback(): this;
  allowLinkLocal(): this;
  denyLinkLocal(): this;
  allowMeta(): this;
  denyMeta(): this;
  allowMulticast(): this;
  denyMulticast(): this;
  allowHost(): this;
  denyHost(): this;
  allowLocal(): this;
  denyLocal(): this;
  allowDomain(name: string): this;
  denyDomain(name: string): this;
  allowDomains(names: string[]): this;
  denyDomains(names: string[]): this;
  allowDomainSuffix(suffix: string): this;
  denyDomainSuffix(suffix: string): this;
  allowDomainSuffixes(suffixes: string[]): this;
  denyDomainSuffixes(suffixes: string[]): this;
  allow(configure: (d: NapiRuleDestinationBuilder) => NapiRuleDestinationBuilder): this;
  deny(configure: (d: NapiRuleDestinationBuilder) => NapiRuleDestinationBuilder): this;
}

export interface NapiRuleDestinationBuilder {
  ip(ip: string): this;
  cidr(cidr: string): this;
  domain(domain: string): this;
  domainSuffix(suffix: string): this;
  group(group: string): this;
  any(): this;
}

export interface NapiBuiltNetworkPolicy {
  readonly defaultEgress: string;
  readonly defaultIngress: string;
  readonly rules: readonly NapiBuiltNetworkPolicyRule[];
}

export interface NapiBuiltNetworkPolicyRule {
  readonly direction: string;
  readonly destination: NapiBuiltNetworkPolicyDestination;
  readonly protocols: readonly string[];
  readonly ports: readonly { readonly start: number; readonly end: number }[];
  readonly action: string;
}

export interface NapiBuiltNetworkPolicyDestination {
  readonly kind: string;
  readonly cidr?: string;
  readonly domain?: string;
  readonly suffix?: string;
  readonly group?: string;
}

/** Storage allocated for one sandbox and removed with it. */
export interface NapiOwnedVolumeOptions {
  kind?: "dir" | "disk";
  sizeMib?: number;
  quotaMib?: number;
}

export interface NapiMountBuilder {
  captured(): this;
  bind(host: string): this;
  named(name: string): this;
  owned(options?: NapiOwnedVolumeOptions): this;
  namedWith(
    name: string,
    mode?: "existing" | "create" | "ensure-exists",
    kind?: "dir" | "directory" | "disk",
    sizeMib?: number,
    quotaMib?: number,
  ): this;
  tmpfs(): this;
  disk(host: string): this;
  format(format: string): this;
  fstype(fstype: string): this;
  readonly(): this;
  noexec(): this;
  nosuid(): this;
  nodev(): this;
  size(mib: number): this;
  quota(mib: number): this;
  statVirtualization(policy: string): this;
  hostPermissions(policy: string): this;
  owner(uid: number, gid: number): this;
  build(): NapiVolumeMount;
}

export interface NapiVolumeMount {
  readonly kind: "bind" | "named" | "owned" | "tmpfs" | "disk";
  readonly guest: string;
  readonly readonly: boolean;
  readonly noexec: boolean;
  readonly nosuid: boolean;
  readonly nodev: boolean;
  readonly host?: string;
  readonly name?: string;
  readonly namedMode?: "existing" | "create" | "ensure-exists";
  readonly namedKind?: "dir" | "disk";
  readonly ownedKind?: "dir" | "disk";
  readonly sizeMib?: number;
  readonly quotaMib?: number;
  readonly format?: string;
  readonly fstype?: string;
  readonly statVirtualization?: string;
  readonly hostPermissions?: string;
  readonly overrideUid?: number;
  readonly overrideGid?: number;
}

export interface NapiPatchBuilder {
  text(path: string, content: string, opts?: { mode?: number; replace?: boolean }): this;
  file(path: string, content: Buffer, opts?: { mode?: number; replace?: boolean }): this;
  copyFile(src: string, dst: string, opts?: { mode?: number; replace?: boolean }): this;
  copyDir(src: string, dst: string, opts?: { replace?: boolean }): this;
  symlink(target: string, link: string, opts?: { replace?: boolean }): this;
  mkdir(path: string, opts?: { mode?: number }): this;
  remove(path: string): this;
  append(path: string, content: string): this;
  build(): NapiBuiltPatch[];
}

export interface NapiBuiltPatch {
  readonly kind: string;
  readonly path?: string;
  readonly src?: string;
  readonly dst?: string;
  readonly target?: string;
  readonly link?: string;
  readonly content?: string;
  readonly contentBytes?: Buffer;
  readonly mode?: number;
  readonly replace?: boolean;
}

export interface NapiRegistryConfigBuilder {
  auth(auth: RegistryAuth): this;
  insecure(): this;
  caCerts(pem: Buffer): this;
  caCertsPath(path: string): this;
  build(): { auth?: RegistryAuth; insecure: boolean; caCertsCount: number; caCertsPath?: string };
}

export interface NapiImageBuilder {
  oci(reference: string): this;
  /** Managed root disk of the given size, in MiB. */
  rootDisk(sizeMiB: number): this;
  /** Configure the root disk via a builder callback (tmpfs / disk-image kinds). */
  rootDisk(configure: (d: NapiRootDiskBuilder) => NapiRootDiskBuilder): this;
  /** @deprecated Use `rootDisk` instead. */
  upperSize(sizeMiB: number): this;
  disk(path: string): this;
  bind(host: string): this;
  fstype(fstype: string): this;
}

export interface NapiRootDiskBuilder {
  /** Size in MiB (managed, tmpfs and flat kinds only). */
  size(mib: number): this;
  /** RAM-backed tmpfs upper: ephemeral, counts against guest memory. */
  tmpfs(): this;
  /** Complete flat OCI rootfs mounted directly without guest OverlayFS. */
  flat(): this;
  /** User-supplied disk image attached writable as the upper. */
  disk(path: string): this;
  /** Disk image format (`"raw" | "qcow2"`); only valid after `.disk()`. */
  format(format: "raw" | "qcow2"): this;
  /** Inner filesystem type (e.g. `"ext4"`); valid after `.disk()` or `.flat()`. */
  fstype(fstype: string): this;
  /** Private flat-root clone strategy. */
  cloneStrategy(strategy: "auto" | "copy" | "reflink"): this;
}

export interface NapiJob {
  readonly id: string;
  inspect(): Promise<string>;
  wait(): Promise<string>;
  signal(signal: number): Promise<void>;
  kill(): Promise<void>;
  eof(): Promise<void>;
  logs(options: string): Promise<string>;
  logStream(options: string): Promise<NapiJobLogStream>;
  attach(readOnly: boolean, replayBytes?: number, cursor?: string): Promise<NapiJobAttachment>;
}
export interface NapiJobAttachment {
  recv(): Promise<string | null>;
  writeStdin(data: Buffer): Promise<void>;
  resize(rows: number, cols: number): Promise<void>;
  detach(): Promise<void>;
}
export interface NapiJobLogStream {
  next(): Promise<string | null>;
  close(): Promise<void>;
}

export interface NapiStorageUsage {
  readonly images: NapiStorageCategoryUsage;
  readonly snapshots: NapiStorageCategoryUsage;
  readonly sandboxes: NapiStorageCategoryUsage;
  readonly volumes: NapiStorageCategoryUsage;
  readonly branchMemory: NapiStorageCategoryUsage;
  readonly snapshotMemory: NapiStorageCategoryUsage;
  readonly notes: string[];
}

export interface NapiStorageCategoryUsage {
  readonly count: number | null | undefined;
  readonly inUse: number | null | undefined;
  readonly logicalBytes: bigint | null | undefined;
  readonly allocatedBytes: bigint | null | undefined;
  readonly reclaimableLogicalBytes: bigint | null | undefined;
  readonly items: NapiStorageItemUsage[];
  readonly notes: string[];
}

export interface NapiStorageItemUsage {
  readonly name: string;
  readonly path: string;
  readonly logicalBytes: bigint | null | undefined;
  readonly allocatedBytes: bigint | null | undefined;
  readonly inUse: boolean | null | undefined;
  readonly reclaimable: boolean | null | undefined;
  readonly reasons: string[];
}

export interface NapiMemoryCacheEntry {
  readonly path: string;
  readonly kind: "branch_memory" | "snapshot_memory";
  readonly logicalBytes: bigint | null | undefined;
  readonly allocatedBytes: bigint | null | undefined;
  readonly state: "reclaimable" | "in_use" | "pending_handoff" | "too_young" |
    "missing_handoff_lock" | "changed" | "removed" | "error";
  readonly error: string | null | undefined;
}

export interface NapiMemoryCacheReport {
  readonly dryRun: boolean;
  readonly entries: NapiMemoryCacheEntry[];
  readonly filesRemoved: number;
  readonly logicalBytesRemoved: bigint;
  readonly physicalBytesReclaimed: bigint | null | undefined;
  readonly truncated: boolean;
}


export interface NapiSnapshotCaptureOptions {
  name?: string;
  destDir?: string;
  full?: boolean;
  recordIntegrity?: boolean;
  guestFlush?: "auto" | "required" | "skip";
  labels?: Record<string, string>;
}

export interface NapiSnapshotGroupStatic {
  open?(path: string): Promise<NapiSnapshotGroup>;
  load(group: string, archives: string[], opts?: NapiLoadOpts): Promise<NapiSnapshotImportResult>;
  get(name: string): Promise<NapiSnapshotGroup>;
  list(): Promise<NapiSnapshotGroup[]>;
}

export interface NapiSnapshotGroup {
  context(): NapiContext;
  inspectJson?(): Promise<string>;
  removeGroup?(): Promise<string>;
  verifyJson(): Promise<string>;
  spawnSandboxWithBuilder(builder: NapiRestoreBuilder): Promise<NapiSandbox>;
  spawnSandboxWithProgressBuilder(builder: NapiRestoreBuilder): Promise<NapiPullProgressCreate>;
  readonly name: string;
  head(): Promise<NapiSnapshot | null | undefined>;
  checkpoints(): Promise<NapiSnapshot[]>;
  getCheckpoint(member: string): Promise<NapiSnapshot>;
  setHead(member: string): Promise<NapiHeadUpdate>;
  clearHead(): Promise<NapiHeadUpdate>;
  checkpoint(options?: NapiSnapshotCaptureOptions): Promise<NapiCheckpointCaptureResult>;
  spawnSandbox(): Promise<NapiSandbox>;
}

export interface NapiSnapshotCreateResult {
  snapshot: NapiSnapshotGroup;
  checkpoint: NapiSnapshot;
  headUpdate: NapiHeadUpdate;
}

export interface NapiCheckpointCaptureResult {
  checkpoint: NapiSnapshot;
  headUpdate: NapiHeadUpdate;
}

export interface NapiSnapshotImportResult {
  operationId: string;
  snapshot: NapiSnapshotGroup;
  checkpoints: NapiSnapshot[];
  added: string[];
  reused: string[];
  headUpdate: NapiHeadUpdate;
  warnings: string[];
}

export interface NapiContext {
  readonly infoJson: string;
  deriveRemote(optionsJson: string): NapiContext;
  sandboxRestore(snapshot: string, kind?: "auto" | "id" | "path"): NapiRestoreBuilder;
  readonly kind: "local" | "remote";
  sandboxBuilder(name: string): NapiSandboxBuilder;
  sandboxGet(name: string): Promise<NapiSandbox>;
  sandboxGetRunning(name: string): Promise<NapiSandbox>;
  sandboxStart(name: string, detached: boolean): Promise<NapiSandbox>;
  sandboxList(options?: NapiSandboxListOptions): Promise<NapiSandboxPage>;
  sandboxRemove(name: string): Promise<void>;
  volumeBuilder(name: string): NapiVolumeBuilder;
  volumeGet(name: string): Promise<NapiVolume>;
  volumeGetDefault(): Promise<NapiVolume>;
  volumeList(): Promise<NapiVolume[]>;
  volumeRemove(name: string): Promise<void>;
  snapshotBuilder(name: string): NapiSnapshotBuilder;
  snapshotGet(reference: string): Promise<NapiSnapshot>;
  snapshotGroupHead(group: string): Promise<string | null>;
  snapshotSetGroupHead(group: string, id: string): Promise<NapiHeadUpdate>;
  snapshotList(): Promise<NapiSnapshot[]>;
  snapshotGroupOpen(path: string): Promise<NapiSnapshotGroup>;
  snapshotGroupLoad(group: string, archives: string[], opts?: NapiLoadOpts): Promise<NapiSnapshotImportResult>;
  snapshotGroupGet(name: string): Promise<NapiSnapshotGroup>;
  snapshotGroupList(): Promise<NapiSnapshotGroup[]>;
  snapshotRemove(reference: string, force: boolean): Promise<void>;
}
