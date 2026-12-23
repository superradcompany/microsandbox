// Unified `Sandbox` & `SandboxBuilder` for `@microsandbox/wasm` matching
// the full `microsandbox` (`sdk/node-ts`) API surface across browsers, mobile
// WebViews (iOS WKWebView / Android WebView), and Node — strictly zero `node:*` imports.

import { decode, encode } from "cbor-x";
import { AgentClient, VsockTransport, typedMessage, type ReadyPayload } from "@microsandbox/agent-client";
import { encodeFrame, readRawFrame, type ByteTransport } from "@microsandbox/protocol-client";
import {
  decodeSnapshot,
  isDiskSpec,
  isNetSpec,
  wispBackend,
  type BlockDevice,
  type BootProgress,
  type CreateKernelOptions,
  type DiskSpec,
  type KernelHandle,
  type KernelSnapshot,
  type NetBackend,
  type NetDevice,
  type NetSpec,
  type VsockConnection,
  type WorkerOption,
} from "unkernel";

import { startKernelMachine, type Vm } from "@superradcompany/wakrun";
import { isAsyncifyJspiActive } from "./asyncify-jspi.js";
import { base64ToBytes } from "./base64.js";
import { Microsandbox, runtime as defaultRuntime, type MicrosandboxConfig } from "./config.js";
import { SandboxDisplay, type DisplaySize, type DisplayMode, type InputState } from "./display.js";
import {
  ImageBuilder,
  InitOptionsBuilder,
  MountBuilder,
  NetworkBuilder,
  OutboundProxyBuilder,
  PatchBuilder,
  RegistryConfigBuilder,
  RootDiskBuilder,
  SecretBuilder,
  type BuiltImageConfig,
  type BuiltInitConfig,
  type BuiltNetworkPolicy,
  type BuiltPatch,
  type BuiltRegistryConfig,
  type BuiltRootDiskConfig,
  type HttpConnectProxyBuilder,
  type LogLevel,
  type NetworkConfig,
  type PullPolicy,
  type SandboxConfig,
  type SandboxRuntimeName,
  type SecurityProfile,
  type Socks4ProxyBuilder,
  type Socks5ProxyBuilder,
  type VolumeMount,
} from "./builders.js";
import {
  BootStartError,
  InvalidConfigError,
  JobError,
  NoDefaultCommandError,
  PatchFailedError,
  SandboxAlreadyExistsError,
  SandboxNotFoundError,
  SandboxNotRunningError,
  SnapshotNotFoundError,
  UnsupportedError,
} from "./errors.js";
import {
  ExecHandle,
  ExecOptionsBuilder,
  ExecOutput,
  startExecStream,
} from "./exec.js";
import { SandboxFsOps } from "./fs.js";
import { hasLocalFileReader, isBrowserRuntime, resolveAgentdBytes, resolveImageDisk } from "./images.js";
import {
  buildSandboxConfigRust,
  createWasmNetworkSession,
  isRustCoreReady,
  type WasmNetworkSessionHandle,
} from "./wasm-core.js";
import { wrapNetBackendWithWasmNetwork } from "./wasm-net.js";
import { buildAgentdInitrd } from "./initrd.js";
import { MemoryShare } from "./p9-server.js";
import {
  MSG_CORE_BOOTSTRAP,
  MSG_CORE_ERROR,
  MSG_CORE_FS_REQUEST,
  MSG_CORE_INIT_ACK,
  MSG_CORE_INIT_RESOLVED,
  MSG_CORE_READY,
  MSG_CORE_SHUTDOWN,
} from "./protocol-constants.js";
import {
  Job,
  JobListBuilder,
  LogStream,
  MetricsStream,
  RestoreBuilder,
  Snapshot,
  Volume,
  redactSandboxConfig,
  type JobPage,
  type LogEntry,
  type LogReadOptions,
  type LogStreamOptions,
  type RedactedSandboxConfig,
  type RestoreOverrides,
  type SandboxMetrics,
  captureSnapshot,
  type SnapshotCaptureOptions,
  type SnapshotCreateResult,
} from "./resources.js";
import type {
  AgentdSource,
  AssetDownloadProgress,
  ExecRlimit,
  ImageCacheMode,
  ImageCacheStore,
  NativeNetworkBootstrap,
  SandboxMount,
  SandboxOptions,
  ShareBackend,
  SnapshotStore,
} from "./types.js";

const CONTROL_PORT = 5000;
const P9_PORT = 564;
const RUNTIME_FS_TAG = "msb_runtime";
const BOOTSTRAP_PROTOCOL_VERSION = 12;

export type CommandArgs = readonly string[];
export type SandboxStatus = "running" | "stopped" | "suspended";

export interface SandboxInfo {
  readonly id: string;
  readonly name: string;
  readonly status: SandboxStatus;
  readonly runtime: "wasm";
  readonly inWorker: boolean;
  readonly cpus: number;
  readonly memoryMib: number;
  readonly hostname: string;
  readonly labels: Readonly<Record<string, string>>;
  readonly createdAt: Date;
}

export interface SandboxPingResult {
  readonly name: string;
  readonly latencyMs: number;
}

export interface SandboxTouchResult {
  readonly name: string;
  readonly activitySeq: number;
}

export interface ModifyOptions {
  cpus?: number;
  memory?: number;
}

export interface SandboxModificationPlan {
  readonly cpus?: number;
  readonly memoryMib?: number;
}

export interface SandboxPage {
  readonly items: readonly SandboxInfo[];
  readonly nextCursor: string | null;
}

const textDecoder = new TextDecoder();
const textEncoder = new TextEncoder();

export interface RegistryRecord {
  readonly id: string;
  readonly name: string;
  readonly options: SandboxOptions;
  readonly config: SandboxConfig;
  readonly createdAt: Date;
  sandbox: Sandbox | null;
  status: SandboxStatus;
}

async function reserveSandbox(name: string, create: () => Promise<Sandbox>): Promise<Sandbox> {
  if (defaultRuntime.creating.has(name)) throw new SandboxAlreadyExistsError(name);
  defaultRuntime.creating.add(name);
  try {
    return await create();
  } finally {
    defaultRuntime.creating.delete(name);
  }
}

function encodeControlFrame(type: string, payload: unknown, id = 0, flags = 0): Uint8Array {
  const body = Uint8Array.from(
    encode({
      v: BOOTSTRAP_PROTOCOL_VERSION,
      t: type,
      p: Uint8Array.from(encode(payload)),
    }),
  );
  return encodeFrame({ id, flags, body });
}

class PrefixedByteTransport implements ByteTransport {
  private offset = 0;

  constructor(
    private readonly prefix: Uint8Array,
    private readonly inner: ByteTransport,
  ) {}

  async read(maxBytes: number): Promise<Uint8Array | null> {
    if (this.offset < this.prefix.length) {
      const end = Math.min(this.prefix.length, this.offset + maxBytes);
      const slice = this.prefix.subarray(this.offset, end);
      this.offset = end;
      return slice;
    }
    return this.inner.read(maxBytes);
  }

  write(bytes: Uint8Array): Promise<void> {
    return this.inner.write(bytes);
  }

  close(): Promise<void> {
    return this.inner.close();
  }
}

let registeredDefaultNetFactory: (() => NetBackend) | null = null;

/**
 * Internal hook registered by `@microsandbox/wasm/node` so Node sandboxes
 * with `NetworkPolicy` can wrap a direct host TCP/DNS `NetBackend` without
 * importing `node:*` in universal browser modules.
 *
 * @internal
 */
export function registerDefaultNetBackendFactory(factory: () => NetBackend): void {
  registeredDefaultNetFactory = factory;
}

function needsWasmNetworkEngine(network: NetworkConfig): boolean {
  return Boolean(
    network.policy ||
      network.proxy ||
      network.secrets.length > 0 ||
      network.tls?.enabled ||
      network.http?.denyResponse ||
      network.dns ||
      network.rateLimiter ||
      network.maxTcpConnections !== undefined ||
      network.maxUdpConnections !== undefined ||
      network.strict,
  );
}

function readAmbientEnv(): Record<string, string> | undefined {
  const proc = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
  if (!proc?.env) return undefined;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(proc.env)) {
    if (typeof v === "string") out[k] = v;
  }
  return out;
}

function createDropAllNetBackend(): NetBackend {
  return {
    async lookup() {
      return [];
    },
    connect(addr, events) {
      queueMicrotask(() => {
        events.onClose(new Error(`network disabled (${addr.host}:${addr.port})`));
      });
      return {
        buffered: 0,
        write() {},
        end() {},
        pause() {},
        resume() {},
        destroy() {},
      };
    },
    udp(addr, events) {
      queueMicrotask(() => {
        events.onClose(
          Object.assign(new Error(`network disabled (${addr.host}:${addr.port})`), {
            code: "ECONNREFUSED",
          }),
        );
      });
      return { send() {}, close() {} };
    },
  };
}

async function seedTlsCertsIntoShare(
  share: ShareBackend,
  caCertPem?: string | null,
  hostCasCertPem?: string | null,
): Promise<void> {
  if (!caCertPem && !hostCasCertPem) return;
  try {
    await share.mkdir(["tls"], 0o755);
  } catch {
    // directory may already exist
  }
  const writePem = async (filename: string, pem: string) => {
    const fh = await share.open(["tls", filename], {
      read: false,
      write: true,
      create: true,
      truncate: true,
      append: false,
      mode: 0o644,
    });
    try {
      const bytes = textEncoder.encode(pem);
      if (bytes.length > 0) await fh.write(0, bytes);
    } finally {
      await fh.close();
    }
  };
  if (caCertPem) await writePem("ca.pem", caCertPem);
  if (hostCasCertPem) await writePem("host-cas.pem", hostCasCertPem);
}

function isNetDevice(net: NetDevice | NetBackend | NetSpec): net is NetDevice {
  return (
    typeof net === "object" &&
    net !== null &&
    !isNetSpec(net) &&
    typeof (net as NetDevice).send === "function"
  );
}

async function seedScriptsIntoShare(
  share: ShareBackend,
  scripts: Readonly<Record<string, string>>,
): Promise<void> {
  const entries = Object.entries(scripts);
  if (entries.length === 0) return;
  try {
    await share.mkdir(["scripts"], 0o755);
  } catch {
    // directory may already exist
  }
  for (const [name, content] of entries) {
    if (!name || name.includes("/") || name === "." || name === "..") {
      throw new InvalidConfigError(`invalid script name: "${name}"`);
    }
    const fh = await share.open(["scripts", name], {
      read: false,
      write: true,
      create: true,
      truncate: true,
      append: false,
      mode: 0o755,
    });
    try {
      const bytes = textEncoder.encode(content);
      if (bytes.length > 0) await fh.write(0, bytes);
    } finally {
      await fh.close();
    }
    await share.setattr?.(["scripts", name], { mode: 0o755 }).catch(() => {});
  }
}

async function applyGuestPatches(
  client: AgentClient,
  fsOps: SandboxFsOps,
  patches: readonly BuiltPatch[],
): Promise<void> {
  for (const patch of patches) {
    try {
      if (patch.kind === "mkdir" && patch.path) {
        await client.request(
          typedMessage(MSG_CORE_FS_REQUEST, {
            op: { Mkdir: { path: patch.path, mode: patch.mode ?? null, user: null } },
          }),
        );
      } else if (patch.kind === "text" && patch.path && patch.content !== undefined) {
        await fsOps.write(patch.path, patch.content);
        if (patch.mode !== undefined) {
          await client.request(
            typedMessage(MSG_CORE_FS_REQUEST, {
              op: { SetStat: { path: patch.path, follow_symlink: true, attrs: { mode: patch.mode } } },
            }),
          );
        }
      } else if (patch.kind === "file" && patch.path) {
        const bytes = patch.contentBytes ?? (patch.contentBase64 ? base64ToBytes(patch.contentBase64) : new Uint8Array(0));
        await fsOps.write(patch.path, bytes);
        if (patch.mode !== undefined) {
          await client.request(
            typedMessage(MSG_CORE_FS_REQUEST, {
              op: { SetStat: { path: patch.path, follow_symlink: true, attrs: { mode: patch.mode } } },
            }),
          );
        }
      } else if (patch.kind === "append" && patch.path && patch.content !== undefined) {
        const existing = (await fsOps.exists(patch.path)) ? await fsOps.readToString(patch.path) : "";
        await fsOps.write(patch.path, existing + patch.content);
      } else if (patch.kind === "remove" && patch.path) {
        if (await fsOps.exists(patch.path)) {
          const st = await fsOps.stat(patch.path);
          if (st.kind === "directory") await fsOps.removeDir(patch.path);
          else await fsOps.remove(patch.path);
        }
      } else if (patch.kind === "symlink" && patch.target && patch.link) {
        if (patch.replace && (await fsOps.exists(patch.link))) {
          await fsOps.remove(patch.link);
        }
        const resp = (
          await client.request(
            typedMessage(MSG_CORE_FS_REQUEST, {
              op: { Symlink: { target: patch.target, link_path: patch.link, user: null } },
            }),
          )
        ).decodePayload<{ ok: boolean; error?: string }>();
        if (!resp.ok) throw new Error(resp.error ?? "symlink failed");
      } else if (patch.kind === "copyFile" && patch.src && patch.dst) {
        await fsOps.copy(patch.src, patch.dst);
      } else if (patch.kind === "copyDir" && patch.src && patch.dst) {
        await fsOps.copy(patch.src, patch.dst);
      }
    } catch (err) {
      throw new PatchFailedError(
        `patch ${patch.kind}(${patch.path ?? patch.dst ?? patch.link ?? ""}) failed: ${
          err instanceof Error ? err.message : String(err)
        }`,
        { cause: err },
      );
    }
  }
}

/**
 * Fluent builder for a `Sandbox`, matching the full `microsandbox` (`sdk/node-ts`)
 * `SandboxBuilder` surface plus additive browser/mobile/wasm setters.
 */
export class SandboxBuilder {
  private readonly opts: SandboxOptions;
  private readonly envMap = new Map<string, string>();
  private readonly labelMap = new Map<string, string>();
  private readonly rlimitList: ExecRlimit[] = [];
  private readonly scriptMap = new Map<string, string>();
  private readonly patchList: BuiltPatch[] = [];
  private readonly volumeList: VolumeMount[] = [];
  private readonly mountList: SandboxMount[] = [];
  private _imageConfig?: BuiltImageConfig;
  private _rootDiskConfig?: BuiltRootDiskConfig;
  private _initConfig?: BuiltInitConfig;
  private readonly _networkSteps: Array<(b: NetworkBuilder) => NetworkBuilder> = [];
  private _registryConfig?: BuiltRegistryConfig;
  private _runtime: SandboxRuntimeName = "wasm";
  private _security: SecurityProfile = "default";
  private _logLevel?: LogLevel;
  private _quietLogs = false;
  private _ephemeral = false;
  private _metricsSampleIntervalMs?: number | null;
  private _pullPolicy?: PullPolicy;
  private _replace = false;
  private _replaceTimeoutMs?: number;
  private _maxDurationSeconds?: number;
  private _idleTimeoutSeconds?: number;
  private _entrypoint?: string[];
  private _cmd?: string[];

  constructor(name = "sandbox") {
    this.opts = { name };
  }

  // -- Standard SandboxBuilder setters (matching `microsandbox`) ----------

  image(ref: string | URL): this {
    this.opts.image = ref;
    return this;
  }

  imageWith(configure: (b: ImageBuilder) => ImageBuilder): this {
    const builder = configure(new ImageBuilder());
    this._imageConfig = builder.build();
    const runtimeOpts = builder.getRuntimeOptions();
    if (this._imageConfig.reference) this.opts.image = this._imageConfig.reference;
    if (runtimeOpts.baseUrl !== undefined) this.opts.imageBaseUrl = runtimeOpts.baseUrl;
    if (runtimeOpts.cache !== undefined) this.opts.imageCache = runtimeOpts.cache;
    if (runtimeOpts.cacheStore !== undefined) this.opts.imageCacheStore = runtimeOpts.cacheStore;
    if (runtimeOpts.sha256 !== undefined) this.opts.imageSha256 = runtimeOpts.sha256;
    if (runtimeOpts.rootDisk !== undefined) this.opts.rootDisk = runtimeOpts.rootDisk;
    if (runtimeOpts.upperDisk !== undefined) this.opts.upperDisk = runtimeOpts.upperDisk;
    if (this._imageConfig.rootDisk) {
      this._rootDiskConfig = this._imageConfig.rootDisk;
      if (this._imageConfig.rootDisk.sizeMib !== undefined) {
        this.opts.upperTmpfsSizeMiB = this._imageConfig.rootDisk.sizeMib;
      }
    }
    return this;
  }

  rootDisk(sizeOrConfigure: number | ((d: RootDiskBuilder) => RootDiskBuilder)): this {
    if (typeof sizeOrConfigure === "number") {
      this._rootDiskConfig = new RootDiskBuilder().tmpfs().size(sizeOrConfigure).build();
      this.opts.upperTmpfsSizeMiB = sizeOrConfigure;
    } else {
      this._rootDiskConfig = sizeOrConfigure(new RootDiskBuilder()).build();
      if (this._rootDiskConfig.sizeMib !== undefined) {
        this.opts.upperTmpfsSizeMiB = this._rootDiskConfig.sizeMib;
      }
    }
    return this;
  }

  cpus(n: number): this { this.opts.cpus = n; return this; }
  maxCpus(n: number): this { this.opts.maxCpus = n; return this; }
  memory(mib: number): this { this.opts.memoryMiB = mib; return this; }
  maxMemory(mib: number): this { this.opts.maxMemoryMiB = mib; return this; }

  runtime(runtime: "wasm" | "auto" | "vm"): this {
    if (runtime === "vm") {
      throw new UnsupportedError('runtime("vm") is unavailable in @microsandbox/wasm');
    }
    this._runtime = runtime;
    return this;
  }

  hostname(name: string): this { this.opts.hostname = name; return this; }
  workdir(path: string): this { this.opts.workdir = path; return this; }
  shell(shell: string): this { this.opts.shell = shell; return this; }
  user(user: string): this { this.opts.user = user; return this; }

  env(key: string, value: string): this { this.envMap.set(key, value); return this; }
  envs(vars: Record<string, string>): this {
    for (const [k, v] of Object.entries(vars)) this.envMap.set(k, v);
    return this;
  }

  label(key: string, value: string): this { this.labelMap.set(key, value); return this; }
  labels(labels: Record<string, string>): this {
    for (const [k, v] of Object.entries(labels)) this.labelMap.set(k, v);
    return this;
  }

  rlimit(resource: string, limit: number): this {
    this.rlimitList.push({ resource: resource.toLowerCase(), soft: limit, hard: limit });
    return this;
  }

  rlimitRange(resource: string, soft: number, hard: number): this {
    this.rlimitList.push({ resource: resource.toLowerCase(), soft, hard });
    return this;
  }

  entrypoint(cmd: readonly string[]): this { this._entrypoint = [...cmd]; return this; }
  cmd(cmd: readonly string[]): this { this._cmd = [...cmd]; return this; }

  init(cmd: string, args: readonly string[] = []): this {
    this._initConfig = { cmd, args: [...args], env: {} };
    return this;
  }

  initWith(cmd: string, configure: (b: InitOptionsBuilder) => InitOptionsBuilder): this {
    this._initConfig = configure(new InitOptionsBuilder()).build(cmd);
    return this;
  }

  script(name: string, content: string): this {
    this.scriptMap.set(name, content);
    return this;
  }

  scripts(scripts: Record<string, string>): this {
    for (const [k, v] of Object.entries(scripts)) this.scriptMap.set(k, v);
    return this;
  }

  patch(configure: (b: PatchBuilder) => PatchBuilder): this {
    this.patchList.push(...configure(new PatchBuilder()).build());
    return this;
  }

  volume(guest: string, configure: (b: MountBuilder) => MountBuilder): this {
    const builder = configure(new MountBuilder(guest));
    const runtimeMount = builder.getRuntimeMount(`sh${this.mountList.length}`);
    if (runtimeMount) {
      this.mountList.push(runtimeMount);
    } else {
      this.volumeList.push(builder.build());
    }
    return this;
  }

  disableNetwork(): this {
    this._networkSteps.push((b) => b.enabled(false));
    return this;
  }

  interceptTls(): this {
    this._networkSteps.push((b) => b.tls((t) => t));
    return this;
  }

  network(configure: (b: NetworkBuilder) => NetworkBuilder): this {
    this._networkSteps.push(configure);
    return this;
  }

  proxy(
    configure: (b: OutboundProxyBuilder) => HttpConnectProxyBuilder | Socks4ProxyBuilder | Socks5ProxyBuilder,
  ): this {
    this._networkSteps.push((b) => b.proxy(configure));
    return this;
  }

  port(host: number, guest: number): this {
    this._networkSteps.push((b) => b.port(host, guest));
    return this;
  }
  portBind(bind: string, host: number, guest: number): this {
    this._networkSteps.push((b) => b.portBind(bind, host, guest));
    return this;
  }
  portUdp(host: number, guest: number): this {
    this._networkSteps.push((b) => b.portUdp(host, guest));
    return this;
  }
  portUdpBind(bind: string, host: number, guest: number): this {
    this._networkSteps.push((b) => b.portUdpBind(bind, host, guest));
    return this;
  }

  secret(configure: (b: SecretBuilder) => SecretBuilder): this {
    this._networkSteps.push((b) => b.secret(configure));
    return this;
  }

  secretEnv(envVar: string, value: string, allowedHost: string): this {
    this._networkSteps.push((b) => b.secretEnvSimple(envVar, value, allowedHost));
    return this;
  }

  registry(configure: (b: RegistryConfigBuilder) => RegistryConfigBuilder): this {
    this._registryConfig = configure(new RegistryConfigBuilder()).build();
    return this;
  }

  pullPolicy(policy: PullPolicy): this { this._pullPolicy = policy; return this; }
  security(profile: SecurityProfile): this { this._security = profile; return this; }
  logLevel(level: LogLevel): this { this._logLevel = level; return this; }
  quietLogs(): this { this._quietLogs = true; return this; }
  ephemeral(enabled: boolean): this { this._ephemeral = enabled; return this; }
  metricsSampleIntervalMs(ms: number): this { this._metricsSampleIntervalMs = ms; return this; }
  disableMetricsSample(): this { this._metricsSampleIntervalMs = null; return this; }
  replace(): this { this._replace = true; return this; }
  replaceWithTimeout(timeoutMs: number): this {
    this._replace = true;
    this._replaceTimeoutMs = timeoutMs;
    return this;
  }
  maxDurationSeconds(secs: number): this { this._maxDurationSeconds = secs; return this; }
  idleTimeoutSeconds(secs: number): this { this._idleTimeoutSeconds = secs; return this; }

  // -- Additive wasm / browser / mobile setters ---------------------------

  agentd(source: AgentdSource): this { this.opts.agentd = source; return this; }
  kernel(kernel: CreateKernelOptions["kernel"]): this { this.opts.kernel = kernel; return this; }

  /** Enable a framebuffer, keyboard, mouse and absolute pointer. Defaults to 640 × 480. */
  display(size: DisplaySize | boolean = true): this {
    if (typeof size === "object") {
      const { width, height, dpi } = size;
      if (![width, height].every(n => Number.isSafeInteger(n) && n > 0) ||
          (dpi !== undefined && (!Number.isFinite(dpi) || dpi <= 0))) {
        throw new InvalidConfigError("Display dimensions must be positive integers and DPI must be positive");
      }
    }
    this.opts.display = size;
    return this;
  }

  /** Observe framebuffer open, mode changes and close (null). */
  onDisplay(cb: (mode: DisplayMode | null) => void): this {
    this.opts.onDisplay = cb;
    return this;
  }

  /** Observe which input devices the guest has opened. */
  onInput(cb: (state: InputState) => void): this {
    this.opts.onInput = cb;
    return this;
  }

  memory64(enabled: boolean): this { this.opts.memory64 = enabled; return this; }
  disableAslr(enabled: boolean): this { this.opts.disableAslr = enabled; return this; }
  worker(enabled: boolean, opts?: { shared?: boolean; compileInWorker?: boolean }): this {
    this.opts.worker = enabled;
    if (opts?.shared !== undefined) this.opts.shared = opts.shared;
    if (opts?.compileInWorker !== undefined) this.opts.compileInWorker = opts.compileInWorker;
    return this;
  }
  runtimeShare(share: ShareBackend): this { this.opts.runtimeShare = share; return this; }
  hostShareResolver(resolver: (hostPath: string, readonly: boolean) => ShareBackend): this {
    this.opts.hostShareResolver = resolver;
    return this;
  }
  snapshotStore(store: SnapshotStore): this { this.opts.snapshotStore = store; return this; }
  onConsole(cb: (chunk: Uint8Array) => void): this { this.opts.onConsole = cb; return this; }
  onProgress(cb: (progress: BootProgress) => void): this { this.opts.onProgress = cb; return this; }
  onAssetProgress(cb: (progress: AssetDownloadProgress) => void): this {
    this.opts.onAssetProgress = cb;
    return this;
  }
  signal(signal: AbortSignal): this { this.opts.signal = signal; return this; }
  fetchImpl(fn: typeof fetch): this { this.opts.fetchImpl = fn; return this; }
  createKernelImpl(fn: (opts: CreateKernelOptions & WorkerOption) => Promise<KernelHandle>): this {
    this.opts.createKernelImpl = fn;
    return this;
  }
  restore(snapshot: KernelSnapshot): this { this.opts.restore = snapshot; return this; }

  private resolveNetworkBuilder(globalCfg: Readonly<MicrosandboxConfig>): NetworkBuilder {
    let builder = new NetworkBuilder();
    if (globalCfg.network) {
      builder = globalCfg.network(builder);
    }
    for (const step of this._networkSteps) {
      builder = step(builder);
    }
    return builder;
  }

  /**
   * Build the immutable, wire-serializable `SandboxConfig` without starting the VM.
   *
   * When the compiled `sdk/wasm` Rust core is initialized (or auto-loadable in Node),
   * validates every field, name, hostname, and `NetworkPolicy` rule through `sdk/rust`.
   */
  async build(): Promise<SandboxConfig> {
    const cfg = this.buildSync();
    if (isRustCoreReady() || hasLocalFileReader()) {
      await buildSandboxConfigRust(cfg);
    }
    return cfg;
  }

  /** @internal */
  buildSync(globalCfg: Readonly<MicrosandboxConfig> = Microsandbox.config()): SandboxConfig {
    const name = this.opts.name ?? "sandbox";
    const netCfg: NetworkConfig = this.resolveNetworkBuilder(globalCfg).build();
    const envObj: Record<string, string> = {};
    for (const [k, v] of this.envMap) envObj[k] = v;
    for (const sec of netCfg.secrets) {
      if (sec.envVar && !(sec.envVar in envObj)) {
        envObj[sec.envVar] = sec.placeholder;
      }
    }
    return {
      name,
      ...(this.opts.image !== undefined
        ? { image: typeof this.opts.image === "string" ? this.opts.image : this.opts.image.href }
        : {}),
      ...(this._imageConfig ? { imageConfig: this._imageConfig } : {}),
      ...(this._rootDiskConfig ? { rootDisk: this._rootDiskConfig } : {}),
      runtime: this._runtime,
      cpus: this.opts.cpus ?? 1,
      ...(this.opts.maxCpus !== undefined ? { maxCpus: this.opts.maxCpus } : {}),
      memoryMib: this.opts.memoryMiB ?? 256,
      ...(this.opts.maxMemoryMiB !== undefined ? { maxMemoryMib: this.opts.maxMemoryMiB } : {}),
      ...(this.opts.memory64 !== undefined
        ? { memory64: this.opts.memory64 }
        : globalCfg.memory64 !== undefined
          ? { memory64: globalCfg.memory64 }
          : {}),
      hostname: this.opts.hostname ?? name,
      ...(this.opts.workdir !== undefined ? { workdir: this.opts.workdir } : {}),
      shell: this.opts.shell ?? "/bin/sh",
      ...(this.opts.user !== undefined ? { user: this.opts.user } : {}),
      env: envObj,
      labels: Object.fromEntries(this.labelMap),
      rlimits: [...this.rlimitList],
      ...(this._entrypoint ? { entrypoint: [...this._entrypoint] } : {}),
      ...(this._cmd ? { cmd: [...this._cmd] } : {}),
      ...(this._initConfig ? { init: this._initConfig } : {}),
      scripts: Object.fromEntries(this.scriptMap),
      patches: [...this.patchList],
      volumes: [...this.volumeList],
      network: netCfg,
      ...(this._registryConfig ? { registry: this._registryConfig } : {}),
      ...(this._pullPolicy ? { pullPolicy: this._pullPolicy } : {}),
      security: this._security,
      ...(this._logLevel ? { logLevel: this._logLevel } : {}),
      quietLogs: this._quietLogs,
      ephemeral: this._ephemeral,
      ...(this._metricsSampleIntervalMs !== undefined
        ? { metricsSampleIntervalMs: this._metricsSampleIntervalMs }
        : {}),
      replace: this._replace,
      ...(this._replaceTimeoutMs !== undefined ? { replaceTimeoutMs: this._replaceTimeoutMs } : {}),
      ...(this._maxDurationSeconds !== undefined
        ? { maxDurationSeconds: this._maxDurationSeconds }
        : {}),
      ...(this._idleTimeoutSeconds !== undefined
        ? { idleTimeoutSeconds: this._idleTimeoutSeconds }
        : {}),
    };
  }

  private finalizeOptions(): { options: SandboxOptions; config: SandboxConfig } {
    const globalCfg = Microsandbox.config();
    const netBuilder = this.resolveNetworkBuilder(globalCfg);
    const config = this.buildSync(globalCfg);
    const transport = netBuilder.getTransport();
    const options: SandboxOptions = {
      ...this.opts,
      name: config.name,
      hostname: config.hostname,
      cpus: config.cpus,
      maxCpus: config.maxCpus,
      memoryMiB: config.memoryMib,
      maxMemoryMiB: config.maxMemoryMib,
      memory64: config.memory64,
      workdir: config.workdir,
      shell: config.shell,
      user: config.user,
      env: { ...config.env },
      mounts: this.mountList.length > 0 ? [...this.mountList] : this.opts.mounts,
      snapshotStore: this.opts.snapshotStore ?? globalCfg.snapshotStore,
      net: this.opts.net ?? (config.network.enabled ? transport : undefined),
      imageBaseUrl: this.opts.imageBaseUrl ?? globalCfg.imageBaseUrl,
      imageCache: this.opts.imageCache ?? globalCfg.imageCache,
      agentd: this.opts.agentd ?? globalCfg.agentd,
      worker: this.opts.worker ?? globalCfg.worker,
      fetchImpl: this.opts.fetchImpl ?? globalCfg.fetchImpl,
      hostShareResolver: this.opts.hostShareResolver ?? globalCfg.hostShareResolver,
      onAssetProgress: this.opts.onAssetProgress ?? globalCfg.onAssetProgress,
      config,
    };
    return { options, config };
  }

  /** Create and start the sandbox. */
  async create(): Promise<Sandbox> {
    const { options, config } = this.finalizeOptions();
    return Sandbox.createFromOptions(options, Boolean(this.opts.restore), config);
  }

  /** Connect to an existing sandbox with this name, or create it if absent. */
  async connectOrCreate(): Promise<Sandbox> {
    const name = this.opts.name ?? "sandbox";
    const existing = defaultRuntime.sandboxes.get(name);
    if (existing?.sandbox && existing.status === "running") {
      return existing.sandbox;
    }
    return this.create();
  }

  /**
   * Resume a previously suspended sandbox snapshot.
   *
   * Uses the store configured via `.snapshotStore(store)` (or the default
   * persistent browser store: OPFS → IndexedDB → Memory), and defaults `id`
   * to the sandbox name.
   */
  resume(id?: string): Promise<Sandbox>;
  resume(store: SnapshotStore, id?: string): Promise<Sandbox>;
  async resume(
    storeOrId?: SnapshotStore | string,
    maybeId?: string,
  ): Promise<Sandbox> {
    const { options, config } = this.finalizeOptions();
    if (isSnapshotStore(storeOrId)) {
      return Sandbox.resume(options, storeOrId, maybeId ?? config.name, config);
    }
    return Sandbox.resume(options, storeOrId ?? config.name, config);
  }
}

/**
 * Running Microsandbox (`agentd` + Wasm Linux) exposing the full `Sandbox` API
 * across browsers, mobile WebViews (iOS WKWebView / Android WebView), and Node.
 */
export class Sandbox implements AsyncDisposable {
  readonly id: string;
  readonly name: string;
  private _config: SandboxConfig;
  /** Available only for graphical sandboxes. */
  readonly display?: SandboxDisplay;
  private readonly _options: SandboxOptions;
  private readonly _createdAt: Date;
  private readonly _bootTimeMs = Date.now();
  private readonly _runtimeBootId: string;
  private readonly defaultShell: string;
  private readonly defaultCwd: string | null;
  private readonly defaultUser: string | null;
  private readonly defaultEnv: ReadonlyMap<string, string>;
  private readonly defaultRlimits: readonly ExecRlimit[];
  private readonly jobs = new Map<string, Job>();
  private readonly logBuffer: LogEntry[] = [];
  private readonly logStreams = new Set<LogStream>();
  private _status: SandboxStatus = "running";
  private _cpus: number;
  private _memoryMib: number;
  private _activitySeq = 0;
  private _durationTimer: ReturnType<typeof setTimeout> | null = null;
  private _idleTimer: ReturnType<typeof setTimeout> | null = null;
  private readonly _snapshotStore?: SnapshotStore;

  private constructor(
    id: string,
    config: SandboxConfig,
    options: SandboxOptions,
    createdAt: Date,
    readonly vm: KernelHandle,
    readonly client: AgentClient,
    readonly ready: ReadyPayload,
    readonly runtimeShare: ShareBackend,
    readonly inWorker: boolean,
    private readonly machine: Vm,
    private readonly netCloser?: { close?(): void },
    secretEnv?: ReadonlyArray<{ key: string; value: string }>,
    private readonly secretController?: NonNullable<
      Awaited<ReturnType<NonNullable<SandboxOptions["netFactory"]>>>
    >["secretController"],
  ) {
    this.id = id;
    this.name = config.name;
    if (vm.evdev) this.display = new SandboxDisplay(vm);
    this._config = config;
    this._options = options;
    this._createdAt = createdAt;
    this._runtimeBootId = `boot-${id}-${Date.now()}`;
    this.defaultShell = config.shell;
    this.defaultCwd = config.workdir ?? null;
    this.defaultUser = config.user ?? null;
    const env = new Map(Object.entries(config.env));
    if (secretEnv) {
      for (const entry of secretEnv) {
        if (!env.has(entry.key)) {
          env.set(entry.key, entry.value);
        }
      }
    }
    this.defaultEnv = env;
    this.defaultRlimits = [...config.rlimits];
    this._cpus = config.cpus;
    this._memoryMib = config.memoryMib;
    this._snapshotStore = options.snapshotStore;

    if (config.maxDurationSeconds && config.maxDurationSeconds > 0) {
      this._durationTimer = setTimeout(() => {
        void this.stop().catch(() => {});
      }, config.maxDurationSeconds * 1000);
    }
    this.resetIdleTimer();
  }

  private async resolveSnapshotStore(): Promise<SnapshotStore> {
    return this._snapshotStore ?? Snapshot.defaultStore();
  }

  private resetIdleTimer(): void {
    if (this._idleTimer !== null) {
      clearTimeout(this._idleTimer);
      this._idleTimer = null;
    }
    if (this._config.idleTimeoutSeconds && this._config.idleTimeoutSeconds > 0 && this._status === "running") {
      this._idleTimer = setTimeout(() => {
        void this.stop().catch(() => {});
      }, this._config.idleTimeoutSeconds * 1000);
    }
  }

  private clearTimers(): void {
    if (this._durationTimer !== null) {
      clearTimeout(this._durationTimer);
      this._durationTimer = null;
    }
    if (this._idleTimer !== null) {
      clearTimeout(this._idleTimer);
      this._idleTimer = null;
    }
  }

  private appendLog(source: LogEntry["source"], text: string): void {
    for (const line of text.split(/\r?\n/)) {
      if (!line) continue;
      const entry: LogEntry = { timestamp: Date.now(), source, line };
      this.logBuffer.push(entry);
      if (this.logBuffer.length > 2000) this.logBuffer.shift();
      for (const stream of this.logStreams) stream.push(entry);
    }
  }

  // -- Static lifecycle & registry (matching `microsandbox`) --------------

  static builder(name = "sandbox"): SandboxBuilder {
    return new SandboxBuilder(name);
  }

  static async get(name: string): Promise<Sandbox> {
    const rec = defaultRuntime.sandboxes.get(name);
    if (!rec || !rec.sandbox) throw new SandboxNotFoundError(name);
    return rec.sandbox;
  }

  static async getRunning(name: string): Promise<Sandbox> {
    const rec = defaultRuntime.sandboxes.get(name);
    if (!rec || !rec.sandbox) throw new SandboxNotFoundError(name);
    if (rec.status !== "running") throw new SandboxNotRunningError(name);
    return rec.sandbox;
  }

  static async list(): Promise<SandboxPage> {
    const items: SandboxInfo[] = [];
    for (const rec of defaultRuntime.sandboxes.values()) {
      if (rec.sandbox) {
        items.push(await rec.sandbox.info());
      } else {
        items.push({
          id: rec.id,
          name: rec.name,
          status: rec.status,
          runtime: "wasm",
          inWorker: false,
          cpus: rec.config.cpus,
          memoryMib: rec.config.memoryMib,
          hostname: rec.config.hostname,
          labels: rec.config.labels,
          createdAt: rec.createdAt,
        });
      }
    }
    return { items, nextCursor: null };
  }

  static async start(name: string): Promise<Sandbox> {
    const rec = defaultRuntime.sandboxes.get(name);
    if (!rec) throw new SandboxNotFoundError(name);
    if (rec.sandbox && rec.status === "running") return rec.sandbox;
    return Sandbox.createFromOptions(
      { ...rec.options, restore: undefined, config: { ...rec.config, replace: true } },
      false,
      {
        ...rec.config,
        replace: true,
      },
    );
  }

  static async remove(name: string): Promise<void> {
    const rec = defaultRuntime.sandboxes.get(name);
    if (!rec) throw new SandboxNotFoundError(name);
    if (rec.sandbox && rec.status === "running") {
      await rec.sandbox.stop();
    }
    if (defaultRuntime.sandboxes.get(name) === rec) defaultRuntime.sandboxes.delete(name);
  }

  /**
   * Create a `RestoreBuilder` from a `Snapshot` (matching `microsandbox`).
   */
  static restoreFrom(snapshot: Snapshot): RestoreBuilder<Sandbox> {
    return new RestoreBuilder<Sandbox>(snapshot, async (snap, overrides: RestoreOverrides) => {
      const restoration = defaultRuntime.restoration.get(snap.metadata);
      if (!restoration) throw new SnapshotNotFoundError(snap.id);
      const { config: baseCfg, options: sourceOptions } = restoration;
      if (overrides.diskOnly) {
        throw new UnsupportedError(
          "diskOnly() restore is not supported on the wasm runtime (snapshots require full VM state restore)",
        );
      }
      if (overrides.security !== undefined && overrides.security !== baseCfg.security) {
        throw new UnsupportedError(
          `changing security profile from "${baseCfg.security}" to "${overrides.security}" during snapshot restore is not supported on the wasm runtime`,
        );
      }
      const resolvedOverridePolicy: BuiltNetworkPolicy | undefined = overrides.networkPolicy
        ? "build" in overrides.networkPolicy && typeof overrides.networkPolicy.build === "function"
          ? overrides.networkPolicy.build()
          : (overrides.networkPolicy as unknown as BuiltNetworkPolicy)
        : undefined;
      const mergedCfg: SandboxConfig = {
        ...baseCfg,
        name: overrides.name ?? `${baseCfg.name}-restored`,
        runtime: overrides.runtime ?? baseCfg.runtime,
        hostname: overrides.hostname ?? overrides.name ?? baseCfg.hostname,
        workdir: overrides.workdir ?? baseCfg.workdir,
        shell: overrides.shell ?? baseCfg.shell,
        entrypoint: overrides.entrypoint ?? baseCfg.entrypoint,
        cmd: overrides.cmd ?? baseCfg.cmd,
        env: { ...baseCfg.env, ...overrides.env },
        labels: { ...baseCfg.labels, ...overrides.labels },
        cpus: overrides.cpus ?? baseCfg.cpus,
        memoryMib: overrides.memoryMib ?? baseCfg.memoryMib,
        maxCpus: overrides.maxCpus ?? baseCfg.maxCpus,
        maxMemoryMib: overrides.maxMemoryMib ?? baseCfg.maxMemoryMib,
        network: {
          ...baseCfg.network,
          enabled: overrides.disableNetwork ? false : baseCfg.network.enabled,
          ...(resolvedOverridePolicy ? { policy: resolvedOverridePolicy } : {}),
          ...(overrides.proxy ? { proxy: overrides.proxy } : {}),
        },
        security: overrides.security ?? baseCfg.security,
        maxDurationSeconds: overrides.maxDurationSeconds ?? baseCfg.maxDurationSeconds,
        idleTimeoutSeconds: overrides.idleTimeoutSeconds ?? baseCfg.idleTimeoutSeconds,
        replace: overrides.replace ?? false,
      };
      const baseOpts: SandboxOptions = {
        ...(sourceOptions ?? {}),
        name: mergedCfg.name,
        hostname: mergedCfg.hostname,
        cpus: mergedCfg.cpus,
        memoryMiB: mergedCfg.memoryMib,
        maxCpus: mergedCfg.maxCpus,
        maxMemoryMiB: mergedCfg.maxMemoryMib,
        image: sourceOptions?.image ?? baseCfg.image,
        config: mergedCfg,
      };
      if (overrides.disableNetwork) {
        // Unkernel requires the restored VM to keep the same PCI device topology as
        // the snapshot. If the parent snapshot had virtio-net attached, keep a
        // zero-egress drop-all backend so the guest cannot reach the host network.
        baseOpts.net = baseCfg.network.enabled ? createDropAllNetBackend() : undefined;
      }
      return Sandbox.resume(baseOpts, snap.store, snap.storeKey, mergedCfg);
    });
  }

  /**
   * Resume a previously suspended sandbox from `store` (or `options.snapshotStore`
   * / default persistent store) under `id` (defaults to sandbox name).
   */
  static resume(
    options: SandboxOptions,
    id?: string,
    explicitConfig?: SandboxConfig,
  ): Promise<Sandbox>;
  static resume(
    options: SandboxOptions,
    store: SnapshotStore,
    id?: string,
    explicitConfig?: SandboxConfig,
  ): Promise<Sandbox>;
  static async resume(
    options: SandboxOptions,
    storeOrId?: SnapshotStore | string,
    idOrConfig?: string | SandboxConfig,
    maybeConfig?: SandboxConfig,
  ): Promise<Sandbox> {
    const config = typeof idOrConfig === "object" ? idOrConfig : maybeConfig ?? options.config;
    const name = config?.name ?? options.name ?? options.hostname ?? "sandbox";
    return reserveSandbox(name, async () => {
      const existingRec = defaultRuntime.sandboxes.get(name);
      if (existingRec && existingRec.sandbox && existingRec.status === "running" && !config?.replace) {
        throw new SandboxAlreadyExistsError(name);
      }
      const store = isSnapshotStore(storeOrId)
        ? storeOrId
        : options.snapshotStore ?? (await Snapshot.defaultStore());
      const id = typeof storeOrId === "string"
        ? storeOrId
        : typeof idOrConfig === "string" ? idOrConfig : name;
      const snapshot = await Sandbox.loadSnapshot(store, id);
      if (!snapshot) throw new SnapshotNotFoundError(id);
      return Sandbox.createReserved({ ...options, snapshotStore: store, restore: snapshot }, true, config);
    });
  }

  /** Load a previously suspended snapshot from `store`. */
  static async loadSnapshot(store: SnapshotStore, id: string) {
    const encoded = await store.load(id);
    if (!encoded) return null;
    try {
      return decodeSnapshot(encoded);
    } catch (err) {
      if (err instanceof Error && err.constructor === Error && err.message === "not an unkernel snapshot") {
        throw new Error("not a wasm snapshot");
      }
      throw err;
    }
  }

  /** @internal */
  static async createFromOptions(
    rawOptions: SandboxOptions,
    isRestore: boolean,
    explicitConfig?: SandboxConfig,
  ): Promise<Sandbox> {
    const name = explicitConfig?.name ?? rawOptions.config?.name ?? rawOptions.name ?? rawOptions.hostname ?? "sandbox";
    return reserveSandbox(name, () => Sandbox.createReserved(rawOptions, isRestore, explicitConfig));
  }

  private static async createReserved(
    rawOptions: SandboxOptions,
    isRestore: boolean,
    explicitConfig?: SandboxConfig,
  ): Promise<Sandbox> {
    const globalCfg = Microsandbox.config();
    const globalNetBuilder = globalCfg.network ? globalCfg.network(new NetworkBuilder()) : undefined;
    const globalNetCfg = globalNetBuilder?.build();
    const networkEnabled =
      explicitConfig?.network.enabled ??
      rawOptions.config?.network.enabled ??
      globalNetCfg?.enabled ??
      true;
    const options: SandboxOptions = {
      ...rawOptions,
      snapshotStore: rawOptions.snapshotStore ?? globalCfg.snapshotStore,
      net: rawOptions.net ?? (networkEnabled ? globalNetBuilder?.getTransport() : undefined),
      imageBaseUrl: rawOptions.imageBaseUrl ?? globalCfg.imageBaseUrl,
      imageCache: rawOptions.imageCache ?? globalCfg.imageCache,
      agentd: rawOptions.agentd ?? globalCfg.agentd,
      worker: rawOptions.worker ?? globalCfg.worker,
      memory64: rawOptions.memory64 ?? globalCfg.memory64,
      fetchImpl: rawOptions.fetchImpl ?? globalCfg.fetchImpl,
      hostShareResolver: rawOptions.hostShareResolver ?? globalCfg.hostShareResolver,
      onAssetProgress: rawOptions.onAssetProgress ?? globalCfg.onAssetProgress,
    };
    if (!options.rootDisk && !options.image) {
      throw new InvalidConfigError(
        'Sandbox requires either `.image("alpine")` or `.imageWith((img) => img.blockDevice(...))`',
      );
    }

    const config: SandboxConfig =
      explicitConfig ??
      options.config ?? {
        name: options.name ?? options.hostname ?? "sandbox",
        ...(options.image !== undefined
          ? { image: typeof options.image === "string" ? options.image : options.image.href }
          : {}),
        runtime: "wasm",
        cpus: options.cpus ?? 1,
        ...(options.maxCpus !== undefined ? { maxCpus: options.maxCpus } : {}),
        memoryMib: options.memoryMiB ?? 256,
        ...(options.maxMemoryMiB !== undefined ? { maxMemoryMib: options.maxMemoryMiB } : {}),
        ...(options.memory64 !== undefined ? { memory64: options.memory64 } : {}),
        hostname: options.hostname ?? options.name ?? "sandbox",
        ...(options.workdir !== undefined ? { workdir: options.workdir } : {}),
        shell: options.shell ?? "/bin/sh",
        ...(options.user !== undefined ? { user: options.user } : {}),
        env: { ...(options.env ?? {}) },
        labels: {},
        rlimits: [],
        scripts: {},
        patches: [],
        volumes: [],
        network: globalNetCfg ?? new NetworkBuilder().build(),
        security: "default",
        quietLogs: false,
        ephemeral: false,
        replace: false,
      };

    for (const vol of config.volumes) {
      validateWasmVolumeMount(vol, options.hostShareResolver);
    }

    const existingRec = defaultRuntime.sandboxes.get(config.name);
    if (existingRec && existingRec.sandbox && existingRec.status === "running") {
      if (config.replace) {
        await existingRec.sandbox.stop(config.replaceTimeoutMs);
      } else {
        throw new SandboxAlreadyExistsError(config.name);
      }
    }

    const [agentdBytes, rootDisk] = await Promise.all([
      isRestore
        ? Promise.resolve<Uint8Array | undefined>(undefined)
        : options.agentdBytes
          ? Promise.resolve(options.agentdBytes)
          : resolveAgentdBytes(options.agentd, {
              signal: options.signal,
              onProgress: options.onAssetProgress,
              fetchImpl: options.fetchImpl,
            }),
      options.rootDisk
        ? Promise.resolve(options.rootDisk)
        : resolveImageDisk(options.image!, {
            imageBaseUrl: options.imageBaseUrl,
            cache: options.imageCache,
            cacheStore: options.imageCacheStore,
            sha256: options.imageSha256,
            signal: options.signal,
            onProgress: options.onAssetProgress,
            fetchImpl: options.fetchImpl,
          }),
    ]);

    const initrd = isRestore ? undefined : buildAgentdInitrd(agentdBytes!);
    const runtimeShare = options.runtimeShare ?? new MemoryShare();
    if (Object.keys(config.scripts).length > 0) {
      await seedScriptsIntoShare(runtimeShare, config.scripts);
    }

    const shares = new Map<string, ShareBackend>([[RUNTIME_FS_TAG, runtimeShare]]);
    const dirMounts: Array<Record<string, unknown>> = [];
    const fileMounts: Array<Record<string, unknown>> = [];

    // Explicit SandboxMount entries (MemoryShare / OpfsShare / NativeBridgeShare / SingleFileShare).
    for (const mount of options.mounts ?? []) {
      shares.set(mount.tag, mount.share);
      const flags = {
        readonly: Boolean(mount.readonly ?? mount.share.readonly),
        noexec: Boolean(mount.noexec),
        nosuid: Boolean(mount.nosuid),
        nodev: Boolean(mount.nodev),
      };
      if (mount.singleFile) {
        fileMounts.push({
          tag: mount.tag,
          filename: mount.singleFile.filename,
          guest_path: mount.guestPath,
          flags,
        });
      } else {
        dirMounts.push({
          tag: mount.tag,
          guest_path: mount.guestPath,
          flags,
        });
      }
    }

    // Standard `.volume(guestPath, MountBuilder)` mounts.
    let volMountIdx = 0;
    for (const vol of config.volumes) {
      const tag = `vol_${volMountIdx++}`;
      validateWasmVolumeMount(vol, options.hostShareResolver);
      let share: ShareBackend;
      if (vol.kind === "named") {
        share = Volume.ensureShare(vol.name!, vol.namedMode ?? "ensure-exists");
      } else if (vol.kind === "owned" || vol.kind === "tmpfs") {
        share = new MemoryShare();
      } else {
        share = options.hostShareResolver!(vol.host!, vol.readonly);
      }
      shares.set(tag, share);
      dirMounts.push({
        tag,
        guest_path: vol.guest,
        flags: {
          readonly: Boolean(vol.readonly || share.readonly),
          noexec: vol.noexec,
          nosuid: vol.nosuid,
          nodev: vol.nodev,
        },
      });
    }

    // Network config & policy wrapping.
    // On mobile / native hosts, `options.netFactory` opens a Rust `SmoltcpNetwork`
    // L2 `NetDevice` that enforces policy, DNS, TLS MITM, proxies, and secrets directly.
    // On Node (non-browser), enable direct host TCP/UDP networking by default
    // whenever `config.network.enabled` is true and no explicit network transport was provided.
    const factoryNet =
      config.network.enabled && options.netFactory ? await options.netFactory(config.network) : undefined;
    const networkBootstrap = factoryNet?.networkBootstrap ?? options.networkBootstrap;

    if (networkBootstrap) {
      await seedTlsCertsIntoShare(
        runtimeShare,
        networkBootstrap.caCertPem,
        networkBootstrap.hostCasCertPem,
      );
    }

    const requiresWasmNet = config.network.enabled && needsWasmNetworkEngine(config.network);
    let effectiveNet: NetDevice | NetBackend | NetSpec | undefined = config.network.enabled
      ? (factoryNet?.net ??
        options.net ??
        (!isBrowserRuntime()
          ? requiresWasmNet && registeredDefaultNetFactory
            ? registeredDefaultNetFactory()
            : { kind: "net", backend: { kind: "direct" } }
          : undefined))
      : isRestore && (factoryNet?.net ?? options.net)
        ? (factoryNet?.net ?? options.net)
        : undefined;

    let wasmNetSession: WasmNetworkSessionHandle | undefined;
    let netCloser: { close?(): void } | undefined =
      effectiveNet && isNetDevice(effectiveNet) ? effectiveNet : undefined;
    let secretController = factoryNet?.secretController;
    let activeVmForTerminate: KernelHandle | undefined;

    if (effectiveNet && requiresWasmNet && !isNetDevice(effectiveNet)) {
      let syntheticWispIps = false;
      if (isNetSpec(effectiveNet)) {
        if (effectiveNet.backend.kind === "wisp" && options.worker !== true) {
          effectiveNet = wispBackend(effectiveNet.backend.servers, {
            headers: effectiveNet.backend.headers,
          });
          syntheticWispIps = true;
        } else {
          throw new UnsupportedError(
            "NetworkPolicy, TLS interception, outbound proxy, DNS, rate limiting, HTTP deny, and secret enforcement require a JS NetBackend (native bridge, Wisp backend with worker: false, or Node direct backend); raw NetSpec backends cannot enforce policy rules",
          );
        }
      }

      wasmNetSession = await createWasmNetworkSession(config.network, readAmbientEnv());
      const wasmCaCertPem = wasmNetSession.caCertPem();
      if (wasmCaCertPem) {
        await seedTlsCertsIntoShare(runtimeShare, wasmCaCertPem, undefined);
      }

      const wrapped = wrapNetBackendWithWasmNetwork(effectiveNet, wasmNetSession, {
        syntheticWispIps,
        onTerminate: () => {
          activeVmForTerminate?.stop();
        },
      });
      effectiveNet = wrapped;
      netCloser = wrapped;
      const sessionRef = wasmNetSession;
      secretController = {
        rotateSecret: (name, value) => sessionRef.rotateSecret(name, value),
        removeSecret: (name) => sessionRef.removeSecret(name),
        setSecretAllowedHosts: (name, hosts) => sessionRef.setSecretAllowedHosts(name, hosts),
      };
    }

    const disks = options.upperDisk ? [rootDisk, options.upperDisk] : [rootDisk];
    const disksAreSpecs = disks.every((d) => isDiskSpec(d));
    const netIsSpec = effectiveNet === undefined || isNetSpec(effectiveNet);
    const workerCompatible = disksAreSpecs && netIsSpec;

    if (options.worker === true && !workerCompatible) {
      const reasons: string[] = [];
      if (!disksAreSpecs) {
        reasons.push(
          'disks must be worker-compatible DiskSpecs (e.g. `.image("alpine")` with `cache("range")`, `{ kind: "http", url }`, or `{ kind: "file", path }`)',
        );
      }
      if (!netIsSpec) {
        reasons.push('network transport must be a worker-compatible spec (e.g. `.network((n) => n.wisp("wss://..."))`) or omitted');
      }
      throw new InvalidConfigError(
        `worker: true cannot be used with inline JS callbacks: ${reasons.join("; ")} (set \`.worker(false)\` to run inline)`,
      );
    }

    const useWorker = options.worker ?? (isBrowserRuntime() && workerCompatible);

    const cmdlineParts = [
      "console=hvc0",
      "rdinit=/init",
      "microsandbox.backend=unkernel",
      `microsandbox.vsock_control_port=${CONTROL_PORT}`,
      `microsandbox.vsock_9p_port=${P9_PORT}`,
      "microsandbox.runtime_fs=9p",
    ];
    if (options.disableAslr ?? true) {
      cmdlineParts.push("microsandbox.aslr=0");
    }
    if (config.cpus > 1) {
      cmdlineParts.push("kw.smp=boot");
    }

    const asyncifyActive = isAsyncifyJspiActive();
    if (asyncifyActive && config.cpus > 1) {
      throw new UnsupportedError(
        "Multi-vCPU (cpus > 1) requires native WebAssembly JSPI (Safari/iOS 27+, Chrome, Firefox); Asyncify fallback mode supports cpus = 1",
      );
    }

    const kernelOpts: CreateKernelOptions & WorkerOption = {
      kernel: options.kernel,
      initrd,
      disks,
      cpus: config.cpus,
      maxCpus: asyncifyActive ? undefined : config.maxCpus,
      memoryMiB: config.memoryMib,
      maxMemoryMiB: config.maxMemoryMib,
      memory64: config.memory64,
      cmdline: isRestore ? undefined : cmdlineParts.join(" "),
      net: effectiveNet,
      restore: options.restore,
      display: options.display,
      onDisplay: options.onDisplay,
      onInput: options.onInput,
      onProgress: options.onProgress,
      signal: options.signal,
      ...(useWorker
        ? {
            worker: true,
            ...(options.shared !== undefined ? { shared: options.shared } : {}),
            ...(options.compileInWorker !== undefined
              ? { compileInWorker: options.compileInWorker }
              : {}),
          }
        : {}),
    };

    let machine: Vm;
    let vm: KernelHandle;
    try {
      ({ machine, vm } = await startKernelMachine(kernelOpts, {
        createKernelImpl: options.createKernelImpl,
        accept: CONTROL_PORT,
        filesystem: { port: P9_PORT, shares },
      }));
    } catch (err) {
      netCloser?.close?.();
      throw err;
    }
    try {
      const conn = (await machine.vsock.accept(CONTROL_PORT)) as VsockConnection | null;
      if (!conn) throw new BootStartError("control vsock listener closed before agentd connected");
      const transport = new VsockTransport(conn);

      if (!isRestore) {
        const bootstrap: Record<string, unknown> = {
          init_failure_ack: true,
          block_root: {
            kind: "oci-erofs",
            lower: "/dev/wda",
            upper: options.upperDisk
              ? { kind: "device", device: "/dev/wdb", fstype: "ext4" }
              : { kind: "tmpfs", size_mib: options.upperTmpfsSizeMiB ?? config.rootDisk?.sizeMib ?? 64 },
          },
          dir_mounts: dirMounts,
          file_mounts: fileMounts,
          hostname: config.hostname,
          security_profile: config.security === "restricted" ? "restricted" : "default",
        };
        if (effectiveNet) {
          if (networkBootstrap) {
            const netBoot: Record<string, unknown> = {
              interface: networkBootstrap.interface || "eth0",
              mac: networkBootstrap.macBytes,
              mtu: networkBootstrap.mtu || 1500,
            };
            if (networkBootstrap.ipv4) {
              netBoot.ipv4 = {
                address: networkBootstrap.ipv4.addressOctets,
                prefix_len: networkBootstrap.ipv4.prefixLen,
                gateway: networkBootstrap.ipv4.gatewayOctets,
                ...(networkBootstrap.ipv4.dnsOctets
                  ? { dns: networkBootstrap.ipv4.dnsOctets }
                  : {}),
              };
            }
            if (networkBootstrap.ipv6) {
              netBoot.ipv6 = {
                address: networkBootstrap.ipv6.addressOctets,
                prefix_len: networkBootstrap.ipv6.prefixLen,
                gateway: networkBootstrap.ipv6.gatewayOctets,
                ...(networkBootstrap.ipv6.dnsOctets
                  ? { dns: networkBootstrap.ipv6.dnsOctets }
                  : {}),
              };
            }
            bootstrap.network = netBoot;
            if (networkBootstrap.hostAlias) {
              bootstrap.host_alias = networkBootstrap.hostAlias;
            }
            if (networkBootstrap.secretEnv && networkBootstrap.secretEnv.length > 0) {
              const mergedEnv: Array<{ key: string; value: string }> = Object.entries(config.env).map(
                ([key, value]) => ({ key, value }),
              );
              const existingKeys = new Set(mergedEnv.map((e) => e.key));
              for (const entry of networkBootstrap.secretEnv) {
                if (!existingKeys.has(entry.key)) {
                  mergedEnv.push({ key: entry.key, value: entry.value });
                }
              }
              bootstrap.default_env = mergedEnv;
            }
          } else {
            bootstrap.network = {
              interface: "eth0",
              mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
              mtu: 1500,
              ipv4: {
                address: [10, 0, 2, 15],
                prefix_len: 24,
                gateway: [10, 0, 2, 2],
                dns: [10, 0, 2, 3],
              },
            };
          }
        }

        await transport.write(encodeControlFrame(MSG_CORE_BOOTSTRAP, bootstrap, 0, 0));
      }

      let readyFrameBytes: Uint8Array | null = null;
      let readyPayload: ReadyPayload | null = null;
      for (;;) {
        const queued = await readRawFrame(transport);
        if (!queued) throw new BootStartError("agentd closed control vsock before sending core.ready");
        const env = decode(queued.frame.body) as { v: number; t: string; p: Uint8Array };
        const payload = decode(env.p) as Record<string, unknown>;

        if (env.t === MSG_CORE_INIT_RESOLVED) {
          await transport.write(encodeControlFrame(MSG_CORE_INIT_ACK, {}, 0, 0));
          continue;
        }
        if (env.t === MSG_CORE_ERROR) {
          await transport.write(encodeControlFrame(MSG_CORE_INIT_ACK, { failure: true }, 0, 0));
          throw new BootStartError(`agentd init failed: ${String(payload.message ?? JSON.stringify(payload))}`);
        }
        if (env.t === MSG_CORE_READY) {
          readyFrameBytes = encodeFrame(queued.frame);
          readyPayload = payload as ReadyPayload;
          break;
        }
        throw new BootStartError(`unexpected pre-ready message from agentd: ${env.t}`);
      }

      const prologue = new Uint8Array(8);
      const view = new DataView(prologue.buffer);
      view.setUint32(0, 1);
      view.setUint32(4, 0x7fffffff);

      const prefix = new Uint8Array(prologue.length + readyFrameBytes!.length);
      prefix.set(prologue, 0);
      prefix.set(readyFrameBytes!, prologue.length);

      const client = await AgentClient.connectTransport(new PrefixedByteTransport(prefix, transport));
      const id = `sbx-${defaultRuntime.sandboxIdSeq++}`;
      const createdAt = new Date();
      const secretEnv = networkBootstrap?.secretEnv ?? wasmNetSession?.guestSecretEnv();
      const sandbox = new Sandbox(
        id,
        config,
        options,
        createdAt,
        vm,
        client,
        readyPayload!,
        runtimeShare,
        useWorker,
        machine,
        netCloser,
        secretEnv,
        secretController,
      );
      activeVmForTerminate = vm;

      vm.onOutput((chunk) => {
        sandbox.appendLog("console", textDecoder.decode(chunk));
        options.onConsole?.(chunk);
      });

      if (!isRestore && config.patches.length > 0) {
        await applyGuestPatches(client, sandbox.fs(), config.patches);
      }

      defaultRuntime.sandboxes.set(config.name, {
        id,
        name: config.name,
        options,
        config,
        createdAt,
        sandbox,
        status: "running",
      });

      return sandbox;
    } catch (err) {
      await machine.stop().catch(() => {});
      netCloser?.close?.();
      throw err;
    }
  }

  private execDefaults() {
    return {
      cwd: this.defaultCwd,
      user: this.defaultUser,
      env: this.defaultEnv,
    };
  }

  private resolveDefaultCommand(): { cmd: string; args: string[] } {
    const combined = [...(this._config.entrypoint ?? []), ...(this._config.cmd ?? [])];
    if (combined.length === 0) {
      throw new NoDefaultCommandError();
    }
    return { cmd: combined[0]!, args: combined.slice(1) };
  }

  private applyDefaultRlimits(builder: ExecOptionsBuilder): ExecOptionsBuilder {
    for (const rl of this.defaultRlimits) {
      builder.rlimitRange(rl.resource, rl.soft, rl.hard);
    }
    return builder;
  }

  // -- Execution (exact match with `microsandbox`) ------------------------

  async exec(cmd: string, args: CommandArgs = []): Promise<ExecOutput> {
    const handle = await this.execStream(cmd, args);
    return handle.collect();
  }

  async execWith(
    cmd: string,
    configure: (b: ExecOptionsBuilder) => ExecOptionsBuilder,
  ): Promise<ExecOutput> {
    const handle = await this.execStreamWith(cmd, configure);
    return handle.collect();
  }

  async execStream(cmd: string, args: CommandArgs = []): Promise<ExecHandle> {
    this.resetIdleTimer();
    const builder = this.applyDefaultRlimits(new ExecOptionsBuilder()).args(args);
    return startExecStream(this.client, cmd, builder.build(this.execDefaults()));
  }

  async execStreamWith(
    cmd: string,
    configure: (b: ExecOptionsBuilder) => ExecOptionsBuilder,
  ): Promise<ExecHandle> {
    this.resetIdleTimer();
    const builder = configure(this.applyDefaultRlimits(new ExecOptionsBuilder()));
    return startExecStream(this.client, cmd, builder.build(this.execDefaults()));
  }

  async execDefault(): Promise<ExecOutput> {
    const { cmd, args } = this.resolveDefaultCommand();
    return this.exec(cmd, args);
  }

  async execDefaultWith(
    configure: (b: ExecOptionsBuilder) => ExecOptionsBuilder,
  ): Promise<ExecOutput> {
    const { cmd, args } = this.resolveDefaultCommand();
    return this.execWith(cmd, (b) => configure(b.args(args)));
  }

  async execDefaultStream(): Promise<ExecHandle> {
    const { cmd, args } = this.resolveDefaultCommand();
    return this.execStream(cmd, args);
  }

  async execDefaultStreamWith(
    configure: (b: ExecOptionsBuilder) => ExecOptionsBuilder,
  ): Promise<ExecHandle> {
    const { cmd, args } = this.resolveDefaultCommand();
    return this.execStreamWith(cmd, (b) => configure(b.args(args)));
  }

  async shell(script: string): Promise<ExecOutput> {
    return this.exec(this.defaultShell, ["-c", script]);
  }

  async shellStream(script: string): Promise<ExecHandle> {
    return this.execStream(this.defaultShell, ["-c", script]);
  }

  // -- Detached jobs (matching `microsandbox`) ----------------------------

  async execDetached(cmd: string, args: CommandArgs = []): Promise<Job> {
    const handle = await this.execStream(cmd, args);
    const id = `job-${defaultRuntime.jobIdSeq++}`;
    const job = new Job(id, this._runtimeBootId, [cmd, ...args], false, handle);
    this.jobs.set(id, job);
    return job;
  }

  async execDetachedWith(
    cmd: string,
    configure: (b: ExecOptionsBuilder) => ExecOptionsBuilder,
  ): Promise<Job> {
    const builder = configure(this.applyDefaultRlimits(new ExecOptionsBuilder()));
    const built = builder.build(this.execDefaults());
    const handle = await startExecStream(this.client, cmd, built);
    const id = `job-${defaultRuntime.jobIdSeq++}`;
    const job = new Job(id, this._runtimeBootId, [cmd, ...built.args], built.tty, handle);
    this.jobs.set(id, job);
    return job;
  }

  async getJob(id: string): Promise<Job> {
    const found = this.jobs.get(id);
    if (!found) throw new JobError("job_not_found", `job "${id}" not found`, id);
    return found;
  }

  async listJobs(): Promise<JobPage> {
    return this.listJobsWith((b) => b);
  }

  async listJobsWith(configure: (b: JobListBuilder) => JobListBuilder): Promise<JobPage> {
    const opts = configure(new JobListBuilder());
    const all = await Promise.all(Array.from(this.jobs.values(), (j) => j.inspect()));
    const filtered = opts.includeAll
      ? all
      : all.filter((j) => j.state === "starting" || j.state === "running");
    return { items: filtered.slice(0, opts.pageSize), nextCursor: null };
  }

  // -- Filesystem (exact match with `microsandbox`) -----------------------

  fs(): SandboxFsOps {
    return new SandboxFsOps(this.client);
  }

  // -- Observability: info, status, config, logs, metrics, ping, touch ----

  async info(): Promise<SandboxInfo> {
    return {
      id: this.id,
      name: this.name,
      status: this._status,
      runtime: "wasm",
      inWorker: this.inWorker,
      cpus: this._cpus,
      memoryMib: this._memoryMib,
      hostname: this._config.hostname,
      labels: this._config.labels,
      createdAt: this._createdAt,
    };
  }

  async status(): Promise<SandboxStatus> {
    return this._status;
  }

  async config(): Promise<RedactedSandboxConfig> {
    return redactSandboxConfig(this._config);
  }

  async logs(opts: LogReadOptions = {}): Promise<LogEntry[]> {
    let entries = this.logBuffer.slice();
    if (opts.sources && opts.sources.length > 0) {
      const allowed = new Set(opts.sources);
      entries = entries.filter((e) => allowed.has(e.source));
    }
    if (opts.since !== undefined) {
      entries = entries.filter((e) => e.timestamp >= opts.since!);
    }
    if (opts.tail !== undefined && opts.tail >= 0) {
      entries = entries.slice(-opts.tail);
    }
    return entries;
  }

  async logStream(opts: LogStreamOptions = {}): Promise<LogStream> {
    const initial = await this.logs(opts);
    const stream = new LogStream(initial, () => {
      this.logStreams.delete(stream);
    });
    if (opts.follow ?? true) {
      this.logStreams.add(stream);
    } else {
      stream.close();
    }
    return stream;
  }

  async metrics(): Promise<SandboxMetrics> {
    const stats = this.vm.stats ? await this.vm.stats() : null;
    const memLimitBytes = this._memoryMib * 1024 * 1024;
    return {
      cpuPercent: 0,
      vcpuTimeNs: 0,
      memoryBytes: memLimitBytes,
      memoryLimitBytes: memLimitBytes,
      diskReadBytes: Math.round(stats?.block?.bytesRead ?? 0),
      diskWriteBytes: Math.round(stats?.block?.bytesWritten ?? 0),
      netRxBytes: Math.round(stats?.net?.rx ?? 0),
      netTxBytes: Math.round(stats?.net?.tx ?? 0),
      uptimeMs: Math.round(stats?.uptimeMs ?? Date.now() - this._bootTimeMs),
      timestampMs: Date.now(),
    };
  }

  async metricsStream(intervalMs = 1000): Promise<MetricsStream> {
    return new MetricsStream(() => this.metrics(), intervalMs);
  }

  async ping(): Promise<SandboxPingResult> {
    const start = Date.now();
    await this.fs().exists("/");
    return { name: this.name, latencyMs: Date.now() - start };
  }

  async touch(): Promise<SandboxTouchResult> {
    this.resetIdleTimer();
    this._activitySeq++;
    return { name: this.name, activitySeq: this._activitySeq };
  }

  // -- Live resize, snapshots, fork & lifecycle ---------------------------

  async setCpus(target: number, opts?: { timeout?: number }): Promise<number> {
    if (!this.vm.setCpus) {
      throw new UnsupportedError("wasm runtime instance does not support live CPU hotplug");
    }
    const actual = await this.machine.controlHandle().setCpus(target, opts);
    this._cpus = actual;
    this.updateConfig({ cpus: actual });
    return actual;
  }

  async setMemory(targetMiB: number, opts?: { timeout?: number }): Promise<number> {
    if (!this.vm.setMemory) {
      throw new UnsupportedError("wasm runtime instance does not support live memory resize");
    }
    const actual = await this.machine.controlHandle().setMemory(targetMiB, opts);
    this._memoryMib = actual;
    this.updateConfig({ memoryMib: actual });
    return actual;
  }

  async modify(opts: ModifyOptions = {}): Promise<SandboxModificationPlan> {
    const plan: { cpus?: number; memoryMib?: number } = {};
    if (opts.cpus !== undefined) {
      plan.cpus = await this.setCpus(opts.cpus);
    }
    if (opts.memory !== undefined) {
      plan.memoryMib = await this.setMemory(opts.memory);
    }
    return plan;
  }

  async snapshot(group: string): Promise<SnapshotCreateResult> {
    return this.snapshotWith(group, (o) => o);
  }

  async snapshotWith(
    group: string,
    configure: (options: SnapshotCaptureOptions) => SnapshotCaptureOptions,
  ): Promise<SnapshotCreateResult> {
    const opts = { ...configure({ full: true }) };
    const snapshot = await captureSnapshot(group, opts, async () => {
      const config = this._config;
      const storeKey = `snap-${group}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
      const encoded = (await this.machine.controlHandle().snapshot()).encode();
      const store = await this.resolveSnapshotStore();
      const { restore: _restore, config: _initial, ...sourceOptions } = this._options;
      return { config, sourceOptions, sourceSandbox: this.name, store, storeKey, encoded };
    });
    return { group, name: snapshot.name, sizeBytes: snapshot.metadata.sizeBytes, snapshot };
  }

  async fork(newName: string): Promise<Sandbox> {
    const existingRec = defaultRuntime.sandboxes.get(newName);
    if (existingRec && existingRec.sandbox && existingRec.status === "running") {
      throw new SandboxAlreadyExistsError(newName);
    }
    const group = `fork-${this.name}-${Date.now()}`;
    const created = await this.snapshot(group);
    return Sandbox.restoreFrom(created.snapshot).name(newName).restore();
  }

  /**
   * Park the VM, persist its encoded memory snapshot, and release guest RAM
   * (essential before iOS Jetsam kills a backgrounded WebView or across page reloads).
   *
   * Uses the store configured via `.snapshotStore(store)` (or the default
   * persistent browser store: OPFS → IndexedDB → Memory), and defaults `id`
   * to `this.name`.
   */
  suspend(id?: string): Promise<{ bytes: number }>;
  suspend(store: SnapshotStore, id?: string): Promise<{ bytes: number }>;
  async suspend(
    storeOrId?: SnapshotStore | string,
    maybeId?: string,
  ): Promise<{ bytes: number }> {
    const store = isSnapshotStore(storeOrId)
      ? storeOrId
      : await this.resolveSnapshotStore();
    const id = isSnapshotStore(storeOrId)
      ? (maybeId ?? this.name)
      : (storeOrId ?? this.name);

    const result = await this.machine.controlHandle().suspendTo(store, id);
    this._status = "suspended";
    this.clearTimers();
    this.netCloser?.close?.();
    const rec = defaultRuntime.sandboxes.get(this.name);
    if (rec && rec.sandbox === this) rec.status = "suspended";
    await this.client.close().catch(() => {});
    return result;
  }

  private updateConfig(patch: Partial<SandboxConfig>): void {
    this._config = { ...this._config, ...patch };
    const record = defaultRuntime.sandboxes.get(this.name);
    if (record?.sandbox === this) {
      defaultRuntime.sandboxes.set(this.name, {
        ...record,
        config: this._config,
        options: {
          ...record.options,
          cpus: this._config.cpus,
          memoryMiB: this._config.memoryMib,
        },
      });
    }
  }

  private updateSecrets(secrets: SandboxConfig["network"]["secrets"]): void {
    this.updateConfig({ network: { ...this._config.network, secrets } });
  }

  /** Rotate the real value of a configured network secret for future guest connections. */
  async rotateSecret(name: string, value: string): Promise<void> {
    if (!this.secretController) {
      throw new UnsupportedError("sandbox does not have an active network secrets engine");
    }
    await this.secretController.rotateSecret(name, value);
    this.updateSecrets(this._config.network.secrets.map(s => s.envVar === name ? { ...s, value } : s));
  }

  /** Remove a configured network secret so future guest connections stop substituting it. */
  async removeSecret(name: string): Promise<void> {
    if (!this.secretController) {
      throw new UnsupportedError("sandbox does not have an active network secrets engine");
    }
    await this.secretController.removeSecret(name);
    this.updateSecrets(this._config.network.secrets.filter(s => s.envVar !== name));
  }

  /** Replace the allowed host patterns for an existing network secret. */
  async setSecretAllowedHosts(name: string, hosts: readonly string[]): Promise<void> {
    if (!this.secretController) {
      throw new UnsupportedError("sandbox does not have an active network secrets engine");
    }
    await this.secretController.setSecretAllowedHosts(name, hosts);
    this.updateSecrets(this._config.network.secrets.map(s => s.envVar === name ? { ...s, allowedHosts: [...hosts] } : s));
  }

  /** Stop and boot a fresh sandbox with the same configuration. */
  async restart(): Promise<Sandbox> {
    await this.stop();
    return Sandbox.createFromOptions(
      {
        ...this._options,
        cpus: this._config.cpus,
        memoryMiB: this._config.memoryMib,
        restore: undefined,
        config: { ...this._config, replace: true },
      },
      false,
      { ...this._config, replace: true },
    );
  }

  /** Gracefully power off the sandbox and release all host listeners. */
  async stop(timeoutMs = 5000): Promise<void> {
    if (this._status !== "running") return;
    this._status = "stopped";
    this.clearTimers();
    const rec = defaultRuntime.sandboxes.get(this.name);
    if (rec && rec.sandbox === this) rec.status = "stopped";
    for (const stream of this.logStreams) stream.close();
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const stream = await this.client.openStream(typedMessage(MSG_CORE_SHUTDOWN, {}));
      stream.close();
      await Promise.race([
        this.machine.exited,
        new Promise<null>((resolve) => {
          timer = setTimeout(() => resolve(null), timeoutMs);
        }),
      ]);
    } finally {
      if (timer !== undefined) clearTimeout(timer);
      await this.machine.stop();
      this.netCloser?.close?.();
      await this.client.close().catch(() => {});
    }
  }

  /** Stop and remove this sandbox from the registry. */
  async destroy(): Promise<void> {
    await this.stop();
    const rec = defaultRuntime.sandboxes.get(this.name);
    if (rec && rec.sandbox === this) {
      defaultRuntime.sandboxes.delete(this.name);
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.stop();
  }
}

function validateWasmVolumeMount(
  vol: VolumeMount,
  hostShareResolver?: SandboxOptions["hostShareResolver"],
): void {
  if (vol.kind === "named") {
    if (!vol.name) throw new InvalidConfigError(`named volume mount at ${vol.guest} requires a name`);
    return;
  }
  if (vol.kind === "owned") {
    if (vol.ownedKind === "disk") {
      throw new UnsupportedError(
        `owned disk volume mount at "${vol.guest}" is not supported on wasm runtime`,
      );
    }
    if (vol.sizeMib !== undefined || vol.quotaMib !== undefined) {
      throw new UnsupportedError(
        `owned volume size/quota limits at "${vol.guest}" are not enforced on wasm runtime`,
      );
    }
    return;
  }
  if (vol.kind === "tmpfs") {
    if (vol.sizeMib !== undefined) {
      throw new UnsupportedError(
        `tmpfs volume size limit (${vol.sizeMib} MiB) at "${vol.guest}" is not enforced on wasm runtime`,
      );
    }
    return;
  }
  if (vol.kind === "bind") {
    if (!vol.host) throw new InvalidConfigError(`bind mount at ${vol.guest} requires a host path`);
    if (!hostShareResolver) {
      throw new UnsupportedError(
        `bind mount "${vol.host}" -> "${vol.guest}" requires a hostShareResolver (provided automatically on native mobile/Node bridges, or use .volume("${vol.guest}", (v) => v.memory()) / v.opfs(...))`,
      );
    }
    return;
  }
  throw new UnsupportedError(`volume mount kind "${vol.kind}" is not supported on wasm runtime`);
}

function isSnapshotStore(value: unknown): value is SnapshotStore {
  return (
    typeof value === "object" &&
    value !== null &&
    typeof (value as SnapshotStore).save === "function" &&
    typeof (value as SnapshotStore).load === "function" &&
    typeof (value as SnapshotStore).remove === "function"
  );
}
