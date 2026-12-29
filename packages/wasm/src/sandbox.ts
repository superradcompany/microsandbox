// Unified `Sandbox` & `SandboxBuilder` for `@microsandbox/wasm` matching
// the full `microsandbox` (`sdk/node-ts`) API surface across browsers, mobile
// WebViews (iOS WKWebView / Android WebView), and Node — strictly zero `node:*` imports.

import { decode, encode } from "cbor-x";
import { AgentClient, VsockTransport, typedMessage, type ReadyPayload } from "@microsandbox/agent-client";
import { encodeFrame, readRawFrame, type ByteTransport } from "@microsandbox/protocol-client";
import {
  decodeSnapshot,
  encodeSnapshot,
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
  SecretsBuilder,
  type BuiltImageConfig,
  type BuiltInitConfig,
  type BuiltNetworkPolicy,
  type BuiltPatch,
  type BuiltRegistryConfig,
  type BuiltRootDiskConfig,
  type EventCategory,
  type EventRecordingSelector,
  type EventStreamOptions,
  type HttpConnectProxyBuilder,
  type LogLevel,
  type NetworkConfig,
  type PullPolicy,
  type SandboxConfig,
  type SandboxEvent,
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
  SandboxStillRunningError,
  SnapshotNotFoundError,
  StopTimeoutError,
  UnsupportedError,
  UnsupportedOperationError,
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
  Checkpoint,
  Job,
  JobListBuilder,
  LogEntry,
  LogStream,
  MetricsStream,
  QuotaShare,
  RestoreBuilder,
  Snapshot,
  SnapshotCaptureOptions,
  Volume,
  captureSnapshot,
  lookupCheckpoint,
  redactSandboxConfig,
  registerSnapshotRestoreHook,
  type GuestFlush,
  type JobPage,
  type LogReadOptions,
  type LogReadSource,
  type LogSource,
  type LogStreamOptions,
  type RedactedSandboxConfig,
  type RestoreOverrides,
  type SandboxMetrics,
  type SnapshotCreateResult,
} from "./resources.js";
import {
  ensureCatalogHydrated,
  getCatalogGeneration,
  persistCatalog,
  persistCatalogDirect,
  registerCatalogHooks,
  withCatalogMutation,
} from "./catalog.js";
import { MemorySnapshotStore } from "./snapshot.js";
import type {
  AgentdSource,
  AssetDownloadProgress,
  CapturedMountTopologyEntry,
  CapturedShareNode,
  ExecRlimit,
  ImageCacheMode,
  ImageCacheStore,
  NativeNetworkBootstrap,
  SandboxMount,
  SandboxOptions,
  ShareBackend,
  SnapshotStore,
} from "./types.js";

interface WasmSnapshotAttachment {
  readonly ownedShares?: Record<string, CapturedShareNode[]>;
  readonly mountTopology?: readonly CapturedMountTopologyEntry[];
  readonly security?: SecurityProfile;
}

const WASM_SNAPSHOT_ENVELOPE_MAGIC = new Uint8Array([0x4d, 0x53, 0x42, 0x53, 0x4e, 0x41, 0x50, 0x31]);
const wasmSnapshotAttachments = new WeakMap<KernelSnapshot, WasmSnapshotAttachment>();

const CONTROL_PORT = 5000;
const P9_PORT = 564;
const RUNTIME_FS_TAG = "msb_runtime";
const BOOTSTRAP_PROTOCOL_VERSION = 12;

export type CommandArgs = Iterable<string> & object;
export type SandboxStatus =
  | "created"
  | "starting"
  | "running"
  | "draining"
  | "paused"
  | "stopped"
  | "crashed";

export interface SandboxInfo {
  readonly id: string;
  readonly name: string;
  readonly status: SandboxStatus;
  readonly lastFailureMessage: string | null;
  readonly createdAt: string | null;
  readonly updatedAt: string | null;
}

export interface SandboxPingResult {
  readonly name: string;
  readonly latencyMs: number;
}

export interface SandboxTouchResult {
  readonly name: string;
  readonly activitySeq: number;
}

export type ModificationPolicy = "live" | "restart" | "next-start" | "auto";
export type ModificationDisposition = "live" | "restart" | "next-start" | "unchanged";

export interface SecretModifySpec {
  readonly envVar: string;
  readonly value?: string;
  readonly allowedHosts?: readonly string[];
}

export interface ModifyOptions {
  cpus?: number;
  memory?: number;
  env?: Record<string, string>;
  envRemove?: readonly string[];
  labels?: Record<string, string>;
  labelsRemove?: readonly string[];
  workdir?: string;
  secrets?: readonly SecretModifySpec[];
  secretsRemove?: readonly string[];
  policy?: ModificationPolicy;
  dryRun?: boolean;
}

export interface PlannedChange {
  readonly field: string;
  readonly disposition: ModificationDisposition;
  readonly detail?: string;
}

export interface ModificationConflict {
  readonly field: string;
  readonly message: string;
}

export interface SandboxModificationPlan {
  readonly sandbox: string;
  readonly status: SandboxStatus;
  readonly applied: boolean;
  readonly policy: ModificationPolicy;
  readonly changes: readonly PlannedChange[];
  readonly conflicts: readonly ModificationConflict[];
  readonly warnings: readonly string[];
  readonly resizeStatus: { readonly cpus?: number; readonly memoryMib?: number } | null;
}

export interface DestroyOptions {
  force?: boolean;
  timeoutMs?: number;
}

export interface RestartOptions {
  force?: boolean;
  timeoutMs?: number;
  detached?: boolean;
}

export interface ForkOptions {
  guestFlush?: GuestFlush;
}

export interface ForkOutcome {
  readonly name: string;
  readonly sandbox?: Sandbox;
  readonly error?: Error;
}

export interface SandboxPage {
  readonly sandboxes: readonly Sandbox[];
  readonly nextCursor?: string;
}

export class SandboxListBuilder {
  private _limit?: number;
  private _cursor?: string;
  private readonly _labels: Record<string, string> = {};

  limit(n: number): this { this._limit = n; return this; }
  cursor(c: string): this { this._cursor = c; return this; }
  label(key: string, value: string): this { this._labels[key] = value; return this; }
  labels(labels: Record<string, string>): this { Object.assign(this._labels, labels); return this; }

  /** @internal */
  toQuery(): { limit?: number; cursor?: string; labels: Readonly<Record<string, string>> } {
    return {
      ...(this._limit !== undefined ? { limit: this._limit } : {}),
      ...(this._cursor !== undefined ? { cursor: this._cursor } : {}),
      labels: { ...this._labels },
    };
  }
}

function normalizeCommandArgs(args: CommandArgs): string[] {
  if (typeof args === "string") {
    throw new TypeError("command args must be an iterable of strings (such as string[]), not a string");
  }
  return Array.from(args);
}

const textDecoder = new TextDecoder();
const textEncoder = new TextEncoder();

export interface RegistryRecord {
  readonly id: string;
  readonly name: string;
  readonly options: SandboxOptions;
  readonly config: SandboxConfig;
  readonly createdAt: Date;
  updatedAt: Date;
  lastFailureMessage: string | null;
  sandbox: Sandbox | null;
  status: SandboxStatus;
  readonly catalogGeneration?: number;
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
        if (!patch.replace && (await fsOps.exists(patch.path))) {
          throw new Error(`target "${patch.path}" already exists and replace is false`);
        }
        await fsOps.write(patch.path, patch.content);
        if (patch.mode !== undefined) {
          await client.request(
            typedMessage(MSG_CORE_FS_REQUEST, {
              op: { SetStat: { path: patch.path, follow_symlink: true, attrs: { mode: patch.mode } } },
            }),
          );
        }
      } else if (patch.kind === "file" && patch.path) {
        if (!patch.replace && (await fsOps.exists(patch.path))) {
          throw new Error(`target "${patch.path}" already exists and replace is false`);
        }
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
        if (await fsOps.exists(patch.link)) {
          if (!patch.replace) {
            throw new Error(`symlink target "${patch.link}" already exists and replace is false`);
          }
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
        if (!patch.replace && (await fsOps.exists(patch.dst))) {
          throw new Error(`target "${patch.dst}" already exists and replace is false`);
        }
        await fsOps.copy(patch.src, patch.dst);
      } else if (patch.kind === "copyDir" && patch.src && patch.dst) {
        if (!patch.replace && (await fsOps.exists(patch.dst))) {
          throw new Error(`target "${patch.dst}" already exists and replace is false`);
        }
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
  private _recordEvents?: EventRecordingSelector[];
  private _entrypoint?: string[];
  private _cmd?: string[];

  constructor(name: string) {
    if (typeof name !== "string" || !name.trim()) {
      throw new InvalidConfigError("sandbox name is required");
    }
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
      this._rootDiskConfig = new RootDiskBuilder().size(sizeOrConfigure).build();
    } else {
      this._rootDiskConfig = sizeOrConfigure(new RootDiskBuilder()).build();
      if (this._rootDiskConfig.kind === "tmpfs" && this._rootDiskConfig.sizeMib !== undefined) {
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

  secrets(configure: (b: SecretsBuilder) => SecretsBuilder): this {
    this._networkSteps.push((b) => b.secrets(configure));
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
  ephemeral(enabled = true): this { this._ephemeral = enabled; return this; }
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

  /** Record structured sandbox events for the specified categories (local Linux/macOS runtimes). */
  recordEvents(categories: readonly EventCategory[]): this {
    this._recordEvents = [...categories];
    return this;
  }

  /** Record structured sandbox events matching the specified selectors or filters. */
  recordEventFilters(filters: readonly EventRecordingSelector[]): this {
    this._recordEvents = [...filters];
    return this;
  }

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
      ...(this._recordEvents && this._recordEvents.length > 0
        ? { recordEvents: [...this._recordEvents] }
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
    return Sandbox.createFromOptions(options, false, config);
  }

  /**
   * Connect to and run the existing sandbox with this name, or create it if absent.
   * Builder options are used only for creation; existing configuration wins.
   */
  async connectOrCreate(): Promise<Sandbox> {
    const startGen = getCatalogGeneration();
    await ensureCatalogHydrated();
    if (startGen !== getCatalogGeneration()) {
      throw new Error("catalog store changed while operation was in flight");
    }
    const name = this.opts.name ?? "sandbox";
    const existing = defaultRuntime.sandboxes.get(name);
    if (existing) {
      if (existing.sandbox && existing.status === "running") {
        return existing.sandbox;
      }
      if (existing.sandbox && existing.status === "paused") {
        await existing.sandbox.resume();
        return existing.sandbox;
      }
      return Sandbox.start(name, undefined, startGen);
    }
    const { options, config } = this.finalizeOptions();
    return Sandbox.createFromOptions(options, false, config, startGen);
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
  private _updatedAt: Date;
  private _lastFailureMessage: string | null = null;
  private readonly _bootTimeMs = Date.now();
  private readonly _runtimeBootId: string;
  private readonly defaultShell: string;
  private defaultCwd: string | null;
  private readonly defaultUser: string | null;
  private defaultEnv: Map<string, string>;
  private readonly defaultRlimits: readonly ExecRlimit[];
  private readonly jobs = new Map<string, Job>();
  private readonly logBuffer: LogEntry[] = [];
  private readonly logStreams = new Set<LogStream>();
  private _status: SandboxStatus = "running";
  private _persistedOnly = false;
  private _cpus: number;
  private _memoryMib: number;
  private _activitySeq = 0;
  private _durationTimer: ReturnType<typeof setTimeout> | null = null;
  private _idleTimer: ReturnType<typeof setTimeout> | null = null;
  private readonly _snapshotStore?: SnapshotStore;
  private readonly ownedShares: ReadonlyMap<string, ShareBackend>;
  private readonly mountTopology: readonly CapturedMountTopologyEntry[];
  private _pauseController: {
    release: (decision: "continue" | "stop") => void;
    done: Promise<void>;
  } | null = null;
  private readonly _statusWaiters = new Set<(status: SandboxStatus) => void>();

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
    ownedShares: ReadonlyMap<string, ShareBackend> = new Map(),
    mountTopology: readonly CapturedMountTopologyEntry[] = [],
  ) {
    this.id = id;
    this.name = config.name;
    if (vm?.evdev) this.display = new SandboxDisplay(vm);
    this._config = config;
    this._options = options;
    this._createdAt = createdAt;
    this._updatedAt = createdAt;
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
    this.ownedShares = ownedShares;
    this.mountTopology = mountTopology;

    if (config.maxDurationSeconds && config.maxDurationSeconds > 0) {
      this._durationTimer = setTimeout(() => {
        void this.stop().catch(() => {});
      }, config.maxDurationSeconds * 1000);
    }
    this.resetIdleTimer();
  }

  /** @internal Reconstruct a stopped Sandbox handle hydrated from `CatalogStore`. */
  static fromPersistedRecord(rec: RegistryRecord): Sandbox {
    const sb = new Sandbox(
      rec.id,
      rec.config,
      rec.options,
      rec.createdAt,
      null as unknown as KernelHandle,
      null as unknown as AgentClient,
      { boot_time_ns: 0, init_time_ns: 0, ready_time_ns: 0, agent_version: "" },
      new MemoryShare(),
      false,
      null as unknown as Vm,
    );
    sb._status = "stopped";
    sb._persistedOnly = true;
    sb._updatedAt = rec.updatedAt ?? rec.createdAt;
    sb._lastFailureMessage = rec.lastFailureMessage ?? null;
    sb.clearTimers();
    return sb;
  }

  private requireClient(): AgentClient {
    if (this._persistedOnly || this._status === "stopped") {
      throw new SandboxNotRunningError(this.name);
    }
    return this.client;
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

  private setStatus(next: SandboxStatus, failureMessage?: string | null): void {
    this._status = next;
    this._updatedAt = new Date();
    if (failureMessage !== undefined) {
      this._lastFailureMessage = failureMessage;
    }
    const rec = defaultRuntime.sandboxes.get(this.name);
    if (rec && rec.sandbox === this) {
      rec.status = next;
      rec.updatedAt = this._updatedAt;
      if (failureMessage !== undefined) rec.lastFailureMessage = failureMessage;
    }
    for (const waiter of Array.from(this._statusWaiters)) {
      waiter(next);
    }
  }

  private appendLog(source: LogSource, text: string): void {
    for (const line of text.split(/\r?\n/)) {
      if (!line) continue;
      const entry = new LogEntry({
        timestamp: new Date(),
        source,
        sessionId: null,
        data: line,
        cursor: String(defaultRuntime.logCursorSeq++),
      });
      this.logBuffer.push(entry);
      if (this.logBuffer.length > 2000) this.logBuffer.shift();
      for (const stream of this.logStreams) stream.push(entry);
    }
  }

  // -- Static lifecycle & registry (matching `microsandbox`) --------------

  static builder(name: string): SandboxBuilder {
    return new SandboxBuilder(name);
  }

  static async get(name: string): Promise<Sandbox> {
    await ensureCatalogHydrated();
    const rec = defaultRuntime.sandboxes.get(name);
    if (!rec || !rec.sandbox) throw new SandboxNotFoundError(name);
    return rec.sandbox;
  }

  static async getRunning(name: string): Promise<Sandbox> {
    const startGen = getCatalogGeneration();
    await ensureCatalogHydrated();
    if (startGen !== getCatalogGeneration()) {
      throw new Error("catalog store changed while operation was in flight");
    }
    const rec = defaultRuntime.sandboxes.get(name);
    if (!rec) throw new SandboxNotFoundError(name);
    if (rec.sandbox && rec.status === "running") return rec.sandbox;
    if (rec.sandbox && rec.status === "paused") {
      await rec.sandbox.resume();
      return rec.sandbox;
    }
    return Sandbox.start(name, undefined, startGen);
  }

  static async list(): Promise<SandboxPage> {
    return Sandbox.listWith((b) => b);
  }

  static async listWith(
    configure: (b: SandboxListBuilder) => SandboxListBuilder,
  ): Promise<SandboxPage> {
    await ensureCatalogHydrated();
    const query = configure(new SandboxListBuilder()).toQuery();
    let records = Array.from(defaultRuntime.sandboxes.values()).filter((r) => r.sandbox !== null);
    const labelEntries = Object.entries(query.labels);
    if (labelEntries.length > 0) {
      records = records.filter((rec) =>
        labelEntries.every(([k, v]) => rec.config.labels[k] === v),
      );
    }
    if (query.cursor !== undefined) {
      const idx = records.findIndex((r) => r.name === query.cursor);
      records = idx >= 0 ? records.slice(idx + 1) : [];
    }
    let nextCursor: string | undefined;
    if (query.limit !== undefined && query.limit >= 0 && records.length > query.limit) {
      const sliced = records.slice(0, query.limit);
      nextCursor = sliced[sliced.length - 1]?.name;
      records = sliced;
    }
    return {
      sandboxes: records.map((r) => r.sandbox!),
      ...(nextCursor !== undefined ? { nextCursor } : {}),
    };
  }

  static async start(
    name: string,
    optionsOverride?: Partial<SandboxOptions>,
    expectedGen?: number,
  ): Promise<Sandbox> {
    const startGen = expectedGen ?? getCatalogGeneration();
    await ensureCatalogHydrated();
    if (startGen !== getCatalogGeneration()) {
      throw new Error("catalog store changed while operation was in flight");
    }
    const rec = defaultRuntime.sandboxes.get(name);
    if (!rec) throw new SandboxNotFoundError(name);
    if (rec.sandbox && rec.status === "running") return rec.sandbox;
    if (rec.sandbox && rec.status === "paused") {
      await rec.sandbox.resume();
      return rec.sandbox;
    }
    if (rec.config.network.secrets.some((s) => !s.value)) {
      throw new InvalidConfigError(
        `cannot start persisted sandbox "${name}" with redacted secrets; recreate it with credentials`,
      );
    }
    return Sandbox.createFromOptions(
      {
        ...rec.options,
        ...(optionsOverride ?? {}),
        restore: undefined,
        config: { ...rec.config, replace: true },
      },
      false,
      {
        ...rec.config,
        replace: true,
      },
      startGen,
    );
  }

  static async remove(name: string): Promise<void> {
    const startGen = getCatalogGeneration();
    await withCatalogMutation(async () => {
      const rec = defaultRuntime.sandboxes.get(name);
      if (!rec) throw new SandboxNotFoundError(name);
      if (rec.status === "running" || rec.status === "paused" || rec.status === "starting" || rec.status === "draining") {
        throw new SandboxStillRunningError(name);
      }
      defaultRuntime.sandboxes.delete(name);
      try {
        await persistCatalogDirect(startGen);
      } catch (err) {
        if (getCatalogGeneration() === startGen && !defaultRuntime.sandboxes.has(name)) {
          defaultRuntime.sandboxes.set(name, rec);
        }
        throw err;
      }
    }, startGen);
  }

  /**
   * Prepare restoration from a `Snapshot` (group), `Checkpoint`, or snapshot/checkpoint ID
   * string (matching `microsandbox`'s `Sandbox.restore()`).
   */
  static restore(snapshot: Snapshot | Checkpoint | string): RestoreBuilder<Sandbox> {
    return new RestoreBuilder<Sandbox>(snapshot, async (seed, overrides: RestoreOverrides) => {
      const startGen = getCatalogGeneration();
      await ensureCatalogHydrated();
      if (startGen !== getCatalogGeneration()) {
        throw new Error("catalog store changed while operation was in flight");
      }
      if (overrides.diskOnly) {
        throw new UnsupportedError(
          "diskOnly() restore is not supported on the wasm runtime (snapshots require full VM state restore)",
        );
      }

      // Resolve in-memory checkpoint or cold SnapshotStore key.
      let ckpt: Checkpoint | null = null;
      if (seed instanceof Checkpoint) {
        ckpt = seed;
      } else if (seed instanceof Snapshot) {
        ckpt = await seed.head();
        if (!ckpt) throw new SnapshotNotFoundError(seed.name);
      } else if (defaultRuntime.snapshotGroups.has(seed)) {
        // Registered snapshot group must resolve through its active head (never raw store fallback).
        ckpt = new Checkpoint(lookupCheckpoint(seed));
      } else {
        try {
          ckpt = new Checkpoint(lookupCheckpoint(seed));
        } catch {
          ckpt = null;
        }
      }

      const restoration = ckpt ? defaultRuntime.restoration.get(ckpt.metadata) : undefined;
      if (ckpt && !restoration) throw new SnapshotNotFoundError(ckpt.id);
      if (restoration && overrides.security !== undefined && overrides.security !== restoration.config.security) {
        throw new UnsupportedError(
          "changing security profile during full snapshot restore is not supported on the wasm runtime",
        );
      }

      const baseCfg: SandboxConfig = restoration?.config ?? {
        name: overrides.name ?? (typeof seed === "string" ? seed : "sandbox-restored"),
        ...(overrides.image !== undefined
          ? { image: typeof overrides.image === "string" ? overrides.image : overrides.image.href }
          : {}),
        runtime: overrides.runtime ?? "wasm",
        cpus: overrides.cpus ?? 1,
        ...(overrides.maxCpus !== undefined ? { maxCpus: overrides.maxCpus } : {}),
        memoryMib: overrides.memoryMib ?? 256,
        ...(overrides.maxMemoryMib !== undefined ? { maxMemoryMib: overrides.maxMemoryMib } : {}),
        hostname: overrides.hostname ?? overrides.name ?? (typeof seed === "string" ? seed : "sandbox-restored"),
        ...(overrides.workdir !== undefined ? { workdir: overrides.workdir } : {}),
        shell: overrides.shell ?? "/bin/sh",
        ...(overrides.user !== undefined ? { user: overrides.user } : {}),
        env: {},
        labels: {},
        rlimits: [],
        scripts: {},
        patches: [],
        volumes: [],
        network: new NetworkBuilder().build(),
        security: "default",
        quietLogs: false,
        ephemeral: false,
        replace: false,
      };
      const sourceOptions = restoration?.options;

      if (restoration) {
        if (overrides.hostname !== undefined && overrides.hostname !== baseCfg.hostname) {
          throw new UnsupportedError(
            `changing hostname from "${baseCfg.hostname}" to "${overrides.hostname}" during snapshot restore is not supported on the wasm runtime`,
          );
        }
        if (overrides.cpus !== undefined && overrides.cpus !== baseCfg.cpus) {
          throw new UnsupportedError(
            `changing cpus from ${baseCfg.cpus} to ${overrides.cpus} during snapshot restore is not supported on the wasm runtime; call modify({ cpus }) after restore`,
          );
        }
        if (overrides.memoryMib !== undefined && overrides.memoryMib !== baseCfg.memoryMib) {
          throw new UnsupportedError(
            `changing memoryMib from ${baseCfg.memoryMib} to ${overrides.memoryMib} during snapshot restore is not supported on the wasm runtime; call modify({ memory }) after restore`,
          );
        }
        if (overrides.maxCpus !== undefined && overrides.maxCpus !== baseCfg.maxCpus) {
          throw new UnsupportedError(
            `changing maxCpus during snapshot restore is not supported on the wasm runtime`,
          );
        }
        if (overrides.maxMemoryMib !== undefined && overrides.maxMemoryMib !== baseCfg.maxMemoryMib) {
          throw new UnsupportedError(
            `changing maxMemoryMib during snapshot restore is not supported on the wasm runtime`,
          );
        }
      }

      const resolvedOverridePolicy: BuiltNetworkPolicy | undefined = overrides.networkPolicy
        ? "build" in overrides.networkPolicy && typeof overrides.networkPolicy.build === "function"
          ? overrides.networkPolicy.build()
          : (overrides.networkPolicy as BuiltNetworkPolicy)
        : undefined;

      const mergedVolumes =
        overrides.volumes.length > 0 ? overrides.volumes : baseCfg.volumes;
      const mergedMounts =
        overrides.mounts.length > 0 ? overrides.mounts : sourceOptions?.mounts;

      const mergedCfg: SandboxConfig = {
        ...baseCfg,
        name: overrides.name ?? `${baseCfg.name}-restored`,
        runtime: overrides.runtime ?? baseCfg.runtime,
        hostname: baseCfg.hostname,
        workdir: overrides.workdir ?? baseCfg.workdir,
        shell: overrides.shell ?? baseCfg.shell,
        user: overrides.user ?? baseCfg.user,
        entrypoint: overrides.entrypoint ?? baseCfg.entrypoint,
        cmd: overrides.cmd ?? baseCfg.cmd,
        env: { ...baseCfg.env, ...overrides.env },
        labels: { ...baseCfg.labels, ...overrides.labels },
        cpus: overrides.cpus ?? baseCfg.cpus,
        memoryMib: overrides.memoryMib ?? baseCfg.memoryMib,
        maxCpus: overrides.maxCpus ?? baseCfg.maxCpus,
        maxMemoryMib: overrides.maxMemoryMib ?? baseCfg.maxMemoryMib,
        volumes: mergedVolumes,
        network: {
          ...baseCfg.network,
          enabled: overrides.disableNetwork ? false : baseCfg.network.enabled,
          ...(resolvedOverridePolicy ? { policy: resolvedOverridePolicy } : {}),
          ...(overrides.maxTcpConnections !== undefined ? { maxTcpConnections: overrides.maxTcpConnections } : {}),
          ...(overrides.maxUdpConnections !== undefined ? { maxUdpConnections: overrides.maxUdpConnections } : {}),
          ...(overrides.dnsRebindProtection !== undefined
            ? {
                dns: {
                  rebindProtection: overrides.dnsRebindProtection,
                  nameservers: baseCfg.network.dns?.nameservers ?? [],
                  queryTimeoutMs: baseCfg.network.dns?.queryTimeoutMs ?? 5000,
                },
              }
            : {}),
          ...(overrides.proxy ? { proxy: overrides.proxy } : {}),
        },
        ...(overrides.logLevel !== undefined ? { logLevel: overrides.logLevel } : {}),
        ...(overrides.pullPolicy !== undefined ? { pullPolicy: overrides.pullPolicy } : {}),
        security: restoration ? baseCfg.security : (overrides.security ?? baseCfg.security),
        maxDurationSeconds: overrides.maxDurationSeconds ?? baseCfg.maxDurationSeconds,
        idleTimeoutSeconds: overrides.idleTimeoutSeconds ?? baseCfg.idleTimeoutSeconds,
        replace: false,
      };

      const store = overrides.snapshotStore ?? ckpt?.store ?? sourceOptions?.snapshotStore ?? (await Checkpoint.defaultStore());
      const storeKey = ckpt ? ckpt.storeKey : String(seed);
      const baseOpts: SandboxOptions = {
        ...(overrides.runtimeOptions ?? {}),
        ...(sourceOptions ?? {}),
        name: mergedCfg.name,
        hostname: mergedCfg.hostname,
        cpus: mergedCfg.cpus,
        memoryMiB: mergedCfg.memoryMib,
        maxCpus: mergedCfg.maxCpus,
        maxMemoryMiB: mergedCfg.maxMemoryMib,
        image: overrides.image ?? sourceOptions?.image ?? overrides.runtimeOptions?.image ?? baseCfg.image,
        ...(overrides.rootDisk ? { rootDisk: overrides.rootDisk } : {}),
        ...(overrides.runtimeShare ? { runtimeShare: overrides.runtimeShare } : {}),
        ...(overrides.worker !== undefined ? { worker: overrides.worker } : {}),
        ...(mergedMounts ? { mounts: mergedMounts } : {}),
        ...(overrides.runtimeOptions?.onConsole ? { onConsole: overrides.runtimeOptions.onConsole } : {}),
        ...(overrides.runtimeOptions?.onProgress ? { onProgress: overrides.runtimeOptions.onProgress } : {}),
        snapshotStore: store,
        config: mergedCfg,
      };
      if (overrides.disableNetwork) {
        // Unkernel requires the restored VM to keep the same PCI device topology as
        // the snapshot. If a known parent snapshot had virtio-net attached, keep a
        // zero-egress drop-all backend so the guest cannot reach the host network.
        baseOpts.net = restoration && baseCfg.network.enabled ? createDropAllNetBackend() : undefined;
      }

      return Sandbox.restoreFromStore(baseOpts, store, storeKey, mergedCfg, true, startGen);
    });
  }

  /** @internal */
  static async restoreFromStore(
    options: SandboxOptions,
    store: SnapshotStore,
    storeKey: string,
    config: SandboxConfig,
    retainRestoreStore = true,
    expectedGen?: number,
  ): Promise<Sandbox> {
    const startGen = expectedGen ?? getCatalogGeneration();
    const name = config.name;
    return reserveSandbox(name, async () => {
      if (startGen !== getCatalogGeneration()) {
        throw new Error("catalog store changed while operation was in flight");
      }
      const existingRec = defaultRuntime.sandboxes.get(name);
      if (
        existingRec &&
        existingRec.sandbox &&
        (existingRec.status === "running" || existingRec.status === "paused") &&
        !config.replace
      ) {
        throw new SandboxAlreadyExistsError(name);
      }
      const snapshot = await loadRawWasmSnapshot(store, storeKey);
      if (!snapshot) throw new SnapshotNotFoundError(storeKey);
      return Sandbox.createReserved(
        {
          ...options,
          ...(retainRestoreStore ? { snapshotStore: store } : {}),
          restore: snapshot,
        },
        true,
        config,
        startGen,
      );
    });
  }

  /** @internal */
  static async createFromOptions(
    rawOptions: SandboxOptions,
    isRestore: boolean,
    explicitConfig?: SandboxConfig,
    expectedGen?: number,
  ): Promise<Sandbox> {
    const startGen = expectedGen ?? getCatalogGeneration();
    const name = explicitConfig?.name ?? rawOptions.config?.name ?? rawOptions.name ?? rawOptions.hostname ?? "sandbox";
    return reserveSandbox(name, async () => {
      await ensureCatalogHydrated();
      if (startGen !== getCatalogGeneration()) {
        throw new Error("catalog store changed while operation was in flight");
      }
      return Sandbox.createReserved(rawOptions, isRestore, explicitConfig, startGen);
    });
  }

  private static async createReserved(
    rawOptions: SandboxOptions,
    isRestore: boolean,
    explicitConfig?: SandboxConfig,
    expectedGen?: number,
  ): Promise<Sandbox> {
    const startGen = expectedGen ?? getCatalogGeneration();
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

    if (config.recordEvents && config.recordEvents.length > 0) {
      throw new UnsupportedError(
        "recordEvents is only supported on local Linux and macOS native runtimes, not on the Wasm runtime",
      );
    }
    validateWasmRootDisk(config, options);
    const snapshotAttachment =
      isRestore && options.restore ? wasmSnapshotAttachments.get(options.restore) : undefined;
    if (isRestore) {
      verifyRestoredSecurityProfile(config.security, snapshotAttachment?.security);
    }
    const restoredOwnedShares = isRestore
      ? (options.ownedShareSnapshots ?? snapshotAttachment?.ownedShares)
      : undefined;
    const restoredTopology = isRestore
      ? (options.mountTopology ?? snapshotAttachment?.mountTopology)
      : undefined;
    const resolvedRestoreTags = restoredTopology
      ? resolveRestoredMountTags(options.mounts ?? [], config.volumes, restoredTopology)
      : null;

    const pendingNamedCreates = new Map<string, { kind: "dir" | "disk"; quotaMib: number | null }>();
    for (const vol of config.volumes) {
      validateWasmVolumeMount(vol, options.hostShareResolver);
      if (vol.kind === "named") {
        Volume.validateMountShare(vol, pendingNamedCreates);
      }
    }

    const existingRec = defaultRuntime.sandboxes.get(config.name);
    if (existingRec && existingRec.sandbox && (existingRec.status === "running" || existingRec.status === "paused")) {
      if (config.replace) {
        const budget = config.replaceTimeoutMs;
        if (budget === 0) {
          await existingRec.sandbox.kill();
        } else {
          try {
            await existingRec.sandbox.stopWithTimeout(budget ?? 10_000);
          } catch (err) {
            if (err instanceof StopTimeoutError) {
              await existingRec.sandbox.kill();
            } else {
              throw err;
            }
          }
        }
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

    const mountTopology: CapturedMountTopologyEntry[] = [];

    // Explicit SandboxMount entries (MemoryShare / OpfsShare / NativeBridgeShare / SingleFileShare).
    const customMounts = options.mounts ?? [];
    for (let i = 0; i < customMounts.length; i++) {
      const mount = customMounts[i]!;
      const tag = resolvedRestoreTags ? resolvedRestoreTags.customTags[i]! : mount.tag;
      shares.set(tag, mount.share);
      const flags = {
        readonly: Boolean(mount.readonly ?? mount.share.readonly),
        noexec: Boolean(mount.noexec),
        nosuid: Boolean(mount.nosuid),
        nodev: Boolean(mount.nodev),
      };
      mountTopology.push({
        tag,
        guest: mount.guestPath,
        kind: mount.singleFile ? "file" : "share",
        source: "custom",
        ...(mount.singleFile ? { singleFile: mount.singleFile.filename } : {}),
        ...flags,
      });
      if (mount.singleFile) {
        fileMounts.push({
          tag,
          filename: mount.singleFile.filename,
          guest_path: mount.guestPath,
          flags,
        });
      } else {
        dirMounts.push({
          tag,
          guest_path: mount.guestPath,
          flags,
        });
      }
    }

    // Standard `.volume(guestPath, MountBuilder)` mounts.
    let volMountIdx = 0;
    const ownedShares = new Map<string, ShareBackend>();
    for (let i = 0; i < config.volumes.length; i++) {
      const vol = config.volumes[i]!;
      const tag = resolvedRestoreTags ? resolvedRestoreTags.volumeTags[i]! : `vol_${volMountIdx++}`;
      validateWasmVolumeMount(vol, options.hostShareResolver);
      let share: ShareBackend;
      if (vol.kind === "named") {
        share = await Volume.ensureMountShare(vol, startGen);
      } else if (vol.kind === "owned" || vol.kind === "tmpfs") {
        share = new MemoryShare();
        const captured = restoredOwnedShares?.[vol.guest];
        if (captured && captured.length > 0) {
          await populateShareTree(share, captured);
        }
        ownedShares.set(vol.guest, share);
      } else {
        share = options.hostShareResolver!(vol.host!, vol.readonly);
      }
      if (vol.overrideUid !== undefined && vol.overrideGid !== undefined) {
        share = wrapShareOwnerOverride(share, vol.overrideUid, vol.overrideGid);
      }
      const volFlags = {
        readonly: Boolean(vol.readonly || share.readonly),
        noexec: Boolean(vol.noexec),
        nosuid: Boolean(vol.nosuid),
        nodev: Boolean(vol.nodev),
      };
      mountTopology.push({
        tag,
        guest: vol.guest,
        kind: vol.kind,
        source: "volume",
        ...volFlags,
        ...(vol.overrideUid !== undefined ? { overrideUid: vol.overrideUid } : {}),
        ...(vol.overrideGid !== undefined ? { overrideGid: vol.overrideGid } : {}),
      });
      shares.set(tag, share);
      dirMounts.push({
        tag,
        guest_path: vol.guest,
        flags: volFlags,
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
              : {
                  kind: "tmpfs",
                  size_mib:
                    options.upperTmpfsSizeMiB ??
                    config.rootDisk?.sizeMib ??
                    config.imageConfig?.rootDisk?.sizeMib ??
                    64,
                },
          },
          dir_mounts: dirMounts,
          file_mounts: fileMounts,
          hostname: config.hostname,
          security_profile: config.security === "restricted" ? "restricted" : "default",
        };
        if (config.init) {
          bootstrap.handoff_init = {
            cmd: config.init.cmd,
            args: [...config.init.args],
            ...(config.workdir ? { cwd: config.workdir } : {}),
            env: Object.entries(config.init.env).map(([key, value]) => ({ key, value })),
          };
        }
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

      const appliedSecurityProfile = (readyPayload as Record<string, unknown> | null)
        ?.applied_security_profile;
      verifyAppliedSecurityProfile(config.security, appliedSecurityProfile, isRestore);

      const prologue = new Uint8Array(8);
      const view = new DataView(prologue.buffer);
      view.setUint32(0, 1);
      view.setUint32(4, 0x7fffffff);

      const prefix = new Uint8Array(prologue.length + readyFrameBytes!.length);
      prefix.set(prologue, 0);
      prefix.set(readyFrameBytes!, prologue.length);

      const client = await AgentClient.connectTransport(new PrefixedByteTransport(prefix, transport));
      let activeClient: AgentClient | null = client;
      let createdSandbox: Sandbox | null = null;
      const prevRecord = defaultRuntime.sandboxes.get(config.name);
      let publishedRecord: RegistryRecord | null = null;
      try {
        const id = `sbx-${defaultRuntime.sandboxIdSeq++}`;
        const createdAt = new Date();
        const secretEnv = networkBootstrap?.secretEnv ?? wasmNetSession?.guestSecretEnv();
        const normalizedVolumes = config.volumes.map((vol) =>
          vol.kind === "named" && vol.namedMode === "create"
            ? { ...vol, namedMode: "existing" as const }
            : vol,
        );
        const retainedConfig: SandboxConfig = normalizedVolumes.some((v, idx) => v !== config.volumes[idx])
          ? { ...config, volumes: normalizedVolumes }
          : config;
        const {
          ownedShareSnapshots: _consumedSnapshots,
          mountTopology: _consumedTopology,
          ...restOptions
        } = options;
        const retainedOptions: SandboxOptions = { ...restOptions, config: retainedConfig };
        const sandbox = new Sandbox(
          id,
          retainedConfig,
          retainedOptions,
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
          ownedShares,
          mountTopology,
        );
        createdSandbox = sandbox;
        activeVmForTerminate = vm;

        vm.onOutput((chunk) => {
          sandbox.appendLog("output", textDecoder.decode(chunk));
          options.onConsole?.(chunk);
        });

        if (!isRestore && retainedConfig.patches.length > 0) {
          await applyGuestPatches(client, sandbox.fs(), retainedConfig.patches);
        }

        await withCatalogMutation(async () => {
          const rec: RegistryRecord = {
            id,
            name: retainedConfig.name,
            options: retainedOptions,
            config: retainedConfig,
            createdAt,
            updatedAt: createdAt,
            lastFailureMessage: null,
            sandbox,
            status: "running",
            catalogGeneration: startGen,
          };
          defaultRuntime.sandboxes.set(retainedConfig.name, rec);
          publishedRecord = rec;
          try {
            await persistCatalogDirect(startGen);
          } catch (persistErr) {
            if (getCatalogGeneration() === startGen && defaultRuntime.sandboxes.get(retainedConfig.name) === rec) {
              if (prevRecord) defaultRuntime.sandboxes.set(retainedConfig.name, prevRecord);
              else defaultRuntime.sandboxes.delete(retainedConfig.name);
            }
            publishedRecord = null;
            throw persistErr;
          }
        }, startGen);

        activeClient = null;
        return sandbox;
      } catch (postClientErr) {
        if (createdSandbox) {
          createdSandbox.clearTimers();
          for (const stream of createdSandbox.logStreams) stream.close();
          createdSandbox.setStatus("stopped");
        }
        if (
          getCatalogGeneration() === startGen &&
          publishedRecord &&
          defaultRuntime.sandboxes.get(config.name) === publishedRecord
        ) {
          if (prevRecord) defaultRuntime.sandboxes.set(config.name, prevRecord);
          else defaultRuntime.sandboxes.delete(config.name);
        }
        if (activeClient) await activeClient.close().catch(() => {});
        throw postClientErr;
      }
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
    const out = await handle.collect();
    if (out.stdoutBytes().length > 0) this.appendLog("stdout", out.stdout());
    if (out.stderrBytes().length > 0) this.appendLog("stderr", out.stderr());
    return out;
  }

  async execWith(
    cmd: string,
    configure: (b: ExecOptionsBuilder) => ExecOptionsBuilder,
  ): Promise<ExecOutput> {
    const handle = await this.execStreamWith(cmd, configure);
    const out = await handle.collect();
    if (out.stdoutBytes().length > 0) this.appendLog("stdout", out.stdout());
    if (out.stderrBytes().length > 0) this.appendLog("stderr", out.stderr());
    return out;
  }

  async execStream(cmd: string, args: CommandArgs = []): Promise<ExecHandle> {
    const client = this.requireClient();
    this.resetIdleTimer();
    const argList = normalizeCommandArgs(args);
    const builder = this.applyDefaultRlimits(new ExecOptionsBuilder()).args(argList);
    return startExecStream(client, cmd, builder.build(this.execDefaults()));
  }

  async execStreamWith(
    cmd: string,
    configure: (b: ExecOptionsBuilder) => ExecOptionsBuilder,
  ): Promise<ExecHandle> {
    const client = this.requireClient();
    this.resetIdleTimer();
    const builder = configure(this.applyDefaultRlimits(new ExecOptionsBuilder()));
    return startExecStream(client, cmd, builder.build(this.execDefaults()));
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
    const argList = normalizeCommandArgs(args);
    const handle = await this.execStream(cmd, argList);
    const id = `job-${defaultRuntime.jobIdSeq++}`;
    const job = new Job(id, this._runtimeBootId, [cmd, ...argList], false, handle);
    this.jobs.set(id, job);
    return job;
  }

  async execDetachedWith(
    cmd: string,
    configure: (b: ExecOptionsBuilder) => ExecOptionsBuilder,
  ): Promise<Job> {
    const client = this.requireClient();
    const builder = configure(this.applyDefaultRlimits(new ExecOptionsBuilder().stdinPipe()));
    const built = builder.build(this.execDefaults());
    const handle = await startExecStream(client, cmd, built);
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
    let filtered = opts.includeAll
      ? all
      : all.filter((j) => j.state === "starting" || j.state === "running");
    if (opts.after !== undefined) {
      const idx = filtered.findIndex((j) => j.id === opts.after);
      filtered = idx >= 0 ? filtered.slice(idx + 1) : [];
    }
    const page = filtered.slice(0, opts.pageSize);
    const nextCursor = filtered.length > opts.pageSize ? (page[page.length - 1]?.id ?? null) : null;
    return { items: page, nextCursor };
  }

  // -- Filesystem (exact match with `microsandbox`) -----------------------

  fs(): SandboxFsOps {
    return new SandboxFsOps(this.requireClient());
  }

  // -- Observability: info, status, config, logs, metrics, ping, touch ----

  async info(): Promise<SandboxInfo> {
    return {
      id: this.id,
      name: this.name,
      status: this._status,
      lastFailureMessage: this._lastFailureMessage,
      createdAt: this._createdAt.toISOString(),
      updatedAt: this._updatedAt.toISOString(),
    };
  }

  async status(): Promise<SandboxStatus> {
    return this._status;
  }

  async lastFailureMessage(): Promise<string | null> {
    return this._lastFailureMessage;
  }

  async ensureRunning(): Promise<void> {
    if (this._status === "running") return;
    if (this._status === "paused") {
      await this.resume();
      return;
    }
    throw new SandboxNotRunningError(this.name);
  }

  async waitForStatus(status: SandboxStatus, timeoutMs?: number): Promise<void> {
    if (this._status === status) return;
    await new Promise<void>((resolve, reject) => {
      let timer: ReturnType<typeof setTimeout> | undefined;
      const listener = (next: SandboxStatus) => {
        if (next === status) {
          this._statusWaiters.delete(listener);
          if (timer !== undefined) clearTimeout(timer);
          resolve();
        }
      };
      this._statusWaiters.add(listener);
      if (timeoutMs !== undefined) {
        timer = setTimeout(() => {
          this._statusWaiters.delete(listener);
          reject(new StopTimeoutError(`timed out waiting for sandbox "${this.name}" status "${status}"`));
        }, timeoutMs);
      }
    });
  }

  async waitUntilStopped(timeoutMs?: number): Promise<void> {
    return this.waitForStatus("stopped", timeoutMs);
  }

  async config(): Promise<RedactedSandboxConfig> {
    return redactSandboxConfig(this._config);
  }

  private filterLogEntries(opts: {
    tail?: number;
    since?: Date;
    until?: Date;
    fromCursor?: string;
    sources?: readonly LogReadSource[];
  }): LogEntry[] {
    let entries = this.logBuffer.slice();
    if (opts.sources && opts.sources.length > 0 && !opts.sources.includes("all")) {
      const allowed = new Set<string>(opts.sources);
      entries = entries.filter((e) => allowed.has(e.source));
    }
    if (opts.since !== undefined) {
      const sinceMs = opts.since.getTime();
      entries = entries.filter((e) => e.timestamp.getTime() >= sinceMs);
    }
    if (opts.until !== undefined) {
      const untilMs = opts.until.getTime();
      entries = entries.filter((e) => e.timestamp.getTime() <= untilMs);
    }
    if (opts.fromCursor !== undefined) {
      const afterNum = Number(opts.fromCursor);
      entries = entries.filter((e) => Number(e.cursor) > afterNum);
    }
    if (opts.tail !== undefined && opts.tail >= 0) {
      entries = entries.slice(-opts.tail);
    }
    return entries;
  }

  async logs(opts: LogReadOptions = {}): Promise<LogEntry[]> {
    return this.filterLogEntries(opts);
  }

  async logStream(opts: LogStreamOptions = {}): Promise<LogStream> {
    const initial = this.filterLogEntries(opts);
    const stream = new LogStream(initial, () => {
      this.logStreams.delete(stream);
    });
    if (opts.follow === true) {
      this.logStreams.add(stream);
    } else {
      stream.close();
    }
    return stream;
  }

  async metrics(): Promise<SandboxMetrics> {
    this.requireClient();
    const stats = this.vm?.stats ? await this.vm.stats() : null;
    const memLimitBytes = this._memoryMib * 1024 * 1024;
    return {
      cpuPercent: 0,
      vcpuTimeNs: 0,
      memoryBytes: memLimitBytes,
      memoryLimitBytes: memLimitBytes,
      memoryAvailableBytes: null,
      memoryHostResidentBytes: null,
      diskReadBytes: Math.round(stats?.block?.bytesRead ?? 0),
      diskWriteBytes: Math.round(stats?.block?.bytesWritten ?? 0),
      upperUsedBytes: null,
      upperFreeBytes: null,
      upperHostAllocatedBytes: null,
      netRxBytes: Math.round(stats?.net?.rx ?? 0),
      netTxBytes: Math.round(stats?.net?.tx ?? 0),
      uptimeMs: Math.round(stats?.uptimeMs ?? Date.now() - this._bootTimeMs),
      timestamp: new Date(),
    };
  }

  async metricsStream(intervalMs: number): Promise<MetricsStream> {
    return new MetricsStream(() => this.metrics(), intervalMs);
  }

  async eventStream(_opts: EventStreamOptions = {}): Promise<AsyncIterable<SandboxEvent>> {
    throw new UnsupportedOperationError(
      "eventStream is only supported on local Linux and macOS native runtimes",
    );
  }

  async ping(): Promise<SandboxPingResult> {
    const start = Date.now();
    await this.fs().exists("/");
    return { name: this.name, latencyMs: Date.now() - start };
  }

  async touch(): Promise<SandboxTouchResult> {
    this.requireClient();
    this.resetIdleTimer();
    this._activitySeq++;
    return { name: this.name, activitySeq: this._activitySeq };
  }

  // -- Live modify, pause/resume, snapshots, fork & lifecycle -------------

  async modify(opts: ModifyOptions = {}): Promise<SandboxModificationPlan> {
    if (this._persistedOnly || this._status === "stopped") {
      throw new SandboxNotRunningError(this.name);
    }
    const policy: ModificationPolicy = opts.policy ?? "auto";
    const changes: PlannedChange[] = [];
    const conflicts: ModificationConflict[] = [];
    const warnings: string[] = [];
    const resizeStatus: { cpus?: number; memoryMib?: number } = {};

    if (opts.cpus !== undefined && opts.cpus !== this._cpus) {
      if (!this.vm.setCpus) {
        conflicts.push({ field: "cpus", message: "wasm runtime instance does not support live CPU hotplug" });
      } else {
        changes.push({ field: "cpus", disposition: "live", detail: `${this._cpus} -> ${opts.cpus}` });
      }
    }
    if (opts.memory !== undefined && opts.memory !== this._memoryMib) {
      if (!this.vm.setMemory) {
        conflicts.push({ field: "memory", message: "wasm runtime instance does not support live memory resize" });
      } else {
        changes.push({ field: "memory", disposition: "live", detail: `${this._memoryMib} -> ${opts.memory}` });
      }
    }
    if (opts.workdir !== undefined && opts.workdir !== this._config.workdir) {
      changes.push({ field: "workdir", disposition: "live" });
    }
    if (opts.env && Object.keys(opts.env).length > 0) {
      changes.push({ field: "env", disposition: "live" });
    }
    if (opts.envRemove && opts.envRemove.length > 0) {
      changes.push({ field: "envRemove", disposition: "live" });
    }
    if (opts.labels && Object.keys(opts.labels).length > 0) {
      changes.push({ field: "labels", disposition: "live" });
    }
    if (opts.labelsRemove && opts.labelsRemove.length > 0) {
      changes.push({ field: "labelsRemove", disposition: "live" });
    }
    if (opts.secrets && opts.secrets.length > 0) {
      if (!this.secretController) {
        conflicts.push({ field: "secrets", message: "sandbox does not have an active network secrets engine" });
      } else {
        for (const s of opts.secrets) {
          if (s.allowedHosts) {
            for (const h of s.allowedHosts) {
              if (!h.trim()) {
                throw new InvalidConfigError("secret allowed host cannot be empty");
              }
            }
          }
        }
        changes.push({ field: "secrets", disposition: "live" });
      }
    }
    if (opts.secretsRemove && opts.secretsRemove.length > 0) {
      if (!this.secretController) {
        conflicts.push({ field: "secretsRemove", message: "sandbox does not have an active network secrets engine" });
      } else {
        changes.push({ field: "secretsRemove", disposition: "live" });
      }
    }

    if (opts.dryRun || conflicts.length > 0) {
      if (conflicts.length > 0 && !opts.dryRun) {
        throw new UnsupportedError(conflicts.map((c) => c.message).join("; "));
      }
      return {
        sandbox: this.name,
        status: this._status,
        applied: false,
        policy,
        changes,
        conflicts,
        warnings,
        resizeStatus: null,
      };
    }

    if (opts.cpus !== undefined && opts.cpus !== this._cpus) {
      const actual = await this.machine.controlHandle().setCpus(opts.cpus);
      this._cpus = actual;
      this.updateConfig({ cpus: actual });
      resizeStatus.cpus = actual;
    }
    if (opts.memory !== undefined && opts.memory !== this._memoryMib) {
      const actual = await this.machine.controlHandle().setMemory(opts.memory);
      this._memoryMib = actual;
      this.updateConfig({ memoryMib: actual });
      resizeStatus.memoryMib = actual;
    }
    if (opts.workdir !== undefined) {
      this.defaultCwd = opts.workdir;
      this.updateConfig({ workdir: opts.workdir });
    }
    if (opts.env || opts.envRemove) {
      const nextEnv = { ...this._config.env, ...(opts.env ?? {}) };
      for (const k of opts.envRemove ?? []) {
        delete nextEnv[k];
        this.defaultEnv.delete(k);
      }
      for (const [k, v] of Object.entries(opts.env ?? {})) {
        this.defaultEnv.set(k, v);
      }
      this.updateConfig({ env: nextEnv });
    }
    if (opts.labels || opts.labelsRemove) {
      const nextLabels = { ...this._config.labels, ...(opts.labels ?? {}) };
      for (const k of opts.labelsRemove ?? []) delete nextLabels[k];
      this.updateConfig({ labels: nextLabels });
    }
    if (opts.secrets && opts.secrets.length > 0 && this.secretController) {
      let nextSecrets = [...this._config.network.secrets];
      for (const spec of opts.secrets) {
        if (spec.value !== undefined) {
          await this.secretController.rotateSecret(spec.envVar, spec.value);
          nextSecrets = nextSecrets.map((s) => (s.envVar === spec.envVar ? { ...s, value: spec.value! } : s));
        }
        if (spec.allowedHosts !== undefined) {
          const normalized = spec.allowedHosts.map((h) => h.trim());
          await this.secretController.setSecretAllowedHosts(spec.envVar, normalized);
          const hasWildcardAny = normalized.some((h) => h === "*");
          const filtered = normalized.filter((h) => h !== "*");
          nextSecrets = nextSecrets.map((s) =>
            s.envVar === spec.envVar
              ? {
                  ...s,
                  allowedHosts: filtered,
                  allowedHostPatterns: [],
                  allowAnyHost: hasWildcardAny,
                }
              : s,
          );
        }
      }
      this.updateSecrets(nextSecrets);
    }
    if (opts.secretsRemove && opts.secretsRemove.length > 0 && this.secretController) {
      let nextSecrets = [...this._config.network.secrets];
      for (const name of opts.secretsRemove) {
        await this.secretController.removeSecret(name);
        nextSecrets = nextSecrets.filter((s) => s.envVar !== name);
      }
      this.updateSecrets(nextSecrets);
    }
    await persistCatalog();

    return {
      sandbox: this.name,
      status: this._status,
      applied: true,
      policy,
      changes,
      conflicts,
      warnings,
      resizeStatus:
        resizeStatus.cpus !== undefined || resizeStatus.memoryMib !== undefined
          ? resizeStatus
          : null,
    };
  }

  /** Pause the running sandbox in memory without destroying its VM state (matching `microsandbox`). */
  async pause(_options: { guestFlush?: GuestFlush } = {}): Promise<void> {
    if (this._status === "paused") return;
    if (this._status !== "running") throw new SandboxNotRunningError(this.name);
    if (typeof this.vm?.snapshot !== "function") {
      throw new UnsupportedError("wasm runtime instance does not support pausing");
    }
    let releaseHold!: (decision: "continue" | "stop") => void;
    const holdPromise = new Promise<"continue" | "stop">((resolve) => {
      releaseHold = resolve;
    });
    let markParked!: () => void;
    let failParked!: (err: unknown) => void;
    const parkedPromise = new Promise<void>((resolve, reject) => {
      markParked = resolve;
      failParked = reject;
    });
    const done = this.vm
      .snapshot({
        commit: () => {
          markParked();
        },
        hold: () => holdPromise,
      })
      .then(
        () => undefined,
        (err) => {
          failParked(err);
          throw err;
        },
      );
    done.catch(() => {});
    await parkedPromise;
    this._pauseController = { release: releaseHold, done };
    this.setStatus("paused");
  }

  /** Resume a paused sandbox in place (matching `microsandbox`). */
  async resume(): Promise<void> {
    if (this._status === "running") return;
    if (this._status !== "paused" || !this._pauseController) {
      throw new SandboxNotRunningError(this.name);
    }
    const ctrl = this._pauseController;
    this._pauseController = null;
    ctrl.release("continue");
    await ctrl.done;
    this.setStatus("running");
    this.resetIdleTimer();
  }

  async snapshot(group: string): Promise<SnapshotCreateResult> {
    return this.snapshotWith(group, (o) => o);
  }

  async checkpoint(name: string): Promise<Checkpoint> {
    const res = await this.snapshotWith(this.name, (o) => o.name(name));
    return res.checkpoint;
  }

  private async captureOwnedShares(): Promise<Record<string, CapturedShareNode[]> | undefined> {
    if (!this.ownedShares || this.ownedShares.size === 0) return undefined;
    const captured: Record<string, CapturedShareNode[]> = {};
    for (const [guestPath, share] of this.ownedShares.entries()) {
      captured[guestPath] = await captureShareTree(share);
    }
    return captured;
  }

  private async captureEncodedEnvelope(): Promise<{
    encoded: Uint8Array;
    ownedShareSnapshots?: Record<string, CapturedShareNode[]>;
    topology: readonly CapturedMountTopologyEntry[];
  }> {
    this.requireClient();
    const topology = this.mountTopology ?? [];
    let ownedShareSnapshots: Record<string, CapturedShareNode[]> | undefined;
    let kernelBytes: Uint8Array;
    if (this.ownedShares && this.ownedShares.size > 0 && typeof this.vm?.snapshot === "function") {
      // Park the guest at a consistent point while capturing owned/tmpfs shares, then resume
      // cleanly (`hold: () => "continue"`) so memory/rootfs and 9P shares are atomic.
      const snap = await this.vm.snapshot({
        commit: async () => {
          ownedShareSnapshots = await this.captureOwnedShares();
        },
        hold: () => "continue",
      });
      kernelBytes = encodeSnapshot(snap);
    } else {
      kernelBytes = (await this.machine.controlHandle().snapshot()).encode();
      ownedShareSnapshots = await this.captureOwnedShares();
    }
    const encoded = encodeWasmSnapshotEnvelope(
      kernelBytes,
      ownedShareSnapshots,
      topology,
      this._config.security,
    );
    return { encoded, ownedShareSnapshots, topology };
  }

  async snapshotWith(
    group: string,
    configure: (options: SnapshotCaptureOptions) => SnapshotCaptureOptions,
  ): Promise<SnapshotCreateResult> {
    const opts = configure(new SnapshotCaptureOptions());
    return captureSnapshot(group, opts, async () => {
      const config = this._config;
      const storeKey = `snap-${group}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
      const { encoded, ownedShareSnapshots, topology } = await this.captureEncodedEnvelope();
      const store = await this.resolveSnapshotStore();
      const {
        restore: _restore,
        config: _initial,
        ownedShareSnapshots: _prevOwned,
        mountTopology: _prevTopology,
        ...restSourceOptions
      } = this._options;
      const sourceOptions: SandboxOptions = {
        ...restSourceOptions,
        ...(ownedShareSnapshots ? { ownedShareSnapshots } : {}),
        mountTopology: topology,
      };
      return { config, sourceOptions, sourceSandbox: this.name, store, storeKey, encoded };
    });
  }

  async fork(newName: string, _options: ForkOptions = {}): Promise<Sandbox> {
    const existingRec = defaultRuntime.sandboxes.get(newName);
    if (existingRec && existingRec.sandbox && (existingRec.status === "running" || existingRec.status === "paused")) {
      throw new SandboxAlreadyExistsError(newName);
    }
    const { encoded, ownedShareSnapshots, topology } = await this.captureEncodedEnvelope();
    const ephemeralStore = new MemorySnapshotStore();
    const key = `fork-${this.name}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    await ephemeralStore.save(key, encoded);
    const mergedCfg: SandboxConfig = {
      ...this._config,
      name: newName,
      replace: false,
    };
    const {
      restore: _restore,
      config: _initial,
      ownedShareSnapshots: _prevOwned,
      mountTopology: _prevTopology,
      ...restSourceOptions
    } = this._options;
    return Sandbox.restoreFromStore(
      {
        ...restSourceOptions,
        name: newName,
        snapshotStore: this._snapshotStore,
        ...(ownedShareSnapshots ? { ownedShareSnapshots } : {}),
        mountTopology: topology,
        config: mergedCfg,
      },
      ephemeralStore,
      key,
      mergedCfg,
      false,
    );
  }

  async forkMany(names: readonly string[], _options: ForkOptions = {}): Promise<ForkOutcome[]> {
    const { encoded, ownedShareSnapshots, topology } = await this.captureEncodedEnvelope();
    const ephemeralStore = new MemorySnapshotStore();
    const key = `forkmany-${this.name}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    await ephemeralStore.save(key, encoded);
    const {
      restore: _restore,
      config: _initial,
      ownedShareSnapshots: _prevOwned,
      mountTopology: _prevTopology,
      ...restSourceOptions
    } = this._options;
    const outcomes: ForkOutcome[] = [];
    for (const newName of names) {
      try {
        const mergedCfg: SandboxConfig = { ...this._config, name: newName, replace: false };
        const sandbox = await Sandbox.restoreFromStore(
          {
            ...restSourceOptions,
            name: newName,
            snapshotStore: this._snapshotStore,
            ...(ownedShareSnapshots ? { ownedShareSnapshots } : {}),
            mountTopology: topology,
            config: mergedCfg,
          },
          ephemeralStore,
          key,
          mergedCfg,
          false,
        );
        outcomes.push({ name: newName, sandbox });
      } catch (err) {
        outcomes.push({
          name: newName,
          error: err instanceof Error ? err : new Error(String(err)),
        });
      }
    }
    return outcomes;
  }

  private updateConfig(patch: Partial<SandboxConfig>): void {
    this._config = { ...this._config, ...patch };
    this._updatedAt = new Date();
    const record = defaultRuntime.sandboxes.get(this.name);
    if (record?.sandbox === this) {
      defaultRuntime.sandboxes.set(this.name, {
        ...record,
        config: this._config,
        updatedAt: this._updatedAt,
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

  /** Stop and boot a fresh sandbox with the same configuration. */
  async restart(options: RestartOptions = {}): Promise<Sandbox> {
    if (options.force) {
      await this.kill();
    } else if (options.timeoutMs !== undefined) {
      await this.stopWithTimeout(options.timeoutMs);
    } else {
      await this.stop();
    }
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

  /** Request graceful shutdown without waiting for exit. */
  async requestStop(): Promise<void> {
    if (this._status === "stopped") return;
    this.clearTimers();
    for (const stream of this.logStreams) stream.close();
    if (this._pauseController) {
      const ctrl = this._pauseController;
      this._pauseController = null;
      this.setStatus("draining");
      ctrl.release("stop");
      void ctrl.done
        .catch(() => {})
        .then(async () => {
          if (this._status === "stopped") return;
          await this.machine.stop().catch(() => {});
          this.netCloser?.close?.();
          await this.client.close().catch(() => {});
          this.setStatus("stopped");
        });
      return;
    }
    this.setStatus("draining");
    const stream = await this.client.openStream(typedMessage(MSG_CORE_SHUTDOWN, {}));
    stream.close();
    void this.machine.exited
      .catch(() => {})
      .then(async () => {
        if (this._status === "stopped") return;
        await this.machine.stop().catch(() => {});
        this.netCloser?.close?.();
        await this.client.close().catch(() => {});
        this.setStatus("stopped");
      });
  }

  private async stopInternal(timeoutMs?: number, throwOnTimeout = false): Promise<void> {
    if (this._status === "stopped") return;
    this.clearTimers();
    for (const stream of this.logStreams) stream.close();
    if (this._pauseController) {
      const ctrl = this._pauseController;
      this._pauseController = null;
      ctrl.release("stop");
      await ctrl.done.catch(() => {});
      await this.machine.stop();
      this.netCloser?.close?.();
      await this.client.close().catch(() => {});
      this.setStatus("stopped");
      return;
    }
    this.setStatus("draining");
    let timer: ReturnType<typeof setTimeout> | undefined;
    let timedOut = false;
    try {
      const stream = await this.client.openStream(typedMessage(MSG_CORE_SHUTDOWN, {}));
      stream.close();
      if (timeoutMs !== undefined) {
        const res = await Promise.race([
          this.machine.exited.then(() => "exited" as const),
          new Promise<"timeout">((resolve) => {
            timer = setTimeout(() => resolve("timeout"), timeoutMs);
          }),
        ]);
        timedOut = res === "timeout";
      } else {
        await Promise.race([
          this.machine.exited,
          new Promise<void>((resolve) => {
            timer = setTimeout(resolve, 5000);
          }),
        ]);
      }
    } finally {
      if (timer !== undefined) clearTimeout(timer);
      if (timedOut && throwOnTimeout) {
        // Leave force-stop to caller / kill(), matching desktop StopTimeoutError semantics.
      } else {
        await this.machine.stop();
        this.netCloser?.close?.();
        await this.client.close().catch(() => {});
        this.setStatus("stopped");
      }
    }
    if (timedOut && throwOnTimeout) {
      throw new StopTimeoutError(`sandbox "${this.name}" did not stop within ${timeoutMs}ms`);
    }
  }

  /** Gracefully power off the sandbox and release all host listeners. */
  async stop(): Promise<void> {
    await this.stopInternal(undefined, false);
  }

  /** Gracefully power off the sandbox, throwing `StopTimeoutError` if `timeoutMs` elapses. */
  async stopWithTimeout(timeoutMs: number): Promise<void> {
    if (timeoutMs <= 0) {
      throw new StopTimeoutError(`sandbox "${this.name}" did not stop within ${timeoutMs}ms`);
    }
    await this.stopInternal(timeoutMs, true);
  }

  /** Immediately terminate the sandbox without waiting for graceful shutdown. */
  async kill(): Promise<void> {
    if (this._status === "stopped") return;
    this.clearTimers();
    for (const stream of this.logStreams) stream.close();
    if (this._pauseController) {
      const ctrl = this._pauseController;
      this._pauseController = null;
      ctrl.release("stop");
      await ctrl.done.catch(() => {});
    }
    await this.machine.stop();
    this.netCloser?.close?.();
    await this.client.close().catch(() => {});
    this.setStatus("stopped");
  }

  /** Immediately terminate the sandbox with a timeout bound. */
  async killWithTimeout(_timeoutMs: number): Promise<void> {
    await this.kill();
  }

  /** Stop and remove this sandbox from the registry. */
  async destroy(options: DestroyOptions = {}): Promise<void> {
    if (options.force) {
      await this.kill();
    } else if (options.timeoutMs !== undefined) {
      await this.stopWithTimeout(options.timeoutMs);
    } else {
      await this.stop();
    }
    const rec = defaultRuntime.sandboxes.get(this.name);
    if (rec && rec.sandbox === this) {
      defaultRuntime.sandboxes.delete(this.name);
      await persistCatalog();
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.stop();
  }
}

registerSnapshotRestoreHook((seed) => Sandbox.restore(seed));

/** Low-level browser/mobile helper to decode a raw `MSBSNAP1` snapshot from `store`. */
export async function loadRawWasmSnapshot(
  store: SnapshotStore,
  id: string,
): Promise<KernelSnapshot | null> {
  const encoded = await store.load(id);
  if (!encoded) return null;
  return decodeWasmSnapshotBytes(encoded);
}

/** @internal */
export function verifyAppliedSecurityProfile(
  requested: SecurityProfile,
  applied: unknown,
  isRestore = false,
): void {
  const mkErr = (msg: string) =>
    isRestore ? new UnsupportedError(msg) : new BootStartError(msg);
  if (applied !== undefined && applied !== "default" && applied !== "restricted") {
    throw mkErr("guest agent reported a malformed applied_security_profile");
  }
  if (requested === "restricted" && applied !== "restricted") {
    const msg =
      applied === undefined
        ? 'cannot boot sandbox with security("restricted"): guest agent did not report applied_security_profile'
        : `cannot ${isRestore ? "restore" : "boot"} sandbox with security("restricted"): guest agent reported applied_security_profile="${applied}"`;
    throw mkErr(msg);
  }
  if (applied !== undefined && applied !== requested) {
    throw mkErr(
      `cannot ${isRestore ? "restore" : "boot"} sandbox with security("${requested}"): guest agent reported applied_security_profile="${applied}"`,
    );
  }
}

/** @internal */
export function verifyRestoredSecurityProfile(
  requested: SecurityProfile,
  captured: unknown,
): void {
  if (captured !== undefined && captured !== "default" && captured !== "restricted") {
    throw new UnsupportedError("snapshot envelope contains a malformed security profile");
  }
  if (requested === "restricted" && captured !== "restricted") {
    const msg =
      captured === undefined
        ? 'cannot restore sandbox with security("restricted"): snapshot has no recorded security profile'
        : `cannot restore snapshot with security("restricted"): snapshot was captured with security("${captured}")`;
    throw new UnsupportedError(msg);
  }
  if (captured !== undefined && captured !== requested) {
    throw new UnsupportedError(
      `cannot restore snapshot with security("${requested}"): snapshot was captured with security("${captured}")`,
    );
  }
}

function encodeWasmSnapshotEnvelope(
  kernelBytes: Uint8Array,
  ownedShares: Record<string, CapturedShareNode[]> | undefined,
  mountTopology: readonly CapturedMountTopologyEntry[],
  security: SecurityProfile,
): Uint8Array {
  const payload = Uint8Array.from(
    encode({
      kernel: kernelBytes,
      ...(ownedShares ? { ownedShares } : {}),
      mountTopology: [...mountTopology],
      security,
    }),
  );
  const out = new Uint8Array(WASM_SNAPSHOT_ENVELOPE_MAGIC.length + payload.length);
  out.set(WASM_SNAPSHOT_ENVELOPE_MAGIC, 0);
  out.set(payload, WASM_SNAPSHOT_ENVELOPE_MAGIC.length);
  return out;
}

function hasWasmSnapshotEnvelopeMagic(bytes: Uint8Array): boolean {
  if (bytes.length < WASM_SNAPSHOT_ENVELOPE_MAGIC.length) return false;
  for (let i = 0; i < WASM_SNAPSHOT_ENVELOPE_MAGIC.length; i++) {
    if (bytes[i] !== WASM_SNAPSHOT_ENVELOPE_MAGIC[i]) return false;
  }
  return true;
}

function decodeWasmSnapshotBytes(encoded: Uint8Array): KernelSnapshot {
  if (hasWasmSnapshotEnvelopeMagic(encoded)) {
    let envelope: {
      kernel?: Uint8Array;
      ownedShares?: Record<string, CapturedShareNode[]>;
      mountTopology?: CapturedMountTopologyEntry[];
      security?: unknown;
    };
    try {
      envelope = decode(encoded.subarray(WASM_SNAPSHOT_ENVELOPE_MAGIC.length)) as typeof envelope;
    } catch (err) {
      throw new Error(`corrupt wasm snapshot envelope: ${err instanceof Error ? err.message : String(err)}`);
    }
    if (!(envelope?.kernel instanceof Uint8Array)) {
      throw new Error("not a wasm snapshot");
    }
    if (
      envelope.security !== undefined &&
      envelope.security !== "default" &&
      envelope.security !== "restricted"
    ) {
      throw new Error("corrupt wasm snapshot envelope: invalid security profile");
    }
    const kernelSnap = decodeUnkernelSnapshot(new Uint8Array(envelope.kernel));
    wasmSnapshotAttachments.set(kernelSnap, {
      ...(envelope.ownedShares ? { ownedShares: envelope.ownedShares } : {}),
      ...(envelope.mountTopology ? { mountTopology: envelope.mountTopology } : {}),
      ...(envelope.security ? { security: envelope.security } : {}),
    });
    return kernelSnap;
  }
  return decodeUnkernelSnapshot(encoded);
}

function decodeUnkernelSnapshot(encoded: Uint8Array): KernelSnapshot {
  try {
    return decodeSnapshot(encoded);
  } catch (err) {
    if (err instanceof Error && err.constructor === Error && err.message === "not an unkernel snapshot") {
      throw new Error("not a wasm snapshot");
    }
    throw err;
  }
}

function assertRestoredMountFlagsMatch(
  guest: string,
  captured: CapturedMountTopologyEntry,
  requested: {
    readonly: boolean;
    noexec: boolean;
    nosuid: boolean;
    nodev: boolean;
    overrideUid?: number;
    overrideGid?: number;
  },
): void {
  const flagChecks: Array<["readonly" | "noexec" | "nosuid" | "nodev", boolean | undefined, boolean]> = [
    ["readonly", captured.readonly, requested.readonly],
    ["noexec", captured.noexec, requested.noexec],
    ["nosuid", captured.nosuid, requested.nosuid],
    ["nodev", captured.nodev, requested.nodev],
  ];
  for (const [flagName, capVal, reqVal] of flagChecks) {
    if (capVal !== undefined && capVal !== reqVal) {
      throw new UnsupportedError(
        `cannot change mount flag "${flagName}" on "${guest}" during snapshot restore (captured: ${capVal}, requested: ${reqVal})`,
      );
    }
  }
  if (
    (captured.overrideUid ?? undefined) !== (requested.overrideUid ?? undefined) ||
    (captured.overrideGid ?? undefined) !== (requested.overrideGid ?? undefined)
  ) {
    throw new UnsupportedError(
      `cannot change mount ownership override on "${guest}" during snapshot restore`,
    );
  }
}

function wrapShareOwnerOverride(share: ShareBackend, uid: number, gid: number): ShareBackend {
  return {
    get readonly() {
      return share.readonly;
    },
    async stat(parts) {
      const st = await share.stat(parts);
      return { ...st, uid, gid };
    },
    async readdir(parts) {
      const entries = await share.readdir(parts);
      return entries.map((e) => ({ ...e, stat: { ...e.stat, uid, gid } }));
    },
    open(parts, opts) {
      return share.open(parts, opts);
    },
    mkdir(parts, mode) {
      return share.mkdir(parts, mode);
    },
    unlink(parts, isDir) {
      return share.unlink(parts, isDir);
    },
    rename(oldParts, newParts) {
      return share.rename(oldParts, newParts);
    },
    ...(share.setattr
      ? {
          setattr(parts, attrs) {
            return share.setattr!(parts, attrs);
          },
        }
      : {}),
    ...(share.readlink
      ? {
          readlink(parts) {
            return share.readlink!(parts);
          },
        }
      : {}),
    ...(share.symlink
      ? {
          symlink(parts, target) {
            return share.symlink!(parts, target);
          },
        }
      : {}),
  };
}

function resolveRestoredMountTags(
  customMounts: readonly SandboxMount[],
  volumes: readonly VolumeMount[],
  capturedTopology: readonly CapturedMountTopologyEntry[],
): { customTags: string[]; volumeTags: string[] } {
  const capturedCustom = capturedTopology.filter((e) => e.source === "custom");
  const capturedVolumes = capturedTopology.filter((e) => e.source !== "custom");

  if (customMounts.length !== capturedCustom.length) {
    throw new InvalidConfigError(
      `snapshot restore custom mount topology mismatch: expected ${capturedCustom.length} mount(s) (${capturedCustom.map((e) => e.guest).join(", ")}), got ${customMounts.length}`,
    );
  }
  const customByGuest = new Map<string, CapturedMountTopologyEntry>();
  for (const entry of capturedCustom) {
    customByGuest.set(entry.guest, entry);
  }
  const matchedCustom = new Set<string>();
  const customTags: string[] = [];
  for (const mount of customMounts) {
    const entry = customByGuest.get(mount.guestPath);
    if (!entry) {
      throw new InvalidConfigError(
        `snapshot restore custom mount "${mount.guestPath}" does not match captured mount topology (${capturedCustom.map((e) => e.guest).join(", ")})`,
      );
    }
    const kind = mount.singleFile ? "file" : "share";
    if (entry.kind !== kind || (entry.singleFile ?? undefined) !== (mount.singleFile?.filename ?? undefined)) {
      throw new InvalidConfigError(
        `snapshot restore custom mount "${mount.guestPath}" does not match captured mount kind`,
      );
    }
    assertRestoredMountFlagsMatch(mount.guestPath, entry, {
      readonly: Boolean(mount.readonly ?? mount.share.readonly),
      noexec: Boolean(mount.noexec),
      nosuid: Boolean(mount.nosuid),
      nodev: Boolean(mount.nodev),
    });
    if (matchedCustom.has(mount.guestPath)) {
      throw new InvalidConfigError(`duplicate custom mount path "${mount.guestPath}" during restore`);
    }
    matchedCustom.add(mount.guestPath);
    customTags.push(entry.tag);
  }

  if (volumes.length !== capturedVolumes.length) {
    throw new InvalidConfigError(
      `snapshot restore mount topology mismatch: expected ${capturedVolumes.length} volume mount(s) (${capturedVolumes.map((e) => e.guest).join(", ")}), got ${volumes.length}`,
    );
  }
  const volByGuest = new Map<string, CapturedMountTopologyEntry>();
  for (const entry of capturedVolumes) {
    volByGuest.set(entry.guest, entry);
  }
  const matchedVols = new Set<string>();
  const volumeTags: string[] = [];
  for (const vol of volumes) {
    const entry = volByGuest.get(vol.guest);
    if (!entry) {
      throw new InvalidConfigError(
        `snapshot restore mount "${vol.guest}" does not match captured mount topology (${capturedVolumes.map((e) => e.guest).join(", ")})`,
      );
    }
    if (entry.kind !== vol.kind) {
      throw new InvalidConfigError(
        `snapshot restore mount "${vol.guest}" kind "${vol.kind}" does not match captured kind "${entry.kind}"`,
      );
    }
    assertRestoredMountFlagsMatch(vol.guest, entry, {
      readonly: Boolean(vol.readonly || (vol.kind === "named" && Volume.isShareReadonly(vol.name))),
      noexec: Boolean(vol.noexec),
      nosuid: Boolean(vol.nosuid),
      nodev: Boolean(vol.nodev),
      overrideUid: vol.overrideUid,
      overrideGid: vol.overrideGid,
    });
    if (matchedVols.has(vol.guest)) {
      throw new InvalidConfigError(`duplicate volume mount path "${vol.guest}" during restore`);
    }
    matchedVols.add(vol.guest);
    volumeTags.push(entry.tag);
  }
  return { customTags, volumeTags };
}

async function captureShareTree(
  share: ShareBackend,
  parts: readonly string[] = [],
): Promise<CapturedShareNode[]> {
  const entries = await share.readdir(parts);
  const nodes: CapturedShareNode[] = [];
  for (const entry of entries) {
    const child = [...parts, entry.name];
    if (entry.stat.kind === "dir") {
      nodes.push({
        kind: "dir",
        name: entry.name,
        mode: entry.stat.mode,
        children: await captureShareTree(share, child),
      });
    } else if (entry.stat.kind === "file") {
      const fh = await share.open(child, {
        read: true,
        write: false,
        create: false,
        truncate: false,
        append: false,
      });
      let data: Uint8Array;
      try {
        const raw = entry.stat.size > 0 ? await fh.read(0, entry.stat.size) : new Uint8Array(0);
        data = new Uint8Array(raw);
      } finally {
        await fh.close();
      }
      nodes.push({
        kind: "file",
        name: entry.name,
        mode: entry.stat.mode,
        data,
      });
    } else if (entry.stat.kind === "symlink" && share.readlink) {
      nodes.push({
        kind: "symlink",
        name: entry.name,
        target: await share.readlink(child),
      });
    }
  }
  return nodes;
}

async function populateShareTree(
  share: ShareBackend,
  nodes: readonly CapturedShareNode[],
  parts: readonly string[] = [],
): Promise<void> {
  for (const node of nodes) {
    const child = [...parts, node.name];
    if (node.kind === "dir") {
      await share.mkdir(child, node.mode);
      await populateShareTree(share, node.children, child);
    } else if (node.kind === "file") {
      const fh = await share.open(child, {
        read: false,
        write: true,
        create: true,
        truncate: true,
        append: false,
        mode: node.mode,
      });
      try {
        if (node.data.length > 0) {
          await fh.write(0, new Uint8Array(node.data));
        }
      } finally {
        await fh.close();
      }
      await share.setattr?.(child, { mode: node.mode }).catch(() => {});
    } else if (node.kind === "symlink" && share.symlink) {
      await share.symlink(child, node.target);
    }
  }
}

function rootDiskConfigsEqual(
  a: BuiltRootDiskConfig,
  b: BuiltRootDiskConfig,
): boolean {
  return (
    a.kind.toLowerCase() === b.kind.toLowerCase() &&
    (a.sizeMib ?? undefined) === (b.sizeMib ?? undefined) &&
    (a.path ?? undefined) === (b.path ?? undefined) &&
    (a.format?.toLowerCase() ?? undefined) === (b.format?.toLowerCase() ?? undefined) &&
    (a.fstype ?? undefined) === (b.fstype ?? undefined) &&
    (a.cloneStrategy?.toLowerCase() ?? undefined) === (b.cloneStrategy?.toLowerCase() ?? undefined)
  );
}

function validateWasmRootDisk(config: SandboxConfig, options: SandboxOptions): void {
  if (config.imageConfig?.kind === "bind") {
    throw new UnsupportedError("bind rootfs images are not supported on the wasm runtime");
  }
  if (config.imageConfig?.kind === "disk" && !options.rootDisk) {
    throw new UnsupportedError(
      'host disk rootfs image paths are not supported on the wasm runtime; supply a BlockDevice via imageWith((i) => i.blockDevice(...))',
    );
  }
  const topRd = config.rootDisk;
  const nestedRd = config.imageConfig?.rootDisk;
  if (topRd && nestedRd && !rootDiskConfigsEqual(topRd, nestedRd)) {
    throw new InvalidConfigError(
      "conflicting rootDisk declarations between rootDisk and imageConfig.rootDisk",
    );
  }
  const rd = topRd ?? nestedRd;
  if (!rd) return;
  if (config.imageConfig?.kind === "disk") {
    throw new InvalidConfigError("rootDisk is not supported with disk rootfs images");
  }
  const kind = rd.kind.toLowerCase();
  if (!options.upperDisk) {
    if (kind !== "tmpfs" || rd.path !== undefined) {
      throw new UnsupportedError(
        `persistent rootDisk backing (${rd.path ?? rd.kind}) is not supported on the wasm runtime without an explicit upperDisk BlockDevice`,
      );
    }
    if (rd.format !== undefined || rd.fstype !== undefined || rd.cloneStrategy !== undefined) {
      throw new UnsupportedError(
        "rootDisk format/fstype/cloneStrategy options are not supported for tmpfs rootDisk on the wasm runtime",
      );
    }
  } else if (kind === "tmpfs") {
    throw new UnsupportedError(
      "rootDisk tmpfs configuration cannot be combined with an explicit upperDisk BlockDevice",
    );
  }
}

function validateWasmVolumeMount(
  vol: VolumeMount,
  hostShareResolver?: SandboxOptions["hostShareResolver"],
): void {
  if ((vol.overrideUid !== undefined) !== (vol.overrideGid !== undefined)) {
    throw new InvalidConfigError(
      `mount "${vol.guest}" requires both overrideUid and overrideGid when setting ownership override`,
    );
  }
  if (
    vol.overrideUid !== undefined &&
    (!Number.isInteger(vol.overrideUid) || vol.overrideUid < 0 || vol.overrideUid > 0xffffffff)
  ) {
    throw new InvalidConfigError(`mount "${vol.guest}" overrideUid must be a valid u32`);
  }
  if (
    vol.overrideGid !== undefined &&
    (!Number.isInteger(vol.overrideGid) || vol.overrideGid < 0 || vol.overrideGid > 0xffffffff)
  ) {
    throw new InvalidConfigError(`mount "${vol.guest}" overrideGid must be a valid u32`);
  }
  if (vol.statVirtualization !== undefined || vol.hostPermissions !== undefined) {
    throw new UnsupportedError(
      `statVirtualization/hostPermissions mount options at "${vol.guest}" are not supported on the wasm runtime`,
    );
  }
  if (vol.kind === "named") {
    if (!vol.name) throw new InvalidConfigError(`named volume mount at ${vol.guest} requires a name`);
    if (vol.namedKind === "disk") {
      throw new UnsupportedError(
        `disk named volume "${vol.name}" at "${vol.guest}" is not supported on the wasm runtime`,
      );
    }
    if (vol.sizeMib !== undefined || vol.format !== undefined || vol.fstype !== undefined) {
      throw new UnsupportedError(
        `disk volume options (size/format/fstype) for named volume "${vol.name}" at "${vol.guest}" are not supported on the wasm runtime`,
      );
    }
    if (vol.quotaMib !== undefined && (!Number.isFinite(vol.quotaMib) || vol.quotaMib <= 0)) {
      throw new InvalidConfigError(
        `named volume "${vol.name}" quota must be a positive number of MiB`,
      );
    }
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

registerCatalogHooks({
  redactConfig: redactSandboxConfig,
  createPersistedSandbox: (rec) => Sandbox.fromPersistedRecord(rec),
  createHydratedVolumeShare: async (quotaMib) =>
    quotaMib !== null
      ? QuotaShare.fromShare(new MemoryShare(), quotaMib * 1024 * 1024)
      : new MemoryShare(),
});
