// Shared WebView JSON-RPC host (`msb.v1`) embedded inside Swift (`WKWebView`)
// and Kotlin (Android `WebView`) mobile SDKs — strictly zero `node:*` imports.

import {
  hasNativeJspi,
  installAsyncifyJspiPolyfill,
  isAsyncifyJspiActive,
} from "./asyncify-jspi.js";
import { base64ToBytes, bytesToBase64 } from "./base64.js";
import {
  NativeBridgeClient,
  createNativeBridgeNet,
  createNativeBridgeShare,
  createNativeBridgeSnapshotStore,
  openNativeNetworkSession,
  type NativeBridgeMessage,
  type NativeBridgeRequest,
  type NativeBridgeTransport,
} from "./bridge.js";
import {
  NetworkBuilder,
  type BuiltNetworkPolicy,
  type SandboxConfig,
} from "./builders.js";
import {
  InvalidConfigError,
  JobError,
  MicrosandboxError,
  SandboxNotFoundError,
  UnsupportedError,
  UnsupportedOperationError,
  type MicrosandboxErrorCode,
} from "./errors.js";
import type { ExecHandle, ExecOptionsBuilder, ExecOutput, ExecSink } from "./exec.js";
import { detectBrowserCapabilities, memoryRoDisk } from "./images.js";
import {
  Checkpoint,
  RestoreBuilder,
  SnapshotCaptureOptions,
  Volume,
  type Job,
  type LogReadSource,
  type LogStream,
  type MetricsStream,
  type RedactedSandboxConfig,
} from "./resources.js";
import { CatalogStore } from "./catalog.js";
import { getDefaultSnapshotStore } from "./snapshot.js";
import { Microsandbox } from "./config.js";
import { Sandbox, type ModifyOptions, type SecretModifySpec } from "./sandbox.js";
import type { SandboxOptions, SnapshotStore } from "./types.js";

export const BRIDGE_PROTOCOL_VERSION = "msb.v1";

/** Bidirectional JSON-RPC envelope between native mobile host and WebView runtime. */
export interface WebViewRpcRequest {
  id: number;
  method: string;
  params?: Record<string, unknown>;
}

export interface WebViewRpcResponse {
  id?: number;
  result?: unknown;
  error?: { code: string; message: string };
  event?: string;
  params?: Record<string, unknown>;
}

export interface WebViewHostChannel {
  /** Send a response, event, or native-service RPC request to the enclosing native app. */
  sendToNative(message: Record<string, unknown>): void;
  /** Subscribe to messages delivered from the enclosing native app. */
  onFromNative(handler: (message: Record<string, unknown>) => void): () => void;
}

export interface WebViewHostOptions {
  /** Base URL for local/bundled EROFS images (e.g. `"msb-app://local/images/"`). */
  defaultImageBaseUrl?: string;
  /** Default URL for `agentd-aarch64` (e.g. `"msb-app://local/agentd-aarch64"`). */
  defaultAgentdUrl?: string;
  /** Default URL for `unkernel.wasm` (e.g. `"msb-app://local/unkernel.wasm"`). */
  defaultKernelUrl?: string;
  /** Fallback Asyncify-transformed kernel URL when native JSPI is unavailable (iOS/macOS <= 26). */
  defaultAsyncifyKernelUrl?: string;
  /** Override `createKernel` (for testing). */
  createKernelImpl?: SandboxOptions["createKernelImpl"];
  /** Override `fetch` (for testing). */
  fetchImpl?: typeof fetch;
  /** Override rootDisk resolver (for testing with local Node files). */
  rootDiskResolver?: (config: SandboxConfig) => SandboxOptions["rootDisk"] | undefined;
  /** Override snapshot store (defaults to native bridge `store.*` store). */
  snapshotStore?: SnapshotStore;
  /** Override catalog store for persisting sandbox/volume/snapshot metadata across reloads. */
  catalogStore?: CatalogStore;
  /** When `true`, automatically persist catalog metadata inside `snapshotStore` (enabled by `attachWindowWebViewHost` for iOS/Android). */
  persistCatalogInSnapshotStore?: boolean;
  /** Default `useNativeNet` when a create/resume RPC omits it (default `true` for native WebViews, `false` for browser/Flutter Web). */
  defaultUseNativeNet?: boolean;
  /** Whether host 9P shares are bridged via `dir: "host"` (`fs.*`) RPCs (default `true` for native WebViews, `false` for Flutter Web). */
  enableNativeHostShares?: boolean;
}

interface ExecWireOptions {
  args?: string[];
  cwd?: string;
  user?: string;
  env?: Record<string, string>;
  timeoutMs?: number;
  stdinBase64?: string;
  tty?: boolean;
  rows?: number;
  cols?: number;
  rlimits?: Array<{ resource: string; soft: number; hard: number }>;
}

function applyExecWireOptions(builder: ExecOptionsBuilder, opts?: ExecWireOptions): ExecOptionsBuilder {
  if (!opts) return builder;
  if (opts.args) builder.args(opts.args);
  if (opts.cwd) builder.cwd(opts.cwd);
  if (opts.user) builder.user(opts.user);
  if (opts.env) builder.envs(opts.env);
  if (opts.timeoutMs !== undefined) builder.timeoutMilliseconds(opts.timeoutMs);
  if (opts.stdinBase64 !== undefined) builder.stdinBytes(base64ToBytes(opts.stdinBase64));
  if (opts.tty !== undefined) builder.tty(opts.tty);
  if (opts.rows !== undefined && opts.cols !== undefined) builder.ttySize(opts.rows, opts.cols);
  if (opts.rlimits) {
    for (const rl of opts.rlimits) builder.rlimitRange(rl.resource, rl.soft, rl.hard);
  }
  return builder;
}

function serializeExecOutput(out: ExecOutput) {
  return {
    code: out.code,
    success: out.success,
    stdoutBase64: bytesToBase64(out.stdoutBytes()),
    stderrBase64: bytesToBase64(out.stderrBytes()),
  };
}

function extractImageRef(raw: Record<string, unknown>): string | undefined {
  if (typeof raw.image === "string" && raw.image) return raw.image;
  if (raw.image && typeof raw.image === "object") {
    const imgObj = raw.image as Record<string, unknown>;
    if (typeof imgObj.reference === "string" && imgObj.reference) return imgObj.reference;
    if (typeof imgObj.oci === "string" && imgObj.oci) return imgObj.oci;
    if (typeof imgObj.Oci === "string" && imgObj.Oci) return imgObj.Oci;
    if (imgObj.Oci && typeof imgObj.Oci === "object") {
      const ref = (imgObj.Oci as Record<string, unknown>).reference;
      if (typeof ref === "string" && ref) return ref;
    }
    if (imgObj.oci && typeof imgObj.oci === "object") {
      const ref = (imgObj.oci as Record<string, unknown>).reference;
      if (typeof ref === "string" && ref) return ref;
    }
  }
  return undefined;
}

// Swift decodes the wire config as SandboxConfig and requires a string for every secret.
// Only accept already-redacted public configs so wire serialization cannot reach live credentials.
function redactWireConfig(config: RedactedSandboxConfig) {
  const { network } = config;
  const secrets = network.secrets.map((entry) => ({ ...entry, value: "" }));
  return { ...config, network: { ...network, secrets } };
}

function snapshotWireMetadata({ metadata }: Checkpoint) {
  return { ...metadata, config: redactWireConfig(metadata.config) };
}

async function sandboxWireInfo(sb: Sandbox) {
  const [info, cfg] = await Promise.all([sb.info(), sb.config()]);
  return {
    ...info,
    runtime: "wasm" as const,
    inWorker: sb.inWorker,
    cpus: cfg.cpus,
    memoryMib: cfg.memoryMib,
    hostname: cfg.hostname,
    labels: cfg.labels,
  };
}

function applyWireProxyOverride(rb: RestoreBuilder<Sandbox>, raw: unknown): void {
  if (raw === undefined || raw === null) return;
  if (typeof raw !== "object" || Array.isArray(raw)) {
    throw new InvalidConfigError("restore proxy override must be an object");
  }
  const obj = raw as Record<string, unknown>;
  const kind = obj.kind;
  const address = typeof obj.address === "string" ? obj.address.trim() : "";
  if (!address) {
    throw new InvalidConfigError("restore proxy override requires a non-empty address");
  }
  if (obj.username !== undefined && typeof obj.username !== "string") {
    throw new InvalidConfigError("restore proxy username must be a string");
  }
  if (obj.passwordEnvVar !== undefined && typeof obj.passwordEnvVar !== "string") {
    throw new InvalidConfigError("restore proxy passwordEnvVar must be a string");
  }
  if (obj.userId !== undefined && typeof obj.userId !== "string") {
    throw new InvalidConfigError("restore proxy userId must be a string");
  }
  const hasUser = obj.username !== undefined;
  const hasPass = obj.passwordEnvVar !== undefined;
  if (hasUser !== hasPass) {
    throw new InvalidConfigError("restore proxy credentials require both username and passwordEnvVar");
  }
  if (kind === "httpConnect") {
    rb.proxy((p) => {
      const b = p.httpConnect(address);
      if (hasUser && hasPass) {
        b.credentials(obj.username as string, { kind: "env", var: obj.passwordEnvVar as string });
      }
      return b;
    });
  } else if (kind === "socks4") {
    rb.proxy((p) => {
      const b = p.socks4(address);
      if (obj.userId !== undefined) b.userId(obj.userId as string);
      return b;
    });
  } else if (kind === "socks5") {
    rb.proxy((p) => {
      const b = p.socks5(address);
      if (hasUser && hasPass) {
        b.credentials(obj.username as string, { kind: "env", var: obj.passwordEnvVar as string });
      }
      return b;
    });
  } else {
    throw new InvalidConfigError(`unsupported restore proxy kind "${String(kind)}"`);
  }
}

function normalizeConfig(rawInput: Record<string, unknown>): SandboxConfig {
  // Accept both mobile camelCase SandboxConfig and canonical sdk/rust SandboxConfig (`{ spec: { ... } }`).
  const spec =
    rawInput.spec && typeof rawInput.spec === "object"
      ? (rawInput.spec as Record<string, unknown>)
      : rawInput;
  const resources =
    spec.resources && typeof spec.resources === "object"
      ? (spec.resources as Record<string, unknown>)
      : undefined;

  const name = typeof spec.name === "string" && spec.name ? spec.name : "sandbox";
  const netRaw = (spec.network as Record<string, unknown> | undefined) ?? {};
  const defaultNet = new NetworkBuilder().build();
  const network = {
    ...defaultNet,
    ...netRaw,
    enabled: netRaw.enabled !== undefined ? Boolean(netRaw.enabled) : true,
    ports: Array.isArray(netRaw.ports) ? netRaw.ports : [],
    secrets: Array.isArray(netRaw.secrets) ? netRaw.secrets : [],
    strict: Boolean(netRaw.strict),
    trustHostCAs: Boolean(netRaw.trustHostCAs ?? netRaw.trust_host_cas),
  };

  const imageRef = extractImageRef(spec);
  const cpus =
    typeof spec.cpus === "number"
      ? spec.cpus
      : typeof resources?.cpus === "number"
        ? resources.cpus
        : 1;
  const maxCpus =
    typeof spec.maxCpus === "number"
      ? spec.maxCpus
      : typeof resources?.max_cpus === "number"
        ? resources.max_cpus
        : undefined;
  const memoryMib =
    typeof spec.memoryMib === "number"
      ? spec.memoryMib
      : typeof resources?.memory_mib === "number"
        ? resources.memory_mib
        : 128;
  const maxMemoryMib =
    typeof spec.maxMemoryMib === "number"
      ? spec.maxMemoryMib
      : typeof resources?.max_memory_mib === "number"
        ? resources.max_memory_mib
        : undefined;

  const envMap: Record<string, string> = {};
  if (Array.isArray(spec.env)) {
    for (const item of spec.env) {
      if (item && typeof item === "object") {
        const obj = item as Record<string, unknown>;
        if (typeof obj.key === "string" && typeof obj.value === "string") {
          envMap[obj.key] = obj.value;
        }
      }
    }
  } else if (spec.env && typeof spec.env === "object") {
    Object.assign(envMap, spec.env as Record<string, string>);
  }

  const labelMap: Record<string, string> = {};
  if (Array.isArray(spec.labels)) {
    for (const item of spec.labels) {
      if (Array.isArray(item) && typeof item[0] === "string" && typeof item[1] === "string") {
        labelMap[item[0]] = item[1];
      }
    }
  } else if (spec.labels && typeof spec.labels === "object") {
    Object.assign(labelMap, spec.labels as Record<string, string>);
  }

  const securityVal =
    typeof spec.security === "string"
      ? spec.security.toLowerCase()
      : typeof spec.security_profile === "string"
        ? spec.security_profile.toLowerCase()
        : "default";

  const rawRuntime = typeof spec.runtime === "string" ? spec.runtime.trim() : undefined;
  if (
    rawRuntime !== undefined &&
    rawRuntime !== "" &&
    rawRuntime !== "wasm" &&
    rawRuntime !== "auto"
  ) {
    throw new UnsupportedError(
      `runtime "${rawRuntime}" is unavailable in the Wasm/WebView runtime; use "wasm" or "auto"`,
    );
  }

  let normalizedInit: SandboxConfig["init"] | undefined;
  if (spec.init !== undefined && spec.init !== null) {
    if (typeof spec.init !== "object" || Array.isArray(spec.init)) {
      throw new InvalidConfigError("init must be a JSON object");
    }
    const initObj = spec.init as Record<string, unknown>;
    for (const key of Object.keys(initObj)) {
      if (key !== "cmd" && key !== "args" && key !== "env") {
        throw new InvalidConfigError(`unsupported init field "${key}"`);
      }
    }
    if (typeof initObj.cmd !== "string" || !initObj.cmd.trim()) {
      throw new InvalidConfigError("init.cmd must be a non-empty string");
    }
    const initArgs: string[] = [];
    if (initObj.args !== undefined) {
      if (!Array.isArray(initObj.args) || !initObj.args.every((a) => typeof a === "string")) {
        throw new InvalidConfigError("init.args must be an array of strings");
      }
      initArgs.push(...initObj.args);
    }
    const initEnv: Record<string, string> = {};
    if (initObj.env !== undefined) {
      if (typeof initObj.env !== "object" || initObj.env === null || Array.isArray(initObj.env)) {
        throw new InvalidConfigError("init.env must be a string map");
      }
      for (const [k, v] of Object.entries(initObj.env as Record<string, unknown>)) {
        if (typeof v !== "string") {
          throw new InvalidConfigError(`init.env["${k}"] must be a string`);
        }
        initEnv[k] = v;
      }
    }
    normalizedInit = { cmd: initObj.cmd, args: initArgs, env: initEnv };
  }

  return {
    name,
    ...(imageRef ? { image: imageRef } : {}),
    ...(spec.imageConfig ? { imageConfig: spec.imageConfig as SandboxConfig["imageConfig"] } : {}),
    ...(spec.rootDisk ? { rootDisk: spec.rootDisk as SandboxConfig["rootDisk"] } : {}),
    runtime: rawRuntime === "auto" ? "auto" : "wasm",
    cpus,
    ...(maxCpus !== undefined ? { maxCpus } : {}),
    memoryMib,
    ...(maxMemoryMib !== undefined ? { maxMemoryMib } : {}),
    ...(typeof spec.memory64 === "boolean" ? { memory64: spec.memory64 } : {}),
    hostname: typeof spec.hostname === "string" && spec.hostname ? spec.hostname : name,
    ...(typeof spec.workdir === "string" ? { workdir: spec.workdir } : {}),
    shell: typeof spec.shell === "string" && spec.shell ? spec.shell : "/bin/sh",
    ...(typeof spec.user === "string" ? { user: spec.user } : {}),
    env: envMap,
    labels: labelMap,
    rlimits: Array.isArray(spec.rlimits) ? (spec.rlimits as SandboxConfig["rlimits"]) : [],
    ...(Array.isArray(spec.entrypoint) ? { entrypoint: spec.entrypoint as string[] } : {}),
    ...(Array.isArray(spec.cmd) ? { cmd: spec.cmd as string[] } : {}),
    ...(normalizedInit ? { init: normalizedInit } : {}),
    scripts: (spec.scripts as Record<string, string>) ?? {},
    patches: Array.isArray(spec.patches) ? (spec.patches as SandboxConfig["patches"]) : [],
    volumes: Array.isArray(spec.volumes) ? (spec.volumes as SandboxConfig["volumes"]) : [],
    network,
    ...(spec.registry ? { registry: spec.registry as SandboxConfig["registry"] } : {}),
    ...(typeof spec.pullPolicy === "string" ? { pullPolicy: spec.pullPolicy as SandboxConfig["pullPolicy"] } : {}),
    security: securityVal === "restricted" ? "restricted" : "default",
    ...(typeof spec.logLevel === "string" ? { logLevel: spec.logLevel as SandboxConfig["logLevel"] } : {}),
    quietLogs: Boolean(spec.quietLogs ?? spec.quiet_logs),
    ephemeral: Boolean(spec.ephemeral),
    ...(spec.metricsSampleIntervalMs !== undefined
      ? { metricsSampleIntervalMs: spec.metricsSampleIntervalMs as number | null }
      : {}),
    replace: Boolean(spec.replace ?? rawInput.replace),
    ...(typeof spec.replaceTimeoutMs === "number" ? { replaceTimeoutMs: spec.replaceTimeoutMs } : {}),
    ...(typeof spec.maxDurationSeconds === "number" ? { maxDurationSeconds: spec.maxDurationSeconds } : {}),
    ...(typeof spec.idleTimeoutSeconds === "number" ? { idleTimeoutSeconds: spec.idleTimeoutSeconds } : {}),
    ...(Array.isArray(spec.recordEvents) && spec.recordEvents.length > 0
      ? { recordEvents: spec.recordEvents as SandboxConfig["recordEvents"] }
      : {}),
  };
}

/**
 * Bidirectional JSON-RPC host connecting native Swift / Kotlin SDKs to
 * `@microsandbox/wasm` running inside a headless WebView.
 */
export class WebViewRuntimeHost {
  private readonly sandboxes = new Map<string, Sandbox>();
  private readonly sandboxesByName = new Map<string, string>();
  private readonly streams = new Map<string, { handle: ExecHandle; stdin: ExecSink | null }>();
  private readonly logStreams = new Map<string, LogStream>();
  private readonly metricsStreams = new Map<string, MetricsStream>();
  private readonly jobs = new Map<string, Job>();
  private readonly nativeBridge: NativeBridgeClient;
  private readonly snapshotStore: SnapshotStore;
  private readonly unsubscribe: () => void;
  private streamSeq = 1;

  constructor(
    private readonly channel: WebViewHostChannel,
    private readonly opts: WebViewHostOptions = {},
  ) {
    const nativeListeners = new Set<(msg: NativeBridgeMessage) => void>();
    const nativeTransport: NativeBridgeTransport = {
      postMessage: (req: NativeBridgeRequest) => {
        channel.sendToNative({ dir: "host", ...req });
      },
      onMessage: (handler) => {
        nativeListeners.add(handler);
        return () => nativeListeners.delete(handler);
      },
    };
    this.nativeBridge = new NativeBridgeClient(nativeTransport);
    this.snapshotStore = opts.snapshotStore ?? createNativeBridgeSnapshotStore(this.nativeBridge);
    if (opts.catalogStore) {
      Microsandbox.configure({
        snapshotStore: this.snapshotStore,
        catalogStore: opts.catalogStore,
      });
    } else if (opts.persistCatalogInSnapshotStore) {
      Microsandbox.configure({
        snapshotStore: this.snapshotStore,
        catalogStore: CatalogStore.fromSnapshotStore(this.snapshotStore),
      });
    } else if (opts.snapshotStore) {
      Microsandbox.configure({ snapshotStore: this.snapshotStore });
    }

    this.unsubscribe = channel.onFromNative((raw) => {
      if (raw.dir === "host-reply" || raw.dir === "host-event") {
        for (const fn of nativeListeners) fn(raw as unknown as NativeBridgeMessage);
        return;
      }
      if (typeof raw.id === "number" && typeof raw.method === "string") {
        void this.handleRequest({
          id: raw.id,
          method: raw.method,
          params: (raw.params as Record<string, unknown> | undefined) ?? {},
        });
      }
    });
  }

  private emit(event: string, params: Record<string, unknown>): void {
    this.channel.sendToNative({ dir: "sdk-event", event, params });
  }

  private async handleRequest(req: WebViewRpcRequest): Promise<void> {
    try {
      const result = await this.dispatch(req.method, req.params ?? {});
      this.channel.sendToNative({ dir: "sdk-reply", id: req.id, result });
    } catch (err) {
      const code =
        err instanceof MicrosandboxError
          ? err.code
          : err instanceof JobError
            ? err.code
            : "runtime";
      const message = err instanceof Error ? err.message : String(err);
      this.channel.sendToNative({ dir: "sdk-reply", id: req.id, error: { code, message } });
    }
  }

  private trackSandbox(sb: Sandbox): void {
    const prevId = this.sandboxesByName.get(sb.name);
    if (prevId && prevId !== sb.id) {
      this.sandboxes.delete(prevId);
    }
    this.sandboxes.set(sb.id, sb);
    this.sandboxesByName.set(sb.name, sb.id);
  }

  private untrackSandbox(sb: Sandbox): void {
    this.sandboxes.delete(sb.id);
    if (this.sandboxesByName.get(sb.name) === sb.id) {
      this.sandboxesByName.delete(sb.name);
    }
  }

  private findTrackedSandbox(sandboxId: unknown, name?: unknown): Sandbox | null {
    if (typeof sandboxId === "string" && sandboxId.length > 0) {
      return this.sandboxes.get(sandboxId) ?? null;
    }
    if (typeof name === "string" && name.length > 0) {
      const currentId = this.sandboxesByName.get(name);
      if (currentId) {
        return this.sandboxes.get(currentId) ?? null;
      }
    }
    return null;
  }

  private async resolveSandbox(sandboxId: unknown, name?: unknown): Promise<Sandbox> {
    const tracked = this.findTrackedSandbox(sandboxId, name);
    if (tracked) return tracked;
    if (typeof sandboxId === "string" && sandboxId.length > 0) {
      // Fall back to hydrated catalog sandboxes by ID.
      const page = await Sandbox.list();
      const hydrated = page.sandboxes.find((s) => s.id === sandboxId);
      if (hydrated) {
        this.trackSandbox(hydrated);
        return hydrated;
      }
      throw new SandboxNotFoundError(sandboxId);
    }
    if (typeof name === "string" && name.length > 0) {
      const hydrated = await Sandbox.get(name);
      this.trackSandbox(hydrated);
      return hydrated;
    }
    throw new InvalidConfigError("sandboxId or name is required");
  }

  private buildSandboxOptions(config: SandboxConfig, params: Record<string, unknown>): SandboxOptions {
    const defaultNativeNet = this.opts.defaultUseNativeNet ?? true;
    const useNativeNet =
      (typeof params.useNativeNet === "boolean" ? params.useNativeNet : defaultNativeNet) &&
      config.network.enabled;
    const enableNativeShares = this.opts.enableNativeHostShares ?? true;
    const customDisk = this.opts.rootDiskResolver?.(config);
    const rootDiskBytesBase64 = typeof params.rootDiskBase64 === "string" ? params.rootDiskBase64 : undefined;
    const agentdBytesBase64 = typeof params.agentdBase64 === "string" ? params.agentdBase64 : undefined;

    const selectedKernelUrl =
      typeof params.kernelUrl === "string"
        ? params.kernelUrl
        : isAsyncifyJspiActive() && this.opts.defaultAsyncifyKernelUrl
          ? this.opts.defaultAsyncifyKernelUrl
          : this.opts.defaultKernelUrl;

    return {
      name: config.name,
      config,
      image: config.image,
      rootDisk: rootDiskBytesBase64
        ? memoryRoDisk(base64ToBytes(rootDiskBytesBase64))
        : customDisk,
      agentdBytes: agentdBytesBase64 ? base64ToBytes(agentdBytesBase64) : undefined,
      agentd: typeof params.agentdUrl === "string" ? params.agentdUrl : this.opts.defaultAgentdUrl,
      kernel: selectedKernelUrl,
      imageBaseUrl:
        typeof params.imageBaseUrl === "string"
          ? params.imageBaseUrl
          : this.opts.defaultImageBaseUrl,
      imageCache:
        params.imageCache === "opfs" || params.imageCache === "memory" || params.imageCache === "range"
          ? params.imageCache
          : "range",
      worker: typeof params.worker === "boolean" ? params.worker : false,
      netFactory: useNativeNet
        ? async (network = config.network) => {
            const session = await openNativeNetworkSession(this.nativeBridge, network);
            if (session) {
              return {
                net: session.device,
                networkBootstrap: session.bootstrap,
                secretController: {
                  rotateSecret: (name, value) => session.rotateSecret(name, value),
                  removeSecret: (name) => session.removeSecret(name),
                  setSecretAllowedHosts: (name, hosts) =>
                    session.setSecretAllowedHosts(name, hosts),
                },
              };
            }
            return { net: createNativeBridgeNet(this.nativeBridge) };
          }
        : undefined,
      hostShareResolver: enableNativeShares
        ? (hostPath, readonly) =>
            createNativeBridgeShare(this.nativeBridge, hostPath, { readonly })
        : undefined,
      snapshotStore: this.snapshotStore,
      createKernelImpl: this.opts.createKernelImpl,
      fetchImpl: this.opts.fetchImpl,
      onConsole: (chunk) => {
        this.emit("msb.console.output", { sandboxName: config.name, dataBase64: bytesToBase64(chunk) });
      },
      onProgress: (p) => {
        this.emit("msb.boot.progress", { sandboxName: config.name, progress: p });
      },
    };
  }

  private async dispatch(method: string, params: Record<string, unknown>): Promise<unknown> {
    switch (method) {
      case "msb.host.capabilities":
        return { protocol: BRIDGE_PROTOCOL_VERSION, ...detectBrowserCapabilities() };

      // -- Sandbox lifecycle -----------------------------------------------
      case "msb.sandbox.create": {
        const config = normalizeConfig((params.config as Record<string, unknown>) ?? {});
        const sb = await Sandbox.createFromOptions(
          this.buildSandboxOptions(config, params),
          false,
          config,
        );
        this.trackSandbox(sb);
        return {
          sandboxId: sb.id,
          name: sb.name,
          agentVersion: sb.ready.agent_version,
          inWorker: sb.inWorker,
        };
      }

      case "msb.sandbox.pause": {
        const sb = await this.resolveSandbox(params.sandboxId, params.name);
        await sb.pause();
        return {};
      }

      case "msb.sandbox.resume": {
        const sb = await this.resolveSandbox(params.sandboxId, params.name);
        await sb.resume();
        return {};
      }

      case "msb.sandbox.start": {
        const name = String(params.name ?? "");
        const existing = await Sandbox.get(name);
        const existingCfg = (await existing.config()) as unknown as SandboxConfig;
        const started = await Sandbox.start(name, this.buildSandboxOptions(existingCfg, params));
        this.trackSandbox(started);
        return {
          sandboxId: started.id,
          name: started.name,
          agentVersion: started.ready.agent_version,
          inWorker: started.inWorker,
        };
      }

      case "msb.sandbox.info": {
        const sb = await this.resolveSandbox(params.sandboxId, params.name);
        return sandboxWireInfo(sb);
      }

      case "msb.sandbox.status":
        return { status: await (await this.resolveSandbox(params.sandboxId, params.name)).status() };

      case "msb.sandbox.config":
        return redactWireConfig(await (await this.resolveSandbox(params.sandboxId, params.name)).config());

      case "msb.sandbox.metrics": {
        const m = await (await this.resolveSandbox(params.sandboxId, params.name)).metrics();
        return { ...m, timestamp: m.timestamp.toISOString(), timestampMs: m.timestamp.getTime() };
      }

      case "msb.sandbox.metricsStreamStart": {
        const sb = await this.resolveSandbox(params.sandboxId, params.name);
        const rawInterval = params.intervalMs;
        const intervalMs =
          typeof rawInterval === "number" && Number.isFinite(rawInterval) && rawInterval > 0
            ? rawInterval
            : 1000;
        const stream = await sb.metricsStream(intervalMs);
        const streamId = `metrics-${this.streamSeq++}`;
        this.metricsStreams.set(streamId, stream);

        queueMicrotask(() => {
          void (async () => {
            try {
              for await (const m of stream) {
                this.emit("msb.metrics.event", {
                  streamId,
                  kind: "sample",
                  metrics: {
                    ...m,
                    timestamp: m.timestamp.toISOString(),
                    timestampMs: m.timestamp.getTime(),
                  },
                });
              }
              this.emit("msb.metrics.event", { streamId, kind: "end" });
            } catch (err) {
              this.emit("msb.metrics.event", {
                streamId,
                kind: "error",
                message: err instanceof Error ? err.message : String(err),
              });
            } finally {
              this.metricsStreams.delete(streamId);
            }
          })();
        });

        return { streamId };
      }

      case "msb.sandbox.metricsStreamCancel": {
        const streamId = String(params.streamId ?? "");
        const stream = this.metricsStreams.get(streamId);
        if (stream) {
          this.metricsStreams.delete(streamId);
          stream.close();
        }
        return {};
      }

      case "msb.sandbox.logs": {
        const rawSources = Array.isArray(params.sources)
          ? (params.sources.map(String) as LogReadSource[])
          : undefined;
        const entries = await (await this.resolveSandbox(params.sandboxId, params.name)).logs({
          tail: typeof params.tail === "number" ? params.tail : undefined,
          since:
            typeof params.since === "number"
              ? new Date(params.since)
              : typeof params.since === "string"
                ? new Date(params.since)
                : undefined,
          until:
            typeof params.until === "number"
              ? new Date(params.until)
              : typeof params.until === "string"
                ? new Date(params.until)
                : undefined,
          sources: rawSources,
        });
        return {
          entries: entries.map((e) => ({
            timestamp: e.timestamp.getTime(),
            source: e.source,
            sessionId: e.sessionId,
            cursor: e.cursor,
            line: e.text(),
            text: e.text(),
          })),
        };
      }

      case "msb.sandbox.logStreamStart": {
        const sb = await this.resolveSandbox(params.sandboxId, params.name);
        const rawSources = Array.isArray(params.sources)
          ? (params.sources.map(String) as LogReadSource[])
          : undefined;
        const stream = await sb.logStream({
          sources: rawSources,
          since:
            typeof params.since === "number"
              ? new Date(params.since)
              : typeof params.since === "string"
                ? new Date(params.since)
                : undefined,
          fromCursor: typeof params.fromCursor === "string" ? params.fromCursor : undefined,
          until:
            typeof params.until === "number"
              ? new Date(params.until)
              : typeof params.until === "string"
                ? new Date(params.until)
                : undefined,
          follow: Boolean(params.follow),
        });
        const streamId = `log-${this.streamSeq++}`;
        this.logStreams.set(streamId, stream);

        queueMicrotask(() => {
          void (async () => {
            try {
              for await (const e of stream) {
                this.emit("msb.log.event", {
                  streamId,
                  kind: "entry",
                  entry: {
                    timestamp: e.timestamp.getTime(),
                    source: e.source,
                    sessionId: e.sessionId,
                    cursor: e.cursor,
                    line: e.text(),
                    text: e.text(),
                  },
                });
              }
              this.emit("msb.log.event", { streamId, kind: "end" });
            } catch (err) {
              this.emit("msb.log.event", {
                streamId,
                kind: "error",
                message: err instanceof Error ? err.message : String(err),
              });
            } finally {
              this.logStreams.delete(streamId);
            }
          })();
        });

        return { streamId };
      }

      case "msb.sandbox.logStreamCancel": {
        const streamId = String(params.streamId ?? "");
        const stream = this.logStreams.get(streamId);
        if (stream) {
          this.logStreams.delete(streamId);
          stream.close();
        }
        return {};
      }

      case "msb.sandbox.eventStream":
        throw new UnsupportedOperationError(
          "eventStream is only supported on local Linux and macOS native runtimes",
        );

      case "msb.sandbox.ping":
        return (await this.resolveSandbox(params.sandboxId)).ping();

      case "msb.sandbox.touch":
        return (await this.resolveSandbox(params.sandboxId)).touch();

      case "msb.sandbox.modify": {
        const sb = await this.resolveSandbox(params.sandboxId, params.name);
        const mod: ModifyOptions = {
          cpus: typeof params.cpus === "number" ? params.cpus : undefined,
          memory:
            typeof params.memoryMib === "number"
              ? params.memoryMib
              : typeof params.memory === "number"
                ? params.memory
                : undefined,
          workdir: typeof params.workdir === "string" ? params.workdir : undefined,
          env:
            params.env && typeof params.env === "object"
              ? (params.env as Record<string, string>)
              : undefined,
          envRemove: Array.isArray(params.envRemove) ? params.envRemove.map(String) : undefined,
          labels:
            params.labels && typeof params.labels === "object"
              ? (params.labels as Record<string, string>)
              : undefined,
          labelsRemove: Array.isArray(params.labelsRemove)
            ? params.labelsRemove.map(String)
            : undefined,
          secrets: Array.isArray(params.secrets)
            ? (params.secrets as SecretModifySpec[])
            : undefined,
          secretsRemove: Array.isArray(params.secretsRemove)
            ? params.secretsRemove.map(String)
            : undefined,
          dryRun: typeof params.dryRun === "boolean" ? params.dryRun : undefined,
        };
        const plan = await sb.modify(mod);
        return {
          ...plan,
          ...(plan.resizeStatus?.cpus !== undefined ? { cpus: plan.resizeStatus.cpus } : {}),
          ...(plan.resizeStatus?.memoryMib !== undefined
            ? { memoryMib: plan.resizeStatus.memoryMib }
            : {}),
        };
      }

      case "msb.sandbox.snapshot": {
        const sb =
          this.findTrackedSandbox(params.sandboxId) ??
          (await this.resolveSandbox(params.sandboxId));
        const group = String(params.group ?? "default");
        const rawOpts = (params.options as Record<string, unknown> | undefined) ?? {};
        const created = await sb.snapshotWith(group, (b: SnapshotCaptureOptions) => {
          if (typeof rawOpts.name === "string") b.name(rawOpts.name);
          if (typeof rawOpts.full === "boolean") b.full(rawOpts.full);
          if (typeof rawOpts.recordIntegrity === "boolean") b.recordIntegrity(rawOpts.recordIntegrity);
          if (typeof rawOpts.guestFlush === "string") {
            b.guestFlush(rawOpts.guestFlush as "auto" | "required" | "skip");
          }
          if (rawOpts.labels && typeof rawOpts.labels === "object") {
            b.labels(rawOpts.labels as Record<string, string>);
          }
          return b;
        });
        return {
          id: created.checkpoint.id,
          group: created.checkpoint.group,
          name: created.checkpoint.name,
          sizeBytes: created.checkpoint.metadata.sizeBytes,
          headUpdate: created.headUpdate,
          metadata: snapshotWireMetadata(created.checkpoint),
        };
      }

      case "msb.sandbox.fork": {
        const sb = await this.resolveSandbox(params.sandboxId);
        const forked = await sb.fork(String(params.newName ?? `${sb.name}-fork`));
        this.trackSandbox(forked);
        return {
          sandboxId: forked.id,
          name: forked.name,
          agentVersion: forked.ready.agent_version,
          inWorker: forked.inWorker,
        };
      }

      case "msb.sandbox.restart": {
        const old = await this.resolveSandbox(params.sandboxId);
        const restarted = await old.restart({
          force: typeof params.force === "boolean" ? params.force : undefined,
          timeoutMs: typeof params.timeoutMs === "number" ? params.timeoutMs : undefined,
        });
        this.untrackSandbox(old);
        this.trackSandbox(restarted);
        return {
          sandboxId: restarted.id,
          name: restarted.name,
          agentVersion: restarted.ready.agent_version,
          inWorker: restarted.inWorker,
        };
      }

      case "msb.sandbox.stop": {
        const sb = await this.resolveSandbox(params.sandboxId, params.name);
        if (typeof params.timeoutMs === "number") {
          await sb.stopWithTimeout(params.timeoutMs);
        } else {
          await sb.stop();
        }
        return {};
      }

      case "msb.sandbox.kill": {
        const sb = await this.resolveSandbox(params.sandboxId, params.name);
        await sb.kill();
        return {};
      }

      case "msb.sandbox.destroy": {
        const sb = await this.resolveSandbox(params.sandboxId, params.name);
        await sb.destroy({
          force: typeof params.force === "boolean" ? params.force : undefined,
          timeoutMs: typeof params.timeoutMs === "number" ? params.timeoutMs : undefined,
        });
        this.untrackSandbox(sb);
        return {};
      }

      case "msb.sandbox.list": {
        const page = await Sandbox.list();
        const items = await Promise.all(page.sandboxes.map(sandboxWireInfo));
        return {
          items,
          sandboxes: items,
          nextCursor: page.nextCursor ?? null,
        };
      }

      case "msb.sandbox.remove": {
        const targetName = String(params.name);
        const prior = Array.from(this.sandboxes.values()).filter((sb) => sb.name === targetName);
        const priorIds = new Set(prior.map((sb) => sb.id));
        await Sandbox.remove(targetName);
        for (const sb of prior) {
          this.untrackSandbox(sb);
        }
        const indexed = this.sandboxesByName.get(targetName);
        if (indexed && priorIds.has(indexed)) {
          this.sandboxesByName.delete(targetName);
        }
        return {};
      }

      // -- Exec & streaming PTY --------------------------------------------
      case "msb.exec.run": {
        const sb = await this.resolveSandbox(params.sandboxId);
        const cmd = String(params.cmd);
        const opts = params.options as ExecWireOptions | undefined;
        const out = await sb.execWith(cmd, (b) => {
          if (Array.isArray(params.args)) b.args(params.args as string[]);
          return applyExecWireOptions(b, opts);
        });
        return serializeExecOutput(out);
      }

      case "msb.exec.default": {
        const sb = await this.resolveSandbox(params.sandboxId);
        const opts = params.options as ExecWireOptions | undefined;
        const out = opts
          ? await sb.execDefaultWith((b) => applyExecWireOptions(b, opts))
          : await sb.execDefault();
        return serializeExecOutput(out);
      }

      case "msb.exec.streamStart": {
        const sb = await this.resolveSandbox(params.sandboxId);
        const cmd = String(params.cmd);
        const opts = params.options as ExecWireOptions | undefined;
        const handle = await sb.execStreamWith(cmd, (b) => {
          if (Array.isArray(params.args)) b.args(params.args as string[]);
          return applyExecWireOptions(b, opts);
        });
        const stdin = await handle.takeStdin();
        const streamId = `stream-${this.streamSeq++}`;
        this.streams.set(streamId, { handle, stdin });

        // Defer pumping events until after `sdk-reply` for `msb.exec.streamStart`
        // has been posted to native so fast commands cannot emit `exited` ahead of
        // stream registration. Always emit a terminal `exited` or `error` event.
        queueMicrotask(() => {
          void (async () => {
            let sawExit = false;
            try {
              for await (const ev of handle) {
                if (ev.kind === "started") {
                  this.emit("msb.exec.event", { streamId, kind: "started", pid: ev.pid });
                } else if (ev.kind === "stdout" || ev.kind === "stderr") {
                  this.emit("msb.exec.event", {
                    streamId,
                    kind: ev.kind,
                    dataBase64: bytesToBase64(ev.data),
                  });
                } else if (ev.kind === "exited") {
                  sawExit = true;
                  this.emit("msb.exec.event", { streamId, kind: "exited", code: ev.code });
                }
              }
              if (!sawExit) {
                this.emit("msb.exec.event", {
                  streamId,
                  kind: "error",
                  message: "exec stream terminated unexpectedly without exit status",
                });
              }
            } catch (err) {
              this.emit("msb.exec.event", {
                streamId,
                kind: "error",
                message: err instanceof Error ? err.message : String(err),
              });
            } finally {
              this.streams.delete(streamId);
            }
          })();
        });

        return { streamId };
      }

      case "msb.exec.stdin": {
        const entry = this.streams.get(String(params.streamId));
        if (entry?.stdin && typeof params.dataBase64 === "string") {
          await entry.stdin.write(base64ToBytes(params.dataBase64));
        }
        return {};
      }

      case "msb.exec.stdinClose": {
        const entry = this.streams.get(String(params.streamId));
        if (entry?.stdin) await entry.stdin.close();
        return {};
      }

      case "msb.exec.resize": {
        const entry = this.streams.get(String(params.streamId));
        if (entry) await entry.handle.resize(Number(params.rows), Number(params.cols));
        return {};
      }

      case "msb.exec.signal": {
        const entry = this.streams.get(String(params.streamId));
        if (entry) await entry.handle.signal(Number(params.signal));
        return {};
      }

      case "msb.exec.kill": {
        const entry = this.streams.get(String(params.streamId));
        if (entry) await entry.handle.kill();
        return {};
      }

      // -- Jobs ------------------------------------------------------------
      case "msb.job.start": {
        const sb = await this.resolveSandbox(params.sandboxId);
        const cmd = String(params.cmd);
        const opts = params.options as ExecWireOptions | undefined;
        const job = await sb.execDetachedWith(cmd, (b) => {
          if (Array.isArray(params.args)) b.args(params.args as string[]);
          return applyExecWireOptions(b, opts);
        });
        this.jobs.set(job.id, job);
        return { jobId: job.id, info: await job.inspect() };
      }

      case "msb.job.list": {
        const sb = await this.resolveSandbox(params.sandboxId);
        return sb.listJobsWith((b) => {
          if (params.all) b.all(true);
          if (typeof params.limit === "number") b.limit(params.limit);
          return b;
        });
      }

      case "msb.job.inspect": {
        const jobId = String(params.jobId);
        const job = this.jobs.get(jobId);
        if (!job) throw new JobError("job_not_found", `job "${jobId}" not found`, jobId);
        return job.inspect();
      }

      case "msb.job.wait": {
        const jobId = String(params.jobId);
        const job = this.jobs.get(jobId);
        if (!job) throw new JobError("job_not_found", `job "${jobId}" not found`, jobId);
        return job.wait();
      }

      case "msb.job.signal": {
        const jobId = String(params.jobId);
        const job = this.jobs.get(jobId);
        if (!job) throw new JobError("job_not_found", `job "${jobId}" not found`, jobId);
        await job.signal(Number(params.signal));
        return {};
      }

      case "msb.job.kill": {
        const jobId = String(params.jobId);
        const job = this.jobs.get(jobId);
        if (!job) throw new JobError("job_not_found", `job "${jobId}" not found`, jobId);
        await job.kill();
        return {};
      }

      case "msb.job.logs": {
        const jobId = String(params.jobId);
        const job = this.jobs.get(jobId);
        if (!job) throw new JobError("job_not_found", `job "${jobId}" not found`, jobId);
        const entries = await job.logs({
          tail: typeof params.tail === "number" ? params.tail : undefined,
        });
        return {
          entries: entries.map((e) => ({
            timestamp: e.timestamp,
            source: e.source,
            cursor: e.cursor,
            dataBase64: bytesToBase64(e.data),
          })),
        };
      }

      // -- Filesystem ------------------------------------------------------
      case "msb.fs.read": {
        const bytes = await (await this.resolveSandbox(params.sandboxId)).fs().read(String(params.path));
        return { dataBase64: bytesToBase64(bytes) };
      }

      case "msb.fs.write": {
        const data = typeof params.dataBase64 === "string"
          ? base64ToBytes(params.dataBase64)
          : String(params.text ?? "");
        await (await this.resolveSandbox(params.sandboxId)).fs().write(String(params.path), data);
        return {};
      }

      case "msb.fs.list": {
        const entries = await (await this.resolveSandbox(params.sandboxId)).fs().list(String(params.path));
        return {
          entries: entries.map((e) => ({
            ...e,
            modified: e.modified ? e.modified.toISOString() : null,
          })),
        };
      }

      case "msb.fs.mkdir":
        await (await this.resolveSandbox(params.sandboxId)).fs().mkdir(String(params.path));
        return {};

      case "msb.fs.remove":
        await (await this.resolveSandbox(params.sandboxId)).fs().remove(String(params.path));
        return {};

      case "msb.fs.removeDir":
        await (await this.resolveSandbox(params.sandboxId)).fs().removeDir(String(params.path));
        return {};

      case "msb.fs.copy":
        await (await this.resolveSandbox(params.sandboxId)).fs().copy(String(params.from), String(params.to));
        return {};

      case "msb.fs.rename":
        await (await this.resolveSandbox(params.sandboxId)).fs().rename(String(params.from), String(params.to));
        return {};

      case "msb.fs.stat": {
        const meta = await (await this.resolveSandbox(params.sandboxId)).fs().stat(String(params.path));
        return {
          ...meta,
          modified: meta.modified ? meta.modified.toISOString() : null,
          created: meta.created ? meta.created.toISOString() : null,
        };
      }

      case "msb.fs.exists":
        return { exists: await (await this.resolveSandbox(params.sandboxId)).fs().exists(String(params.path)) };

      // -- Volumes ---------------------------------------------------------
      case "msb.volume.create": {
        const b = Volume.builder(String(params.name));
        if (params.kind === "disk") b.disk();
        else if (params.kind === "dir") b.directory();
        if (typeof params.quotaMib === "number") b.quota(params.quotaMib);
        if (typeof params.sizeMib === "number") b.size(params.sizeMib);
        if (typeof params.format === "string" || typeof params.fstype === "string") {
          throw new UnsupportedError(
            `disk volume options (format/fstype) for "${String(params.name)}" are not supported on the wasm runtime`,
          );
        }
        if (params.labels && typeof params.labels === "object") {
          for (const [k, v] of Object.entries(params.labels as Record<string, string>)) {
            b.label(k, String(v));
          }
        }
        const vol = await b.create();
        const info = await vol.info();
        return { ...info, createdAt: info.createdAt?.toISOString() ?? null };
      }

      case "msb.volume.list": {
        const vols = await Volume.list();
        const infos = await Promise.all(vols.map((v) => v.info()));
        return { items: infos.map((i) => ({ ...i, createdAt: i.createdAt?.toISOString() ?? null })) };
      }

      case "msb.volume.get": {
        const vol = await Volume.get(String(params.name));
        const info = await vol.info();
        return { ...info, createdAt: info.createdAt?.toISOString() ?? null };
      }

      case "msb.volume.remove":
        await Volume.remove(String(params.name));
        return {};

      // -- Snapshots -------------------------------------------------------
      case "msb.snapshot.list": {
        const snaps = await Checkpoint.list();
        return { items: snaps.map(snapshotWireMetadata) };
      }

      case "msb.snapshot.get": {
        const snap = await Checkpoint.get(String(params.name));
        return snapshotWireMetadata(snap);
      }

      case "msb.snapshot.remove":
        await Checkpoint.remove(String(params.name));
        return {};

      case "msb.snapshot.restore": {
        const snapshotRef = String(params.snapshot);
        const rb = Sandbox.restore(snapshotRef).snapshotStore(this.snapshotStore);
        let resolvedConfig: SandboxConfig | undefined;
        try {
          const ckpt = await Checkpoint.get(snapshotRef);
          resolvedConfig = ckpt.metadata.config as unknown as SandboxConfig;
        } catch {
          // Raw cold store key without catalog metadata.
        }
        const targetName =
          typeof params.name === "string"
            ? params.name
            : `${resolvedConfig ? resolvedConfig.name : snapshotRef}-restored`;
        const hostBaseConfig: SandboxConfig = resolvedConfig
          ? { ...resolvedConfig, name: targetName }
          : normalizeConfig({
              name: targetName,
              ...(typeof params.image === "string" ? { image: params.image } : {}),
              network: { enabled: !params.disableNetwork },
            });
        const builtHostOpts = this.buildSandboxOptions(hostBaseConfig, params);
        const {
          name: _hostName,
          config: _hostCfg,
          image: _hostImg,
          snapshotStore: _hostStore,
          ...hostRuntimeOpts
        } = builtHostOpts;
        rb.runtimeOptions(hostRuntimeOpts);
        if (typeof params.image === "string") rb.image(params.image);
        if (typeof params.name === "string") rb.name(params.name);
        if (typeof params.hostname === "string") rb.hostname(params.hostname);
        if (typeof params.workdir === "string") rb.workdir(params.workdir);
        if (typeof params.shell === "string") rb.shell(params.shell);
        if (typeof params.user === "string") rb.user(params.user);
        if (Array.isArray(params.entrypoint)) rb.entrypoint(params.entrypoint as string[]);
        if (Array.isArray(params.cmd)) rb.cmd(params.cmd as string[]);
        if (typeof params.cpus === "number") rb.cpus(params.cpus);
        if (typeof params.memoryMib === "number") rb.memory(params.memoryMib);
        if (typeof params.maxCpus === "number") rb.maxCpus(params.maxCpus);
        if (typeof params.maxMemoryMib === "number") rb.maxMemory(params.maxMemoryMib);
        if (typeof params.runtime === "string") {
          rb.runtime(params.runtime as "wasm" | "auto" | "vm");
        }
        if (params.disableNetwork) rb.disableNetwork();
        if (params.networkPolicy && typeof params.networkPolicy === "object") {
          rb.networkPolicy(params.networkPolicy as never);
        }
        if (typeof params.maxTcpConnections === "number") {
          rb.maxTcpConnections(params.maxTcpConnections);
        }
        if (typeof params.maxUdpConnections === "number") {
          rb.maxUdpConnections(params.maxUdpConnections);
        }
        if (params.proxy !== undefined) {
          applyWireProxyOverride(rb, params.proxy);
        }
        if (params.security === "restricted" || params.security === "default") {
          rb.security(params.security);
        } else if (params.security !== undefined) {
          throw new InvalidConfigError(`unsupported restore security profile "${String(params.security)}"`);
        }
        if (typeof params.maxDurationSeconds === "number") {
          rb.maxDurationSeconds(params.maxDurationSeconds);
        }
        if (typeof params.idleTimeoutSeconds === "number") {
          rb.idleTimeoutSeconds(params.idleTimeoutSeconds);
        }
        if (params.diskOnly) rb.diskOnly();
        if (params.env && typeof params.env === "object") rb.envs(params.env as Record<string, string>);
        if (params.labels && typeof params.labels === "object") {
          rb.labels(params.labels as Record<string, string>);
        }
        const restored = await rb.restore();
        this.trackSandbox(restored);
        return {
          sandboxId: restored.id,
          name: restored.name,
          agentVersion: restored.ready.agent_version,
          inWorker: restored.inWorker,
        };
      }

      default:
        throw new UnsupportedOperationError(`unknown msb.v1 RPC method: ${method}`);
    }
  }

  close(): void {
    this.unsubscribe();
    for (const { handle } of this.streams.values()) {
      void handle.kill().catch(() => {});
    }
    this.streams.clear();
    for (const sb of this.sandboxes.values()) {
      void sb.destroy().catch(() => {});
    }
    for (const stream of this.logStreams.values()) stream.close();
    this.logStreams.clear();
    for (const stream of this.metricsStreams.values()) stream.close();
    this.metricsStreams.clear();
    this.sandboxes.clear();
    this.sandboxesByName.clear();
    this.jobs.clear();
    this.nativeBridge.close();
  }
}

declare global {
  interface Window {
    webkit?: {
      messageHandlers?: {
        msbBridge?: { postMessage(msg: Record<string, unknown>): void };
      };
    };
    MsbBridge?: { postMessage(json: string): void };
    __msbReceive?: (raw: Record<string, unknown> | string) => void;
    __msbWebViewHost?: WebViewRuntimeHost;
    __msbWebBridge?: {
      call(method: string, paramsJson: string): Promise<string>;
      onEvent(cb: (event: string, paramsJson: string) => void): void;
    };
  }
}

/**
 * Bind [`WebViewRuntimeHost`] directly on `window.__msbWebBridge` for Flutter
 * Web (`microsandbox_flutter`'s `MicrosandboxFlutterWeb` plugin), avoiding any
 * WebView wrapper in the browser.
 */
export function attachFlutterWebBridge(opts: WebViewHostOptions = {}): WebViewRuntimeHost {
  installAsyncifyJspiPolyfill();

  const inboundListeners = new Set<(msg: Record<string, unknown>) => void>();
  const eventListeners = new Set<(event: string, paramsJson: string) => void>();
  const pending = new Map<number, { resolve: (val: string) => void; reject: (err: Error) => void }>();
  let nextId = 1;

  const channel: WebViewHostChannel = {
    sendToNative(message) {
      if (message.dir === "sdk-reply" && typeof message.id === "number") {
        const entry = pending.get(message.id);
        if (!entry) return;
        pending.delete(message.id);
        const err = message.error as { code?: string; message?: string } | undefined;
        if (err) {
          const code = (err.code as MicrosandboxErrorCode | undefined) ?? "runtime";
          entry.reject(new MicrosandboxError(code, err.message ?? "RPC error"));
        } else {
          entry.resolve(JSON.stringify(message.result ?? {}));
        }
        return;
      }
      if (message.dir === "sdk-event" && typeof message.event === "string") {
        const paramsJson = JSON.stringify(message.params ?? {});
        for (const fn of eventListeners) fn(message.event, paramsJson);
      }
    },
    onFromNative(handler) {
      inboundListeners.add(handler);
      return () => inboundListeners.delete(handler);
    },
  };

  const preConfiguredStore = Microsandbox.config().snapshotStore;
  const resolveBrowserSnapshotStore = async (): Promise<SnapshotStore> => {
    const configured = Microsandbox.config().snapshotStore;
    if (configured && configured !== defaultBrowserSnapshotStore) {
      return configured;
    }
    return getDefaultSnapshotStore();
  };
  const defaultBrowserSnapshotStore: SnapshotStore = {
    async save(id, data) {
      return (await resolveBrowserSnapshotStore()).save(id, data);
    },
    async load(id) {
      return (await resolveBrowserSnapshotStore()).load(id);
    },
    async remove(id) {
      return (await resolveBrowserSnapshotStore()).remove(id);
    },
  };

  const host = new WebViewRuntimeHost(channel, {
    ...opts,
    defaultUseNativeNet: opts.defaultUseNativeNet ?? false,
    enableNativeHostShares: opts.enableNativeHostShares ?? false,
    snapshotStore: opts.snapshotStore ?? preConfiguredStore ?? defaultBrowserSnapshotStore,
  });
  const win = globalThis.window;
  if (win) {
    win.__msbWebViewHost = host;
    win.__msbWebBridge = {
      call(method: string, paramsJson: string): Promise<string> {
        const id = nextId++;
        const params = paramsJson ? (JSON.parse(paramsJson) as Record<string, unknown>) : {};
        return new Promise<string>((resolve, reject) => {
          pending.set(id, { resolve, reject });
          const req = { id, method, params };
          for (const fn of inboundListeners) fn(req);
        });
      },
      onEvent(cb: (event: string, paramsJson: string) => void) {
        eventListeners.add(cb);
      },
    };
  }
  return host;
}

/**
 * Bind [`WebViewRuntimeHost`] to the enclosing iOS `WKWebView` or Android
 * `WebView` global bridge and emit `msb.host.ready`.
 */
export function attachWindowWebViewHost(opts: WebViewHostOptions = {}): WebViewRuntimeHost {
  // Automatically enable Asyncify-backed JSPI on engines without native JSPI (iOS/macOS <= 26 WKWebView).
  installAsyncifyJspiPolyfill();

  const listeners = new Set<(msg: Record<string, unknown>) => void>();
  const win = globalThis.window;

  if (win) {
    win.__msbReceive = (raw) => {
      const msg = typeof raw === "string" ? (JSON.parse(raw) as Record<string, unknown>) : raw;
      for (const fn of listeners) fn(msg);
    };
  }

  const channel: WebViewHostChannel = {
    sendToNative(message) {
      const ios = win?.webkit?.messageHandlers?.msbBridge;
      const android = win?.MsbBridge;
      if (ios) ios.postMessage(message);
      else if (android) android.postMessage(JSON.stringify(message));
    },
    onFromNative(handler) {
      listeners.add(handler);
      return () => listeners.delete(handler);
    },
  };

  const host = new WebViewRuntimeHost(channel, {
    ...opts,
    persistCatalogInSnapshotStore: opts.persistCatalogInSnapshotStore ?? true,
  });
  if (win) win.__msbWebViewHost = host;
  channel.sendToNative({
    dir: "sdk-event",
    event: "msb.host.ready",
    params: { protocol: BRIDGE_PROTOCOL_VERSION, ...detectBrowserCapabilities() },
  });
  return host;
}

export type { BuiltNetworkPolicy };
