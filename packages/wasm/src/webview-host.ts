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
  RestoreBuilder,
  Snapshot,
  Volume,
  type Job,
  type RedactedSandboxConfig,
  type SnapshotCaptureOptions,
} from "./resources.js";
import { Sandbox } from "./sandbox.js";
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

function snapshotWireMetadata({ metadata }: Snapshot) {
  return { ...metadata, config: redactWireConfig(metadata.config) };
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
    ...(spec.init ? { init: spec.init as SandboxConfig["init"] } : {}),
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
  };
}

/**
 * Bidirectional JSON-RPC host connecting native Swift / Kotlin SDKs to
 * `@microsandbox/wasm` running inside a headless WebView.
 */
export class WebViewRuntimeHost {
  private readonly sandboxes = new Map<string, Sandbox>();
  private readonly streams = new Map<string, { handle: ExecHandle; stdin: ExecSink | null }>();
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

  private requireSandbox(sandboxId: unknown, name?: unknown): Sandbox {
    if (typeof sandboxId === "string" && sandboxId.length > 0) {
      const sb = this.sandboxes.get(sandboxId);
      if (!sb) throw new SandboxNotFoundError(sandboxId);
      return sb;
    }
    if (typeof name === "string" && name.length > 0) {
      for (const sb of this.sandboxes.values()) {
        if (sb.name === name) return sb;
      }
      throw new SandboxNotFoundError(name);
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
        this.sandboxes.set(sb.id, sb);
        return {
          sandboxId: sb.id,
          name: sb.name,
          agentVersion: sb.ready.agent_version,
          inWorker: sb.inWorker,
        };
      }

      case "msb.sandbox.resume": {
        const config = normalizeConfig((params.config as Record<string, unknown>) ?? {});
        const snapshotId = String(params.snapshotId ?? "");
        const sb = await Sandbox.resume(
          this.buildSandboxOptions(config, params),
          this.snapshotStore,
          snapshotId,
          config,
        );
        this.sandboxes.set(sb.id, sb);
        return {
          sandboxId: sb.id,
          name: sb.name,
          agentVersion: sb.ready.agent_version,
          inWorker: sb.inWorker,
        };
      }

      case "msb.sandbox.start": {
        const name = String(params.name ?? "");
        const started = await Sandbox.start(name);
        this.sandboxes.set(started.id, started);
        return {
          sandboxId: started.id,
          name: started.name,
          agentVersion: started.ready.agent_version,
          inWorker: started.inWorker,
        };
      }

      case "msb.sandbox.info": {
        const info = await this.requireSandbox(params.sandboxId, params.name).info();
        return { ...info, createdAt: info.createdAt.toISOString() };
      }

      case "msb.sandbox.status":
        return { status: await this.requireSandbox(params.sandboxId, params.name).status() };

      case "msb.sandbox.config":
        return redactWireConfig(await this.requireSandbox(params.sandboxId, params.name).config());

      case "msb.sandbox.metrics":
        return this.requireSandbox(params.sandboxId, params.name).metrics();

      case "msb.sandbox.logs":
        return {
          entries: await this.requireSandbox(params.sandboxId, params.name).logs({
            tail: typeof params.tail === "number" ? params.tail : undefined,
            since: typeof params.since === "number" ? params.since : undefined,
          }),
        };

      case "msb.sandbox.ping":
        return this.requireSandbox(params.sandboxId).ping();

      case "msb.sandbox.touch":
        return this.requireSandbox(params.sandboxId).touch();

      case "msb.sandbox.modify":
        return this.requireSandbox(params.sandboxId).modify({
          cpus: typeof params.cpus === "number" ? params.cpus : undefined,
          memory: typeof params.memoryMib === "number" ? params.memoryMib : undefined,
        });

      case "msb.sandbox.snapshot": {
        const sb = this.requireSandbox(params.sandboxId);
        const group = String(params.group ?? "default");
        const opts = (params.options as SnapshotCaptureOptions | undefined) ?? {};
        const created = await sb.snapshotWith(group, () => opts);
        return {
          group: created.group,
          name: created.name,
          sizeBytes: created.sizeBytes,
          metadata: snapshotWireMetadata(created.snapshot),
        };
      }

      case "msb.sandbox.fork": {
        const sb = this.requireSandbox(params.sandboxId);
        const forked = await sb.fork(String(params.newName ?? `${sb.name}-fork`));
        this.sandboxes.set(forked.id, forked);
        return {
          sandboxId: forked.id,
          name: forked.name,
          agentVersion: forked.ready.agent_version,
          inWorker: forked.inWorker,
        };
      }

      case "msb.sandbox.suspend": {
        const sb = this.requireSandbox(params.sandboxId);
        const snapshotId = String(params.snapshotId ?? sb.name);
        const res = await sb.suspend(this.snapshotStore, snapshotId);
        this.sandboxes.delete(sb.id);
        return { snapshotId, ...res };
      }

      case "msb.sandbox.restart": {
        const old = this.requireSandbox(params.sandboxId);
        const restarted = await old.restart();
        this.sandboxes.delete(old.id);
        this.sandboxes.set(restarted.id, restarted);
        return {
          sandboxId: restarted.id,
          name: restarted.name,
          agentVersion: restarted.ready.agent_version,
          inWorker: restarted.inWorker,
        };
      }

      case "msb.sandbox.stop": {
        const sb = this.requireSandbox(params.sandboxId, params.name);
        await sb.stop(typeof params.timeoutMs === "number" ? params.timeoutMs : undefined);
        return {};
      }

      case "msb.sandbox.destroy": {
        const sb = this.requireSandbox(params.sandboxId, params.name);
        await sb.destroy();
        this.sandboxes.delete(sb.id);
        return {};
      }

      case "msb.sandbox.list": {
        const page = await Sandbox.list();
        return {
          items: page.items.map((i) => ({ ...i, createdAt: i.createdAt.toISOString() })),
          nextCursor: page.nextCursor,
        };
      }

      case "msb.sandbox.remove": {
        const targetName = String(params.name);
        await Sandbox.remove(targetName);
        for (const [id, sb] of this.sandboxes.entries()) {
          if (sb.name === targetName) this.sandboxes.delete(id);
        }
        return {};
      }

      case "msb.sandbox.rotateSecret": {
        const sb = this.requireSandbox(params.sandboxId, params.name);
        await sb.rotateSecret(String(params.secretName ?? params.envVar), String(params.value));
        return {};
      }

      case "msb.sandbox.removeSecret": {
        const sb = this.requireSandbox(params.sandboxId, params.name);
        await sb.removeSecret(String(params.secretName ?? params.envVar));
        return {};
      }

      case "msb.sandbox.setSecretAllowedHosts": {
        const sb = this.requireSandbox(params.sandboxId, params.name);
        const hosts = Array.isArray(params.hosts) ? params.hosts.map(String) : [];
        await sb.setSecretAllowedHosts(String(params.secretName ?? params.envVar), hosts);
        return {};
      }

      // -- Exec & streaming PTY --------------------------------------------
      case "msb.exec.run": {
        const sb = this.requireSandbox(params.sandboxId);
        const cmd = String(params.cmd);
        const opts = params.options as ExecWireOptions | undefined;
        const out = await sb.execWith(cmd, (b) => {
          if (Array.isArray(params.args)) b.args(params.args as string[]);
          return applyExecWireOptions(b, opts);
        });
        return serializeExecOutput(out);
      }

      case "msb.exec.default": {
        const sb = this.requireSandbox(params.sandboxId);
        const opts = params.options as ExecWireOptions | undefined;
        const out = opts
          ? await sb.execDefaultWith((b) => applyExecWireOptions(b, opts))
          : await sb.execDefault();
        return serializeExecOutput(out);
      }

      case "msb.exec.streamStart": {
        const sb = this.requireSandbox(params.sandboxId);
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
        const sb = this.requireSandbox(params.sandboxId);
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
        const sb = this.requireSandbox(params.sandboxId);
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
        const bytes = await this.requireSandbox(params.sandboxId).fs().read(String(params.path));
        return { dataBase64: bytesToBase64(bytes) };
      }

      case "msb.fs.write": {
        const data = typeof params.dataBase64 === "string"
          ? base64ToBytes(params.dataBase64)
          : String(params.text ?? "");
        await this.requireSandbox(params.sandboxId).fs().write(String(params.path), data);
        return {};
      }

      case "msb.fs.list": {
        const entries = await this.requireSandbox(params.sandboxId).fs().list(String(params.path));
        return {
          entries: entries.map((e) => ({
            ...e,
            modified: e.modified ? e.modified.toISOString() : null,
          })),
        };
      }

      case "msb.fs.mkdir":
        await this.requireSandbox(params.sandboxId).fs().mkdir(String(params.path));
        return {};

      case "msb.fs.remove":
        await this.requireSandbox(params.sandboxId).fs().remove(String(params.path));
        return {};

      case "msb.fs.removeDir":
        await this.requireSandbox(params.sandboxId).fs().removeDir(String(params.path));
        return {};

      case "msb.fs.copy":
        await this.requireSandbox(params.sandboxId).fs().copy(String(params.from), String(params.to));
        return {};

      case "msb.fs.rename":
        await this.requireSandbox(params.sandboxId).fs().rename(String(params.from), String(params.to));
        return {};

      case "msb.fs.stat": {
        const meta = await this.requireSandbox(params.sandboxId).fs().stat(String(params.path));
        return {
          ...meta,
          modified: meta.modified ? meta.modified.toISOString() : null,
          created: meta.created ? meta.created.toISOString() : null,
        };
      }

      case "msb.fs.exists":
        return { exists: await this.requireSandbox(params.sandboxId).fs().exists(String(params.path)) };

      // -- Volumes ---------------------------------------------------------
      case "msb.volume.create": {
        const b = Volume.builder(String(params.name));
        if (params.kind === "disk" || params.kind === "dir") b.kind(params.kind);
        if (typeof params.quotaMib === "number") b.quota(params.quotaMib);
        if (typeof params.sizeMib === "number") b.size(params.sizeMib);
        if (typeof params.format === "string") b.format(params.format);
        if (typeof params.fstype === "string") b.fstype(params.fstype);
        if (params.labels && typeof params.labels === "object") {
          b.labels(params.labels as Record<string, string>);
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
        const snaps = await Snapshot.list();
        return { items: snaps.map(snapshotWireMetadata) };
      }

      case "msb.snapshot.get": {
        const snap = await Snapshot.get(String(params.name));
        return snapshotWireMetadata(snap);
      }

      case "msb.snapshot.remove":
        await Snapshot.remove(String(params.name));
        return {};

      case "msb.snapshot.restore": {
        const snap = await Snapshot.get(String(params.snapshot));
        const rb = Sandbox.restoreFrom(snap);
        if (typeof params.name === "string") rb.name(params.name);
        if (typeof params.hostname === "string") rb.hostname(params.hostname);
        if (typeof params.workdir === "string") rb.workdir(params.workdir);
        if (typeof params.shell === "string") rb.shell(params.shell);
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
        if (params.replace) rb.replace();
        if (params.env && typeof params.env === "object") rb.envs(params.env as Record<string, string>);
        if (params.labels && typeof params.labels === "object") {
          rb.labels(params.labels as Record<string, string>);
        }
        const restored = await rb.restore();
        this.sandboxes.set(restored.id, restored);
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
    this.sandboxes.clear();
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

  const defaultBrowserSnapshotStore: SnapshotStore = {
    async save(id, data) {
      return (await Snapshot.defaultStore()).save(id, data);
    },
    async load(id) {
      return (await Snapshot.defaultStore()).load(id);
    },
    async remove(id) {
      return (await Snapshot.defaultStore()).remove(id);
    },
  };

  const host = new WebViewRuntimeHost(channel, {
    ...opts,
    defaultUseNativeNet: opts.defaultUseNativeNet ?? false,
    enableNativeHostShares: opts.enableNativeHostShares ?? false,
    snapshotStore: opts.snapshotStore ?? defaultBrowserSnapshotStore,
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

  const host = new WebViewRuntimeHost(channel, opts);
  if (win) win.__msbWebViewHost = host;
  channel.sendToNative({
    dir: "sdk-event",
    event: "msb.host.ready",
    params: { protocol: BRIDGE_PROTOCOL_VERSION, ...detectBrowserCapabilities() },
  });
  return host;
}

export type { BuiltNetworkPolicy };
