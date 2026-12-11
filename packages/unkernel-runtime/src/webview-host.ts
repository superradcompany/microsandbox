// Shared WebView JSON-RPC host (`msb.v1`) embedded inside Swift (`WKWebView`)
// and Kotlin (Android `WebView`) mobile SDKs — strictly zero `node:*` imports.

import {
  hasNativeJspi,
  installAsyncifyJspiPolyfill,
  isAsyncifyJspiActive,
} from "./asyncify-jspi.js";
import {
  NativeBridgeClient,
  createNativeBridgeNet,
  createNativeBridgeShare,
  createNativeBridgeSnapshotStore,
  type NativeBridgeMessage,
  type NativeBridgeRequest,
  type NativeBridgeTransport,
} from "./bridge.js";
import {
  NetworkBuilder,
  type BuiltNetworkPolicy,
  type SandboxConfig,
} from "./builders.js";
import { MicrosandboxError } from "./errors.js";
import type { ExecHandle, ExecOptionsBuilder, ExecOutput, ExecSink } from "./exec.js";
import { detectBrowserCapabilities, memoryRoDisk } from "./images.js";
import { Snapshot, Volume, type Job, type SnapshotCaptureOptions } from "./resources.js";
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

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!);
  return btoa(binary);
}

function fromBase64(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function applyExecWireOptions(builder: ExecOptionsBuilder, opts?: ExecWireOptions): ExecOptionsBuilder {
  if (!opts) return builder;
  if (opts.args) builder.args(opts.args);
  if (opts.cwd) builder.cwd(opts.cwd);
  if (opts.user) builder.user(opts.user);
  if (opts.env) builder.envs(opts.env);
  if (opts.timeoutMs !== undefined) builder.timeoutMilliseconds(opts.timeoutMs);
  if (opts.stdinBase64 !== undefined) builder.stdinBytes(fromBase64(opts.stdinBase64));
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
    stdoutBase64: toBase64(out.stdoutBytes()),
    stderrBase64: toBase64(out.stderrBytes()),
  };
}

function normalizeConfig(raw: Record<string, unknown>): SandboxConfig {
  const name = typeof raw.name === "string" && raw.name ? raw.name : "sandbox";
  const netRaw = (raw.network as Record<string, unknown> | undefined) ?? {};
  const defaultNet = new NetworkBuilder().build();
  const network = {
    ...defaultNet,
    ...netRaw,
    enabled: netRaw.enabled !== undefined ? Boolean(netRaw.enabled) : true,
    ports: Array.isArray(netRaw.ports) ? netRaw.ports : [],
    secrets: Array.isArray(netRaw.secrets) ? netRaw.secrets : [],
    strict: Boolean(netRaw.strict),
    trustHostCAs: Boolean(netRaw.trustHostCAs),
  };

  return {
    name,
    ...(typeof raw.image === "string" ? { image: raw.image } : {}),
    ...(raw.imageConfig ? { imageConfig: raw.imageConfig as SandboxConfig["imageConfig"] } : {}),
    ...(raw.rootDisk ? { rootDisk: raw.rootDisk as SandboxConfig["rootDisk"] } : {}),
    runtime: raw.runtime === "auto" ? "auto" : "unkernel",
    cpus: typeof raw.cpus === "number" ? raw.cpus : 1,
    ...(typeof raw.maxCpus === "number" ? { maxCpus: raw.maxCpus } : {}),
    memoryMib: typeof raw.memoryMib === "number" ? raw.memoryMib : 128,
    ...(typeof raw.maxMemoryMib === "number" ? { maxMemoryMib: raw.maxMemoryMib } : {}),
    ...(typeof raw.memory64 === "boolean" ? { memory64: raw.memory64 } : {}),
    hostname: typeof raw.hostname === "string" && raw.hostname ? raw.hostname : name,
    ...(typeof raw.workdir === "string" ? { workdir: raw.workdir } : {}),
    shell: typeof raw.shell === "string" && raw.shell ? raw.shell : "/bin/sh",
    ...(typeof raw.user === "string" ? { user: raw.user } : {}),
    env: (raw.env as Record<string, string>) ?? {},
    labels: (raw.labels as Record<string, string>) ?? {},
    rlimits: Array.isArray(raw.rlimits) ? (raw.rlimits as SandboxConfig["rlimits"]) : [],
    ...(Array.isArray(raw.entrypoint) ? { entrypoint: raw.entrypoint as string[] } : {}),
    ...(Array.isArray(raw.cmd) ? { cmd: raw.cmd as string[] } : {}),
    ...(raw.init ? { init: raw.init as SandboxConfig["init"] } : {}),
    scripts: (raw.scripts as Record<string, string>) ?? {},
    patches: Array.isArray(raw.patches) ? (raw.patches as SandboxConfig["patches"]) : [],
    volumes: Array.isArray(raw.volumes) ? (raw.volumes as SandboxConfig["volumes"]) : [],
    network,
    ...(raw.registry ? { registry: raw.registry as SandboxConfig["registry"] } : {}),
    ...(typeof raw.pullPolicy === "string" ? { pullPolicy: raw.pullPolicy as SandboxConfig["pullPolicy"] } : {}),
    security: raw.security === "restricted" ? "restricted" : "default",
    ...(typeof raw.logLevel === "string" ? { logLevel: raw.logLevel as SandboxConfig["logLevel"] } : {}),
    quietLogs: Boolean(raw.quietLogs),
    ephemeral: Boolean(raw.ephemeral),
    ...(raw.metricsSampleIntervalMs !== undefined
      ? { metricsSampleIntervalMs: raw.metricsSampleIntervalMs as number | null }
      : {}),
    replace: Boolean(raw.replace),
    ...(typeof raw.replaceTimeoutMs === "number" ? { replaceTimeoutMs: raw.replaceTimeoutMs } : {}),
    ...(typeof raw.maxDurationSeconds === "number" ? { maxDurationSeconds: raw.maxDurationSeconds } : {}),
    ...(typeof raw.idleTimeoutSeconds === "number" ? { idleTimeoutSeconds: raw.idleTimeoutSeconds } : {}),
  };
}

/**
 * Bidirectional JSON-RPC host connecting native Swift / Kotlin SDKs to
 * `@microsandbox/unkernel` running inside a headless WebView.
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
      const code = err instanceof MicrosandboxError ? err.code : "runtime";
      const message = err instanceof Error ? err.message : String(err);
      this.channel.sendToNative({ dir: "sdk-reply", id: req.id, error: { code, message } });
    }
  }

  private requireSandbox(sandboxId: unknown): Sandbox {
    if (typeof sandboxId !== "string") throw new Error("sandboxId is required");
    const sb = this.sandboxes.get(sandboxId);
    if (!sb) throw new Error(`sandbox "${sandboxId}" not found`);
    return sb;
  }

  private buildSandboxOptions(config: SandboxConfig, params: Record<string, unknown>): SandboxOptions {
    const useNativeNet = params.useNativeNet !== false && config.network.enabled;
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
        ? memoryRoDisk(fromBase64(rootDiskBytesBase64))
        : customDisk,
      agentdBytes: agentdBytesBase64 ? fromBase64(agentdBytesBase64) : undefined,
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
      net: useNativeNet ? createNativeBridgeNet(this.nativeBridge) : undefined,
      hostShareResolver: (hostPath, readonly) =>
        createNativeBridgeShare(this.nativeBridge, hostPath, { readonly }),
      snapshotStore: this.snapshotStore,
      createKernelImpl: this.opts.createKernelImpl,
      fetchImpl: this.opts.fetchImpl,
      onConsole: (chunk) => {
        this.emit("msb.console.output", { sandboxName: config.name, dataBase64: toBase64(chunk) });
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

      case "msb.sandbox.info": {
        const info = await this.requireSandbox(params.sandboxId).info();
        return { ...info, createdAt: info.createdAt.toISOString() };
      }

      case "msb.sandbox.status":
        return { status: await this.requireSandbox(params.sandboxId).status() };

      case "msb.sandbox.config":
        return this.requireSandbox(params.sandboxId).config();

      case "msb.sandbox.metrics":
        return this.requireSandbox(params.sandboxId).metrics();

      case "msb.sandbox.logs":
        return {
          entries: await this.requireSandbox(params.sandboxId).logs({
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
          metadata: created.snapshot.metadata,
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
        const sb = this.requireSandbox(params.sandboxId);
        await sb.stop(typeof params.timeoutMs === "number" ? params.timeoutMs : undefined);
        return {};
      }

      case "msb.sandbox.destroy": {
        const sb = this.requireSandbox(params.sandboxId);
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
        await Sandbox.remove(String(params.name));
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

        void (async () => {
          try {
            for await (const ev of handle) {
              if (ev.kind === "started") {
                this.emit("msb.exec.event", { streamId, kind: "started", pid: ev.pid });
              } else if (ev.kind === "stdout" || ev.kind === "stderr") {
                this.emit("msb.exec.event", {
                  streamId,
                  kind: ev.kind,
                  dataBase64: toBase64(ev.data),
                });
              } else if (ev.kind === "exited") {
                this.emit("msb.exec.event", { streamId, kind: "exited", code: ev.code });
              }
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

        return { streamId };
      }

      case "msb.exec.stdin": {
        const entry = this.streams.get(String(params.streamId));
        if (entry?.stdin && typeof params.dataBase64 === "string") {
          await entry.stdin.write(fromBase64(params.dataBase64));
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
        const job = this.jobs.get(String(params.jobId));
        if (!job) throw new Error(`job "${params.jobId}" not found`);
        return job.inspect();
      }

      case "msb.job.wait": {
        const job = this.jobs.get(String(params.jobId));
        if (!job) throw new Error(`job "${params.jobId}" not found`);
        return job.wait();
      }

      case "msb.job.signal": {
        const job = this.jobs.get(String(params.jobId));
        if (!job) throw new Error(`job "${params.jobId}" not found`);
        await job.signal(Number(params.signal));
        return {};
      }

      case "msb.job.kill": {
        const job = this.jobs.get(String(params.jobId));
        if (!job) throw new Error(`job "${params.jobId}" not found`);
        await job.kill();
        return {};
      }

      case "msb.job.logs": {
        const job = this.jobs.get(String(params.jobId));
        if (!job) throw new Error(`job "${params.jobId}" not found`);
        const entries = await job.logs({
          tail: typeof params.tail === "number" ? params.tail : undefined,
        });
        return {
          entries: entries.map((e) => ({
            timestamp: e.timestamp,
            source: e.source,
            cursor: e.cursor,
            dataBase64: toBase64(e.data),
          })),
        };
      }

      // -- Filesystem ------------------------------------------------------
      case "msb.fs.read": {
        const bytes = await this.requireSandbox(params.sandboxId).fs().read(String(params.path));
        return { dataBase64: toBase64(bytes) };
      }

      case "msb.fs.write": {
        const data = typeof params.dataBase64 === "string"
          ? fromBase64(params.dataBase64)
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
        return { items: snaps.map((s) => s.metadata) };
      }

      case "msb.snapshot.get": {
        const snap = await Snapshot.get(String(params.name));
        return snap.metadata;
      }

      case "msb.snapshot.remove":
        await Snapshot.remove(String(params.name));
        return {};

      case "msb.snapshot.restore": {
        const snap = await Snapshot.get(String(params.snapshot));
        const rb = Sandbox.restoreFrom(snap);
        if (typeof params.name === "string") rb.name(params.name);
        if (typeof params.hostname === "string") rb.hostname(params.hostname);
        if (typeof params.cpus === "number") rb.cpus(params.cpus);
        if (typeof params.memoryMib === "number") rb.memory(params.memoryMib);
        if (params.disableNetwork) rb.disableNetwork();
        if (params.env && typeof params.env === "object") rb.envs(params.env as Record<string, string>);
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
        throw new Error(`unknown msb.v1 RPC method: ${method}`);
    }
  }

  close(): void {
    this.unsubscribe();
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
  }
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
