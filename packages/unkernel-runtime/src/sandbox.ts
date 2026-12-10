// Unified `Sandbox` & `SandboxBuilder` for `@microsandbox/unkernel` matching
// `microsandbox` (`sdk/node-ts`), backed by `agentd` inside `unkernel`
// (Linux-on-WebAssembly) — strictly zero `node:*` imports.

import { decode, encode } from "cbor-x";
import { AgentClient, VsockTransport, typedMessage, type ReadyPayload } from "@microsandbox/agent-client";
import { encodeFrame, readRawFrame, type ByteTransport } from "@microsandbox/protocol-client";
import {
  createKernel,
  decodeSnapshot,
  encodeSnapshot,
  isDiskSpec,
  isNetSpec,
  type BlockDevice,
  type BootProgress,
  type CreateKernelOptions,
  type DiskSpec,
  type KernelHandle,
  type KernelSnapshot,
  type NetBackend,
  type NetSpec,
  type VsockConnection,
  type WorkerOption,
} from "unkernel";

import {
  ExecHandle,
  ExecOptionsBuilder,
  ExecOutput,
  startExecStream,
} from "./exec.js";
import { SandboxFsOps } from "./fs.js";
import { isBrowserRuntime, resolveAgentdBytes, resolveImageDisk } from "./images.js";
import { buildAgentdInitrd } from "./initrd.js";
import { MemoryShare, serveP9Shares, type P9ServerHandle } from "./p9-server.js";
import type {
  AgentdSource,
  AssetDownloadProgress,
  ImageCacheMode,
  ImageCacheStore,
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

/**
 * Fluent builder for a `Sandbox`, matching `microsandbox`'s `SandboxBuilder`
 * with additive browser/unkernel configuration setters.
 */
export class SandboxBuilder {
  private readonly opts: SandboxOptions;
  private readonly envMap = new Map<string, string>();
  private readonly mountList: SandboxMount[] = [];

  constructor(name = "sandbox") {
    this.opts = { name };
  }

  // -- Standard SandboxBuilder setters (matching `microsandbox`) ----------

  image(ref: string | URL): this {
    this.opts.image = ref;
    return this;
  }

  cpus(n: number): this {
    this.opts.cpus = n;
    return this;
  }

  maxCpus(n: number): this {
    this.opts.maxCpus = n;
    return this;
  }

  memory(mib: number): this {
    this.opts.memoryMiB = mib;
    return this;
  }

  maxMemory(mib: number): this {
    this.opts.maxMemoryMiB = mib;
    return this;
  }

  hostname(name: string): this {
    this.opts.hostname = name;
    return this;
  }

  workdir(path: string): this {
    this.opts.workdir = path;
    return this;
  }

  shell(shell: string): this {
    this.opts.shell = shell;
    return this;
  }

  user(user: string): this {
    this.opts.user = user;
    return this;
  }

  env(key: string, value: string): this {
    this.envMap.set(key, value);
    return this;
  }

  envs(vars: Record<string, string>): this {
    for (const [k, v] of Object.entries(vars)) {
      this.envMap.set(k, v);
    }
    return this;
  }

  // -- Additive unkernel / browser / mobile setters -----------------------

  rootBlockDevice(disk: BlockDevice | DiskSpec): this {
    this.opts.rootDisk = disk;
    return this;
  }

  upperBlockDevice(disk: BlockDevice | DiskSpec): this {
    this.opts.upperDisk = disk;
    return this;
  }

  upperTmpfsSize(mib: number): this {
    this.opts.upperTmpfsSizeMiB = mib;
    return this;
  }

  agentd(source: AgentdSource): this {
    this.opts.agentd = source;
    return this;
  }

  kernel(kernel: CreateKernelOptions["kernel"]): this {
    this.opts.kernel = kernel;
    return this;
  }

  memory64(enabled: boolean): this {
    this.opts.memory64 = enabled;
    return this;
  }

  disableAslr(enabled: boolean): this {
    this.opts.disableAslr = enabled;
    return this;
  }

  imageBaseUrl(url: string | URL): this {
    this.opts.imageBaseUrl = url;
    return this;
  }

  imageCache(mode: ImageCacheMode, store?: ImageCacheStore): this {
    this.opts.imageCache = mode;
    if (store) this.opts.imageCacheStore = store;
    return this;
  }

  imageSha256(hex: string): this {
    this.opts.imageSha256 = hex;
    return this;
  }

  worker(
    enabled: boolean,
    opts?: { shared?: boolean; compileInWorker?: boolean },
  ): this {
    this.opts.worker = enabled;
    if (opts?.shared !== undefined) this.opts.shared = opts.shared;
    if (opts?.compileInWorker !== undefined) this.opts.compileInWorker = opts.compileInWorker;
    return this;
  }

  mount(mount: SandboxMount): this {
    this.mountList.push(mount);
    return this;
  }

  mounts(mounts: readonly SandboxMount[]): this {
    this.mountList.push(...mounts);
    return this;
  }

  runtimeShare(share: ShareBackend): this {
    this.opts.runtimeShare = share;
    return this;
  }

  net(net: NetBackend | NetSpec): this {
    this.opts.net = net;
    return this;
  }

  onConsole(cb: (chunk: Uint8Array) => void): this {
    this.opts.onConsole = cb;
    return this;
  }

  onProgress(cb: (progress: BootProgress) => void): this {
    this.opts.onProgress = cb;
    return this;
  }

  onAssetProgress(cb: (progress: AssetDownloadProgress) => void): this {
    this.opts.onAssetProgress = cb;
    return this;
  }

  signal(signal: AbortSignal): this {
    this.opts.signal = signal;
    return this;
  }

  fetchImpl(fn: typeof fetch): this {
    this.opts.fetchImpl = fn;
    return this;
  }

  createKernelImpl(fn: (opts: CreateKernelOptions & WorkerOption) => Promise<KernelHandle>): this {
    this.opts.createKernelImpl = fn;
    return this;
  }

  restore(snapshot: KernelSnapshot): this {
    this.opts.restore = snapshot;
    return this;
  }

  private finalizeOptions(): SandboxOptions {
    return {
      ...this.opts,
      env: this.envMap.size > 0 ? Object.fromEntries(this.envMap) : this.opts.env,
      mounts: this.mountList.length > 0 ? [...this.mountList] : this.opts.mounts,
    };
  }

  /** Create and start the sandbox. */
  create(): Promise<Sandbox> {
    return Sandbox.createFromOptions(this.finalizeOptions(), Boolean(this.opts.restore));
  }

  /** Resume a previously suspended sandbox snapshot from `store` under `id`. */
  resume(store: SnapshotStore, id: string): Promise<Sandbox> {
    return Sandbox.resume(this.finalizeOptions(), store, id);
  }
}

/**
 * Running Microsandbox (`agentd` + `unkernel`) exposing the same `Sandbox` API
 * as `microsandbox` (`sdk/node-ts`) across browsers, mobile WebViews, and Node.
 */
export class Sandbox implements AsyncDisposable {
  readonly name: string;
  private readonly defaultShell: string;
  private readonly defaultCwd: string | null;
  private readonly defaultUser: string | null;
  private readonly defaultEnv: ReadonlyMap<string, string>;
  private stopped = false;

  private constructor(
    name: string,
    readonly vm: KernelHandle,
    readonly client: AgentClient,
    readonly ready: ReadyPayload,
    readonly runtimeShare: ShareBackend,
    readonly inWorker: boolean,
    private readonly p9Server: P9ServerHandle,
    private readonly controlListener: { close(): void },
    defaults: {
      shell: string;
      cwd: string | null;
      user: string | null;
      env: ReadonlyMap<string, string>;
    },
  ) {
    this.name = name;
    this.defaultShell = defaults.shell;
    this.defaultCwd = defaults.cwd;
    this.defaultUser = defaults.user;
    this.defaultEnv = defaults.env;
  }

  /** Create a fluent builder for a new sandbox (identical to `microsandbox`). */
  static builder(name = "sandbox"): SandboxBuilder {
    return new SandboxBuilder(name);
  }

  /**
   * Resume a previously suspended sandbox from `store` under `id`.
   *
   * `unkernel` resets guest `AF_VSOCK` streams on snapshot restore; `agentd`
   * detects the reset on its control channel, reconnects to CID 2 port 5000,
   * and re-advertises `core.ready` without re-running `core.bootstrap`.
   */
  static async resume(
    options: SandboxOptions,
    store: SnapshotStore,
    id: string,
  ): Promise<Sandbox> {
    const snapshot = await Sandbox.loadSnapshot(store, id);
    if (!snapshot) {
      throw new Error(`no snapshot found in store for id "${id}"`);
    }
    return Sandbox.createFromOptions({ ...options, restore: snapshot }, true);
  }

  /** Load a previously suspended snapshot from `store`. */
  static async loadSnapshot(store: SnapshotStore, id: string) {
    const encoded = await store.load(id);
    if (!encoded) return null;
    return decodeSnapshot(encoded);
  }

  /** @internal */
  static async createFromOptions(
    options: SandboxOptions,
    isRestore: boolean,
  ): Promise<Sandbox> {
    if (!options.rootDisk && !options.image) {
      throw new Error(
        'Sandbox requires either `.image("alpine")` or `.rootBlockDevice(...)`',
      );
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
    const shares = new Map<string, ShareBackend>([[RUNTIME_FS_TAG, runtimeShare]]);
    const dirMounts: Array<Record<string, unknown>> = [];
    const fileMounts: Array<Record<string, unknown>> = [];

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

    const disks = options.upperDisk ? [rootDisk, options.upperDisk] : [rootDisk];
    const disksAreSpecs = disks.every((d) => isDiskSpec(d));
    const netIsSpec = options.net === undefined || isNetSpec(options.net);
    const workerCompatible = disksAreSpecs && netIsSpec;

    if (options.worker === true && !workerCompatible) {
      const reasons: string[] = [];
      if (!disksAreSpecs) {
        reasons.push(
          'disks must be worker-compatible DiskSpecs (e.g. `.image("alpine")` with `imageCache("range")`, `{ kind: "http", url }`, or `{ kind: "file", path }`)',
        );
      }
      if (!netIsSpec) {
        reasons.push('`net` must be a NetSpec (e.g. `{ kind: "net", backend: { kind: "wisp", servers } }`) or omitted');
      }
      throw new Error(
        `worker: true cannot be used with inline JS callbacks: ${reasons.join("; ")} (set \`.worker(false)\` to run inline)`,
      );
    }

    const useWorker = options.worker ?? (isBrowserRuntime() && workerCompatible);
    const sandboxName = options.name ?? options.hostname ?? "sandbox";
    const hostname = options.hostname ?? sandboxName;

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
    if ((options.cpus ?? 1) > 1) {
      cmdlineParts.push("kw.smp=boot");
    }

    const kernelOpts: CreateKernelOptions & WorkerOption = {
      kernel: options.kernel,
      initrd,
      disks,
      cpus: options.cpus ?? 1,
      maxCpus: options.maxCpus,
      memoryMiB: options.memoryMiB ?? 256,
      maxMemoryMiB: options.maxMemoryMiB,
      memory64: options.memory64,
      cmdline: isRestore ? undefined : cmdlineParts.join(" "),
      net: options.net,
      restore: options.restore,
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

    const bootFn =
      options.createKernelImpl ??
      ((opts: CreateKernelOptions & WorkerOption) => createKernel(opts));
    const vm = await bootFn(kernelOpts);
    if (options.onConsole) {
      vm.onOutput(options.onConsole);
    }
    if (!vm.vsock) {
      vm.stop();
      throw new Error("unkernel instance has no AF_VSOCK device");
    }

    const p9Server = serveP9Shares(vm.vsock, P9_PORT, shares);
    const controlListener = vm.vsock.listen(CONTROL_PORT);

    try {
      const conn = (await controlListener.accept()) as VsockConnection | null;
      if (!conn) throw new Error("control vsock listener closed before agentd connected");
      const transport = new VsockTransport(conn);

      if (!isRestore) {
        const bootstrap = {
          init_failure_ack: true,
          block_root: {
            kind: "oci-erofs",
            lower: "/dev/wda",
            upper: options.upperDisk
              ? { kind: "device", device: "/dev/wdb", fstype: "ext4" }
              : { kind: "tmpfs", size_mib: options.upperTmpfsSizeMiB ?? 64 },
          },
          dir_mounts: dirMounts,
          file_mounts: fileMounts,
          hostname,
        };

        await transport.write(encodeControlFrame("core.bootstrap", bootstrap, 0, 0));
      }

      let readyFrameBytes: Uint8Array | null = null;
      let readyPayload: ReadyPayload | null = null;
      for (;;) {
        const queued = await readRawFrame(transport);
        if (!queued) throw new Error("agentd closed control vsock before sending core.ready");
        const env = decode(queued.frame.body) as { v: number; t: string; p: Uint8Array };
        const payload = decode(env.p) as Record<string, unknown>;

        if (env.t === "core.init.resolved") {
          await transport.write(encodeControlFrame("core.init.ack", {}, 0, 0));
          continue;
        }
        if (env.t === "core.error") {
          await transport.write(encodeControlFrame("core.init.ack", { failure: true }, 0, 0));
          throw new Error(`agentd init failed: ${String(payload.message ?? JSON.stringify(payload))}`);
        }
        if (env.t === "core.ready") {
          readyFrameBytes = encodeFrame(queued.frame);
          readyPayload = payload as ReadyPayload;
          break;
        }
        throw new Error(`unexpected pre-ready message from agentd: ${env.t}`);
      }

      const prologue = new Uint8Array(8);
      const view = new DataView(prologue.buffer);
      view.setUint32(0, 1);
      view.setUint32(4, 0x7fffffff);

      const prefix = new Uint8Array(prologue.length + readyFrameBytes!.length);
      prefix.set(prologue, 0);
      prefix.set(readyFrameBytes!, prologue.length);

      const client = await AgentClient.connectTransport(new PrefixedByteTransport(prefix, transport));
      return new Sandbox(
        sandboxName,
        vm,
        client,
        readyPayload!,
        runtimeShare,
        useWorker,
        p9Server,
        controlListener,
        {
          shell: options.shell ?? "/bin/sh",
          cwd: options.workdir ?? null,
          user: options.user ?? null,
          env: new Map(Object.entries(options.env ?? {})),
        },
      );
    } catch (err) {
      controlListener.close();
      await p9Server.close();
      vm.stop();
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
    const builder = new ExecOptionsBuilder().args(args);
    return startExecStream(this.client, cmd, builder.build(this.execDefaults()));
  }

  async execStreamWith(
    cmd: string,
    configure: (b: ExecOptionsBuilder) => ExecOptionsBuilder,
  ): Promise<ExecHandle> {
    const builder = configure(new ExecOptionsBuilder());
    return startExecStream(this.client, cmd, builder.build(this.execDefaults()));
  }

  async shell(script: string): Promise<ExecOutput> {
    return this.exec(this.defaultShell, ["-c", script]);
  }

  async shellStream(script: string): Promise<ExecHandle> {
    return this.execStream(this.defaultShell, ["-c", script]);
  }

  // -- Filesystem (exact match with `microsandbox`) -----------------------

  fs(): SandboxFsOps {
    return new SandboxFsOps(this.client);
  }

  // -- Lifecycle (matching `microsandbox` + additive unkernel/mobile) -----

  /** Live-resize the number of online guest vCPUs (`1..=maxCpus`) without restarting. */
  async setCpus(target: number, opts?: { timeout?: number }): Promise<number> {
    if (!this.vm.setCpus) {
      throw new Error("unkernel instance does not support live CPU hotplug");
    }
    return this.vm.setCpus(target, opts);
  }

  /** Live-resize guest RAM (`1..=maxMemoryMiB` MiB) via `kwballoon` without restarting. */
  async setMemory(targetMiB: number, opts?: { timeout?: number }): Promise<number> {
    if (!this.vm.setMemory) {
      throw new Error("unkernel instance does not support live memory resize");
    }
    return this.vm.setMemory(targetMiB, opts);
  }

  /**
   * Park the VM, persist its encoded memory snapshot to `store` under `id`,
   * and release guest RAM (essential before iOS Jetsam kills a backgrounded WebView).
   */
  async suspend(store: SnapshotStore, id: string): Promise<{ bytes: number }> {
    let savedBytes = 0;
    await this.vm.snapshot({
      commit: async (snap) => {
        const encoded = encodeSnapshot(snap);
        savedBytes = encoded.length;
        await store.save(id, encoded);
      },
    });
    this.stopped = true;
    this.controlListener.close();
    await this.p9Server.close();
    await this.client.close().catch(() => {});
    return { bytes: savedBytes };
  }

  /** Gracefully power off the sandbox and release all host listeners. */
  async stop(timeoutMs = 5000): Promise<void> {
    if (this.stopped) return;
    this.stopped = true;
    try {
      const stream = await this.client.openStream(typedMessage("core.shutdown", {}));
      stream.close();
      const result = await Promise.race([
        this.vm.exited,
        new Promise<null>((resolve) => setTimeout(() => resolve(null), timeoutMs)),
      ]);
      if (!result) {
        this.vm.stop();
        await this.vm.exited;
      }
    } finally {
      this.controlListener.close();
      await this.p9Server.close();
      await this.client.close().catch(() => {});
    }
  }

  /** Stop and dispose the sandbox (alias for `stop()`). */
  async destroy(): Promise<void> {
    await this.stop();
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.stop();
  }
}
