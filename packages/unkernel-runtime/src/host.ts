// High-level universal `UnkernelSandbox` for browsers, mobile WebViews (iOS
// WKWebView / Android WebView), and Node. Boots static `aarch64` `agentd` as
// PID 1 inside `unkernel`, serves 9P2000.L host shares (`/.msb` + user mounts),
// connects `@microsandbox/agent-client` over `VsockTransport`, and supports
// mobile-friendly `suspend()` / `resume()` snapshots.

import { decode, encode } from "cbor-x";
import { AgentClient, VsockTransport, typedMessage, type ReadyPayload } from "@microsandbox/agent-client";
import { encodeFrame, readRawFrame, type ByteTransport } from "@microsandbox/protocol-client";
import {
  createKernel,
  decodeSnapshot,
  encodeSnapshot,
  type CreateKernelOptions,
  type KernelHandle,
  type VsockConnection,
} from "unkernel";

import { buildAgentdInitrd } from "./initrd.js";
import { MemoryShare, serveP9Shares, type P9ServerHandle } from "./p9-server.js";
import type {
  ExecOptions,
  ExecResult,
  ShareBackend,
  SnapshotStore,
  UnkernelSandboxOptions,
} from "./types.js";

const CONTROL_PORT = 5000;
const P9_PORT = 564;
const RUNTIME_FS_TAG = "msb_runtime";
const BOOTSTRAP_PROTOCOL_VERSION = 12;

const decoder = new TextDecoder();
const encoder = new TextEncoder();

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

/** High-level filesystem helpers routed through `agentd`'s `core.fs.request`. */
export class SandboxFs {
  constructor(private readonly client: AgentClient) {}

  async writeFile(path: string, content: string | Uint8Array): Promise<void> {
    const bytes = typeof content === "string" ? encoder.encode(content) : content;
    const openResp = (
      await this.client.request(
        typedMessage("core.fs.request", {
          op: {
            OpenFile: {
              path,
              options: {
                read: false,
                write: true,
                create: true,
                truncate: true,
                append: false,
                create_new: false,
                mode: null,
              },
            },
          },
        }),
      )
    ).decodePayload<{ ok: boolean; error?: string; data?: { Handle?: number } }>();

    if (!openResp.ok || openResp.data?.Handle === undefined) {
      throw new Error(`fs.writeFile(${path}) open failed: ${openResp.error ?? "unknown"}`);
    }
    const handle = openResp.data.Handle;
    try {
      const stream = await this.client.openStream(
        typedMessage("core.fs.request", {
          op: { Write: { handle, offset: 0, len: null } },
        }),
      );
      if (bytes.length > 0) {
        await stream.send(typedMessage("core.fs.data", { data: bytes }));
      }
      await stream.send(typedMessage("core.fs.data", { data: new Uint8Array(0) }));
      const done = (await stream.next())?.decodePayload<{ ok: boolean; error?: string }>();
      if (!done?.ok) {
        throw new Error(`fs.writeFile(${path}) write failed: ${done?.error ?? "unknown"}`);
      }
    } finally {
      await this.client
        .request(typedMessage("core.fs.request", { op: { CloseHandle: { handle } } }))
        .catch(() => {});
    }
  }

  async readFile(path: string): Promise<Uint8Array> {
    const openResp = (
      await this.client.request(
        typedMessage("core.fs.request", {
          op: {
            OpenFile: {
              path,
              options: {
                read: true,
                write: false,
                create: false,
                truncate: false,
                append: false,
                create_new: false,
                mode: null,
              },
            },
          },
        }),
      )
    ).decodePayload<{ ok: boolean; error?: string; data?: { Handle?: number } }>();

    if (!openResp.ok || openResp.data?.Handle === undefined) {
      throw new Error(`fs.readFile(${path}) open failed: ${openResp.error ?? "unknown"}`);
    }
    const handle = openResp.data.Handle;
    try {
      const stream = await this.client.openStream(
        typedMessage("core.fs.request", {
          op: { Read: { handle, offset: 0, len: null } },
        }),
      );
      const chunks: Uint8Array[] = [];
      let total = 0;
      for await (const frame of stream) {
        if (frame.type === "core.fs.data") {
          const { data } = frame.decodePayload<{ data: Uint8Array }>();
          chunks.push(data);
          total += data.length;
        } else if (frame.type === "core.fs.response") {
          const resp = frame.decodePayload<{ ok: boolean; error?: string }>();
          if (!resp.ok) throw new Error(`fs.readFile(${path}) failed: ${resp.error ?? "unknown"}`);
        }
      }
      const merged = new Uint8Array(total);
      let off = 0;
      for (const chunk of chunks) {
        merged.set(chunk, off);
        off += chunk.length;
      }
      return merged;
    } finally {
      await this.client
        .request(typedMessage("core.fs.request", { op: { CloseHandle: { handle } } }))
        .catch(() => {});
    }
  }

  async readText(path: string): Promise<string> {
    return decoder.decode(await this.readFile(path));
  }
}

/**
 * Running Microsandbox (`agentd` + `unkernel`) accessible in browsers, mobile
 * WebViews (iOS `WKWebView` / Android WebView), and Node.
 */
export class UnkernelSandbox {
  readonly fs: SandboxFs;

  private constructor(
    readonly vm: KernelHandle,
    readonly client: AgentClient,
    readonly ready: ReadyPayload,
    readonly runtimeShare: ShareBackend,
    private readonly p9Server: P9ServerHandle,
    private readonly controlListener: { close(): void },
  ) {
    this.fs = new SandboxFs(client);
  }

  /**
   * Boot a fresh Microsandbox inside `unkernel` with `agentd` as PID 1.
   */
  static async boot(options: UnkernelSandboxOptions): Promise<UnkernelSandbox> {
    return UnkernelSandbox.startInternal(options, false);
  }

  /**
   * Resume a previously suspended Microsandbox from `store` under `id`.
   *
   * `unkernel` resets guest `AF_VSOCK` streams on snapshot restore; `agentd`
   * detects the reset on its control channel, reconnects to CID 2 port 5000,
   * and re-advertises `core.ready` without re-running `core.bootstrap`.
   */
  static async resume(
    options: UnkernelSandboxOptions,
    store: SnapshotStore,
    id: string,
  ): Promise<UnkernelSandbox> {
    const snapshot = await UnkernelSandbox.loadSnapshot(store, id);
    if (!snapshot) {
      throw new Error(`no snapshot found in store for id "${id}"`);
    }
    return UnkernelSandbox.startInternal({ ...options, restore: snapshot }, true);
  }

  private static async startInternal(
    options: UnkernelSandboxOptions,
    isRestore: boolean,
  ): Promise<UnkernelSandbox> {
    const initrd = isRestore ? undefined : buildAgentdInitrd(options.agentdBytes);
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

    const disks = options.upperDisk ? [options.rootDisk, options.upperDisk] : [options.rootDisk];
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

    const kernelOpts: CreateKernelOptions = {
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
    };

    const bootFn = options.createKernelImpl ?? ((opts: CreateKernelOptions) => createKernel(opts));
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
          hostname: options.hostname ?? "microsandbox",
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
      return new UnkernelSandbox(vm, client, readyPayload!, runtimeShare, p9Server, controlListener);
    } catch (err) {
      controlListener.close();
      await p9Server.close();
      vm.stop();
      throw err;
    }
  }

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

  /** Execute a command inside the guest through `agentd`. */
  async exec(cmd: string, args: string[] = [], opts: ExecOptions = {}): Promise<ExecResult> {
    const stream = await this.client.openStream(
      typedMessage("core.exec.request", {
        cmd,
        args,
        env: opts.env ?? [],
        cwd: opts.cwd ?? null,
        user: opts.user ?? null,
        tty: false,
      }),
    );

    let pid: number | null = null;
    let stdout = "";
    let stderr = "";
    let exitCode = -1;

    for await (const frame of stream) {
      const payload = frame.decodePayload<Record<string, unknown>>();
      if (frame.type === "core.exec.started") {
        pid = Number(payload.pid);
      } else if (frame.type === "core.exec.stdout") {
        stdout += decoder.decode(payload.data as Uint8Array);
      } else if (frame.type === "core.exec.stderr") {
        stderr += decoder.decode(payload.data as Uint8Array);
      } else if (frame.type === "core.exec.exited") {
        exitCode = Number(payload.code);
      } else if (frame.type === "core.exec.failed") {
        throw new Error(`exec failed: ${String(payload.message ?? JSON.stringify(payload))}`);
      }
    }

    return { pid, stdout, stderr, exitCode };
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
    this.controlListener.close();
    await this.p9Server.close();
    await this.client.close().catch(() => {});
    return { bytes: savedBytes };
  }

  /**
   * Load a previously suspended snapshot from `store` so the caller can restore
   * it with `unkernel`'s `createKernel({ restore })`.
   */
  static async loadSnapshot(store: SnapshotStore, id: string) {
    const encoded = await store.load(id);
    if (!encoded) return null;
    return decodeSnapshot(encoded);
  }

  /** Gracefully power off `agentd` and tear down all host listeners. */
  async shutdown(timeoutMs = 5000): Promise<{ kind: string; code: number | null }> {
    try {
      const stream = await this.client.openStream(typedMessage("core.shutdown", {}));
      stream.close();
      const result = await Promise.race([
        this.vm.exited,
        new Promise<null>((resolve) => setTimeout(() => resolve(null), timeoutMs)),
      ]);
      if (!result) {
        this.vm.stop();
        const forced = await this.vm.exited;
        return { kind: forced.kind, code: forced.code };
      }
      return { kind: result.kind, code: result.code };
    } finally {
      this.controlListener.close();
      await this.p9Server.close();
      await this.client.close().catch(() => {});
    }
  }
}
