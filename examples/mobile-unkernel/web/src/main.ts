// Shared browser / iOS WKWebView / Android WebView entrypoint for running
// Microsandbox (`agentd` + `unkernel`) on mobile with native host bridging and
// OPFS suspend/resume lifecycle persistence.

import {
  MemoryShare,
  MemorySnapshotStore,
  NativeBridgeClient,
  OpfsSnapshotStore,
  UnkernelSandbox,
  attachPageLifecycle,
  createNativeBridgeNet,
  createNativeBridgeShare,
  type NativeBridgeMessage,
  type NativeBridgeRequest,
  type NativeBridgeTransport,
  type SnapshotStore,
  type UnkernelSandboxOptions,
} from "@microsandbox/unkernel-runtime";
import { F_RO, type BlockDevice } from "unkernel";

declare global {
  interface Window {
    webkit?: {
      messageHandlers?: {
        msbBridge?: { postMessage(msg: NativeBridgeRequest): void };
      };
    };
    MsbBridge?: { postMessage(json: string): void };
    __msbNativeReceive?: (msg: NativeBridgeMessage | string) => void;
    msbSandbox?: UnkernelSandbox | null;
  }
}

const SNAPSHOT_ID = "mobile-primary";

/** Detect iOS WKWebView or Android WebView native bridge transport if present. */
function detectNativeTransport(): NativeBridgeTransport | null {
  const ios = window.webkit?.messageHandlers?.msbBridge;
  const android = window.MsbBridge;
  if (!ios && !android) return null;

  const listeners = new Set<(msg: NativeBridgeMessage) => void>();
  window.__msbNativeReceive = (raw) => {
    const msg = typeof raw === "string" ? (JSON.parse(raw) as NativeBridgeMessage) : raw;
    for (const fn of listeners) fn(msg);
  };

  return {
    postMessage(req) {
      if (ios) ios.postMessage(req);
      else android!.postMessage(JSON.stringify(req));
    },
    onMessage(handler) {
      listeners.add(handler);
      return () => listeners.delete(handler);
    },
  };
}

/** Wrap a fetched read-only EROFS image buffer as a synchronous `unkernel` BlockDevice. */
function memoryRoDisk(bytes: Uint8Array): BlockDevice {
  return {
    size: bytes.length,
    flags: F_RO,
    read(off: number, views: Uint8Array[]) {
      let cur = off;
      for (const v of views) {
        const end = Math.min(bytes.length, cur + v.length);
        const copied = Math.max(0, end - cur);
        if (copied > 0) v.set(bytes.subarray(cur, cur + copied), 0);
        if (copied < v.length) v.fill(0, copied);
        cur += v.length;
      }
    },
    write() {
      throw new Error("root EROFS disk is read-only");
    },
  };
}

async function createSnapshotStore(): Promise<SnapshotStore> {
  if (typeof navigator !== "undefined" && typeof navigator.storage?.getDirectory === "function") {
    const root = await navigator.storage.getDirectory();
    return new OpfsSnapshotStore(root);
  }
  return new MemorySnapshotStore();
}

const outEl = document.getElementById("out");
const log = (line: string) => {
  if (outEl) outEl.textContent = `${outEl.textContent ?? ""}\n${line}`;
};

let activeSandbox: UnkernelSandbox | null = null;
let detachLifecycle: (() => void) | null = null;
let cachedOpts: UnkernelSandboxOptions | null = null;
let snapshotStore: SnapshotStore | null = null;

/** Choose multi-vCPU SMP + worker mode automatically when COOP/COEP isolation is active. */
function detectSmpPolicy(): { isolated: boolean; cpus: number; worker: boolean } {
  const isolated =
    Boolean(globalThis.crossOriginIsolated) && typeof SharedArrayBuffer !== "undefined";
  const hw = typeof navigator !== "undefined" ? navigator.hardwareConcurrency || 2 : 2;
  const cpus = isolated ? Math.min(4, Math.max(2, hw)) : 1;
  return { isolated, cpus, worker: isolated };
}

async function buildOptions(): Promise<UnkernelSandboxOptions> {
  if (cachedOpts) return cachedOpts;
  const [agentdResp, rootfsResp] = await Promise.all([
    fetch("./agentd"),
    fetch("./alpine.erofs"),
  ]);
  const agentdBytes = new Uint8Array(await agentdResp.arrayBuffer());
  const rootDisk = memoryRoDisk(new Uint8Array(await rootfsResp.arrayBuffer()));

  const nativeTransport = detectNativeTransport();
  const bridge = nativeTransport ? new NativeBridgeClient(nativeTransport) : null;
  const smp = detectSmpPolicy();

  const workspaceShare = bridge
    ? createNativeBridgeShare(bridge, "workspace")
    : new MemoryShare({ "README.txt": "running in pure browser MemoryShare\n" });

  log(
    `Isolation: crossOriginIsolated=${smp.isolated}, cpus=${smp.cpus}, worker=${smp.worker}`,
  );

  cachedOpts = {
    agentdBytes,
    rootDisk,
    kernel: "./unkernel.wasm",
    memoryMiB: 128,
    cpus: smp.cpus,
    worker: smp.worker,
    hostname: "msb-mobile",
    net: bridge ? createNativeBridgeNet(bridge) : undefined,
    mounts: [{ tag: "work", guestPath: "/workspace", share: workspaceShare }],
  };
  return cachedOpts;
}

async function bootOrResume(): Promise<void> {
  snapshotStore ??= await createSnapshotStore();
  const opts = await buildOptions();
  const existing = await UnkernelSandbox.loadSnapshot(snapshotStore, SNAPSHOT_ID);

  if (existing) {
    log("Resuming suspended sandbox from OPFS snapshot...");
    activeSandbox = await UnkernelSandbox.resume(opts, snapshotStore, SNAPSHOT_ID);
    log("Resumed! All guest RAM and 9P mounts are live.");
  } else {
    log("Cold-booting agentd inside unkernel...");
    activeSandbox = await UnkernelSandbox.boot(opts);
    log(`Ready! agentd=${activeSandbox.ready.agent_version}`);
  }

  window.msbSandbox = activeSandbox;
  detachLifecycle?.();
  detachLifecycle = attachPageLifecycle({
    onBackground: async () => {
      if (!activeSandbox || !snapshotStore) return;
      const sb = activeSandbox;
      activeSandbox = null;
      window.msbSandbox = null;
      try {
        const { bytes } = await sb.suspend(snapshotStore, SNAPSHOT_ID);
        log(`Auto-suspended on background (${bytes} bytes saved).`);
      } catch (err) {
        log(`Suspend error: ${String(err)}`);
      }
    },
    onForeground: async () => {
      if (!activeSandbox) {
        await bootOrResume();
      }
    },
  });
}

document.getElementById("boot")?.addEventListener("click", () => {
  void bootOrResume().catch((err) => log(`Boot error: ${String(err)}`));
});

document.getElementById("exec")?.addEventListener("click", () => {
  if (!activeSandbox) {
    log("Sandbox not running. Click Boot / Resume first.");
    return;
  }
  void activeSandbox
    .exec("/bin/sh", ["-c", "uname -a; nproc; ls -la /workspace"])
    .then((res) => log(`exit=${res.exitCode}\n${res.stdout}${res.stderr}`))
    .catch((err) => log(`Exec error: ${String(err)}`));
});

document.getElementById("suspend")?.addEventListener("click", () => {
  if (!activeSandbox || !snapshotStore) return;
  const sb = activeSandbox;
  activeSandbox = null;
  window.msbSandbox = null;
  void sb
    .suspend(snapshotStore, SNAPSHOT_ID)
    .then(({ bytes }) => log(`Suspended to store (${bytes} bytes).`))
    .catch((err) => log(`Suspend error: ${String(err)}`));
});
