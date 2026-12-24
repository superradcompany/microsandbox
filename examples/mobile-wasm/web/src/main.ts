// Shared browser / iOS WKWebView / Android WebView entrypoint for running
// Microsandbox (`agentd` + `unkernel`) on mobile with native host bridging and
// OPFS snapshot/restore lifecycle persistence.

import {
  MemoryShare,
  MemorySnapshotStore,
  MiB,
  Microsandbox,
  NativeBridgeClient,
  OpfsSnapshotStore,
  Sandbox,
  Snapshot,
  attachPageLifecycle,
  createNativeBridgeNet,
  createNativeBridgeShare,
  detectBrowserCapabilities,
  memoryRoDisk,
  type NativeBridgeMessage,
  type NativeBridgeRequest,
  type NativeBridgeTransport,
  type SandboxBuilder,
  type SnapshotStore,
} from "@microsandbox/wasm";

declare global {
  interface Window {
    webkit?: {
      messageHandlers?: {
        msbBridge?: { postMessage(msg: NativeBridgeRequest): void };
      };
    };
    MsbBridge?: { postMessage(json: string): void };
    __msbNativeReceive?: (msg: NativeBridgeMessage | string) => void;
    msbSandbox?: Sandbox | null;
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

let activeSandbox: Sandbox | null = null;
let detachLifecycle: (() => void) | null = null;
let cachedAssets: { agentdBytes: Uint8Array; rootfsBytes: Uint8Array } | null = null;
let snapshotStore: SnapshotStore | null = null;

async function buildSandbox(): Promise<SandboxBuilder> {
  if (!cachedAssets) {
    const [agentdResp, rootfsResp] = await Promise.all([
      fetch("./agentd"),
      fetch("./alpine.erofs"),
    ]);
    cachedAssets = {
      agentdBytes: new Uint8Array(await agentdResp.arrayBuffer()),
      rootfsBytes: new Uint8Array(await rootfsResp.arrayBuffer()),
    };
  }

  const nativeTransport = detectNativeTransport();
  const bridge = nativeTransport ? new NativeBridgeClient(nativeTransport) : null;
  const caps = detectBrowserCapabilities();

  const workspaceShare = bridge
    ? createNativeBridgeShare(bridge, "workspace")
    : new MemoryShare({ "README.txt": "running in pure browser MemoryShare\n" });

  log(
    `Isolation: crossOriginIsolated=${caps.crossOriginIsolated}, cpus=${caps.recommendedCpus}, opfs=${caps.opfs}`,
  );

  const assets = cachedAssets;
  const builder = Sandbox.builder("msb-mobile")
    .agentd(assets.agentdBytes)
    .imageWith((img) => img.blockDevice(memoryRoDisk(assets.rootfsBytes)))
    .kernel("./unkernel.wasm")
    .memory(MiB(128))
    .cpus(caps.recommendedCpus)
    .worker(false)
    .volume("/workspace", (v) => v.share(workspaceShare));

  if (bridge) {
    builder.network((n) => n.backend(createNativeBridgeNet(bridge)));
  }
  return builder;
}

async function bootOrResume(): Promise<void> {
  if (!snapshotStore) {
    snapshotStore = await createSnapshotStore();
    Microsandbox.configure({ snapshotStore });
  }
  const builder = await buildSandbox();
  const existingGroup = await Snapshot.get(SNAPSHOT_ID).catch(() => null);
  const existingHead = existingGroup ? await existingGroup.head() : null;

  if (existingHead) {
    log("Restoring sandbox from OPFS snapshot...");
    activeSandbox = await Sandbox.restore(SNAPSHOT_ID)
      .name("msb-mobile")
      .snapshotStore(snapshotStore)
      .rootDisk(memoryRoDisk(cachedAssets!.rootfsBytes))
      .restore();
    log("Restored! All guest RAM and 9P mounts are live.");
  } else {
    log("Cold-booting agentd inside Wasm runtime...");
    activeSandbox = await builder.create();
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
        const created = await sb.snapshot(SNAPSHOT_ID);
        await sb.stop();
        log(`Auto-parked on background (${created.checkpoint.metadata.sizeBytes} bytes saved).`);
      } catch (err) {
        log(`Snapshot error: ${String(err)}`);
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
    .shell("uname -a; nproc; ls -la /workspace")
    .then((out) => log(`exit=${out.code}\n${out.stdout()}${out.stderr()}`))
    .catch((err) => log(`Exec error: ${String(err)}`));
});

document.getElementById("suspend")?.addEventListener("click", () => {
  if (!activeSandbox || !snapshotStore) return;
  const sb = activeSandbox;
  activeSandbox = null;
  window.msbSandbox = null;
  void sb
    .snapshot(SNAPSHOT_ID)
    .then(async (created) => {
      await sb.stop();
      log(`Saved snapshot to store (${created.checkpoint.metadata.sizeBytes} bytes).`);
    })
    .catch((err) => log(`Snapshot error: ${String(err)}`));
});
