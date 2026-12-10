// Out-of-process `unkernel` worker launched by `microsandbox-runtime`
// (`UnkernelBackend`). Consumes an `UnkernelLaunchSpec` JSON file, mounts
// disks (raw / VMDK), serves host shares over 9P2000.L on AF_VSOCK, and bridges
// guest AF_VSOCK streams directly to the Rust host's Unix sockets (`AgentRelay`
// via `AgentConsoleStreamBridge` + user vsock routes).

import { createWriteStream, existsSync } from "node:fs";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { createConnection, createServer } from "node:net";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { createKernel, decodeSnapshot, encodeSnapshot, openDisk, openDistroDisk } from "unkernel";

import { openQcow2Disk } from "../../../packages/unkernel-runtime/dist/node.js";
import { buildAgentdInitrd } from "./initrd.mjs";
import { serveP9Exports } from "./p9.mjs";
import { openVmdkExtentDisk } from "./vmdk.mjs";

const decoder = new TextDecoder();
const MAX_ETH_FRAME_BYTES = 65536;

/**
 * Create an `unkernel` `NetDevice` (`kwnet`) that bridges raw L2 Ethernet frames
 * over a local Unix stream socket (`[u32 BE len][frame]`) to Microsandbox's
 * in-process Rust `SmoltcpNetwork`.
 */
async function connectFramedNetDevice(netSpec) {
  const sock = await new Promise((resolve, reject) => {
    const s = createConnection(netSpec.net_sock);
    s.once("connect", () => resolve(s));
    s.once("error", reject);
  });

  let attachedKernel = null;
  let pendingRx = [];
  let rxBuf = Buffer.alloc(0);
  let closed = false;

  sock.on("data", (chunk) => {
    if (closed) return;
    rxBuf = rxBuf.length === 0 ? chunk : Buffer.concat([rxBuf, chunk]);
    while (rxBuf.length >= 4) {
      const len = rxBuf.readUInt32BE(0);
      if (len === 0 || len > MAX_ETH_FRAME_BYTES) {
        sock.destroy();
        return;
      }
      if (rxBuf.length < 4 + len) break;
      const frame = Uint8Array.from(rxBuf.subarray(4, 4 + len));
      rxBuf = rxBuf.subarray(4 + len);
      if (attachedKernel) {
        attachedKernel.receiveFrame(frame);
      } else {
        pendingRx.push(frame);
      }
    }
  });

  sock.on("error", () => {});

  return {
    mac: Uint8Array.from(netSpec.mac),
    attach(kernel) {
      attachedKernel = kernel;
      for (const frame of pendingRx.splice(0)) {
        kernel.receiveFrame(frame);
      }
    },
    send(frame) {
      if (closed || sock.destroyed || frame.length === 0 || frame.length > MAX_ETH_FRAME_BYTES) {
        return;
      }
      const hdr = Buffer.allocUnsafe(4);
      hdr.writeUInt32BE(frame.length, 0);
      sock.write(hdr);
      sock.write(Buffer.from(frame.buffer, frame.byteOffset, frame.byteLength));
    },
    close() {
      if (closed) return;
      closed = true;
      attachedKernel = null;
      pendingRx = [];
      sock.destroy();
    },
  };
}

/**
 * Pipe one guest `AF_VSOCK` connection bidirectionally to a host Unix stream socket.
 */
function bridgeVsockToUnix(conn, sockPath, label) {
  const sock = createConnection(sockPath);
  const reader = conn.readable.getReader();
  const writer = conn.writable.getWriter();
  let closed = false;

  const cleanup = () => {
    if (closed) return;
    closed = true;
    sock.destroy();
    reader.cancel().catch(() => {});
    writer.close().catch(() => {});
    conn.close();
  };

  // Guest -> Host (vsock -> Unix socket)
  (async () => {
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        if (!value || value.length === 0) continue;
        if (!sock.write(value)) {
          await new Promise((resolve, reject) => {
            sock.once("drain", resolve);
            sock.once("error", reject);
            sock.once("close", resolve);
          });
        }
      }
    } catch (err) {
      if (!closed && err?.message !== "the kernel exited") {
        console.error(`[unkernel-bridge:${label}] guest->host error: ${err.message}`);
      }
    } finally {
      cleanup();
    }
  })();

  // Host -> Guest (Unix socket -> vsock)
  let writeChain = Promise.resolve();
  sock.on("data", (chunk) => {
    sock.pause();
    writeChain = writeChain
      .then(async () => {
        if (closed) return;
        await writer.ready;
        await writer.write(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength));
        if (!closed) sock.resume();
      })
      .catch((err) => {
        if (!closed) console.error(`[unkernel-bridge:${label}] host->guest error: ${err.message}`);
        cleanup();
      });
  });

  sock.on("end", () => {
    writeChain.finally(cleanup);
  });
  sock.on("error", (err) => {
    if (!closed) console.error(`[unkernel-bridge:${label}] unix error: ${err.message}`);
    cleanup();
  });
}

function listenAndBridge(vsock, port, sockPath, label, singleShot = false) {
  const listener = vsock.listen(port);
  let closed = false;

  const loop = (async () => {
    while (!closed) {
      let conn;
      try {
        conn = await listener.accept();
      } catch {
        break;
      }
      if (!conn) break;
      bridgeVsockToUnix(conn, sockPath, label);
      if (singleShot) break;
    }
  })();

  return {
    close() {
      closed = true;
      listener.close();
      return loop.catch(() => {});
    },
  };
}

/**
 * Create a mutable `BlockDevice` proxy attached to `unkernel`'s `kwblk` driver
 * so host control operations (`flush_disks`, `rebind_disk` for disk
 * checkpoints, live compaction, and root-disk grow) can flush or atomically
 * swap the underlying disk chain while transparently preserving `flags`,
 * `snapshotState`, `snapshotSeal`, `directRead`, and every other `BlockDevice`
 * contract expected by `unkernel`.
 */
function createSwappableBlockDevice(initial, guestName) {
  let current = initial;
  const slotIdentity = () => ({
    name: guestName,
    identity: `msb:${guestName}`,
    gen: 0,
    stamp: "",
  });
  const control = {
    flush() {
      current?.flush?.();
    },
    async swap(nextInner) {
      const prev = current;
      prev?.flush?.();
      current = nextInner;
      await Promise.resolve().then(() => prev?.close?.()).catch(() => {});
    },
    async close() {
      current?.flush?.();
      await Promise.resolve().then(() => current?.close?.()).catch(() => {});
    },
    get size() {
      return current?.size ?? 0;
    },
  };

  const device = new Proxy(
    {},
    {
      get(_target, prop) {
        if (prop === "close") return () => control.close();
        if (prop === "flush") return () => control.flush();
        // Microsandbox owns disk sealing, CoW overlays, and cryptographic integrity
        // across snapshots and forks. Expose a stable guest-slot identity so
        // restored/forked sandboxes with fresh qcow2 overlay paths match cleanly.
        if (prop === "snapshotState") return () => slotIdentity();
        if (prop === "snapshotSeal") {
          return () => {
            current?.flush?.();
            return {
              state: slotIdentity(),
              done: Promise.resolve(),
            };
          };
        }
        const val = Reflect.get(current, prop, current);
        return typeof val === "function" ? val.bind(current) : val;
      },
      has(_target, prop) {
        return (
          prop === "close" ||
          prop === "flush" ||
          prop === "snapshotState" ||
          prop === "snapshotSeal" ||
          Reflect.has(current, prop)
        );
      },
      ownKeys() {
        return Reflect.ownKeys(current);
      },
      getOwnPropertyDescriptor(_target, prop) {
        return Reflect.getOwnPropertyDescriptor(current, prop);
      },
    },
  );

  return { device, control };
}

async function openSpecDisk(disk) {
  const layers =
    Array.isArray(disk.layers) && disk.layers.length > 0
      ? disk.layers
      : [{ path: disk.path, format: disk.format }];

  let current = undefined;
  for (let i = 0; i < layers.length; i++) {
    const layer = layers[i];
    const isHead = i === layers.length - 1;
    const readOnly = Boolean(disk.readonly || !isHead);

    if (layer.format === "qcow2") {
      current = openQcow2Disk(layer.path, { readOnly, backing: current });
    } else if (layer.format === "vmdk") {
      current = await openVmdkExtentDisk(layer.path);
    } else if (readOnly) {
      try {
        current = await openDistroDisk(layer.path);
      } catch {
        current = await openDisk(layer.path, { readOnly: true });
      }
    } else {
      current = await openDisk(layer.path);
    }
  }
  return current;
}

async function serveWorkerControl(sockPath, vm, diskRegistry) {
  const isWindowsPipe = sockPath.startsWith("\\\\.\\pipe\\");
  if (!isWindowsPipe) {
    await rm(sockPath, { force: true }).catch(() => {});
  }
  const server = createServer((socket) => {
    let buf = "";
    socket.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      let nl;
      while ((nl = buf.indexOf("\n")) !== -1) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        void handleWorkerControlLine(line, vm, diskRegistry, socket);
      }
    });
    socket.on("error", () => {});
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(sockPath, () => resolve());
  });

  return {
    async close() {
      await new Promise((resolve) => server.close(() => resolve()));
      if (!isWindowsPipe) {
        await rm(sockPath, { force: true }).catch(() => {});
      }
    },
  };
}

async function handleWorkerControlLine(line, vm, diskRegistry, socket) {
  const reply = (obj) => {
    if (!socket.destroyed) {
      socket.write(JSON.stringify(obj) + "\n");
    }
  };
  try {
    const req = JSON.parse(line);
    if (req.op === "snapshot") {
      if (typeof req.path !== "string" || req.path.length === 0) {
        reply({ ok: false, error: "snapshot requires a destination path" });
        return;
      }
      await mkdir(dirname(req.path), { recursive: true });
      const tmpPath = `${req.path}.tmp.${process.pid}`;
      let savedBytes = 0;

      if (req.stop) {
        await vm.snapshot({
          commit: async (snap) => {
            const encoded = encodeSnapshot(snap);
            savedBytes = encoded.length;
            await writeFile(tmpPath, encoded);
            await rename(tmpPath, req.path);
          },
        });
      } else {
        const snap = await vm.snapshot();
        const encoded = encodeSnapshot(snap);
        savedBytes = encoded.length;
        await writeFile(tmpPath, encoded);
        await rename(tmpPath, req.path);
      }

      reply({ ok: true, bytes: savedBytes, path: req.path });
      return;
    }

    if (req.op === "flush_disks") {
      for (const dev of diskRegistry.values()) {
        dev.flush();
      }
      reply({ ok: true, count: diskRegistry.size });
      return;
    }

    if (req.op === "rebind_disk") {
      if (typeof req.guest_name !== "string" || !req.spec) {
        reply({ ok: false, error: "rebind_disk requires guest_name and spec" });
        return;
      }
      const proxy = diskRegistry.get(req.guest_name);
      if (!proxy) {
        reply({ ok: false, error: `unknown disk guest_name: ${req.guest_name}` });
        return;
      }
      const nextDisk = await openSpecDisk(req.spec);
      await proxy.swap(nextDisk);
      reply({ ok: true, size: proxy.size, guest_name: req.guest_name });
      return;
    }

    if (req.op === "stop") {
      vm.stop();
      reply({ ok: true });
      return;
    }

    reply({ ok: false, error: `unknown worker control op: ${String(req.op)}` });
  } catch (err) {
    reply({ ok: false, error: err?.message ?? String(err) });
  }
}

async function loadBundledKernel() {
  try {
    const sea = await import("node:sea");
    if (typeof sea.isSea === "function" && sea.isSea()) {
      return new Uint8Array(sea.getRawAsset("unkernel.wasm"));
    }
  } catch {
    // Not a Node SEA executable; check for a sibling unkernel.wasm bundle next.
  }

  try {
    const scriptDir = dirname(fileURLToPath(import.meta.url));
    const siblingWasm = join(scriptDir, "unkernel.wasm");
    if (existsSync(siblingWasm)) {
      return new Uint8Array(await readFile(siblingWasm));
    }
  } catch {
    // Fall back to unkernel's default node_modules resolution.
  }

  return undefined;
}

async function main() {
  const specPath = process.argv[2];
  if (!specPath) {
    console.error("usage: node runner.mjs <launch-spec.json>");
    process.exit(2);
  }

  const spec = JSON.parse(await readFile(specPath, "utf8"));
  const isRestore = Boolean(spec.restore_snapshot);
  const initrd = isRestore ? undefined : buildAgentdInitrd(await readFile(spec.agentd_bin));
  const restore = isRestore
    ? decodeSnapshot(new Uint8Array(await readFile(spec.restore_snapshot)))
    : undefined;

  const disks = [];
  const diskRegistry = new Map();
  for (const [idx, diskSpec] of (spec.disks ?? []).entries()) {
    const guestName =
      typeof diskSpec.guest_name === "string" && diskSpec.guest_name.length > 0
        ? diskSpec.guest_name
        : `wd${String.fromCharCode(97 + idx)}`;
    const { device, control } = createSwappableBlockDevice(
      await openSpecDisk(diskSpec),
      guestName,
    );
    disks.push(device);
    if (typeof diskSpec.guest_name === "string") {
      diskRegistry.set(diskSpec.guest_name, control);
    }
  }

  const netDevice = spec.net ? await connectFramedNetDevice(spec.net) : undefined;
  const embeddedKernel = await loadBundledKernel();

  const vm = await createKernel({
    kernel: embeddedKernel,
    initrd,
    disks,
    net: netDevice,
    cpus: spec.cpus ?? 1,
    memoryMiB: spec.memory_mib ?? 256,
    cmdline: isRestore ? undefined : spec.cmdline,
    restore,
  });

  const cleanups = [];
  let kernelLogStream = null;
  if (typeof spec.kernel_log === "string" && spec.kernel_log.length > 0) {
    await mkdir(dirname(spec.kernel_log), { recursive: true }).catch(() => {});
    kernelLogStream = createWriteStream(spec.kernel_log, { flags: "a" });
    kernelLogStream.on("error", () => {});
    cleanups.push(
      () =>
        new Promise((resolve) => {
          kernelLogStream.end(resolve);
        }),
    );
  }

  const verboseConsole = process.env.MSB_UNKERNEL_VERBOSE === "1";
  if (kernelLogStream || verboseConsole) {
    vm.onOutput((bytes) => {
      if (kernelLogStream && !kernelLogStream.destroyed) {
        kernelLogStream.write(bytes);
      }
      if (verboseConsole) {
        process.stderr.write(decoder.decode(bytes));
      }
    });
  }

  if (netDevice) {
    cleanups.push(() => netDevice.close());
  }
  const p9Server = await serveP9Exports(vm.vsock, spec.p9_port ?? 564, spec.shares ?? []);
  cleanups.push(() => p9Server.close());

  const controlBridge = listenAndBridge(
    vm.vsock,
    spec.control_port,
    spec.control_sock,
    "control",
    true,
  );
  cleanups.push(() => controlBridge.close());

  if (spec.bulk_port && spec.bulk_sock) {
    const bulkBridge = listenAndBridge(vm.vsock, spec.bulk_port, spec.bulk_sock, "bulk", true);
    cleanups.push(() => bulkBridge.close());
  }

  for (const route of spec.vsock_routes ?? []) {
    const routeBridge = listenAndBridge(
      vm.vsock,
      route.port,
      route.host_socket,
      `vsock:${route.port}`,
      false,
    );
    cleanups.push(() => routeBridge.close());
  }

  if (spec.worker_control_sock) {
    const workerControl = await serveWorkerControl(spec.worker_control_sock, vm, diskRegistry);
    cleanups.push(() => workerControl.close());
  }

  const stop = () => {
    vm.stop();
  };
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);

  let exitCode = 0;
  try {
    const result = await vm.exited;
    exitCode = result.code ?? 0;
  } finally {
    for (const fn of cleanups) {
      await Promise.resolve().then(fn).catch(() => {});
    }
    for (const d of disks) {
      await Promise.resolve().then(() => d.close?.()).catch(() => {});
    }
  }

  process.exit(exitCode);
}

await main();
