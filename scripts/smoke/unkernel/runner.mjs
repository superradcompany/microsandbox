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

import { F_RO, VsockHost, createKernel, decodeSnapshot, encodeSnapshot, openDisk, openDistroDisk } from "unkernel";

import { openQcow2Disk } from "../../../packages/wasm/dist/node.js";
import { buildAgentdInitrd } from "./initrd.mjs";
import { openManagedDisk } from "./managed-disk.mjs";
import { P9IdentityError, serveP9Exports } from "./p9.mjs";
import { readRestoreMemory } from "./restore-memory.mjs";
import { openVmdkExtentDisk } from "./vmdk.mjs";

const decoder = new TextDecoder();
const MAX_ETH_FRAME_BYTES = 65536;
const MAX_DGRAM_FRAME_BYTES = 65536;

/**
 * Connect to the host Rust `VsockDgramStreamBridge` over a framed Unix stream
 * socket (`[u32 BE host_port][u32 BE guest_port][u32 BE payload_len][payload]`)
 * and bind each configured `SOCK_DGRAM` route on `vm.vsock`.
 */
async function connectDgramBridge(bridgeSockPath, vsock, dgramRoutes) {
  if (!vsock || typeof vsock.bindDgram !== "function") {
    throw new Error("wasm runtime instance does not support AF_VSOCK SOCK_DGRAM");
  }

  const sock = await new Promise((resolve, reject) => {
    const s = createConnection(bridgeSockPath);
    s.once("connect", () => resolve(s));
    s.once("error", reject);
  });

  const socketsByPort = new Map();
  let closed = false;
  let rxBuf = Buffer.alloc(0);

  for (const route of dgramRoutes) {
    const bound = vsock.bindDgram(route.port, (dgram) => {
      if (closed || sock.destroyed || dgram.data.length > MAX_DGRAM_FRAME_BYTES) {
        return;
      }
      const hdr = Buffer.allocUnsafe(12);
      hdr.writeUInt32BE(route.port >>> 0, 0);
      hdr.writeUInt32BE(dgram.srcPort >>> 0, 4);
      hdr.writeUInt32BE(dgram.data.length >>> 0, 8);
      sock.write(hdr);
      if (dgram.data.length > 0) {
        sock.write(Buffer.from(dgram.data.buffer, dgram.data.byteOffset, dgram.data.byteLength));
      }
    });
    socketsByPort.set(route.port, bound);
  }

  sock.on("data", (chunk) => {
    if (closed) return;
    rxBuf = rxBuf.length === 0 ? chunk : Buffer.concat([rxBuf, chunk]);
    while (rxBuf.length >= 12) {
      const hostPort = rxBuf.readUInt32BE(0);
      const guestPort = rxBuf.readUInt32BE(4);
      const len = rxBuf.readUInt32BE(8);
      if (len > MAX_DGRAM_FRAME_BYTES) {
        sock.destroy();
        return;
      }
      if (rxBuf.length < 12 + len) break;
      const payload = Uint8Array.from(rxBuf.subarray(12, 12 + len));
      rxBuf = rxBuf.subarray(12 + len);
      const target = socketsByPort.get(hostPort);
      if (target) {
        try {
          target.send(guestPort, payload);
        } catch (err) {
          console.error(
            `[wasm-dgram:${hostPort}] host->guest send error: ${err?.message ?? err}`,
          );
        }
      }
    }
  });

  sock.on("error", () => {});

  return {
    close() {
      if (closed) return;
      closed = true;
      for (const bound of socketsByPort.values()) {
        try {
          bound.close();
        } catch {}
      }
      socketsByPort.clear();
      sock.destroy();
    },
  };
}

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
        console.error(`[wasm-bridge:${label}] guest->host error: ${err.message}`);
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
        if (!closed) console.error(`[wasm-bridge:${label}] host->guest error: ${err.message}`);
        cleanup();
      });
  });

  sock.on("end", () => {
    writeChain.finally(cleanup);
  });
  sock.on("error", (err) => {
    if (!closed) console.error(`[wasm-bridge:${label}] unix error: ${err.message}`);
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
 * Error-serving block device used during relaxed checkpoint restore
 * (`--allow-missing-resources`) when an external managed disk is intentionally
 * omitted. Preserves the captured `kwblk` slot capacity and read-only flag
 * while failing guest data operations with `-EIO` (or `-EROFS` for writes on
 * read-only slots) and keeping administrative flush/close safe for shutdown.
 */
function createErrorBlockDevice(size, readOnly) {
  if (!Number.isSafeInteger(size) || size <= 0 || size % 512 !== 0) {
    throw new Error(`invalid unavailable block device size: ${size}`);
  }
  const fail = () => {
    throw new Error("backing disk unavailable");
  };
  return {
    size,
    blockSize: 512,
    flags: readOnly ? F_RO : 0,
    readOnly: Boolean(readOnly),
    read: fail,
    write: fail,
    flush: fail,
    discard: fail,
    writeZeroes: fail,
    async adminFlush() {},
    async close() {},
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
function createSwappableBlockDevice(initial, guestName, opts = {}) {
  let current = initial;
  let pending;
  let fenced = false;
  const unavailable = Boolean(opts.unavailable);
  const rebindable = opts.rebindable !== false && !unavailable;
  const io = new Set(["read", "write", "flush", "discard", "writeZeroes"]);
  const slotIdentity = () => ({
    name: guestName,
    identity: `msb:${guestName}`,
    gen: 0,
    stamp: "",
  });
  const control = {
    unavailable,
    async flush() {
      if (unavailable) {
        await current.adminFlush?.();
        return;
      }
      await current.flush?.();
    },
    fence() {
      fenced = true;
    },
    async swap(spec, resize, publish, refresh) {
      if (!rebindable) throw new Error(`disk ${guestName} cannot be rebound`);
      if (fenced) throw new Error("disk publication decision lost");
      if (pending) throw new Error("disk rebind already in progress");
      const previous = current;
      const gate = Promise.withResolvers();
      pending = gate.promise;
      let next;
      let committed = false;
      try {
        // Hold all guest I/O until the journal selects a head. In particular no
        // write can reach a new qcow2 layer that might still be rolled back.
        await previous.flush?.();
        next = await openSpecDisk(spec);
        current = next;
        if (refresh || next.size !== previous.size) await resize(next.size);
        committed = await publish(next.size);
      } finally {
        try {
          if (!committed && !fenced) {
            current = previous;
            // Raw files may already have grown in place. Never truncate them.
            const size = previous.refreshSize?.() ?? previous.size;
            if (next && next.size !== size) await resize(size);
          }
        } finally {
          pending = undefined;
          gate.resolve();
          const retired = committed || fenced ? previous : next;
          await Promise.resolve().then(() => retired?.close?.()).catch(() => {});
        }
      }
    },
    async close() {
      if (!unavailable) {
        await current?.flush?.();
      }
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
        if ((pending || fenced) && io.has(prop) && typeof current[prop] === "function") {
          const ready = pending;
          return async (...args) => {
            await ready;
            if (fenced) throw new Error("disk publication decision lost");
            return current[prop](...args);
          };
        }
        // Microsandbox owns disk sealing, CoW overlays, and cryptographic integrity
        // across snapshots and forks. Expose a stable guest-slot identity so
        // restored/forked sandboxes with fresh qcow2 overlay paths match cleanly.
        if (prop === "snapshotState") return () => slotIdentity();
        if (prop === "snapshotSeal") {
          return () => {
            return {
              state: slotIdentity(),
              done: control.flush(),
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
  if (disk.unavailable) {
    if ((typeof disk.path === "string" && disk.path.length > 0) || (Array.isArray(disk.layers) && disk.layers.length > 0)) {
      throw new Error(`unavailable disk ${disk.guest_name ?? ""} must not carry host backing`);
    }
    return createErrorBlockDevice(disk.size_bytes, Boolean(disk.readonly));
  }

  const layers =
    Array.isArray(disk.layers) && disk.layers.length > 0
      ? disk.layers
      : [{ path: disk.path, format: disk.format }];

  let current = undefined;
  try {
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
    if (disk.size_bytes != null && current?.size !== disk.size_bytes) {
      throw new Error(`restored disk ${disk.guest_name} capacity mismatch`);
    }
    if (!Number.isSafeInteger(current?.size) || current.size <= 0 || current.size % 512 !== 0) {
      throw new Error(`disk ${disk.guest_name ?? disk.path} has invalid size ${current?.size}`);
    }
  } catch (error) {
    await Promise.resolve().then(() => current?.close?.()).catch(() => {});
    throw error;
  }
  return current;
}

async function serveWorkerControl(sockPath, vm, diskRegistry, p9Server) {
  const isWindowsPipe = sockPath.startsWith("\\\\.\\pipe\\");
  if (!isWindowsPipe) {
    await rm(sockPath, { force: true }).catch(() => {});
  }
  const server = createServer((socket) => {
    let buf = "";
    let decide;
    socket.on("close", () => decide?.(null));
    const decision = () => new Promise((resolve) => {
      if (socket.destroyed) resolve(null);
      else decide = resolve;
    });
    socket.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      let nl;
      while ((nl = buf.indexOf("\n")) !== -1) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        if (decide) {
          decide(line);
          decide = undefined;
        } else {
          void handleWorkerControlLine(line, vm, diskRegistry, socket, decision, p9Server);
        }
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

async function handleWorkerControlLine(line, vm, diskRegistry, socket, decision, p9Server) {
  const reply = (obj) => {
    if (!socket.destroyed) {
      socket.write(JSON.stringify(obj) + "\n");
    }
  };
  const currentCpus = () =>
    typeof vm.kernel?.cpus === "number" ? vm.kernel.cpus : vm.stats().cpus;
  try {
    const req = JSON.parse(line);
    if (req.op === "snapshot" || req.op === "hold_snapshot") {
      if (typeof req.path !== "string" || req.path.length === 0) {
        reply({ ok: false, error: "snapshot requires a destination path" });
        return;
      }
      // A held capture writes only inside Rust's request-owned staging directory.
      // Never recreate that directory after the requester has abandoned it.
      if (req.op === "snapshot") await mkdir(dirname(req.path), { recursive: true });
      const tmpPath = `${req.path}.tmp.${process.pid}`;
      const cancelled = new AbortController();
      const cancel = () => cancelled.abort(new Error("snapshot requester disconnected"));
      socket.once("close", cancel);
      if (socket.destroyed) cancel();
      let savedBytes = 0;

      const save = async (snap, deadline) => {
        const signal = deadline ? AbortSignal.any([deadline, cancelled.signal]) : cancelled.signal;
        signal.throwIfAborted();
        snap.devices.vsock.msbP9 = p9Server.save(req.active_host_shares ?? null);
        const encoded = encodeSnapshot(snap);
        savedBytes = encoded.length;
        try {
          await writeFile(tmpPath, encoded, { flag: "wx", mode: 0o600, signal });
          signal.throwIfAborted();
          await rename(tmpPath, req.path);
          if (signal.aborted) {
            await rm(req.path, { force: true });
            signal.throwIfAborted();
          }
        } finally {
          await rm(tmpPath, { force: true }).catch(() => {});
        }
      };
      try {
        if (req.op === "hold_snapshot") {
          await vm.snapshot({
            commit: save,
            dropCaches: Boolean(req.stop),
            hold: async () => {
              // The originating stream owns the hold. EOF and capture failures
              // always continue the source. Only a completed park may stop it.
              const diskSizes = {};
              const identities = {};
              for (const [guestName, entry] of diskRegistry.entries()) {
                diskSizes[guestName] = entry.control.size;
                if (entry.identity) identities[guestName] = entry.identity;
              }
              const result = decision();
              reply({ ok: true, bytes: savedBytes, held: true, disk_sizes: diskSizes, disk_identities: identities });
              const action = await result;
              if (action !== "commit") await rm(req.path, { force: true }).catch(() => {});
              return action === "commit" && req.stop ? "stop" : "continue";
            },
          });
        } else if (req.stop) {
          await vm.snapshot({ commit: save });
        } else {
          await save(await vm.snapshot());
        }
      } finally {
        socket.off("close", cancel);
      }
      reply({ ok: true, bytes: savedBytes, path: req.path });
      return;
    }

    if (req.op === "flush_disks") {
      const sizes = {};
      for (const [guestName, entry] of diskRegistry.entries()) {
        await entry.control.flush();
        sizes[guestName] = entry.control.size;
      }
      reply({
        ok: true,
        count: diskRegistry.size,
        sizes,
        cpus: currentCpus(),
        memory_mib: vm.memoryMiB,
      });
      return;
    }

    if (req.op === "state") {
      reply({
        ok: true,
        cpus: currentCpus(),
        memory_mib: vm.memoryMiB,
      });
      return;
    }

    if (["resize_preflight", "stage_disk", "rebind_disk"].includes(req.op)) {
      const entry = diskRegistry.get(req.guest_name);
      if (!entry) throw new Error(`unknown disk guest_name: ${req.guest_name}`);
      const resize = async (expected) => {
        if (typeof vm.resizeDisk !== "function") {
          throw new Error("live disk resize requires a wasm runtime build supporting kwblk capacity notifications");
        }
        const actual = await vm.resizeDisk(entry.index);
        if (actual !== expected) throw new Error(`kwblk acknowledged ${actual} bytes, expected ${expected}`);
      };
      if (req.op === "resize_preflight") {
        // Exercise both JS support and the running kernel before any host change.
        await resize(entry.control.size);
      } else {
        if (!req.spec) throw new Error("disk rebind requires a spec");
        await entry.control.swap(req.spec, resize, async (size) => {
          if (req.op !== "stage_disk") return true;
          const result = decision();
          reply({ ok: true, held: true, size });
          const action = await result;
          if (action !== "commit" && action !== "abort") {
            // The journal rename may already have happened. Never guess which
            // head owns new writes if the runtime disappears during publication.
            entry.control.fence();
            vm.stop();
            throw new Error("lost disk publication decision");
          }
          return action === "commit";
        }, req.op === "rebind_disk" && req.spec.format === "raw");
      }
      reply({ ok: true, size: entry.control.size, guest_name: req.guest_name });
      return;
    }

    if (req.op === "set_cpus") {
      const target = Number(req.cpus);
      if (!Number.isInteger(target) || target < 1) {
        reply({ ok: false, error: `set_cpus requires a positive integer target, got ${req.cpus}` });
        return;
      }
      if (typeof vm.setCpus !== "function") {
        reply({ ok: false, error: "this wasm runtime does not support live CPU hotplug" });
        return;
      }
      const prevCpus = currentCpus();
      try {
        const cpus = await vm.setCpus(target);
        reply({ ok: true, cpus });
      } catch (err) {
        const afterCpus = currentCpus();
        if (Number.isInteger(prevCpus) && prevCpus >= 1 && afterCpus !== prevCpus) {
          await vm.setCpus(prevCpus).catch(() => {});
        }
        reply({
          ok: false,
          error: err instanceof Error ? err.message : String(err),
          cpus: currentCpus(),
        });
      }
      return;
    }

    if (req.op === "set_memory") {
      const target = Number(req.memory_mib);
      if (!Number.isInteger(target) || target < 1) {
        reply({
          ok: false,
          error: `set_memory requires a positive integer memory_mib target, got ${req.memory_mib}`,
        });
        return;
      }
      if (typeof vm.setMemory !== "function") {
        reply({ ok: false, error: "this wasm runtime does not support live memory resize" });
        return;
      }
      const prevMemoryMiB = vm.memoryMiB;
      try {
        const memory_mib = await vm.setMemory(target);
        reply({ ok: true, memory_mib });
      } catch (err) {
        if (
          Number.isInteger(prevMemoryMiB) &&
          prevMemoryMiB >= 1 &&
          vm.memoryMiB !== prevMemoryMiB
        ) {
          await vm.setMemory(prevMemoryMiB).catch(() => {});
        }
        reply({
          ok: false,
          error: err instanceof Error ? err.message : String(err),
          memory_mib: vm.memoryMiB,
        });
      }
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

async function loadBundledKernel(wantMemory64 = false) {
  const filename = wantMemory64 ? "unkernel-m64.wasm" : "unkernel.wasm";
  try {
    const sea = await import("node:sea");
    if (typeof sea.isSea === "function" && sea.isSea()) {
      return new Uint8Array(sea.getRawAsset(filename));
    }
  } catch {
    // Not a Node SEA executable; check for a sibling wasm bundle next.
  }

  try {
    const scriptDir = dirname(fileURLToPath(import.meta.url));
    const siblingWasm = join(scriptDir, filename);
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
  if (specPath === "--capabilities") {
    console.log(JSON.stringify({
      p9_state_restore: true,
      managed_disk_identity: true,
      unavailable_block_device: true,
      verified_restore_memory: true,
    }));
    return;
  }
  if (!specPath) {
    console.error("usage: node runner.mjs <launch-spec.json>");
    process.exit(2);
  }

  const spec = JSON.parse(await readFile(specPath, "utf8"));
  const isRestore = Boolean(spec.restore_snapshot);
  const initrd = isRestore ? undefined : buildAgentdInitrd(await readFile(spec.agentd_bin));
  let restore;
  if (isRestore) {
    try {
      restore = decodeSnapshot(await readRestoreMemory(spec));
    } catch (err) {
      if (err instanceof Error && err.constructor === Error && err.message === "not an unkernel snapshot") {
        throw new Error("not a wasm snapshot");
      }
      throw err;
    }
  }

  const disks = [];
  const diskRegistry = new Map();
  for (const [idx, diskSpec] of (spec.disks ?? []).entries()) {
    const guestName =
      typeof diskSpec.guest_name === "string" && diskSpec.guest_name.length > 0
        ? diskSpec.guest_name
        : `wd${String.fromCharCode(97 + idx)}`;
    const expected = spec.disk_identities?.[guestName];
    const managed = expected ? await openManagedDisk(diskSpec, expected) : undefined;
    const { device, control } = createSwappableBlockDevice(
      managed?.device ?? await openSpecDisk(diskSpec),
      guestName,
      {
        unavailable: Boolean(diskSpec.unavailable),
        rebindable: diskSpec.rebindable !== false,
      },
    );
    disks.push(device);
    if (typeof diskSpec.guest_name === "string") {
      diskRegistry.set(diskSpec.guest_name, { control, index: idx, identity: managed?.identity });
    }
  }

  const netDevice = spec.net ? await connectFramedNetDevice(spec.net) : undefined;
  const memoryMiB = spec.memory_mib ?? 256;
  const maxMemoryMiB = Math.max(memoryMiB, spec.max_memory_mib ?? memoryMiB);
  const wantMemory64 = maxMemoryMiB >= 4096 || Boolean(restore?.memory64);
  const embeddedKernel = await loadBundledKernel(wantMemory64);
  const bootCpus =
    isRestore && Number.isInteger(restore?.cpus) && restore.cpus > 0
      ? restore.cpus
      : (spec.cpus ?? 1);
  const maxCpus = Math.max(bootCpus, spec.max_cpus ?? bootCpus);
  let cmdline = isRestore ? undefined : spec.cmdline;
  if (cmdline && bootCpus > 1 && !cmdline.includes("kw.smp=")) {
    cmdline = `${cmdline} kw.smp=boot`;
  }

  if (cmdline) cmdline += " microsandbox.p9_resume=1";

  // kwvsock resets every stream except those listed before kernel boot. Adopt
  // only the captured 9P sessions. Control and bulk always reconnect afresh.
  let device;
  const pendingPackets = [];
  const vsock = new VsockHost({
    send: (packet) => device ? device.deliver(packet) : pendingPackets.push(packet),
  });
  const p9Server = await serveP9Exports(vsock, spec.p9_port ?? 564, spec.shares ?? [], {
    stateLimitBytes: spec.fs_state_limit_bytes,
    restore: restore?.devices?.vsock?.msbP9,
  });
  const vm = await createKernel({
    vsock: { raw: {
      onInit: (cid, rxMax) => vsock.deviceReady(cid, rxMax),
      onPacket: (packet) => vsock.receive(packet),
      keep: p9Server.keep,
    } },
    kernel: embeddedKernel,
    initrd,
    disks,
    net: netDevice,
    cpus: bootCpus,
    maxCpus,
    memoryMiB,
    maxMemoryMiB,
    memory64: wantMemory64,
    cmdline,
    restore,
  });

  device = vm.kernel.vsock;
  device.hostBusy = () => p9Server.snapshotBusy();
  for (const packet of pendingPackets.splice(0)) device.deliver(packet);
  const cleanups = [() => vsock.shutdown()];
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

  const verboseConsole = process.env.MSB_WASM_VERBOSE === "1";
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
  cleanups.push(() => p9Server.close());

  const controlBridge = listenAndBridge(
    vsock,
    spec.control_port,
    spec.control_sock,
    "control",
    false,
  );
  cleanups.push(() => controlBridge.close());

  if (spec.bulk_port && spec.bulk_sock) {
    const bulkBridge = listenAndBridge(vsock, spec.bulk_port, spec.bulk_sock, "bulk", false);
    cleanups.push(() => bulkBridge.close());
  }

  const dgramRoutes = [];
  for (const route of spec.vsock_routes ?? []) {
    if (route.socket_type === "dgram") {
      dgramRoutes.push(route);
      continue;
    }
    const routeBridge = listenAndBridge(
      vsock,
      route.port,
      route.host_socket,
      `vsock:${route.port}`,
      false,
    );
    cleanups.push(() => routeBridge.close());
  }

  if (dgramRoutes.length > 0) {
    if (typeof spec.dgram_bridge_sock !== "string" || spec.dgram_bridge_sock.length === 0) {
      throw new Error("AF_VSOCK SOCK_DGRAM routes require dgram_bridge_sock in launch spec");
    }
    const dgramBridge = await connectDgramBridge(spec.dgram_bridge_sock, vsock, dgramRoutes);
    cleanups.push(() => dgramBridge.close());
  }

  if (spec.worker_control_sock) {
    const workerControl = await serveWorkerControl(spec.worker_control_sock, vm, diskRegistry, p9Server);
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

try {
  await main();
} catch (err) {
  if (!(err instanceof P9IdentityError)) throw err;
  // Report this pre-boot failure without forwarding host paths or worker logs.
  console.error(err.message);
  process.exit(78);
}
