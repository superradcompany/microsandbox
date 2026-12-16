// Out-of-process `unkernel` worker launched by `microsandbox-runtime`
// (`UnkernelBackend`). Consumes an `UnkernelLaunchSpec` JSON file, mounts
// disks (raw / VMDK), serves host shares over 9P2000.L on AF_VSOCK, and bridges
// guest AF_VSOCK streams directly to the Rust host's Unix sockets (`AgentRelay`
// via `AgentConsoleStreamBridge` + user vsock routes).

import { createWriteStream, existsSync } from "node:fs";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  createDiskSlot,
  decodeSnapshot,
  encodeSnapshot,
  openDiskChain,
  prepareKernelVsock,
  startKernelMachine,
  unixDatagramBridge,
  unixNetDevice,
  unixVsockBridge,
} from "../../../packages/wasm/worker.mjs";
import { buildAgentdInitrd } from "./initrd.mjs";
import { P9IdentityError, serveP9Exports } from "./p9.mjs";

const decoder = new TextDecoder();

function listenAndBridge(vsock, port, sockPath, label, singleShot = false, onFirstData) {
  const bridge = unixVsockBridge(sockPath, {
    onFirstData,
    onError: (err) => console.error(`[wasm-bridge:${label}] ${err.message}`),
  });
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
      bridge(conn);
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

async function openSpecDisk(disk) {
  const layers =
    Array.isArray(disk.layers) && disk.layers.length > 0
      ? disk.layers
      : [{ path: disk.path, format: disk.format }];

  return openDiskChain(layers, { readOnly: Boolean(disk.readonly) });
}

async function serveWorkerControl(sockPath, vm, control, diskRegistry, p9Server) {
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
          void handleWorkerControlLine(line, vm, control, diskRegistry, socket, decision, p9Server);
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

async function handleWorkerControlLine(line, vm, control, diskRegistry, socket, decision, p9Server) {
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
        snap.devices.vsock.msbP9 = p9Server.save(req.active_host_shares ?? null, {
          legacyAgent: Boolean(req.legacy_agent),
        });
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
              const result = decision();
              reply({ ok: true, bytes: savedBytes, held: true });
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
        const actual = await control.resizeDisk(entry.index);
        if (actual !== expected) throw new Error(`kwblk acknowledged ${actual} bytes, expected ${expected}`);
      };
      if (req.op === "resize_preflight") {
        // Exercise both JS support and the running kernel before any host change.
        await resize(entry.control.size);
      } else {
        if (!req.spec) throw new Error("disk rebind requires a spec");
        await entry.control.swap(() => openSpecDisk(req.spec), resize, async (size) => {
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
        const cpus = await control.setCpus(target);
        reply({ ok: true, cpus });
      } catch (err) {
        const afterCpus = currentCpus();
        if (Number.isInteger(prevCpus) && prevCpus >= 1 && afterCpus !== prevCpus) {
          await control.setCpus(prevCpus).catch(() => {});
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
        const memory_mib = await control.setMemory(target);
        reply({ ok: true, memory_mib });
      } catch (err) {
        if (
          Number.isInteger(prevMemoryMiB) &&
          prevMemoryMiB >= 1 &&
          vm.memoryMiB !== prevMemoryMiB
        ) {
          await control.setMemory(prevMemoryMiB).catch(() => {});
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
    console.log(JSON.stringify({ p9_state_restore: true }));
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
      restore = decodeSnapshot(new Uint8Array(await readFile(spec.restore_snapshot)));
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
    // The runtime verifies the backing chain. Keep the original slot identity
    // across overlay rebinding so older snapshots and forks remain readable.
    const control = createDiskSlot(await openSpecDisk(diskSpec), {
      name: guestName, identity: `msb:${guestName}`, gen: 0, stamp: "",
    });
    disks.push(control.device);
    if (typeof diskSpec.guest_name === "string") {
      diskRegistry.set(diskSpec.guest_name, { control, index: idx });
    }
  }

  const netDevice = spec.net ? await unixNetDevice(spec.net.net_sock, spec.net.mac)() : undefined;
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
  const link = prepareKernelVsock();
  const vsock = link.host;
  // Version 1 agents remount before sending Ready, but only log a failed
  // remount. An imported snapshot may have no source-local capture receipt.
  let remounting = isRestore && !restore?.devices?.vsock?.msbP9;
  const p9Server = await serveP9Exports(vsock, spec.p9_port ?? 564, spec.shares ?? [], {
    stateLimitBytes: spec.fs_state_limit_bytes,
    restore: restore?.devices?.vsock?.msbP9,
    onMissingShare() {
      if (remounting) process.exit(79);
    },
  });
  const { machine, vm } = await startKernelMachine({
    vsock: link.options(p9Server.keep),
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

  link.attach(vm.kernel.vsock, () => p9Server.snapshotBusy());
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
    () => { remounting = false; },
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
    const dgramBridge = await unixDatagramBridge(spec.dgram_bridge_sock, vsock, dgramRoutes);
    cleanups.push(() => dgramBridge.close());
  }

  if (spec.worker_control_sock) {
    const workerControl = await serveWorkerControl(spec.worker_control_sock, vm, machine.controlHandle(), diskRegistry, p9Server);
    cleanups.push(() => workerControl.close());
  }

  const stop = () => {
    vm.stop();
  };
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);

  let exitCode = 0;
  try {
    const result = await machine.exited;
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
