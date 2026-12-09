// Out-of-process `unkernel` worker launched by `microsandbox-runtime`
// (`UnkernelBackend`). Consumes an `UnkernelLaunchSpec` JSON file, mounts
// disks (raw / VMDK), serves host shares over 9P2000.L on AF_VSOCK, and bridges
// guest AF_VSOCK streams directly to the Rust host's Unix sockets (`AgentRelay`
// via `AgentConsoleStreamBridge` + user vsock routes).

import { readFile } from "node:fs/promises";
import { createConnection } from "node:net";

import { createKernel, openDisk, openDistroDisk } from "unkernel";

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

async function openSpecDisk(disk) {
  if (disk.format === "vmdk") {
    return openVmdkExtentDisk(disk.path);
  }
  if (disk.readonly) {
    try {
      return await openDistroDisk(disk.path);
    } catch {
      return openDisk(disk.path, { readOnly: true });
    }
  }
  return openDisk(disk.path);
}

async function main() {
  const specPath = process.argv[2];
  if (!specPath) {
    console.error("usage: node runner.mjs <launch-spec.json>");
    process.exit(2);
  }

  const spec = JSON.parse(await readFile(specPath, "utf8"));
  const agentdBytes = await readFile(spec.agentd_bin);
  const initrd = buildAgentdInitrd(agentdBytes);

  const disks = [];
  for (const diskSpec of spec.disks ?? []) {
    disks.push(await openSpecDisk(diskSpec));
  }

  const netDevice = spec.net ? await connectFramedNetDevice(spec.net) : undefined;

  const vm = await createKernel({
    initrd,
    disks,
    net: netDevice,
    cpus: spec.cpus ?? 1,
    memoryMiB: spec.memory_mib ?? 256,
    cmdline: spec.cmdline,
  });

  if (process.env.MSB_UNKERNEL_VERBOSE === "1") {
    vm.onOutput((bytes) => process.stderr.write(decoder.decode(bytes)));
  }

  const cleanups = [];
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
