// Node-specific adapters for `@microsandbox/wasm/node`:
// host filesystem 9P share (`NodeFsShare`) and flat VMDK extent BlockDevice.

import * as dgram from "node:dgram";
import { lookup as dnsLookup } from "node:dns/promises";
import * as fsp from "node:fs/promises";
import * as net from "node:net";
import { fileURLToPath } from "node:url";
import { type NetBackend, type NetConnection } from "unkernel";

import { bundledAgentdUrl, registerLocalFileReader } from "./images.js";
import { registerDefaultNetBackendFactory } from "./sandbox.js";

// Allow universal `resolveAgentdBytes` to read `file:` URLs (including the
// bundled `agentd-aarch64` asset) when `@microsandbox/wasm/node` is imported.
registerLocalFileReader(async (url: URL) => {
  const buf = await fsp.readFile(fileURLToPath(url));
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
});

/** Create a direct Node TCP/DNS [`NetBackend`] for Wasm sandboxes. */
export function createNodeDirectNetBackend(): NetBackend {
  const activeSockets = new Set<net.Socket>();
  const activeUdpSockets = new Set<dgram.Socket>();
  return {
    async lookup(name: string): Promise<string[]> {
      const rows = await dnsLookup(name, { all: true, family: 4 });
      return rows.map((r) => r.address);
    },
    connect(addr, events): NetConnection {
      const sock = net.createConnection({ host: addr.host, port: addr.port });
      activeSockets.add(sock);
      let closed = false;
      sock.once("connect", () => {
        if (!closed) events.onConnect();
      });
      sock.on("data", (chunk: Buffer) => {
        if (!closed) events.onData(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength));
      });
      sock.on("drain", () => {
        if (!closed) events.onDrain();
      });
      sock.on("end", () => {
        if (!closed) events.onEnd();
      });
      sock.on("error", (err) => {
        if (!closed) {
          closed = true;
          activeSockets.delete(sock);
          events.onClose(err);
        }
      });
      sock.on("close", () => {
        activeSockets.delete(sock);
        if (!closed) {
          closed = true;
          events.onClose(null);
        }
      });
      return {
        get buffered(): number {
          return sock.writableLength;
        },
        write(data: Uint8Array): void {
          if (!closed && !sock.destroyed) sock.write(data);
        },
        end(): void {
          if (!closed && !sock.destroyed) sock.end();
        },
        pause(): void {
          sock.pause();
        },
        resume(): void {
          sock.resume();
        },
        destroy(): void {
          closed = true;
          activeSockets.delete(sock);
          sock.destroy();
        },
      };
    },
    udp(addr, events) {
      const sock = dgram.createSocket(addr.host.includes(":") ? "udp6" : "udp4");
      activeUdpSockets.add(sock);
      let closed = false;
      const finish = (err: Error | null) => {
        if (closed) return;
        closed = true;
        activeUdpSockets.delete(sock);
        try {
          sock.close();
        } catch {
          // ignore already-closed socket
        }
        events.onClose(err);
      };
      sock.on("message", (msg) => {
        if (!closed) {
          events.onMessage(new Uint8Array(msg.buffer, msg.byteOffset, msg.byteLength));
        }
      });
      sock.on("error", (err) => finish(err));
      return {
        send(data: Uint8Array): void {
          if (!closed) {
            sock.send(Buffer.from(data.buffer, data.byteOffset, data.byteLength), addr.port, addr.host);
          }
        },
        close(): void {
          finish(null);
        },
      };
    },
    close(): void {
      for (const s of activeSockets) s.destroy();
      activeSockets.clear();
      for (const u of activeUdpSockets) {
        try {
          u.close();
        } catch {
          // ignore
        }
      }
      activeUdpSockets.clear();
    },
  };
}

registerDefaultNetBackendFactory(createNodeDirectNetBackend);

/** Load the staged `agentd-aarch64` binary shipped with this package (Node only). */
export async function loadBundledAgentd(): Promise<Uint8Array> {
  const buf = await fsp.readFile(fileURLToPath(bundledAgentdUrl));
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

export { NodeFdStorage } from "./node-fd-storage.js";
export {
  FileSnapshotStore,
  NodeFsShare,
  NodeSingleFileShare,
  diskChain,
  diskFile,
  diskQcow2,
  diskVmdk,
  hostDir,
  hostFile,
  openDisk,
  openDiskChain,
  openDistroDisk,
  openQcow2Disk,
  openVmdkExtentDisk,
  readSnapshotFile,
  unixNetDevice,
  unixVsockBridge,
  writeSnapshotFile,
  type DiskLayerInput,
} from "@superradcompany/wakrun/node";
