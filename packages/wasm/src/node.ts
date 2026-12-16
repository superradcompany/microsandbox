// Node-specific adapters for `@microsandbox/wasm/node`:
// host filesystem 9P share (`NodeFsShare`) and flat VMDK extent BlockDevice.

import * as dgram from "node:dgram";
import { lookup as dnsLookup } from "node:dns/promises";
import * as fs from "node:fs";
import { constants as fsConstants } from "node:fs";
import * as fsp from "node:fs/promises";
import * as net from "node:net";
import { basename, dirname, isAbsolute, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { F_RO, openDisk, openDistroDisk, type BlockDevice, type NetBackend, type NetConnection } from "unkernel";

import { bundledAgentdUrl, registerLocalFileReader } from "./images.js";
import { LINUX_ERRNO, ShareError } from "./p9-server.js";
import { Qcow2BlockDevice, type RandomAccessStorage } from "./qcow2.js";
import { registerDefaultNetBackendFactory } from "./sandbox.js";
import type { ShareBackend, ShareDirEntry, ShareFileHandle, ShareStat } from "./types.js";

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

/**
 * Node host-directory [`ShareBackend`] with strict share-root containment
 * (rejects `..` and symlink escapes outside `rootPath`).
 */
export class NodeFsShare implements ShareBackend {
  readonly readonly: boolean;
  private rootRealPath: string | null = null;

  constructor(
    private readonly rootPath: string,
    opts: { readonly?: boolean } = {},
  ) {
    this.readonly = Boolean(opts.readonly);
  }

  private async ensureRoot(): Promise<string> {
    if (!this.rootRealPath) {
      this.rootRealPath = await fsp.realpath(resolve(this.rootPath));
    }
    return this.rootRealPath;
  }

  private async resolveContained(parts: readonly string[]): Promise<string> {
    const root = await this.ensureRoot();
    for (const part of parts) {
      if (!part || part === "." || part === ".." || part.includes("/") || part.includes("\0")) {
        throw new ShareError(LINUX_ERRNO.EINVAL, `invalid path component: ${part}`);
      }
    }
    if (parts.length === 0) return root;

    const candidate = join(root, ...parts);
    const realParent = await fsp.realpath(dirname(candidate));
    if (realParent !== root && !realParent.startsWith(root + sep)) {
      throw new ShareError(LINUX_ERRNO.EACCES, "path escapes share root");
    }
    return join(realParent, basename(candidate));
  }

  private toShareStat(st: { isDirectory(): boolean; isSymbolicLink(): boolean; mode: number | bigint; size: number | bigint; mtimeMs: number; ino: number | bigint; uid: number | bigint; gid: number | bigint }): ShareStat {
    return {
      kind: st.isDirectory() ? "dir" : st.isSymbolicLink() ? "symlink" : "file",
      mode: Number(st.mode),
      size: Number(st.size),
      mtimeMs: st.mtimeMs,
      ino: BigInt(st.ino),
      uid: Number(st.uid),
      gid: Number(st.gid),
    };
  }

  async stat(parts: readonly string[]): Promise<ShareStat> {
    const hostPath = await this.resolveContained(parts);
    const st = await fsp.lstat(hostPath, { bigint: true });
    return this.toShareStat({
      isDirectory: () => st.isDirectory(),
      isSymbolicLink: () => st.isSymbolicLink(),
      mode: st.mode,
      size: st.size,
      mtimeMs: Number(st.mtimeNs / 1_000_000n),
      ino: st.ino,
      uid: st.uid,
      gid: st.gid,
    });
  }

  async readdir(parts: readonly string[]): Promise<ShareDirEntry[]> {
    const hostPath = await this.resolveContained(parts);
    const names = await fsp.readdir(hostPath);
    const out: ShareDirEntry[] = [];
    for (const name of names) {
      try {
        const st = await fsp.lstat(join(hostPath, name), { bigint: true });
        out.push({
          name,
          stat: this.toShareStat({
            isDirectory: () => st.isDirectory(),
            isSymbolicLink: () => st.isSymbolicLink(),
            mode: st.mode,
            size: st.size,
            mtimeMs: Number(st.mtimeNs / 1_000_000n),
            ino: st.ino,
            uid: st.uid,
            gid: st.gid,
          }),
        });
      } catch {
        // skip concurrent removals
      }
    }
    return out;
  }

  async open(
    parts: readonly string[],
    opts: { read: boolean; write: boolean; create: boolean; truncate: boolean; append: boolean; mode?: number },
  ): Promise<ShareFileHandle> {
    if (this.readonly && (opts.write || opts.create || opts.truncate)) {
      throw new ShareError(LINUX_ERRNO.EROFS);
    }
    const hostPath = await this.resolveContained(parts);
    let flags = opts.read && opts.write
      ? fsConstants.O_RDWR
      : opts.write
        ? fsConstants.O_WRONLY
        : fsConstants.O_RDONLY;
    if (opts.create) flags |= fsConstants.O_CREAT;
    if (opts.truncate) flags |= fsConstants.O_TRUNC;
    if (opts.append) flags |= fsConstants.O_APPEND;

    const fh = await fsp.open(hostPath, flags, (opts.mode ?? 0o644) & 0o7777);
    const readonly = this.readonly;
    return {
      async read(offset: number, length: number): Promise<Uint8Array> {
        const buf = new Uint8Array(length);
        const { bytesRead } = await fh.read(buf, 0, length, offset);
        return buf.subarray(0, bytesRead);
      },
      async write(offset: number, data: Uint8Array): Promise<number> {
        if (readonly) throw new ShareError(LINUX_ERRNO.EROFS);
        const { bytesWritten } = await fh.write(data, 0, data.length, offset);
        return bytesWritten;
      },
      async sync(): Promise<void> {
        await fh.sync();
      },
      async close(): Promise<void> {
        await fh.close();
      },
    };
  }

  async mkdir(parts: readonly string[], mode: number): Promise<void> {
    if (this.readonly) throw new ShareError(LINUX_ERRNO.EROFS);
    const hostPath = await this.resolveContained(parts);
    await fsp.mkdir(hostPath, { mode: mode & 0o7777 });
  }

  async unlink(parts: readonly string[], isDir: boolean): Promise<void> {
    if (this.readonly) throw new ShareError(LINUX_ERRNO.EROFS);
    const hostPath = await this.resolveContained(parts);
    if (isDir) await fsp.rmdir(hostPath);
    else await fsp.unlink(hostPath);
  }

  async rename(oldParts: readonly string[], newParts: readonly string[]): Promise<void> {
    if (this.readonly) throw new ShareError(LINUX_ERRNO.EROFS);
    const src = await this.resolveContained(oldParts);
    const dst = await this.resolveContained(newParts);
    await fsp.rename(src, dst);
  }

  async setattr(parts: readonly string[], attrs: { mode?: number; size?: number }): Promise<void> {
    if (this.readonly) throw new ShareError(LINUX_ERRNO.EROFS);
    const hostPath = await this.resolveContained(parts);
    if (attrs.mode !== undefined) await fsp.chmod(hostPath, attrs.mode & 0o7777);
    if (attrs.size !== undefined) await fsp.truncate(hostPath, attrs.size);
  }

  async readlink(parts: readonly string[]): Promise<string> {
    const hostPath = await this.resolveContained(parts);
    return fsp.readlink(hostPath);
  }

  async symlink(parts: readonly string[], target: string): Promise<void> {
    if (this.readonly) throw new ShareError(LINUX_ERRNO.EROFS);
    const hostPath = await this.resolveContained(parts);
    await fsp.symlink(target, hostPath);
  }
}

const SECTOR_SIZE = 512;
const EXTENT_RE = /^(RW|RDONLY)\s+(\d+)\s+FLAT\s+"([^"]+)"(?:\s+(\d+))?$/;

/**
 * Synchronous Node file-descriptor [`RandomAccessStorage`] backing [`Qcow2BlockDevice`].
 */
export class NodeFdStorage implements RandomAccessStorage {
  private readonly fd: number;
  private length: number;
  private readonly readOnly: boolean;

  constructor(path: string, opts: { readOnly?: boolean } = {}) {
    this.readOnly = Boolean(opts.readOnly);
    this.fd = fs.openSync(path, this.readOnly ? "r" : "r+");
    this.length = fs.fstatSync(this.fd).size;
  }

  /** Inspect the open backing file without resolving its path again. */
  stat(): fs.BigIntStats {
    return fs.fstatSync(this.fd, { bigint: true });
  }

  get size(): number {
    return this.length;
  }

  readAt(offset: number, target: Uint8Array): void {
    let done = 0;
    while (done < target.length) {
      const n = fs.readSync(this.fd, target, done, target.length - done, offset + done);
      if (n === 0) {
        target.fill(0, done);
        break;
      }
      done += n;
    }
  }

  writeAt(offset: number, data: Uint8Array): void {
    if (this.readOnly) {
      throw new Error("NodeFdStorage is read-only");
    }
    let done = 0;
    while (done < data.length) {
      const n = fs.writeSync(this.fd, data, done, data.length - done, offset + done);
      if (n === 0) throw new Error("short write on NodeFdStorage");
      done += n;
    }
    if (offset + data.length > this.length) {
      this.length = offset + data.length;
    }
  }

  flush(): void {
    if (!this.readOnly) {
      fs.fdatasyncSync(this.fd);
    }
  }

  close(): void {
    fs.closeSync(this.fd);
  }
}

/** Open a single QCOW2 v2/v3 disk file (optionally backed by an older [`BlockDevice`] layer). */
export function openQcow2Disk(
  filePath: string,
  opts: { readOnly?: boolean; backing?: BlockDevice; identity?: string } = {},
): Qcow2BlockDevice {
  const storage = new NodeFdStorage(filePath, { readOnly: opts.readOnly });
  return new Qcow2BlockDevice(storage, {
    readOnly: opts.readOnly,
    backing: opts.backing,
    identity: opts.identity ?? `qcow2:${resolve(filePath)}`,
  });
}

export interface DiskLayerInput {
  path: string;
  format: string;
}

/**
 * Open a single disk or an ordered oldest-to-head multi-layer disk chain
 * (`raw` / `vmdk` / `qcow2`) as one Wasm [`BlockDevice`].
 */
export async function openDiskChain(
  layers: readonly DiskLayerInput[],
  opts: { readOnly?: boolean } = {},
): Promise<BlockDevice & { close?(): void }> {
  if (layers.length === 0) {
    throw new Error("openDiskChain requires at least one layer");
  }
  let current: (BlockDevice & { close?(): void }) | undefined;
  for (let i = 0; i < layers.length; i++) {
    const layer = layers[i]!;
    const isHead = i === layers.length - 1;
    const readOnly = Boolean(opts.readOnly || !isHead);

    if (layer.format === "qcow2") {
      current = openQcow2Disk(layer.path, { readOnly, backing: current });
    } else if (layer.format === "vmdk") {
      if (i !== 0) {
        throw new Error(`vmdk layer must be the base layer (index ${i})`);
      }
      current = await openVmdkExtentDisk(layer.path);
    } else {
      if (i !== 0) {
        throw new Error(`raw layer must be the base layer (index ${i})`);
      }
      if (readOnly) {
        try {
          current = await openDistroDisk(layer.path);
        } catch {
          current = await openDisk(layer.path, { readOnly: true });
        }
      } else {
        current = await openDisk(layer.path);
      }
    }
  }
  return current!;
}

/**
 * Open a Microsandbox OCI EROFS fsmerge `.vmdk` extent descriptor as a
 * read-only Wasm [`BlockDevice`] with zero image conversion.
 */
export async function openVmdkExtentDisk(vmdkPath: string): Promise<BlockDevice & { close(): void }> {
  const baseDir = dirname(vmdkPath);
  const text = await fsp.readFile(vmdkPath, "utf8");
  const extents: Array<{ start: number; end: number; fileOffset: number; fd: number }> = [];
  let cursor = 0;

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const match = EXTENT_RE.exec(line);
    if (!match) continue;
    const sectors = Number(match[2]);
    const rawTarget = match[3]!;
    const startSector = match[4] ? Number(match[4]) : 0;
    const targetPath = isAbsolute(rawTarget) ? rawTarget : resolve(baseDir, rawTarget);
    const lengthBytes = sectors * SECTOR_SIZE;
    const fd = fs.openSync(targetPath, "r");
    extents.push({ start: cursor, end: cursor + lengthBytes, fileOffset: startSector * SECTOR_SIZE, fd });
    cursor += lengthBytes;
  }

  if (extents.length === 0) {
    throw new Error(`VMDK descriptor contains no FLAT extents: ${vmdkPath}`);
  }

  return {
    size: cursor,
    flags: F_RO,
    read(offset: number, views: Uint8Array[]): void {
      let diskPos = offset;
      for (const buf of views) {
        let remaining = buf.length;
        let dstPos = 0;
        while (remaining > 0) {
          const ext = extents.find((e) => diskPos >= e.start && diskPos < e.end);
          if (!ext) {
            buf.fill(0, dstPos, dstPos + remaining);
            diskPos += remaining;
            break;
          }
          const toRead = Math.min(remaining, ext.end - diskPos);
          const bytesRead = fs.readSync(
            ext.fd,
            buf,
            dstPos,
            toRead,
            ext.fileOffset + (diskPos - ext.start),
          );
          if (bytesRead < toRead) buf.fill(0, dstPos + bytesRead, dstPos + toRead);
          dstPos += toRead;
          diskPos += toRead;
          remaining -= toRead;
        }
      }
    },
    write(): void {
      throw new Error("VMDK extent disk is read-only");
    },
    close(): void {
      for (const ext of extents) {
        try {
          fs.closeSync(ext.fd);
        } catch {
          // ignore close errors
        }
      }
    },
  };
}
