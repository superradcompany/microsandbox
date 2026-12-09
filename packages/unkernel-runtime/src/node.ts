// Node-specific adapters for `@microsandbox/unkernel-runtime/node`:
// host filesystem 9P share (`NodeFsShare`) and flat VMDK extent BlockDevice.

import { constants as fsConstants } from "node:fs";
import * as fsp from "node:fs/promises";
import { basename, dirname, isAbsolute, join, resolve, sep } from "node:path";
import { F_RO, type BlockDevice } from "unkernel";

import { LINUX_ERRNO, ShareError } from "./p9-server.js";
import type { ShareBackend, ShareDirEntry, ShareFileHandle, ShareStat } from "./types.js";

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
 * Open a Microsandbox OCI EROFS fsmerge `.vmdk` extent descriptor as a
 * read-only `unkernel` [`BlockDevice`] with zero image conversion.
 */
export async function openVmdkExtentDisk(vmdkPath: string): Promise<BlockDevice & { close(): Promise<void> }> {
  const baseDir = dirname(vmdkPath);
  const text = await fsp.readFile(vmdkPath, "utf8");
  const extents: Array<{ start: number; end: number; fileOffset: number; handle: fsp.FileHandle }> = [];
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
    const handle = await fsp.open(targetPath, "r");
    extents.push({ start: cursor, end: cursor + lengthBytes, fileOffset: startSector * SECTOR_SIZE, handle });
    cursor += lengthBytes;
  }

  if (extents.length === 0) {
    throw new Error(`VMDK descriptor contains no FLAT extents: ${vmdkPath}`);
  }

  return {
    size: cursor,
    blockSize: SECTOR_SIZE,
    readOnly: true,
    flags: F_RO,
    async read(offset: number, views: Uint8Array[]): Promise<void> {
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
          const { bytesRead } = await ext.handle.read(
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
    async write(): Promise<void> {
      throw new Error("VMDK extent disk is read-only");
    },
    async close(): Promise<void> {
      await Promise.allSettled(extents.map((e) => e.handle.close()));
    },
  };
}
