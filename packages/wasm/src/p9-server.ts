// Universal (zero `node:` imports) 9P2000.L host server over AF_VSOCK plus
// built-in MemoryShare, SingleFileShare, and OpfsShare backends for browsers,
// mobile WebViews (iOS WKWebView / Android WebView), and Node.

import type { VsockConnection } from "unkernel";
import type {
  ShareBackend,
  ShareDirEntry,
  ShareFileHandle,
  ShareStat,
  VsockHostLike,
} from "./types.js";

const decoder = new TextDecoder("utf-8", { fatal: true });
const encoder = new TextEncoder();

// 9P2000.L message types (reply = request + 1).
const Rlerror = 7;
const Tstatfs = 8;
const Tlopen = 12;
const Tlcreate = 14;
const Tsymlink = 16;
const Treadlink = 22;
const Tgetattr = 24;
const Tsetattr = 26;
const Treaddir = 40;
const Tfsync = 50;
const Tmkdir = 72;
const Trenameat = 74;
const Tunlinkat = 76;
const Tversion = 100;
const Tattach = 104;
const Tflush = 108;
const Twalk = 110;
const Tread = 116;
const Twrite = 118;
const Tclunk = 120;

// Linux errno numbers returned in Rlerror.
export const LINUX_ERRNO = {
  EPERM: 1,
  ENOENT: 2,
  EIO: 5,
  EBADF: 9,
  EACCES: 13,
  EEXIST: 17,
  ENOTDIR: 20,
  EISDIR: 21,
  EINVAL: 22,
  EROFS: 30,
  ENOTEMPTY: 39,
  EOPNOTSUPP: 95,
} as const;

const L_O_ACCMODE = 0o3;
const L_O_RDONLY = 0o0;
const L_O_WRONLY = 0o1;
const L_O_RDWR = 0o2;
const L_O_CREAT = 0o100;
const L_O_TRUNC = 0o1000;
const L_O_APPEND = 0o2000;

const QTDIR = 0x80;
const QTSYMLINK = 0x02;
const QTFILE = 0x00;

const DT_DIR = 4;
const DT_REG = 8;
const DT_LNK = 10;

const MAX_MSIZE = 128 * 1024;

/** Error carrying a POSIX/Linux errno for clean 9P `Rlerror` mapping. */
export class ShareError extends Error {
  constructor(readonly errno: number, message?: string) {
    super(message ?? `share error (errno ${errno})`);
    this.name = "ShareError";
  }
}

function mapErrno(err: unknown): number {
  if (err instanceof ShareError) return err.errno;
  const code = (err as { code?: string; name?: string } | null)?.code;
  switch (code) {
    case "ENOENT": return LINUX_ERRNO.ENOENT;
    case "EACCES": return LINUX_ERRNO.EACCES;
    case "EPERM": return LINUX_ERRNO.EPERM;
    case "EEXIST": return LINUX_ERRNO.EEXIST;
    case "ENOTDIR": return LINUX_ERRNO.ENOTDIR;
    case "EISDIR": return LINUX_ERRNO.EISDIR;
    case "EINVAL": return LINUX_ERRNO.EINVAL;
    case "EROFS": return LINUX_ERRNO.EROFS;
    case "ENOTEMPTY": return LINUX_ERRNO.ENOTEMPTY;
    case "EBADF": return LINUX_ERRNO.EBADF;
  }
  const domName = (err as { name?: string } | null)?.name;
  if (domName === "NotFoundError") return LINUX_ERRNO.ENOENT;
  if (domName === "TypeMismatchError") return LINUX_ERRNO.ENOTDIR;
  if (domName === "NoModificationAllowedError") return LINUX_ERRNO.EROFS;
  return LINUX_ERRNO.EIO;
}

//--------------------------------------------------------------------------------------------------
// Built-in ShareBackends: MemoryShare, SingleFileShare, OpfsShare
//--------------------------------------------------------------------------------------------------

/** Declarative file/directory tree used to seed a [`MemoryShare`]. */
export type MemoryTreeEntry =
  | string
  | Uint8Array
  | { data: string | Uint8Array; mode?: number }
  | { [name: string]: MemoryTreeEntry };

interface MemNode {
  ino: bigint;
  kind: "file" | "dir" | "symlink";
  mode: number;
  mtimeMs: number;
  data?: Uint8Array;
  target?: string;
  children?: Map<string, MemNode>;
}

/**
 * Pure in-memory [`ShareBackend`]. Ideal for `/.msb` (`msb_runtime`), ephemeral
 * workspaces, and mobile/browser environments with zero native FS setup.
 */
export class MemoryShare implements ShareBackend {
  readonly readonly: boolean;
  private nextIno = 2n;
  private readonly root: MemNode;

  constructor(initial: Record<string, MemoryTreeEntry> = {}, opts: { readonly?: boolean } = {}) {
    this.readonly = Boolean(opts.readonly);
    this.root = {
      ino: 1n,
      kind: "dir",
      mode: 0o040755,
      mtimeMs: Date.now(),
      children: new Map(),
    };
    this.populate(this.root, initial);
  }

  private populate(parent: MemNode, tree: Record<string, MemoryTreeEntry>): void {
    for (const [name, value] of Object.entries(tree)) {
      if (typeof value === "string" || value instanceof Uint8Array) {
        const bytes = typeof value === "string" ? encoder.encode(value) : Uint8Array.from(value);
        parent.children!.set(name, {
          ino: this.nextIno++,
          kind: "file",
          mode: 0o100644,
          mtimeMs: Date.now(),
          data: bytes,
        });
      } else if ("data" in value && (typeof value.data === "string" || value.data instanceof Uint8Array)) {
        const bytes = typeof value.data === "string" ? encoder.encode(value.data) : Uint8Array.from(value.data);
        const mode = typeof value.mode === "number" ? (0o100000 | (value.mode & 0o7777)) : 0o100644;
        parent.children!.set(name, {
          ino: this.nextIno++,
          kind: "file",
          mode,
          mtimeMs: Date.now(),
          data: bytes,
        });
      } else {
        const dir: MemNode = {
          ino: this.nextIno++,
          kind: "dir",
          mode: 0o040755,
          mtimeMs: Date.now(),
          children: new Map(),
        };
        parent.children!.set(name, dir);
        this.populate(dir, value as Record<string, MemoryTreeEntry>);
      }
    }
  }

  private splitPath(path: string): string[] {
    return path.split("/").filter((part) => part.length > 0 && part !== ".");
  }

  private lookup(parts: readonly string[]): MemNode {
    let cur = this.root;
    for (const part of parts) {
      if (cur.kind !== "dir") throw new ShareError(LINUX_ERRNO.ENOTDIR);
      const next = cur.children!.get(part);
      if (!next) throw new ShareError(LINUX_ERRNO.ENOENT);
      cur = next;
    }
    return cur;
  }

  private lookupParent(parts: readonly string[]): { parent: MemNode; name: string } {
    if (parts.length === 0) throw new ShareError(LINUX_ERRNO.EINVAL);
    const parent = this.lookup(parts.slice(0, -1));
    if (parent.kind !== "dir") throw new ShareError(LINUX_ERRNO.ENOTDIR);
    return { parent, name: parts[parts.length - 1]! };
  }

  private toStat(node: MemNode): ShareStat {
    return {
      kind: node.kind,
      mode: node.mode,
      size: node.kind === "file" ? (node.data?.length ?? 0) : 0,
      mtimeMs: node.mtimeMs,
      ino: node.ino,
      uid: 0,
      gid: 0,
    };
  }

  /** Host helper: check whether a path exists inside this memory share. */
  exists(path: string): boolean {
    try {
      this.lookup(this.splitPath(path));
      return true;
    } catch {
      return false;
    }
  }

  /** Host helper: read a file as raw bytes. */
  readFile(path: string): Uint8Array {
    const node = this.lookup(this.splitPath(path));
    if (node.kind !== "file") throw new ShareError(LINUX_ERRNO.EISDIR);
    return Uint8Array.from(node.data ?? new Uint8Array(0));
  }

  /** Host helper: read a file as UTF-8 text. */
  readText(path: string): string {
    return decoder.decode(this.readFile(path));
  }

  /** Host helper: create parent directories and write a file. */
  writeFile(path: string, data: string | Uint8Array, mode = 0o644): void {
    const parts = this.splitPath(path);
    if (parts.length === 0) throw new ShareError(LINUX_ERRNO.EINVAL);
    let cur = this.root;
    for (const dirName of parts.slice(0, -1)) {
      let next = cur.children!.get(dirName);
      if (!next) {
        next = { ino: this.nextIno++, kind: "dir", mode: 0o040755, mtimeMs: Date.now(), children: new Map() };
        cur.children!.set(dirName, next);
      }
      if (next.kind !== "dir") throw new ShareError(LINUX_ERRNO.ENOTDIR);
      cur = next;
    }
    const bytes = typeof data === "string" ? encoder.encode(data) : Uint8Array.from(data);
    cur.children!.set(parts[parts.length - 1]!, {
      ino: this.nextIno++,
      kind: "file",
      mode: 0o100000 | (mode & 0o7777),
      mtimeMs: Date.now(),
      data: bytes,
    });
  }

  async stat(parts: readonly string[]): Promise<ShareStat> {
    return this.toStat(this.lookup(parts));
  }

  async readdir(parts: readonly string[]): Promise<ShareDirEntry[]> {
    const node = this.lookup(parts);
    if (node.kind !== "dir") throw new ShareError(LINUX_ERRNO.ENOTDIR);
    const out: ShareDirEntry[] = [];
    for (const [name, child] of node.children!.entries()) {
      out.push({ name, stat: this.toStat(child) });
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

    let node: MemNode;
    try {
      node = this.lookup(parts);
    } catch (err) {
      if (err instanceof ShareError && err.errno === LINUX_ERRNO.ENOENT && opts.create) {
        const { parent, name } = this.lookupParent(parts);
        node = {
          ino: this.nextIno++,
          kind: "file",
          mode: 0o100000 | ((opts.mode ?? 0o644) & 0o7777),
          mtimeMs: Date.now(),
          data: new Uint8Array(0),
        };
        parent.children!.set(name, node);
      } else {
        throw err;
      }
    }

    if (node.kind === "dir") throw new ShareError(LINUX_ERRNO.EISDIR);
    if (opts.truncate) {
      node.data = new Uint8Array(0);
      node.mtimeMs = Date.now();
    }

    const readonly = this.readonly;
    return {
      async read(offset: number, length: number): Promise<Uint8Array> {
        const src = node.data ?? new Uint8Array(0);
        if (offset >= src.length) return new Uint8Array(0);
        return src.subarray(offset, Math.min(src.length, offset + length));
      },
      async write(offset: number, data: Uint8Array): Promise<number> {
        if (readonly) throw new ShareError(LINUX_ERRNO.EROFS);
        const cur = node.data ?? new Uint8Array(0);
        const pos = opts.append ? cur.length : offset;
        const end = pos + data.length;
        if (end > cur.length) {
          const grown = new Uint8Array(end);
          grown.set(cur);
          node.data = grown;
        }
        node.data!.set(data, pos);
        node.mtimeMs = Date.now();
        return data.length;
      },
      async close(): Promise<void> {},
    };
  }

  async mkdir(parts: readonly string[], mode: number): Promise<void> {
    if (this.readonly) throw new ShareError(LINUX_ERRNO.EROFS);
    const { parent, name } = this.lookupParent(parts);
    if (parent.children!.has(name)) throw new ShareError(LINUX_ERRNO.EEXIST);
    parent.children!.set(name, {
      ino: this.nextIno++,
      kind: "dir",
      mode: 0o040000 | (mode & 0o7777),
      mtimeMs: Date.now(),
      children: new Map(),
    });
  }

  async unlink(parts: readonly string[], isDir: boolean): Promise<void> {
    if (this.readonly) throw new ShareError(LINUX_ERRNO.EROFS);
    const { parent, name } = this.lookupParent(parts);
    const target = parent.children!.get(name);
    if (!target) throw new ShareError(LINUX_ERRNO.ENOENT);
    if (isDir) {
      if (target.kind !== "dir") throw new ShareError(LINUX_ERRNO.ENOTDIR);
      if (target.children!.size > 0) throw new ShareError(LINUX_ERRNO.ENOTEMPTY);
    } else if (target.kind === "dir") {
      throw new ShareError(LINUX_ERRNO.EISDIR);
    }
    parent.children!.delete(name);
  }

  async rename(oldParts: readonly string[], newParts: readonly string[]): Promise<void> {
    if (this.readonly) throw new ShareError(LINUX_ERRNO.EROFS);
    const src = this.lookupParent(oldParts);
    const dst = this.lookupParent(newParts);
    const node = src.parent.children!.get(src.name);
    if (!node) throw new ShareError(LINUX_ERRNO.ENOENT);
    src.parent.children!.delete(src.name);
    dst.parent.children!.set(dst.name, node);
  }

  async setattr(parts: readonly string[], attrs: { mode?: number; size?: number }): Promise<void> {
    if (this.readonly) throw new ShareError(LINUX_ERRNO.EROFS);
    const node = this.lookup(parts);
    if (attrs.mode !== undefined) {
      const typeBits = node.mode & 0o170000;
      node.mode = typeBits | (attrs.mode & 0o7777);
    }
    if (attrs.size !== undefined && node.kind === "file") {
      const cur = node.data ?? new Uint8Array(0);
      const next = new Uint8Array(attrs.size);
      next.set(cur.subarray(0, Math.min(cur.length, attrs.size)));
      node.data = next;
    }
    node.mtimeMs = Date.now();
  }

  async readlink(parts: readonly string[]): Promise<string> {
    const node = this.lookup(parts);
    if (node.kind !== "symlink" || node.target === undefined) throw new ShareError(LINUX_ERRNO.EINVAL);
    return node.target;
  }

  async symlink(parts: readonly string[], target: string): Promise<void> {
    if (this.readonly) throw new ShareError(LINUX_ERRNO.EROFS);
    const { parent, name } = this.lookupParent(parts);
    if (parent.children!.has(name)) throw new ShareError(LINUX_ERRNO.EEXIST);
    parent.children!.set(name, {
      ino: this.nextIno++,
      kind: "symlink",
      mode: 0o120777,
      mtimeMs: Date.now(),
      target,
    });
  }
}

/**
 * Isolated single-file [`ShareBackend`] exposing ONLY `filename` in a synthetic
 * directory root (matches Microsandbox's `SingleFileFs` boundary).
 */
export class SingleFileShare implements ShareBackend {
  readonly readonly: boolean;
  private readonly inner: MemoryShare;
  private readonly filename: string;

  constructor(filename: string, content: string | Uint8Array, opts: { readonly?: boolean; mode?: number } = {}) {
    this.filename = filename;
    this.readonly = opts.readonly ?? true;
    this.inner = new MemoryShare(
      { [filename]: { data: content, mode: opts.mode ?? 0o644 } },
      { readonly: this.readonly },
    );
  }

  stat(parts: readonly string[]): Promise<ShareStat> {
    if (parts.length === 0 || (parts.length === 1 && parts[0] === this.filename)) {
      return this.inner.stat(parts);
    }
    return Promise.reject(new ShareError(LINUX_ERRNO.ENOENT));
  }

  readdir(parts: readonly string[]): Promise<ShareDirEntry[]> {
    if (parts.length !== 0) return Promise.reject(new ShareError(LINUX_ERRNO.ENOTDIR));
    return this.inner.readdir([]);
  }

  open(
    parts: readonly string[],
    opts: { read: boolean; write: boolean; create: boolean; truncate: boolean; append: boolean; mode?: number },
  ): Promise<ShareFileHandle> {
    if (parts.length !== 1 || parts[0] !== this.filename) {
      return Promise.reject(new ShareError(LINUX_ERRNO.ENOENT));
    }
    return this.inner.open(parts, opts);
  }

  mkdir(): Promise<void> { return Promise.reject(new ShareError(LINUX_ERRNO.EROFS)); }
  unlink(): Promise<void> { return Promise.reject(new ShareError(LINUX_ERRNO.EROFS)); }
  rename(): Promise<void> { return Promise.reject(new ShareError(LINUX_ERRNO.EROFS)); }
}

/**
 * Persistent browser / mobile WebView [`ShareBackend`] backed by the Origin
 * Private File System (`navigator.storage.getDirectory()`).
 */
export class OpfsShare implements ShareBackend {
  readonly readonly: boolean;

  constructor(
    private readonly root: FileSystemDirectoryHandle,
    opts: { readonly?: boolean } = {},
  ) {
    this.readonly = Boolean(opts.readonly);
  }

  private async resolveDir(parts: readonly string[]): Promise<FileSystemDirectoryHandle> {
    let cur = this.root;
    for (const part of parts) {
      cur = await cur.getDirectoryHandle(part);
    }
    return cur;
  }

  async stat(parts: readonly string[]): Promise<ShareStat> {
    if (parts.length === 0) {
      return { kind: "dir", mode: 0o040755, size: 0, mtimeMs: Date.now(), ino: 1n };
    }
    const parent = await this.resolveDir(parts.slice(0, -1));
    const name = parts[parts.length - 1]!;
    try {
      const fh = await parent.getFileHandle(name);
      const file = await fh.getFile();
      return { kind: "file", mode: 0o100644, size: file.size, mtimeMs: file.lastModified };
    } catch {
      await parent.getDirectoryHandle(name);
      return { kind: "dir", mode: 0o040755, size: 0, mtimeMs: Date.now() };
    }
  }

  async readdir(parts: readonly string[]): Promise<ShareDirEntry[]> {
    const dir = await this.resolveDir(parts);
    const out: ShareDirEntry[] = [];
    // DOM lib types for FileSystemDirectoryHandle.entries() vary across TS versions.
    const iter = (dir as unknown as { entries(): AsyncIterable<[string, FileSystemHandle]> }).entries();
    for await (const [name, handle] of iter) {
      if (handle.kind === "file") {
        const file = await (handle as FileSystemFileHandle).getFile();
        out.push({ name, stat: { kind: "file", mode: 0o100644, size: file.size, mtimeMs: file.lastModified } });
      } else {
        out.push({ name, stat: { kind: "dir", mode: 0o040755, size: 0, mtimeMs: Date.now() } });
      }
    }
    return out;
  }

  async open(
    parts: readonly string[],
    opts: { read: boolean; write: boolean; create: boolean; truncate: boolean; append: boolean },
  ): Promise<ShareFileHandle> {
    if (this.readonly && (opts.write || opts.create || opts.truncate)) {
      throw new ShareError(LINUX_ERRNO.EROFS);
    }
    if (parts.length === 0) throw new ShareError(LINUX_ERRNO.EISDIR);
    const parent = await this.resolveDir(parts.slice(0, -1));
    const fh = await parent.getFileHandle(parts[parts.length - 1]!, { create: opts.create });
    let bytes = opts.truncate ? new Uint8Array(0) : new Uint8Array(await (await fh.getFile()).arrayBuffer());
    let dirty = opts.truncate;
    const readonly = this.readonly;

    const flush = async () => {
      if (!dirty) return;
      const writable = await fh.createWritable();
      await writable.write(bytes);
      await writable.close();
      dirty = false;
    };

    return {
      async read(offset: number, length: number): Promise<Uint8Array> {
        if (offset >= bytes.length) return new Uint8Array(0);
        return bytes.subarray(offset, Math.min(bytes.length, offset + length));
      },
      async write(offset: number, data: Uint8Array): Promise<number> {
        if (readonly) throw new ShareError(LINUX_ERRNO.EROFS);
        const pos = opts.append ? bytes.length : offset;
        const end = pos + data.length;
        if (end > bytes.length) {
          const grown = new Uint8Array(end);
          grown.set(bytes);
          bytes = grown;
        }
        bytes.set(data, pos);
        dirty = true;
        await flush();
        return data.length;
      },
      async sync(): Promise<void> {
        await flush();
      },
      async close(): Promise<void> {
        await flush();
      },
    };
  }

  async mkdir(parts: readonly string[]): Promise<void> {
    if (this.readonly) throw new ShareError(LINUX_ERRNO.EROFS);
    if (parts.length === 0) throw new ShareError(LINUX_ERRNO.EEXIST);
    const parent = await this.resolveDir(parts.slice(0, -1));
    await parent.getDirectoryHandle(parts[parts.length - 1]!, { create: true });
  }

  async unlink(parts: readonly string[]): Promise<void> {
    if (this.readonly) throw new ShareError(LINUX_ERRNO.EROFS);
    if (parts.length === 0) throw new ShareError(LINUX_ERRNO.EINVAL);
    const parent = await this.resolveDir(parts.slice(0, -1));
    await parent.removeEntry(parts[parts.length - 1]!);
  }

  async rename(oldParts: readonly string[], newParts: readonly string[]): Promise<void> {
    if (this.readonly) throw new ShareError(LINUX_ERRNO.EROFS);
    // Portable copy+remove across OPFS directories (move() is not universal on WebKit).
    const src = await this.open(oldParts, { read: true, write: false, create: false, truncate: false, append: false });
    const stat = await this.stat(oldParts);
    const data = await src.read(0, stat.size);
    await src.close();
    const dst = await this.open(newParts, { read: false, write: true, create: true, truncate: true, append: false });
    await dst.write(0, data);
    await dst.close();
    await this.unlink(oldParts);
  }
}

//--------------------------------------------------------------------------------------------------
// 9P2000.L Wire Codec & Server
//--------------------------------------------------------------------------------------------------

class P9Reader {
  private readonly view: DataView;
  private pos: number;

  constructor(private readonly buf: Uint8Array, offset = 0) {
    this.view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    this.pos = offset;
  }

  u8(): number { return this.buf[this.pos++]!; }
  u16(): number { const v = this.view.getUint16(this.pos, true); this.pos += 2; return v; }
  u32(): number { const v = this.view.getUint32(this.pos, true); this.pos += 4; return v; }
  u64(): bigint { const v = this.view.getBigUint64(this.pos, true); this.pos += 8; return v; }
  str(): string {
    const len = this.u16();
    const s = decoder.decode(this.buf.subarray(this.pos, this.pos + len));
    this.pos += len;
    return s;
  }
  bytes(len: number): Uint8Array {
    const slice = this.buf.subarray(this.pos, this.pos + len);
    this.pos += len;
    return slice;
  }
}

class P9Writer {
  private buf: Uint8Array;
  view: DataView;
  pos = 7;

  constructor(type: number, tag: number, capacity = 256) {
    this.buf = new Uint8Array(capacity);
    this.view = new DataView(this.buf.buffer);
    this.buf[4] = type;
    this.view.setUint16(5, tag, true);
  }

  private ensure(extra: number): void {
    if (this.pos + extra <= this.buf.length) return;
    let next = this.buf.length * 2;
    while (next < this.pos + extra) next *= 2;
    const grown = new Uint8Array(next);
    grown.set(this.buf.subarray(0, this.pos));
    this.buf = grown;
    this.view = new DataView(this.buf.buffer);
  }

  u8(v: number): void { this.ensure(1); this.buf[this.pos++] = v & 0xff; }
  u16(v: number): void { this.ensure(2); this.view.setUint16(this.pos, v, true); this.pos += 2; }
  u32(v: number): void { this.ensure(4); this.view.setUint32(this.pos, v >>> 0, true); this.pos += 4; }
  u64(v: bigint): void { this.ensure(8); this.view.setBigUint64(this.pos, v, true); this.pos += 8; }
  str(s: string): void {
    const b = encoder.encode(s);
    this.u16(b.length);
    this.bytes(b);
  }
  bytes(b: Uint8Array): void {
    this.ensure(b.length);
    this.buf.set(b, this.pos);
    this.pos += b.length;
  }
  qid(q: { type: number; version: number; path: bigint }): void {
    this.u8(q.type);
    this.u32(q.version);
    this.u64(q.path);
  }
  finish(): Uint8Array {
    this.view.setUint32(0, this.pos, true);
    return this.buf.subarray(0, this.pos);
  }
}

function hashPath(parts: readonly string[]): bigint {
  let h = 14695981039346656037n;
  for (const part of parts) {
    for (let i = 0; i < part.length; i++) {
      h ^= BigInt(part.charCodeAt(i));
      h = BigInt.asUintN(64, h * 1099511628211n);
    }
    h ^= 47n;
    h = BigInt.asUintN(64, h * 1099511628211n);
  }
  return h === 0n ? 1n : h;
}

function normalizePosixMode(st: ShareStat): number {
  const raw = st.mode ?? (st.kind === "dir" ? 0o755 : 0o644);
  if ((raw & 0o170000) !== 0) return raw;
  const typeBits = st.kind === "dir" ? 0o040000 : st.kind === "symlink" ? 0o120000 : 0o100000;
  return typeBits | (raw & 0o7777);
}

function qidFromShareStat(st: ShareStat, parts: readonly string[]) {
  const type = st.kind === "dir" ? QTDIR : st.kind === "symlink" ? QTSYMLINK : QTFILE;
  const version = Math.floor(st.mtimeMs) >>> 0;
  const path = st.ino !== undefined ? BigInt(st.ino) : hashPath(parts);
  return { type, version, path };
}

interface FidEntry {
  share: ShareBackend;
  parts: string[];
  handle: ShareFileHandle | null;
  dirEntries: ShareDirEntry[] | null;
}

async function handleP9Connection(conn: VsockConnection, sharesByTag: Map<string, ShareBackend>): Promise<void> {
  const reader = conn.readable.getReader();
  const writer = conn.writable.getWriter();
  let msize = MAX_MSIZE;
  const fids = new Map<number, FidEntry>();
  let buffer = new Uint8Array(0);

  const replyError = (tag: number, ecode: number) => {
    const w = new P9Writer(Rlerror, tag, 16);
    w.u32(ecode);
    return w.finish();
  };

  async function processMessage(msg: Uint8Array): Promise<Uint8Array> {
    const r = new P9Reader(msg);
    r.u32(); // size
    const type = r.u8();
    const tag = r.u16();

    try {
      switch (type) {
        case Tversion: {
          const reqMsize = r.u32();
          const version = r.str();
          msize = Math.min(reqMsize, MAX_MSIZE);
          const w = new P9Writer(Tversion + 1, tag);
          w.u32(msize);
          w.str(version === "9P2000.L" ? "9P2000.L" : "unknown");
          return w.finish();
        }

        case Tattach: {
          const fid = r.u32();
          r.u32(); // afid
          r.str(); // uname
          const aname = r.str();
          const share = sharesByTag.get(aname);
          if (!share) return replyError(tag, LINUX_ERRNO.ENOENT);
          const st = await share.stat([]);
          const prev = fids.get(fid);
          if (prev?.handle) await prev.handle.close().catch(() => {});
          fids.set(fid, { share, parts: [], handle: null, dirEntries: null });
          const w = new P9Writer(Tattach + 1, tag);
          w.qid(qidFromShareStat(st, []));
          return w.finish();
        }

        case Twalk: {
          const fid = r.u32();
          const newfid = r.u32();
          const nwname = r.u16();
          const entry = fids.get(fid);
          if (!entry) return replyError(tag, LINUX_ERRNO.EBADF);

          const cur = [...entry.parts];
          const wqids: Array<{ type: number; version: number; path: bigint }> = [];
          for (let i = 0; i < nwname; i++) {
            const name = r.str();
            if (name === ".") {
              // stay
            } else if (name === "..") {
              if (cur.length > 0) cur.pop();
            } else {
              cur.push(name);
            }
            try {
              const st = await entry.share.stat(cur);
              wqids.push(qidFromShareStat(st, cur));
            } catch (err) {
              if (i === 0) return replyError(tag, mapErrno(err));
              cur.pop();
              break;
            }
          }

          if (wqids.length === nwname) {
            if (newfid !== fid) {
              const prev = fids.get(newfid);
              if (prev?.handle) await prev.handle.close().catch(() => {});
              fids.set(newfid, { share: entry.share, parts: cur, handle: null, dirEntries: null });
            } else {
              if (entry.handle) {
                await entry.handle.close().catch(() => {});
                entry.handle = null;
              }
              entry.parts = cur;
            }
          }
          const w = new P9Writer(Twalk + 1, tag);
          w.u16(wqids.length);
          for (const q of wqids) w.qid(q);
          return w.finish();
        }

        case Tgetattr: {
          const fid = r.u32();
          const reqMask = r.u64();
          const entry = fids.get(fid);
          if (!entry) return replyError(tag, LINUX_ERRNO.EBADF);
          const st = await entry.share.stat(entry.parts);
          const sec = BigInt(Math.floor(st.mtimeMs / 1000));
          const w = new P9Writer(Tgetattr + 1, tag, 256);
          w.u64(reqMask & 0x0000_07ffn);
          w.qid(qidFromShareStat(st, entry.parts));
          w.u32(normalizePosixMode(st));
          w.u32(st.uid ?? 0);
          w.u32(st.gid ?? 0);
          w.u64(st.kind === "dir" ? 2n : 1n);
          w.u64(0n);
          w.u64(BigInt(st.size));
          w.u64(4096n);
          w.u64(BigInt(Math.ceil(st.size / 512)));
          w.u64(sec); w.u64(0n);
          w.u64(sec); w.u64(0n);
          w.u64(sec); w.u64(0n);
          w.u64(0n); w.u64(0n);
          w.u64(0n); w.u64(0n);
          return w.finish();
        }

        case Tsetattr: {
          const fid = r.u32();
          const valid = r.u32();
          const mode = r.u32();
          r.u32(); // uid
          r.u32(); // gid
          const size = r.u64();
          const entry = fids.get(fid);
          if (!entry) return replyError(tag, LINUX_ERRNO.EBADF);
          if (entry.share.readonly) return replyError(tag, LINUX_ERRNO.EROFS);
          if (entry.share.setattr) {
            await entry.share.setattr(entry.parts, {
              mode: (valid & 0x01) ? mode : undefined,
              size: (valid & 0x08) ? Number(size) : undefined,
            });
          }
          return new P9Writer(Tsetattr + 1, tag, 16).finish();
        }

        case Tlopen: {
          const fid = r.u32();
          const flags = r.u32();
          const entry = fids.get(fid);
          if (!entry) return replyError(tag, LINUX_ERRNO.EBADF);
          const st = await entry.share.stat(entry.parts);
          const acc = flags & L_O_ACCMODE;
          const write = acc === L_O_WRONLY || acc === L_O_RDWR;
          if (entry.share.readonly && (write || (flags & (L_O_CREAT | L_O_TRUNC)))) {
            return replyError(tag, LINUX_ERRNO.EROFS);
          }
          if (st.kind !== "dir") {
            if (entry.handle) await entry.handle.close().catch(() => {});
            entry.handle = await entry.share.open(entry.parts, {
              read: acc === L_O_RDONLY || acc === L_O_RDWR,
              write,
              create: Boolean(flags & L_O_CREAT),
              truncate: Boolean(flags & L_O_TRUNC),
              append: Boolean(flags & L_O_APPEND),
            });
          }
          const w = new P9Writer(Tlopen + 1, tag);
          w.qid(qidFromShareStat(st, entry.parts));
          w.u32(msize - 24);
          return w.finish();
        }

        case Tlcreate: {
          const fid = r.u32();
          const name = r.str();
          const flags = r.u32();
          const mode = r.u32();
          const entry = fids.get(fid);
          if (!entry) return replyError(tag, LINUX_ERRNO.EBADF);
          if (entry.share.readonly) return replyError(tag, LINUX_ERRNO.EROFS);
          const nextParts = [...entry.parts, name];
          const acc = flags & L_O_ACCMODE;
          if (entry.handle) await entry.handle.close().catch(() => {});
          entry.handle = await entry.share.open(nextParts, {
            read: acc === L_O_RDONLY || acc === L_O_RDWR,
            write: true,
            create: true,
            truncate: Boolean(flags & L_O_TRUNC),
            append: Boolean(flags & L_O_APPEND),
            mode,
          });
          entry.parts = nextParts;
          const st = await entry.share.stat(nextParts);
          const w = new P9Writer(Tlcreate + 1, tag);
          w.qid(qidFromShareStat(st, nextParts));
          w.u32(msize - 24);
          return w.finish();
        }

        case Tmkdir: {
          const dfid = r.u32();
          const name = r.str();
          const mode = r.u32();
          const entry = fids.get(dfid);
          if (!entry) return replyError(tag, LINUX_ERRNO.EBADF);
          if (entry.share.readonly) return replyError(tag, LINUX_ERRNO.EROFS);
          const nextParts = [...entry.parts, name];
          await entry.share.mkdir(nextParts, mode);
          const st = await entry.share.stat(nextParts);
          const w = new P9Writer(Tmkdir + 1, tag);
          w.qid(qidFromShareStat(st, nextParts));
          return w.finish();
        }

        case Tread: {
          const fid = r.u32();
          const offset = Number(r.u64());
          const count = Math.min(r.u32(), msize - 11);
          const entry = fids.get(fid);
          if (!entry || !entry.handle) return replyError(tag, LINUX_ERRNO.EBADF);
          const chunk = await entry.handle.read(offset, count);
          const w = new P9Writer(Tread + 1, tag, chunk.length + 16);
          w.u32(chunk.length);
          w.bytes(chunk);
          return w.finish();
        }

        case Twrite: {
          const fid = r.u32();
          const offset = Number(r.u64());
          const count = r.u32();
          const data = r.bytes(count);
          const entry = fids.get(fid);
          if (!entry || !entry.handle) return replyError(tag, LINUX_ERRNO.EBADF);
          if (entry.share.readonly) return replyError(tag, LINUX_ERRNO.EROFS);
          const written = await entry.handle.write(offset, data);
          const w = new P9Writer(Twrite + 1, tag, 16);
          w.u32(written);
          return w.finish();
        }

        case Treaddir: {
          const fid = r.u32();
          const offset = Number(r.u64());
          const count = Math.min(r.u32(), msize - 11);
          const entry = fids.get(fid);
          if (!entry) return replyError(tag, LINUX_ERRNO.EBADF);
          if (offset === 0 || !entry.dirEntries) {
            entry.dirEntries = await entry.share.readdir(entry.parts);
          }

          const payload = new P9Writer(Treaddir + 1, tag, Math.min(count + 16, msize));
          const countPos = payload.pos;
          payload.u32(0);
          let written = 0;

          for (let i = offset; i < entry.dirEntries.length; i++) {
            const item = entry.dirEntries[i]!;
            const nameBytes = encoder.encode(item.name);
            const recSize = 13 + 8 + 1 + 2 + nameBytes.length;
            if (written + recSize > count) break;
            payload.qid(qidFromShareStat(item.stat, [...entry.parts, item.name]));
            payload.u64(BigInt(i + 1));
            payload.u8(item.stat.kind === "dir" ? DT_DIR : item.stat.kind === "symlink" ? DT_LNK : DT_REG);
            payload.u16(nameBytes.length);
            payload.bytes(nameBytes);
            written += recSize;
          }

          payload.view.setUint32(countPos, written, true);
          return payload.finish();
        }

        case Tfsync: {
          const fid = r.u32();
          const entry = fids.get(fid);
          await entry?.handle?.sync?.();
          return new P9Writer(Tfsync + 1, tag, 16).finish();
        }

        case Tstatfs: {
          const w = new P9Writer(Tstatfs + 1, tag, 128);
          w.u32(0x01021997);
          w.u32(4096);
          w.u64(1_000_000n); w.u64(500_000n); w.u64(500_000n);
          w.u64(1_000_000n); w.u64(500_000n); w.u64(0n);
          w.u32(255);
          return w.finish();
        }

        case Tunlinkat: {
          const dfid = r.u32();
          const name = r.str();
          const flags = r.u32();
          const entry = fids.get(dfid);
          if (!entry) return replyError(tag, LINUX_ERRNO.EBADF);
          if (entry.share.readonly) return replyError(tag, LINUX_ERRNO.EROFS);
          await entry.share.unlink([...entry.parts, name], Boolean(flags & 0x200));
          return new P9Writer(Tunlinkat + 1, tag, 16).finish();
        }

        case Trenameat: {
          const olddfid = r.u32();
          const oldname = r.str();
          const newdfid = r.u32();
          const newname = r.str();
          const oldEntry = fids.get(olddfid);
          const newEntry = fids.get(newdfid);
          if (!oldEntry || !newEntry) return replyError(tag, LINUX_ERRNO.EBADF);
          if (oldEntry.share !== newEntry.share) return replyError(tag, LINUX_ERRNO.EROFS);
          if (oldEntry.share.readonly || newEntry.share.readonly) return replyError(tag, LINUX_ERRNO.EROFS);
          await oldEntry.share.rename([...oldEntry.parts, oldname], [...newEntry.parts, newname]);
          return new P9Writer(Trenameat + 1, tag, 16).finish();
        }

        case Treadlink: {
          const fid = r.u32();
          const entry = fids.get(fid);
          if (!entry || !entry.share.readlink) return replyError(tag, LINUX_ERRNO.EOPNOTSUPP);
          const target = await entry.share.readlink(entry.parts);
          const w = new P9Writer(Treadlink + 1, tag);
          w.str(target);
          return w.finish();
        }

        case Tsymlink: {
          const fid = r.u32();
          const name = r.str();
          const symtgt = r.str();
          const entry = fids.get(fid);
          if (!entry || !entry.share.symlink) return replyError(tag, LINUX_ERRNO.EOPNOTSUPP);
          if (entry.share.readonly) return replyError(tag, LINUX_ERRNO.EROFS);
          const nextParts = [...entry.parts, name];
          await entry.share.symlink(nextParts, symtgt);
          const st = await entry.share.stat(nextParts);
          const w = new P9Writer(Tsymlink + 1, tag);
          w.qid(qidFromShareStat(st, nextParts));
          return w.finish();
        }

        case Tclunk: {
          const fid = r.u32();
          const entry = fids.get(fid);
          if (entry) {
            fids.delete(fid);
            if (entry.handle) await entry.handle.close().catch(() => {});
          }
          return new P9Writer(Tclunk + 1, tag, 16).finish();
        }

        case Tflush: {
          r.u16();
          return new P9Writer(Tflush + 1, tag, 16).finish();
        }

        default:
          return replyError(tag, LINUX_ERRNO.EOPNOTSUPP);
      }
    } catch (err) {
      return replyError(tag, mapErrno(err));
    }
  }

  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value || value.length === 0) continue;

      const merged = new Uint8Array(buffer.length + value.length);
      merged.set(buffer, 0);
      merged.set(value, buffer.length);
      buffer = merged;

      while (buffer.length >= 4) {
        const size = new DataView(buffer.buffer, buffer.byteOffset, 4).getUint32(0, true);
        if (size < 7 || size > MAX_MSIZE) throw new Error(`invalid 9p message size: ${size}`);
        if (buffer.length < size) break;
        const msg = buffer.subarray(0, size);
        buffer = buffer.subarray(size);
        const reply = await processMessage(msg);
        await writer.ready;
        await writer.write(reply);
      }
    }
  } finally {
    for (const entry of fids.values()) {
      if (entry.handle) await entry.handle.close().catch(() => {});
    }
    fids.clear();
    reader.releaseLock();
    writer.releaseLock();
    conn.close();
  }
}

/** Running 9P2000.L server handle. */
export interface P9ServerHandle {
  close(): Promise<void>;
}

/**
 * Listen on `vsock` port `port` (default 564) and serve every [`ShareBackend`]
 * in `shares` by its `aname` tag.
 */
export function serveP9Shares(
  vsock: VsockHostLike,
  port: number,
  shares: Map<string, ShareBackend>,
): P9ServerHandle {
  const listener = vsock.listen(port);
  const activeConns = new Set<VsockConnection>();
  let closed = false;

  const loop = (async () => {
    while (!closed) {
      let conn: VsockConnection | null;
      try {
        conn = await listener.accept();
      } catch {
        break;
      }
      if (!conn) break;
      activeConns.add(conn);
      void handleP9Connection(conn, shares)
        .catch(() => {})
        .finally(() => {
          activeConns.delete(conn!);
        });
    }
  })();

  return {
    async close() {
      closed = true;
      listener.close();
      for (const conn of activeConns) {
        try {
          conn.close();
        } catch {
          // ignore
        }
      }
      activeConns.clear();
      await loop.catch(() => {});
    },
  };
}
