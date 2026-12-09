// Minimal, self-contained 9P2000.L host server over unkernel's AF_VSOCK.
// Serves named Microsandbox host shares (`aname=<tag>`) for `/.msb` (`msb_runtime`),
// user directory mounts, and isolated single-file mounts, with strict path
// containment and Linux->host open-flag translation.

import { constants as fsConstants } from "node:fs";
import * as fsp from "node:fs/promises";
import { basename, dirname, join, resolve, sep } from "node:path";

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

// Linux errno values returned in Rlerror.
const EPERM = 1;
const ENOENT = 2;
const EIO = 5;
const EBADF = 9;
const EACCES = 13;
const EEXIST = 17;
const ENOTDIR = 20;
const EISDIR = 21;
const EINVAL = 22;
const EROFS = 30;
const ENOTEMPTY = 39;
const EOPNOTSUPP = 95;

// Linux open(2) flags (constant across arches except O_DIRECTORY on aarch64=0o40000).
const L_O_ACCMODE = 0o3;
const L_O_RDONLY = 0o0;
const L_O_WRONLY = 0o1;
const L_O_RDWR = 0o2;
const L_O_CREAT = 0o100;
const L_O_EXCL = 0o200;
const L_O_TRUNC = 0o1000;
const L_O_APPEND = 0o2000;

const QTDIR = 0x80;
const QTSYMLINK = 0x02;
const QTFILE = 0x00;

const DT_DIR = 4;
const DT_REG = 8;
const DT_LNK = 10;

const MAX_MSIZE = 128 * 1024;

function mapErrno(err) {
  switch (err?.code) {
    case "ENOENT": return ENOENT;
    case "EACCES": return EACCES;
    case "EPERM": return EPERM;
    case "EEXIST": return EEXIST;
    case "ENOTDIR": return ENOTDIR;
    case "EISDIR": return EISDIR;
    case "EINVAL": return EINVAL;
    case "EROFS": return EROFS;
    case "ENOTEMPTY": return ENOTEMPTY;
    case "EBADF": return EBADF;
    default: return EIO;
  }
}

function linuxFlagsToHost(flags) {
  let out = 0;
  const acc = flags & L_O_ACCMODE;
  if (acc === L_O_WRONLY) out |= fsConstants.O_WRONLY;
  else if (acc === L_O_RDWR) out |= fsConstants.O_RDWR;
  else out |= fsConstants.O_RDONLY;

  if (flags & L_O_CREAT) out |= fsConstants.O_CREAT;
  if (flags & L_O_EXCL) out |= fsConstants.O_EXCL;
  if (flags & L_O_TRUNC) out |= fsConstants.O_TRUNC;
  if (flags & L_O_APPEND) out |= fsConstants.O_APPEND;
  return out;
}

class Reader {
  constructor(buf, offset = 0) {
    this.buf = buf;
    this.view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    this.pos = offset;
  }
  u8() { return this.buf[this.pos++]; }
  u16() { const v = this.view.getUint16(this.pos, true); this.pos += 2; return v; }
  u32() { const v = this.view.getUint32(this.pos, true); this.pos += 4; return v; }
  u64() { const v = this.view.getBigUint64(this.pos, true); this.pos += 8; return v; }
  str() {
    const len = this.u16();
    const s = decoder.decode(this.buf.subarray(this.pos, this.pos + len));
    this.pos += len;
    return s;
  }
  bytes(len) {
    const slice = this.buf.subarray(this.pos, this.pos + len);
    this.pos += len;
    return slice;
  }
}

class Writer {
  constructor(type, tag, capacity = 256) {
    this.buf = new Uint8Array(capacity);
    this.view = new DataView(this.buf.buffer);
    this.buf[4] = type;
    this.view.setUint16(5, tag, true);
    this.pos = 7;
  }
  #ensure(extra) {
    if (this.pos + extra <= this.buf.length) return;
    let next = this.buf.length * 2;
    while (next < this.pos + extra) next *= 2;
    const grown = new Uint8Array(next);
    grown.set(this.buf.subarray(0, this.pos));
    this.buf = grown;
    this.view = new DataView(this.buf.buffer);
  }
  u8(v) { this.#ensure(1); this.buf[this.pos++] = v & 0xff; }
  u16(v) { this.#ensure(2); this.view.setUint16(this.pos, v, true); this.pos += 2; }
  u32(v) { this.#ensure(4); this.view.setUint32(this.pos, v >>> 0, true); this.pos += 4; }
  u64(v) { this.#ensure(8); this.view.setBigUint64(this.pos, BigInt(v), true); this.pos += 8; }
  str(s) {
    const b = encoder.encode(s);
    this.u16(b.length);
    this.bytes(b);
  }
  bytes(b) {
    this.#ensure(b.length);
    this.buf.set(b, this.pos);
    this.pos += b.length;
  }
  qid(q) {
    this.u8(q.type);
    this.u32(q.version);
    this.u64(q.path);
  }
  finish() {
    this.view.setUint32(0, this.pos, true);
    return this.buf.subarray(0, this.pos);
  }
}

function qidFromStat(st, fallbackIno = 1n) {
  let type = QTFILE;
  if (st.isDirectory()) type = QTDIR;
  else if (st.isSymbolicLink()) type = QTSYMLINK;
  const version = Math.floor(Number(st.mtimeMs ?? 0)) >>> 0;
  const path = st.ino ? BigInt(st.ino) : fallbackIno;
  return { type, version, path };
}

function dTypeFromStat(st) {
  if (st.isDirectory()) return DT_DIR;
  if (st.isSymbolicLink()) return DT_LNK;
  return DT_REG;
}

class HostShare {
  constructor(spec, rootRealPath) {
    this.spec = spec;
    this.rootRealPath = rootRealPath;
    this.readonly = Boolean(spec.readonly);
  }

  isSingleFile() {
    return this.spec.kind === "single-file";
  }

  /** Resolve a relative path array under the share root with strict containment. */
  async resolveParts(parts) {
    for (const part of parts) {
      if (!part || part === "." || part === ".." || part.includes("/") || part.includes("\0")) {
        throw Object.assign(new Error("invalid path component"), { code: "EINVAL" });
      }
    }

    if (this.isSingleFile()) {
      if (parts.length === 0) return { virtualRoot: true, hostPath: this.rootRealPath };
      if (parts.length === 1 && parts[0] === this.spec.filename) {
        return { virtualRoot: false, hostPath: this.rootRealPath };
      }
      throw Object.assign(new Error("not found in single-file share"), { code: "ENOENT" });
    }

    if (parts.length === 0) {
      return { virtualRoot: false, hostPath: this.rootRealPath };
    }

    const candidate = join(this.rootRealPath, ...parts);
    const parent = dirname(candidate);
    let realParent;
    try {
      realParent = await fsp.realpath(parent);
    } catch (err) {
      throw err;
    }
    if (realParent !== this.rootRealPath && !realParent.startsWith(this.rootRealPath + sep)) {
      throw Object.assign(new Error("path escapes share root"), { code: "EACCES" });
    }
    return { virtualRoot: false, hostPath: join(realParent, basename(candidate)) };
  }

  async statParts(parts) {
    if (this.isSingleFile() && parts.length === 0) {
      const now = BigInt(Math.floor(Date.now() / 1000));
      return {
        virtualRoot: true,
        qid: { type: QTDIR, version: 1, path: 1n },
        mode: 0o040555,
        uid: 0,
        gid: 0,
        nlink: 2n,
        rdev: 0n,
        size: 0n,
        blksize: 4096n,
        blocks: 0n,
        atimeSec: now,
        mtimeSec: now,
        ctimeSec: now,
      };
    }

    const { hostPath } = await this.resolveParts(parts);
    const st = await fsp.lstat(hostPath, { bigint: true });
    return {
      virtualRoot: false,
      hostPath,
      stat: st,
      qid: qidFromStat(st),
      mode: Number(st.mode),
      uid: Number(st.uid),
      gid: Number(st.gid),
      nlink: st.nlink,
      rdev: st.rdev,
      size: st.size,
      blksize: st.blksize || 4096n,
      blocks: st.blocks,
      atimeSec: st.atimeNs / 1_000_000_000n,
      mtimeSec: st.mtimeNs / 1_000_000_000n,
      ctimeSec: st.ctimeNs / 1_000_000_000n,
    };
  }
}

async function handleConnection(conn, sharesByTag) {
  const reader = conn.readable.getReader();
  const writer = conn.writable.getWriter();
  let msize = MAX_MSIZE;
  const fids = new Map();

  let buffer = new Uint8Array(0);
  const send = async (bytes) => {
    await writer.ready;
    await writer.write(bytes);
  };

  const replyError = (tag, ecode) => {
    const w = new Writer(Rlerror, tag, 16);
    w.u32(ecode);
    return w.finish();
  };

  async function processMessage(msg) {
    const r = new Reader(msg);
    const _size = r.u32();
    const type = r.u8();
    const tag = r.u16();

    try {
      switch (type) {
        case Tversion: {
          const reqMsize = r.u32();
          const version = r.str();
          msize = Math.min(reqMsize, MAX_MSIZE);
          const w = new Writer(Tversion + 1, tag);
          w.u32(msize);
          w.str(version === "9P2000.L" ? "9P2000.L" : "unknown");
          return w.finish();
        }

        case Tattach: {
          const fid = r.u32();
          const _afid = r.u32();
          const _uname = r.str();
          const aname = r.str();
          const share = sharesByTag.get(aname);
          if (!share) return replyError(tag, ENOENT);
          const info = await share.statParts([]);
          fids.set(fid, { share, parts: [], handle: null, dirEntries: null });
          const w = new Writer(Tattach + 1, tag);
          w.qid(info.qid);
          return w.finish();
        }

        case Twalk: {
          const fid = r.u32();
          const newfid = r.u32();
          const nwname = r.u16();
          const entry = fids.get(fid);
          if (!entry) return replyError(tag, EBADF);

          const cur = [...entry.parts];
          const wqids = [];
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
              const info = await entry.share.statParts(cur);
              wqids.push(info.qid);
            } catch (err) {
              if (i === 0) return replyError(tag, mapErrno(err));
              cur.pop();
              break;
            }
          }

          if (wqids.length === nwname) {
            if (newfid !== fid) {
              fids.set(newfid, { share: entry.share, parts: cur, handle: null, dirEntries: null });
            } else {
              entry.parts = cur;
            }
          }
          const w = new Writer(Twalk + 1, tag);
          w.u16(wqids.length);
          for (const q of wqids) w.qid(q);
          return w.finish();
        }

        case Tgetattr: {
          const fid = r.u32();
          const reqMask = r.u64();
          const entry = fids.get(fid);
          if (!entry) return replyError(tag, EBADF);
          const info = await entry.share.statParts(entry.parts);
          const w = new Writer(Tgetattr + 1, tag, 256);
          w.u64(reqMask & 0x0000_07ffn);
          w.qid(info.qid);
          w.u32(info.mode);
          w.u32(info.uid);
          w.u32(info.gid);
          w.u64(info.nlink);
          w.u64(info.rdev);
          w.u64(info.size);
          w.u64(info.blksize);
          w.u64(info.blocks);
          w.u64(info.atimeSec);
          w.u64(0n);
          w.u64(info.mtimeSec);
          w.u64(0n);
          w.u64(info.ctimeSec);
          w.u64(0n);
          w.u64(0n);
          w.u64(0n);
          w.u64(0n);
          w.u64(0n);
          return w.finish();
        }

        case Tsetattr: {
          const fid = r.u32();
          const valid = r.u32();
          const mode = r.u32();
          const _uid = r.u32();
          const _gid = r.u32();
          const size = r.u64();
          const entry = fids.get(fid);
          if (!entry) return replyError(tag, EBADF);
          if (entry.share.readonly) return replyError(tag, EROFS);
          const { hostPath, virtualRoot } = await entry.share.resolveParts(entry.parts);
          if (virtualRoot) return replyError(tag, EROFS);
          if (valid & 0x01) await fsp.chmod(hostPath, mode & 0o7777);
          if (valid & 0x08) await fsp.truncate(hostPath, Number(size));
          return new Writer(Tsetattr + 1, tag, 16).finish();
        }

        case Tlopen: {
          const fid = r.u32();
          const flags = r.u32();
          const entry = fids.get(fid);
          if (!entry) return replyError(tag, EBADF);
          const info = await entry.share.statParts(entry.parts);
          const acc = flags & L_O_ACCMODE;
          if (entry.share.readonly && (acc !== L_O_RDONLY || (flags & (L_O_CREAT | L_O_TRUNC)))) {
            return replyError(tag, EROFS);
          }
          if (info.qid.type !== QTDIR) {
            if (entry.handle) await entry.handle.close().catch(() => {});
            entry.handle = await fsp.open(info.hostPath, linuxFlagsToHost(flags));
          }
          const w = new Writer(Tlopen + 1, tag);
          w.qid(info.qid);
          w.u32(msize - 24);
          return w.finish();
        }

        case Tlcreate: {
          const fid = r.u32();
          const name = r.str();
          const flags = r.u32();
          const mode = r.u32();
          const entry = fids.get(fid);
          if (!entry) return replyError(tag, EBADF);
          if (entry.share.readonly || entry.share.isSingleFile()) return replyError(tag, EROFS);
          const nextParts = [...entry.parts, name];
          const { hostPath } = await entry.share.resolveParts(nextParts);
          const hostFlags = linuxFlagsToHost(flags) | fsConstants.O_CREAT;
          if (entry.handle) await entry.handle.close().catch(() => {});
          entry.handle = await fsp.open(hostPath, hostFlags, mode & 0o7777);
          entry.parts = nextParts;
          const info = await entry.share.statParts(nextParts);
          const w = new Writer(Tlcreate + 1, tag);
          w.qid(info.qid);
          w.u32(msize - 24);
          return w.finish();
        }

        case Tmkdir: {
          const dfid = r.u32();
          const name = r.str();
          const mode = r.u32();
          const entry = fids.get(dfid);
          if (!entry) return replyError(tag, EBADF);
          if (entry.share.readonly || entry.share.isSingleFile()) return replyError(tag, EROFS);
          const nextParts = [...entry.parts, name];
          const { hostPath } = await entry.share.resolveParts(nextParts);
          await fsp.mkdir(hostPath, { mode: mode & 0o7777 });
          const info = await entry.share.statParts(nextParts);
          const w = new Writer(Tmkdir + 1, tag);
          w.qid(info.qid);
          return w.finish();
        }

        case Tread: {
          const fid = r.u32();
          const offset = Number(r.u64());
          const count = Math.min(r.u32(), msize - 11);
          const entry = fids.get(fid);
          if (!entry || !entry.handle) return replyError(tag, EBADF);
          const buf = new Uint8Array(count);
          const { bytesRead } = await entry.handle.read(buf, 0, count, offset);
          const w = new Writer(Tread + 1, tag, bytesRead + 16);
          w.u32(bytesRead);
          w.bytes(buf.subarray(0, bytesRead));
          return w.finish();
        }

        case Twrite: {
          const fid = r.u32();
          const offset = Number(r.u64());
          const count = r.u32();
          const data = r.bytes(count);
          const entry = fids.get(fid);
          if (!entry || !entry.handle) return replyError(tag, EBADF);
          if (entry.share.readonly) return replyError(tag, EROFS);
          const { bytesWritten } = await entry.handle.write(data, 0, data.length, offset);
          const w = new Writer(Twrite + 1, tag, 16);
          w.u32(bytesWritten);
          return w.finish();
        }

        case Treaddir: {
          const fid = r.u32();
          const offset = Number(r.u64());
          const count = Math.min(r.u32(), msize - 11);
          const entry = fids.get(fid);
          if (!entry) return replyError(tag, EBADF);

          if (offset === 0 || !entry.dirEntries) {
            const list = [];
            if (entry.share.isSingleFile() && entry.parts.length === 0) {
              const info = await entry.share.statParts([entry.share.spec.filename]);
              list.push({ name: entry.share.spec.filename, qid: info.qid, dtype: dTypeFromStat(info.stat) });
            } else {
              const { hostPath } = await entry.share.resolveParts(entry.parts);
              const names = await fsp.readdir(hostPath);
              for (const name of names) {
                try {
                  const st = await fsp.lstat(join(hostPath, name), { bigint: true });
                  list.push({ name, qid: qidFromStat(st), dtype: dTypeFromStat(st) });
                } catch {
                  // skip races
                }
              }
            }
            entry.dirEntries = list;
          }

          const payload = new Writer(Treaddir + 1, tag, Math.min(count + 16, msize));
          const countPos = payload.pos;
          payload.u32(0);
          let written = 0;

          for (let i = offset; i < entry.dirEntries.length; i++) {
            const item = entry.dirEntries[i];
            const nameBytes = encoder.encode(item.name);
            const recSize = 13 + 8 + 1 + 2 + nameBytes.length;
            if (written + recSize > count) break;
            payload.qid(item.qid);
            payload.u64(BigInt(i + 1));
            payload.u8(item.dtype);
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
          if (entry?.handle) await entry.handle.sync();
          return new Writer(Tfsync + 1, tag, 16).finish();
        }

        case Tstatfs: {
          const w = new Writer(Tstatfs + 1, tag, 128);
          w.u32(0x01021997); // V9FS_MAGIC
          w.u32(4096);
          w.u64(1_000_000n);
          w.u64(500_000n);
          w.u64(500_000n);
          w.u64(1_000_000n);
          w.u64(500_000n);
          w.u64(0n);
          w.u32(255);
          return w.finish();
        }

        case Tunlinkat: {
          const dfid = r.u32();
          const name = r.str();
          const flags = r.u32();
          const entry = fids.get(dfid);
          if (!entry) return replyError(tag, EBADF);
          if (entry.share.readonly || entry.share.isSingleFile()) return replyError(tag, EROFS);
          const { hostPath } = await entry.share.resolveParts([...entry.parts, name]);
          if (flags & 0x200) { // AT_REMOVEDIR
            await fsp.rmdir(hostPath);
          } else {
            await fsp.unlink(hostPath);
          }
          return new Writer(Tunlinkat + 1, tag, 16).finish();
        }

        case Trenameat: {
          const olddfid = r.u32();
          const oldname = r.str();
          const newdfid = r.u32();
          const newname = r.str();
          const oldEntry = fids.get(olddfid);
          const newEntry = fids.get(newdfid);
          if (!oldEntry || !newEntry) return replyError(tag, EBADF);
          if (oldEntry.share !== newEntry.share || oldEntry.share.readonly || oldEntry.share.isSingleFile()) {
            return replyError(tag, EROFS);
          }
          const src = await oldEntry.share.resolveParts([...oldEntry.parts, oldname]);
          const dst = await newEntry.share.resolveParts([...newEntry.parts, newname]);
          await fsp.rename(src.hostPath, dst.hostPath);
          return new Writer(Trenameat + 1, tag, 16).finish();
        }

        case Treadlink: {
          const fid = r.u32();
          const entry = fids.get(fid);
          if (!entry) return replyError(tag, EBADF);
          const { hostPath } = await entry.share.resolveParts(entry.parts);
          const target = await fsp.readlink(hostPath);
          const w = new Writer(Treadlink + 1, tag);
          w.str(target);
          return w.finish();
        }

        case Tsymlink: {
          const fid = r.u32();
          const name = r.str();
          const symtgt = r.str();
          const entry = fids.get(fid);
          if (!entry) return replyError(tag, EBADF);
          if (entry.share.readonly || entry.share.isSingleFile()) return replyError(tag, EROFS);
          const nextParts = [...entry.parts, name];
          const { hostPath } = await entry.share.resolveParts(nextParts);
          await fsp.symlink(symtgt, hostPath);
          const info = await entry.share.statParts(nextParts);
          const w = new Writer(Tsymlink + 1, tag);
          w.qid(info.qid);
          return w.finish();
        }

        case Tclunk: {
          const fid = r.u32();
          const entry = fids.get(fid);
          if (entry) {
            fids.delete(fid);
            if (entry.handle) await entry.handle.close().catch(() => {});
          }
          return new Writer(Tclunk + 1, tag, 16).finish();
        }

        case Tflush: {
          r.u16();
          return new Writer(Tflush + 1, tag, 16).finish();
        }

        default:
          return replyError(tag, EOPNOTSUPP);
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
        if (size < 7 || size > MAX_MSIZE) {
          throw new Error(`invalid 9p message size: ${size}`);
        }
        if (buffer.length < size) break;
        const msg = buffer.subarray(0, size);
        buffer = buffer.subarray(size);
        const reply = await processMessage(msg);
        await send(reply);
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

/**
 * Listen on `vsock` port `p9Port` and serve all configured Microsandbox shares
 * by their 9P `aname` tag.
 */
export async function serveP9Exports(vsock, p9Port, shareSpecs) {
  const sharesByTag = new Map();
  for (const spec of shareSpecs) {
    const abs = resolve(spec.host_path);
    const real = await fsp.realpath(abs);
    sharesByTag.set(spec.tag, new HostShare(spec, real));
  }

  const listener = vsock.listen(p9Port);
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
      void handleConnection(conn, sharesByTag).catch((err) => {
        if (!closed && err?.message !== "the kernel exited") {
          console.error(`[unkernel-9p] connection error: ${err?.message ?? err}`);
        }
      });
    }
  })();

  return {
    async close() {
      closed = true;
      listener.close();
      await loop.catch(() => {});
    },
  };
}
