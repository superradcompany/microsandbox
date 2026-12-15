// Minimal, self-contained 9P2000.L host server over unkernel's AF_VSOCK.
// Serves named Microsandbox host shares (`aname=<tag>`) for `/.msb` (`msb_runtime`),
// user directory mounts, and isolated single-file mounts, with strict path
// containment and Linux->host open-flag translation.

import { constants as fsConstants, fstatSync, lstatSync, realpathSync, renameSync } from "node:fs";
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
const Trename = 20;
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
const ENOMEM = 12;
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
const DEFAULT_FS_STATE_LIMIT_BYTES = 8 * 1024 * 1024;
const FID_BASE_STATE_BYTES = 256;
const HANDLE_STATE_BYTES = 512;
const RUNTIME_DIRECTORIES = new Set(["", "scripts", "tls", "rootfs", "rootfs/lower", "rootfs/upperfs"]);
const RUNTIME_FILES = new Set(["heartbeat.json", "heartbeat.tmp"]);
const LEGACY_RUNTIME_FILES = new Set(["heartbeat.json", "heartbeat.tmp", "tls/ca.pem", "tls/host-cas.pem"]);

function isAllowedRuntimePath(rel, isDirectory, legacyAgent = false) {
  if (isDirectory) return RUNTIME_DIRECTORIES.has(rel);
  return (legacyAgent ? LEGACY_RUNTIME_FILES : RUNTIME_FILES).has(rel);
}

function statKind(st) {
  if (st.isFile()) return "file";
  if (st.isDirectory()) return "dir";
  if (st.isSymbolicLink()) return "symlink";
  return "other";
}

function estimatePartsBytes(parts) {
  let total = 0;
  for (const part of parts) {
    total += 32 + part.length * 2;
  }
  return total;
}

function dirEntryBytes(name) {
  return 64 + name.length * 2;
}

function estimateDirEntriesBytes(entries) {
  if (!entries) return 0;
  let total = 0;
  for (const item of entries) {
    total += dirEntryBytes(item.name);
  }
  return total;
}

function estimateFidBytes(entry) {
  return (
    FID_BASE_STATE_BYTES +
    estimatePartsBytes(entry.parts) +
    (entry.handle ? HANDLE_STATE_BYTES : 0) +
    estimateDirEntriesBytes(entry.dirEntries)
  );
}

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
    // A privately materialized directory gets new host inodes. Linux still
    // checks the qid of each cached inode, including the mount root.
    this.restoredQids = new Map();
  }

  isUnavailable() {
    return this.spec.kind === "unavailable";
  }

  isSingleFile() {
    return this.spec.kind === "single-file";
  }

  /** Resolve a relative path array under the share root with strict containment. */
  pathForParts(parts) {
    if (this.isUnavailable()) {
      throw Object.assign(new Error("unavailable host share"), { code: "EIO" });
    }
    for (const part of parts) {
      if (typeof part !== "string" || !part || part === "." || part === ".." || basename(part) !== part || part.includes("/") || part.includes("\0")) {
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

    return { virtualRoot: false, hostPath: join(this.rootRealPath, ...parts) };
  }

  checkedParent(candidate, realParent) {
    if (realParent !== this.rootRealPath && !realParent.startsWith(this.rootRealPath + sep)) {
      throw Object.assign(new Error("path escapes share root"), { code: "EACCES" });
    }
    return { virtualRoot: false, hostPath: join(realParent, basename(candidate)) };
  }

  async resolveParts(parts) {
    const path = this.pathForParts(parts);
    if (this.isSingleFile() || !parts.length) return path;
    return this.checkedParent(path.hostPath, await fsp.realpath(dirname(path.hostPath)));
  }

  // The worker saves all quiescent connections synchronously at one VM cut.
  captureIdentity(entry, activeRefs = null, { legacyAgent = false } = {}) {
    if (activeRefs?.observation_failed) {
      throw new Error("cannot capture memory: guest 9P active-reference observation failed");
    }
    if (!activeRefs && !legacyAgent) {
      throw new Error("cannot capture memory: missing guest 9P active-reference evidence");
    }
    const activeMountRoots = activeRefs ? new Set(activeRefs.active_mount_roots ?? []) : null;
    // The runtime namespace is rebuilt, not copied. Agentd drains heartbeat
    // writes before capture, so its cached names and mount root have no handle.
    if (this.spec.tag === "msb_runtime") {
      if (activeRefs?.runtime_share_referenced) {
        throw new Error("cannot capture a workload reference under /.msb: close files and leave directories under /.msb before taking a full snapshot or forking");
      }
      const rel = entry.parts.join("/");
      if (entry.handle) {
        throw new Error("cannot capture an open file under /.msb: close it before taking a full snapshot or forking");
      }
      if (entry.openDirectory && !RUNTIME_DIRECTORIES.has(rel)) {
        throw new Error("cannot capture an open directory under /.msb: close it before taking a full snapshot or forking");
      }
      if (!isAllowedRuntimePath(rel, entry.isDirectory, legacyAgent)) {
        const kind = entry.isDirectory ? "directory" : "file";
        throw new Error(`cannot capture a guest-created ${kind} under /.msb: leave and remove it before taking a full snapshot or forking`);
      }
      return undefined;
    }
    if (this.isUnavailable()) return entry.identity;
    if (entry.openDirectory && !(this.isSingleFile() && entry.parts.length === 0)) {
      const error = "cannot preserve open 9P directory descriptor identity: directory unlinked, moved or replaced";
      try {
        const { hostPath } = this.pathForParts(entry.parts);
        const path = entry.parts.length
          ? this.checkedParent(hostPath, realpathSync(dirname(hostPath))).hostPath
          : hostPath;
        const named = lstatSync(path, { bigint: true });
        if (!named.isDirectory() || named.nlink === 0n) throw new Error("not a directory");
        if (entry.dirIdentity &&
            (named.dev.toString() !== entry.dirIdentity.dev || named.ino.toString() !== entry.dirIdentity.ino)) {
          throw new Error("directory identity mismatch");
        }
        if (!this.spec.private_copy) {
          return { dev: named.dev.toString(), ino: named.ino.toString(), kind: "dir" };
        }
      } catch (cause) {
        throw new Error(error, { cause });
      }
      return undefined;
    }
    if (entry.handle) {
      const error = "cannot preserve open 9P file descriptor identity: file unlinked, moved or replaced";
      try {
        const stat = fstatSync(entry.handle.fd, { bigint: true });
        if (!stat.isFile() || stat.nlink === 0n) throw new Error("not a linked file");
        const { hostPath } = this.pathForParts(entry.parts);
        const path = this.isSingleFile() ? hostPath :
          this.checkedParent(hostPath, realpathSync(dirname(hostPath))).hostPath;
        const named = lstatSync(path, { bigint: true });
        if (!named.isFile() || named.dev !== stat.dev || named.ino !== stat.ino) throw new Error("path mismatch");
        if (!this.spec.private_copy) {
          return { dev: stat.dev.toString(), ino: stat.ino.toString(), kind: "file" };
        }
      } catch (cause) {
        throw new Error(error, { cause });
      }
      return undefined;
    }
    if (!this.spec.private_copy && !this.isSingleFile() && entry.parts.length === 0) {
      // Fail closed when guest active-reference evidence is absent so a timed-out
      // or omitted observation can never let an active mount root be remapped.
      if (!activeMountRoots || activeMountRoots.has(this.spec.tag)) {
        const error = "cannot preserve 9P mount root identity: directory unlinked, moved or replaced";
        try {
          const named = lstatSync(this.rootRealPath, { bigint: true });
          if (!named.isDirectory() || named.nlink === 0n) throw new Error("not a directory");
          if (entry.rootIdentity &&
              (named.dev.toString() !== entry.rootIdentity.dev || named.ino.toString() !== entry.rootIdentity.ino)) {
            throw new Error("mount root identity mismatch");
          }
          return { dev: named.dev.toString(), ino: named.ino.toString(), kind: "dir", rootActive: true };
        } catch (cause) {
          throw new Error(error, { cause });
        }
      }
      return undefined;
    }
    if (!this.spec.private_copy && entry.parts.length > 0) {
      if (this.isSingleFile() && activeMountRoots && !activeMountRoots.has(this.spec.tag)) {
        // The single-file bind mount pins this walked fid even when no workload
        // process holds the file open or via O_PATH/mmap. Allow idle remapping.
        return { idleBind: true };
      }
      const error = "cannot preserve 9P path descriptor identity: entry unlinked, moved or replaced";
      try {
        const { hostPath } = this.pathForParts(entry.parts);
        const path = this.isSingleFile() ? hostPath :
          this.checkedParent(hostPath, realpathSync(dirname(hostPath))).hostPath;
        const named = lstatSync(path, { bigint: true });
        if (named.nlink === 0n) throw new Error("unlinked entry");
        const kind = statKind(named);
        if (entry.walkIdentity &&
            (named.dev.toString() !== entry.walkIdentity.dev ||
             named.ino.toString() !== entry.walkIdentity.ino ||
             kind !== entry.walkIdentity.kind)) {
          throw new Error("path identity mismatch");
        }
        return { dev: named.dev.toString(), ino: named.ino.toString(), kind };
      } catch (cause) {
        throw new Error(error, { cause });
      }
    }
    return entry.identity;
  }

  async statParts(parts) {
    if (this.isUnavailable()) {
      if (parts.length > 0) {
        throw Object.assign(new Error("unavailable host share"), { code: "EIO" });
      }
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
    const qid = qidFromStat(st);
    if (parts.length === 0 && !this.isSingleFile()) {
      // Keep the mount root's superblock qid.path stable even if the host replaces
      // the directory at rootRealPath, so guest syncfs on idle mounts does not ESTALE.
      if (this.rootQidPath == null) {
        this.rootQidPath = this.restoredQids.get(st.ino) ?? qid.path;
      }
      qid.path = this.rootQidPath;
    } else {
      qid.path = this.restoredQids.get(st.ino) ?? qid.path;
    }
    return {
      virtualRoot: false,
      hostPath,
      stat: st,
      qid,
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

export class P9IdentityError extends Error {
  constructor() {
    super("cannot restore open 9P file descriptor: file identity changed or missing");
  }
}

function checkOpenIdentity(share, identity, stat, kind = "file") {
  if (share.spec.private_copy || (kind === "dir" && share.spec.tag === "msb_runtime")) return;
  const kindMatches = kind === "dir" ? stat?.isDirectory() : stat?.isFile();
  if (identity?.kind !== kind || !kindMatches || stat.nlink === 0n ||
      identity.dev !== stat.dev.toString() || identity.ino !== stat.ino.toString()) {
    throw new P9IdentityError();
  }
}

function checkWalkIdentity(share, identity, info) {
  if (share.spec.private_copy || share.spec.tag === "msb_runtime") return;
  const stat = info?.stat;
  if (!identity || !stat || stat.nlink === 0n ||
      identity.kind !== statKind(stat) ||
      identity.dev !== stat.dev.toString() ||
      identity.ino !== stat.ino.toString()) {
    throw new P9IdentityError();
  }
}

// Resolve each fid against this launch's authorized exports before the kernel runs.
async function restoreFids(saved, sharesByTag, stateTracker) {
  const fids = new Map();
  try {
    for (const { fid, tag, parts, flags, openDirectory, isDirectory, entries, qidPath, identity } of saved.fids) {
      const share = sharesByTag.get(tag);
      if (!share || !Array.isArray(parts) || fids.has(fid) || fid !== (fid >>> 0)) {
        throw new Error("invalid saved 9P fid or missing export");
      }
      const entry = {
        share,
        parts,
        handle: null,
        dirEntries: null,
        qidPath: BigInt(qidPath),
        openDirectory: Boolean(openDirectory),
        isDirectory: Boolean(isDirectory || openDirectory),
      };
      fids.set(fid, entry);
      if (share.isUnavailable()) {
        // Preserve the descriptor across EIO-only generations without opening anything.
        entry.flags = flags;
        entry.identity = identity;
      } else {
        const isVirtualDir = Boolean(openDirectory) && share.isSingleFile() && parts.length === 0;
        const requiresRootIdentity =
          flags == null &&
          !openDirectory &&
          parts.length === 0 &&
          Boolean(identity?.rootActive) &&
          !share.spec.private_copy &&
          !share.isSingleFile() &&
          share.spec.tag !== "msb_runtime";
        const isIdleSingleBind =
          flags == null &&
          !openDirectory &&
          share.isSingleFile() &&
          parts.length === 1 &&
          Boolean(identity?.idleBind);
        const requiresWalkIdentity =
          flags == null &&
          !openDirectory &&
          parts.length > 0 &&
          !isIdleSingleBind &&
          !share.spec.private_copy &&
          share.spec.tag !== "msb_runtime";
        const requiresIdentity =
          (flags != null || (Boolean(openDirectory) && !isVirtualDir) || requiresRootIdentity || requiresWalkIdentity) &&
          !share.spec.private_copy &&
          share.spec.tag !== "msb_runtime";
        const onMissing = (err) => {
          if (requiresIdentity && ["ENOENT", "ENOTDIR", "ESTALE"].includes(err.code)) {
            throw new P9IdentityError();
          }
          throw err;
        };
        const info = await share.statParts(parts).catch((err) => {
          // A cached, unopened fid on a private copy or runtime share may be absent.
          if (flags == null && !openDirectory && !requiresWalkIdentity && !requiresRootIdentity &&
              (err.code === "ENOENT" || err.code === "ENOTDIR")) {
            return null;
          }
          return onMissing(err);
        });
        if (info?.stat) share.restoredQids.set(info.stat.ino, entry.qidPath);
        if (info) entry.isDirectory = info.qid.type === QTDIR;
        if (parts.length === 0 && info?.stat && !share.isSingleFile()) {
          if (requiresRootIdentity) {
            checkOpenIdentity(share, identity, info.stat, "dir");
          }
          share.rootQidPath = entry.qidPath;
          entry.rootIdentity = {
            dev: info.stat.dev.toString(),
            ino: info.stat.ino.toString(),
            kind: "dir",
          };
        } else if (requiresRootIdentity) {
          throw new P9IdentityError();
        }
        if (isIdleSingleBind) {
          if (!info?.stat?.isFile()) {
            throw new P9IdentityError();
          }
          entry.walkIdentity = {
            dev: info.stat.dev.toString(),
            ino: info.stat.ino.toString(),
            kind: statKind(info.stat),
          };
        }
        if (requiresWalkIdentity) {
          checkWalkIdentity(share, identity, info);
          entry.walkIdentity = {
            dev: info.stat.dev.toString(),
            ino: info.stat.ino.toString(),
            kind: statKind(info.stat),
          };
        }
        if (openDirectory) {
          if (isVirtualDir) {
            if (!info || info.qid.type !== QTDIR) {
              throw new Error("invalid saved 9P directory descriptor");
            }
          } else {
            checkOpenIdentity(share, identity, info?.stat, "dir");
            if (!info?.stat?.isDirectory()) {
              throw new Error("invalid saved 9P directory descriptor");
            }
            entry.dirIdentity = {
              dev: info.stat.dev.toString(),
              ino: info.stat.ino.toString(),
              kind: "dir",
            };
          }
        }
        if (flags != null) {
          checkOpenIdentity(share, identity, info?.stat, "file");
          if (!info?.stat?.isFile() || !Number.isInteger(flags) || (flags & (L_O_ACCMODE | L_O_APPEND)) !== flags ||
              (share.readonly && (flags & L_O_ACCMODE) !== L_O_RDONLY)) {
            throw new Error("invalid saved 9P access mode");
          }
          entry.handle = await fsp.open(
            info.hostPath, linuxFlagsToHost(flags) | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK,
          ).catch(onMissing);
          // Validate the opened handle too, in case the name changed during open.
          const opened = await entry.handle.stat({ bigint: true }).catch(onMissing);
          if (!opened.isFile() || opened.dev !== info.stat.dev || opened.ino !== info.stat.ino) {
            throw new P9IdentityError();
          }
          entry.flags = flags;
        }
        if (entries) {
          entry.dirEntries = entries.map(({ name, dtype, qid }) => ({
            name, dtype, qid: { ...qid, path: BigInt(qid.path) },
          }));
        }
      }
      const bytes = estimateFidBytes(entry);
      if (stateTracker.usedBytes + bytes > stateTracker.limitBytes) {
        throw new Error("restored 9P state exceeds configured limit");
      }
      entry.stateBytes = bytes;
      stateTracker.usedBytes += bytes;
    }
    return fids;
  } catch (err) {
    for (const entry of fids.values()) {
      stateTracker.usedBytes -= entry.stateBytes ?? 0;
      await entry.handle?.close().catch(() => {});
    }
    throw err;
  }
}

async function handleConnection(conn, sharesByTag, stateTracker, sessions, fids = new Map(), initialMsize = MAX_MSIZE) {
  const reader = conn.readable.getReader();
  const writer = conn.writable.getWriter();
  let msize = initialMsize;

  const tryChargeDelta = (delta) => {
    if (delta > 0 && stateTracker.usedBytes + delta > stateTracker.limitBytes) {
      return false;
    }
    stateTracker.usedBytes = Math.max(0, stateTracker.usedBytes + delta);
    return true;
  };

  const setFidEntry = (fid, nextEntry) => {
    const prev = fids.get(fid);
    const prevBytes = prev ? prev.stateBytes : 0;
    const nextBytes = estimateFidBytes(nextEntry);
    if (!tryChargeDelta(nextBytes - prevBytes)) {
      return false;
    }
    nextEntry.stateBytes = nextBytes;
    fids.set(fid, nextEntry);
    return true;
  };

  const updateFidAccounting = (entry) => {
    const nextBytes = estimateFidBytes(entry);
    const delta = nextBytes - (entry.stateBytes ?? 0);
    if (!tryChargeDelta(delta)) {
      return false;
    }
    entry.stateBytes = nextBytes;
    return true;
  };

  const releaseFidEntry = (fid) => {
    const entry = fids.get(fid);
    if (!entry) return null;
    fids.delete(fid);
    stateTracker.usedBytes = Math.max(0, stateTracker.usedBytes - (entry.stateBytes ?? 0));
    return entry;
  };

  let buffer = new Uint8Array(0);
  let processing = false;
  const session = {
    fids,
    busy() {
      if (processing || buffer.length) return "9P request in flight";
      const state = conn.saveState();
      return typeof state === "string" ? state : "";
    },
    save(activeRefs = null, options = {}) {
      const connection = conn.saveState();
      if (typeof connection === "string") throw new Error(connection);
      return {
        connection, msize,
        fids: Array.from(fids, ([fid, entry]) => ({
          fid, tag: entry.share.spec.tag, parts: entry.parts, qidPath: entry.qidPath.toString(),
          flags: entry.handle || entry.share.isUnavailable() ? entry.flags : undefined,
          openDirectory: entry.openDirectory || undefined,
          isDirectory: entry.isDirectory || undefined,
          identity: entry.share.captureIdentity(entry, activeRefs, options),
          entries: entry.dirEntries?.map(({ name, dtype, qid }) => ({
            name, dtype, qid: { ...qid, path: qid.path.toString() },
          })),
        })),
      };
    },
  };
  sessions.add(session);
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
          if (!share) {
            stateTracker.onMissingShare?.();
            return replyError(tag, ENOENT);
          }
          const info = await share.statParts([]);
          const entry = {
            share,
            parts: [],
            qidPath: info.qid.path,
            handle: null,
            dirEntries: null,
            openDirectory: false,
            isDirectory: info.qid.type === QTDIR,
            rootIdentity: info.stat
              ? { dev: info.stat.dev.toString(), ino: info.stat.ino.toString(), kind: "dir" }
              : undefined,
            stateBytes: 0,
          };
          if (!setFidEntry(fid, entry)) return replyError(tag, ENOMEM);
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
          if (entry.share.isUnavailable() && nwname > 0) return replyError(tag, EIO);

          const cur = [...entry.parts];
          const wqids = [];
          let lastInfo = null;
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
              lastInfo = info;
            } catch (err) {
              if (i === 0) return replyError(tag, mapErrno(err));
              cur.pop();
              break;
            }
          }

          if (wqids.length === nwname) {
            const walkedIsDir = (wqids.at(-1)?.type ?? (entry.isDirectory ? QTDIR : QTFILE)) === QTDIR;
            const walkIdentity = lastInfo?.stat
              ? { dev: lastInfo.stat.dev.toString(), ino: lastInfo.stat.ino.toString(), kind: statKind(lastInfo.stat) }
              : nwname === 0 ? entry.walkIdentity : undefined;
            if (newfid !== fid) {
              const nextEntry = {
                share: entry.share,
                parts: cur,
                qidPath: wqids.at(-1)?.path ?? entry.qidPath,
                handle: null,
                dirEntries: null,
                openDirectory: false,
                isDirectory: walkedIsDir,
                walkIdentity,
                stateBytes: 0,
              };
              if (!setFidEntry(newfid, nextEntry)) return replyError(tag, ENOMEM);
            } else {
              const prevParts = entry.parts;
              entry.parts = cur;
              if (!updateFidAccounting(entry)) {
                entry.parts = prevParts;
                return replyError(tag, ENOMEM);
              }
              entry.qidPath = wqids.at(-1)?.path ?? entry.qidPath;
              entry.isDirectory = walkedIsDir;
              entry.walkIdentity = walkIdentity;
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
          if (entry.share.isUnavailable()) info.qid.path = entry.qidPath;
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
          if (entry.share.isUnavailable()) return replyError(tag, EIO);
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
          if (entry.share.isUnavailable()) return replyError(tag, EIO);
          const info = await entry.share.statParts(entry.parts);
          const acc = flags & L_O_ACCMODE;
          if (entry.share.readonly && (acc !== L_O_RDONLY || (flags & (L_O_CREAT | L_O_TRUNC)))) {
            return replyError(tag, EROFS);
          }
          if (info.qid.type === QTDIR) {
            entry.openDirectory = true;
            entry.isDirectory = true;
            entry.dirIdentity = info.stat
              ? { dev: info.stat.dev.toString(), ino: info.stat.ino.toString(), kind: "dir" }
              : undefined;
          } else {
            if (!entry.handle && !tryChargeDelta(HANDLE_STATE_BYTES)) {
              return replyError(tag, ENOMEM);
            }
            if (entry.handle) await entry.handle.close().catch(() => {});
            try {
              entry.handle = await fsp.open(info.hostPath, linuxFlagsToHost(flags));
              entry.flags = flags & (L_O_ACCMODE | L_O_APPEND);
              entry.stateBytes = estimateFidBytes(entry);
            } catch (err) {
              entry.handle = null;
              stateTracker.usedBytes = Math.max(0, stateTracker.usedBytes - HANDLE_STATE_BYTES);
              entry.stateBytes = estimateFidBytes(entry);
              throw err;
            }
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
          if (entry.share.isUnavailable()) return replyError(tag, EIO);
          if (entry.share.readonly || entry.share.isSingleFile()) return replyError(tag, EROFS);
          const nextParts = [...entry.parts, name];
          const { hostPath } = await entry.share.resolveParts(nextParts);
          const hostFlags = linuxFlagsToHost(flags) | fsConstants.O_CREAT;
          const prevHandle = entry.handle;
          const prevParts = entry.parts;
          const projectedBytes =
            FID_BASE_STATE_BYTES +
            estimatePartsBytes(nextParts) +
            HANDLE_STATE_BYTES +
            estimateDirEntriesBytes(entry.dirEntries);
          if (!tryChargeDelta(projectedBytes - (entry.stateBytes ?? 0))) {
            return replyError(tag, ENOMEM);
          }
          if (prevHandle) await prevHandle.close().catch(() => {});
          try {
            entry.handle = await fsp.open(hostPath, hostFlags, mode & 0o7777);
            entry.flags = flags & (L_O_ACCMODE | L_O_APPEND);
            entry.parts = nextParts;
            entry.openDirectory = false;
            entry.isDirectory = false;
            entry.dirIdentity = undefined;
            entry.stateBytes = projectedBytes;
          } catch (err) {
            entry.handle = null;
            entry.parts = prevParts;
            const actualBytes = estimateFidBytes(entry);
            stateTracker.usedBytes = Math.max(0, stateTracker.usedBytes - (projectedBytes - actualBytes));
            entry.stateBytes = actualBytes;
            throw err;
          }
          const info = await entry.share.statParts(nextParts);
          entry.qidPath = info.qid.path;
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
          if (entry.share.isUnavailable()) return replyError(tag, EIO);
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
          if (entry?.share.isUnavailable()) return replyError(tag, EIO);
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
          if (entry?.share.isUnavailable()) return replyError(tag, EIO);
          if (!entry || !entry.handle) return replyError(tag, EBADF);
          if (entry.share.readonly) return replyError(tag, EROFS);
          // pwrite ignores O_APPEND on some hosts. The guest's saved offset
          // can be behind writes from another sandbox sharing this export.
          const position = entry.flags & L_O_APPEND ? null : offset;
          const { bytesWritten } = await entry.handle.write(data, 0, data.length, position);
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
          if (entry.share.isUnavailable()) return replyError(tag, EIO);

          if (offset === 0 || !entry.dirEntries) {
            // Release a previous enumeration before reserving the new one. Other
            // connections share this budget and can make progress between awaits.
            entry.dirEntries = null;
            updateFidAccounting(entry);
            const list = [];
            let reserved = 0;
            const append = (name, qid, stat) => {
              const bytes = dirEntryBytes(name);
              if (!tryChargeDelta(bytes)) return false;
              reserved += bytes;
              list.push({ name, qid, dtype: dTypeFromStat(stat) });
              return true;
            };
            try {
              if (entry.share.isSingleFile() && entry.parts.length === 0) {
                const name = entry.share.spec.filename;
                const info = await entry.share.statParts([name]);
                if (!append(name, info.qid, info.stat)) return replyError(tag, ENOMEM);
              } else {
                const { hostPath } = await entry.share.resolveParts(entry.parts);
                for await (const { name } of await fsp.opendir(hostPath)) {
                  let st;
                  try {
                    st = await fsp.lstat(join(hostPath, name), { bigint: true });
                  } catch (err) {
                    if (err.code === "ENOENT") continue;
                    throw err;
                  }
                  if (!append(name, qidFromStat(st), st)) return replyError(tag, ENOMEM);
                }
              }
              entry.dirEntries = list;
              entry.stateBytes += reserved;
              reserved = 0;
            } finally {
              tryChargeDelta(-reserved);
            }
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
          if (entry?.share?.isUnavailable()) return replyError(tag, EIO);
          if (entry?.handle) await entry.handle.sync();
          return new Writer(Tfsync + 1, tag, 16).finish();
        }

        case Tstatfs: {
          const entry = fids.get(r.u32());
          if (!entry) return replyError(tag, EBADF);
          if (entry.share.isUnavailable()) return replyError(tag, EIO);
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
          if (entry.share.isUnavailable()) return replyError(tag, EIO);
          if (entry.share.readonly || entry.share.isSingleFile()) return replyError(tag, EROFS);
          const { hostPath } = await entry.share.resolveParts([...entry.parts, name]);
          if (flags & 0x200) { // AT_REMOVEDIR
            await fsp.rmdir(hostPath);
          } else {
            await fsp.unlink(hostPath);
          }
          return new Writer(Tunlinkat + 1, tag, 16).finish();
        }

        case Trename:
        case Trenameat: {
          const olddfid = r.u32();
          const oldname = type === Trenameat ? r.str() : null;
          const newdfid = r.u32();
          const newname = r.str();
          const oldEntry = fids.get(olddfid);
          const newEntry = fids.get(newdfid);
          if (!oldEntry || !newEntry) return replyError(tag, EBADF);
          if (oldEntry.share.isUnavailable() || newEntry.share.isUnavailable()) {
            return replyError(tag, EIO);
          }
          if (oldEntry.share !== newEntry.share || oldEntry.share.readonly || oldEntry.share.isSingleFile()) {
            return replyError(tag, EROFS);
          }
          const from = oldname === null ? oldEntry.parts : [...oldEntry.parts, oldname];
          if (!from.length) return replyError(tag, EPERM);
          const to = [...newEntry.parts, newname];
          const src = await oldEntry.share.resolveParts(from);
          const dst = await newEntry.share.resolveParts(to);

          // Account for every clone and descendant before changing the namespace.
          // No other connection may change the fid set between admission and rename.
          const updates = [];
          const delta = estimatePartsBytes(to) - estimatePartsBytes(from);
          for (const session of sessions) {
            for (const entry of session.fids.values()) {
              if (entry.share === oldEntry.share && from.every((part, i) => entry.parts[i] === part)) {
                updates.push(entry);
              }
            }
          }
          const total = delta * updates.length;
          if (stateTracker.usedBytes + total > stateTracker.limitBytes) return replyError(tag, ENOMEM);
          renameSync(src.hostPath, dst.hostPath);
          stateTracker.usedBytes += total;
          for (const entry of updates) {
            entry.parts = [...to, ...entry.parts.slice(from.length)];
            entry.stateBytes += delta;
          }
          return new Writer(type + 1, tag, 16).finish();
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
          if (entry.share.isUnavailable()) return replyError(tag, EIO);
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
          const entry = releaseFidEntry(fid);
          if (entry?.handle) await entry.handle.close().catch(() => {});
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
        processing = true;
        const reply = await processMessage(msg);
        await send(reply);
        processing = false;
      }
    }
  } finally {
    sessions.delete(session);
    for (const entry of fids.values()) {
      stateTracker.usedBytes = Math.max(0, stateTracker.usedBytes - (entry.stateBytes ?? 0));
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
export async function serveP9Exports(vsock, p9Port, shareSpecs, options = {}) {
  const sharesByTag = new Map();
  for (const spec of shareSpecs) {
    if (spec.kind === "unavailable") {
      sharesByTag.set(spec.tag, new HostShare(spec, ""));
      continue;
    }
    const abs = resolve(spec.host_path);
    const real = await fsp.realpath(abs);
    sharesByTag.set(spec.tag, new HostShare(spec, real));
  }

  const rawLimit = Number(options?.stateLimitBytes);
  const stateTracker = {
    onMissingShare: options.onMissingShare,
    limitBytes:
      Number.isFinite(rawLimit) && rawLimit > 0 ? rawLimit : DEFAULT_FS_STATE_LIMIT_BYTES,
    usedBytes: 0,
  };

  const sessions = new Set();
  let closed = false;
  const serve = (conn, fids, msize) => {
    void handleConnection(conn, sharesByTag, stateTracker, sessions, fids, msize).catch((err) => {
      if (!closed && err?.message !== "the kernel exited") {
        console.error(`[unkernel-9p] connection error: ${err?.message ?? err}`);
      }
    });
  };
  const keep = [];
  for (const saved of options.restore ?? []) {
    const { connection, msize } = saved;
    if (connection.localPort !== p9Port || !Number.isInteger(msize) || msize < 24 || msize > MAX_MSIZE ||
        connection.remotePort !== (connection.remotePort >>> 0)) {
      throw new Error("invalid saved 9P connection");
    }
    const conn = vsock.adopt(connection);
    serve(conn, await restoreFids(saved, sharesByTag, stateTracker), msize);
    keep.push(`${connection.remotePort}:${p9Port}`);
  }
  const listener = vsock.listen(p9Port);
  const loop = (async () => {
    while (!closed) {
      let conn;
      try {
        conn = await listener.accept();
      } catch {
        break;
      }
      if (!conn) break;
      serve(conn);
    }
  })();

  return {
    keep,
    snapshotBusy() {
      for (const session of sessions) {
        const reason = session.busy();
        if (reason) return reason;
      }
      return "";
    },
    save(activeRefs = null, options = {}) {
      const reason = this.snapshotBusy();
      if (reason) throw new Error(reason);
      return Array.from(sessions, (session) => session.save(activeRefs, options));
    },
    get stateBytesUsed() {
      return stateTracker.usedBytes;
    },
    get stateLimitBytes() {
      return stateTracker.limitBytes;
    },
    async close() {
      closed = true;
      listener.close();
      await loop.catch(() => {});
    },
  };
}
