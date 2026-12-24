// Resource & observability APIs matching `microsandbox` (`sdk/node-ts`):
// `Volume` / `VolumeBuilder` / `VolumeFs`, `Job` / `JobListBuilder`,
// `LogEntry` / `LogStream`, `SandboxMetrics` / `MetricsStream`, and
// `Snapshot` / `RestoreBuilder` — strictly zero `node:*` imports.

import type { BlockDevice } from "unkernel";
import type { ExecHandle, ExecOutput, ExecSink } from "./exec.js";
import type { FsEntry, FsEntryKind, FsMetadata } from "./fs.js";
import {
  InvalidConfigError,
  JobError,
  SnapshotAlreadyExistsError,
  SnapshotNotFoundError,
  UnsupportedError,
  VolumeAlreadyExistsError,
  VolumeNotFoundError,
} from "./errors.js";
import { LINUX_ERRNO, MemoryShare, ShareError } from "./p9-server.js";
import {
  MountBuilder,
  OutboundProxyBuilder,
  type BuiltNetworkPolicy,
  type HttpConnectProxyBuilder,
  type LogLevel,
  type NetworkPolicy,
  type NetworkPolicyBuilder,
  type OutboundProxy,
  type PullPolicy,
  type SandboxConfig,
  type SandboxRuntimeName,
  type SecurityProfile,
  type Socks4ProxyBuilder,
  type Socks5ProxyBuilder,
  type VolumeMount,
} from "./builders.js";
import type {
  SandboxMount,
  SandboxOptions,
  ShareBackend,
  ShareDirEntry,
  ShareFileHandle,
  ShareStat,
  SnapshotStore,
} from "./types.js";
import { Microsandbox, runtime } from "./config.js";
import {
  ensureCatalogHydrated,
  getCatalogGeneration,
  isCatalogHydrated,
  persistCatalog,
  persistCatalogDirect,
  withCatalogMutation,
} from "./catalog.js";
import { getDefaultSnapshotStore } from "./snapshot.js";

// ---------------------------------------------------------------------------
// Volume, VolumeBuilder, VolumeFs
// ---------------------------------------------------------------------------

export type VolumeKind = "dir" | "disk";

export interface VolumeInfo {
  readonly id: string;
  readonly name: string;
  readonly kind: VolumeKind;
  readonly isDefault: boolean;
  readonly quotaMib: number | null;
  readonly usedBytes: number | null;
  readonly capacityBytes: number | null;
  readonly diskFormat: string | null;
  readonly diskFstype: string | null;
  readonly labels: ReadonlyArray<readonly [string, string]>;
  readonly createdAt: Date | null;
}

export interface StoredVolume {
  readonly id: string;
  readonly name: string;
  readonly kind: VolumeKind;
  readonly quotaMib: number | null;
  readonly capacityBytes: number | null;
  readonly diskFormat: string | null;
  readonly diskFstype: string | null;
  readonly labels: Array<[string, string]>;
  readonly createdAt: Date;
  readonly share: ShareBackend;
  /** True when backed by a caller-supplied JS `ShareBackend` instance that cannot be reconstructed across reloads. */
  readonly customShare?: boolean;
}

export interface VolumeConfig {
  readonly name: string;
  readonly kind: VolumeKind;
  readonly quotaMib: number | null;
  readonly sizeMib: number | null;
  readonly labels: ReadonlyArray<readonly [string, string]>;
}

const VOLUME_STREAM_CHUNK_BYTES = 64 * 1024;

export class VolumeFsReadStream implements AsyncIterable<Uint8Array>, AsyncDisposable {
  private offset = 0;
  private closed = false;

  /** @internal */
  constructor(
    private readonly handle: ShareFileHandle,
    private readonly totalSize: number,
  ) {}

  async read(): Promise<Uint8Array | null> {
    if (this.closed || this.offset >= this.totalSize) {
      await this.close();
      return null;
    }
    const len = Math.min(VOLUME_STREAM_CHUNK_BYTES, this.totalSize - this.offset);
    const chunk = await this.handle.read(this.offset, len);
    if (chunk.byteLength === 0) {
      await this.close();
      return null;
    }
    this.offset += chunk.byteLength;
    return chunk;
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    await this.handle.close();
  }

  async *[Symbol.asyncIterator](): AsyncIterator<Uint8Array> {
    try {
      for (;;) {
        const chunk = await this.read();
        if (!chunk) return;
        yield chunk;
      }
    } finally {
      await this.close();
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

export class VolumeFsWriteSink implements AsyncDisposable {
  private offset = 0;
  private closed = false;

  /** @internal */
  constructor(private readonly handle: ShareFileHandle) {}

  async write(data: Uint8Array | string): Promise<void> {
    if (this.closed) throw new Error("VolumeFsWriteSink is closed");
    const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
    if (bytes.byteLength === 0) return;
    const written = await this.handle.write(this.offset, bytes);
    this.offset += written;
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    await this.handle.close();
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

function mapShareKind(kind: ShareStat["kind"]): FsEntryKind {
  if (kind === "dir") return "directory";
  if (kind === "file") return "file";
  if (kind === "symlink") return "symlink";
  return "other";
}

export class VolumeFs {
  constructor(private readonly share: ShareBackend) {}

  private parts(path: string): string[] {
    return path.split("/").filter(Boolean);
  }

  async read(path: string): Promise<Uint8Array> {
    const p = this.parts(path);
    const st = await this.share.stat(p);
    const fh = await this.share.open(p, {
      read: true,
      write: false,
      create: false,
      truncate: false,
      append: false,
    });
    try {
      return await fh.read(0, st.size);
    } finally {
      await fh.close();
    }
  }

  async readToString(path: string): Promise<string> {
    return new TextDecoder().decode(await this.read(path));
  }

  async readStream(path: string): Promise<VolumeFsReadStream> {
    const p = this.parts(path);
    const st = await this.share.stat(p);
    const fh = await this.share.open(p, {
      read: true,
      write: false,
      create: false,
      truncate: false,
      append: false,
    });
    return new VolumeFsReadStream(fh, st.size);
  }

  async write(path: string, data: Uint8Array | string): Promise<void> {
    const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
    const fh = await this.share.open(this.parts(path), {
      read: false,
      write: true,
      create: true,
      truncate: true,
      append: false,
    });
    try {
      if (bytes.length > 0) await fh.write(0, bytes);
    } finally {
      await fh.close();
    }
  }

  async writeStream(path: string): Promise<VolumeFsWriteSink> {
    const fh = await this.share.open(this.parts(path), {
      read: false,
      write: true,
      create: true,
      truncate: true,
      append: false,
    });
    return new VolumeFsWriteSink(fh);
  }

  async list(path: string): Promise<FsEntry[]> {
    const base = path === "/" ? "" : path.endsWith("/") ? path.slice(0, -1) : path;
    const entries = await this.share.readdir(this.parts(path));
    return entries.map((e) => ({
      path: `${base}/${e.name}`,
      kind: mapShareKind(e.stat.kind),
      size: e.stat.size,
      mode: e.stat.mode,
      modified: e.stat.mtimeMs ? new Date(e.stat.mtimeMs) : null,
    }));
  }

  async mkdir(path: string): Promise<void> {
    await this.share.mkdir(this.parts(path), 0o755);
  }

  async remove(path: string): Promise<void> {
    await this.share.unlink(this.parts(path), false);
  }

  async removeDir(path: string): Promise<void> {
    await this.share.unlink(this.parts(path), true);
  }

  async copy(from: string, to: string): Promise<void> {
    const bytes = await this.read(from);
    await this.write(to, bytes);
  }

  async rename(from: string, to: string): Promise<void> {
    await this.share.rename(this.parts(from), this.parts(to));
  }

  async stat(path: string): Promise<FsMetadata> {
    const st = await this.share.stat(this.parts(path));
    return {
      kind: mapShareKind(st.kind),
      size: st.size,
      mode: st.mode,
      readonly: Boolean(this.share.readonly),
      modified: st.mtimeMs ? new Date(st.mtimeMs) : null,
      created: null,
    };
  }

  async exists(path: string): Promise<boolean> {
    try {
      await this.share.stat(this.parts(path));
      return true;
    } catch {
      return false;
    }
  }
}

const LINUX_ENOSPC = 28;

/**
 * Quota-enforcing wrapper around a [`ShareBackend`] that caps total stored bytes
 * across files and raises `ShareError(ENOSPC)` before any write/truncate exceeds `maxBytes`.
 */
export class QuotaShare implements ShareBackend {
  private readonly fileSizes = new Map<string, number>();
  private readonly detachedSizes = new Map<symbol, number>();
  private readonly openHandles = new Set<{ key: string; detachedId: symbol | null }>();
  private totalBytes = 0;
  private lockQueue: Promise<void> = Promise.resolve();

  constructor(
    private readonly inner: ShareBackend,
    private readonly maxBytes: number,
  ) {}

  private withLock<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.lockQueue.then(fn, fn);
    this.lockQueue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  /** Create a `QuotaShare` initialized from any files already stored in `inner`. */
  static async fromShare(inner: ShareBackend, maxBytes: number): Promise<QuotaShare> {
    const share = new QuotaShare(inner, maxBytes);
    await share.indexExisting([]);
    if (share.totalBytes > maxBytes) {
      throw new ShareError(
        LINUX_ENOSPC,
        `existing share contents (${share.totalBytes} bytes) exceed volume quota (${maxBytes} bytes)`,
      );
    }
    return share;
  }

  private async indexExisting(parts: readonly string[]): Promise<void> {
    const entries = await this.inner.readdir(parts);
    for (const entry of entries) {
      const child = [...parts, entry.name];
      if (entry.stat.kind === "dir") {
        await this.indexExisting(child);
      } else if (entry.stat.kind === "file") {
        this.updateFileSize(this.key(child), entry.stat.size);
      }
    }
  }

  get readonly(): boolean | undefined {
    return this.inner.readonly;
  }

  private key(parts: readonly string[]): string {
    return parts.join("/");
  }

  private updateFileSize(key: string, nextSize: number): void {
    const prev = this.fileSizes.get(key) ?? 0;
    const clamped = Math.max(0, nextSize);
    this.totalBytes += clamped - prev;
    if (clamped === 0) {
      this.fileSizes.delete(key);
    } else {
      this.fileSizes.set(key, clamped);
    }
  }

  private updateDetachedSize(id: symbol, nextSize: number): void {
    const prev = this.detachedSizes.get(id) ?? 0;
    const clamped = Math.max(0, nextSize);
    this.totalBytes += clamped - prev;
    if (clamped === 0) {
      this.detachedSizes.delete(id);
    } else {
      this.detachedSizes.set(id, clamped);
    }
  }

  private assertGrowthAllowed(prev: number, nextSize: number): void {
    const delta = Math.max(0, nextSize - prev);
    if (delta > 0 && this.totalBytes + delta > this.maxBytes) {
      throw new ShareError(
        LINUX_ENOSPC,
        `volume quota exceeded (${this.maxBytes} bytes)`,
      );
    }
  }

  stat(parts: readonly string[]): Promise<ShareStat> {
    return this.inner.stat(parts);
  }

  readdir(parts: readonly string[]): Promise<ShareDirEntry[]> {
    return this.inner.readdir(parts);
  }

  private detachHandlesMatching(match: (key: string) => boolean): void {
    const detachedIds = new Map<string, symbol>();
    for (const ref of this.openHandles) {
      if (ref.detachedId === null && match(ref.key)) {
        let detachedId = detachedIds.get(ref.key);
        if (!detachedId) {
          detachedId = Symbol(`quota-detached:${ref.key}`);
          detachedIds.set(ref.key, detachedId);
          // Move any live size for this path into the detached inode while handles remain open.
          const liveSize = this.fileSizes.get(ref.key) ?? 0;
          if (liveSize > 0) {
            this.fileSizes.delete(ref.key);
            this.detachedSizes.set(detachedId, liveSize);
          }
        }
        ref.detachedId = detachedId;
      }
    }
  }

  private hasActiveDetachedHandle(id: symbol): boolean {
    for (const ref of this.openHandles) {
      if (ref.detachedId === id) return true;
    }
    return false;
  }

  open(
    parts: readonly string[],
    opts: {
      read: boolean;
      write: boolean;
      create: boolean;
      truncate: boolean;
      append: boolean;
      mode?: number;
    },
  ): Promise<ShareFileHandle> {
    return this.withLock(async () => {
      const handleRef: { key: string; detachedId: symbol | null } = {
        key: this.key(parts),
        detachedId: null,
      };
      const handle = await this.inner.open(parts, opts);
      if (opts.truncate) {
        this.updateFileSize(handleRef.key, 0);
      } else if (!this.fileSizes.has(handleRef.key)) {
        try {
          const st = await this.inner.stat(parts);
          if (st.kind === "file") this.updateFileSize(handleRef.key, st.size);
        } catch {
          // Newly created empty file.
        }
      }
      this.openHandles.add(handleRef);
      const self = this;
      return {
        read(offset: number, length: number): Promise<Uint8Array> {
          return handle.read(offset, length);
        },
        write(offset: number, data: Uint8Array): Promise<number> {
          return self.withLock(async () => {
            const detachedId = handleRef.detachedId;
            const prev =
              detachedId !== null
                ? (self.detachedSizes.get(detachedId) ?? 0)
                : (self.fileSizes.get(handleRef.key) ?? 0);
            const effectiveOffset = opts.append ? prev : offset;
            const nextSize = Math.max(prev, effectiveOffset + data.byteLength);
            self.assertGrowthAllowed(prev, nextSize);
            const written = await handle.write(offset, data);
            const actualNext = opts.append
              ? prev + written
              : Math.max(prev, effectiveOffset + written);
            if (detachedId !== null) {
              self.updateDetachedSize(detachedId, actualNext);
            } else {
              self.updateFileSize(handleRef.key, actualNext);
            }
            return written;
          });
        },
        close(): Promise<void> {
          return self.withLock(async () => {
            self.openHandles.delete(handleRef);
            if (handleRef.detachedId !== null && !self.hasActiveDetachedHandle(handleRef.detachedId)) {
              self.updateDetachedSize(handleRef.detachedId, 0);
            }
            await handle.close();
          });
        },
      };
    });
  }

  mkdir(parts: readonly string[], mode: number): Promise<void> {
    return this.inner.mkdir(parts, mode);
  }

  unlink(parts: readonly string[], isDir: boolean): Promise<void> {
    return this.withLock(async () => {
      await this.inner.unlink(parts, isDir);
      const k = this.key(parts);
      if (isDir) {
        const prefix = k ? `${k}/` : "";
        this.detachHandlesMatching((entryKey) => entryKey === k || (Boolean(prefix) && entryKey.startsWith(prefix)));
        for (const [entryKey, size] of Array.from(this.fileSizes.entries())) {
          if (entryKey === k || entryKey.startsWith(prefix)) {
            this.totalBytes -= size;
            this.fileSizes.delete(entryKey);
          }
        }
      } else {
        this.detachHandlesMatching((entryKey) => entryKey === k);
        this.updateFileSize(k, 0);
      }
    });
  }

  rename(oldParts: readonly string[], newParts: readonly string[]): Promise<void> {
    return this.withLock(async () => {
      await this.inner.rename(oldParts, newParts);
      const oldKey = this.key(oldParts);
      const newKey = this.key(newParts);
      if (oldKey === newKey) return;
      const oldPrefix = oldKey ? `${oldKey}/` : "";
      const newPrefix = newKey ? `${newKey}/` : "";
      // Detach any open handle referring to the overwritten destination so subsequent
      // writes on the stale handle track the detached inode independently of `newKey`.
      this.detachHandlesMatching((entryKey) => entryKey === newKey);
      for (const ref of this.openHandles) {
        if (ref.detachedId !== null) continue;
        if (ref.key === oldKey) {
          ref.key = newKey;
        } else if (oldPrefix && ref.key.startsWith(oldPrefix)) {
          ref.key = `${newPrefix}${ref.key.slice(oldPrefix.length)}`;
        }
      }
      if (this.fileSizes.has(oldKey)) {
        const size = this.fileSizes.get(oldKey)!;
        this.updateFileSize(oldKey, 0);
        this.updateFileSize(newKey, size);
        return;
      }
      const moved: Array<[string, number]> = [];
      for (const [entryKey, size] of Array.from(this.fileSizes.entries())) {
        if (oldPrefix && entryKey.startsWith(oldPrefix)) {
          moved.push([`${newPrefix}${entryKey.slice(oldPrefix.length)}`, size]);
          this.totalBytes -= size;
          this.fileSizes.delete(entryKey);
        }
      }
      if (moved.length > 0) {
        for (const [destKey, size] of moved) {
          this.updateFileSize(destKey, size);
        }
      } else if (this.fileSizes.has(newKey)) {
        // Empty source file overwrote an existing non-empty destination file.
        this.updateFileSize(newKey, 0);
      }
    });
  }

  setattr(
    parts: readonly string[],
    attrs: { mode?: number; size?: number },
  ): Promise<void> {
    return this.withLock(async () => {
      const k = this.key(parts);
      if (!this.inner.setattr) {
        if (attrs.size !== undefined) {
          throw new ShareError(LINUX_ERRNO.EOPNOTSUPP, "setattr(size) not supported");
        }
        return;
      }
      if (attrs.size !== undefined) {
        this.assertGrowthAllowed(this.fileSizes.get(k) ?? 0, attrs.size);
      }
      await this.inner.setattr(parts, attrs);
      if (attrs.size !== undefined) {
        this.updateFileSize(k, attrs.size);
      }
    });
  }

  readlink(parts: readonly string[]): Promise<string> {
    if (!this.inner.readlink) {
      throw new ShareError(LINUX_ERRNO.EOPNOTSUPP, "readlink not supported");
    }
    return this.inner.readlink(parts);
  }

  symlink(parts: readonly string[], target: string): Promise<void> {
    if (!this.inner.symlink) {
      throw new ShareError(LINUX_ERRNO.EOPNOTSUPP, "symlink not supported");
    }
    return this.inner.symlink(parts, target);
  }
}

export class VolumeBuilder {
  private _kind: VolumeKind = "dir";
  private _quotaMib: number | null = null;
  private _sizeMib: number | null = null;
  private readonly _labels: Array<[string, string]> = [];
  private _share?: ShareBackend;

  constructor(private readonly name: string) {}

  directory(): this { this._kind = "dir"; return this; }
  disk(): this { this._kind = "disk"; return this; }
  quota(mib: number): this { this._quotaMib = mib; return this; }
  size(mib: number): this { this._sizeMib = mib; return this; }
  label(key: string, value: string): this { this._labels.push([key, value]); return this; }
  /** Additive: supply a custom `ShareBackend` (e.g. `OpfsShare` or `createNativeBridgeShare`). */
  shareBackend(share: ShareBackend): this { this._share = share; return this; }

  build(): VolumeConfig {
    return {
      name: this.name,
      kind: this._kind,
      quotaMib: this._quotaMib,
      sizeMib: this._sizeMib,
      labels: [...this._labels],
    };
  }

  async create(expectedGen?: number): Promise<Volume> {
    const startGen = expectedGen ?? getCatalogGeneration();
    await ensureCatalogHydrated();
    if (startGen !== getCatalogGeneration()) {
      throw new Error("catalog store changed while operation was in flight");
    }
    if (this._kind === "disk") {
      throw new UnsupportedError(
        `disk named volume "${this.name}" is not supported on the wasm runtime`,
      );
    }
    if (this._sizeMib !== null) {
      throw new UnsupportedError(
        `disk volume size option for "${this.name}" is not supported on the wasm runtime`,
      );
    }
    if (this._quotaMib !== null && (!Number.isFinite(this._quotaMib) || this._quotaMib <= 0)) {
      throw new InvalidConfigError(`volume quota for "${this.name}" must be a positive number of MiB`);
    }
    if (runtime.volumes.has(this.name)) {
      throw new VolumeAlreadyExistsError(this.name);
    }
    const baseShare = this._share ?? new MemoryShare();
    const share =
      this._quotaMib !== null
        ? await QuotaShare.fromShare(baseShare, this._quotaMib * 1024 * 1024)
        : baseShare;
    if (startGen !== getCatalogGeneration()) {
      throw new Error("catalog store changed while operation was in flight");
    }
    if (this._share !== undefined) {
      if (runtime.volumes.has(this.name)) {
        throw new VolumeAlreadyExistsError(this.name);
      }
      const stored: StoredVolume = {
        id: `vol-${runtime.volumeSeq++}`,
        name: this.name,
        kind: this._kind,
        quotaMib: this._quotaMib,
        capacityBytes: null,
        diskFormat: null,
        diskFstype: null,
        labels: [...this._labels],
        createdAt: new Date(),
        share,
        customShare: true,
      };
      runtime.volumes.set(this.name, stored);
      return new Volume(stored);
    }

    return withCatalogMutation(async () => {
      if (runtime.volumes.has(this.name)) {
        throw new VolumeAlreadyExistsError(this.name);
      }
      const stored: StoredVolume = {
        id: `vol-${runtime.volumeSeq++}`,
        name: this.name,
        kind: this._kind,
        quotaMib: this._quotaMib,
        capacityBytes: null,
        diskFormat: null,
        diskFstype: null,
        labels: [...this._labels],
        createdAt: new Date(),
        share,
      };
      runtime.volumes.set(this.name, stored);
      try {
        await persistCatalogDirect(startGen);
      } catch (err) {
        if (getCatalogGeneration() === startGen && runtime.volumes.get(this.name) === stored) {
          runtime.volumes.delete(this.name);
        }
        throw err;
      }
      return new Volume(stored);
    }, startGen);
  }
}

/** A handle to one registered volume instance. */
export class Volume {
  constructor(private readonly stored: StoredVolume) {}

  /** Configure a volume with the given name. */
  static builder(name: string): VolumeBuilder {
    return new VolumeBuilder(name);
  }

  /** Look up a volume by name. */
  static async get(name: string): Promise<Volume> {
    await ensureCatalogHydrated();
    const found = runtime.volumes.get(name);
    if (!found) throw new VolumeNotFoundError(name);
    return new Volume(found);
  }

  /** List the volumes registered in this runtime. */
  static async list(): Promise<Volume[]> {
    await ensureCatalogHydrated();
    return Array.from(runtime.volumes.values(), (s) => new Volume(s));
  }

  /** Remove the current volume with this name. */
  static async remove(name: string): Promise<void> {
    const startGen = getCatalogGeneration();
    await withCatalogMutation(async () => {
      const existing = runtime.volumes.get(name);
      if (!existing) {
        throw new VolumeNotFoundError(name);
      }
      runtime.volumes.delete(name);
      if (!existing.customShare) {
        try {
          await persistCatalogDirect(startGen);
        } catch (err) {
          if (getCatalogGeneration() === startGen && !runtime.volumes.has(name)) {
            runtime.volumes.set(name, existing);
          }
          throw err;
        }
      }
    }, startGen);
  }

  /** @internal */
  static isShareReadonly(name: string | undefined): boolean {
    if (!name) return false;
    return Boolean(runtime.volumes.get(name)?.share.readonly);
  }

  /**
   * Pre-validate a named volume mount before mutating or stopping any existing sandbox.
   *
   * @internal
   */
  static validateMountShare(
    vol: VolumeMount,
    pendingCreated?: Map<string, { kind: VolumeKind; quotaMib: number | null }>,
  ): void {
    const name = vol.name;
    if (!name) throw new InvalidConfigError(`named volume mount at ${vol.guest} requires a name`);
    if (vol.namedKind === "disk") {
      throw new UnsupportedError(
        `disk named volume "${name}" is not supported on the wasm runtime`,
      );
    }
    if (vol.sizeMib !== undefined || vol.format !== undefined || vol.fstype !== undefined) {
      throw new UnsupportedError(
        `disk volume options (size/format/fstype) for "${name}" are not supported on the wasm runtime`,
      );
    }
    if (vol.quotaMib !== undefined && (!Number.isFinite(vol.quotaMib) || vol.quotaMib <= 0)) {
      throw new InvalidConfigError(`volume quota for "${name}" must be a positive number of MiB`);
    }
    const mode = vol.namedMode ?? "existing";
    const existing = runtime.volumes.get(name);
    const pending = pendingCreated?.get(name);
    const current = existing
      ? { kind: existing.kind, quotaMib: existing.quotaMib }
      : pending;
    if (current) {
      if (mode === "create") throw new VolumeAlreadyExistsError(name);
      if (vol.namedKind !== undefined && current.kind !== vol.namedKind) {
        throw new InvalidConfigError(
          `named volume "${name}" already exists with kind="${current.kind}", which is incompatible with requested kind="${vol.namedKind}"`,
        );
      }
      if (vol.quotaMib !== undefined && current.quotaMib !== vol.quotaMib) {
        throw new InvalidConfigError(
          `named volume "${name}" already exists with quotaMib=${current.quotaMib ?? "none"}, which is incompatible with requested quotaMib=${vol.quotaMib}`,
        );
      }
    } else {
      if (mode === "existing") throw new VolumeNotFoundError(name);
      pendingCreated?.set(name, {
        kind: vol.namedKind ?? "dir",
        quotaMib: vol.quotaMib ?? null,
      });
    }
  }

  /** @internal */
  static async ensureMountShare(vol: VolumeMount, expectedGen?: number): Promise<ShareBackend> {
    const startGen = expectedGen ?? getCatalogGeneration();
    await ensureCatalogHydrated();
    if (startGen !== getCatalogGeneration()) {
      throw new Error("catalog store changed while operation was in flight");
    }
    const name = vol.name;
    if (!name) throw new InvalidConfigError(`named volume mount at ${vol.guest} requires a name`);
    const mode = vol.namedMode ?? "existing";
    const existing = runtime.volumes.get(name);
    if (existing) {
      if (mode === "create") throw new VolumeAlreadyExistsError(name);
      if (vol.namedKind === "disk") {
        throw new UnsupportedError(
          `disk named volume "${name}" is not supported on the wasm runtime`,
        );
      }
      if (vol.sizeMib !== undefined || vol.format !== undefined || vol.fstype !== undefined) {
        throw new UnsupportedError(
          `disk volume options (size/format/fstype) for "${name}" are not supported on the wasm runtime`,
        );
      }
      if (vol.namedKind !== undefined && existing.kind !== vol.namedKind) {
        throw new InvalidConfigError(
          `named volume "${name}" already exists with kind="${existing.kind}", which is incompatible with requested kind="${vol.namedKind}"`,
        );
      }
      if (vol.quotaMib !== undefined && existing.quotaMib !== vol.quotaMib) {
        throw new InvalidConfigError(
          `named volume "${name}" already exists with quotaMib=${existing.quotaMib ?? "none"}, which is incompatible with requested quotaMib=${vol.quotaMib}`,
        );
      }
      return existing.share;
    }
    if (mode === "existing") throw new VolumeNotFoundError(name);
    const builder = Volume.builder(name);
    if (vol.namedKind === "disk") builder.disk();
    else if (vol.namedKind === "dir") builder.directory();
    if (vol.quotaMib !== undefined) builder.quota(vol.quotaMib);
    if (vol.sizeMib !== undefined) builder.size(vol.sizeMib);
    if (vol.format !== undefined || vol.fstype !== undefined) {
      throw new UnsupportedError(
        `disk volume options (format/fstype) for "${name}" are not supported on the wasm runtime`,
      );
    }
    const created = await builder.create(startGen);
    if (startGen !== getCatalogGeneration()) {
      throw new Error("catalog store changed while operation was in flight");
    }
    return created.share;
  }

  /** @internal */
  static ensureShare(name: string, mode: "existing" | "create" | "ensure-exists" = "existing"): ShareBackend {
    const existing = runtime.volumes.get(name);
    if (existing) {
      if (mode === "create") throw new VolumeAlreadyExistsError(name);
      return existing.share;
    }
    if (mode === "existing") throw new VolumeNotFoundError(name);
    const share = new MemoryShare();
    runtime.volumes.set(name, {
      id: `vol-${runtime.volumeSeq++}`,
      name,
      kind: "dir",
      quotaMib: null,
      capacityBytes: null,
      diskFormat: null,
      diskFstype: null,
      labels: [],
      createdAt: new Date(),
      share,
    });
    return share;
  }

  get id(): string { return this.stored.id; }
  get name(): string { return this.stored.name; }
  get isDefault(): boolean { return false; }
  get kind(): VolumeKind { return this.stored.kind; }
  get diskFormat(): string | null { return this.stored.diskFormat; }
  get diskFstype(): string | null { return this.stored.diskFstype; }
  get createdAt(): Date { return this.stored.createdAt; }
  get share(): ShareBackend { return this.stored.share; }

  async info(): Promise<VolumeInfo> {
    return {
      id: this.stored.id,
      name: this.stored.name,
      kind: this.stored.kind,
      isDefault: false,
      quotaMib: this.stored.quotaMib,
      usedBytes: null,
      capacityBytes: this.stored.capacityBytes,
      diskFormat: this.stored.diskFormat,
      diskFstype: this.stored.diskFstype,
      labels: [...this.stored.labels],
      createdAt: this.stored.createdAt,
    };
  }

  fs(): VolumeFs {
    return new VolumeFs(this.stored.share);
  }

  async destroy(): Promise<void> {
    const startGen = getCatalogGeneration();
    await withCatalogMutation(async () => {
      if (runtime.volumes.get(this.name) !== this.stored) return;
      runtime.volumes.delete(this.name);
      if (!this.stored.customShare) {
        try {
          await persistCatalogDirect(startGen);
        } catch (err) {
          if (getCatalogGeneration() === startGen && !runtime.volumes.has(this.name)) {
            runtime.volumes.set(this.name, this.stored);
          }
          throw err;
        }
      }
    }, startGen);
  }
}

// ---------------------------------------------------------------------------
// Logs & Metrics
// ---------------------------------------------------------------------------

export type LogSource = "stdout" | "stderr" | "output" | "system";
export type LogReadSource = LogSource | "all";

const logDecoder = new TextDecoder();

/** One structured log entry emitted by a sandbox (matching `microsandbox`). */
export class LogEntry {
  readonly timestamp: Date;
  readonly source: LogSource;
  readonly sessionId: number | null;
  readonly data: Uint8Array;
  readonly cursor: string;

  constructor(opts: {
    timestamp: Date | number;
    source: LogSource;
    sessionId?: number | null;
    data: Uint8Array | string;
    cursor: string;
  }) {
    this.timestamp = opts.timestamp instanceof Date ? opts.timestamp : new Date(opts.timestamp);
    this.source = opts.source;
    this.sessionId = opts.sessionId ?? null;
    this.data = typeof opts.data === "string" ? new TextEncoder().encode(opts.data) : new Uint8Array(opts.data);
    this.cursor = opts.cursor;
  }

  /** Decode payload bytes as UTF-8. */
  text(): string {
    return logDecoder.decode(this.data);
  }
}

export interface LogReadOptions {
  tail?: number;
  since?: Date;
  until?: Date;
  sources?: readonly LogReadSource[];
}

export interface LogStreamOptions {
  sources?: readonly LogReadSource[];
  since?: Date;
  fromCursor?: string;
  until?: Date;
  /** Follow live entries after draining history (defaults to `false`, matching desktop). */
  follow?: boolean;
}

export class LogStream implements AsyncIterable<LogEntry>, AsyncDisposable {
  private readonly queue: LogEntry[] = [];
  private waiter: ((entry: LogEntry | null) => void) | null = null;
  private closed = false;

  constructor(initial: readonly LogEntry[], private readonly unsubscribe?: () => void) {
    this.queue.push(...initial);
  }

  /** @internal */
  push(entry: LogEntry): void {
    if (this.closed) return;
    if (this.waiter) {
      const fn = this.waiter;
      this.waiter = null;
      fn(entry);
    } else {
      this.queue.push(entry);
    }
  }

  async recv(): Promise<LogEntry | null> {
    if (this.queue.length > 0) return this.queue.shift()!;
    if (this.closed) return null;
    return new Promise<LogEntry | null>((resolve) => {
      this.waiter = resolve;
    });
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.unsubscribe?.();
    if (this.waiter) {
      const fn = this.waiter;
      this.waiter = null;
      fn(null);
    }
  }

  async *[Symbol.asyncIterator](): AsyncIterator<LogEntry> {
    try {
      for (;;) {
        const entry = await this.recv();
        if (!entry) return;
        yield entry;
      }
    } finally {
      this.close();
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    this.close();
  }
}

export interface SandboxMetrics {
  readonly cpuPercent: number;
  readonly vcpuTimeNs: number;
  readonly memoryBytes: number;
  readonly memoryLimitBytes: number;
  readonly memoryAvailableBytes: number | null;
  readonly memoryHostResidentBytes: number | null;
  readonly diskReadBytes: number;
  readonly diskWriteBytes: number;
  readonly upperUsedBytes: number | null;
  readonly upperFreeBytes: number | null;
  readonly upperHostAllocatedBytes: number | null;
  readonly netRxBytes: number;
  readonly netTxBytes: number;
  readonly uptimeMs: number;
  readonly timestamp: Date;
}

export class MetricsStream implements AsyncIterable<SandboxMetrics>, AsyncDisposable {
  private closed = false;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private waiter: (() => void) | null = null;

  constructor(
    private readonly sample: () => Promise<SandboxMetrics>,
    private readonly intervalMs: number,
  ) {}

  async recv(): Promise<SandboxMetrics | null> {
    if (this.closed) return null;
    await new Promise<void>((resolve) => {
      this.waiter = resolve;
      this.timer = setTimeout(() => {
        this.timer = null;
        this.waiter = null;
        resolve();
      }, this.intervalMs);
    });
    if (this.closed) return null;
    return this.sample();
  }

  close(): void {
    this.closed = true;
    if (this.timer !== null) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    if (this.waiter !== null) {
      const resolve = this.waiter;
      this.waiter = null;
      resolve();
    }
  }

  async *[Symbol.asyncIterator](): AsyncIterator<SandboxMetrics> {
    try {
      for (;;) {
        const m = await this.recv();
        if (!m) return;
        yield m;
      }
    } finally {
      this.close();
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    this.close();
  }
}

// ---------------------------------------------------------------------------
// Detached Jobs (`execDetached` / `getJob` / `listJobs`)
// ---------------------------------------------------------------------------

export type JobState = "starting" | "running" | "exited" | "failed" | "lost";
export type JobOutputSource = "stdout" | "stderr" | "output" | "stdin_error";

export interface JobFailure {
  readonly kind: string;
  readonly message: string;
  readonly errno?: number;
  readonly errno_name?: string;
  readonly stage?: string;
}

export interface JobInfo {
  readonly id: string;
  readonly runtimeBootId: string;
  readonly command: readonly string[];
  readonly state: JobState;
  readonly tty: boolean;
  readonly stdinClosed: boolean;
  readonly pid: number | null;
  readonly createdAt: number;
  readonly startedAt: number | null;
  readonly finishedAt: number | null;
  readonly exitCode: number | null;
  readonly timedOut: boolean;
  readonly error: string | null;
  readonly failure: JobFailure | null;
}

export interface JobPage {
  readonly items: readonly JobInfo[];
  readonly nextCursor: string | null;
}

export interface JobExit {
  readonly code: number;
  readonly success: boolean;
  readonly timedOut: boolean;
}

export interface JobLogEntry {
  readonly timestamp: number;
  readonly source: JobOutputSource;
  readonly data: Uint8Array;
  readonly cursor: string;
}

export interface JobLogOptions {
  tail?: number;
  since?: number;
  until?: number;
  sources?: readonly JobOutputSource[];
  fromCursor?: string;
  follow?: boolean;
}

export type JobEvent =
  | { kind: "output"; source: JobOutputSource; data: Uint8Array; cursor: string; timestamp: number }
  | { kind: "exited"; code: number; timedOut: boolean }
  | { kind: "failed"; error: string };

export class JobLogStream implements AsyncIterable<JobLogEntry>, AsyncDisposable {
  private readonly queue: JobLogEntry[] = [];
  private waiter: ((entry: JobLogEntry | null) => void) | null = null;
  private closed = false;

  /** @internal */
  constructor(initial: readonly JobLogEntry[], private readonly unsubscribe?: () => void) {
    this.queue.push(...initial);
  }

  /** @internal */
  push(entry: JobLogEntry): void {
    if (this.closed) return;
    if (this.waiter) {
      const fn = this.waiter;
      this.waiter = null;
      fn(entry);
    } else {
      this.queue.push(entry);
    }
  }

  async recv(): Promise<JobLogEntry | null> {
    if (this.queue.length > 0) return this.queue.shift()!;
    if (this.closed) return null;
    return new Promise<JobLogEntry | null>((resolve) => {
      this.waiter = resolve;
    });
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.unsubscribe?.();
    if (this.waiter) {
      const fn = this.waiter;
      this.waiter = null;
      fn(null);
    }
  }

  async *[Symbol.asyncIterator](): AsyncIterator<JobLogEntry> {
    try {
      for (;;) {
        const entry = await this.recv();
        if (!entry) return;
        yield entry;
      }
    } finally {
      this.close();
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    this.close();
  }
}

export class JobAttachment implements AsyncIterable<JobEvent>, AsyncDisposable {
  private readonly queue: JobEvent[] = [];
  private waiter: ((ev: JobEvent | null) => void) | null = null;
  private closed = false;

  /** @internal */
  constructor(
    readonly readOnly: boolean,
    initial: readonly JobEvent[],
    private readonly getStdin: () => Promise<ExecSink | null>,
    private readonly onResize: (rows: number, cols: number) => Promise<void>,
    private readonly onSignal: (sig: number) => Promise<void>,
    private readonly onKill: () => Promise<void>,
    private readonly unsubscribe: () => void,
  ) {
    this.queue.push(...initial);
  }

  /** @internal */
  push(ev: JobEvent): void {
    if (this.closed) return;
    if (this.waiter) {
      const fn = this.waiter;
      this.waiter = null;
      fn(ev);
    } else {
      this.queue.push(ev);
    }
  }

  async recv(): Promise<JobEvent | null> {
    if (this.queue.length > 0) return this.queue.shift()!;
    if (this.closed) return null;
    return new Promise<JobEvent | null>((resolve) => {
      this.waiter = resolve;
    });
  }

  async writeStdin(data: Uint8Array | string): Promise<void> {
    if (this.readOnly) throw new JobError("read_only", "cannot write stdin on a read-only attachment");
    const sink = await this.getStdin();
    if (!sink) throw new JobError("stdin_closed", "job stdin is closed or unavailable");
    await sink.write(data);
  }

  async closeStdin(): Promise<void> {
    if (this.readOnly) throw new JobError("read_only", "cannot close stdin on a read-only attachment");
    const sink = await this.getStdin();
    if (sink) await sink.close();
  }

  async resize(rows: number, cols: number): Promise<void> {
    if (this.readOnly) throw new JobError("read_only", "cannot resize a read-only attachment");
    await this.onResize(rows, cols);
  }

  async signal(sig: number): Promise<void> {
    if (this.readOnly) throw new JobError("read_only", "cannot signal a read-only attachment");
    await this.onSignal(sig);
  }

  async kill(): Promise<void> {
    if (this.readOnly) throw new JobError("read_only", "cannot kill a read-only attachment");
    await this.onKill();
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.unsubscribe();
    if (this.waiter) {
      const fn = this.waiter;
      this.waiter = null;
      fn(null);
    }
  }

  async *[Symbol.asyncIterator](): AsyncIterator<JobEvent> {
    try {
      for (;;) {
        const ev = await this.recv();
        if (!ev) return;
        yield ev;
      }
    } finally {
      this.close();
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    this.close();
  }
}

export class JobListBuilder {
  includeAll = false;
  pageSize = 50;
  after?: string;

  all(value = true): this { this.includeAll = value; return this; }
  limit(value: number): this { this.pageSize = value; return this; }
  cursor(value: string): this { this.after = value; return this; }
}

export class JobAttachOptionsBuilder {
  observer = false;
  bytes?: number;
  after?: string;

  readOnly(value = true): this { this.observer = value; return this; }
  replayRecent(maxBytes: number): this { this.bytes = maxBytes; this.after = undefined; return this; }
  replayAfter(cursor: string): this { this.after = cursor; this.bytes = undefined; return this; }
}

export class Job {
  private _state: JobState = "starting";
  private _pid: number | null = null;
  private readonly _createdAt = Date.now();
  private _startedAt: number | null = null;
  private _finishedAt: number | null = null;
  private _exitCode: number | null = null;
  private _error: string | null = null;
  private _failure: JobFailure | null = null;
  private _stdinClosed = false;
  private _stdinSink: ExecSink | null = null;
  private _stdinTaken = false;
  private readonly _logs: JobLogEntry[] = [];
  private readonly _logStreams = new Set<{ stream: JobLogStream; filter?: (e: JobLogEntry) => boolean }>();
  private readonly _attachments = new Set<JobAttachment>();
  private readonly _done: Promise<JobExit>;

  constructor(
    readonly id: string,
    private readonly runtimeBootId: string,
    private readonly command: readonly string[],
    private readonly tty: boolean,
    private readonly handle: ExecHandle,
  ) {
    this._done = this.pump();
    this._done.catch(() => {});
  }

  private async ensureStdinSink(): Promise<ExecSink | null> {
    if (this._stdinClosed) return null;
    if (!this._stdinTaken) {
      this._stdinTaken = true;
      this._stdinSink = await this.handle.takeStdin();
    }
    return this._stdinSink;
  }

  private async pump(): Promise<JobExit> {
    let seq = 0;
    try {
      for await (const ev of this.handle) {
        if (ev.kind === "started") {
          this._pid = ev.pid;
          this._state = "running";
          this._startedAt = Date.now();
        } else if (ev.kind === "stdout" || ev.kind === "stderr") {
          const entry: JobLogEntry = {
            timestamp: Date.now(),
            source: ev.kind,
            data: ev.data,
            cursor: String(++seq),
          };
          this._logs.push(entry);
          for (const sub of this._logStreams) {
            if (!sub.filter || sub.filter(entry)) sub.stream.push(entry);
          }
          const jobEv: JobEvent = {
            kind: "output",
            source: entry.source,
            data: entry.data,
            cursor: entry.cursor,
            timestamp: entry.timestamp,
          };
          for (const att of this._attachments) att.push(jobEv);
        } else if (ev.kind === "exited") {
          this._exitCode = ev.code;
          this._state = "exited";
          this._finishedAt = Date.now();
          for (const sub of this._logStreams) sub.stream.close();
          this._logStreams.clear();
          const exitEv: JobEvent = { kind: "exited", code: ev.code, timedOut: false };
          for (const att of this._attachments) {
            att.push(exitEv);
            att.close();
          }
          this._attachments.clear();
          return { code: ev.code, success: ev.code === 0, timedOut: false };
        }
      }
      this._state = "exited";
      this._finishedAt = Date.now();
      for (const sub of this._logStreams) sub.stream.close();
      this._logStreams.clear();
      const exitEv: JobEvent = { kind: "exited", code: this._exitCode ?? -1, timedOut: false };
      for (const att of this._attachments) {
        att.push(exitEv);
        att.close();
      }
      this._attachments.clear();
      return { code: this._exitCode ?? -1, success: this._exitCode === 0, timedOut: false };
    } catch (err) {
      this._state = "failed";
      this._finishedAt = Date.now();
      this._error = err instanceof Error ? err.message : String(err);
      this._failure = { kind: "job_failed", message: this._error };
      for (const sub of this._logStreams) sub.stream.close();
      this._logStreams.clear();
      const failEv: JobEvent = { kind: "failed", error: this._error };
      for (const att of this._attachments) {
        att.push(failEv);
        att.close();
      }
      this._attachments.clear();
      throw new JobError("job_failed", this._error, this.id);
    }
  }

  async inspect(): Promise<JobInfo> {
    return {
      id: this.id,
      runtimeBootId: this.runtimeBootId,
      command: [...this.command],
      state: this._state,
      tty: this.tty,
      stdinClosed: this._stdinClosed,
      pid: this._pid,
      createdAt: this._createdAt,
      startedAt: this._startedAt,
      finishedAt: this._finishedAt,
      exitCode: this._exitCode,
      timedOut: false,
      error: this._error,
      failure: this._failure,
    };
  }

  wait(): Promise<JobExit> {
    return this._done;
  }

  async signal(signal: number): Promise<void> {
    await this.handle.signal(signal);
  }

  async kill(): Promise<void> {
    await this.handle.kill();
  }

  async eof(): Promise<void> {
    const sink = await this.ensureStdinSink();
    if (sink) await sink.close();
    this._stdinClosed = true;
  }

  private filterLogs(options: JobLogOptions): JobLogEntry[] {
    let entries = this._logs.slice();
    if (options.sources && options.sources.length > 0) {
      const allowed = new Set(options.sources);
      entries = entries.filter((e) => allowed.has(e.source));
    }
    if (options.since !== undefined) {
      entries = entries.filter((e) => e.timestamp >= options.since!);
    }
    if (options.until !== undefined) {
      entries = entries.filter((e) => e.timestamp <= options.until!);
    }
    if (options.fromCursor !== undefined) {
      const cursorNum = Number(options.fromCursor);
      entries = entries.filter((e) => Number(e.cursor) > cursorNum);
    }
    if (options.tail !== undefined && options.tail >= 0) {
      entries = entries.slice(-options.tail);
    }
    return entries;
  }

  async logs(options: JobLogOptions = {}): Promise<JobLogEntry[]> {
    return this.filterLogs(options);
  }

  async logStream(options: JobLogOptions = {}): Promise<JobLogStream> {
    const initial = this.filterLogs(options);
    const isFinished = this._state === "exited" || this._state === "failed" || this._state === "lost";
    if (!options.follow || isFinished) {
      const stream = new JobLogStream(initial);
      stream.close();
      return stream;
    }
    const allowed = options.sources && options.sources.length > 0 ? new Set(options.sources) : null;
    const sub: { stream: JobLogStream; filter?: (e: JobLogEntry) => boolean } = {
      stream: null as unknown as JobLogStream,
      filter: (e) => {
        if (allowed && !allowed.has(e.source)) return false;
        if (options.until !== undefined && e.timestamp > options.until) return false;
        return true;
      },
    };
    const stream = new JobLogStream(initial, () => {
      this._logStreams.delete(sub);
    });
    sub.stream = stream;
    this._logStreams.add(sub);
    return stream;
  }

  async followLogs(options: Omit<JobLogOptions, "follow"> = {}): Promise<JobLogStream> {
    return this.logStream({ ...options, follow: true });
  }

  async attach(): Promise<JobAttachment> {
    return this.attachWith((b) => b);
  }

  async attachWith(
    configure: (b: JobAttachOptionsBuilder) => JobAttachOptionsBuilder,
  ): Promise<JobAttachment> {
    const opts = configure(new JobAttachOptionsBuilder());
    let replay = this._logs.slice();
    if (opts.after !== undefined) {
      const afterNum = Number(opts.after);
      replay = replay.filter((e) => Number(e.cursor) > afterNum);
    } else if (opts.bytes !== undefined && opts.bytes >= 0) {
      let total = 0;
      const kept: JobLogEntry[] = [];
      for (let i = replay.length - 1; i >= 0; i--) {
        const entry = replay[i]!;
        if (total + entry.data.byteLength > opts.bytes && kept.length > 0) break;
        kept.push(entry);
        total += entry.data.byteLength;
      }
      replay = kept.reverse();
    }
    const initial: JobEvent[] = replay.map((e) => ({
      kind: "output",
      source: e.source,
      data: e.data,
      cursor: e.cursor,
      timestamp: e.timestamp,
    }));
    const isFinished = this._state === "exited" || this._state === "failed" || this._state === "lost";
    if (this._state === "exited") {
      initial.push({ kind: "exited", code: this._exitCode ?? 0, timedOut: false });
    } else if (this._state === "failed") {
      initial.push({ kind: "failed", error: this._error ?? "job failed" });
    }
    let att: JobAttachment;
    att = new JobAttachment(
      opts.observer,
      initial,
      () => this.ensureStdinSink(),
      (rows, cols) => this.handle.resize(rows, cols),
      (sig) => this.handle.signal(sig),
      () => this.handle.kill(),
      () => {
        this._attachments.delete(att);
      },
    );
    if (isFinished) {
      att.close();
    } else {
      this._attachments.add(att);
    }
    return att;
  }
}

// ---------------------------------------------------------------------------
// Snapshots (Groups), Checkpoints & RestoreBuilder (matching `sdk/node-ts`)
// ---------------------------------------------------------------------------

export type GuestFlush = "auto" | "required" | "skip";

export interface SnapshotCaptureConfig {
  readonly name?: string;
  readonly full?: boolean;
  readonly recordIntegrity?: boolean;
  readonly guestFlush?: GuestFlush;
  readonly labels: Readonly<Record<string, string>>;
}

/** Fluent builder for `Sandbox.snapshotWith()` (matching `sdk/node-ts`). */
export class SnapshotCaptureOptions {
  private _name?: string;
  private _full?: boolean;
  private _recordIntegrity?: boolean;
  private _guestFlush?: GuestFlush;
  private readonly _labels: Record<string, string> = {};

  name(name: string): this { this._name = name; return this; }
  initialCheckpoint(name: string): this { this._name = name; return this; }
  full(enabled = true): this { this._full = enabled; return this; }
  recordIntegrity(enabled = true): this { this._recordIntegrity = enabled; return this; }
  guestFlush(mode: GuestFlush): this { this._guestFlush = mode; return this; }
  label(key: string, value: string): this { this._labels[key] = value; return this; }
  labels(values: Record<string, string>): this { Object.assign(this._labels, values); return this; }

  /** @internal */
  toConfig(): SnapshotCaptureConfig {
    return {
      ...(this._name !== undefined ? { name: this._name } : {}),
      ...(this._full !== undefined ? { full: this._full } : {}),
      ...(this._recordIntegrity !== undefined ? { recordIntegrity: this._recordIntegrity } : {}),
      ...(this._guestFlush !== undefined ? { guestFlush: this._guestFlush } : {}),
      labels: { ...this._labels },
    };
  }
}

export interface HeadUpdate {
  readonly previousHead: string | null;
  readonly newHead: string;
}

export interface SnapshotGroupInfo {
  readonly name: string;
  readonly head: string | null;
  readonly checkpointCount: number;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface SnapshotRemoveResult {
  readonly name: string;
  readonly removedCheckpoints: number;
}

export interface CheckpointRemoveResult {
  readonly id: string;
  readonly group: string;
  readonly name: string;
}

export type RedactedSandboxConfig = Omit<SandboxConfig, "network" | "registry"> & {
  readonly registry?: Omit<NonNullable<SandboxConfig["registry"]>, "auth"> & {
    readonly auth?: undefined;
  };
  readonly network: Omit<SandboxConfig["network"], "secrets"> & {
    readonly secrets: readonly Omit<SandboxConfig["network"]["secrets"][number], "value">[];
  };
};

function redactUrlCredentials(raw: string): string {
  if (raw.startsWith("//")) {
    try {
      const parsed = new URL(`https:${raw}`);
      return `//${parsed.host}${parsed.pathname}`;
    } catch {
      // Fall through to query/fragment stripping below.
    }
  }
  try {
    const parsed = new URL(raw);
    if (
      parsed.protocol === "http:" ||
      parsed.protocol === "https:" ||
      parsed.protocol === "ws:" ||
      parsed.protocol === "wss:" ||
      parsed.protocol === "socks4:" ||
      parsed.protocol === "socks5:" ||
      parsed.protocol === "socks5h:"
    ) {
      if (parsed.username || parsed.password || parsed.search || parsed.hash) {
        parsed.username = "";
        parsed.password = "";
        parsed.search = "";
        parsed.hash = "";
        return parsed.toString();
      }
      return raw;
    }
  } catch {
    // Relative URL or non-URL image reference.
  }
  const qIdx = raw.indexOf("?");
  const hIdx = raw.indexOf("#");
  let cut = -1;
  if (qIdx !== -1 && hIdx !== -1) cut = Math.min(qIdx, hIdx);
  else if (qIdx !== -1) cut = qIdx;
  else if (hIdx !== -1) cut = hIdx;
  return cut !== -1 ? raw.slice(0, cut) : raw;
}

/** Produce a public copy of `config` with network secret values, registry auth, and URL credentials stripped. */
export function redactSandboxConfig(config: SandboxConfig): RedactedSandboxConfig {
  const { registry, image, imageConfig, ...visible } = config;
  const secrets = config.network.secrets.map(({ value: _value, ...entry }) => entry);
  const redactedProxy = config.network.proxy
    ? {
        ...config.network.proxy,
        address: redactUrlCredentials(config.network.proxy.address),
      }
    : undefined;
  const redactedImage = image !== undefined ? redactUrlCredentials(image) : undefined;
  const redactedImageConfig = imageConfig
    ? {
        ...imageConfig,
        ...(imageConfig.reference !== undefined
          ? { reference: redactUrlCredentials(imageConfig.reference) }
          : {}),
      }
    : undefined;
  return {
    ...visible,
    ...(redactedImage !== undefined ? { image: redactedImage } : {}),
    ...(redactedImageConfig !== undefined ? { imageConfig: redactedImageConfig } : {}),
    ...(registry ? { registry: { ...registry, auth: undefined } } : {}),
    network: {
      ...config.network,
      secrets,
      ...(redactedProxy ? { proxy: redactedProxy } : {}),
    },
  };
}

export interface SnapshotMetadata {
  readonly id: string;
  readonly group: string;
  readonly name: string;
  readonly sourceSandbox: string;
  readonly sizeBytes: number;
  readonly scope: "full" | "disk";
  readonly labels: Readonly<Record<string, string>>;
  readonly createdAt: string;
  readonly config: RedactedSandboxConfig;
}

export interface SnapshotCreateResult {
  readonly snapshot: Snapshot;
  readonly checkpoint: Checkpoint;
  readonly headUpdate: HeadUpdate;
}

export interface StoredSnapshot {
  readonly metadata: SnapshotMetadata;
  readonly store: SnapshotStore;
  readonly storeKey: string;
}

export interface StoredSnapshotGroup {
  readonly name: string;
  head: string | null;
  readonly members: string[];
  readonly createdAt: string;
  updatedAt: string;
}

interface CaptureResult {
  config: SandboxConfig;
  sourceOptions?: SandboxOptions;
  sourceSandbox: string;
  store: SnapshotStore;
  storeKey: string;
  sizeBytes: number;
}

let spawnRestoreHook: ((seed: Snapshot | Checkpoint | string) => RestoreBuilder<any>) | null = null;

/** @internal */
export function registerSnapshotRestoreHook(
  fn: (seed: Snapshot | Checkpoint | string) => RestoreBuilder<any>,
): void {
  spawnRestoreHook = fn;
}

function normalizeCaptureOptions(options: SnapshotCaptureOptions | SnapshotCaptureConfig): SnapshotCaptureConfig {
  return options instanceof SnapshotCaptureOptions ? options.toConfig() : options;
}

function captureReservationKey(gen: number, key: string): string {
  return `${gen}:${key}`;
}

function validateAndPickCheckpointName(group: string, options: SnapshotCaptureConfig, gen = getCatalogGeneration()): string {
  if (options.full === false) throw new UnsupportedError("Wasm snapshots require full capture");
  if (options.guestFlush !== undefined) throw new UnsupportedError("Wasm snapshots do not support guestFlush");
  if (options.recordIntegrity !== undefined) throw new UnsupportedError("Wasm snapshots do not support recordIntegrity");
  const autoName = isCatalogHydrated()
    ? `ckpt-${runtime.snapshotSeq++}`
    : `ckpt-reg-${Date.now().toString(36)}-${runtime.snapshotSeq++}`;
  const name = options.name ?? autoName;
  const key = `${group}/${name}`;
  if (runtime.snapshots.has(key) || runtime.capturing.has(captureReservationKey(gen, key))) {
    throw new SnapshotAlreadyExistsError(key);
  }
  return name;
}

function publishCheckpoint(
  group: string,
  name: string,
  options: SnapshotCaptureConfig,
  { config, sourceOptions, sourceSandbox, sizeBytes, store, storeKey }: CaptureResult,
): { checkpoint: Checkpoint; snapshot: Snapshot; headUpdate: HeadUpdate } {
  const now = new Date().toISOString();
  const metadata = Object.freeze({
    id: `${group}/${name}`,
    group,
    name,
    sourceSandbox,
    sizeBytes,
    scope: "full" as const,
    labels: { ...options.labels },
    createdAt: now,
    config: redactSandboxConfig(config),
  });
  const stored: StoredSnapshot = { metadata, store, storeKey };
  runtime.restoration.set(metadata, { config, options: sourceOptions });
  runtime.snapshots.set(metadata.id, stored);

  let grp = runtime.snapshotGroups.get(group);
  if (!grp) {
    grp = { name: group, head: null, members: [], createdAt: now, updatedAt: now };
    runtime.snapshotGroups.set(group, grp);
  }
  const previousHead = grp.head;
  grp.members.push(metadata.id);
  grp.head = metadata.id;
  grp.updatedAt = now;

  return {
    checkpoint: new Checkpoint(stored),
    snapshot: new Snapshot(grp),
    headUpdate: { previousHead, newHead: metadata.id },
  };
}

/** Reserve the public identity before capturing or writing any bytes. */
export async function captureSnapshot(
  group: string,
  options: SnapshotCaptureOptions | SnapshotCaptureConfig,
  capture: () => Promise<Omit<CaptureResult, "sizeBytes"> & { encoded: Uint8Array }>,
): Promise<SnapshotCreateResult> {
  const startGen = getCatalogGeneration();
  const cfg = normalizeCaptureOptions(options);
  if (cfg.full === false) throw new UnsupportedError("Wasm snapshots require full capture");
  if (cfg.guestFlush !== undefined) throw new UnsupportedError("Wasm snapshots do not support guestFlush");
  if (cfg.recordIntegrity !== undefined) throw new UnsupportedError("Wasm snapshots do not support recordIntegrity");

  let reservedKey: string | null = null;
  if (cfg.name !== undefined) {
    const key = `${group}/${cfg.name}`;
    const resKey = captureReservationKey(startGen, key);
    if (runtime.snapshots.has(key) || runtime.capturing.has(resKey)) {
      throw new SnapshotAlreadyExistsError(key);
    }
    runtime.capturing.add(resKey);
    reservedKey = resKey;
  }
  try {
    await ensureCatalogHydrated();
    if (startGen !== getCatalogGeneration()) {
      throw new Error("catalog store changed while operation was in flight");
    }
    const name = cfg.name ?? `ckpt-${runtime.snapshotSeq++}`;
    const key = `${group}/${name}`;
    const resKey = captureReservationKey(startGen, key);
    if (reservedKey === null) {
      if (runtime.snapshots.has(key) || runtime.capturing.has(resKey)) {
        throw new SnapshotAlreadyExistsError(key);
      }
      runtime.capturing.add(resKey);
      reservedKey = resKey;
    } else if (runtime.snapshots.has(key)) {
      throw new SnapshotAlreadyExistsError(key);
    }
    const result = await capture();
    const { store, storeKey, encoded } = result;
    try {
      await store.save(storeKey, encoded);
      return await withCatalogMutation(async () => {
        if (runtime.snapshots.has(key)) {
          throw new SnapshotAlreadyExistsError(key);
        }
        const existedGroup = runtime.snapshotGroups.get(group);
        const prevGroupState = existedGroup
          ? {
              head: existedGroup.head,
              updatedAt: existedGroup.updatedAt,
            }
          : null;
        const published = publishCheckpoint(group, name, cfg, { ...result, sizeBytes: encoded.length });
        try {
          await persistCatalogDirect(startGen);
          return published;
        } catch (persistErr) {
          if (getCatalogGeneration() === startGen) {
            const ckptId = published.checkpoint.id;
            runtime.snapshots.delete(ckptId);
            runtime.restoration.delete(published.checkpoint.metadata);
            if (prevGroupState === null) {
              runtime.snapshotGroups.delete(group);
            } else {
              const grp = runtime.snapshotGroups.get(group);
              if (grp) {
                const idx = grp.members.indexOf(ckptId);
                if (idx !== -1) grp.members.splice(idx, 1);
                grp.head = prevGroupState.head;
                grp.updatedAt = prevGroupState.updatedAt;
              }
            }
          }
          throw persistErr;
        }
      }, startGen);
    } catch (error) {
      try {
        await store.remove(storeKey);
      } catch (cleanup) {
        throw new AggregateError([error, cleanup], "Snapshot publication and cleanup failed");
      }
      throw error;
    }
  } finally {
    if (reservedKey !== null) runtime.capturing.delete(reservedKey);
  }
}

export function lookupCheckpoint(key: string): StoredSnapshot {
  const direct = runtime.snapshots.get(key);
  if (direct) return direct;
  const grp = runtime.snapshotGroups.get(key);
  if (grp) {
    if (!grp.head) {
      throw new SnapshotNotFoundError(key);
    }
    const headStored = runtime.snapshots.get(grp.head);
    if (!headStored) {
      throw new SnapshotNotFoundError(grp.head);
    }
    return headStored;
  }
  const all = Array.from(runtime.snapshots.values());
  const found = all.find((s) => s.metadata.name === key);
  if (!found) throw new SnapshotNotFoundError(key);
  return found;
}

/** An immutable captured checkpoint artifact (matching `sdk/node-ts` `Checkpoint`). */
export class Checkpoint {
  constructor(private readonly stored: StoredSnapshot) {}

  static defaultStore(): Promise<SnapshotStore> {
    const configured = Microsandbox.config().snapshotStore;
    return configured ? Promise.resolve(configured) : getDefaultSnapshotStore();
  }

  /** Register a full machine checkpoint already persisted by a caller. */
  static register(
    group: string,
    sourceSandbox: string,
    sizeBytes: number,
    config: SandboxConfig,
    store: SnapshotStore,
    storeKey: string,
    opts: SnapshotCaptureOptions | SnapshotCaptureConfig = new SnapshotCaptureOptions(),
  ): Checkpoint {
    const startGen = getCatalogGeneration();
    const cfg = normalizeCaptureOptions(opts);
    const name = validateAndPickCheckpointName(group, cfg);
    const published = publishCheckpoint(group, name, cfg, { config, sourceSandbox, sizeBytes, store, storeKey });
    void persistCatalog(startGen).catch(() => {});
    return published.checkpoint;
  }

  /** Serialize only public metadata, never the backing store or private restoration inputs. */
  toJSON(): SnapshotMetadata { return this.metadata; }

  static async get(nameOrId: string): Promise<Checkpoint> {
    await ensureCatalogHydrated();
    return new Checkpoint(lookupCheckpoint(nameOrId));
  }

  static async list(): Promise<Checkpoint[]> {
    await ensureCatalogHydrated();
    return Array.from(runtime.snapshots.values(), (stored) => new Checkpoint(stored));
  }

  static async remove(nameOrId: string): Promise<CheckpointRemoveResult> {
    const startGen = getCatalogGeneration();
    await ensureCatalogHydrated();
    if (startGen !== getCatalogGeneration()) {
      throw new Error("catalog store changed while operation was in flight");
    }
    const ckpt = new Checkpoint(lookupCheckpoint(nameOrId));
    const res: CheckpointRemoveResult = { id: ckpt.id, group: ckpt.group, name: ckpt.name };
    await ckpt.destroy(startGen);
    return res;
  }

  async destroy(expectedGen?: number): Promise<void> {
    const startGen = expectedGen ?? getCatalogGeneration();
    await withCatalogMutation(async () => {
      if (runtime.snapshots.get(this.id) !== this.stored) {
        throw new SnapshotNotFoundError(this.id);
      }
      const grp = runtime.snapshotGroups.get(this.group);
      const prevGrp = grp
        ? {
            head: grp.head,
            members: [...grp.members],
            updatedAt: grp.updatedAt,
          }
        : null;
      runtime.snapshots.delete(this.id);
      if (grp) {
        const idx = grp.members.indexOf(this.id);
        if (idx !== -1) grp.members.splice(idx, 1);
        if (grp.head === this.id) {
          grp.head = grp.members.length > 0 ? grp.members[grp.members.length - 1]! : null;
        }
        grp.updatedAt = new Date().toISOString();
      }
      try {
        await persistCatalogDirect(startGen);
      } catch (err) {
        if (getCatalogGeneration() === startGen) {
          runtime.snapshots.set(this.id, this.stored);
          if (grp && prevGrp) {
            grp.members.length = 0;
            grp.members.push(...prevGrp.members);
            grp.head = prevGrp.head;
            grp.updatedAt = prevGrp.updatedAt;
          }
        }
        throw err;
      }
    }, startGen);
    await this.store.remove(this.storeKey);
  }

  get id(): string { return this.stored.metadata.id; }
  get group(): string { return this.stored.metadata.group; }
  get name(): string { return this.stored.metadata.name; }
  get metadata(): SnapshotMetadata { return this.stored.metadata; }
  get store(): SnapshotStore { return this.stored.store; }
  get storeKey(): string { return this.stored.storeKey; }
}

/** A named snapshot group tracking checkpoint history and a mutable head (matching `sdk/node-ts` `Snapshot`). */
export class Snapshot {
  constructor(private readonly groupRecord: StoredSnapshotGroup) {}

  static defaultStore(): Promise<SnapshotStore> {
    return Checkpoint.defaultStore();
  }

  static async open(name: string): Promise<Snapshot> {
    const startGen = getCatalogGeneration();
    return withCatalogMutation(async () => {
      let grp = runtime.snapshotGroups.get(name);
      if (!grp) {
        const now = new Date().toISOString();
        grp = { name, head: null, members: [], createdAt: now, updatedAt: now };
        runtime.snapshotGroups.set(name, grp);
        try {
          await persistCatalogDirect(startGen);
        } catch (err) {
          if (getCatalogGeneration() === startGen && runtime.snapshotGroups.get(name) === grp) {
            runtime.snapshotGroups.delete(name);
          }
          throw err;
        }
      }
      return new Snapshot(grp);
    }, startGen);
  }

  static async get(name: string): Promise<Snapshot> {
    await ensureCatalogHydrated();
    const grp = runtime.snapshotGroups.get(name);
    if (!grp) throw new SnapshotNotFoundError(name);
    return new Snapshot(grp);
  }

  static async list(): Promise<Snapshot[]> {
    await ensureCatalogHydrated();
    return Array.from(runtime.snapshotGroups.values(), (g) => new Snapshot(g));
  }

  get name(): string { return this.groupRecord.name; }

  private requireActiveGroup(): StoredSnapshotGroup {
    if (runtime.snapshotGroups.get(this.groupRecord.name) !== this.groupRecord) {
      throw new SnapshotNotFoundError(this.groupRecord.name);
    }
    return this.groupRecord;
  }

  async inspect(): Promise<SnapshotGroupInfo> {
    const grp = this.requireActiveGroup();
    return {
      name: grp.name,
      head: grp.head,
      checkpointCount: grp.members.length,
      createdAt: grp.createdAt,
      updatedAt: grp.updatedAt,
    };
  }

  async head(): Promise<Checkpoint | null> {
    const grp = this.requireActiveGroup();
    if (!grp.head) return null;
    const stored = runtime.snapshots.get(grp.head);
    return stored ? new Checkpoint(stored) : null;
  }

  async checkpoints(): Promise<Checkpoint[]> {
    const grp = this.requireActiveGroup();
    const out: Checkpoint[] = [];
    for (const id of grp.members) {
      const stored = runtime.snapshots.get(id);
      if (stored) out.push(new Checkpoint(stored));
    }
    return out;
  }

  async getCheckpoint(member: string): Promise<Checkpoint> {
    const grp = this.requireActiveGroup();
    const id = member.includes("/") ? member : `${grp.name}/${member}`;
    const stored = runtime.snapshots.get(id);
    if (!stored || stored.metadata.group !== grp.name) {
      throw new SnapshotNotFoundError(id);
    }
    return new Checkpoint(stored);
  }

  async setHead(member: string): Promise<HeadUpdate> {
    const startGen = getCatalogGeneration();
    return withCatalogMutation(async () => {
      const grp = this.requireActiveGroup();
      const ckpt = await this.getCheckpoint(member);
      const previousHead = grp.head;
      const previousUpdatedAt = grp.updatedAt;
      grp.head = ckpt.id;
      grp.updatedAt = new Date().toISOString();
      try {
        await persistCatalogDirect(startGen);
      } catch (err) {
        if (getCatalogGeneration() === startGen) {
          grp.head = previousHead;
          grp.updatedAt = previousUpdatedAt;
        }
        throw err;
      }
      return { previousHead, newHead: ckpt.id };
    }, startGen);
  }

  async clearHead(): Promise<void> {
    const startGen = getCatalogGeneration();
    await withCatalogMutation(async () => {
      const grp = this.requireActiveGroup();
      const previousHead = grp.head;
      const previousUpdatedAt = grp.updatedAt;
      grp.head = null;
      grp.updatedAt = new Date().toISOString();
      try {
        await persistCatalogDirect(startGen);
      } catch (err) {
        if (getCatalogGeneration() === startGen) {
          grp.head = previousHead;
          grp.updatedAt = previousUpdatedAt;
        }
        throw err;
      }
    }, startGen);
  }

  async remove(): Promise<SnapshotRemoveResult> {
    const startGen = getCatalogGeneration();
    const removedBlobs: Array<{ store: SnapshotStore; storeKey: string }> = [];
    const result = await withCatalogMutation(async () => {
      const grp = this.requireActiveGroup();
      const prevMembers = [...grp.members];
      const prevHead = grp.head;
      const prevUpdatedAt = grp.updatedAt;
      const removedSnaps: Array<[string, StoredSnapshot]> = [];
      for (const id of prevMembers) {
        const stored = runtime.snapshots.get(id);
        if (stored && stored.metadata.group === grp.name) {
          removedSnaps.push([id, stored]);
          runtime.snapshots.delete(id);
        }
      }
      grp.members.length = 0;
      grp.head = null;
      runtime.snapshotGroups.delete(grp.name);
      try {
        await persistCatalogDirect(startGen);
      } catch (err) {
        if (getCatalogGeneration() === startGen) {
          for (const [id, stored] of removedSnaps) {
            runtime.snapshots.set(id, stored);
          }
          grp.members.length = 0;
          grp.members.push(...prevMembers);
          grp.head = prevHead;
          grp.updatedAt = prevUpdatedAt;
          runtime.snapshotGroups.set(grp.name, grp);
        }
        throw err;
      }
      for (const [, stored] of removedSnaps) {
        removedBlobs.push({ store: stored.store, storeKey: stored.storeKey });
      }
      return { name: grp.name, removedCheckpoints: removedSnaps.length };
    }, startGen);

    for (const blob of removedBlobs) {
      await blob.store.remove(blob.storeKey);
    }
    return result;
  }

  async spawnSandbox<TSandbox = unknown>(): Promise<TSandbox> {
    return this.spawnSandboxWith((b) => b);
  }

  async spawnSandboxWith<TSandbox = unknown>(
    configure: (b: RestoreBuilder<TSandbox>) => RestoreBuilder<TSandbox>,
  ): Promise<TSandbox> {
    if (!spawnRestoreHook) {
      throw new InvalidConfigError("Sandbox restore hook is not initialized");
    }
    const builder = spawnRestoreHook(this) as RestoreBuilder<TSandbox>;
    return configure(builder).restore();
  }
}

export interface RestoreOverrides {
  name?: string;
  hostname?: string;
  workdir?: string;
  shell?: string;
  user?: string;
  entrypoint?: string[];
  cmd?: string[];
  env: Record<string, string>;
  labels: Record<string, string>;
  cpus?: number;
  memoryMib?: number;
  maxCpus?: number;
  maxMemoryMib?: number;
  runtime?: SandboxRuntimeName;
  disableNetwork?: boolean;
  networkPolicy?: NetworkPolicy | NetworkPolicyBuilder | BuiltNetworkPolicy;
  maxTcpConnections?: number;
  maxUdpConnections?: number;
  dnsRebindProtection?: boolean;
  proxy?: OutboundProxy;
  security?: SecurityProfile;
  logLevel?: LogLevel;
  pullPolicy?: PullPolicy;
  maxDurationSeconds?: number;
  idleTimeoutSeconds?: number;
  diskOnly?: boolean;
  volumes: VolumeMount[];
  mounts: SandboxMount[];
  /** Additive browser/mobile overrides for cold restore from a persistent SnapshotStore. */
  snapshotStore?: SnapshotStore;
  image?: string | URL;
  rootDisk?: BlockDevice;
  runtimeShare?: ShareBackend;
  worker?: boolean;
  /** @internal Host-supplied runtime options (native netFactory, hostShareResolver, kernel/agentd URLs). */
  runtimeOptions?: Partial<SandboxOptions>;
}

/** Destination network overrides scoped under `RestoreBuilder.network(...)` (matching `sdk/node-ts`). */
export class RestoreNetworkBuilder {
  constructor(private readonly overrides: RestoreOverrides) {}

  policy(policy: NetworkPolicy | NetworkPolicyBuilder | BuiltNetworkPolicy): this {
    this.overrides.networkPolicy = policy;
    return this;
  }

  maxTcpConnections(count: number): this {
    this.overrides.maxTcpConnections = count;
    return this;
  }

  maxUdpConnections(count: number): this {
    this.overrides.maxUdpConnections = count;
    return this;
  }

  dnsRebindProtection(enabled: boolean): this {
    this.overrides.dnsRebindProtection = enabled;
    return this;
  }
}

export class RestoreBuilder<TSandbox = unknown> {
  private readonly overrides: RestoreOverrides = { env: {}, labels: {}, volumes: [], mounts: [] };

  constructor(
    private readonly seed: Snapshot | Checkpoint | string,
    private readonly executeRestore: (
      seed: Snapshot | Checkpoint | string,
      overrides: RestoreOverrides,
    ) => Promise<TSandbox>,
  ) {}

  name(name: string): this { this.overrides.name = name; return this; }
  hostname(name: string): this { this.overrides.hostname = name; return this; }
  workdir(path: string): this { this.overrides.workdir = path; return this; }
  shell(shell: string): this { this.overrides.shell = shell; return this; }
  user(user: string): this { this.overrides.user = user; return this; }
  entrypoint(argv: readonly string[]): this { this.overrides.entrypoint = [...argv]; return this; }
  cmd(argv: readonly string[]): this { this.overrides.cmd = [...argv]; return this; }
  env(key: string, value: string): this { this.overrides.env[key] = value; return this; }
  envs(values: Record<string, string>): this { Object.assign(this.overrides.env, values); return this; }
  label(key: string, value: string): this { this.overrides.labels[key] = value; return this; }
  labels(values: Record<string, string>): this { Object.assign(this.overrides.labels, values); return this; }
  cpus(count: number): this { this.overrides.cpus = count; return this; }
  memory(mib: number): this { this.overrides.memoryMib = mib; return this; }
  maxCpus(count: number): this { this.overrides.maxCpus = count; return this; }
  maxMemory(mib: number): this { this.overrides.maxMemoryMib = mib; return this; }
  runtime(runtime: "wasm" | "auto" | "vm"): this {
    if (runtime === "vm") {
      throw new UnsupportedError('runtime("vm") is unavailable in @microsandbox/wasm');
    }
    this.overrides.runtime = runtime;
    return this;
  }
  disableNetwork(): this { this.overrides.disableNetwork = true; return this; }
  network(configure: (n: RestoreNetworkBuilder) => RestoreNetworkBuilder): this {
    configure(new RestoreNetworkBuilder(this.overrides));
    return this;
  }
  networkPolicy(policy: NetworkPolicy | NetworkPolicyBuilder | BuiltNetworkPolicy): this {
    this.overrides.networkPolicy = policy;
    return this;
  }
  maxConnections(count: number): this { return this.maxTcpConnections(count); }
  maxTcpConnections(count: number): this { this.overrides.maxTcpConnections = count; return this; }
  maxUdpConnections(count: number): this { this.overrides.maxUdpConnections = count; return this; }
  proxy(
    configure: (b: OutboundProxyBuilder) => HttpConnectProxyBuilder | Socks4ProxyBuilder | Socks5ProxyBuilder,
  ): this {
    this.overrides.proxy = configure(new OutboundProxyBuilder()).build();
    return this;
  }
  security(profile: SecurityProfile): this { this.overrides.security = profile; return this; }
  logLevel(level: LogLevel): this { this.overrides.logLevel = level; return this; }
  pullPolicy(policy: PullPolicy): this { this.overrides.pullPolicy = policy; return this; }
  maxDurationSeconds(secs: number): this { this.overrides.maxDurationSeconds = secs; return this; }
  idleTimeoutSeconds(secs: number): this { this.overrides.idleTimeoutSeconds = secs; return this; }
  diskOnly(): this { this.overrides.diskOnly = true; return this; }
  volume(guest: string, configure: (b: MountBuilder) => MountBuilder): this {
    const builder = configure(new MountBuilder(guest));
    const runtimeMount = builder.getRuntimeMount(`sh${this.overrides.mounts.length}`);
    if (runtimeMount) {
      this.overrides.mounts.push(runtimeMount);
    } else {
      this.overrides.volumes.push(builder.build());
    }
    return this;
  }
  /** Additive browser/mobile helper: select which `SnapshotStore` to load cold snapshots from. */
  snapshotStore(store: SnapshotStore): this { this.overrides.snapshotStore = store; return this; }
  /** Additive browser/mobile helper: supply rootfs image source when cold-restoring after a page reload. */
  image(ref: string | URL): this { this.overrides.image = ref; return this; }
  /** Additive browser/mobile helper: supply a pre-opened block device when cold-restoring. */
  rootDisk(disk: BlockDevice): this { this.overrides.rootDisk = disk; return this; }
  /** Additive browser/mobile helper: attach a custom `/.msb` runtime share when cold-restoring. */
  runtimeShare(share: ShareBackend): this { this.overrides.runtimeShare = share; return this; }
  /** Additive browser/mobile helper: toggle worker execution mode when cold-restoring. */
  worker(enabled: boolean): this { this.overrides.worker = enabled; return this; }
  /** @internal Attach host-supplied runtime options for cold WebView restores. */
  runtimeOptions(opts: Partial<SandboxOptions>): this { this.overrides.runtimeOptions = opts; return this; }

  restore(): Promise<TSandbox> {
    return this.executeRestore(this.seed, {
      ...this.overrides,
      env: { ...this.overrides.env },
      labels: { ...this.overrides.labels },
      volumes: [...this.overrides.volumes],
      mounts: [...this.overrides.mounts],
    });
  }
}

export type { ExecOutput };
