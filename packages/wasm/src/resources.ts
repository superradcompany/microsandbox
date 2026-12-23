// Resource & observability APIs matching `microsandbox` (`sdk/node-ts`):
// `Volume` / `VolumeBuilder` / `VolumeFs`, `Job` / `JobListBuilder`,
// `LogEntry` / `LogStream`, `SandboxMetrics` / `MetricsStream`, and
// `Snapshot` / `RestoreBuilder` — strictly zero `node:*` imports.

import type { ExecHandle, ExecOutput } from "./exec.js";
import {
  JobError,
  SnapshotAlreadyExistsError,
  SnapshotNotFoundError,
  UnsupportedError,
  VolumeAlreadyExistsError,
  VolumeNotFoundError,
} from "./errors.js";
import { MemoryShare } from "./p9-server.js";
import {
  OutboundProxyBuilder,
  type HttpConnectProxyBuilder,
  type NetworkPolicy,
  type NetworkPolicyBuilder,
  type OutboundProxy,
  type SandboxConfig,
  type SandboxRuntimeName,
  type SecurityProfile,
  type Socks4ProxyBuilder,
  type Socks5ProxyBuilder,
} from "./builders.js";
import type { ShareBackend, SnapshotStore } from "./types.js";
import { Microsandbox } from "./config.js";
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

interface StoredVolume {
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
}

const volumeRegistry = new Map<string, StoredVolume>();
let volumeSeq = 1;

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

  async list(path = "/"): Promise<Array<{ path: string; kind: string; size: number; mode: number }>> {
    const base = path.endsWith("/") ? path.slice(0, -1) : path;
    const entries = await this.share.readdir(this.parts(path));
    return entries.map((e) => ({
      path: `${base}/${e.name}`,
      kind: e.stat.kind === "dir" ? "directory" : e.stat.kind,
      size: e.stat.size,
      mode: e.stat.mode,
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

  async exists(path: string): Promise<boolean> {
    try {
      await this.share.stat(this.parts(path));
      return true;
    } catch {
      return false;
    }
  }
}

export class VolumeBuilder {
  private _kind: VolumeKind = "dir";
  private _quotaMib: number | null = null;
  private _sizeMib: number | null = null;
  private _format: string | null = null;
  private _fstype: string | null = null;
  private readonly _labels: Array<[string, string]> = [];
  private _share?: ShareBackend;

  constructor(private readonly name: string) {}

  kind(kind: VolumeKind): this { this._kind = kind; return this; }
  quota(mib: number): this { this._quotaMib = mib; return this; }
  size(mib: number): this { this._sizeMib = mib; return this; }
  format(format: string): this { this._format = format; return this; }
  fstype(fstype: string): this { this._fstype = fstype; return this; }
  label(key: string, value: string): this { this._labels.push([key, value]); return this; }
  labels(labels: Record<string, string>): this {
    for (const [k, v] of Object.entries(labels)) this._labels.push([k, v]);
    return this;
  }
  /** Additive: supply a custom `ShareBackend` (e.g. `OpfsShare` or `createNativeBridgeShare`). */
  shareBackend(share: ShareBackend): this { this._share = share; return this; }

  async create(): Promise<Volume> {
    if (volumeRegistry.has(this.name)) {
      throw new VolumeAlreadyExistsError(this.name);
    }
    const stored: StoredVolume = {
      id: `vol-${volumeSeq++}`,
      name: this.name,
      kind: this._kind,
      quotaMib: this._quotaMib,
      capacityBytes: this._sizeMib !== null ? this._sizeMib * 1024 * 1024 : null,
      diskFormat: this._format,
      diskFstype: this._fstype,
      labels: [...this._labels],
      createdAt: new Date(),
      share: this._share ?? new MemoryShare(),
    };
    volumeRegistry.set(this.name, stored);
    return new Volume(stored);
  }
}

export class Volume {
  constructor(private readonly stored: StoredVolume) {}

  static builder(name: string): VolumeBuilder {
    return new VolumeBuilder(name);
  }

  static async get(name: string): Promise<Volume> {
    const found = volumeRegistry.get(name);
    if (!found) throw new VolumeNotFoundError(name);
    return new Volume(found);
  }

  static async list(): Promise<Volume[]> {
    return Array.from(volumeRegistry.values(), (s) => new Volume(s));
  }

  static async remove(name: string): Promise<void> {
    if (!volumeRegistry.delete(name)) {
      throw new VolumeNotFoundError(name);
    }
  }

  /** @internal */
  static ensureShare(name: string, mode: "existing" | "create" | "ensure-exists" = "ensure-exists"): ShareBackend {
    const existing = volumeRegistry.get(name);
    if (existing) {
      if (mode === "create") throw new VolumeAlreadyExistsError(name);
      return existing.share;
    }
    if (mode === "existing") throw new VolumeNotFoundError(name);
    const share = new MemoryShare();
    volumeRegistry.set(name, {
      id: `vol-${volumeSeq++}`,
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
    volumeRegistry.delete(this.stored.name);
  }
}

// ---------------------------------------------------------------------------
// Logs & Metrics
// ---------------------------------------------------------------------------

export type LogSource = "console" | "stdout" | "stderr" | "system";

export interface LogEntry {
  readonly timestamp: number;
  readonly source: LogSource;
  readonly line: string;
}

export interface LogReadOptions {
  tail?: number;
  since?: number;
  sources?: readonly LogSource[];
}

export interface LogStreamOptions extends LogReadOptions {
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
  readonly diskReadBytes: number;
  readonly diskWriteBytes: number;
  readonly netRxBytes: number;
  readonly netTxBytes: number;
  readonly uptimeMs: number;
  readonly timestampMs: number;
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
  private _stdinClosed = false;
  private readonly _logs: JobLogEntry[] = [];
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

  private async pump(): Promise<JobExit> {
    let seq = 0;
    try {
      for await (const ev of this.handle) {
        if (ev.kind === "started") {
          this._pid = ev.pid;
          this._state = "running";
          this._startedAt = Date.now();
        } else if (ev.kind === "stdout" || ev.kind === "stderr") {
          this._logs.push({
            timestamp: Date.now(),
            source: ev.kind,
            data: ev.data,
            cursor: String(++seq),
          });
        } else if (ev.kind === "exited") {
          this._exitCode = ev.code;
          this._state = "exited";
          this._finishedAt = Date.now();
          return { code: ev.code, success: ev.code === 0, timedOut: false };
        }
      }
      this._state = "exited";
      this._finishedAt = Date.now();
      return { code: this._exitCode ?? -1, success: this._exitCode === 0, timedOut: false };
    } catch (err) {
      this._state = "failed";
      this._finishedAt = Date.now();
      this._error = err instanceof Error ? err.message : String(err);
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
    const sink = await this.handle.takeStdin();
    if (sink) await sink.close();
    this._stdinClosed = true;
  }

  async logs(options: JobLogOptions = {}): Promise<JobLogEntry[]> {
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
}

// ---------------------------------------------------------------------------
// Snapshots & RestoreBuilder
// ---------------------------------------------------------------------------

export interface SnapshotCaptureOptions {
  name?: string;
  full?: boolean;
  recordIntegrity?: boolean;
  guestFlush?: "auto" | "required" | "skip";
  labels?: Record<string, string>;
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
  readonly config: SandboxConfig;
}

export interface SnapshotCreateResult {
  readonly group: string;
  readonly name: string;
  readonly sizeBytes: number;
  readonly snapshot: Snapshot;
}

interface StoredSnapshot {
  readonly metadata: SnapshotMetadata;
  readonly store: SnapshotStore;
  readonly storeKey: string;
}

const snapshotRegistry = new Map<string, StoredSnapshot>();
let snapshotSeq = 1;

export class Snapshot {
  constructor(private readonly stored: StoredSnapshot) {}

  static defaultStore(): Promise<SnapshotStore> {
    const configured = Microsandbox.config().snapshotStore;
    return configured ? Promise.resolve(configured) : getDefaultSnapshotStore();
  }

  static register(
    group: string,
    sourceSandbox: string,
    sizeBytes: number,
    config: SandboxConfig,
    store: SnapshotStore,
    storeKey: string,
    opts: SnapshotCaptureOptions = {},
  ): Snapshot {
    const name = opts.name ?? `ckpt-${snapshotSeq++}`;
    const fullKey = `${group}/${name}`;
    if (snapshotRegistry.has(fullKey)) {
      throw new SnapshotAlreadyExistsError(fullKey);
    }
    const snap = new Snapshot({
      metadata: {
        id: fullKey,
        group,
        name,
        sourceSandbox,
        sizeBytes,
        scope: opts.full === false ? "disk" : "full",
        labels: { ...(opts.labels ?? {}) },
        createdAt: new Date().toISOString(),
        config,
      },
      store,
      storeKey,
    });
    snapshotRegistry.set(fullKey, snap.stored);
    snapshotRegistry.set(group, snap.stored);
    return snap;
  }

  static async get(nameOrGroup: string): Promise<Snapshot> {
    let found = snapshotRegistry.get(nameOrGroup);
    if (!found) {
      for (const s of snapshotRegistry.values()) {
        if (s.metadata.name === nameOrGroup) {
          found = s;
          break;
        }
      }
    }
    if (!found) throw new SnapshotNotFoundError(nameOrGroup);
    return new Snapshot(found);
  }

  static async list(): Promise<Snapshot[]> {
    const seen = new Set<string>();
    const out: Snapshot[] = [];
    for (const s of snapshotRegistry.values()) {
      if (!seen.has(s.metadata.id)) {
        seen.add(s.metadata.id);
        out.push(new Snapshot(s));
      }
    }
    return out;
  }

  static async remove(nameOrGroup: string): Promise<void> {
    let found = snapshotRegistry.get(nameOrGroup);
    if (!found) {
      for (const s of snapshotRegistry.values()) {
        if (s.metadata.name === nameOrGroup) {
          found = s;
          break;
        }
      }
    }
    if (!found) throw new SnapshotNotFoundError(nameOrGroup);
    await found.store.remove(found.storeKey);
    for (const [k, v] of snapshotRegistry) {
      if (v.metadata.id === found.metadata.id) snapshotRegistry.delete(k);
    }
  }

  async destroy(): Promise<void> {
    return Snapshot.remove(this.id);
  }

  get id(): string { return this.stored.metadata.id; }
  get group(): string { return this.stored.metadata.group; }
  get name(): string { return this.stored.metadata.name; }
  get metadata(): SnapshotMetadata { return this.stored.metadata; }
  get store(): SnapshotStore { return this.stored.store; }
  get storeKey(): string { return this.stored.storeKey; }
}

export interface RestoreOverrides {
  name?: string;
  hostname?: string;
  workdir?: string;
  shell?: string;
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
  networkPolicy?: NetworkPolicy | NetworkPolicyBuilder;
  proxy?: OutboundProxy;
  security?: SecurityProfile;
  maxDurationSeconds?: number;
  idleTimeoutSeconds?: number;
  diskOnly?: boolean;
}

export class RestoreBuilder<TSandbox = unknown> {
  private readonly overrides: RestoreOverrides = { env: {}, labels: {} };

  constructor(
    private readonly snapshot: Snapshot,
    private readonly executeRestore: (snap: Snapshot, overrides: RestoreOverrides) => Promise<TSandbox>,
  ) {}

  name(name: string): this { this.overrides.name = name; return this; }
  hostname(name: string): this { this.overrides.hostname = name; return this; }
  workdir(path: string): this { this.overrides.workdir = path; return this; }
  shell(shell: string): this { this.overrides.shell = shell; return this; }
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
  networkPolicy(policy: NetworkPolicy | NetworkPolicyBuilder): this { this.overrides.networkPolicy = policy; return this; }
  proxy(
    configure: (b: OutboundProxyBuilder) => HttpConnectProxyBuilder | Socks4ProxyBuilder | Socks5ProxyBuilder,
  ): this {
    this.overrides.proxy = configure(new OutboundProxyBuilder()).build();
    return this;
  }
  security(profile: SecurityProfile): this { this.overrides.security = profile; return this; }
  maxDurationSeconds(secs: number): this { this.overrides.maxDurationSeconds = secs; return this; }
  idleTimeoutSeconds(secs: number): this { this.overrides.idleTimeoutSeconds = secs; return this; }
  diskOnly(): this { this.overrides.diskOnly = true; return this; }

  restore(): Promise<TSandbox> {
    return this.executeRestore(this.snapshot, { ...this.overrides });
  }
}

export type { ExecOutput };
