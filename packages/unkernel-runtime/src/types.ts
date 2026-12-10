import type {
  BlockDevice,
  CreateKernelOptions,
  KernelHandle,
  KernelSnapshot,
  NetBackend,
  NetSpec,
  Vsock,
} from "unkernel";

/** Entry type reported by a [`ShareBackend`] to the 9P2000.L server. */
export type ShareEntryKind = "file" | "dir" | "symlink";

/** POSIX-style metadata returned by [`ShareBackend.stat`]. */
export interface ShareStat {
  kind: ShareEntryKind;
  mode: number;
  size: number;
  mtimeMs: number;
  ino?: bigint;
  uid?: number;
  gid?: number;
}

/** One entry returned by [`ShareBackend.readdir`]. */
export interface ShareDirEntry {
  name: string;
  stat: ShareStat;
}

/** Open file handle returned by [`ShareBackend.open`]. */
export interface ShareFileHandle {
  read(offset: number, length: number): Promise<Uint8Array>;
  write(offset: number, data: Uint8Array): Promise<number>;
  sync?(): Promise<void>;
  close(): Promise<void>;
}

/**
 * Runtime-agnostic host filesystem backend exported over 9P2000.L on AF_VSOCK.
 *
 * Implementations exist for every target environment:
 * - `MemoryShare` / `SingleFileShare` (universal: browsers, iOS WKWebView, Android, Node)
 * - `OpfsShare` (browser & mobile WebView persistent OPFS storage)
 * - `createNativeBridgeShare` (iOS `WKScriptMessageHandler` / Android bridge)
 * - `NodeFsShare` (`@microsandbox/unkernel-runtime/node`)
 */
export interface ShareBackend {
  readonly readonly?: boolean;
  stat(parts: readonly string[]): Promise<ShareStat>;
  readdir(parts: readonly string[]): Promise<ShareDirEntry[]>;
  open(parts: readonly string[], opts: { read: boolean; write: boolean; create: boolean; truncate: boolean; append: boolean; mode?: number }): Promise<ShareFileHandle>;
  mkdir(parts: readonly string[], mode: number): Promise<void>;
  unlink(parts: readonly string[], isDir: boolean): Promise<void>;
  rename(oldParts: readonly string[], newParts: readonly string[]): Promise<void>;
  setattr?(parts: readonly string[], attrs: { mode?: number; size?: number }): Promise<void>;
  readlink?(parts: readonly string[]): Promise<string>;
  symlink?(parts: readonly string[], target: string): Promise<void>;
}

/** Named host share mounted into the guest at `guestPath`. */
export interface SandboxMount {
  /** Share tag (`aname` in 9P `Tattach`). */
  tag: string;
  /** Absolute path inside the guest (e.g. `"/workspace"` or `"/etc/app.toml"`). */
  guestPath: string;
  /** Backend serving files for this share. */
  share: ShareBackend;
  /** Mount as a single file (bind-mounted from staged share) instead of a directory. */
  singleFile?: { filename: string };
  readonly?: boolean;
  noexec?: boolean;
  nosuid?: boolean;
  nodev?: boolean;
}

/** Persistence store for mobile/browser VM suspend & resume snapshots. */
export interface SnapshotStore {
  save(id: string, encoded: Uint8Array): Promise<void>;
  load(id: string): Promise<Uint8Array | null>;
  remove(id: string): Promise<void>;
}

/** Typed options for booting or resuming an [`UnkernelSandbox`]. */
export interface UnkernelSandboxOptions {
  /** Static `aarch64-unknown-linux-musl` `agentd` binary bytes. */
  agentdBytes: Uint8Array;
  /** Primary rootfs disk (e.g., Alpine/Debian EROFS `BlockDevice`, URL, or file). */
  rootDisk: BlockDevice;
  /** Optional writable ext4 upper disk; omits to use RAM-backed `tmpfs` upper. */
  upperDisk?: BlockDevice;
  /** Size cap in MiB for the RAM-backed `tmpfs` upper when `upperDisk` is omitted. */
  upperTmpfsSizeMiB?: number;
  /** Guest memory in MiB (recommended 128-512 on mobile to stay under iOS Jetsam limits). */
  memoryMiB?: number;
  /** Maximum hotpluggable guest memory ceiling in MiB (`>= memoryMiB`; values >= 4096 auto-select `memory64`). */
  maxMemoryMiB?: number;
  /** Guest vCPU count brought online at boot (`1..=16`; default `1`). */
  cpus?: number;
  /** Maximum hotpluggable guest vCPUs reserved at boot (`cpus..=16`; default `cpus`). */
  maxCpus?: number;
  /** Force the 64-bit `memory64` kernel bundle (automatically enabled when `memoryMiB >= 4096`). */
  memory64?: boolean;
  /** Run kernel inside a Web Worker / worker_thread (recommended in browsers). */
  worker?: boolean;
  /** Guest hostname (default `"microsandbox"`). */
  hostname?: string;
  /** Optional protected runtime share exported as `/.msb` (defaults to an in-memory share). */
  runtimeShare?: ShareBackend;
  /** Additional host directory or single-file mounts served over 9P2000.L. */
  mounts?: SandboxMount[];
  /** Optional network backend (`wispBackend`, `policyBackend`, `directBackend`, or `createNativeBridgeNet`). */
  net?: NetBackend | NetSpec;
  /** Optional custom `unkernel.wasm` module/URL/bytes. */
  kernel?: CreateKernelOptions["kernel"];
  /** Disable guest ASLR for faster `kwemu` JIT reuse (default `true`). */
  disableAslr?: boolean;
  /** Optional kernel console output sink. */
  onConsole?: (chunk: Uint8Array) => void;
  /** Override `createKernel` (e.g., pass `unkernel/web` or `unkernel/node` explicitly). */
  createKernelImpl?: (opts: CreateKernelOptions) => Promise<KernelHandle>;
  /** Restore from a previously saved `KernelSnapshot` instead of cold-booting. */
  restore?: KernelSnapshot;
}

/** Options for [`UnkernelSandbox.exec`]. */
export interface ExecOptions {
  cwd?: string;
  env?: string[];
  user?: string;
}

/** Result of [`UnkernelSandbox.exec`]. */
export interface ExecResult {
  pid: number | null;
  stdout: string;
  stderr: string;
  exitCode: number;
}

/** Minimal `Vsock` surface required by the 9P2000.L server. */
export type VsockHostLike = Pick<Vsock, "listen">;
