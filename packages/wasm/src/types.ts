import type {
  BlockDevice,
  BootProgress,
  CreateKernelOptions,
  DiskSpec,
  KernelHandle,
  KernelSnapshot,
  NetBackend,
  NetDevice,
  NetSpec,
  Vsock,
  WorkerOption,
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
 * - `NodeFsShare` (`@microsandbox/wasm/node`)
 */
export interface ShareBackend {
  readonly readonly?: boolean;
  stat(parts: readonly string[]): Promise<ShareStat>;
  readdir(parts: readonly string[]): Promise<ShareDirEntry[]>;
  open(
    parts: readonly string[],
    opts: { read: boolean; write: boolean; create: boolean; truncate: boolean; append: boolean; mode?: number },
  ): Promise<ShareFileHandle>;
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

/** Accepted inputs for supplying the static `aarch64` `agentd` binary. */
export type AgentdSource = Uint8Array | ArrayBuffer | URL | string | Response;

/** How a hosted EROFS `image` is fetched and cached in browsers. */
export type ImageCacheMode = "range" | "opfs" | "memory";

/** Progress event emitted when downloading `agentd` or a hosted rootfs image. */
export interface AssetDownloadProgress {
  asset: "agentd" | "image";
  url: string;
  loaded: number;
  total: number | null;
  fromCache?: boolean;
}

/** Pluggable persistence cache for downloaded rootfs images (e.g. `OpfsImageCache`). */
export interface ImageCacheStore {
  get(key: string): Promise<Uint8Array | null>;
  put(key: string, bytes: Uint8Array): Promise<void>;
  delete(key: string): Promise<void>;
}

/** Feature-detection summary for browser & WebView hosts. */
export interface RuntimeCapabilities {
  isBrowser: boolean;
  crossOriginIsolated: boolean;
  sharedArrayBuffer: boolean;
  webWorker: boolean;
  opfs: boolean;
  recommendedCpus: number;
  recommendedWorker: boolean;
}

/** POSIX resource limit applied to a spawned guest process. */
export interface ExecRlimit {
  resource: string;
  soft: number;
  hard: number;
}

import type { SandboxConfig } from "./builders.js";

/** Guest network bootstrap payload produced by native `SmoltcpNetwork`. */
export interface NativeNetworkBootstrap {
  interface: string;
  mac?: string;
  macBytes: number[];
  mtu: number;
  hostAlias?: string | null;
  ipv4?: {
    address: string;
    addressOctets: number[];
    prefixLen: number;
    gateway: string;
    gatewayOctets: number[];
    dns?: string | null;
    dnsOctets?: number[] | null;
  } | null;
  ipv6?: {
    address: string;
    addressOctets: number[];
    prefixLen: number;
    gateway: string;
    gatewayOctets: number[];
    dns?: string | null;
    dnsOctets?: number[] | null;
  } | null;
  caCertPem?: string | null;
  hostCasCertPem?: string | null;
  secretEnv?: Array<{ key: string; value: string }>;
}

/** Internal/advanced options bag used by `SandboxBuilder` and `Sandbox.resume`. */
export interface SandboxOptions {
  name?: string;
  agentdBytes?: Uint8Array;
  agentd?: AgentdSource;
  rootDisk?: BlockDevice | DiskSpec;
  image?: string | URL;
  imageBaseUrl?: string | URL;
  imageCache?: ImageCacheMode;
  imageCacheStore?: ImageCacheStore;
  imageSha256?: string;
  upperDisk?: BlockDevice | DiskSpec;
  upperTmpfsSizeMiB?: number;
  memoryMiB?: number;
  maxMemoryMiB?: number;
  cpus?: number;
  maxCpus?: number;
  memory64?: boolean;
  worker?: boolean;
  shared?: boolean;
  compileInWorker?: boolean;
  hostname?: string;
  workdir?: string;
  shell?: string;
  user?: string;
  env?: Record<string, string>;
  runtimeShare?: ShareBackend;
  mounts?: SandboxMount[];
  net?: NetDevice | NetBackend | NetSpec;
  networkBootstrap?: NativeNetworkBootstrap;
  /** Optional per-boot network factory (used for native `SmoltcpNetwork` sessions across start/restart). */
  netFactory?: () => Promise<
    | {
        net: NetDevice | NetBackend | NetSpec;
        networkBootstrap?: NativeNetworkBootstrap;
        secretController?: {
          rotateSecret(name: string, value: string): Promise<void> | void;
          removeSecret(name: string): Promise<void> | void;
          setSecretAllowedHosts(name: string, hosts: readonly string[]): Promise<void> | void;
        };
      }
    | undefined
  >;
  kernel?: CreateKernelOptions["kernel"];
  disableAslr?: boolean;
  hostShareResolver?: (hostPath: string, readonly: boolean) => ShareBackend;
  snapshotStore?: SnapshotStore;
  config?: SandboxConfig;
  onConsole?: (chunk: Uint8Array) => void;
  onProgress?: (progress: BootProgress) => void;
  onAssetProgress?: (progress: AssetDownloadProgress) => void;
  signal?: AbortSignal;
  fetchImpl?: typeof fetch;
  createKernelImpl?: (opts: CreateKernelOptions & WorkerOption) => Promise<KernelHandle>;
  restore?: KernelSnapshot;
}

/** Minimal `Vsock` surface required by the 9P2000.L server. */
export type VsockHostLike = Pick<Vsock, "listen">;
