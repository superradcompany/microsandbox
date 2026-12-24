import type {
  BlockDevice,
  BootProgress,
  CreateKernelOptions,
  DiskSpec,
  DisplaySize,
  KernelHandle,
  KernelSnapshot,
  NetBackend,
  NetDevice,
  NetSpec,
  Vsock,
  WorkerOption,
} from "unkernel";

import type { ShareBackend, SnapshotStore } from "@superradcompany/wakrun";

import type { SandboxConfig } from "./builders.js";

export type {
  ShareBackend,
  ShareDirEntry,
  ShareEntryKind,
  ShareFileHandle,
  ShareStat,
  SnapshotStore,
} from "@superradcompany/wakrun";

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

/** Captured directory/file/symlink tree node for owned/tmpfs shares across snapshots & forks. */
export type CapturedShareNode =
  | { kind: "dir"; name: string; mode: number; children: CapturedShareNode[] }
  | { kind: "file"; name: string; mode: number; data: Uint8Array }
  | { kind: "symlink"; name: string; target: string };

/** Captured mount 9P tag topology preserved across snapshots, forks, and suspend/resume. */
export interface CapturedMountTopologyEntry {
  readonly tag: string;
  readonly guest: string;
  readonly kind: string;
  readonly source?: "volume" | "custom";
  readonly singleFile?: string;
  readonly readonly?: boolean;
  readonly noexec?: boolean;
  readonly nosuid?: boolean;
  readonly nodev?: boolean;
  readonly overrideUid?: number;
  readonly overrideGid?: number;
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
  netFactory?: (network?: SandboxConfig["network"]) => Promise<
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
  display?: boolean | DisplaySize;
  onDisplay?: CreateKernelOptions["onDisplay"];
  onInput?: CreateKernelOptions["onInput"];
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
  /** @internal Captured trees for `owned` / `tmpfs` mounts restored from a snapshot or fork. */
  ownedShareSnapshots?: Record<string, CapturedShareNode[]>;
  /** @internal Captured 9P volume mount tag topology restored from a snapshot or fork. */
  mountTopology?: readonly CapturedMountTopologyEntry[];
}

/** Minimal `Vsock` surface required by the 9P2000.L server. */
export type VsockHostLike = Pick<Vsock, "listen">;
