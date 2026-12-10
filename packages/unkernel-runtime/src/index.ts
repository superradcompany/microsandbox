// Universal browser, mobile WebView (iOS WKWebView / Android WebView), and Node
// SDK (`@microsandbox/unkernel`) — identical `Sandbox` API as `microsandbox`,
// guaranteed zero `node:` imports.

// Core Microsandbox API (matching `microsandbox`)
export { Sandbox, SandboxBuilder, type CommandArgs } from "./sandbox.js";
export {
  ExecHandle,
  ExecOptionsBuilder,
  ExecOutput,
  ExecSink,
  type ExecEvent,
  type ExitStatus,
} from "./exec.js";
export {
  FsReadStream,
  FsWriteSink,
  SandboxFsOps,
  type FsEntry,
  type FsEntryKind,
  type FsMetadata,
} from "./fs.js";
export { KiB, MiB, GiB, TiB, type Mebibytes } from "@microsandbox/types/size";

// Additive browser, WebView & unkernel APIs
export {
  attachTerminal,
  attachXterm,
  type AttachTerminalOptions,
  type AttachXtermOptions,
  type TerminalAttachment,
  type XtermDisposable,
  type XtermLike,
} from "./xterm.js";
export {
  DEFAULT_IMAGE_BASE_URL,
  KNOWN_IMAGES,
  OpfsImageCache,
  bundledAgentdUrl,
  detectBrowserCapabilities,
  isBrowserRuntime,
  memoryRoDisk,
  resolveAgentdBytes,
  resolveImageDisk,
  resolveImageUrl,
  type ResolveAgentdOptions,
  type ResolveImageDiskOptions,
} from "./images.js";
export { assertAarch64Elf, buildAgentdInitrd } from "./initrd.js";
export {
  LINUX_ERRNO,
  MemoryShare,
  OpfsShare,
  ShareError,
  SingleFileShare,
  serveP9Shares,
  type MemoryTreeEntry,
  type P9ServerHandle,
} from "./p9-server.js";
export {
  MemoryBlockStorage,
  Qcow2BlockDevice,
  createQcow2Image,
  type Qcow2BlockDeviceOptions,
  type RandomAccessStorage,
} from "./qcow2.js";
export { MemorySnapshotStore, OpfsSnapshotStore, attachPageLifecycle } from "./snapshot.js";
export {
  NativeBridgeClient,
  createNativeBridgeNet,
  createNativeBridgeShare,
  type NativeBridgeMessage,
  type NativeBridgeRequest,
  type NativeBridgeTransport,
} from "./bridge.js";
export type {
  AgentdSource,
  AssetDownloadProgress,
  ExecRlimit,
  ImageCacheMode,
  ImageCacheStore,
  RuntimeCapabilities,
  SandboxMount,
  SandboxOptions,
  ShareBackend,
  ShareDirEntry,
  ShareEntryKind,
  ShareFileHandle,
  ShareStat,
  SnapshotStore,
  VsockHostLike,
} from "./types.js";
