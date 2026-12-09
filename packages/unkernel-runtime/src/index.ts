// Universal browser, mobile WebView (iOS WKWebView / Android WebView), and Node
// exports — guaranteed zero `node:` imports.

export { UnkernelSandbox, SandboxFs } from "./host.js";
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
  ExecOptions,
  ExecResult,
  SandboxMount,
  ShareBackend,
  ShareDirEntry,
  ShareEntryKind,
  ShareFileHandle,
  ShareStat,
  SnapshotStore,
  UnkernelSandboxOptions,
  VsockHostLike,
} from "./types.js";
