// Keep the existing SDK exports while sharing a single disk implementation with the CLI.
export {
  MemoryBlockStorage,
  Qcow2BlockDevice,
  createQcow2Image,
  type Qcow2BlockDeviceOptions,
  type RandomAccessStorage,
} from "@superradcompany/wakrun";
