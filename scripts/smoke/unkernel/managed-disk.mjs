import { fstatSync } from "node:fs";

import {
  F_RO,
  NodeFdStorage,
  Qcow2BlockDevice,
  createDiskSlot,
  openDisk,
  openDiskChain,
} from "../../../packages/wasm/worker.mjs";

// FileDisk and NodeFdStorage own these descriptors for the lifetime of the device.
// A pathname stat could observe a different file before or after attachment.
export async function openManagedDisk(spec, expected) {
  if (
    spec.unavailable || spec.rebindable !== false || spec.layers?.length > 1 ||
    !["raw", "qcow2"].includes(spec.format)
  ) {
    throw new Error(`invalid independent disk slot ${spec.guest_name}`);
  }

  const options = { readOnly: Boolean(spec.readonly) };
  const qcow2 = spec.format === "qcow2";
  const file = qcow2
    ? new NodeFdStorage(spec.path, options)
    : await openDisk(spec.path, options);
  try {
    const stat = qcow2 ? file.stat() : fstatSync(file.fd, { bigint: true });
    const identity = [String(stat.dev), String(stat.ino)];
    if (!stat.isFile() || identity[0] !== expected[0] || identity[1] !== expected[1]) {
      throw new Error(`managed disk ${spec.guest_name} file identity mismatch`);
    }

    const device = qcow2 ? new Qcow2BlockDevice(file, options) : file;
    if (
      !Number.isSafeInteger(device.size) || device.size <= 0 || device.size % 512 !== 0 ||
      device.size !== spec.size_bytes || (!qcow2 && stat.size !== BigInt(device.size))
    ) {
      throw new Error(`managed disk ${spec.guest_name} capacity mismatch`);
    }
    return { device, identity };
  } catch (error) {
    await file.close();
    throw error;
  }
}

// Wakrun owns the disk chain. Validate the opened head against the runtime's
// captured capacity before it can enter a VM or replace a running disk.
export async function openSpecDisk(disk) {
  if (disk.unavailable) throw new Error("cannot rebind to an unavailable disk");
  const layers = disk.layers?.length ? disk.layers : [{ path: disk.path, format: disk.format }];
  const device = await openDiskChain(layers, { readOnly: Boolean(disk.readonly) });
  try {
    if (disk.size_bytes != null && device.size !== disk.size_bytes) {
      throw new Error(`restored disk ${disk.guest_name} capacity mismatch`);
    }
    if (!Number.isSafeInteger(device.size) || device.size <= 0 || device.size % 512 !== 0) {
      throw new Error(`disk ${disk.guest_name ?? disk.path} has invalid size ${device.size}`);
    }
    return device;
  } catch (error) {
    await Promise.resolve().then(() => device.close?.()).catch(() => {});
    throw error;
  }
}

// The runtime verifies backing chains. Guest slot identities must stay stable
// when a fork or a restore replaces the head with a fresh overlay.
export async function openWorkerDisk(spec, guestName, expected) {
  const state = { name: guestName, identity: `msb:${guestName}`, gen: 0, stamp: "" };
  const rejectSwap = async () => {
    throw new Error(`disk ${guestName} cannot be rebound`);
  };
  const managed = expected ? await openManagedDisk(spec, expected) : undefined;
  if (spec.unavailable) {
    if (spec.path || spec.layers?.length) {
      throw new Error(`unavailable disk ${guestName} must not carry host backing`);
    }
    const size = spec.size_bytes;
    if (!Number.isSafeInteger(size) || size <= 0 || size % 512 !== 0) {
      throw new Error(`invalid unavailable block device size: ${size}`);
    }
    // A relaxed restore keeps the guest slot but has no backing file.
    // Guest flush must fail along with reads and writes. Administrative
    // flush and shutdown have no backing state to persist.
    const fail = () => { throw new Error("backing disk unavailable"); };
    const device = {
      size, blockSize: 512, flags: spec.readonly ? F_RO : 0, readOnly: Boolean(spec.readonly),
      read: fail, write: fail, flush: fail, discard: fail, writeZeroes: fail,
      snapshotState: () => ({ ...state }),
      snapshotSeal: () => ({ state: { ...state }, done: Promise.resolve() }),
      async close() {},
    };
    return { control: { device, size, async flush() {}, swap: rejectSwap } };
  }
  const control = createDiskSlot(managed?.device ?? await openSpecDisk(spec), state);
  if (spec.rebindable === false) control.swap = rejectSwap;
  return { control, identity: managed?.identity };
}
