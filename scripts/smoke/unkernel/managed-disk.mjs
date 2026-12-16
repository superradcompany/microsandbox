import { fstatSync } from "node:fs";
import { openDisk } from "unkernel";

import { NodeFdStorage } from "../../../packages/wasm/dist/node.js";
import { Qcow2BlockDevice } from "../../../packages/wasm/dist/qcow2.js";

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
