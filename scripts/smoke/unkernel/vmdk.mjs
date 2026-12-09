// Flat VMDK extent-descriptor BlockDevice for unkernel.
// Supports Microsandbox's OCI EROFS fsmerge `.vmdk` descriptors directly without
// image conversion by slicing reads across the descriptor's FLAT extents.

import { open, readFile } from "node:fs/promises";
import { dirname, isAbsolute, resolve } from "node:path";
import { F_RO } from "unkernel";

const SECTOR_SIZE = 512;
const EXTENT_RE = /^(RW|RDONLY)\s+(\d+)\s+FLAT\s+"([^"]+)"(?:\s+(\d+))?$/;

/**
 * Open a flat VMDK descriptor as a read-only `unkernel` `BlockDevice`.
 * @param {string} vmdkPath Path to the `.vmdk` descriptor file.
 */
export async function openVmdkExtentDisk(vmdkPath) {
  const baseDir = dirname(vmdkPath);
  const text = await readFile(vmdkPath, "utf8");

  const extents = [];
  let cursor = 0;

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const match = EXTENT_RE.exec(line);
    if (!match) continue;

    const sectors = Number(match[2]);
    const rawTarget = match[3];
    const startSector = match[4] ? Number(match[4]) : 0;
    const targetPath = isAbsolute(rawTarget) ? rawTarget : resolve(baseDir, rawTarget);
    const lengthBytes = sectors * SECTOR_SIZE;
    const handle = await open(targetPath, "r");

    extents.push({
      start: cursor,
      end: cursor + lengthBytes,
      fileOffset: startSector * SECTOR_SIZE,
      handle,
    });
    cursor += lengthBytes;
  }

  if (extents.length === 0) {
    throw new Error(`VMDK descriptor contains no FLAT extents: ${vmdkPath}`);
  }

  const resolvedPath = resolve(vmdkPath);
  const snapshotIdentity = `vmdk:${resolvedPath}:${cursor}`;

  return {
    size: cursor,
    blockSize: SECTOR_SIZE,
    readOnly: true,
    flags: F_RO,

    snapshotState() {
      return {
        name: resolvedPath,
        identity: snapshotIdentity,
        gen: 0,
      };
    },

    snapshotSeal() {
      return {
        state: this.snapshotState(),
        done: Promise.resolve(),
      };
    },

    async read(offset, views) {
      const list = Array.isArray(views) ? views : [views];
      let diskPos = offset;

      for (const buf of list) {
        let remaining = buf.length;
        let dstPos = 0;

        while (remaining > 0) {
          const ext = extents.find((e) => diskPos >= e.start && diskPos < e.end);
          if (!ext) {
            buf.fill(0, dstPos, dstPos + remaining);
            diskPos += remaining;
            break;
          }
          const inExtent = diskPos - ext.start;
          const toRead = Math.min(remaining, ext.end - diskPos);
          const { bytesRead } = await ext.handle.read(
            buf,
            dstPos,
            toRead,
            ext.fileOffset + inExtent,
          );
          if (bytesRead < toRead) {
            buf.fill(0, dstPos + bytesRead, dstPos + toRead);
          }
          dstPos += toRead;
          diskPos += toRead;
          remaining -= toRead;
        }
      }
    },

    async write() {
      throw new Error("VMDK extent disk is read-only");
    },

    async close() {
      await Promise.allSettled(extents.map((e) => e.handle.close()));
    },
  };
}
