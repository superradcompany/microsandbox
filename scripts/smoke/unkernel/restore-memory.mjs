import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { lstat, open } from "node:fs/promises";

// Raw development restores have no admitted manifest. For a checkpoint or fork,
// verify the same buffer that goes to decodeSnapshot, even if the path changed.
export async function readRestoreMemory(spec) {
  const { restore_snapshot: path, restore_memory_bytes: length, restore_memory_sha256: digest } = spec;
  const verify = length != null || digest != null;
  let beforeLink;
  if (verify) {
    beforeLink = await lstat(path, { bigint: true });
    if (beforeLink.isSymbolicLink()) {
      throw new Error("wasm restore memory must not be a symbolic link");
    }
    if (!beforeLink.isFile()) {
      throw new Error("wasm restore memory is not a regular file");
    }
  }
  const flags = verify
    ? constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK
    : "r";
  const file = await open(path, flags);
  try {
    const stat = await file.stat({ bigint: true });
    if (!stat.isFile()) throw new Error("wasm restore memory is not a regular file");
    if (verify) {
      // On Windows, libuv defines O_NOFOLLOW as 0; re-check lstat and compare
      // file identity before and after opening so a symlink replacement is rejected.
      const afterLink = await lstat(path, { bigint: true });
      if (
        afterLink.isSymbolicLink() ||
        !afterLink.isFile() ||
        stat.dev !== beforeLink.dev ||
        stat.ino !== beforeLink.ino ||
        afterLink.dev !== stat.dev ||
        afterLink.ino !== stat.ino
      ) {
        throw new Error("wasm restore memory changed or is a symbolic link");
      }
    }
    if (length != null && (!Number.isSafeInteger(length) || stat.size !== BigInt(length))) {
      throw new Error("wasm restore memory length mismatch");
    }
    const bytes = await file.readFile();
    if (length != null && bytes.byteLength !== length) {
      throw new Error("wasm restore memory length mismatch");
    }
    if (digest != null && createHash("sha256").update(bytes).digest("hex") !== digest) {
      throw new Error("wasm restore memory SHA-256 mismatch");
    }
    return new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  } finally {
    await file.close();
  }
}
