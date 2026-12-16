import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, rename, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { decodeSnapshot, encodeSnapshot } from "../../../packages/wasm/worker.mjs";
import { readRestoreMemory } from "./restore-memory.mjs";

test("worker advertises restore and disk contracts without launching a VM", () => {
  const runner = fileURLToPath(new URL("./runner.mjs", import.meta.url));
  const result = execFileSync(process.execPath, [runner, "--capabilities"], { encoding: "utf8" });
  assert.deepEqual(JSON.parse(result), {
    p9_state_restore: true,
    managed_disk_identity: true,
    unavailable_block_device: true,
    verified_restore_memory: true,
  });
});

test("restore checks the admitted bytes before decoding", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "msb-memory-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const path = join(dir, "unkernel-memory.bin");
  const page = new Uint8Array(64 * 1024);
  page[123] = 42;
  const memory = encodeSnapshot({ version: 1, memory: page, input: new Uint8Array() });
  const spec = {
    restore_snapshot: path,
    restore_memory_bytes: memory.length,
    restore_memory_sha256: createHash("sha256").update(memory).digest("hex"),
  };
  await writeFile(path, memory);
  const admitted = await readRestoreMemory(spec);
  assert.deepEqual(admitted, memory);
  assert.deepEqual(decodeSnapshot(admitted).memory, page);
  assert.deepEqual(await readRestoreMemory({ restore_snapshot: path }), memory);
  await assert.rejects(readRestoreMemory({ ...spec, restore_snapshot: dir }), /regular file/);

  await rename(path, join(dir, "original"));
  await writeFile(path, "short");
  await assert.rejects(readRestoreMemory(spec), /length mismatch/);
  memory[memory.length - 1] ^= 1;
  await writeFile(path, memory);
  await assert.rejects(readRestoreMemory(spec), /SHA-256 mismatch/);
  await rm(path);
  try {
    await symlink("original", path);
  } catch (err) {
    if (process.platform === "win32" && err?.code === "EPERM") return;
    throw err;
  }
  await assert.rejects(readRestoreMemory(spec), /symbolic link/);
});
