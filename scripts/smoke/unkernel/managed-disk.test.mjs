import assert from "node:assert/strict";
import { mkdtempSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { NodeFdStorage } from "../../../packages/wasm/dist/node.js";
import { createQcow2Image } from "../../../packages/wasm/dist/qcow2.js";
import { openManagedDisk } from "./managed-disk.mjs";

for (const format of ["raw", "qcow2"]) {
  test(`managed ${format} checks the attached descriptor and virtual capacity`, async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "msb-disk-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const path = join(dir, "disk");
    const create = () => {
      writeFileSync(path, Buffer.alloc(4096));
      if (format === "qcow2") {
        const storage = new NodeFdStorage(path);
        createQcow2Image(storage, 4096);
        storage.close();
      }
    };
    create();
    const { dev, ino } = statSync(path, { bigint: true });
    const expected = [String(dev), String(ino)];
    const spec = { path, format, guest_name: "wdc", size_bytes: 4096, rebindable: false };
    const attached = await openManagedDisk(spec, expected);
    assert.deepEqual(attached.identity, expected);
    await attached.device.close();
    await assert.rejects(openManagedDisk({ ...spec, size_bytes: 8192 }, expected), /capacity mismatch/);
    renameSync(path, join(dir, "original"));
    create();
    await assert.rejects(openManagedDisk(spec, expected), /identity mismatch/);
  });
}
