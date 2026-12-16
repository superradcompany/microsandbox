import assert from "node:assert/strict";
import { mkdtempSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { NodeFdStorage } from "../../../packages/wasm/dist/node.js";
import { createQcow2Image } from "../../../packages/wasm/dist/qcow2.js";
import { openManagedDisk, openSpecDisk, openWorkerDisk } from "./managed-disk.mjs";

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
    const { control, identity } = await openWorkerDisk(spec, spec.guest_name, expected);
    assert.deepEqual(identity, expected);
    assert.equal(control.device.snapshotState().identity, "msb:wdc");
    await assert.rejects(control.swap(), /cannot be rebound/);
    await control.device.close();
    await assert.rejects(openSpecDisk({ ...spec, size_bytes: 8192 }), /capacity mismatch/);
    await assert.rejects(openManagedDisk({ ...spec, size_bytes: 8192 }, expected), /capacity mismatch/);
    renameSync(path, join(dir, "original"));
    create();
    await assert.rejects(openManagedDisk(spec, expected), /identity mismatch/);
  });
}

test("a missing external disk fails guest I/O but can be shut down", async () => {
  const spec = { guest_name: "wdb", unavailable: true, readonly: true, size_bytes: 4096 };
  const { control } = await openWorkerDisk(spec, spec.guest_name);
  assert.equal(control.size, 4096);
  assert.equal(control.device.readOnly, true);
  assert.equal(control.device.snapshotState().identity, "msb:wdb");
  for (const op of ["read", "write", "flush", "discard", "writeZeroes"]) {
    assert.throws(() => control.device[op](), /backing disk unavailable/);
  }
  await assert.rejects(control.swap(), /cannot be rebound/);
  await control.flush();
  await control.device.close();
  await assert.rejects(openWorkerDisk({ ...spec, path: "disk" }, "wdb"), /must not carry host backing/);
  await assert.rejects(openWorkerDisk({ ...spec, size_bytes: 513 }, "wdb"), /invalid unavailable/);
});

test("QCOW2 storage stats the attached file after a path replacement", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "msb-disk-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, "disk");
  writeFileSync(path, Buffer.alloc(4096));
  const expected = statSync(path, { bigint: true });
  const storage = new NodeFdStorage(path);
  try {
    renameSync(path, join(dir, "original"));
    writeFileSync(path, Buffer.alloc(8192));
    assert.equal(storage.stat().ino, expected.ino);
    assert.equal(storage.stat().size, 4096n);
  } finally {
    storage.close();
  }
});
