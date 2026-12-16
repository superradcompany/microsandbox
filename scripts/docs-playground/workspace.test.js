import { bindInterrupt } from "./terminal-keys.js";
import assert from "node:assert/strict";
import test from "node:test";
import { crc32 } from "node:zlib";
import { zip } from "./demos/archive.js";
import { listFiles, readFiles } from "./demos/session.js";

test("workspace paths skip hidden state, links, devices and unsafe ZIP paths", async () => {
  const fs = {
    list: async path => path === "/workspace/" ? [
      { path: ".git", kind: "directory" },
      { path: "a\\b", kind: "file" },
      { path: "/workspace/out", kind: "directory" },
      { path: "alias", kind: "symlink" },
      { path: "pipe", kind: "other" },
    ] : [{ path: path + "my file.txt", kind: "file", size: 1 }],
    readStream: async function* (path) {
      assert.equal(path, "/workspace/out/my file.txt");
      yield Uint8Array.of(97);
    },
  };
  assert.deepEqual((await listFiles(fs)).map(file => file.path), ["out/my file.txt"]);
  assert.deepEqual((await readFiles(fs))[0].bytes, Uint8Array.of(97));
  await assert.rejects(readFiles(fs, "../etc/passwd"), /No matching files/);
  await assert.rejects(readFiles(fs, "alias"), /No matching files/);
});

test("directory walks and growing files have a bound", async () => {
  await assert.rejects(listFiles({ list: async () => [{ path: "sub", kind: "directory" }] }), /255/);
  await assert.rejects(readFiles({
    list: async () => [{ path: "growing", kind: "file", size: 0 }],
    readStream: async function* () { yield { length: 32 * 1024 * 1024 + 1 }; },
  }), /32 MiB/);
});

test("ZIP directory locates each UTF-8 filename and original binary payload", async () => {
  const files = [
    { path: "input.txt", bytes: new Uint8Array() },
    { path: "data/λ.bin", bytes: Uint8Array.of(0, 0xff, 0x01) },
  ];
  const data = Buffer.from(await zip(files).arrayBuffer());
  const end = data.length - 22;
  assert.equal(data.readUInt32LE(end), 0x06054b50);
  assert.equal(data.readUInt16LE(end + 10), files.length);
  let pos = data.readUInt32LE(end + 16);
  assert.equal(data.readUInt32LE(end + 12), end - pos);
  for (const { path, bytes } of files) {
    const offset = data.readUInt32LE(pos + 42);
    const length = data.readUInt16LE(pos + 28);
    assert.equal(data.readUInt32LE(pos), 0x02014b50);
    assert.equal(data.readUInt16LE(pos + 8), 0x800);
    assert.equal(data.readUInt32LE(offset), 0x04034b50);
    assert.equal(data.readUInt32LE(offset + 14), crc32(bytes));
    assert.equal(data.toString("utf8", pos + 46, pos + 46 + length), path);
    const start = offset + 30 + length;
    assert.deepEqual(data.subarray(start, start + bytes.length), Buffer.from(bytes));
    pos += 46 + length;
  }
  assert.equal(pos, end);
});

test("Ctrl+C interrupts the foreground process and leaves text selection shortcuts alone", () => {
  const viewport = new EventTarget();
  let selected = false, calls = 0;
  bindInterrupt(viewport, { hasSelection: () => selected }, () => calls++);
  const key = props => viewport.dispatchEvent(Object.assign(new Event("keydown", { cancelable: true }), {
    key: "c", code: "KeyC", ctrlKey: true, ...props,
  }));
  assert.equal(key(), false);
  assert.equal(key({ shiftKey: true }), true);
  assert.equal(key({ ctrlKey: false, metaKey: true }), true);
  selected = true;
  assert.equal(key(), true);
  assert.equal(calls, 1);
});
