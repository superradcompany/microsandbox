import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { gzipSync } from "node:zlib";
import { inventory, releaseFiles, verify } from "./release.mjs";

test("a stale image stays out of the upload and a symlink cannot replace a guest", t => {
  const dir = mkdtempSync(join(tmpdir(), "playground-release-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const other = join(dir, "freedoom.gz");
  writeFileSync(other, "old");
  for (const name of releaseFiles) writeFileSync(join(dir, name), name);
  const { release, files } = inventory(dir);
  assert.ok(files.some(file => file.name === "freedoom-x11.gz"));
  assert.ok(!files.some(file => file.name === "freedoom.gz"));
  writeFileSync(other, "unrelated");
  assert.equal(inventory(dir).release, release);
  const worker = join(dir, "worker.mjs");
  writeFileSync(worker, "changed");
  assert.notEqual(inventory(dir).release, release);
  rmSync(worker);
  symlinkSync(other, worker);
  assert.throws(() => inventory(dir), /Invalid playground asset worker.mjs/);
});

test("verify the bytes as the browser needs them before switching the docs", async () => {
  const data = gzipSync("Linux");
  const file = { name: "kernel.gz", sha256: createHash("sha256").update(data).digest("hex") };
  const headers = { "Content-Type": "application/gzip", "Access-Control-Allow-Origin": "*" };
  await verify(new Response(data, { headers }), file);
  await assert.rejects(verify(new Response("old", { headers }), file), /Checksum mismatch/);
  await assert.rejects(verify(new Response(data, {
    headers: { ...headers, "Content-Encoding": "gzip" },
  }), file), /Content-Encoding/);
  await assert.rejects(verify(new Response(data, {
    headers: { ...headers, "Access-Control-Allow-Origin": "https://invalid.example" },
  }), file), /Invalid response/);
  await assert.rejects(verify(new Response(data, {
    headers: { ...headers, "Content-Type": "text/html" },
  }), file), /Invalid response/);
});
