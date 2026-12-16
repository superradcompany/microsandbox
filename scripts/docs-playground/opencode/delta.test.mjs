import assert from "node:assert/strict";
import test from "node:test";
import { pack, unpack } from "./delta.mjs";
import { cliFiles, openCodeEnv } from "../demos/cli.js";
import { recipes } from "../demos/recipes.js";

test("recover unaligned executable bytes, holes, multiple assets and literal tails", () => {
  const first = Uint8Array.from({ length: 4096 }, (_, i) => (i * 17 + 13) % 251);
  const other = first.map(x => x ^ 255);
  const sources = [first, other];
  const raw = Uint8Array.of(2, 4, 8, ...first.slice(7), ...new Uint8Array(512), ...other, 17, 35);
  const delta = pack(raw, sources);
  assert.ok(delta.length < raw.length / 2);
  assert.deepEqual(unpack(delta, sources, raw.length), raw);
  assert.throws(() => unpack(delta, [], raw.length), /reference/);
  assert.throws(() => unpack(delta.slice(0, -1), sources, raw.length), /Incomplete/);
  assert.throws(() => unpack(delta, sources, raw.length - 1000), /reference/);
  assert.throws(() => unpack(delta.slice(0, 2), sources, raw.length), /header/);
});

test("a corrupt OpenCode archive never reaches extraction", async () => {
  const { npm } = recipes.find(r => r.id === "opencode");
  await assert.rejects(cliFiles(npm, new Uint8Array(100)), /pinned release/);
  assert.equal(openCodeEnv.BUN_JSC_useConcurrentGC, "false");
  assert.equal(openCodeEnv.BUN_JSC_forceRAMSize, undefined);
  assert.equal(openCodeEnv.BUN_JSC_useJIT, undefined);
});
