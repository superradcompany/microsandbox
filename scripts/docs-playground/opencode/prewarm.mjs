// Local measurement only. Always start with an empty, offline guest and
// capture before attaching a terminal or sending even a test keystroke.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { setTimeout as wait } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { brotliCompressSync, brotliDecompressSync, constants, gunzipSync, gzipSync } from "node:zlib";
import { Sandbox, MemorySnapshotStore } from "../../../packages/wasm/dist/index.js";
import { cliFiles, openCodeEnv } from "../demos/cli.js";
import { recipes } from "../demos/recipes.js";
import { openWindows } from "../demos/session.js";
import { installShell, shellEnv } from "../shell.js";
import { pack, unpack } from "./delta.mjs";

const sdk = createRequire(new URL("../../../packages/wasm/package.json", import.meta.url));
const { BaseDisk } = await import(sdk.resolve("unkernel/web"));
const recipe = recipes.find(item => item.id === "opencode");
const digest = bytes => createHash("sha256").update(bytes).digest("hex");
const asset = name => gunzipSync(readFileSync(new URL("../../../docs/playground-assets/" + name + ".gz", import.meta.url)));
const packages = process.env.MSB_DEMO_PACKAGES;
if (!packages) throw new Error("Set MSB_DEMO_PACKAGES to the directory containing the pinned opencode.tgz.");
const archive = readFileSync(join(packages, "opencode.tgz"));
const { opencode } = await cliFiles(recipe.npm, archive);
const kernel = asset("kernel"), agentd = asset("agentd"), disk = asset(recipe.image), terminal = asset("shell");
const sources = [opencode.data, disk, terminal, agentd, kernel];
const base = new BaseDisk({ size: disk.length, identity: digest(disk), read: (offset, length) => disk.subarray(offset, offset + length) });
const builder = () => Sandbox.builder("example").disableNetwork().worker(false).cpus(1)
  .memory(recipe.memory).kernel(kernel).agentd(agentd).rootBlockDevice(base);

// These experiments trade preparation time for less memory to transfer.
// They apply only to the disposable VM created by this script.
const mode = process.argv[2] ?? "--default";
const profiles = {
  "--default": { jsc: { BUN_JSC_forceRAMSize: "268435456" }, settle: 28000 },
  "--compact": { jsc: { BUN_JSC_forceRAMSize: "134217728" }, settle: 10000 },
  "--jitless": { jsc: { BUN_JSC_useJIT: "false" }, settle: 18000 },
};
if (!Object.hasOwn(profiles, mode) || process.argv.length > 3) {
  throw new Error("Choose --default, --compact or --jitless.");
}
const { jsc, settle } = profiles[mode];
const vars = shellEnv({ ...openCodeEnv, ...jsc });
const capture = "tmux capture-pane -p -t msb:cli";
const boot = "cat /proc/sys/kernel/random/boot_id";
async function shell(guest, command) {
  const result = await guest.execWith("/bin/sh", b => b.envs(vars).args(["-ec", command]));
  assert.equal(result.exitCode, 0, result.stderr());
  return result.stdout().trim();
}

async function expectPane(guest, text, timeout) {
  const until = Date.now() + timeout;
  while (Date.now() < until) {
    if ((await shell(guest, capture)).includes(text)) return;
    await wait(250);
  }
  throw new Error("OpenCode never displayed " + text);
}

async function prepare() {
  const guest = await builder().create();
  let suspended = false;
  try {
    await installShell(guest, terminal);
    // The 9P mount is replaced on resume. Executable mappings need their
    // original backing store even if the loader has closed the descriptor.
    await shell(guest, "mkdir -p /workspace /opt/tools; mount -t tmpfs -o size=200m,nosuid,nodev tmpfs /opt/tools");
    const stream = await guest.fs().writeStream("/opt/tools/opencode");
    try {
      for (let i = 0; i < opencode.data.length; i += 262144) {
        await stream.write(opencode.data.subarray(i, i + 262144));
      }
    } finally {
      await stream.close();
    }
    await shell(guest, "chmod 755 /opt/tools/opencode; ln -s /opt/tools/opencode /usr/local/bin/opencode");
    const bootId = await shell(guest, boot);
    await openWindows(guest, vars, recipe.command, 23, 106);
    await expectPane(guest, "Ask anything", 420000);
    console.log("OpenCode ready. Waiting for startup work to finish.");
    await wait(settle);
    const store = new MemorySnapshotStore();
    await guest.suspend(store, "warm");
    suspended = true;
    return { snapshot: await store.load("warm"), bootId };
  } finally {
    if (!suspended) await guest.stop(2000);
  }
}

async function verify(bytes, bootId) {
  const store = new MemorySnapshotStore();
  await store.save("warm", bytes);
  const guest = await builder().resume(store, "warm");
  try {
    assert.equal(await shell(guest, boot), bootId);
    // A cached prompt can be visible even when the process has faulted.
    // Verify a new edit without ever submitting it or saving this session.
    await shell(guest, "tmux resize-window -t msb:cli -x 130 -y 16; tmux send-keys -t msb:cli -l resume42");
    await expectPane(guest, "resume42", 20000);
    await shell(guest, "tmux select-window -t msb:shell; tmux select-window -t msb:cli; tmux send-keys -t msb:cli -l again");
    await expectPane(guest, "resume42again", 20000);
    await shell(guest, "tmux send-keys -t msb:cli C-u");
    await expectPane(guest, "Ask anything", 20000);
    await shell(guest, 'kill -0 "$(cat /tmp/msb-opencode.pid)"');
  } finally {
    await guest.stop(2000);
  }
}

const { snapshot, bootId } = await prepare();
const delta = pack(snapshot, sources);
const br = brotliCompressSync(delta, { params: {
  [constants.BROTLI_PARAM_QUALITY]: mode === "--default" ? 6 : 9,
  [constants.BROTLI_PARAM_LGWIN]: mode === "--default" ? 22 : 24,
} });
const bytes = unpack(brotliDecompressSync(br), sources, snapshot.length);
assert.equal(digest(bytes), digest(snapshot));
await verify(bytes, bootId);

const report = {
  cli: recipe.npm.path, mode, sha256: digest(snapshot), bytes: snapshot.length, gzip: gzipSync(snapshot).length,
  assets: sources.map(digest),
  delta: delta.length, deltaGzip: gzipSync(delta).length, deltaBrotli: br.length,
};
const build = fileURLToPath(new URL("../../../build/", import.meta.url));
mkdirSync(build, { recursive: true });
const dir = mkdtempSync(join(build, "opencode-"));
writeFileSync(join(dir, "snapshot.br"), br, { mode: 0o600 });
writeFileSync(join(dir, "report.json"), JSON.stringify(report, null, 2) + "\n");
console.log("Restored the same boot and accepted input.", report, dir);
