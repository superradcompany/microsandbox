// Reproduce the mapping failure independently of Bun, npm and the UI.
// Run once without a checkpoint to catch errors in the probe itself.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { gunzipSync } from "node:zlib";
import { MemoryShare, MemorySnapshotStore, Sandbox } from "../../../packages/wasm/dist/index.js";
import { installShell, shellEnv } from "../shell.js";

const sdk = createRequire(new URL("../../../packages/wasm/package.json", import.meta.url));
const { BaseDisk } = await import(sdk.resolve("unkernel/web"));
const asset = name => gunzipSync(readFileSync(new URL("../../../docs/playground-assets/" + name + ".gz", import.meta.url)));
const disk = asset("python"), kernel = asset("kernel"), agentd = asset("agentd");
const base = new BaseDisk({
  identity: createHash("sha256").update(disk).digest("hex"),
  size: disk.length, read: (offset, length) => disk.subarray(offset, offset + length),
});
const data = new Uint8Array(16 << 20).fill(73);
const builder = () => Sandbox.builder("probe").disableNetwork().worker(false).cpus(1)
  .kernel(kernel).agentd(agentd).memory(256).rootBlockDevice(base)
  .mounts([{ tag: "tools", guestPath: "/tools", readonly: true, share: new MemoryShare({ data }, { readonly: true }) }]);

async function probe(restore) {
  let guest = await builder().create();
  const run = async script => {
    const result = await guest.execWith("/bin/sh", b => b.envs(shellEnv()).args(["-ec", script]));
    assert.equal(result.exitCode, 0, result.stderr());
    return result.stdout();
  };
  try {
    await installShell(guest, asset("shell"));
    await guest.fs().write("/tmp/probe.py", readFileSync(new URL("mapping.py", import.meta.url), "utf8"));
    // A detached child survives the SDK disconnect. Never save an open PTY stream.
    await run(`tmux -f /opt/msb-shell/etc/tmux.conf new-session -d -s probe 'python3 /tmp/probe.py >/tmp/result 2>&1; touch /tmp/done'
      for i in $(seq 1 100); do test -f /tmp/ready && exit 0; sleep .05; done
      cat /tmp/result >&2; exit 1`);
    if (restore) {
      const store = new MemorySnapshotStore();
      await guest.suspend(store, "test");
      guest = await builder().resume(store, "test");
    }
    const result = JSON.parse(await run(`touch /tmp/go
      for i in $(seq 1 100); do test -f /tmp/done && break; sleep .05; done
      cat /tmp/result`));
    console.log(restore ? "Resumed" : "Uninterrupted", result);
    for (const file of [result.local, result.reopened, result.original]) {
      assert.equal(file.cached, 73);
      assert.equal(file.pread, 73, "pread failed on device " + file.device + " with errno " + file.errno);
      assert.equal(file.fault_exit, 0, "Cold mmap access failed");
    }
  } finally {
    await guest.stop(2000);
  }
}

await probe(false);
await probe(true);
