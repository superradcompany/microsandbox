import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { alpinePath } from "./alpine.mjs";
import { openGuestPage } from "./browser-harness.mjs";

test("a browser worker boots agentd and round-trips files through the SDK and 9P", async (t) => {
  const agent = process.env.MSB_AGENTD_BIN || new URL("../../../build/agentd", import.meta.url);
  const assets = {
    "/agentd": await readFile(agent),
    "/alpine.erofs": await readFile(await alpinePath()),
  };
  // Construct live disk and share objects inside the worker that owns the VM.
  // They contain methods and cannot be transferred through structured clone.
  const page = await openGuestPage(t, `
    import { MemoryShare, Sandbox, memoryRoDisk, MiB } from "./dist/index.js";
    async function bytes(url) {
      return new Uint8Array(await (await fetch(url)).arrayBuffer());
    }
    async function run() {
      const work = new MemoryShare({ "seed": "from-host" });
      const disk = memoryRoDisk(await bytes("/alpine.erofs"));
      const sandbox = await Sandbox.builder("browser-smoke")
        .agentd(await bytes("/agentd"))
        .imageWith((img) => img.blockDevice(disk))
        .cpus(2).memory(MiB(256)).disableNetwork()
        .volume("/workspace", (v) => v.share(work))
        .create();
      try {
        await sandbox.fs().write("/tmp/note", "from-agent");
        // Linux onlines secondary CPUs asynchronously after agentd signals ready.
        const run = await sandbox.shell([
          'i=0; while [ "$(cat /sys/devices/system/cpu/online)" != 0-1 ] && [ "$i" -lt 100 ]; do i=$((i+1)); sleep 0.05; done',
          "cat /sys/devices/system/cpu/online",
          "cat /workspace/seed /tmp/note > /workspace/result",
        ].join("; "));
        return { code: run.code, stdout: run.stdout(), stderr: run.stderr(), file: work.readText("/result") };
      } finally {
        await sandbox.destroy();
      }
    }
    run().then(result => postMessage({ result }), error => postMessage({ error: String(error.stack || error) }));
  `, assets);

  const result = await page.evaluate(() => new Promise((resolve, reject) => {
    const worker = new Worker("/machine.mjs", { type: "module" });
    worker.onerror = (event) => reject(new Error(event.message));
    worker.onmessage = ({ data }) => {
      worker.terminate();
      if (data.error) reject(new Error(data.error));
      else resolve(data.result);
    };
  }));
  assert.equal(result.code, 0, result.stderr);
  assert.equal(result.stdout.trim(), "0-1");
  assert.equal(result.file, "from-hostfrom-agent");
});
