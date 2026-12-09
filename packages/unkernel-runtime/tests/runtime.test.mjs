import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { fetchDistro, openDistroDisk } from "unkernel";
import {
  MemoryShare,
  MemorySnapshotStore,
  NativeBridgeClient,
  SingleFileShare,
  UnkernelSandbox,
  createNativeBridgeNet,
  createNativeBridgeShare,
} from "../dist/index.js";

const pkgDir = resolve(fileURLToPath(new URL("..", import.meta.url)));
const repoRoot = resolve(pkgDir, "../..");
const agentdPath = process.env.MSB_AGENTD_BIN ?? resolve(repoRoot, "build/agentd");

describe("@microsandbox/unkernel-runtime", () => {
  it("universal entrypoints contain zero node:* imports (browser / iOS WKWebView safe)", async () => {
    for (const file of ["index.js", "host.js", "p9-server.js", "initrd.js", "snapshot.js", "bridge.js"]) {
      const src = await readFile(resolve(pkgDir, "dist", file), "utf8");
      assert.doesNotMatch(src, /from\s+["']node:/, `unexpected node: import in dist/${file}`);
    }
  });

  it("NativeBridgeClient proxies networking and filesystem shares for mobile WebViews", async () => {
    const handlers = new Set();
    const memory = new MemoryShare({ "hello.txt": "from-native\n" });
    const openHandles = new Map();
    let nextHandle = 1;

    // Mock native Swift/Kotlin/Rust host handler on the other side of WKScriptMessageHandler.
    const transport = {
      onMessage(fn) {
        handlers.add(fn);
        return () => handlers.delete(fn);
      },
      postMessage(req) {
        const reply = (msg) => queueMicrotask(() => { for (const fn of handlers) fn(msg); });
        void (async () => {
          try {
            if (req.method === "net.lookup") {
              reply({ id: req.id, result: { addresses: ["1.2.3.4"] } });
            } else if (req.method === "net.connect") {
              reply({ id: req.id, result: { connId: 7 } });
            } else if (req.method === "net.write") {
              reply({ id: req.id, result: {} });
              // Echo back to the guest connection.
              reply({ event: "net.data", params: { connId: 7, data: req.params.data } });
              reply({ event: "net.end", params: { connId: 7 } });
            } else if (req.method === "fs.stat") {
              reply({ id: req.id, result: await memory.stat(req.params.parts) });
            } else if (req.method === "fs.open") {
              const handle = await memory.open(req.params.parts, req.params.opts);
              const handleId = nextHandle++;
              openHandles.set(handleId, handle);
              reply({ id: req.id, result: { handleId } });
            } else if (req.method === "fs.read") {
              const handle = openHandles.get(req.params.handleId);
              const bytes = await handle.read(req.params.offset, req.params.length);
              reply({ id: req.id, result: { data: Buffer.from(bytes).toString("base64") } });
            } else if (req.method === "fs.close") {
              await openHandles.get(req.params.handleId)?.close();
              openHandles.delete(req.params.handleId);
              reply({ id: req.id, result: {} });
            } else {
              reply({ id: req.id, result: {} });
            }
          } catch (err) {
            reply({ id: req.id, error: { message: err.message } });
          }
        })();
      },
    };

    const bridge = new NativeBridgeClient(transport);
    const net = createNativeBridgeNet(bridge);
    assert.deepEqual(await net.lookup("example.org"), ["1.2.3.4"]);

    const echoed = await new Promise((resolveDone) => {
      let received = "";
      const conn = net.connect({ host: "example.org", port: 80 }, {
        onConnect() { conn.write(new TextEncoder().encode("ping")); },
        onData(chunk) { received += new TextDecoder().decode(chunk); },
        onEnd() { resolveDone(received); },
        onDrain() {},
        onClose() {},
      });
    });
    assert.equal(echoed, "ping");

    const remoteShare = createNativeBridgeShare(bridge, "workspace");
    const st = await remoteShare.stat(["hello.txt"]);
    assert.equal(st.kind, "file");
    const fh = await remoteShare.open(["hello.txt"], {
      read: true, write: false, create: false, truncate: false, append: false,
    });
    const bytes = await fh.read(0, 64);
    await fh.close();
    assert.equal(new TextDecoder().decode(bytes), "from-native\n");
    bridge.close();
  });

  it("boots agentd with pure-Web-API MemoryShare + SingleFileShare 9P mounts, runs exec+fs, and suspends+resumes via SnapshotStore", async () => {
    const agentdBytes = await readFile(agentdPath);
    const distroPath = await fetchDistro("alpine");
    const rootDisk = await openDistroDisk(distroPath);

    const runtimeShare = new MemoryShare({
      scripts: {
        "hello.sh": { data: "#!/bin/sh\necho hello-from-memory-msb\n", mode: 0o755 },
      },
    });
    const workShare = new MemoryShare({
      "seed.txt": "seeded-in-memory\n",
    });
    const cfgShare = new SingleFileShare("app.toml", "target = \"mobile\"\n", { readonly: true });

    const bootOpts = {
      agentdBytes,
      rootDisk,
      memoryMiB: 256,
      hostname: "msb-mobile-wasm",
      runtimeShare,
      mounts: [
        { tag: "work", guestPath: "/workspace", share: workShare },
        { tag: "cfg0", guestPath: "/etc/app.toml", share: cfgShare, singleFile: { filename: "app.toml" }, readonly: true },
      ],
    };

    const sandbox = await UnkernelSandbox.boot(bootOpts);

    try {
      // 1. Exec + pure-memory 9P mounts (/.msb/scripts, /workspace rw, /etc/app.toml ro).
      const res = await sandbox.exec("/bin/sh", [
        "-c",
        "set -e; hello.sh; cat /workspace/seed.txt; echo guest-wrote-it > /workspace/out.txt; cat /etc/app.toml; hostname",
      ]);
      assert.equal(res.exitCode, 0, `stderr=${res.stderr}`);
      assert.match(res.stdout, /hello-from-memory-msb/);
      assert.match(res.stdout, /seeded-in-memory/);
      assert.match(res.stdout, /target = "mobile"/);
      assert.match(res.stdout, /msb-mobile-wasm/);

      // Guest write through 9P is immediately visible in the host MemoryShare.
      assert.equal(workShare.readText("/out.txt"), "guest-wrote-it\n");

      // 2. agentd fs protocol round-trip.
      await sandbox.fs.writeFile("/tmp/note.txt", "via-agentd-fs\n");
      assert.equal(await sandbox.fs.readText("/tmp/note.txt"), "via-agentd-fs\n");

      // 3. agentd heartbeat written back into /.msb MemoryShare.
      let sawHeartbeat = false;
      for (let i = 0; i < 30; i++) {
        if (runtimeShare.exists("/heartbeat.json")) {
          sawHeartbeat = true;
          break;
        }
        await new Promise((r) => setTimeout(r, 100));
      }
      assert.equal(sawHeartbeat, true, "expected /.msb/heartbeat.json in MemoryShare");

      // 4. Mobile background suspend -> SnapshotStore persistence + live resume!
      await sandbox.fs.writeFile("/tmp/survived.txt", "survived-mobile-suspend\n");
      const store = new MemorySnapshotStore();
      const { bytes } = await sandbox.suspend(store, "mobile-bg");
      assert.ok(bytes > 1024, `expected non-trivial snapshot, got ${bytes} bytes`);

      const resumed = await UnkernelSandbox.resume(bootOpts, store, "mobile-bg");
      try {
        const after = await resumed.exec("/bin/cat", ["/tmp/survived.txt"]);
        assert.equal(after.exitCode, 0, `stderr=${after.stderr}`);
        assert.equal(after.stdout, "survived-mobile-suspend\n");
        assert.equal(await resumed.fs.readText("/tmp/survived.txt"), "survived-mobile-suspend\n");

        const exit = await resumed.shutdown();
        assert.equal(exit.kind, "halt");
        assert.equal(exit.code, 0);
      } catch (err) {
        resumed.vm.stop();
        throw err;
      }
    } finally {
      await rootDisk.close?.();
    }
  });
});
