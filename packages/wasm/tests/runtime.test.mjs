import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { openDistroDisk } from "unkernel";
import { alpinePath } from "./alpine.mjs";
import {
  MemoryBlockStorage,
  MemoryShare,
  MemorySnapshotStore,
  MiB,
  NativeBridgeClient,
  Qcow2BlockDevice,
  Sandbox,
  SingleFileShare,
  createNativeBridgeNet,
  createNativeBridgeShare,
  createQcow2Image,
  openNativeNetworkSession,
} from "../dist/index.js";

const pkgDir = resolve(fileURLToPath(new URL("..", import.meta.url)));
const repoRoot = resolve(pkgDir, "../..");
const agentdPath = process.env.MSB_AGENTD_BIN ?? resolve(repoRoot, "build/agentd");

describe("@microsandbox/wasm", () => {
  it("universal entrypoints contain zero node:* imports (browser / iOS WKWebView safe)", async () => {
    for (const file of [
      "index.js",
      "catalog.js",
      "sandbox.js",
      "display.js",
      "builders.js",
      "errors.js",
      "resources.js",
      "exec.js",
      "fs.js",
      "p9-server.js",
      "initrd.js",
      "snapshot.js",
      "bridge.js",
      "qcow2.js",
      "images.js",
      "xterm.js",
      "next.js",
      "webview-host.js",
      "asyncify-jspi.js",
    ]) {
      const src = await readFile(resolve(pkgDir, "dist", file), "utf8");
      assert.doesNotMatch(src, /from\s+["']node:/, `unexpected node: import in dist/${file}`);
    }
  });

  it("Qcow2BlockDevice supports CoW writes and multi-layer backing chains in pure JS", () => {
    const encoder = new TextEncoder();
    const decoder = new TextDecoder();
    const virtualSize = 4 * 65536; // 256 KiB (4 clusters)

    const rawBase = new Uint8Array(virtualSize);
    rawBase.set(encoder.encode("BASE-CLUSTER-0"), 0);
    rawBase.set(encoder.encode("BASE-CLUSTER-1"), 65536);
    const baseDisk = {
      size: virtualSize,
      read(off, views) {
        let cur = off;
        for (const v of views) {
          v.set(rawBase.subarray(cur, cur + v.length));
          cur += v.length;
        }
      },
    };

    const midStorage = new MemoryBlockStorage();
    createQcow2Image(midStorage, virtualSize);
    const midDisk = new Qcow2BlockDevice(midStorage, { backing: baseDisk });
    midDisk.write(65536, [encoder.encode("MID--CLUSTER-1")]);
    midDisk.write(2 * 65536 + 100, [encoder.encode("MID-AT-C2")]);

    const midReopened = new Qcow2BlockDevice(new MemoryBlockStorage(midStorage.toBytes()), {
      readOnly: true,
      backing: baseDisk,
    });

    const headStorage = new MemoryBlockStorage();
    createQcow2Image(headStorage, virtualSize);
    const headDisk = new Qcow2BlockDevice(headStorage, { backing: midReopened });
    headDisk.write(65536 + 5, [encoder.encode("HEAD-1")]);
    headDisk.write(3 * 65536, [encoder.encode("HEAD-CLUSTER-3")]);

    const reopenedHead = new Qcow2BlockDevice(new MemoryBlockStorage(headStorage.toBytes()), {
      readOnly: true,
      backing: midReopened,
    });

    const c0 = new Uint8Array(14);
    reopenedHead.read(0, [c0]);
    assert.equal(decoder.decode(c0), "BASE-CLUSTER-0");

    const c1a = new Uint8Array(5);
    const c1b = new Uint8Array(6);
    reopenedHead.read(65536, [c1a, c1b]);
    assert.equal(decoder.decode(c1a), "MID--");
    assert.equal(decoder.decode(c1b), "HEAD-1");

    const c2 = new Uint8Array(9);
    reopenedHead.read(2 * 65536 + 100, [c2]);
    assert.equal(decoder.decode(c2), "MID-AT-C2");

    const c3 = new Uint8Array(14);
    reopenedHead.read(3 * 65536, [c3]);
    assert.equal(decoder.decode(c3), "HEAD-CLUSTER-3");
  });

  it("NativeBridgeClient proxies networking and filesystem shares for mobile WebViews", async () => {
    const handlers = new Set();
    const memory = new MemoryShare({ "hello.txt": "from-native\n" });
    const openHandles = new Map();
    let nextHandle = 1;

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

    // Readonly native bridge share rejects all mutating operations locally with EROFS.
    const roShare = createNativeBridgeShare(bridge, "ro-workspace", { readonly: true });
    await assert.rejects(() => roShare.mkdir(["sub"], 0o755), (err) => err.errno === 30);
    await assert.rejects(() => roShare.unlink(["hello.txt"], false), (err) => err.errno === 30);
    await assert.rejects(() => roShare.rename(["hello.txt"], ["x.txt"]), (err) => err.errno === 30);
    await assert.rejects(
      () =>
        roShare.open(["new.txt"], {
          read: false,
          write: true,
          create: true,
          truncate: false,
          append: false,
        }),
      (err) => err.errno === 30,
    );

    bridge.close();
  });

  it("createNativeBridgeNet buffers early events, awaits net.connected, and tracks asyncDrain accurately", async () => {
    const handlers = new Set();
    const sent = [];
    const emit = (msg) => {
      for (const fn of handlers) fn(msg);
    };

    let releaseConnectReply;
    const connectReplyReady = new Promise((r) => {
      releaseConnectReply = r;
    });

    const transport = {
      onMessage(fn) {
        handlers.add(fn);
        return () => handlers.delete(fn);
      },
      postMessage(req) {
        sent.push(req);
        if (req.method === "net.connect") {
          // Simulate host firing early `net.connected` and `net.data` BEFORE the `net.connect` reply arrives!
          queueMicrotask(() => {
            emit({ event: "net.connected", params: { connId: 42 } });
            emit({
              event: "net.data",
              params: { connId: 42, data: Buffer.from("EARLY-BANNER").toString("base64") },
            });
            void connectReplyReady.then(() => {
              emit({ id: req.id, result: { connId: 42, connected: false, asyncDrain: true } });
            });
          });
        } else if (req.method === "net.write") {
          queueMicrotask(() => emit({ id: req.id, result: {} }));
        } else {
          queueMicrotask(() => emit({ id: req.id, result: {} }));
        }
      },
    };

    const bridge = new NativeBridgeClient(transport);
    const net = createNativeBridgeNet(bridge);

    let connectedCount = 0;
    let received = "";
    let drainCount = 0;
    const conn = net.connect(
      { host: "127.0.0.1", port: 8080 },
      {
        onConnect() {
          connectedCount += 1;
        },
        onData(chunk) {
          received += new TextDecoder().decode(chunk);
        },
        onEnd() {},
        onDrain() {
          drainCount += 1;
        },
        onClose() {},
      },
    );

    // Queue write + pause before net.connect reply arrives.
    conn.write(new TextEncoder().encode("HELLO"));
    conn.pause();
    assert.equal(conn.buffered, 5);

    // Release net.connect reply and allow microtasks to flush.
    releaseConnectReply();
    await new Promise((r) => setTimeout(r, 15));

    assert.equal(connectedCount, 1);
    assert.equal(received, "EARLY-BANNER");
    // With asyncDrain=true, net.write reply must NOT decrement buffered or fire onDrain yet!
    assert.equal(conn.buffered, 5);
    assert.equal(drainCount, 0);
    assert.ok(sent.some((r) => r.method === "net.pause" && r.params.connId === 42));

    // Once native host emits net.drain, buffered drops to 0 and onDrain fires.
    emit({ event: "net.drain", params: { connId: 42 } });
    assert.equal(conn.buffered, 0);
    assert.equal(drainCount, 1);

    conn.end();
    await new Promise((r) => setTimeout(r, 10));
    assert.ok(sent.some((r) => r.method === "net.end" && r.params.connId === 42));
    bridge.close();
  });

  it("openNativeNetworkSession batches L2 TX frames, delivers early RX frames, and propagates validation errors", async () => {
    const handlers = new Set();
    const sent = [];
    const emit = (msg) => {
      for (const h of handlers) h(msg);
    };

    const bridge = new NativeBridgeClient({
      postMessage(req) {
        sent.push(req);
        if (req.method === "net.openSession") {
          const cfg = req.params.config;
          if (cfg && cfg.invalid) {
            queueMicrotask(() => emit({ id: req.id, error: { message: "invalid proxy address" } }));
            return;
          }
          queueMicrotask(() =>
            emit({
              id: req.id,
              result: {
                sessionId: 7,
                bootstrap: {
                  interface: "eth0",
                  macBytes: [0x02, 0x10, 0x20, 0x30, 0x40, 0x50],
                  mtu: 1500,
                  ipv4: {
                    address: "172.16.0.2",
                    addressOctets: [172, 16, 0, 2],
                    prefixLen: 30,
                    gateway: "172.16.0.1",
                    gatewayOctets: [172, 16, 0, 1],
                    dns: "172.16.0.1",
                    dnsOctets: [172, 16, 0, 1],
                  },
                },
              },
            }),
          );
        } else {
          queueMicrotask(() => emit({ id: req.id, result: {} }));
        }
      },
      onMessage(fn) {
        handlers.add(fn);
        return () => handlers.delete(fn);
      },
    });

    await assert.rejects(
      () => openNativeNetworkSession(bridge, { invalid: true }),
      /invalid proxy address/,
    );

    const session = await openNativeNetworkSession(bridge, { enabled: true });
    assert.ok(session);
    assert.equal(session.sessionId, 7);
    assert.deepEqual([...session.device.mac], [0x02, 0x10, 0x20, 0x30, 0x40, 0x50]);

    // Emit an early RX frame before kernel.attach() and verify delivery upon attach.
    emit({
      event: "net.rxFrames",
      params: { sessionId: 7, frames: [Buffer.from([1, 2, 3, 4]).toString("base64")] },
    });

    const received = [];
    session.device.attach({
      receiveFrame(frame) {
        received.push([...frame]);
      },
    });
    assert.deepEqual(received, [[1, 2, 3, 4]]);

    // Burst two guest TX frames in one turn and verify microtask batching into a single RPC.
    session.device.send(new Uint8Array([0xaa, 0xbb]));
    session.device.send(new Uint8Array([0xcc, 0xdd]));
    await new Promise((r) => setTimeout(r, 10));

    const txCalls = sent.filter((r) => r.method === "net.txFrames");
    assert.equal(txCalls.length, 1);
    assert.equal(txCalls[0].params.sessionId, 7);
    assert.equal(txCalls[0].params.frames.length, 2);

    session.device.close();
    await new Promise((r) => setTimeout(r, 10));
    assert.ok(sent.some((r) => r.method === "net.closeSession" && r.params.sessionId === 7));
    bridge.close();
  });

  it("validates framebuffer geometry", () => {
    for (const size of [{ width: 10.5, height: 50 }, { width: 800, height: 0 }, { width: 640, height: 480, dpi: -1 }]) {
      assert.throws(() => Sandbox.builder("fb-test").display(size), (err) => err?.code === "invalidConfig");
    }
  });

  for (const worker of [false, true]) {
    it(`reads guest pixels and delivers input (worker=${worker})`, { timeout: 30000 }, async () => {
      const path = await alpinePath();
      const modes = [];
      const opened = Promise.withResolvers();
      const tablet = Promise.withResolvers();
      const sb = await Sandbox.builder(worker ? "display-worker" : "display-inline")
        .agentd(await readFile(agentdPath))
        .imageWith((img) => img.blockDevice({ kind: "file", path, readOnly: true }))
        .worker(worker)
        .display({ width: 800, height: 600 })
        .onDisplay(mode => modes.push(mode))
        .onInput(state => {
          if (state.keyboard) opened.resolve();
          if (state.tablet) tablet.resolve();
        })
        .create();
      try {
        const screen = sb.display;
        assert.ok(screen);
        assert.equal(screen.mode, null);
        assert.equal(await screen.readFrame(), null);
        // Open the keyboard after writing a known XRGB pixel and keep the framebuffer
        // open while the host reads it. Linux arm64 input_event records are 24 bytes.
        const shell = await sb.shellStream(String.raw`exec 3>/dev/fb0
printf '\063\042\021\000' >&3
timeout 10 dd if=/dev/input/event0 bs=24 count=2 2>/dev/null`);
        const done = shell.collect();
        await opened.promise;
        assert.equal(screen.input.keyboard, true);
        assert.equal(modes[0].width, 800);
        const frame = await screen.readFrame();
        assert.equal(frame.height, 600);
        assert.deepEqual([...frame.data.subarray(0, 4)], [17, 34, 51, 255]);
        assert.equal(screen.key("Unidentified", true), false);
        assert.equal(screen.key("KeyA", true), true);
        screen.releaseAll();
        const result = await done;
        assert.equal(result.code, 0);
        const bytes = result.stdoutBytes();
        const record = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
        assert.equal(record.getUint16(16, true), 1); // EV_KEY
        assert.equal(record.getUint16(18, true), 30); // KEY_A
        assert.equal(record.getInt32(20, true), 1);

        const pointer = await sb.shellStream("timeout 10 dd if=/dev/input/event2 bs=24 count=5 2>/dev/null");
        const input = pointer.collect();
        await tablet.promise;
        assert.equal(screen.moveTo(0.25, 0.75), true);
        assert.equal(screen.button(0, true), true);
        screen.releaseAll();
        const events = (await input).stdoutBytes();
        const view = new DataView(events.buffer, events.byteOffset, events.length);
        assert.equal(view.getUint16(16, true), 3); // EV_ABS
        assert.equal(view.getInt32(20, true), 8192);
        assert.equal(view.getInt32(44, true), 24576);
        assert.equal(view.getUint16(3 * 24 + 18, true), 272); // BTN_LEFT
      } finally {
        await sb.destroy();
      }
    });
  }

  it("boots Sandbox with MemoryShare + SingleFileShare 9P mounts, runs shell+fs, and snapshots+restores", async () => {
    const agentdBytes = await readFile(agentdPath);
    const distroPath = await alpinePath();
    const rootDisk = await openDistroDisk(distroPath);
    const store = new MemorySnapshotStore();

    const runtimeShare = new MemoryShare({
      scripts: {
        "hello.sh": { data: "#!/bin/sh\necho hello-from-memory-msb\n", mode: 0o755 },
      },
    });
    const workShare = new MemoryShare({
      "seed.txt": "seeded-in-memory\n",
    });
    const cfgShare = new SingleFileShare("app.toml", "target = \"mobile\"\n", { readonly: true });

    const sandbox = await Sandbox.builder("msb-mobile-wasm")
      .agentd(agentdBytes)
      .imageWith((img) => img.blockDevice(rootDisk))
      .memory(MiB(256))
      .runtimeShare(runtimeShare)
      .snapshotStore(store)
      .volume("/workspace", (v) => v.share(workShare))
      .volume("/etc/app.toml", (v) => v.share(cfgShare, { singleFile: { filename: "app.toml" } }).readonly())
      .create();

    try {
      assert.equal(sandbox.display, undefined);
      // 1. Standard Sandbox.shell() + pure-memory 9P mounts.
      const out = await sandbox.shell(
        "set -e; hello.sh; cat /workspace/seed.txt; echo guest-wrote-it > /workspace/out.txt; cat /etc/app.toml; hostname",
      );
      assert.equal(out.code, 0, `stderr=${out.stderr()}`);
      assert.equal(out.success, true);
      assert.match(out.stdout(), /hello-from-memory-msb/);
      assert.match(out.stdout(), /seeded-in-memory/);
      assert.match(out.stdout(), /target = "mobile"/);
      assert.match(out.stdout(), /msb-mobile-wasm/);

      assert.equal(workShare.readText("/out.txt"), "guest-wrote-it\n");

      // 2. Standard Sandbox.fs() API parity: write, readToString, mkdir, stat, exists, list, copy, rename, remove, removeDir.
      const fs = sandbox.fs();
      await fs.mkdir("/tmp/sub");
      await fs.write("/tmp/sub/note.txt", "via-agentd-fs\n");
      assert.equal(await fs.exists("/tmp/sub/note.txt"), true);
      assert.equal(await fs.exists("/tmp/sub/missing.txt"), false);
      assert.equal(await fs.readToString("/tmp/sub/note.txt"), "via-agentd-fs\n");

      const meta = await fs.stat("/tmp/sub/note.txt");
      assert.equal(meta.kind, "file");
      assert.equal(meta.size, 14);

      const entries = await fs.list("/tmp/sub");
      assert.ok(entries.some((e) => e.path.endsWith("note.txt") && e.kind === "file"));

      await fs.copy("/tmp/sub/note.txt", "/tmp/sub/copied.txt");
      await fs.rename("/tmp/sub/copied.txt", "/tmp/sub/moved.txt");
      assert.equal(await fs.readToString("/tmp/sub/moved.txt"), "via-agentd-fs\n");
      await fs.remove("/tmp/sub/moved.txt");
      assert.equal(await fs.exists("/tmp/sub/moved.txt"), false);
      await fs.removeDir("/tmp/sub");
      assert.equal(await fs.exists("/tmp/sub"), false);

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

      // 4. Snapshot persistence -> stop -> cold Sandbox.restore() from SnapshotStore.
      const hbBefore = JSON.parse(runtimeShare.readText("/heartbeat.json")).heartbeat_seq;
      await fs.write("/tmp/survived.txt", "survived-mobile-suspend\n");
      const snapRes = await sandbox.snapshot("mobile-bg");
      assert.ok(
        snapRes.checkpoint.metadata.sizeBytes > 1024,
        `expected non-trivial snapshot, got ${snapRes.checkpoint.metadata.sizeBytes} bytes`,
      );
      const rawBytes = await store.load(snapRes.checkpoint.storeKey);
      assert.ok(rawBytes);
      await snapRes.snapshot.remove();
      await store.save("mobile-bg-cold", rawBytes);
      await sandbox.stop();

      const resumed = await Sandbox.restore("mobile-bg-cold")
        .name("msb-mobile-wasm")
        .rootDisk(rootDisk)
        .memory(MiB(256))
        .runtimeShare(runtimeShare)
        .snapshotStore(store)
        .volume("/workspace", (v) => v.share(workShare))
        .volume("/etc/app.toml", (v) => v.share(cfgShare, { singleFile: { filename: "app.toml" } }).readonly())
        .restore();
      try {
        const after = await resumed.shell(
          "set -e; cat /tmp/survived.txt; hello.sh; cat /workspace/out.txt; echo resumed-write > /workspace/after-resume.txt; cat /etc/app.toml",
        );
        assert.equal(after.code, 0, `stderr=${after.stderr()}`);
        assert.match(after.stdout(), /survived-mobile-suspend/);
        assert.match(after.stdout(), /hello-from-memory-msb/);
        assert.match(after.stdout(), /guest-wrote-it/);
        assert.match(after.stdout(), /target = "mobile"/);
        assert.equal(workShare.readText("/after-resume.txt"), "resumed-write\n");
        assert.equal(await resumed.fs().readToString("/tmp/survived.txt"), "survived-mobile-suspend\n");

        let hbAdvanced = false;
        for (let i = 0; i < 30; i++) {
          const hb = JSON.parse(runtimeShare.readText("/heartbeat.json"));
          if (hb.heartbeat_seq > hbBefore) {
            hbAdvanced = true;
            break;
          }
          await new Promise((r) => setTimeout(r, 100));
        }
        assert.equal(hbAdvanced, true, "expected /.msb/heartbeat.json to advance after resume");

        await resumed.stop();
      } catch (err) {
        resumed.vm.stop();
        throw err;
      }
    } finally {
      await rootDisk.close?.();
    }
  });
});
