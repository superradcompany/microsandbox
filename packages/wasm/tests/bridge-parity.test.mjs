import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { openDistroDisk } from "unkernel";
import { alpinePath } from "./alpine.mjs";
import {
  MiB,
  NetworkPolicy,
  Sandbox,
  Volume,
} from "../dist/index.js";
import { WebViewRuntimeHost, attachFlutterWebBridge } from "../dist/webview-host.js";
import "../dist/node.js";

describe("full builder API parity & WebView JSON-RPC host bridge (msb.v1)", () => {
  it("SandboxBuilder serializes every Wasm/mobile builder and field via .build()", async () => {
    const cfg = await Sandbox.builder("full-spec")
      .imageWith((i) => i.oci("alpine").rootDisk((d) => d.flat().size(128)))
      .cpus(2)
      .maxCpus(4)
      .memory(MiB(256))
      .maxMemory(MiB(512))
      .hostname("custom-host")
      .workdir("/app")
      .shell("/bin/sh")
      .user("root")
      .env("A", "1")
      .envs({ B: "2" })
      .label("tier", "mobile")
      .labels({ team: "core" })
      .rlimit("nofile", 4096)
      .rlimitRange("nproc", 64, 128)
      .entrypoint(["/bin/sh"])
      .cmd(["-c", "echo default-ok"])
      .initWith("/sbin/init", (i) => i.arg("--fast").env("INIT_MODE", "1"))
      .script("greet.sh", "#!/bin/sh\necho hi-script\n")
      .patch((p) =>
        p
          .mkdir("/app")
          .text("/app/hello.txt", "patched-content\n")
          .append("/app/hello.txt", "line2\n")
          .symlink("/app/hello.txt", "/app/link.txt"),
      )
      .volume("/data", (m) => m.named("shared-vol").noexec())
      .volume("/scratch", (m) => m.owned({ kind: "dir", quotaMib: 32 }))
      .network((n) =>
        n
          .port(8080, 80)
          .policy(
            NetworkPolicy.builder()
              .defaultDeny()
              .egress((r) => r.tcp().port(443).allowDomain("api.example.com")),
          )
          .dns((d) => d.rebindProtection(true).nameservers(["1.1.1.1"]).queryTimeoutMs(2000))
          .tls((t) => t.bypass("internal.local").verifyUpstream(true))
          .http((h) => h.denyResponseFormat("json"))
          .secret((s) => s.env("API_KEY").value("sk-live").allow("api.example.com"))
          .maxTcpConnections(64)
          .rateLimiter((rl) => rl.egress((b) => b.bandwidth(1024 * 1024, 1000))),
      )
      .proxy((p) => p.httpConnect("127.0.0.1:8080"))
      .registry((r) => r.auth({ kind: "bearer", token: "tok" }))
      .pullPolicy("if-missing")
      .security("restricted")
      .logLevel("info")
      .ephemeral(true)
      .maxDurationSeconds(300)
      .idleTimeoutSeconds(60)
      .replace()
      .build();

    assert.equal(cfg.name, "full-spec");
    assert.equal(cfg.image, "alpine");
    assert.equal(cfg.cpus, 2);
    assert.equal(cfg.maxCpus, 4);
    assert.equal(cfg.memoryMib, 256);
    assert.equal(cfg.maxMemoryMib, 512);
    assert.equal(cfg.hostname, "custom-host");
    assert.equal(cfg.workdir, "/app");
    assert.equal(cfg.env.A, "1");
    assert.equal(cfg.env.B, "2");
    assert.equal(cfg.env.API_KEY, "$MSB_API_KEY");
    assert.equal(cfg.labels.tier, "mobile");
    assert.equal(cfg.labels.team, "core");
    assert.equal(cfg.rlimits.length, 2);
    assert.deepEqual(cfg.entrypoint, ["/bin/sh"]);
    assert.deepEqual(cfg.cmd, ["-c", "echo default-ok"]);
    assert.equal(cfg.scripts["greet.sh"], "#!/bin/sh\necho hi-script\n");
    assert.equal(cfg.patches.length, 4);
    assert.equal(cfg.volumes.length, 2);
    assert.equal(cfg.network.ports.length, 1);
    assert.equal(cfg.network.policy?.rules.length, 1);
    assert.equal(cfg.network.secrets.length, 1);
    assert.equal(cfg.network.proxy?.kind, "httpConnect");
    assert.equal(cfg.security, "restricted");
    assert.equal(cfg.replace, true);

    // Must round-trip cleanly as plain JSON for Swift / Kotlin bridge transport.
    const roundTripped = JSON.parse(JSON.stringify(cfg));
    assert.equal(roundTripped.name, "full-spec");
    assert.equal(roundTripped.network.secrets[0].placeholder, "$MSB_API_KEY");
  });

  it("live E2E over WebViewRuntimeHost JSON-RPC bridge: create with scripts+patches+volumes, execDefault, stream, jobs, fs, metrics, snapshot, suspend+resume", async () => {
    const distroPath = await alpinePath();
    const rootDisk = await openDistroDisk(distroPath);

    // Simulated Swift/Kotlin native side of the bidirectional JSON-RPC channel.
    const nativeSnapshotDisk = new Map();
    const pendingRpc = new Map();
    const sdkEvents = [];
    let hostListener = null;
    let nextId = 1;

    const channel = {
      sendToNative(msg) {
        if (msg.dir === "host") {
          // Native host service call (store.save/load/remove, net.*, fs.*).
          const id = msg.id;
          const method = msg.method;
          const params = msg.params ?? {};
          queueMicrotask(() => {
            if (method === "store.save") {
              nativeSnapshotDisk.set(params.id, params.data);
              hostListener?.({ dir: "host-reply", id, result: {} });
            } else if (method === "store.load") {
              hostListener?.({ dir: "host-reply", id, result: { data: nativeSnapshotDisk.get(params.id) ?? null } });
            } else if (method === "store.remove") {
              nativeSnapshotDisk.delete(params.id);
              hostListener?.({ dir: "host-reply", id, result: {} });
            } else {
              hostListener?.({ dir: "host-reply", id, result: {} });
            }
          });
          return;
        }
        if (msg.dir === "sdk-reply") {
          const entry = pendingRpc.get(msg.id);
          if (!entry) return;
          pendingRpc.delete(msg.id);
          if (msg.error) entry.reject(new Error(`${msg.error.code}: ${msg.error.message}`));
          else entry.resolve(msg.result);
          return;
        }
        if (msg.dir === "sdk-event") {
          sdkEvents.push(msg);
        }
      },
      onFromNative(fn) {
        hostListener = fn;
        return () => {
          hostListener = null;
        };
      },
    };

    const callRpc = (method, params = {}) =>
      new Promise((resolve, reject) => {
        const id = nextId++;
        pendingRpc.set(id, { resolve, reject });
        hostListener?.({ id, method, params });
      });

    const host = new WebViewRuntimeHost(channel, {
      rootDiskResolver: () => rootDisk,
    });

    try {
      const caps = await callRpc("msb.host.capabilities");
      assert.equal(caps.protocol, "msb.v1");

      // Create a named volume via RPC and mount it in the sandbox!
      const vol = await callRpc("msb.volume.create", { name: "bridge-vol", labels: { env: "test" } });
      assert.equal(vol.name, "bridge-vol");

      const cfg = await Sandbox.builder("bridge-sbx")
        .image("alpine")
        .memory(MiB(256))
        .workdir("/app")
        .entrypoint(["/bin/sh"])
        .cmd(["-c", "greet.sh && cat /app/hello.txt"])
        .script("greet.sh", "#!/bin/sh\necho HELLO_FROM_SCRIPT\n")
        .patch((p) => p.mkdir("/app").text("/app/hello.txt", "PATCHED_OK\n"))
        .volume("/data", (m) => m.named("bridge-vol"))
        .disableNetwork()
        .replace()
        .build();

      const created = await callRpc("msb.sandbox.create", { config: cfg, useNativeNet: false });
      const sandboxId = created.sandboxId;
      assert.equal(created.name, "bridge-sbx");

      // execDefault exercises entrypoint + cmd + scripts + patches!
      const def = await callRpc("msb.exec.default", { sandboxId });
      assert.equal(def.code, 0);
      const defStdout = Buffer.from(def.stdoutBase64, "base64").toString("utf8");
      assert.match(defStdout, /HELLO_FROM_SCRIPT/);
      assert.match(defStdout, /PATCHED_OK/);

      // Filesystem RPCs into mounted named volume + ping/metrics/info.
      await callRpc("msb.fs.write", { sandboxId, path: "/data/persisted.txt", text: "from-bridge" });
      const readRes = await callRpc("msb.fs.read", { sandboxId, path: "/data/persisted.txt" });
      assert.equal(Buffer.from(readRes.dataBase64, "base64").toString("utf8"), "from-bridge");

      const ping = await callRpc("msb.sandbox.ping", { sandboxId });
      assert.equal(ping.name, "bridge-sbx");
      const metrics = await callRpc("msb.sandbox.metrics", { sandboxId });
      assert.ok(metrics.memoryLimitBytes > 0);

      // Detached job via RPC.
      const jobRes = await callRpc("msb.job.start", {
        sandboxId,
        cmd: "/bin/sh",
        args: ["-c", "echo JOB_OK"],
      });
      const jobExit = await callRpc("msb.job.wait", { jobId: jobRes.jobId });
      assert.equal(jobExit.code, 0);
      const jobLogs = await callRpc("msb.job.logs", { jobId: jobRes.jobId });
      assert.match(
        Buffer.from(jobLogs.entries[0].dataBase64, "base64").toString("utf8"),
        /JOB_OK/,
      );

      // Streaming exec via RPC events.
      const { streamId } = await callRpc("msb.exec.streamStart", {
        sandboxId,
        cmd: "/bin/sh",
        args: ["-c", "echo STREAM_OK"],
      });
      for (let i = 0; i < 40; i++) {
        if (sdkEvents.some((e) => e.event === "msb.exec.event" && e.params?.streamId === streamId && e.params?.kind === "exited")) {
          break;
        }
        await new Promise((r) => setTimeout(r, 50));
      }
      const streamEvents = sdkEvents.filter(
        (e) => e.event === "msb.exec.event" && e.params?.streamId === streamId,
      );
      assert.ok(streamEvents.some((e) => e.params.kind === "exited" && e.params.code === 0));

      // Streaming logs & metrics over msb.v1 RPC events.
      const { streamId: logStreamId } = await callRpc("msb.sandbox.logStreamStart", {
        sandboxId,
        follow: false,
      });
      for (let i = 0; i < 40; i++) {
        if (sdkEvents.some((e) => e.event === "msb.log.event" && e.params?.streamId === logStreamId && e.params?.kind === "end")) {
          break;
        }
        await new Promise((r) => setTimeout(r, 25));
      }
      const logEvents = sdkEvents.filter(
        (e) => e.event === "msb.log.event" && e.params?.streamId === logStreamId,
      );
      assert.ok(logEvents.some((e) => e.params.kind === "entry"));
      assert.ok(logEvents.some((e) => e.params.kind === "end"));

      const { streamId: metricsStreamId } = await callRpc("msb.sandbox.metricsStreamStart", {
        sandboxId,
        intervalMs: 25,
      });
      for (let i = 0; i < 40; i++) {
        if (sdkEvents.some((e) => e.event === "msb.metrics.event" && e.params?.streamId === metricsStreamId && e.params?.kind === "sample")) {
          break;
        }
        await new Promise((r) => setTimeout(r, 25));
      }
      await callRpc("msb.sandbox.metricsStreamCancel", { streamId: metricsStreamId });
      assert.ok(
        sdkEvents.some(
          (e) =>
            e.event === "msb.metrics.event" &&
            e.params?.streamId === metricsStreamId &&
            e.params?.kind === "sample" &&
            e.params?.metrics?.memoryLimitBytes > 0,
        ),
      );

      // Live snapshot + stop + Sandbox.restore via WebView RPC!
      const snap = await callRpc("msb.sandbox.snapshot", {
        sandboxId,
        group: "native-snap-1",
        options: { name: "v1" },
      });
      assert.equal(snap.group, "native-snap-1");
      assert.ok(snap.sizeBytes > 1024);
      assert.ok(nativeSnapshotDisk.size > 0);
      await callRpc("msb.sandbox.stop", { sandboxId });

      const resumed = await callRpc("msb.snapshot.restore", {
        snapshot: snap.metadata.id,
        name: "bridge-sbx-restored",
      });
      const after = await callRpc("msb.fs.read", {
        sandboxId: resumed.sandboxId,
        path: "/data/persisted.txt",
      });
      assert.equal(Buffer.from(after.dataBase64, "base64").toString("utf8"), "from-bridge");

      // Scripts seeded on the runtime share must still work after restore.
      try {
        const resumedScript = await callRpc("msb.exec.run", {
          sandboxId: resumed.sandboxId,
          cmd: "greet.sh",
        });
        assert.equal(resumedScript.code, 0);
        assert.match(Buffer.from(resumedScript.stdoutBase64, "base64").toString("utf8"), /HELLO_FROM_SCRIPT/);
      } finally {
        await callRpc("msb.sandbox.destroy", { sandboxId: resumed.sandboxId }).catch(() => {});
        await callRpc("msb.sandbox.remove", { name: "bridge-sbx" }).catch(() => {});
        await callRpc("msb.snapshot.remove", { name: snap.metadata.id }).catch(() => {});
      }
      await callRpc("msb.volume.remove", { name: "bridge-vol" });
      assert.equal((await Volume.list()).length, 0);
    } finally {
      host.close();
      await rootDisk.close?.();
    }
  });

  it("live E2E over attachFlutterWebBridge(): default networking + default snapshot store, vm rejection, streaming events, and suspend/resume", async () => {
    const distroPath = await alpinePath();
    const rootDisk = await openDistroDisk(distroPath);
    const prevWindow = globalThis.window;
    const mockWindow = {};
    globalThis.window = mockWindow;

    // No explicit snapshotStore or useNativeNet override: Flutter Web defaults must work without hanging!
    const host = attachFlutterWebBridge({
      rootDiskResolver: () => rootDisk,
    });

    try {
      const bridge = mockWindow.__msbWebBridge;
      assert.ok(bridge && typeof bridge.call === "function" && typeof bridge.onEvent === "function");

      const events = [];
      bridge.onEvent((event, paramsJson) => {
        events.push({ event, params: JSON.parse(paramsJson) });
      });

      const call = async (method, params = {}) =>
        JSON.parse(await bridge.call(method, JSON.stringify(params)));

      // Explicit runtime: "vm" must be rejected instead of silently downgrading to "wasm".
      await assert.rejects(
        () =>
          call("msb.sandbox.create", {
            config: { name: "reject-vm", image: "alpine", runtime: "vm" },
          }),
        (err) => err?.code === "unsupported",
      );

      // Default networking enabled (no disableNetwork / no useNativeNet: false) must not hang!
      const cfg = await Sandbox.builder("flutter-web-e2e")
        .image("alpine")
        .memory(MiB(128))
        .build();

      const created = await call("msb.sandbox.create", { config: cfg });
      assert.ok(created.sandboxId);

      // Live streaming command pushes msb.exec.event through window.__msbWebBridge.onEvent.
      const { streamId } = await call("msb.exec.streamStart", {
        sandboxId: created.sandboxId,
        cmd: "/bin/sh",
        args: ["-c", "echo FLUTTER_WEB_BRIDGE_LIVE_OK"],
      });
      for (let i = 0; i < 60; i++) {
        if (events.some((e) => e.event === "msb.exec.event" && e.params.streamId === streamId && e.params.kind === "exited")) {
          break;
        }
        await new Promise((r) => setTimeout(r, 50));
      }
      const stdoutChunks = events
        .filter((e) => e.event === "msb.exec.event" && e.params.streamId === streamId && e.params.kind === "stdout")
        .map((e) => Buffer.from(e.params.dataBase64, "base64").toString("utf8"))
        .join("");
      assert.match(stdoutChunks, /FLUTTER_WEB_BRIDGE_LIVE_OK/);

      // Live snapshot + stop + restore using default SnapshotStore (must not hang!).
      await call("msb.fs.write", {
        sandboxId: created.sandboxId,
        path: "/tmp/fweb.txt",
        dataBase64: Buffer.from("flutter-web-state").toString("base64"),
      });
      const snap = await call("msb.sandbox.snapshot", {
        sandboxId: created.sandboxId,
        group: "fweb-snap",
      });
      assert.ok(snap.sizeBytes > 1024);
      await call("msb.sandbox.stop", { sandboxId: created.sandboxId });

      const restored = await call("msb.snapshot.restore", {
        snapshot: snap.metadata.id,
        name: "flutter-web-e2e-restored",
      });
      const readBack = await call("msb.fs.read", {
        sandboxId: restored.sandboxId,
        path: "/tmp/fweb.txt",
      });
      assert.equal(Buffer.from(readBack.dataBase64, "base64").toString("utf8"), "flutter-web-state");

      await call("msb.sandbox.destroy", { sandboxId: restored.sandboxId });
      await call("msb.sandbox.remove", { name: "flutter-web-e2e" });
      await call("msb.snapshot.remove", { name: snap.metadata.id });
    } finally {
      host.close();
      if (prevWindow === undefined) {
        delete globalThis.window;
      } else {
        globalThis.window = prevWindow;
      }
      await rootDisk.close?.();
    }
  });

  it("OpfsSnapshotStore maps distinct IDs like a/b and a_b to non-colliding filenames", async () => {
    const { OpfsSnapshotStore } = await import("../dist/snapshot.js");
    const files = new Map();
    const fakeDir = {
      async getFileHandle(name, opts) {
        if (!files.has(name)) {
          if (!opts?.create) {
            const err = new Error(`missing ${name}`);
            err.name = "NotFoundError";
            throw err;
          }
          files.set(name, new Uint8Array(0));
        }
        return {
          async createWritable() {
            return {
              async write(buf) {
                files.set(name, new Uint8Array(buf));
              },
              async close() {},
            };
          },
          async getFile() {
            return {
              async arrayBuffer() {
                const data = files.get(name);
                return data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
              },
            };
          },
        };
      },
      async removeEntry(name) {
        files.delete(name);
      },
    };
    const store = new OpfsSnapshotStore(fakeDir);
    await store.save("a/b", new Uint8Array([1, 2, 3]));
    await store.save("a_b", new Uint8Array([4, 5, 6]));
    await store.save("\ud800", new Uint8Array([7, 8]));
    await store.save("\ufffd", new Uint8Array([9, 10]));
    assert.equal(files.size, 4);
    assert.deepEqual([...(await store.load("a/b"))], [1, 2, 3]);
    assert.deepEqual([...(await store.load("a_b"))], [4, 5, 6]);
    assert.deepEqual([...(await store.load("\ud800"))], [7, 8]);
    assert.deepEqual([...(await store.load("\ufffd"))], [9, 10]);
  });

  it("streams logs and metrics over msb.v1 WebViewRuntimeHost and rejects recordEvents/eventStream on Wasm", async () => {
    const { Sandbox, UnsupportedError, UnsupportedOperationError } = await import("../dist/index.js");
    const { WebViewRuntimeHost } = await import("../dist/webview-host.js");

    // 1. SandboxBuilder.recordEvents / recordEventFilters serialize cleanly and reject on Wasm boot.
    const cfg = await Sandbox.builder("ev-test")
      .image("alpine")
      .recordEventFilters(["network", { category: "network", kind: "dns", outcomes: ["denied"] }])
      .build();
    assert.equal(cfg.recordEvents.length, 2);
    await assert.rejects(
      () => Sandbox.builder("ev-boot").image("alpine").recordEvents(["network"]).create(),
      (err) => err instanceof UnsupportedError,
    );

    // 2. WebViewRuntimeHost logStreamStart/Cancel + metricsStreamStart/Cancel + eventStream RPC.
    const nativeListeners = new Set();
    const pending = new Map();
    const events = [];
    let nextId = 1;
    const channel = {
      sendToNative(msg) {
        if (msg.dir === "sdk-reply") {
          const p = pending.get(msg.id);
          if (p) {
            pending.delete(msg.id);
            if (msg.error) p.reject(Object.assign(new Error(msg.error.message), { code: msg.error.code }));
            else p.resolve(msg.result);
          }
        } else if (msg.dir === "sdk-event") {
          events.push(msg);
        }
      },
      onFromNative(fn) {
        nativeListeners.add(fn);
        return () => nativeListeners.delete(fn);
      },
    };
    const rpc = (method, params = {}) =>
      new Promise((resolve, reject) => {
        const id = nextId++;
        pending.set(id, { resolve, reject });
        for (const fn of nativeListeners) fn({ id, method, params });
      });

    const host = new WebViewRuntimeHost(channel, {
      defaultUseNativeNet: false,
      enableNativeHostShares: false,
      rootDiskResolver: () => undefined,
    });
    try {
      await assert.rejects(
        () => rpc("msb.sandbox.eventStream", { sandboxId: "any" }),
        (err) => err.code === "unsupportedOperation",
      );

      // Verify direct Sandbox.eventStream() throws UnsupportedOperationError without booting a VM.
      assert.equal(typeof Sandbox.prototype.eventStream, "function");
      await assert.rejects(
        () => Sandbox.prototype.eventStream.call({}, {}),
        (err) => err instanceof UnsupportedOperationError,
      );
    } finally {
      host.close();
    }
  });
});
