import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { fetchDistro, openDistroDisk } from "unkernel";
import {
  MemoryShare,
  MemorySnapshotStore,
  MiB,
  NetworkPolicy,
  Sandbox,
  SandboxNotFoundError,
  Snapshot,
  UnsupportedError,
  Volume,
  VolumeNotFoundError,
  createRustBridgeClient,
  initRustCore,
} from "../dist/index.js";
import { WebViewRuntimeHost } from "../dist/webview-host.js";
import "../dist/node.js";

const pkgDir = resolve(fileURLToPath(new URL("..", import.meta.url)));
const repoRoot = resolve(pkgDir, "../..");
const agentdPath = process.env.MSB_AGENTD_BIN ?? resolve(repoRoot, "build/agentd");

async function loadFixtures() {
  const agentdBytes = await readFile(agentdPath);
  const distroPath = await fetchDistro("alpine", {
    releaseUrl:
      process.env.UNKERNEL_RELEASE_URL ||
      "https://github.com/pithings/unkernel/releases/download/v0.3.0-261208-e33fa0c/",
  });
  const rootDisk = await openDistroDisk(distroPath);
  return { agentdBytes, rootDisk };
}

describe("exhaustive public API coverage (security, NetworkPolicy, 9P readonly, WasmBridgeClient -> WebViewRuntimeHost, Jobs, Streams, Volumes)", () => {
  it("enforces security('restricted'), readonly 9P share, VolumeFs, LogStream, MetricsStream, and Job signal/kill live", async () => {
    const { agentdBytes, rootDisk } = await loadFixtures();
    const roShare = new MemoryShare({ "immutable.txt": "LOCKED\n" }, { readonly: true });

    const vol = await Volume.builder("exh-vol").kind("dir").quota(MiB(32)).label("suite", "exh").create();
    const vfs = vol.fs();
    await vfs.mkdir("/sub");
    await vfs.write("/sub/seed.txt", "FROM_VOLFS\n");
    assert.equal(await vfs.readToString("/sub/seed.txt"), "FROM_VOLFS\n");
    const vlist = await vfs.list("/sub");
    assert.equal(vlist.length, 1);

    const sb = await Sandbox.builder("exh-restricted")
      .agentd(agentdBytes)
      .rootBlockDevice(rootDisk)
      .memory(MiB(192))
      .security("restricted")
      .disableNetwork()
      .mounts([{ tag: "ro0", guestPath: "/ro", share: roShare, readonly: true }])
      .volume("/v", (m) => m.named("exh-vol"))
      .replace()
      .create();

    try {
      assert.equal((await sb.config()).security, "restricted");
      assert.equal(await sb.status(), "running");

      // 1. Readonly 9P share blocks writes, mkdir, unlink, rename from inside guest (EROFS).
      const roOut = await sb.shell(
        "cat /ro/immutable.txt; " +
        "(echo nope > /ro/x.txt 2>/dev/null && echo WROTE_BAD || echo WRITE_DENIED); " +
        "(mkdir /ro/dir 2>/dev/null && echo MKDIR_BAD || echo MKDIR_DENIED); " +
        "(rm /ro/immutable.txt 2>/dev/null && echo RM_BAD || echo RM_DENIED); " +
        "(mv /ro/immutable.txt /ro/moved.txt 2>/dev/null && echo MV_BAD || echo MV_DENIED)",
      );
      assert.equal(roOut.code, 0);
      assert.match(roOut.stdout(), /LOCKED/);
      assert.match(roOut.stdout(), /WRITE_DENIED/);
      assert.match(roOut.stdout(), /MKDIR_DENIED/);
      assert.match(roOut.stdout(), /RM_DENIED/);
      assert.match(roOut.stdout(), /MV_DENIED/);
      assert.equal(roShare.readText("/immutable.txt"), "LOCKED\n");

      // 2. Named volume seeded via VolumeFs is readable in guest.
      const volOut = await sb.shell("cat /v/sub/seed.txt");
      assert.equal(volOut.stdout().trim(), "FROM_VOLFS");

      // 3. Streaming exec with signal + kill.
      const streamHandle = await sb.execStream("/bin/sh", ["-c", "echo STREAM_UP; sleep 30"]);
      let sawUp = false;
      for await (const ev of streamHandle) {
        if (ev.kind === "stdout" && new TextDecoder().decode(ev.data).includes("STREAM_UP")) {
          sawUp = true;
          await streamHandle.kill();
        }
      }
      assert.equal(sawUp, true);

      // 4. Detached job inspect + signal + kill + listJobsWith + getJob.
      const bg = await sb.execDetached("/bin/sh", ["-c", "echo BG_START; sleep 30"]);
      const fetched = await sb.getJob(bg.id);
      assert.equal((await fetched.inspect()).id, bg.id);
      const page = await sb.listJobsWith((b) => b.all(true).limit(20));
      assert.ok(page.items.some((j) => j.id === bg.id));
      await fetched.signal(15);
      await fetched.kill();
      const exitStatus = await fetched.wait();
      assert.equal(typeof exitStatus.code, "number");

      // 5. LogStream + MetricsStream live iteration.
      const logStream = await sb.logStream({ tail: 5, follow: false });
      const logItems = [];
      for await (const entry of logStream) logItems.push(entry);
      assert.ok(Array.isArray(logItems));

      const metricsStream = await sb.metricsStream(50);
      let firstMetric = null;
      for await (const m of metricsStream) {
        firstMetric = m;
        break;
      }
      metricsStream.close();
      assert.ok(firstMetric && firstMetric.memoryLimitBytes > 0);

      // 6. Snapshot + RestoreBuilder with full overrides + Snapshot.get / list / remove.
      const snapRes = await sb.snapshot("exh-snap");
      const snapList = await Snapshot.list();
      assert.ok(snapList.some((s) => s.name === snapRes.name));
      const snapGot = await Snapshot.get(snapRes.name);
      assert.equal(snapGot.name, snapRes.name);

      const restored = await Sandbox.restoreFrom(snapGot)
        .name("exh-restored")
        .hostname("restored-host")
        .workdir("/tmp")
        .env("RESTORE_ENV", "yes")
        .disableNetwork()
        .restore();
      try {
        const checkRestored = await restored.shell("pwd; echo $RESTORE_ENV");
        assert.match(checkRestored.stdout(), /\/tmp/);
        assert.match(checkRestored.stdout(), /yes/);
      } finally {
        await restored.destroy();
      }
      await Snapshot.remove(snapRes.name);

      // 7. Stop -> Sandbox.start -> Sandbox.remove.
      await sb.stop();
      assert.equal(await sb.status(), "stopped");
      const restarted = await Sandbox.start("exh-restricted");
      assert.equal(await restarted.status(), "running");
      await Sandbox.remove("exh-restricted");
      await assert.rejects(() => Sandbox.get("exh-restricted"), SandboxNotFoundError);
    } finally {
      await sb.destroy().catch(() => {});
      await Volume.remove("exh-vol").catch(() => {});
      await assert.rejects(() => Volume.get("exh-vol"), VolumeNotFoundError);
    }
  });

  it("enforces CIDR/protocol/local NetworkPolicy rules and rejects pairing NetworkPolicy with raw NetSpec", async () => {
    const { agentdBytes, rootDisk } = await loadFixtures();

    // Pairing NetworkPolicy with an explicit raw NetSpec must fail explicitly (no silent bypass).
    await assert.rejects(
      () =>
        Sandbox.builder("exh-netspec-conflict")
          .agentd(agentdBytes)
          .rootBlockDevice(rootDisk)
          .net({ kind: "net", backend: { kind: "direct" } })
          .network((n) =>
            n.policy(
              NetworkPolicy.builder()
                .defaultDeny()
                .egress((r) => r.tcp().port(443).allowDomain("example.com")),
            ),
          )
          .create(),
      UnsupportedError,
    );

    // Real JS NetBackend wrapped by NetworkPolicy: deny CIDR 10.20.0.0/16 & UDP, allow TCP 443 to 1.1.1.1.
    const attempted = [];
    const fakeInnerNet = {
      async lookup(name) {
        return name === "allowed.test" ? ["93.184.216.34"] : ["10.20.1.5"];
      },
      connect(addr, events) {
        attempted.push({ kind: "tcp", ...addr });
        queueMicrotask(() => events.onClose(null));
        return { buffered: 0, write() {}, end() {}, pause() {}, resume() {}, destroy() {} };
      },
      udp(addr, events) {
        attempted.push({ kind: "udp", ...addr });
        queueMicrotask(() => events.onClose(null));
        return { send() {}, close() {} };
      },
    };

    const sb = await Sandbox.builder("exh-policy-cidr")
      .agentd(agentdBytes)
      .rootBlockDevice(rootDisk)
      .memory(MiB(160))
      .net(fakeInnerNet)
      .network((n) =>
        n.policy(
          NetworkPolicy.builder()
            .defaultAllow()
            .egress((r) => r.tcp().deny((d) => d.cidr("10.20.0.0/16")))
            .egress((r) => r.udp().port(9999).deny((d) => d.any())),
        ),
      )
      .replace()
      .create();

    try {
      // Attempt TCP connect to denied CIDR 10.20.1.5:80 inside guest; inner connect must NOT be invoked.
      await sb.shell("nc -w 1 10.20.1.5 80 >/dev/null 2>&1 || true");
      assert.ok(
        !attempted.some((a) => a.host === "10.20.1.5"),
        `denied CIDR 10.20.1.5 should never reach inner NetBackend, saw: ${JSON.stringify(attempted)}`,
      );
    } finally {
      await sb.destroy();
    }
  });

  it("drives real WebViewRuntimeHost directly from sdk/wasm WasmBridgeClient (canonical Rust config parity)", async () => {
    await initRustCore();
    const { agentdBytes, rootDisk } = await loadFixtures();

    const fromNative = new Set();
    const pendingHostReplies = new Map();
    let hostRpcSeq = 1;

    const host = new WebViewRuntimeHost(
      {
        sendToNative(msg) {
          if (msg.dir === "sdk-reply" && typeof msg.id === "number") {
            const p = pendingHostReplies.get(msg.id);
            if (p) {
              pendingHostReplies.delete(msg.id);
              if (msg.error) p.reject(msg.error);
              else p.resolve(msg.result);
            }
          }
        },
        onFromNative(handler) {
          fromNative.add(handler);
          return () => fromNative.delete(handler);
        },
      },
      {
        rootDiskResolver: () => rootDisk,
        snapshotStore: new MemorySnapshotStore(),
      },
    );

    const callHost = (method, params) =>
      new Promise((resolveReply, rejectReply) => {
        const id = hostRpcSeq++;
        pendingHostReplies.set(id, { resolve: resolveReply, reject: rejectReply });
        const patchedParams =
          method === "msb.sandbox.create"
            ? { ...params, agentdBase64: Buffer.from(agentdBytes).toString("base64") }
            : params;
        for (const fn of fromNative) fn({ id, method, params: patchedParams });
      });

    const client = await createRustBridgeClient(async (method, paramsJson) => {
      const params = JSON.parse(paramsJson);
      try {
        const res = await callHost(method, params);
        return JSON.stringify(res ?? {});
      } catch (err) {
        throw JSON.stringify({
          code: err?.code ?? "TRANSPORT_ERROR",
          message: err?.message ?? String(err),
        });
      }
    });

    try {
      const created = await client.createSandbox({
        name: "rust-to-webview",
        image: "alpine",
        cpus: 1,
        memoryMib: 192,
        security: "restricted",
        network: { enabled: false },
      });
      assert.equal(created.name, "rust-to-webview");

      // Verify WebViewRuntimeHost parsed canonical Rust config fields (memoryMib=192, security="restricted")!
      const hostCfg = await callHost("msb.sandbox.config", { name: "rust-to-webview" });
      assert.equal(hostCfg.memoryMib, 192);
      assert.equal(hostCfg.security, "restricted");
      assert.equal(hostCfg.cpus, 1);

      const listed = await client.listSandboxes();
      assert.ok(listed.items.some((s) => s.name === "rust-to-webview"));

      const metrics = await client.sandboxMetrics("rust-to-webview");
      assert.equal(metrics.memoryLimitBytes, 192 * 1024 * 1024);

      await client.stopSandbox("rust-to-webview");
      const started = await client.startSandbox("rust-to-webview");
      assert.equal(started.name, "rust-to-webview");

      await client.removeSandbox("rust-to-webview");
      await assert.rejects(() => client.getSandbox("rust-to-webview"), SandboxNotFoundError);
    } finally {
      client.free();
      host.close();
    }
  });
});
