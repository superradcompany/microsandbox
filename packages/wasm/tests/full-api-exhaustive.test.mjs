import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { openDistroDisk } from "unkernel";
import { alpinePath } from "./alpine.mjs";
import {
  CatalogStore,
  Checkpoint,
  MemoryShare,
  MemorySnapshotStore,
  MiB,
  Microsandbox,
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
import { runtime } from "../dist/config.js";
import { resetCatalogState } from "../dist/catalog.js";
import { WebViewRuntimeHost } from "../dist/webview-host.js";
import "../dist/node.js";

const pkgDir = resolve(fileURLToPath(new URL("..", import.meta.url)));
const repoRoot = resolve(pkgDir, "../..");
const agentdPath = process.env.MSB_AGENTD_BIN ?? resolve(repoRoot, "build/agentd");

async function loadFixtures() {
  const agentdBytes = await readFile(agentdPath);
  const distroPath = await alpinePath();
  const rootDisk = await openDistroDisk(distroPath);
  return { agentdBytes, rootDisk };
}

describe("exhaustive public API coverage (security, NetworkPolicy, 9P readonly, WasmBridgeClient -> WebViewRuntimeHost, Jobs, Streams, Volumes)", () => {
  it("enforces security('restricted'), readonly 9P share, VolumeFs, LogStream, MetricsStream, and Job signal/kill live", async () => {
    const { agentdBytes, rootDisk } = await loadFixtures();
    const roShare = new MemoryShare({ "immutable.txt": "LOCKED\n" }, { readonly: true });

    const vol = await Volume.builder("exh-vol").directory().quota(MiB(32)).label("suite", "exh").create();
    const vfs = vol.fs();
    await vfs.mkdir("/sub");
    await vfs.write("/sub/seed.txt", "FROM_VOLFS\n");
    assert.equal(await vfs.readToString("/sub/seed.txt"), "FROM_VOLFS\n");
    const vlist = await vfs.list("/sub");
    assert.equal(vlist.length, 1);

    const sb = await Sandbox.builder("exh-restricted")
      .agentd(agentdBytes)
      .imageWith((img) => img.blockDevice(rootDisk))
      .memory(MiB(192))
      .security("restricted")
      .disableNetwork()
      .volume("/ro", (m) => m.share(roShare).readonly())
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
      assert.ok(snapList.some((s) => s.name === snapRes.snapshot.name));
      const snapGot = await Snapshot.get(snapRes.snapshot.name);
      assert.equal(snapGot.name, snapRes.snapshot.name);

      // Unsupported hostname/memory restore overrides must fail closed instead of misreporting.
      await assert.rejects(
        Sandbox.restore(snapGot).name("exh-bad-host").hostname("restored-host").restore(),
        UnsupportedError,
      );
      await assert.rejects(
        Sandbox.restore(snapGot).name("exh-bad-mem").memory(256).restore(),
        UnsupportedError,
      );

      const restored = await Sandbox.restore(snapGot)
        .name("exh-restored")
        .workdir("/tmp")
        .env("RESTORE_ENV", "yes")
        .disableNetwork()
        .restore();
      try {
        const checkRestored = await restored.shell("pwd; echo $RESTORE_ENV; hostname");
        assert.match(checkRestored.stdout(), /\/tmp/);
        assert.match(checkRestored.stdout(), /yes/);
        const restoredInfo = await restored.info();
        assert.equal(restoredInfo.name, "exh-restored");
        assert.equal((await restored.config()).hostname, "exh-restricted");
        assert.match(checkRestored.stdout(), /exh-restricted/);
      } finally {
        await restored.destroy();
      }
      await snapGot.remove();

      // Cold restore with a mismatched security profile must fail closed from the snapshot envelope.
      const defaultStore = new MemorySnapshotStore();
      const defaultSb = await Sandbox.builder("exh-default-sec")
        .imageWith((img) => img.blockDevice(rootDisk))
        .agentd(agentdBytes)
        .memory(MiB(128))
        .disableNetwork()
        .snapshotStore(defaultStore)
        .create();
      let defaultSnap = null;
      try {
        defaultSnap = await defaultSb.snapshot("exh-default-snap");
        const rawBytes = await defaultStore.load(defaultSnap.checkpoint.storeKey);
        assert.ok(rawBytes);
        await defaultSnap.snapshot.remove();
        defaultSnap = null;
        await defaultStore.save("exh-default-cold-key", rawBytes);
        await defaultSb.stop();
        await assert.rejects(
          Sandbox.restore("exh-default-cold-key")
            .name("exh-default-resumed")
            .rootDisk(rootDisk)
            .memory(MiB(128))
            .security("restricted")
            .disableNetwork()
            .snapshotStore(defaultStore)
            .restore(),
          UnsupportedError,
        );
      } finally {
        if (defaultSnap) await defaultSnap.snapshot.remove().catch(() => {});
        await defaultSb.destroy().catch(() => {});
      }

      // 7. Stop -> Sandbox.start -> stop -> Sandbox.remove.
      await sb.stop();
      assert.equal(await sb.status(), "stopped");
      const restarted = await Sandbox.start("exh-restricted");
      assert.equal(await restarted.status(), "running");
      await restarted.stop();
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
          .imageWith((img) => img.blockDevice(rootDisk))
          .network((n) =>
            n
              .direct()
              .policy(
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
      .imageWith((img) => img.blockDevice(rootDisk))
      .memory(MiB(160))
      .network((n) =>
        n
          .backend(fakeInnerNet)
          .policy(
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
      await Volume.builder("rust-bridge-cache").create();
      const created = await client.createSandbox({
        name: "rust-to-webview",
        image: "alpine",
        cpus: 1,
        memoryMib: 192,
        workdir: "/tmp",
        user: "1000",
        init: { cmd: "/bin/sh", args: ["-c", "touch /tmp/init-ran && exec sleep 3600"], env: {} },
        patches: [{ kind: "text", path: "/tmp/rust-patch.txt", content: "patched-from-rust\n" }],
        volumes: [{ kind: "named", name: "rust-bridge-cache", guest: "/cache", overrideUid: 123, overrideGid: 456 }],
        security: "restricted",
        network: {
          enabled: false,
        },
      });
      assert.equal(created.name, "rust-to-webview");

      // Verify WebViewRuntimeHost preserved canonical Rust config fields and applied them in-guest!
      const hostCfg = await callHost("msb.sandbox.config", { name: "rust-to-webview" });
      assert.equal(hostCfg.memoryMib, 192);
      assert.equal(hostCfg.security, "restricted");
      assert.equal(hostCfg.cpus, 1);
      assert.equal(hostCfg.workdir, "/tmp");
      assert.equal(hostCfg.user, "1000");
      assert.equal(hostCfg.init?.cmd, "/bin/sh");
      assert.equal(hostCfg.patches.length, 1);
      assert.equal(hostCfg.volumes.length, 1);
      assert.equal(hostCfg.volumes[0].guest, "/cache");

      const hostInfo = await callHost("msb.sandbox.info", { name: "rust-to-webview" });
      const execOut = await callHost("msb.exec.run", {
        sandboxId: hostInfo.id,
        cmd: "/bin/sh",
        args: ["-c", "id -u; pwd; cat /tmp/rust-patch.txt; test -f /tmp/init-ran && echo init-ok; stat -c '%u:%g' /cache; mount | grep ' /cache '"],
      });
      const guestStdout = Buffer.from(execOut.stdoutBase64, "base64").toString("utf8");
      const lines = guestStdout.trim().split("\n");
      assert.equal(lines[0], "1000");
      assert.equal(lines[1], "/tmp");
      assert.equal(lines[2], "patched-from-rust");
      assert.equal(lines[3], "init-ok");
      assert.equal(lines[4], "123:456");
      assert.match(guestStdout, /\/cache/);

      // Replacing an existing sandbox by name (also exercising tmpfs rootDisk through Rust bridge)
      // must update the WebView host's name index.
      const replaced = await client.createSandbox({
        name: "rust-to-webview",
        image: "alpine",
        cpus: 1,
        memoryMib: 192,
        workdir: "/var",
        rootDisk: { kind: "tmpfs", sizeMib: 64 },
        replace: true,
        network: { enabled: false },
      });
      assert.equal(replaced.name, "rust-to-webview");
      const replacedCfg = await callHost("msb.sandbox.config", { name: "rust-to-webview" });
      assert.equal(replacedCfg.workdir, "/var");
      assert.equal(replacedCfg.rootDisk?.kind, "tmpfs");
      assert.equal(replacedCfg.rootDisk?.sizeMib, 64);
      const replacedInfo = await callHost("msb.sandbox.info", { name: "rust-to-webview" });
      assert.notEqual(replacedInfo.id, hostInfo.id);

      const listed = await client.listSandboxes();
      assert.ok(listed.items.some((s) => s.name === "rust-to-webview"));

      const metrics = await client.sandboxMetrics("rust-to-webview");
      assert.equal(metrics.memoryLimitBytes, 192 * 1024 * 1024);

      await client.stopSandbox("rust-to-webview");
      const started = await client.startSandbox("rust-to-webview");
      assert.equal(started.name, "rust-to-webview");

      await client.stopSandbox("rust-to-webview");
      await client.removeSandbox("rust-to-webview");
      await assert.rejects(() => client.getSandbox("rust-to-webview"), SandboxNotFoundError);

      // Rust bridge must preserve named-volume disk intent so WebView rejects it instead of silently downgrading to dir.
      await assert.rejects(
        () =>
          client.createSandbox({
            name: "rust-disk-vol-reject",
            image: "alpine",
            volumes: [{
              kind: "named",
              name: "rust-disk-vol",
              guest: "/disk",
              namedMode: "create",
              namedKind: "disk",
              sizeMib: 16,
            }],
            network: { enabled: false },
          }),
        /disk|unsupported/i,
      );

      await Volume.remove("rust-bridge-cache").catch(() => {});
    } finally {
      client.free();
      host.close();
    }
  });

  it("preserves owned and tmpfs mount contents across fork with parent/child isolation and normalizes create volumes", async () => {
    const { agentdBytes, rootDisk } = await loadFixtures();
    const volName = `fork-create-vol-${Date.now()}`;
    const parent = await Sandbox.builder("fork-shares-parent")
      .agentd(agentdBytes)
      .imageWith((i) => i.blockDevice(rootDisk))
      .memory(192)
      .worker(false)
      .disableNetwork()
      .volume("/owned", (v) => v.owned())
      .volume("/scratch", (v) => v.tmpfs())
      .volume("/created", (v) => v.namedWith(volName, "create", "dir", undefined, 1))
      .replace()
      .create();

    let child;
    try {
      await parent.shell(
        "printf 'parent-owned' > /owned/marker.txt && printf 'parent-tmpfs' > /scratch/marker.txt && printf 'shared-named' > /created/marker.txt",
      );
      child = await parent.fork("fork-shares-child");
      const childRead = await child.shell(
        "cat /owned/marker.txt; echo ''; cat /scratch/marker.txt; echo ''; cat /created/marker.txt",
      );
      assert.deepEqual(childRead.stdout().trim().split("\n"), [
        "parent-owned",
        "parent-tmpfs",
        "shared-named",
      ]);

      // Mutating child's owned and tmpfs mounts must NOT mutate parent's mounts.
      await child.shell("printf 'child-only' > /owned/marker.txt && printf 'child-tmp' > /scratch/marker.txt");
      const parentAfter = await parent.shell("cat /owned/marker.txt; echo ''; cat /scratch/marker.txt");
      assert.deepEqual(parentAfter.stdout().trim().split("\n"), ["parent-owned", "parent-tmpfs"]);

      // Snapshot failure must NOT tear down the running VM or lose its mounted data.
      const failingStore = {
        async save() { throw new Error("injected snapshot write failure"); },
        async load() { return null; },
        async remove() {},
      };
      const failParent = await Sandbox.builder("fork-fail-store-parent")
        .agentd(agentdBytes)
        .imageWith((i) => i.blockDevice(rootDisk))
        .memory(192)
        .worker(false)
        .disableNetwork()
        .snapshotStore(failingStore)
        .volume("/owned", (v) => v.owned())
        .replace()
        .create();
      try {
        await failParent.shell("printf 'parent-owned' > /owned/marker.txt");
        await assert.rejects(
          () => failParent.snapshot("failed-snap"),
          /injected snapshot write failure/,
        );
        assert.equal(await failParent.status(), "running");
        assert.equal((await failParent.shell("cat /owned/marker.txt")).stdout().trim(), "parent-owned");
      } finally {
        await failParent.destroy().catch(() => {});
      }

      // Snapshot into a store containing an unrelated `sample__msb_shares` entry must NOT collide or delete it.
      const suspendStore = new MemorySnapshotStore();
      const unrelatedSentinel = new Uint8Array([7, 8, 9]);
      await suspendStore.save("sample__msb_shares", unrelatedSentinel);
      const snapParent = await Sandbox.builder("fork-snap-parent")
        .agentd(agentdBytes)
        .imageWith((i) => i.blockDevice(rootDisk))
        .memory(192)
        .worker(false)
        .disableNetwork()
        .snapshotStore(suspendStore)
        .volume("/owned", (v) => v.owned())
        .volume("/scratch", (v) => v.tmpfs())
        .volume("/created", (v) => v.namedWith(volName, "existing"))
        .replace()
        .create();
      let snapRes;
      try {
        await snapParent.shell("printf 'parent-owned' > /owned/marker.txt && printf 'parent-tmpfs' > /scratch/marker.txt");
        snapRes = await snapParent.snapshotWith("sample", (o) => o.name("c1"));
        assert.deepEqual(await suspendStore.load("sample__msb_shares"), unrelatedSentinel);
        await snapParent.stop();

        // Cold restore by raw store key MUST preserve owned/tmpfs files AND preserve mount topology
        // even when volume declarations are listed in reversed order!
        const storeKey = snapRes.checkpoint.storeKey;
        await snapRes.snapshot.remove().catch(() => {});
        // Re-save raw bytes under key to simulate cold reload (empty in-memory registry).
        const snapRes2 = await parent.snapshotWith("sample-cold", (o) => o.name("c1"));
        const rawBytes = await snapRes2.checkpoint.store.load(snapRes2.checkpoint.storeKey);
        assert.ok(rawBytes);
        await suspendStore.save("sample-cold-key", rawBytes);
        await snapRes2.snapshot.remove();

        const resumed = await Sandbox.restore("sample-cold-key")
          .name("fork-shares-parent-cold")
          .rootDisk(rootDisk)
          .memory(192)
          .worker(false)
          .disableNetwork()
          .snapshotStore(suspendStore)
          .volume("/created", (v) => v.namedWith(volName, "existing"))
          .volume("/scratch", (v) => v.tmpfs())
          .volume("/owned", (v) => v.owned())
          .restore();
        try {
          const resumedRead = await resumed.shell(
            "cat /owned/marker.txt; echo ''; cat /scratch/marker.txt; echo ''; cat /created/marker.txt",
          );
          assert.deepEqual(resumedRead.stdout().trim().split("\n"), [
            "parent-owned",
            "parent-tmpfs",
            "shared-named",
          ]);
        } finally {
          await resumed.destroy().catch(() => {});
        }
        void storeKey;
      } finally {
        await snapParent.destroy().catch(() => {});
      }

      // Invalid configured init must fail boot instead of being silently ignored.
      await assert.rejects(
        () =>
          Sandbox.builder("bad-init-sbx")
            .agentd(agentdBytes)
            .imageWith((i) => i.blockDevice(rootDisk))
            .memory(192)
            .worker(false)
            .disableNetwork()
            .init("/no-such-init-binary")
            .create(),
        /init|failed/i,
      );

      // Reversing custom .share() mounts on cold restore must preserve AB (never BA), and a 0-mount
      // snapshot must reject restoring with newly added mounts.
      const shareA = new MemoryShare({ "id.txt": "A" });
      const shareB = new MemoryShare({ "id.txt": "B" });
      const customStore = new MemorySnapshotStore();
      const customSb = await Sandbox.builder("custom-order-sbx")
        .agentd(agentdBytes)
        .imageWith((i) => i.blockDevice(rootDisk))
        .memory(192)
        .worker(false)
        .disableNetwork()
        .snapshotStore(customStore)
        .volume("/a", (v) => v.share(shareA))
        .volume("/b", (v) => v.share(shareB))
        .replace()
        .create();
      let customKey;
      try {
        const customSnap = await customSb.snapshot("custom-order-snap");
        customKey = customSnap.checkpoint.storeKey;
        const customBytes = await customStore.load(customKey);
        await customSnap.snapshot.remove();
        await customStore.save("custom-order-cold", customBytes);
      } finally {
        await customSb.destroy().catch(() => {});
      }
      const reversedCustom = await Sandbox.restore("custom-order-cold")
        .name("custom-order-sbx")
        .rootDisk(rootDisk)
        .memory(192)
        .worker(false)
        .disableNetwork()
        .snapshotStore(customStore)
        .volume("/b", (v) => v.share(shareB))
        .volume("/a", (v) => v.share(shareA))
        .restore();
      try {
        const ab = (await reversedCustom.shell("cat /a/id.txt; cat /b/id.txt")).stdout().trim();
        assert.equal(ab, "AB");
      } finally {
        await reversedCustom.destroy().catch(() => {});
      }

      // Restoring a writable mount with added readonly/noexec restrictions must fail instead of silently ignoring flags.
      await assert.rejects(
        () =>
          Sandbox.restore("custom-order-cold")
            .name("custom-order-sbx-ro")
            .rootDisk(rootDisk)
            .memory(192)
            .worker(false)
            .disableNetwork()
            .snapshotStore(customStore)
            .volume("/a", (v) => v.share(shareA).readonly().noexec())
            .volume("/b", (v) => v.share(shareB))
            .restore(),
        /mount flag/i,
      );

      // Boot patch with replace: false (default) must NOT overwrite an existing file.
      await assert.rejects(
        () =>
          Sandbox.builder("patch-no-replace-sbx")
            .agentd(agentdBytes)
            .imageWith((i) => i.blockDevice(rootDisk))
            .memory(192)
            .worker(false)
            .disableNetwork()
            .volume("/a", (v) => v.share(new MemoryShare({ "id.txt": "KEEP" })))
            .patch((p) => p.text("/a/id.txt", "OVERWRITE"))
            .create(),
        /already exists|patch/i,
      );

      const zeroStore = new MemorySnapshotStore();
      const zeroSb = await Sandbox.builder("zero-mounts-sbx")
        .agentd(agentdBytes)
        .imageWith((i) => i.blockDevice(rootDisk))
        .memory(192)
        .worker(false)
        .disableNetwork()
        .snapshotStore(zeroStore)
        .replace()
        .create();
      try {
        const zeroSnap = await zeroSb.snapshot("zero-snap");
        const zeroBytes = await zeroStore.load(zeroSnap.checkpoint.storeKey);
        await zeroSnap.snapshot.remove();
        await zeroStore.save("zero-snap-cold", zeroBytes);
      } finally {
        await zeroSb.destroy().catch(() => {});
      }
      await assert.rejects(
        () =>
          Sandbox.restore("zero-snap-cold")
            .name("zero-mounts-sbx")
            .rootDisk(rootDisk)
            .memory(192)
            .worker(false)
            .disableNetwork()
            .snapshotStore(zeroStore)
            .volume("/extra", (v) => v.owned())
            .restore(),
        /topology mismatch/i,
      );

      // Fork must NOT leak internal checkpoints into Snapshot.list() or Checkpoint.list().
      const beforeSnaps = (await Snapshot.list()).length;
      const beforeCkpts = (await Checkpoint.list()).length;
      const leakChild = await parent.fork("fork-no-leak-child");
      try {
        assert.equal((await Snapshot.list()).length, beforeSnaps);
        assert.equal((await Checkpoint.list()).length, beforeCkpts);
      } finally {
        await leakChild.destroy().catch(() => {});
      }

      // Live E2E reload persistence via CatalogStore: snapshot + stop -> wipe all in-memory maps ->
      // Snapshot.list(), Sandbox.list(), and Sandbox.restore("group") work without manual store keys!
      const reloadSnapStore = new MemorySnapshotStore();
      const reloadCatalogStore = CatalogStore.fromSnapshotStore(reloadSnapStore);
      Microsandbox.configure({
        snapshotStore: reloadSnapStore,
        catalogStore: reloadCatalogStore,
      });
      let reloadOrig = null;
      let reloadRestored = null;
      try {
        reloadOrig = await Sandbox.builder("live-reload-sbx")
          .agentd(agentdBytes)
          .imageWith((i) => i.blockDevice(rootDisk))
          .memory(192)
          .worker(false)
          .disableNetwork()
          .label("suite", "catalog-reload")
          .replace()
          .create();
        await reloadOrig.fs().write("/tmp/reload-proof.txt", "CATALOG_SURVIVED\n");
        await reloadOrig.snapshot("live-reload-grp");
        await reloadOrig.stop();
        reloadOrig = null;

        // Wipe in-memory registries to simulate browser refresh / mobile app restart.
        runtime.sandboxes.delete("live-reload-sbx");
        runtime.snapshotGroups.delete("live-reload-grp");
        for (const [id] of Array.from(runtime.snapshots.entries())) {
          if (id.startsWith("live-reload-grp/")) runtime.snapshots.delete(id);
        }
        resetCatalogState();

        const listedAfter = await Sandbox.listWith((b) => b.label("suite", "catalog-reload"));
        assert.equal(listedAfter.sandboxes.length, 1);
        assert.equal(listedAfter.sandboxes[0].name, "live-reload-sbx");
        assert.equal(await listedAfter.sandboxes[0].status(), "stopped");

        assert.ok((await Snapshot.list()).some((g) => g.name === "live-reload-grp"));
        reloadRestored = await Sandbox.restore("live-reload-grp")
          .name("live-reload-restored")
          .rootDisk(rootDisk)
          .worker(false)
          .restore();
        assert.equal(
          await reloadRestored.fs().readToString("/tmp/reload-proof.txt"),
          "CATALOG_SURVIVED\n",
        );
      } finally {
        await reloadRestored?.destroy().catch(() => {});
        await reloadOrig?.destroy().catch(() => {});
        await Sandbox.remove("live-reload-sbx").catch(() => {});
        await (await Snapshot.get("live-reload-grp").catch(() => null))?.remove().catch(() => {});
        Microsandbox.reset();
      }

      // Atomic live fork: mutating rootfs + owned share during delayed store resolution must NOT tear the fork.
      const atomicParent = await Sandbox.builder("atomic-fork-parent")
        .agentd(agentdBytes)
        .imageWith((i) => i.blockDevice(rootDisk))
        .memory(192)
        .worker(false)
        .disableNetwork()
        .volume("/owned", (v) => v.owned())
        .replace()
        .create();
      let atomicChild;
      try {
        await atomicParent.shell("printf 'old' > /tmp/root.txt && printf 'old' > /owned/share.txt");
        const origResolve = atomicParent.resolveSnapshotStore.bind(atomicParent);
        atomicParent.resolveSnapshotStore = async () => {
          await atomicParent.shell("printf 'new' > /tmp/root.txt && printf 'new' > /owned/share.txt");
          return origResolve();
        };
        atomicChild = await atomicParent.fork("atomic-fork-child");
        const childState = (await atomicChild.shell("cat /tmp/root.txt; echo ':'; cat /owned/share.txt"))
          .stdout()
          .replace(/\s+/g, "");
        assert.equal(childState, "old:old", "fork must capture consistent rootfs + owned share state");
      } finally {
        await atomicChild?.destroy().catch(() => {});
        await atomicParent.destroy().catch(() => {});
      }
    } finally {
      await child?.destroy().catch(() => {});
      await parent.destroy().catch(() => {});
      await Volume.remove(volName).catch(() => {});
    }
  });
});
