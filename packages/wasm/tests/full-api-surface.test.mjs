// Exhaustive live-VM API surface test suite for `@microsandbox/wasm`.
// Exercises every builder, lifecycle, exec, streaming, fs, volume, job, network,
// policy, snapshot, fork, suspend/resume, hotplug, and error path against real
// Alpine Linux + `agentd` instances.

import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { openDistroDisk } from "unkernel";

import {
  ExecTimeoutError,
  MemoryShare,
  SnapshotStore,
  MiB,
  NetworkPolicy,
  NoDefaultCommandError,
  Sandbox,
  SandboxAlreadyExistsError,
  SandboxNotFoundError,
  SingleFileShare,
  Snapshot,
  Volume,
} from "../dist/index.js";
import { NodeFsShare } from "../dist/node.js";

const ALPINE_EROFS =
  process.env.MSB_WASM_ALPINE_EROFS ||
  join(process.env.HOME || "", ".cache/unkernel/v0.3.0-261208-e33fa0c/alpine.erofs");

const HAS_ALPINE = (() => {
  try {
    return readFileSync(ALPINE_EROFS).length > 0;
  } catch {
    return false;
  }
})();

async function openAlpine() {
  return openDistroDisk(ALPINE_EROFS);
}

test.describe("full @microsandbox/wasm live API surface", { skip: !HAS_ALPINE }, () => {
  test("1. lifecycle, registry, scripts, all 6 patches, exec/execWith/execDefault/stream/PTY/timeout, fs, and observability", async () => {
    const disk = await openAlpine();
    const tmpHost = mkdtempSync(join(tmpdir(), "msb-full-api-"));
    writeFileSync(join(tmpHost, "from-host.txt"), "HOST_DATA\n");
    const singleShare = new SingleFileShare("hello.conf", new TextEncoder().encode("k=v\n"));
    const memShare = new MemoryShare({ "seed.txt": "MEM_SEED\n" });

    let sb = null;
    try {
      const vol = await Volume.builder("full-api-vol")
        .kind("dir")
        .quota(MiB(64))
        .label("suite", "full-api")
        .create();
      assert.equal(vol.name, "full-api-vol");
      assert.equal(Object.fromEntries((await vol.info()).labels).suite, "full-api");
      assert.ok((await Volume.list()).some((v) => v.name === "full-api-vol"));
      assert.equal((await Volume.get("full-api-vol")).name, "full-api-vol");

      sb = await Sandbox.builder("full-api-sbx")
        .imageWith((img) => img.blockDevice(disk))
        .cpus(1)
        .maxCpus(2)
        .memory(MiB(128))
        .maxMemory(MiB(256))
        .hostname("full-api-host")
        .workdir("/work")
        .shell("/bin/sh")
        .env("BASE_ENV", "hello-env")
        .envs({ EXTRA_ENV: "extra-val" })
        .label("tier", "test")
        .entrypoint(["/bin/sh"])
        .cmd(["-c", "echo DEFAULT_CMD:$BASE_ENV"])
        .script("myscript", "#!/bin/sh\necho SCRIPT_OK:$1\n")
        .scripts({ secondscript: "#!/bin/sh\necho SECOND_OK\n" })
        .patch((p) =>
          p
            .mkdir("/work", { mode: 0o755 })
            .mkdir("/patches/sub", { mode: 0o755 })
            .text("/patches/hello.txt", "LINE1\n", { mode: 0o644 })
            .append("/patches/hello.txt", "LINE2\n")
            .file("/patches/raw.bin", new Uint8Array([0x41, 0x42, 0x43]), { mode: 0o644 })
            .text("/patches/to-remove.txt", "bye")
            .remove("/patches/to-remove.txt")
            .symlink("/patches/hello.txt", "/patches/link.txt", { replace: true }),
        )
        .volume("/mnt/named", (m) => m.named("full-api-vol"))
        .volume("/mnt/named-ro", (m) => m.named("full-api-vol").readonly())
        .volume("/mnt/owned", (m) => m.owned())
        .volume("/mnt/tmpd", (m) => m.tmpfs())
        .volume("/mnt/hostbind", (m) => m.bind(tmpHost))
        .hostShareResolver((hostPath, readonly) => new NodeFsShare(hostPath, { readonly }))
        .volume("/mnt/mem", (m) => m.share(memShare))
        .volume("/etc/hello.conf", (m) => m.share(singleShare, { singleFile: { filename: "hello.conf" } }))
        .disableNetwork()
        .replace()
        .create();

      // Registry & lifecycle queries
      assert.equal((await Sandbox.get("full-api-sbx")).id, sb.id);
      assert.equal((await Sandbox.getRunning("full-api-sbx")).id, sb.id);
      assert.ok((await Sandbox.list()).items.some((i) => i.name === "full-api-sbx"));
      const same = await Sandbox.builder("full-api-sbx").imageWith((img) => img.blockDevice(disk)).connectOrCreate();
      assert.equal(same.id, sb.id);
      await assert.rejects(
        () => Sandbox.builder("full-api-sbx").imageWith((img) => img.blockDevice(disk)).disableNetwork().create(),
        SandboxAlreadyExistsError,
      );
      await assert.rejects(() => Sandbox.get("does-not-exist"), SandboxNotFoundError);

      // Info / status / config / ping / touch / metrics / logs
      const info = await sb.info();
      assert.equal(info.hostname, "full-api-host");
      assert.equal(info.status, "running");
      assert.equal(info.labels.tier, "test");
      assert.equal(await sb.status(), "running");
      assert.equal((await sb.config()).hostname, "full-api-host");

      const ping = await sb.ping();
      assert.equal(ping.name, "full-api-sbx");
      assert.ok(ping.latencyMs >= 0);

      const t1 = await sb.touch();
      const t2 = await sb.touch();
      assert.equal(t2.activitySeq, t1.activitySeq + 1);

      const metrics = await sb.metrics();
      assert.equal(metrics.memoryLimitBytes, 128 * 1024 * 1024);
      assert.ok(Number.isInteger(metrics.uptimeMs));

      const mStream = await sb.metricsStream(20);
      let sampled = null;
      for await (const m of mStream) {
        sampled = m;
        mStream.close();
      }
      assert.ok(sampled && sampled.memoryLimitBytes > 0);

      // Exec default + scripts + all 6 patches
      const def = await sb.execDefault();
      assert.equal(def.code, 0);
      assert.equal(def.stdout().trim(), "DEFAULT_CMD:hello-env");

      const sc1 = await sb.exec("myscript", ["arg42"]);
      assert.equal(sc1.stdout().trim(), "SCRIPT_OK:arg42");
      const sc2 = await sb.exec("secondscript");
      assert.equal(sc2.stdout().trim(), "SECOND_OK");

      const patchCheck = await sb.shell(
        "cat /patches/hello.txt && cat /patches/raw.bin && echo '' && readlink /patches/link.txt && test ! -e /patches/to-remove.txt && echo REMOVED_OK",
      );
      assert.equal(patchCheck.code, 0);
      assert.match(patchCheck.stdout(), /LINE1\nLINE2/);
      assert.match(patchCheck.stdout(), /ABC/);
      assert.match(patchCheck.stdout(), /\/patches\/hello\.txt/);
      assert.match(patchCheck.stdout(), /REMOVED_OK/);

      // execWith: args, cwd, env, stdinBytes, timeout
      const ew = await sb.execWith("/bin/sh", (b) =>
        b.args(["-c", "pwd; echo $FOO; cat"]).cwd("/patches/sub").env("FOO", "bar").stdinBytes("FROM_STDIN\n"),
      );
      assert.equal(ew.code, 0);
      assert.match(ew.stdout(), /\/patches\/sub/);
      assert.match(ew.stdout(), /bar/);
      assert.match(ew.stdout(), /FROM_STDIN/);

      await assert.rejects(
        () => sb.execWith("/bin/sh", (b) => b.args(["-c", "sleep 5"]).timeoutMilliseconds(200)),
        ExecTimeoutError,
      );

      // execStreamWith: interactive stdin + close + exit
      const stream = await sb.execStreamWith("/bin/sh", (b) =>
        b.args(["-c", "read line && echo GOT:$line"]).tty(false),
      );
      const stdin = await stream.takeStdin();
      assert.ok(stdin);
      await stdin.write("hello-stream\n");
      await stdin.close();
      let streamOut = "";
      let streamCode = -1;
      for await (const ev of stream) {
        if (ev.kind === "stdout") streamOut += new TextDecoder().decode(ev.data);
        if (ev.kind === "exited") streamCode = ev.code;
      }
      assert.equal(streamCode, 0);
      assert.match(streamOut, /GOT:hello-stream/);

      // execStreamWith: PTY + resize + kill
      const ptyStream = await sb.execStreamWith("/bin/sh", (b) =>
        b.args(["-c", "sleep 30"]).tty(true).ttySize(24, 80),
      );
      await ptyStream.resize(40, 120);
      await ptyStream.kill();
      let ptyExited = false;
      for await (const ev of ptyStream) {
        if (ev.kind === "exited") ptyExited = true;
      }
      assert.ok(ptyExited);

      // Volumes & mounts (named, readonly EROFS, owned, tmpfs, bind hostshare, MemoryShare, SingleFileShare)
      const mountCheck = await sb.shell(
        [
          "echo NAMED_VAL > /mnt/named/file.txt",
          "cat /mnt/named-ro/file.txt",
          "(echo fail > /mnt/named-ro/ro.txt 2>/dev/null && echo RO_BROKEN || echo RO_ENFORCED)",
          "echo OWNED_OK > /mnt/owned/a.txt && cat /mnt/owned/a.txt",
          "echo TMPFS_OK > /mnt/tmpd/t.txt && cat /mnt/tmpd/t.txt",
          "cat /mnt/hostbind/from-host.txt",
          "echo FROM_GUEST > /mnt/hostbind/from-guest.txt",
          "cat /mnt/mem/seed.txt",
          "cat /etc/hello.conf",
        ].join(" && "),
      );
      assert.equal(mountCheck.code, 0, mountCheck.stderr());
      assert.match(mountCheck.stdout(), /NAMED_VAL/);
      assert.match(mountCheck.stdout(), /RO_ENFORCED/);
      assert.match(mountCheck.stdout(), /OWNED_OK/);
      assert.match(mountCheck.stdout(), /TMPFS_OK/);
      assert.match(mountCheck.stdout(), /HOST_DATA/);
      assert.match(mountCheck.stdout(), /MEM_SEED/);
      assert.match(mountCheck.stdout(), /k=v/);
      assert.equal(readFileSync(join(tmpHost, "from-guest.txt"), "utf8").trim(), "FROM_GUEST");

      // Full SandboxFsOps CRUD + streams
      const fs = sb.fs();
      await fs.mkdir("/work/fsdir");
      await fs.write("/work/fsdir/a.txt", "ALPHA");
      assert.equal(await fs.exists("/work/fsdir/a.txt"), true);
      assert.equal(await fs.readToString("/work/fsdir/a.txt"), "ALPHA");
      const st = await fs.stat("/work/fsdir/a.txt");
      assert.equal(st.kind, "file");
      assert.equal(st.size, 5);
      await fs.copy("/work/fsdir/a.txt", "/work/fsdir/b.txt");
      await fs.rename("/work/fsdir/b.txt", "/work/fsdir/c.txt");
      const entries = await fs.list("/work/fsdir");
      assert.deepEqual(entries.map((e) => e.path).sort(), ["/work/fsdir/a.txt", "/work/fsdir/c.txt"]);

      const wSink = await fs.writeStream("/work/fsdir/streamed.bin");
      await wSink.write(new TextEncoder().encode("CHUNK1-"));
      await wSink.write(new TextEncoder().encode("CHUNK2"));
      await wSink.close();
      const rStream = await fs.readStream("/work/fsdir/streamed.bin");
      let streamed = "";
      for await (const chunk of rStream) streamed += new TextDecoder().decode(chunk);
      assert.equal(streamed, "CHUNK1-CHUNK2");

      await fs.remove("/work/fsdir/c.txt");
      assert.equal(await fs.exists("/work/fsdir/c.txt"), false);
      await fs.remove("/work/fsdir/a.txt");
      await fs.remove("/work/fsdir/streamed.bin");
      await fs.removeDir("/work/fsdir");
      assert.equal(await fs.exists("/work/fsdir"), false);

      // Detached Jobs: start, list, get, inspect, wait, logs, kill
      const job = await sb.execDetached("/bin/sh", ["-c", "echo DETACHED_LINE && exit 0"]);
      const jExit = await job.wait();
      assert.equal(jExit.code, 0);
      assert.equal(jExit.success, true);
      const jInfo = await job.inspect();
      assert.equal(jInfo.state, "exited");
      const jLogs = await job.logs();
      assert.match(new TextDecoder().decode(jLogs[0].data), /DETACHED_LINE/);
      const page = await sb.listJobsWith((b) => b.all(true).limit(10));
      assert.ok(page.items.some((j) => j.id === job.id));
      assert.equal((await sb.getJob(job.id)).id, job.id);

      const longJob = await sb.execDetached("/bin/sh", ["-c", "sleep 30"]);
      await longJob.kill();
      const longExit = await longJob.wait();
      assert.equal(longExit.success, false);

      // Live memory hotplug (modify / setMemory)
      const modPlan = await sb.modify({ memory: MiB(192) });
      assert.equal(modPlan.memoryMib, 192);
      assert.equal((await sb.info()).memoryMib, 192);

      // Logs & logStream
      const logs = await sb.logs({ tail: 50 });
      assert.ok(Array.isArray(logs));
      const lStream = await sb.logStream({ follow: false, tail: 5 });
      for await (const _entry of lStream) {
        // drains cleanly when follow: false
      }

      // Restart preserves config and gives a clean guest
      await fs.write("/tmp/before-restart.txt", "gone");
      sb = await sb.restart();
      assert.equal(await sb.fs().exists("/tmp/before-restart.txt"), false);
      assert.equal((await sb.exec("myscript", ["post"])).stdout().trim(), "SCRIPT_OK:post");

      await sb.destroy();
      sb = null;
      await Volume.remove("full-api-vol");
    } finally {
      if (sb) await sb.destroy().catch(() => {});
      await Volume.remove("full-api-vol").catch(() => {});
      rmSync(tmpHost, { recursive: true, force: true });
      await disk.close?.();
    }
  });

  test("2. live snapshot, restoreFrom, fork (independent parent+child), suspend+resume, and NoDefaultCommandError", async () => {
    const disk = await openAlpine();
    const store = SnapshotStore.memory();
    let parent = null;
    let restored = null;
    let forked = null;
    let resumed = null;
    try {
      parent = await Sandbox.builder("snap-parent")
        .imageWith((img) => img.blockDevice(disk))
        .memory(MiB(128))
        .script("ping-script", "#!/bin/sh\necho PING_SCRIPT_OK\n")
        .snapshotStore(store)
        .disableNetwork()
        .replace()
        .create();

      await assert.rejects(() => parent.execDefault(), NoDefaultCommandError);
      await parent.fs().write("/tmp/marker.txt", "BEFORE_SNAP");

      // 1) Live snapshot MUST leave parent running!
      const snapRes = await parent.snapshotWith("chk-group", (o) => ({
        ...o,
        name: "chk-1",
        labels: { kind: "live" },
      }));
      assert.equal(snapRes.group, "chk-group");
      assert.ok(snapRes.sizeBytes > 1024);
      assert.ok((await Snapshot.list()).some((s) => s.name === snapRes.name));
      assert.equal((await Snapshot.get(snapRes.name)).name, snapRes.name);

      // Verify parent is STILL alive after live snapshot!
      assert.equal((await parent.shell("echo PARENT_STILL_ALIVE")).stdout().trim(), "PARENT_STILL_ALIVE");
      await parent.fs().write("/tmp/after-snap.txt", "PARENT_ONLY");

      // 2) Restore from snapshot into a new sandbox with overrides!
      restored = await Sandbox.restoreFrom(snapRes.snapshot)
        .name("snap-restored")
        .env("RESTORED_FLAG", "yes")
        .restore();
      assert.equal(await restored.fs().readToString("/tmp/marker.txt"), "BEFORE_SNAP");
      assert.equal(await restored.fs().exists("/tmp/after-snap.txt"), false);
      assert.equal((await restored.exec("ping-script")).stdout().trim(), "PING_SCRIPT_OK");
      await restored.destroy();
      restored = null;

      // 3) Fork parent -> independent child while parent keeps running!
      forked = await parent.fork("snap-forked");
      await forked.fs().write("/tmp/fork-only.txt", "CHILD");
      assert.equal(await forked.fs().readToString("/tmp/after-snap.txt"), "PARENT_ONLY");
      assert.equal(await parent.fs().exists("/tmp/fork-only.txt"), false);
      await forked.destroy();
      forked = null;

      // 4) Suspend parent & resume using the builder's configured SnapshotStore (no store arg needed)!
      const susp = await parent.suspend("susp-key-1");
      assert.ok(susp.bytes > 1024);
      assert.equal(await parent.status(), "suspended");
      parent = null;

      resumed = await Sandbox.builder("snap-parent")
        .imageWith((img) => img.blockDevice(disk))
        .memory(MiB(128))
        .script("ping-script", "#!/bin/sh\necho PING_SCRIPT_OK\n")
        .disableNetwork()
        .snapshotStore(store)
        .resume("susp-key-1");
      assert.equal(await resumed.fs().readToString("/tmp/after-snap.txt"), "PARENT_ONLY");
      assert.equal((await resumed.exec("ping-script")).stdout().trim(), "PING_SCRIPT_OK");

      // 5) Zero-arg suspend() / resume() using the configured store + sandbox name as default id.
      const namedSusp = await resumed.suspend();
      assert.ok(namedSusp.bytes > 1024);
      resumed = null;

      resumed = await Sandbox.builder("snap-parent")
        .imageWith((img) => img.blockDevice(disk))
        .memory(MiB(128))
        .disableNetwork()
        .snapshotStore(store)
        .resume();
      assert.equal(await resumed.fs().readToString("/tmp/after-snap.txt"), "PARENT_ONLY");
      await resumed.destroy();
      resumed = null;

      // 6) Zero-config default store (no .snapshotStore() passed at all).
      let defaultSb = await Sandbox.builder("snap-default")
        .imageWith((img) => img.blockDevice(disk))
        .memory(MiB(128))
        .disableNetwork()
        .create();
      await defaultSb.fs().write("/tmp/default-store.txt", "AUTO_STORE_OK");
      await defaultSb.suspend();
      defaultSb = null;

      resumed = await Sandbox.builder("snap-default")
        .imageWith((img) => img.blockDevice(disk))
        .memory(MiB(128))
        .disableNetwork()
        .resume();
      assert.equal(await resumed.fs().readToString("/tmp/default-store.txt"), "AUTO_STORE_OK");

      await snapRes.snapshot.destroy();
    } finally {
      if (resumed) await resumed.destroy().catch(() => {});
      if (forked) await forked.destroy().catch(() => {});
      if (restored) await restored.destroy().catch(() => {});
      if (parent) await parent.destroy().catch(() => {});
      await disk.close?.();
    }
  });

  test("3. default Node networking (apk update), disableNetwork, NetworkPolicy enforcement, and secret placeholder injection", async () => {
    const disk = await openAlpine();
    let defaultNetSb = null;
    let disabledNetSb = null;
    let policySb = null;
    try {
      // 1) Default networking (NO .net() call!) -> eth0 UP, resolv.conf present, live apk update works!
      defaultNetSb = await Sandbox.builder("net-default")
        .imageWith((img) => img.blockDevice(disk))
        .memory(MiB(128))
        .replace()
        .create();
      const netCheck = await defaultNetSb.shell("cat /etc/resolv.conf && apk update");
      assert.equal(netCheck.code, 0, netCheck.stderr());
      assert.match(netCheck.stdout(), /nameserver 10\.0\.2\.3/);
      assert.match(netCheck.stdout(), /OK: \d+ distinct packages available/);
      await defaultNetSb.destroy();
      defaultNetSb = null;

      // 2) disableNetwork() -> no eth0 / no /etc/resolv.conf
      disabledNetSb = await Sandbox.builder("net-disabled")
        .imageWith((img) => img.blockDevice(disk))
        .memory(MiB(128))
        .disableNetwork()
        .replace()
        .create();
      const disOut = await disabledNetSb.shell("ls /sys/class/net && test ! -e /etc/resolv.conf && echo NO_RESOLV");
      assert.equal(disOut.code, 0, disOut.stderr());
      assert.doesNotMatch(disOut.stdout(), /eth0/);
      assert.match(disOut.stdout(), /NO_RESOLV/);
      await disabledNetSb.destroy();
      disabledNetSb = null;

      // 3) NetworkPolicy (default deny + allow dl-cdn.alpinelinux.org) + secret placeholder injection
      const policy = NetworkPolicy.builder()
        .defaultDeny()
        .egress((r) => r.allowDomain("dl-cdn.alpinelinux.org"))
        .build();
      policySb = await Sandbox.builder("net-policy")
        .imageWith((img) => img.blockDevice(disk))
        .memory(MiB(128))
        .network((n) =>
          n
            .policy(policy)
            .secret((s) =>
              s
                .env("DEMO_API_KEY")
                .value("real-secret-value")
                .placeholder("$DEMO_PLACEHOLDER")
                .allow("dl-cdn.alpinelinux.org"),
            ),
        )
        .replace()
        .create();

      const secEnv = await policySb.shell("echo $DEMO_API_KEY");
      assert.equal(secEnv.stdout().trim(), "$DEMO_PLACEHOLDER");

      const allowed = await policySb.shell("apk update");
      assert.equal(allowed.code, 0, `expected allowed domain to succeed: ${allowed.stderr()}`);

      const denied = await policySb.shell("wget -T 3 -qO- https://example.com 2>&1 || echo BLOCKED_OK");
      assert.match(denied.stdout(), /BLOCKED_OK/);

      await policySb.destroy();
      policySb = null;
    } finally {
      if (policySb) await policySb.destroy().catch(() => {});
      if (disabledNetSb) await disabledNetSb.destroy().catch(() => {});
      if (defaultNetSb) await defaultNetSb.destroy().catch(() => {});
      await disk.close?.();
    }
  });
});
