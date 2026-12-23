import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import {
  InvalidConfigError, Job, NetworkPolicyBuilder, Sandbox, SandboxAlreadyExistsError, Snapshot,
  SnapshotAlreadyExistsError, SnapshotNotFoundError, UnsupportedError, Volume,
} from "../dist/index.js";
import { runtime } from "../dist/config.js";
import { WebViewRuntimeHost } from "../dist/webview-host.js";

const fixture = JSON.parse(readFileSync(new URL("../../protocol-fixtures/portable-v1.json", import.meta.url)));

test("portable policy defaults, overrides and job state", async () => {
  for (const { input, defaultIngress, defaultEgress } of fixture.policies) {
    const builder = new NetworkPolicyBuilder();
    if (input.defaultIngress) builder.defaultIngress(input.defaultIngress);
    if (input.defaultEgress) builder.defaultEgress(input.defaultEgress);
    const policy = builder.build();
    assert.equal(policy.defaultIngress, defaultIngress);
    assert.equal(policy.defaultEgress, defaultEgress);
  }
  const done = Promise.withResolvers();
  const handle = { async *[Symbol.asyncIterator]() {
    yield { kind: "started", pid: 123 };
    await done.promise;
    yield { kind: "exited", code: 0 };
  } };
  const job = new Job(fixture.job.id, "boot", ["true"], false, handle);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal((await job.inspect()).state, fixture.job.state);
  done.resolve();
});

test("snapshot metadata never serializes literal or rotated secrets through WebView", async () => {
  const { group, name, scope, secret } = fixture.snapshot;
  const store = { save: async () => {}, remove: async () => {}, load: async () => null };
  let captures = 0;
  const sandbox = Object.assign(Object.create(Sandbox.prototype), {
    name: fixture.sandbox.name, _snapshotStore: store, _options: {},
    _config: { ...fixture.sandbox, registry: { auth: { token: "registry-secret" } }, network: { secrets: [{ ...secret, value: "literal-secret" }] } },
    secretController: { rotateSecret: async () => {} },
    machine: { controlHandle: () => ({ snapshot: async () => {
      captures++;
      return { encode: () => new Uint8Array([1]) };
    } }) },
  });
  const host = new WebViewRuntimeHost({ onFromNative: () => () => {}, sendToNative() {} });
  host.sandboxes.set("source", sandbox);
  for (const opts of [{ full: false }, { guestFlush: "auto" }, { recordIntegrity: true }]) {
    await assert.rejects(sandbox.snapshotWith(group, () => opts), UnsupportedError);
  }
  assert.equal(captures, 0);
  const first = host.dispatch("msb.sandbox.snapshot", { sandboxId: "source", group, options: { name } });
  await assert.rejects(sandbox.snapshotWith(group, () => ({ name })), SnapshotAlreadyExistsError);
  const created = await first;
  assert.equal(captures, 1);
  assert.equal(created.metadata.scope, scope);
  const wireSecret = { ...secret, value: fixture.snapshot.webViewSecretValue };
  assert.deepEqual(created.metadata.config.network.secrets, [wireSecret]);
  const publicCfgBefore = await sandbox.config();
  assert.deepEqual(publicCfgBefore.network.secrets, [secret]);
  assert.equal(publicCfgBefore.registry?.auth, undefined);
  const webViewCfgBefore = await host.dispatch("msb.sandbox.config", { sandboxId: "source" });
  assert.deepEqual(webViewCfgBefore.network.secrets, [wireSecret]);
  assert.equal(webViewCfgBefore.registry?.auth, undefined);
  const original = await Snapshot.get(group);
  assert.deepEqual(original.metadata.config.network.secrets, [secret]);
  await sandbox.rotateSecret(secret.envVar, "rotated-secret");
  const publicCfgAfter = await sandbox.config();
  const webViewCfgAfter = await host.dispatch("msb.sandbox.config", { sandboxId: "source" });
  assert.deepEqual(publicCfgAfter.network.secrets, [secret]);
  assert.deepEqual(webViewCfgAfter.network.secrets, [wireSecret]);
  const second = await sandbox.snapshotWith(group, () => ({ name: "two" }));
  const all = [created, second, publicCfgBefore, webViewCfgBefore, publicCfgAfter, webViewCfgAfter,
    await Snapshot.list(), await Snapshot.get(group),
    await host.dispatch("msb.snapshot.list", {}), await host.dispatch("msb.snapshot.get", { name })];
  assert.deepEqual(all[8].items[0].config.network.secrets, [wireSecret]);
  assert.deepEqual(all[9].config.network.secrets, [wireSecret]);
  assert.doesNotMatch(JSON.stringify(all), /literal-secret|rotated-secret|registry-secret/);
  assert.equal(runtime.restoration.get(original.metadata).config.network.secrets[0].value, "literal-secret");
  assert.equal(runtime.restoration.get(second.snapshot.metadata).config.network.secrets[0].value, "rotated-secret");
  assert.equal((await Snapshot.get(group)).name, "two");
  await second.snapshot.destroy();
  assert.equal((await Snapshot.get(group)).name, name);
  await Snapshot.remove(group);
  await assert.rejects(Snapshot.get(group), SnapshotNotFoundError);

  let removed = false;
  store.save = async () => { throw new Error("stage failed"); };
  store.remove = async () => { removed = true; };
  await assert.rejects(sandbox.snapshotWith(group, () => ({ name })), /stage failed/);
  assert.ok(removed);
  store.save = async () => {};
  await sandbox.snapshotWith(group, () => ({ name }));
  await Snapshot.remove(group);
});

test("reservations prevent duplicate creates and stale handles cannot remove replacements", async () => {
  const name = "reservation-test";
  const attempts = await Promise.allSettled([Volume.builder(name).create(), Volume.builder(name).create()]);
  assert.deepEqual(attempts.map(a => a.status), ["fulfilled", "rejected"]);
  const old = await Volume.get(name);
  await old.destroy();
  const fresh = await Volume.builder(name).create();
  await old.destroy();
  assert.equal((await Volume.get(name)).id, fresh.id);
  await fresh.destroy();

  const stopped = Promise.withResolvers();
  runtime.sandboxes.set(name, { sandbox: { stop: () => stopped.promise }, status: "running" });
  const removing = Sandbox.remove(name);
  const replacement = { id: "next" };
  runtime.sandboxes.set(name, replacement);
  stopped.resolve();
  await removing;
  assert.equal(runtime.sandboxes.get(name), replacement);
  runtime.sandboxes.delete(name);

  const load = Promise.withResolvers();
  const store = { load: () => load.promise, save: async () => {}, remove: async () => {} };
  const pending = Sandbox.resume({ name }, store);
  await assert.rejects(Sandbox.resume({ name }, store), SandboxAlreadyExistsError);
  load.resolve(null);
  await assert.rejects(pending, SnapshotNotFoundError);
  await assert.rejects(Sandbox.resume({ name }, store), SnapshotNotFoundError);
});

test("restore rejects diskOnly, security changes, and occupied names unless replace() is set", async () => {
  const occupiedName = "occupied-restore-target";
  let stopCalls = 0;
  let storeLoads = 0;
  const store = {
    save: async () => {},
    remove: async () => {},
    load: async () => { storeLoads++; return null; },
  };
  const baseConfig = {
    ...fixture.sandbox,
    name: "snap-source",
    runtime: "wasm",
    hostname: "snap-source",
    shell: "/bin/sh",
    env: {},
    labels: {},
    rlimits: [],
    scripts: {},
    patches: [],
    volumes: [],
    network: { enabled: true, ports: [], secrets: [] },
    security: "default",
    quietLogs: false,
    ephemeral: false,
    replace: false,
  };
  const snap = Snapshot.register("restore-guards", "snap-source", 1, baseConfig, store, "k-guards", { name: "base" });
  const occupiedRec = {
    id: occupiedName,
    name: occupiedName,
    status: "running",
    config: { ...baseConfig, name: occupiedName },
    options: {},
    sandbox: { stop: async () => { stopCalls++; } },
  };
  runtime.sandboxes.set(occupiedName, occupiedRec);
  try {
    // Unsupported diskOnly() and security profile transitions fail before loading or replacing.
    await assert.rejects(
      Sandbox.restoreFrom(snap).name(occupiedName).replace().diskOnly().restore(),
      UnsupportedError,
    );
    await assert.rejects(
      Sandbox.restoreFrom(snap).name(occupiedName).replace().security("restricted").restore(),
      UnsupportedError,
    );
    assert.equal(stopCalls, 0);
    assert.equal(storeLoads, 0);

    // Occupied destination name is rejected by default for both restoreFrom and fork.
    await assert.rejects(
      Sandbox.restoreFrom(snap).name(occupiedName).restore(),
      SandboxAlreadyExistsError,
    );
    const sourceSandbox = Object.assign(Object.create(Sandbox.prototype), {
      name: "snap-source",
      _snapshotStore: store,
      _options: {},
      _config: baseConfig,
      machine: { controlHandle: () => ({ snapshot: async () => ({ encode: () => new Uint8Array([1]) }) }) },
    });
    await assert.rejects(sourceSandbox.fork(occupiedName), SandboxAlreadyExistsError);
    assert.equal(stopCalls, 0);
    assert.equal(storeLoads, 0);

    // Explicit replace() reaches snapshot loading without premature rejection.
    await assert.rejects(
      Sandbox.restoreFrom(snap).name(occupiedName).replace().restore(),
      SnapshotNotFoundError,
    );
    assert.equal(storeLoads, 1);
    assert.equal(stopCalls, 0);
  } finally {
    runtime.sandboxes.delete(occupiedName);
    await Snapshot.remove("restore-guards");
  }
});

test("WebView restore validates and forwards outbound proxy overrides", async () => {
  const store = { save: async () => {}, remove: async () => {}, load: async () => null };
  const baseConfig = {
    ...fixture.sandbox,
    name: "proxy-source",
    runtime: "wasm",
    hostname: "proxy-source",
    shell: "/bin/sh",
    env: {},
    labels: {},
    rlimits: [],
    scripts: {},
    patches: [],
    volumes: [],
    network: { enabled: true, ports: [], secrets: [] },
    security: "default",
    quietLogs: false,
    ephemeral: false,
    replace: false,
  };
  const snap = Snapshot.register("proxy-restore", "proxy-source", 1, baseConfig, store, "k-proxy", { name: "v1" });
  const host = new WebViewRuntimeHost({ onFromNative: () => () => {}, sendToNative() {} });
  const origResume = Sandbox.resume;
  const seenProxies = [];
  Sandbox.resume = async (_opts, _store, _id, cfg) => {
    seenProxies.push(cfg?.network?.proxy);
    return { id: cfg.name, name: cfg.name, ready: { agent_version: "test" }, inWorker: false };
  };
  try {
    await assert.rejects(
      host.dispatch("msb.snapshot.restore", { snapshot: snap.id, proxy: { kind: "bogus", address: "127.0.0.1:8080" } }),
      InvalidConfigError,
    );
    await assert.rejects(
      host.dispatch("msb.snapshot.restore", { snapshot: snap.id, proxy: { kind: "httpConnect", address: "" } }),
      InvalidConfigError,
    );
    await assert.rejects(
      host.dispatch("msb.snapshot.restore", {
        snapshot: snap.id,
        proxy: { kind: "socks5", address: "127.0.0.1:1080", username: "alice" },
      }),
      InvalidConfigError,
    );
    await host.dispatch("msb.snapshot.restore", {
      snapshot: snap.id,
      name: "proxy-http",
      proxy: { kind: "httpConnect", address: "proxy.local:8080", username: "u", passwordEnvVar: "PROXY_PASS" },
    });
    await host.dispatch("msb.snapshot.restore", {
      snapshot: snap.id,
      name: "proxy-socks4",
      proxy: { kind: "socks4", address: "proxy.local:1080", userId: "guest" },
    });
    await host.dispatch("msb.snapshot.restore", {
      snapshot: snap.id,
      name: "proxy-socks5",
      proxy: { kind: "socks5", address: "proxy.local:1081", username: "u5", passwordEnvVar: "S5_PASS" },
    });
    assert.deepEqual(seenProxies, [
      { kind: "httpConnect", address: "proxy.local:8080", username: "u", passwordEnvVar: "PROXY_PASS" },
      { kind: "socks4", address: "proxy.local:1080", userId: "guest" },
      { kind: "socks5", address: "proxy.local:1081", username: "u5", passwordEnvVar: "S5_PASS" },
    ]);
  } finally {
    Sandbox.resume = origResume;
    await Snapshot.remove("proxy-restore");
  }
});

test("runtime rejects unsupported owned disk, quota, disk, and tmpfs size mounts from portable fixture", async () => {
  const targetName = "mount-validation-target";
  let stopCalls = 0;
  const baseConfig = {
    ...fixture.sandbox,
    name: targetName,
    runtime: "wasm",
    hostname: targetName,
    shell: "/bin/sh",
    env: {},
    labels: {},
    rlimits: [],
    scripts: {},
    patches: [],
    volumes: [],
    network: { enabled: false, ports: [], secrets: [] },
    security: "default",
    quietLogs: false,
    ephemeral: false,
    replace: true,
  };
  runtime.sandboxes.set(targetName, {
    id: targetName,
    name: targetName,
    status: "running",
    config: baseConfig,
    options: {},
    sandbox: { stop: async () => { stopCalls++; } },
  });
  try {
    const unsupportedFixtureVolumes = fixture.sandbox.volumes.filter(v => v.kind !== "named");
    assert.equal(unsupportedFixtureVolumes.length, 5);
    for (const vol of unsupportedFixtureVolumes) {
      await assert.rejects(
        Sandbox.createFromOptions(
          { name: targetName, image: "alpine", config: { ...baseConfig, volumes: [vol] } },
          false,
          { ...baseConfig, volumes: [vol] },
        ),
        UnsupportedError,
        `expected UnsupportedError for volume ${JSON.stringify(vol)}`,
      );
    }
    // Validation must fail before stopping an existing running sandbox even when replace: true.
    assert.equal(stopCalls, 0);
  } finally {
    runtime.sandboxes.delete(targetName);
  }
});

test("live setCpus and setMemory update config, registry record, and subsequent snapshots", async () => {
  const name = "resize-sync-test";
  const store = { save: async () => {}, remove: async () => {}, load: async () => null };
  const initialConfig = {
    ...fixture.sandbox,
    name,
    runtime: "wasm",
    cpus: 1,
    memoryMib: 256,
    maxCpus: 4,
    maxMemoryMib: 1024,
    hostname: name,
    shell: "/bin/sh",
    env: {},
    labels: {},
    rlimits: [],
    scripts: {},
    patches: [],
    volumes: [],
    network: { enabled: true, ports: [], secrets: [] },
    security: "default",
    quietLogs: false,
    ephemeral: false,
    replace: false,
  };
  const sandbox = Object.assign(Object.create(Sandbox.prototype), {
    name,
    _cpus: 1,
    _memoryMib: 256,
    _config: initialConfig,
    _options: { name, image: "alpine", cpus: 1, memoryMiB: 256 },
    _snapshotStore: store,
    vm: { setCpus: async () => {}, setMemory: async () => {} },
    machine: {
      controlHandle: () => ({
        setCpus: async (target) => target,
        setMemory: async (target) => target,
        snapshot: async () => ({ encode: () => new Uint8Array([1, 2, 3]) }),
      }),
    },
  });
  runtime.sandboxes.set(name, {
    id: name,
    name,
    status: "running",
    sandbox,
    config: initialConfig,
    options: { name, image: "alpine", cpus: 1, memoryMiB: 256 },
  });
  try {
    assert.equal(await sandbox.setCpus(4), 4);
    assert.equal(await sandbox.setMemory(512), 512);
    const cfg = await sandbox.config();
    assert.equal(cfg.cpus, 4);
    assert.equal(cfg.memoryMib, 512);
    const rec = runtime.sandboxes.get(name);
    assert.equal(rec.config.cpus, 4);
    assert.equal(rec.config.memoryMib, 512);
    assert.equal(rec.options.cpus, 4);
    assert.equal(rec.options.memoryMiB, 512);

    const created = await sandbox.snapshotWith("resize-group", () => ({ name: "after-resize" }));
    assert.equal(created.snapshot.metadata.config.cpus, 4);
    assert.equal(created.snapshot.metadata.config.memoryMib, 512);
    const restoration = runtime.restoration.get(created.snapshot.metadata);
    assert.equal(restoration.config.cpus, 4);
    assert.equal(restoration.config.memoryMib, 512);
  } finally {
    runtime.sandboxes.delete(name);
    await Snapshot.remove("resize-group").catch(() => {});
  }
});
