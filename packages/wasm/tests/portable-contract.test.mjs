import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import {
  BootStartError, Checkpoint, HttpBuilder, InvalidConfigError, Job, LogEntry, MemoryShare, MountBuilder,
  NetworkPolicy, NetworkPolicyBuilder, RootDiskBuilder, Sandbox, SandboxAlreadyExistsError,
  SandboxStillRunningError, SecretBuilder, ShareError, Snapshot, SnapshotAlreadyExistsError,
  SnapshotCaptureOptions, SnapshotNotFoundError, UnsupportedError, Volume,
  VolumeAlreadyExistsError, VolumeNotFoundError,
} from "../dist/index.js";
import "../dist/node.js";
import { QuotaShare } from "../dist/resources.js";
import {
  verifyAppliedSecurityProfile,
  verifyRestoredSecurityProfile,
} from "../dist/sandbox.js";
import { createWasmNetworkSession } from "../dist/wasm-core.js";
import { wrapNetBackendWithWasmNetwork } from "../dist/wasm-net.js";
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
  await assert.rejects(sandbox.snapshotWith(group, (o) => o.full(false)), UnsupportedError);
  await assert.rejects(sandbox.snapshotWith(group, (o) => o.guestFlush("auto")), UnsupportedError);
  await assert.rejects(sandbox.snapshotWith(group, (o) => o.recordIntegrity(true)), UnsupportedError);
  assert.equal(captures, 0);
  const first = host.dispatch("msb.sandbox.snapshot", { sandboxId: "source", group, options: { name } });
  await assert.rejects(sandbox.snapshotWith(group, (o) => o.name(name)), SnapshotAlreadyExistsError);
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
  const original = await Checkpoint.get(group);
  assert.deepEqual(original.metadata.config.network.secrets, [secret]);
  await sandbox.modify({ secrets: [{ envVar: secret.envVar, value: "rotated-secret" }] });
  const publicCfgAfter = await sandbox.config();
  const webViewCfgAfter = await host.dispatch("msb.sandbox.config", { sandboxId: "source" });
  assert.deepEqual(publicCfgAfter.network.secrets, [secret]);
  assert.deepEqual(webViewCfgAfter.network.secrets, [wireSecret]);
  const second = await sandbox.snapshotWith(group, (o) => o.name("two"));
  const all = [created, second.checkpoint, publicCfgBefore, webViewCfgBefore, publicCfgAfter, webViewCfgAfter,
    await Checkpoint.list(), await Checkpoint.get(group),
    await host.dispatch("msb.snapshot.list", {}), await host.dispatch("msb.snapshot.get", { name })];
  assert.deepEqual(all[8].items[0].config.network.secrets, [wireSecret]);
  assert.deepEqual(all[9].config.network.secrets, [wireSecret]);
  assert.doesNotMatch(JSON.stringify(all), /literal-secret|rotated-secret|registry-secret/);
  assert.equal(runtime.restoration.get(original.metadata).config.network.secrets[0].value, "literal-secret");
  assert.equal(runtime.restoration.get(second.checkpoint.metadata).config.network.secrets[0].value, "rotated-secret");
  assert.equal((await Checkpoint.get(group)).name, "two");
  await second.checkpoint.destroy();
  assert.equal((await Checkpoint.get(group)).name, name);
  await (await Snapshot.get(group)).remove();
  await assert.rejects(Snapshot.get(group), SnapshotNotFoundError);

  let removed = false;
  store.save = async () => { throw new Error("stage failed"); };
  store.remove = async () => { removed = true; };
  await assert.rejects(sandbox.snapshotWith(group, (o) => o.name(name)), /stage failed/);
  assert.ok(removed);
  store.save = async () => {};
  await sandbox.snapshotWith(group, (o) => o.name(name));
  await Checkpoint.remove(group);
});

test("reservations prevent duplicate creates and Sandbox.remove rejects running sandboxes", async () => {
  const name = "reservation-test";
  const attempts = await Promise.allSettled([Volume.builder(name).create(), Volume.builder(name).create()]);
  assert.deepEqual(attempts.map(a => a.status), ["fulfilled", "rejected"]);
  const old = await Volume.get(name);
  await old.destroy();
  const fresh = await Volume.builder(name).create();
  await old.destroy();
  assert.equal((await Volume.get(name)).id, fresh.id);
  await fresh.destroy();

  runtime.sandboxes.set(name, { sandbox: { stop: async () => {} }, status: "running" });
  await assert.rejects(Sandbox.remove(name), SandboxStillRunningError);
  runtime.sandboxes.set(name, { sandbox: { stop: async () => {} }, status: "stopped" });
  await Sandbox.remove(name);
  assert.equal(runtime.sandboxes.has(name), false);

  const load = Promise.withResolvers();
  const store = { load: () => load.promise, save: async () => {}, remove: async () => {} };
  const pending = Sandbox.restore(name).name(name).snapshotStore(store).restore();
  await assert.rejects(Sandbox.restore(name).name(name).snapshotStore(store).restore(), SandboxAlreadyExistsError);
  load.resolve(null);
  await assert.rejects(pending, SnapshotNotFoundError);
  await assert.rejects(Sandbox.restore(name).name(name).snapshotStore(store).restore(), SnapshotNotFoundError);
});

test("restore rejects diskOnly, security changes, and occupied names", async () => {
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
  const ckpt = Checkpoint.register(
    "restore-guards",
    "snap-source",
    1,
    baseConfig,
    store,
    "k-guards",
    new SnapshotCaptureOptions().name("base"),
  );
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
      Sandbox.restore(ckpt).name(occupiedName).diskOnly().restore(),
      UnsupportedError,
    );
    await assert.rejects(
      Sandbox.restore(ckpt).name(occupiedName).security("restricted").restore(),
      UnsupportedError,
    );
    assert.equal(stopCalls, 0);
    assert.equal(storeLoads, 0);

    // Occupied destination name is rejected for both restore and fork.
    await assert.rejects(
      Sandbox.restore(ckpt).name(occupiedName).restore(),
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

    // Unoccupied destination reaches snapshot loading.
    await assert.rejects(
      Sandbox.restore(ckpt).name("unoccupied-restore-target").restore(),
      SnapshotNotFoundError,
    );
    assert.equal(storeLoads, 1);
    assert.equal(stopCalls, 0);
  } finally {
    runtime.sandboxes.delete(occupiedName);
    await Checkpoint.remove("restore-guards");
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
  const ckpt = Checkpoint.register(
    "proxy-restore",
    "proxy-source",
    1,
    baseConfig,
    store,
    "k-proxy",
    new SnapshotCaptureOptions().name("v1"),
  );
  const host = new WebViewRuntimeHost({ onFromNative: () => () => {}, sendToNative() {} });
  const origRestore = Sandbox.restoreFromStore;
  const seenProxies = [];
  Sandbox.restoreFromStore = async (_opts, _store, _id, cfg) => {
    seenProxies.push(cfg?.network?.proxy);
    return { id: cfg.name, name: cfg.name, ready: { agent_version: "test" }, inWorker: false };
  };
  try {
    await assert.rejects(
      host.dispatch("msb.snapshot.restore", { snapshot: ckpt.id, proxy: { kind: "bogus", address: "127.0.0.1:8080" } }),
      InvalidConfigError,
    );
    await assert.rejects(
      host.dispatch("msb.snapshot.restore", { snapshot: ckpt.id, proxy: { kind: "httpConnect", address: "" } }),
      InvalidConfigError,
    );
    await assert.rejects(
      host.dispatch("msb.snapshot.restore", {
        snapshot: ckpt.id,
        proxy: { kind: "socks5", address: "127.0.0.1:1080", username: "alice" },
      }),
      InvalidConfigError,
    );
    await host.dispatch("msb.snapshot.restore", {
      snapshot: ckpt.id,
      name: "proxy-http",
      proxy: { kind: "httpConnect", address: "proxy.local:8080", username: "u", passwordEnvVar: "PROXY_PASS" },
    });
    await host.dispatch("msb.snapshot.restore", {
      snapshot: ckpt.id,
      name: "proxy-socks4",
      proxy: { kind: "socks4", address: "proxy.local:1080", userId: "guest" },
    });
    await host.dispatch("msb.snapshot.restore", {
      snapshot: ckpt.id,
      name: "proxy-socks5",
      proxy: { kind: "socks5", address: "proxy.local:1081", username: "u5", passwordEnvVar: "S5_PASS" },
    });
    assert.deepEqual(seenProxies, [
      { kind: "httpConnect", address: "proxy.local:8080", username: "u", passwordEnvVar: "PROXY_PASS" },
      { kind: "socks4", address: "proxy.local:1080", userId: "guest" },
      { kind: "socks5", address: "proxy.local:1081", username: "u5", passwordEnvVar: "S5_PASS" },
    ]);
  } finally {
    Sandbox.restoreFromStore = origRestore;
    await Checkpoint.remove("proxy-restore");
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

test("live modify({ cpus, memory }) updates config, registry record, and subsequent snapshots", async () => {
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
    _status: "running",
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
    const plan = await sandbox.modify({ cpus: 4, memory: 512 });
    assert.equal(plan.applied, true);
    assert.equal(plan.resizeStatus?.cpus, 4);
    assert.equal(plan.resizeStatus?.memoryMib, 512);
    const cfg = await sandbox.config();
    assert.equal(cfg.cpus, 4);
    assert.equal(cfg.memoryMib, 512);
    const rec = runtime.sandboxes.get(name);
    assert.equal(rec.config.cpus, 4);
    assert.equal(rec.config.memoryMib, 512);
    assert.equal(rec.options.cpus, 4);
    assert.equal(rec.options.memoryMiB, 512);

    const created = await sandbox.snapshotWith("resize-group", (o) => o.name("after-resize"));
    assert.equal(created.checkpoint.metadata.config.cpus, 4);
    assert.equal(created.checkpoint.metadata.config.memoryMib, 512);
    const restoration = runtime.restoration.get(created.checkpoint.metadata);
    assert.equal(restoration.config.cpus, 4);
    assert.equal(restoration.config.memoryMib, 512);
  } finally {
    runtime.sandboxes.delete(name);
    await Checkpoint.remove("resize-group").catch(() => {});
  }
});

test("modify({ secrets }) replaces allowedHostPatterns and allowAnyHost atomically across rebuild", async () => {
  const name = "secret-narrow-test";
  const secretEntry = {
    envVar: "API_KEY",
    value: "sk-live-secret-123",
    placeholder: "msb-ph-123",
    allowedHosts: [],
    allowedHostPatterns: ["*.example.com"],
    allowAnyHost: true,
    passthroughHosts: [],
    requireTlsIdentity: false,
    substitution: { headers: true, headerFields: [], query: false, body: false },
  };
  const initialConfig = {
    ...fixture.sandbox,
    name,
    runtime: "wasm",
    hostname: name,
    shell: "/bin/sh",
    env: {},
    labels: {},
    rlimits: [],
    scripts: {},
    patches: [],
    volumes: [],
    network: { enabled: true, strict: false, ports: [], secrets: [secretEntry] },
    security: "default",
    quietLogs: false,
    ephemeral: false,
    replace: false,
  };
  const sandbox = Object.assign(Object.create(Sandbox.prototype), {
    name,
    _config: initialConfig,
    secretController: { setSecretAllowedHosts: async () => {} },
  });

  await sandbox.modify({ secrets: [{ envVar: "API_KEY", allowedHosts: ["only.example.com"] }] });
  assert.deepEqual(sandbox._config.network.secrets[0].allowedHosts, ["only.example.com"]);
  assert.deepEqual(sandbox._config.network.secrets[0].allowedHostPatterns, []);
  assert.equal(sandbox._config.network.secrets[0].allowAnyHost, false);

  // Reconstruct a fresh WasmNetworkSession from the updated config (simulating restart/restore)
  // and verify the formerly matched host `other.example.com` is now blocked.
  const rebuilt = await createWasmNetworkSession(sandbox._config.network);
  try {
    rebuilt.filterAndCacheDnsIps("only.example.com", ["93.184.216.34"]);
    rebuilt.filterAndCacheDnsIps("other.example.com", ["93.184.216.34"]);
    const allowedStream = rebuilt.openSecretStream("only.example.com", "93.184.216.34", 80);
    const allowedRes = allowedStream.processGuestBytes(
      new TextEncoder().encode("GET / HTTP/1.1\r\nHost: only.example.com\r\nAuthorization: Bearer msb-ph-123\r\n\r\n"),
    );
    assert.equal(allowedRes.action, "forward");
    assert.match(new TextDecoder().decode(allowedRes.data), /sk-live-secret-123/);
    allowedStream.free();

    const blockedStream = rebuilt.openSecretStream("other.example.com", "93.184.216.34", 80);
    const blockedRes = blockedStream.processGuestBytes(
      new TextEncoder().encode("GET / HTTP/1.1\r\nHost: other.example.com\r\nAuthorization: Bearer msb-ph-123\r\n\r\n"),
    );
    assert.notEqual(blockedRes.action, "forward");
    blockedStream.free();
  } finally {
    rebuilt.free();
  }
});

test("WasmNetworkSession enforces strict hostname policy on UDP and raw TCP", async () => {
  const policy = {
    defaultEgress: "deny",
    defaultIngress: "deny",
    rules: [
      {
        direction: "egress",
        destination: { kind: "domain", domain: "api.example.com" },
        protocols: [],
        ports: [],
        action: "allow",
      },
    ],
  };

  const strictSession = await createWasmNetworkSession({ enabled: true, strict: true, policy });
  const nonStrictSession = await createWasmNetworkSession({ enabled: true, strict: false, policy });
  try {
    strictSession.filterAndCacheDnsIps("api.example.com", ["93.184.216.34"]);
    nonStrictSession.filterAndCacheDnsIps("api.example.com", ["93.184.216.34"]);

    // UDP hostname-only admission: strict rejects, non-strict allows (both IP-via-DNS-cache and domain).
    assert.equal(strictSession.evaluateConnect("93.184.216.34", 443, "udp").decision, "deny");
    assert.equal(strictSession.evaluateConnect("api.example.com", 443, "udp").decision, "deny");
    assert.equal(nonStrictSession.evaluateConnect("93.184.216.34", 443, "udp").decision, "allow");
    assert.equal(nonStrictSession.evaluateConnect("api.example.com", 443, "udp").decision, "allow");

    // TCP hostname-only IP admission: strict defers until verifiable SNI / HTTP Host, denying raw TCP.
    assert.equal(strictSession.evaluateConnect("93.184.216.34", 80, "tcp").decision, "defer_until_hostname");
    assert.equal(
      strictSession.evaluateSni("93.184.216.34", 80, new TextEncoder().encode("RAW-NON-HTTP-BYTES\r\n")).decision,
      "deny",
    );
    assert.equal(
      strictSession.evaluateSni(
        "93.184.216.34",
        80,
        new TextEncoder().encode("GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n"),
      ).decision,
      "allow",
    );
    assert.equal(
      strictSession.evaluateSni(
        "93.184.216.34",
        80,
        new TextEncoder().encode("GET / HTTP/1.1\r\nHost: evil.example.com\r\n\r\n"),
      ).decision,
      "deny",
    );
  } finally {
    strictSession.free();
    nonStrictSession.free();
  }
});

test("named volume enforces quotaMib and rejects disk volumes; rootDisk rejects persistent disk paths", async () => {
  const volName = "quota-1mib-test";
  await assert.rejects(Volume.builder("disk-vol").disk().size(64).create(), UnsupportedError);
  await assert.rejects(Volume.builder("sized-vol").size(16).create(), UnsupportedError);

  const vol = await Volume.builder(volName).directory().quota(1).create();
  try {
    const exact1MiB = new Uint8Array(1024 * 1024);
    await vol.fs().write("/fit.bin", exact1MiB);
    assert.equal((await vol.fs().read("/fit.bin")).byteLength, 1024 * 1024);

    // Exceeding 1 MiB by 1 byte must fail with ENOSPC (28) instead of succeeding silently.
    await assert.rejects(
      vol.fs().write("/over.bin", new Uint8Array(1)),
      (err) => err instanceof ShareError && err.errno === 28,
    );
    await vol.fs().remove("/fit.bin");
    await assert.rejects(
      vol.fs().write("/too-big.bin", new Uint8Array(1024 * 1024 + 1)),
      (err) => err instanceof ShareError && err.errno === 28,
    );
  } finally {
    await vol.destroy();
  }

  // Persistent rootDisk disk/path must reject before boot when no upperDisk BlockDevice is provided.
  const baseConfig = {
    ...fixture.sandbox,
    name: "rootdisk-reject-test",
    runtime: "wasm",
    hostname: "rootdisk-reject-test",
    shell: "/bin/sh",
    env: {},
    labels: {},
    rlimits: [],
    scripts: {},
    patches: [],
    volumes: [],
    network: { enabled: false, strict: false, ports: [], secrets: [] },
    security: "default",
    quietLogs: false,
    ephemeral: false,
    replace: false,
  };
  await assert.rejects(
    Sandbox.createFromOptions(
      {
        name: baseConfig.name,
        image: "alpine",
        config: { ...baseConfig, rootDisk: { kind: "disk", path: "/nonexistent/root.img" } },
      },
      false,
      { ...baseConfig, rootDisk: { kind: "disk", path: "/nonexistent/root.img" } },
    ),
    UnsupportedError,
  );
  await assert.rejects(
    Sandbox.createFromOptions(
      {
        name: baseConfig.name,
        image: "alpine",
        config: { ...baseConfig, imageConfig: { kind: "disk", path: "/nonexistent/image.raw" } },
      },
      false,
      { ...baseConfig, imageConfig: { kind: "disk", path: "/nonexistent/image.raw" } },
    ),
    UnsupportedError,
  );
});

test("restore rejects unapplied hostname, cpus, and memory overrides and preserves source hostname", async () => {
  const store = { save: async () => {}, remove: async () => {}, load: async () => null };
  const baseConfig = {
    ...fixture.sandbox,
    name: "restore-opts-src",
    runtime: "wasm",
    cpus: 1,
    memoryMib: 128,
    hostname: "orig-host",
    shell: "/bin/sh",
    env: {},
    labels: {},
    rlimits: [],
    scripts: {},
    patches: [],
    volumes: [],
    network: { enabled: false, strict: false, ports: [], secrets: [] },
    security: "default",
    quietLogs: false,
    ephemeral: false,
    replace: false,
  };
  const ckpt = Checkpoint.register(
    "restore-opts",
    "restore-opts-src",
    1,
    baseConfig,
    store,
    "k-opts",
    new SnapshotCaptureOptions().name("v1"),
  );
  const origRestore = Sandbox.restoreFromStore;
  let capturedCfg = null;
  Sandbox.restoreFromStore = async (_opts, _store, _id, cfg) => {
    capturedCfg = cfg;
    return { id: cfg.name, name: cfg.name };
  };
  try {
    await assert.rejects(Sandbox.restore(ckpt).hostname("other-host").restore(), UnsupportedError);
    await assert.rejects(Sandbox.restore(ckpt).cpus(2).restore(), UnsupportedError);
    await assert.rejects(Sandbox.restore(ckpt).memory(192).restore(), UnsupportedError);
    await Sandbox.restore(ckpt).name("restore-opts-dst").restore();
    assert.equal(capturedCfg.name, "restore-opts-dst");
    assert.equal(capturedCfg.hostname, "orig-host");
  } finally {
    Sandbox.restoreFromStore = origRestore;
    await Checkpoint.remove("restore-opts");
  }
});

test("security profile checks fail closed on missing/mismatched applied_security_profile and envelope", () => {
  // Fresh boot requesting restricted requires guest agent applied_security_profile === "restricted".
  assert.throws(() => verifyAppliedSecurityProfile("restricted", undefined, false), BootStartError);
  assert.throws(() => verifyAppliedSecurityProfile("restricted", "default", false), BootStartError);
  assert.throws(() => verifyAppliedSecurityProfile("default", "restricted", false), BootStartError);
  assert.throws(() => verifyAppliedSecurityProfile("default", 123, false), BootStartError);
  assert.doesNotThrow(() => verifyAppliedSecurityProfile("restricted", "restricted", false));
  assert.doesNotThrow(() => verifyAppliedSecurityProfile("default", "default", false));
  assert.doesNotThrow(() => verifyAppliedSecurityProfile("default", undefined, false));

  // Restore rejects missing/mismatched applied_security_profile with UnsupportedError.
  assert.throws(() => verifyAppliedSecurityProfile("restricted", undefined, true), UnsupportedError);
  assert.throws(() => verifyAppliedSecurityProfile("restricted", "default", true), UnsupportedError);
  assert.throws(() => verifyAppliedSecurityProfile("default", "restricted", true), UnsupportedError);
  assert.doesNotThrow(() => verifyAppliedSecurityProfile("restricted", "restricted", true));
  assert.doesNotThrow(() => verifyAppliedSecurityProfile("default", undefined, true));

  // Restore rejects missing/mismatched/malformed recorded envelope profile with UnsupportedError.
  assert.throws(() => verifyRestoredSecurityProfile("restricted", undefined), UnsupportedError);
  assert.throws(() => verifyRestoredSecurityProfile("restricted", "default"), UnsupportedError);
  assert.throws(() => verifyRestoredSecurityProfile("default", "restricted"), UnsupportedError);
  assert.throws(() => verifyRestoredSecurityProfile("default", 123), UnsupportedError);
  assert.doesNotThrow(() => verifyRestoredSecurityProfile("restricted", "restricted"));
  assert.doesNotThrow(() => verifyRestoredSecurityProfile("default", "default"));
  assert.doesNotThrow(() => verifyRestoredSecurityProfile("default", undefined));
});

test("QuotaShare enforces quota across concurrent async writes and pre-populated shares", async () => {
  // Async wrapper around MemoryShare so two concurrent writes overlap across await points.
  const base = new MemoryShare();
  const delayed = {
    stat: (p) => base.stat(p),
    readdir: (p) => base.readdir(p),
    mkdir: (p, m) => base.mkdir(p, m),
    unlink: (p, d) => base.unlink(p, d),
    rename: (a, b) => base.rename(a, b),
    setattr: (p, a) => base.setattr?.(p, a),
    async open(parts, opts) {
      const fh = await base.open(parts, opts);
      return {
        read: (o, l) => fh.read(o, l),
        async write(offset, data) {
          await new Promise((resolve) => setTimeout(resolve, 15));
          return fh.write(offset, data);
        },
        close: () => fh.close(),
      };
    },
  };
  const quota = await QuotaShare.fromShare(delayed, 1024);
  const fh1 = await quota.open(["a.bin"], { read: false, write: true, create: true, truncate: true, append: false });
  const fh2 = await quota.open(["b.bin"], { read: false, write: true, create: true, truncate: true, append: false });
  const results = await Promise.allSettled([
    fh1.write(0, new Uint8Array(768)),
    fh2.write(0, new Uint8Array(768)),
  ]);
  await fh1.close();
  await fh2.close();
  const fulfilled = results.filter((r) => r.status === "fulfilled");
  const rejected = results.filter((r) => r.status === "rejected");
  assert.equal(fulfilled.length, 1, "exactly one concurrent write should fit within 1024-byte quota");
  assert.equal(rejected.length, 1);
  assert.ok(rejected[0].reason instanceof ShareError);
  assert.equal(rejected[0].reason.errno, 28);

  // Pre-populated share bytes count toward quota immediately.
  const prefilled = new MemoryShare();
  const seedFh = await prefilled.open(["seed.bin"], { read: false, write: true, create: true, truncate: true, append: false });
  await seedFh.write(0, new Uint8Array(800));
  await seedFh.close();
  await assert.rejects(
    QuotaShare.fromShare(prefilled, 512),
    (err) => err instanceof ShareError && err.errno === 28,
  );
  const prefilledQuota = await QuotaShare.fromShare(prefilled, 1024);
  const extraFh = await prefilledQuota.open(["extra.bin"], { read: false, write: true, create: true, truncate: true, append: false });
  await assert.rejects(
    extraFh.write(0, new Uint8Array(300)),
    (err) => err instanceof ShareError && err.errno === 28,
  );
  await extraFh.close();
});

test("mount-driven named volumes enforce disk rejection and quota, and flat rootDisk is rejected", async () => {
  await assert.rejects(
    Sandbox.builder("named-disk-mount")
      .image("alpine")
      .volume("/data", (v) => v.namedWith("bad-disk-vol", "create", "disk", 16))
      .create(),
    UnsupportedError,
  );
  await assert.rejects(
    Sandbox.builder("flat-rootdisk")
      .image("alpine")
      .rootDisk((d) => d.flat().size(96))
      .create(),
    UnsupportedError,
  );

  // Mount-driven named dir volume with quota routes through Volume.builder().create().
  const share = await Volume.ensureMountShare({
    kind: "named",
    guest: "/cache",
    name: "mount-quota-vol",
    namedMode: "create",
    namedKind: "dir",
    quotaMib: 1,
    readonly: false,
    noexec: false,
    nosuid: false,
    nodev: false,
  });
  try {
    const fh = await share.open(["too-big.bin"], { read: false, write: true, create: true, truncate: true, append: false });
    await assert.rejects(
      fh.write(0, new Uint8Array(1024 * 1024 + 64)),
      (err) => err instanceof ShareError && err.errno === 28,
    );
    await fh.close();
  } finally {
    await Volume.remove("mount-quota-vol").catch(() => {});
  }
});

test("modify({ secrets }) trims allowedHosts consistently and rejects empty entries", async () => {
  const seen = [];
  const sandbox = Object.assign(Object.create(Sandbox.prototype), {
    name: "secret-trim-sbx",
    _status: "running",
    _config: {
      ...fixture.sandbox,
      network: {
        enabled: true,
        strict: false,
        ports: [],
        secrets: [{
          envVar: "API_KEY",
          value: "tok-123",
          placeholder: "$MSB_API_KEY",
          allowedHosts: ["api.example.com"],
          allowedHostPatterns: [],
          allowAnyHost: false,
          requireTls: true,
        }],
      },
    },
    secretController: {
      setSecretAllowedHosts: async (name, hosts) => {
        seen.push({ name, hosts: [...hosts] });
      },
    },
  });

  await assert.rejects(
    sandbox.modify({ secrets: [{ envVar: "API_KEY", allowedHosts: ["   "] }] }),
    InvalidConfigError,
  );
  assert.equal(seen.length, 0);

  await sandbox.modify({ secrets: [{ envVar: "API_KEY", allowedHosts: ["  api.new.example.com  ", " * "] }] });
  assert.deepEqual(seen[0].hosts, ["api.new.example.com", "*"]);
  assert.deepEqual(sandbox._config.network.secrets[0].allowedHosts, ["api.new.example.com"]);
  assert.equal(sandbox._config.network.secrets[0].allowAnyHost, true);
});

test("strict mode defers synthetic Wisp hostname TCP until TLS SNI / HTTP Host", async () => {
  const session = await createWasmNetworkSession({
    enabled: true,
    strict: true,
    ports: [],
    secrets: [],
    policy: new NetworkPolicyBuilder()
      .defaultEgress("deny")
      .defaultIngress("deny")
      .egress((r) => r.tcp().port(443).allowDomain("api.example.com"))
      .build(),
  });
  try {
    assert.equal(session.evaluateConnect("api.example.com", 443, "tcp").decision, "defer_until_hostname");
    assert.equal(session.evaluateConnect("api.example.com", 443, "udp").decision, "deny");
    assert.equal(session.evaluateConnect("evil.example.com", 443, "tcp").decision, "deny");
  } finally {
    session.free();
  }
});

test("TCP ingress rate limiter pauses upstream and buffers chunks until quota refills", async () => {
  let checkCount = 0;
  let allowIngress = false;
  const fakeSession = {
    filterAndCacheDnsIps: (_h, ips) => ips,
    evaluateConnect: () => ({ decision: "allow", needsTlsMitm: false, httpDenyEnabled: false }),
    evaluateHostname: () => "allow",
    hasSecrets: () => false,
    outboundProxy: () => null,
    dnsConfig: () => ({ nameservers: [], queryTimeoutMs: 2000, rebindProtection: false }),
    isInterceptedTlsPort: () => false,
    httpDenyResponseEnabled: () => false,
    checkRateLimit(dir) {
      if (dir === "ingress") {
        checkCount++;
        return allowIngress;
      }
      return true;
    },
    acquireTcpSlot: () => true,
    releaseTcpSlot() {},
    free() {},
  };

  let upstreamPaused = 0;
  let upstreamResumed = 0;
  let upstreamEvents = null;
  const fakeInner = {
    lookup: async () => ["93.184.216.34"],
    connect(_addr, ev) {
      upstreamEvents = ev;
      queueMicrotask(() => ev.onConnect());
      return {
        buffered: 0,
        write() {},
        end() {},
        pause() { upstreamPaused++; },
        resume() { upstreamResumed++; },
        destroy() {},
      };
    },
    udp: () => ({ send() {}, close() {} }),
  };

  const wrapped = wrapNetBackendWithWasmNetwork(fakeInner, fakeSession);
  const received = [];
  let guestEnded = false;
  let guestClosed = false;
  const conn = wrapped.connect(
    { host: "93.184.216.34", port: 80 },
    {
      onConnect() {},
      onData(chunk) { received.push(Buffer.from(chunk).toString("utf8")); },
      onEnd() { guestEnded = true; },
      onDrain() {},
      onClose() { guestClosed = true; },
    },
  );
  await new Promise((r) => setTimeout(r, 10));

  // Upstream sends data + clean FIN + close while ingress quota is exhausted.
  upstreamEvents.onData(Buffer.from("hello-rate-limited"));
  upstreamEvents.onEnd();
  upstreamEvents.onClose(null);

  assert.equal(received.length, 0, "ingress chunk must be held while checkRateLimit returns false");
  assert.equal(guestEnded, false, "onEnd must wait for queued ingress chunks");
  assert.equal(guestClosed, false, "clean onClose must wait for queued ingress chunks");
  assert.ok(upstreamPaused >= 1, "upstream must be paused under ingress rate limit");
  assert.ok(checkCount >= 1);

  // Refill quota and let the retry timer drain the queued chunk + end + close.
  allowIngress = true;
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(received.join(""), "hello-rate-limited");
  assert.equal(guestEnded, true);
  assert.equal(guestClosed, true);
  assert.ok(upstreamResumed >= 1, "upstream must resume once ingress queue drains");
  conn.destroy();
  wrapped.close();
});

test("QuotaShare prevents concurrent truncation+write overrun and updates open handle key on rename", async () => {
  const base = new MemoryShare();
  const delayed = {
    stat: (p) => base.stat(p),
    readdir: (p) => base.readdir(p),
    mkdir: (p, m) => base.mkdir(p, m),
    unlink: (p, d) => base.unlink(p, d),
    rename: (a, b) => base.rename(a, b),
    setattr: async (p, a) => {
      await new Promise((r) => setTimeout(r, 5));
      return base.setattr?.(p, a);
    },
    async open(parts, opts) {
      const fh = await base.open(parts, opts);
      return {
        read: (o, l) => fh.read(o, l),
        async write(offset, data) {
          await new Promise((r) => setTimeout(r, 15));
          return fh.write(offset, data);
        },
        close: () => fh.close(),
      };
    },
  };
  const quota = await QuotaShare.fromShare(delayed, 4);
  const fhA = await quota.open(["a.bin"], { read: false, write: true, create: true, truncate: true, append: false });
  await fhA.write(0, new Uint8Array([1, 2, 3, 4]));

  // Launch concurrent rewrite on a.bin, truncate on a.bin, and 4-byte write on b.bin.
  const fhB = await quota.open(["b.bin"], { read: false, write: true, create: true, truncate: true, append: false });
  await Promise.allSettled([
    fhA.write(0, new Uint8Array([5, 6, 7, 8])),
    quota.setattr(["a.bin"], { size: 0 }),
    fhB.write(0, new Uint8Array([9, 10, 11, 12])),
  ]);
  const statA = await base.stat(["a.bin"]);
  const statB = await base.stat(["b.bin"]);
  assert.ok(statA.size + statB.size <= 4, `total bytes ${statA.size + statB.size} exceeded 4-byte quota`);

  // Clear b.bin (closing fhB releases its unlinked inode bytes), rename a.bin -> c.bin while fhA
  // is still open, and verify fhA tracks c.bin.
  await quota.unlink(["b.bin"], false);
  await fhB.close();
  await quota.setattr(["a.bin"], { size: 0 });
  await quota.rename(["a.bin"], ["c.bin"]);
  await fhA.write(0, new Uint8Array([1, 2, 3, 4]));
  // Quota is now full via c.bin, so writing a new 1-byte file must fail with ENOSPC.
  const fhD = await quota.open(["d.bin"], { read: false, write: true, create: true, truncate: true, append: false });
  await assert.rejects(
    fhD.write(0, new Uint8Array([42])),
    (err) => err instanceof ShareError && err.errno === 28,
  );
  await fhA.close();
  await fhD.close();
});

test("invalid named mounts fail before stopping an existing sandbox on replace, and WebView remove clears name index", async () => {
  let stopped = false;
  const fakeRunning = {
    id: "sbx-keep",
    name: "keep-running-sbx",
    async stop() { stopped = true; },
    async destroy() { stopped = true; },
  };
  const existingVol = await Volume.builder("existing-vol-conflict").create();
  runtime.sandboxes.set("keep-running-sbx", {
    id: "sbx-keep",
    name: "keep-running-sbx",
    options: {},
    config: fixture.sandbox,
    createdAt: new Date(),
    sandbox: fakeRunning,
    status: "running",
  });
  try {
    await assert.rejects(
      Sandbox.builder("keep-running-sbx")
        .image("alpine")
        .volume("/missing", (v) => v.namedWith("does-not-exist-vol", "existing"))
        .replace()
        .create(),
      VolumeNotFoundError,
    );
    assert.equal(stopped, false, "missing existing volume must not stop running sandbox");

    await assert.rejects(
      Sandbox.builder("keep-running-sbx")
        .image("alpine")
        .volume("/dup", (v) => v.namedWith(existingVol.name, "create"))
        .replace()
        .create(),
      VolumeAlreadyExistsError,
    );
    assert.equal(stopped, false, "conflicting create volume must not stop running sandbox");

    // WebViewRuntimeHost remove rejects running sandboxes, and clears sandboxesByName once stopped.
    const host = new WebViewRuntimeHost({ onFromNative: () => () => {}, sendToNative() {} });
    host.sandboxes.set(fakeRunning.id, fakeRunning);
    host.sandboxesByName.set(fakeRunning.name, fakeRunning.id);
    await assert.rejects(
      host.dispatch("msb.sandbox.remove", { name: fakeRunning.name }),
      SandboxStillRunningError,
    );
    runtime.sandboxes.get("keep-running-sbx").status = "stopped";
    await host.dispatch("msb.sandbox.remove", { name: fakeRunning.name });
    assert.equal(host.sandboxesByName.has(fakeRunning.name), false);
    assert.equal(host.sandboxes.has(fakeRunning.id), false);
  } finally {
    runtime.sandboxes.delete("keep-running-sbx");
    await Volume.remove("existing-vol-conflict").catch(() => {});
  }
});

test("TCP ingress rate limiter cancels timers cleanly on close, paces small buckets, and respects guest pause/resume", async () => {
  // 1) Shutdown while ingress retry timer is pending must NOT touch freed session.
  let freed = false;
  let callsAfterFree = 0;
  const shutdownSession = {
    filterAndCacheDnsIps: (_h, ips) => ips,
    evaluateConnect: () => ({ decision: "allow", needsTlsMitm: false, httpDenyEnabled: false }),
    evaluateHostname: () => "allow",
    hasSecrets: () => false,
    outboundProxy: () => null,
    dnsConfig: () => ({ nameservers: [], queryTimeoutMs: 2000, rebindProtection: false }),
    isInterceptedTlsPort: () => false,
    httpDenyResponseEnabled: () => false,
    checkRateLimit() {
      if (freed) {
        callsAfterFree++;
        throw new Error("null pointer passed to rust");
      }
      return false;
    },
    acquireTcpSlot: () => true,
    releaseTcpSlot() {},
    free() { freed = true; },
  };
  let shutdownUpstreamEv = null;
  const shutdownWrapped = wrapNetBackendWithWasmNetwork(
    {
      lookup: async () => ["93.184.216.34"],
      connect(_a, ev) {
        shutdownUpstreamEv = ev;
        queueMicrotask(() => ev.onConnect());
        return { buffered: 0, write() {}, end() {}, pause() {}, resume() {}, destroy() {} };
      },
      udp: () => ({ send() {}, close() {} }),
    },
    shutdownSession,
  );
  shutdownWrapped.connect(
    { host: "93.184.216.34", port: 80 },
    { onConnect() {}, onData() {}, onEnd() {}, onDrain() {}, onClose() {} },
  );
  await new Promise((r) => setTimeout(r, 10));
  shutdownUpstreamEv.onData(Buffer.from("pending-before-close"));
  shutdownWrapped.close();
  await new Promise((r) => setTimeout(r, 50));
  assert.equal(callsAfterFree, 0, "no rate-limit callback may touch session after free()");

  // 2) Small 512-byte token bucket paces a 2048-byte chunk cleanly without deadlocking,
  //    AND guest pause() holds queued data/end/close until resume().
  let bucketTokens = 512;
  const smallBucketSession = {
    filterAndCacheDnsIps: (_h, ips) => ips,
    evaluateConnect: () => ({ decision: "allow", needsTlsMitm: false, httpDenyEnabled: false }),
    evaluateHostname: () => "allow",
    hasSecrets: () => false,
    outboundProxy: () => null,
    dnsConfig: () => ({ nameservers: [], queryTimeoutMs: 2000, rebindProtection: false }),
    isInterceptedTlsPort: () => false,
    httpDenyResponseEnabled: () => false,
    checkRateLimit(_dir, bytes) {
      if (bytes <= bucketTokens) {
        bucketTokens -= bytes;
        return true;
      }
      return false;
    },
    acquireTcpSlot: () => true,
    releaseTcpSlot() {},
    free() {},
  };
  let smallUpstreamEv = null;
  const smallWrapped = wrapNetBackendWithWasmNetwork(
    {
      lookup: async () => ["93.184.216.34"],
      connect(_a, ev) {
        smallUpstreamEv = ev;
        queueMicrotask(() => ev.onConnect());
        return { buffered: 0, write() {}, end() {}, pause() {}, resume() {}, destroy() {} };
      },
      udp: () => ({ send() {}, close() {} }),
    },
    smallBucketSession,
  );
  let totalBytes = 0;
  let sawEnd = false;
  let sawClose = false;
  const conn = smallWrapped.connect(
    { host: "93.184.216.34", port: 80 },
    {
      onConnect() {},
      onData(c) { totalBytes += c.length; },
      onEnd() { sawEnd = true; },
      onDrain() {},
      onClose() { sawClose = true; },
    },
  );
  await new Promise((r) => setTimeout(r, 10));
  smallUpstreamEv.onData(new Uint8Array(2048));
  assert.ok(totalBytes > 0 && totalBytes <= 512, `small 512-byte bucket should admit adaptive slice, got ${totalBytes}`);

  // Pause guest and send FIN + close while refilling tokens: nothing may be delivered while paused.
  conn.pause();
  const bytesWhenPaused = totalBytes;
  bucketTokens = 4096;
  smallUpstreamEv.onEnd();
  smallUpstreamEv.onClose(null);
  await new Promise((r) => setTimeout(r, 50));
  assert.equal(totalBytes, bytesWhenPaused, "no queued data may be delivered while guest is paused");
  assert.equal(sawEnd, false, "onEnd must not fire while guest is paused");
  assert.equal(sawClose, false, "onClose must not fire while guest is paused");

  // Resume guest: remaining bytes, onEnd, and onClose must now drain cleanly.
  conn.resume();
  assert.equal(totalBytes, 2048);
  assert.equal(sawEnd, true);
  assert.equal(sawClose, true);
  smallWrapped.close();
});

test("QuotaShare rejects setattr(size) on backends without setattr and releases overwritten empty-file rename charges", async () => {
  // Backend without setattr (mirrors OpfsShare).
  const base = new MemoryShare();
  const noSetattr = {
    stat: (p) => base.stat(p),
    readdir: (p) => base.readdir(p),
    open: (p, o) => base.open(p, o),
    mkdir: (p, m) => base.mkdir(p, m),
    unlink: (p, d) => base.unlink(p, d),
    rename: (a, b) => base.rename(a, b),
  };
  const quota = await QuotaShare.fromShare(noSetattr, 4);
  const fhA = await quota.open(["a.bin"], { read: false, write: true, create: true, truncate: true, append: false });
  await fhA.write(0, new Uint8Array([1, 2, 3, 4]));
  await fhA.close();

  await assert.rejects(
    quota.setattr(["a.bin"], { size: 0 }),
    (err) => err instanceof ShareError && err.errno !== 0,
  );
  // Accounting must still charge all 4 bytes of a.bin, rejecting a 4-byte write to b.bin.
  const fhB = await quota.open(["b.bin"], { read: false, write: true, create: true, truncate: true, append: false });
  await assert.rejects(
    fhB.write(0, new Uint8Array([5, 6, 7, 8])),
    (err) => err instanceof ShareError && err.errno === 28,
  );
  await fhB.close();

  // Renaming an empty file (b.bin) over a 4-byte file (a.bin) must release a.bin's 4-byte charge.
  await quota.rename(["b.bin"], ["a.bin"]);
  const fhC = await quota.open(["c.bin"], { read: false, write: true, create: true, truncate: true, append: false });
  await fhC.write(0, new Uint8Array([9, 10, 11, 12]));
  await fhC.close();
});

test("incompatible existing volume quota fails before replace, and concurrent replacement survives WebView remove", async () => {
  let stopped = false;
  const unboundedVol = await Volume.builder("unbounded-shared").create();
  const fakeRunning = {
    id: "sbx-orig",
    name: "quota-replace-sbx",
    async stop() { stopped = true; },
    async destroy() { stopped = true; },
  };
  runtime.sandboxes.set("quota-replace-sbx", {
    id: "sbx-orig",
    name: "quota-replace-sbx",
    options: {},
    config: fixture.sandbox,
    createdAt: new Date(),
    sandbox: fakeRunning,
    status: "running",
  });
  try {
    await assert.rejects(
      Sandbox.builder("quota-replace-sbx")
        .image("alpine")
        .volume("/data", (v) => v.namedWith(unboundedVol.name, "ensure-exists", "dir", undefined, 1))
        .replace()
        .create(),
      InvalidConfigError,
    );
    assert.equal(stopped, false, "incompatible existing volume quota must not stop running sandbox");

    // Stopped remove does not untrack a newer replacement registered under the same name.
    const host = new WebViewRuntimeHost({ onFromNative: () => () => {}, sendToNative() {} });
    const replacement = { id: "sbx-new", name: "quota-replace-sbx" };
    runtime.sandboxes.get("quota-replace-sbx").status = "stopped";
    host.sandboxes.set(fakeRunning.id, fakeRunning);
    host.sandboxes.set(replacement.id, replacement);
    host.sandboxesByName.set(replacement.name, replacement.id);
    await host.dispatch("msb.sandbox.remove", { name: "quota-replace-sbx" });
    assert.equal(host.sandboxes.has(replacement.id), false);
    assert.equal(host.sandboxesByName.has("quota-replace-sbx"), false);
  } finally {
    runtime.sandboxes.delete("quota-replace-sbx");
    await Volume.remove("unbounded-shared").catch(() => {});
  }
});

test("wasm-net guards DNS/HTTP-deny callbacks after close and resumes upstream after guest pause+drain", async () => {
  let freed = false;
  let callsAfterFree = 0;
  let dnsUdpEvents = null;
  let resolveLookup;
  const session = {
    checkDnsName: () => true,
    filterAndCacheDnsIps(_h, ips) {
      if (freed) { callsAfterFree++; throw new Error("null pointer passed to rust"); }
      return ips;
    },
    buildDnsQuery: () => new Uint8Array([1, 2, 3, 4]),
    parseAndFilterDnsResponse() {
      if (freed) { callsAfterFree++; throw new Error("null pointer passed to rust"); }
      return { ips: ["1.2.3.4"] };
    },
    buildHttpDenyResponse() {
      if (freed) { callsAfterFree++; throw new Error("null pointer passed to rust"); }
      return Buffer.from("HTTP/1.1 403 Forbidden\r\n\r\n");
    },
    evaluateConnect: () => ({ decision: "deny", needsTlsMitm: false, httpDenyEnabled: true }),
    hasSecrets: () => false,
    outboundProxy: () => null,
    dnsConfig: () => ({ nameservers: [{ host: "1.1.1.1", port: 53 }], queryTimeoutMs: 2000, rebindProtection: false }),
    isInterceptedTlsPort: () => false,
    httpDenyResponseEnabled: () => true,
    checkRateLimit: () => true,
    acquireTcpSlot: () => true,
    releaseTcpSlot() {},
    free() { freed = true; },
  };
  const wrapped = wrapNetBackendWithWasmNetwork(
    {
      lookup: () => new Promise((r) => { resolveLookup = r; }),
      connect: () => ({ buffered: 0, write() {}, end() {}, pause() {}, resume() {}, destroy() {} }),
      udp: (_a, ev) => {
        dnsUdpEvents = ev;
        return { send() {}, close() {} };
      },
    },
    session,
  );
  const dnsPromise = wrapped.lookup("example.com");
  const denyConn = wrapped.connect(
    { host: "93.184.216.34", port: 80 },
    { onConnect() {}, onData() {}, onEnd() {}, onDrain() {}, onClose() {} },
  );
  wrapped.close();
  // Fire late callbacks after session.free(): none may invoke Rust session methods.
  dnsUdpEvents?.onMessage(new Uint8Array([0, 1, 2]));
  denyConn.write(Buffer.from("GET / HTTP/1.1\r\n\r\n"));
  denyConn.end();
  resolveLookup?.(["93.184.216.34"]);
  await dnsPromise;
  assert.equal(callsAfterFree, 0);

  // Guest pause -> upstream data queued while ingressPaused=false -> guest resume must resume upstream!
  let pauses = 0;
  let resumes = 0;
  let upstreamEv = null;
  const allowSession = {
    filterAndCacheDnsIps: (_h, ips) => ips,
    evaluateConnect: () => ({ decision: "allow", needsTlsMitm: false, httpDenyEnabled: false }),
    hasSecrets: () => false,
    outboundProxy: () => null,
    dnsConfig: () => ({ nameservers: [], queryTimeoutMs: 2000, rebindProtection: false }),
    isInterceptedTlsPort: () => false,
    httpDenyResponseEnabled: () => false,
    checkRateLimit: () => true,
    acquireTcpSlot: () => true,
    releaseTcpSlot() {},
    free() {},
  };
  const wrappedAllow = wrapNetBackendWithWasmNetwork(
    {
      lookup: async () => ["93.184.216.34"],
      connect(_a, ev) {
        upstreamEv = ev;
        queueMicrotask(() => ev.onConnect());
        return {
          buffered: 0,
          write() {},
          end() {},
          pause() { pauses++; },
          resume() { resumes++; },
          destroy() {},
        };
      },
      udp: () => ({ send() {}, close() {} }),
    },
    allowSession,
  );
  const received = [];
  const conn = wrappedAllow.connect(
    { host: "93.184.216.34", port: 80 },
    { onConnect() {}, onData(d) { received.push(Buffer.from(d).toString("utf8")); }, onEnd() {}, onDrain() {}, onClose() {} },
  );
  await new Promise((r) => setTimeout(r, 10));
  conn.pause();
  upstreamEv.onData(Buffer.from("queued-while-guest-paused"));
  assert.equal(received.length, 0);
  assert.equal(pauses, 1);
  assert.equal(resumes, 0);
  conn.resume();
  assert.equal(received.join(""), "queued-while-guest-paused");
  assert.equal(resumes, 1, "upstream must be resumed after draining data queued during guest pause");
  conn.destroy();
  wrappedAllow.close();
});

test("WebView rejects nested persistent rootDisk, QuotaShare detaches overwritten handles, and wasm-net avoids stuck pause and duplicate proxy close", async () => {
  // 1) Direct WebView creation must reject nested flat rootDisk alone and alongside conflicting top-level tmpfs.
  const host = new WebViewRuntimeHost({ onFromNative: () => () => {}, sendToNative() {} });
  await assert.rejects(
    host.dispatch("msb.sandbox.create", {
      config: {
        name: "nested-flat-only",
        image: "alpine",
        imageConfig: { kind: "oci", reference: "alpine", rootDisk: { kind: "flat", sizeMib: 96 } },
        network: { enabled: false },
      },
    }),
    UnsupportedError,
  );
  await assert.rejects(
    host.dispatch("msb.sandbox.create", {
      config: {
        name: "nested-flat-conflict",
        image: "alpine",
        rootDisk: { kind: "tmpfs", sizeMib: 64 },
        imageConfig: { kind: "oci", reference: "alpine", rootDisk: { kind: "flat", sizeMib: 96 } },
        network: { enabled: false },
      },
    }),
    InvalidConfigError,
  );
  host.close();

  // 2) Writing through an old destination handle after empty-file replacement must not cause spurious ENOSPC.
  const base = new MemoryShare();
  const quota = await QuotaShare.fromShare(base, 4);
  const fhOld = await quota.open(["a.bin"], { read: false, write: true, create: true, truncate: true, append: false });
  await fhOld.write(0, new Uint8Array([1, 2, 3, 4]));
  const fhEmpty = await quota.open(["b.bin"], { read: false, write: true, create: true, truncate: true, append: false });
  await fhEmpty.close();
  await quota.rename(["b.bin"], ["a.bin"]);
  // Stale handle writes into unlinked node; stored bytes in share remain 0.
  await fhOld.write(0, new Uint8Array([5, 6, 7, 8]));
  await fhOld.close();
  const fhNew = await quota.open(["c.bin"], { read: false, write: true, create: true, truncate: true, append: false });
  await fhNew.write(0, new Uint8Array([9, 10, 11, 12]));
  await fhNew.close();

  // 3) Synchronous guest pause inside onData on the final rate-limited chunk must still resume upstream on resume().
  let allowIngress = false;
  let pauses = 0;
  let resumes = 0;
  let upstreamEv = null;
  const paceWrapped = wrapNetBackendWithWasmNetwork(
    {
      lookup: async () => ["93.184.216.34"],
      connect(_a, ev) {
        upstreamEv = ev;
        queueMicrotask(() => ev.onConnect());
        return {
          buffered: 0,
          write() {},
          end() {},
          pause() { pauses++; },
          resume() { resumes++; },
          destroy() {},
        };
      },
      udp: () => ({ send() {}, close() {} }),
    },
    {
      filterAndCacheDnsIps: (_h, ips) => ips,
      evaluateConnect: () => ({ decision: "allow", needsTlsMitm: false, httpDenyEnabled: false }),
      hasSecrets: () => false,
      outboundProxy: () => null,
      dnsConfig: () => ({ nameservers: [], queryTimeoutMs: 2000, rebindProtection: false }),
      isInterceptedTlsPort: () => false,
      httpDenyResponseEnabled: () => false,
      checkRateLimit: (dir) => (dir === "ingress" ? allowIngress : true),
      acquireTcpSlot: () => true,
      releaseTcpSlot() {},
      free() {},
    },
  );
  let connRef;
  connRef = paceWrapped.connect(
    { host: "93.184.216.34", port: 80 },
    {
      onConnect() {},
      onData() {
        // Synchronously pause guest on delivery of the final queued chunk.
        connRef.pause();
      },
      onEnd() {},
      onDrain() {},
      onClose() {},
    },
  );
  await new Promise((r) => setTimeout(r, 10));
  upstreamEv.onData(Buffer.from("final-chunk"));
  assert.equal(pauses, 1);
  allowIngress = true;
  await new Promise((r) => setTimeout(r, 40));
  assert.equal(resumes, 0, "upstream must remain paused while guest is paused");
  connRef.resume();
  assert.equal(resumes, 1, "upstream must resume once guest resumes after final rate-limited chunk");
  connRef.destroy();
  paceWrapped.close();

  // 4) Failed proxy initialization must deliver onClose once, not twice on shutdown.
  let proxyCloses = 0;
  const proxyWrapped = wrapNetBackendWithWasmNetwork(
    {
      lookup: async () => ["93.184.216.34"],
      connect: () => ({ buffered: 0, write() {}, end() {}, pause() {}, resume() {}, destroy() {} }),
      udp: () => ({ send() {}, close() {} }),
    },
    {
      filterAndCacheDnsIps: (_h, ips) => ips,
      evaluateConnect: () => ({ decision: "allow", needsTlsMitm: false, httpDenyEnabled: false }),
      hasSecrets: () => false,
      outboundProxy: () => ({ kind: "httpConnect", host: "127.0.0.1", port: 8080 }),
      openProxyHandshake() {
        throw new Error("proxy init failed");
      },
      dnsConfig: () => ({ nameservers: [], queryTimeoutMs: 2000, rebindProtection: false }),
      isInterceptedTlsPort: () => false,
      httpDenyResponseEnabled: () => false,
      checkRateLimit: () => true,
      acquireTcpSlot: () => true,
      releaseTcpSlot() {},
      free() {},
    },
  );
  proxyWrapped.connect(
    { host: "93.184.216.34", port: 80 },
    { onConnect() {}, onData() {}, onEnd() {}, onDrain() {}, onClose() { proxyCloses++; } },
  );
  await new Promise((r) => setTimeout(r, 10));
  proxyWrapped.close();
  assert.equal(proxyCloses, 1, "failed proxy init must fire onClose exactly once");

  // 5) Direct WebView creation must reject unsupported init.cwd identically to sdk/rust.
  const initHost = new WebViewRuntimeHost({ onFromNative: () => () => {}, sendToNative() {} });
  await assert.rejects(
    initHost.dispatch("msb.sandbox.create", {
      config: {
        name: "bad-webview-init-cwd",
        image: "alpine",
        init: { cmd: "/sbin/init", args: [], cwd: "/tmp", env: {} },
        network: { enabled: false },
      },
    }),
    InvalidConfigError,
  );
  initHost.close();

  // 6) QuotaShare detached handles use symbols (cannot collide with a file named __msb_unlinked_1)
  //    and preserve accurate accounting for in-place rewrites + close reclamation.
  const collisionBase = new MemoryShare();
  const collisionQuota = await QuotaShare.fromShare(collisionBase, 8);
  const fhReal = await collisionQuota.open(["__msb_unlinked_1"], {
    read: false, write: true, create: true, truncate: true, append: false,
  });
  await fhReal.write(0, new Uint8Array([1, 2, 3, 4]));
  await fhReal.close();

  const fhVictim = await collisionQuota.open(["victim.bin"], {
    read: false, write: true, create: true, truncate: true, append: false,
  });
  await fhVictim.write(0, new Uint8Array([5, 6, 7, 8]));
  const fhZero = await collisionQuota.open(["zero.bin"], {
    read: false, write: true, create: true, truncate: true, append: false,
  });
  await fhZero.close();
  await collisionQuota.rename(["zero.bin"], ["victim.bin"]);
  // In-place rewrite on detached 4-byte handle must NOT throw spurious ENOSPC.
  await fhVictim.write(0, new Uint8Array([9, 10, 11, 12]));
  await fhVictim.close();
  // Real __msb_unlinked_1 still occupies 4 bytes; a 5-byte write must fail with ENOSPC while 4 bytes fits.
  const fhExtra = await collisionQuota.open(["extra.bin"], {
    read: false, write: true, create: true, truncate: true, append: false,
  });
  await assert.rejects(
    fhExtra.write(0, new Uint8Array(5)),
    (err) => err instanceof ShareError && err.errno === 28,
  );
  await fhExtra.write(0, new Uint8Array(4));
  await fhExtra.close();
});

test("desktop API alignment: builders, defaults, VolumeFs, LogEntry, Snapshot/Checkpoint groups, and Sandbox.listWith", async () => {
  const {
    Checkpoint,
    HttpBuilder,
    LogEntry,
    MemorySnapshotStore,
    MountBuilder,
    NetworkBuilder,
    NetworkBuilderError,
    NetworkPolicy,
    RootDiskBuilder,
    RuleBuilder,
    SecretBuilder,
    Snapshot,
  } = await import("../dist/index.js");

  // 1) SandboxBuilder requires name and has no .resume() or .restore()
  assert.throws(() => Sandbox.builder(""), InvalidConfigError);
  assert.equal("resume" in Sandbox.builder("ok"), false);
  assert.equal("restore" in Sandbox.builder("ok"), false);

  // 2) MountBuilder requires explicit source and defaults named() to "existing"
  assert.throws(() => new MountBuilder("/data").build(), InvalidConfigError);
  const namedMount = new MountBuilder("/data").named("my-vol").build();
  assert.equal(namedMount.kind, "named");
  assert.equal(namedMount.namedMode, "existing");

  // 3) RootDiskBuilder defaults to "managed"
  assert.equal(new RootDiskBuilder().size(128).build().kind, "managed");

  // 4) RuleBuilder canonical groups, allowLocal 3-rule expansion, and explicit direction enforcement
  const localPolicy = NetworkPolicy.builder().egress((r) => r.allowLocal()).build();
  assert.equal(localPolicy.rules.length, 3);
  assert.deepEqual(
    localPolicy.rules.map((r) => r.destination.group),
    ["loopback", "link-local", "host"],
  );
  const groupPolicy = NetworkPolicy.builder()
    .egress((r) => r.allowLinkLocal())
    .egress((r) => r.denyMeta())
    .build();
  assert.equal(groupPolicy.rules[0].destination.group, "link-local");
  assert.equal(groupPolicy.rules[1].destination.group, "metadata");
  assert.throws(
    () => NetworkPolicy.builder().rule((r) => r.allowPublic()),
    NetworkBuilderError,
  );
  const composed = NetworkPolicy.fromProfiles(["public", "host"]);
  assert.ok(composed.rules.length > 0);
  assert.equal(composed.defaultEgress, composed.spec.defaultEgress);

  // 5) HttpBuilder default format is "json"; SecretBuilder default placeholder is $MSB_<env>
  assert.equal(new HttpBuilder().build().denyResponseFormat, "json");
  const sec = new SecretBuilder().env("API_KEY").value("v").allow("api.example.com").build();
  assert.equal(sec.placeholder, "$MSB_API_KEY");
  const netCfg = new NetworkBuilder()
    .secrets((s) => s.allowPlaceholdersFor("proxy.example.com").violationAction("block-and-log"))
    .build();
  assert.deepEqual(netCfg.secretPassthroughHosts, ["proxy.example.com"]);
  assert.equal(netCfg.secretViolationAction, "block-and-log");

  // 6) VolumeFs copy, rename, stat, readStream, writeStream & Date modified
  const vol = await Volume.builder("desktop-align-vol").directory().create();
  try {
    const vfs = vol.fs();
    await vfs.write("/a.txt", "hello");
    await vfs.copy("/a.txt", "/b.txt");
    await vfs.rename("/b.txt", "/c.txt");
    const st = await vfs.stat("/c.txt");
    assert.equal(st.kind, "file");
    assert.equal(st.size, 5);
    const list = await vfs.list("/");
    assert.ok(list.some((e) => e.path === "/c.txt" && (e.modified === null || e.modified instanceof Date)));
    const sink = await vfs.writeStream("/stream.bin");
    await sink.write("chunk1-");
    await sink.write(new TextEncoder().encode("chunk2"));
    await sink.close();
    let streamed = "";
    for await (const chunk of await vfs.readStream("/stream.bin")) {
      streamed += new TextDecoder().decode(chunk);
    }
    assert.equal(streamed, "chunk1-chunk2");
  } finally {
    await Volume.remove("desktop-align-vol").catch(() => {});
  }

  // 7) LogEntry class shape & text()
  const entry = new LogEntry({
    timestamp: new Date("2026-01-01T00:00:00Z"),
    source: "stdout",
    sessionId: 1,
    data: new TextEncoder().encode("hi"),
    cursor: "c1",
  });
  assert.ok(entry.timestamp instanceof Date);
  assert.equal(entry.text(), "hi");

  // 8) Snapshot group & Checkpoint separation
  const store = new MemorySnapshotStore();
  await store.save("grp-a/c1", new Uint8Array([1, 2, 3]));
  const builtCfg = await Sandbox.builder("src").image("alpine").build();
  const ckpt = Checkpoint.register("grp-a", "src", 3, builtCfg, store, "grp-a/c1");
  const grp = await Snapshot.get("grp-a");
  assert.equal((await grp.head())?.id, ckpt.id);
  assert.equal((await grp.inspect()).checkpointCount, 1);
  await grp.clearHead();
  assert.equal(await grp.head(), null);
  await grp.setHead(ckpt.name);
  assert.equal((await grp.head())?.id, ckpt.id);
  const removed = await grp.remove();
  assert.equal(removed.removedCheckpoints, 1);

  // 9) Sandbox.list() returns { sandboxes } and Sandbox.listWith() filters by label/limit
  const page = await Sandbox.list();
  assert.ok(Array.isArray(page.sandboxes));
  const filtered = await Sandbox.listWith((b) => b.limit(10).label("env", "none"));
  assert.deepEqual(filtered.sandboxes, []);
});

test("CatalogStore persists redacted sandboxes, volumes, and snapshots across simulated reloads", async () => {
  const {
    CatalogStore,
    Checkpoint,
    InvalidConfigError,
    MemorySnapshotStore,
    Microsandbox,
    SandboxNotRunningError,
    Snapshot,
  } = await import("../dist/index.js");
  const { persistCatalog, resetCatalogState } = await import("../dist/catalog.js");

  const backingSnapStore = new MemorySnapshotStore();
  const catalogStore = CatalogStore.fromSnapshotStore(backingSnapStore);
  Microsandbox.configure({ snapshotStore: backingSnapStore, catalogStore });

  try {
    const vol = await Volume.builder("reload-vol").directory().quota(12).label("tier", "cache").create();
    assert.equal(vol.name, "reload-vol");

    const grp = await Snapshot.open("reload-lessons");
    assert.equal(grp.name, "reload-lessons");

    const secretLiteral = "sk-never-persist-catalog-secret";
    const sbxCfg = await Sandbox.builder("reload-secret-sbx")
      .image("alpine")
      .label("team", "web")
      .network((n) => n.secret((s) => s.env("API_KEY").value(secretLiteral).allow("api.example.com")))
      .build();
    const ephCfg = await Sandbox.builder("reload-ephemeral-sbx")
      .image("alpine")
      .ephemeral()
      .build();

    await backingSnapStore.save("snap-reload-1", new Uint8Array([1, 2, 3, 4]));
    const ckpt = Checkpoint.register("reload-lessons", "reload-secret-sbx", 4, sbxCfg, backingSnapStore, "snap-reload-1");
    assert.equal(ckpt.group, "reload-lessons");

    runtime.sandboxes.set("reload-secret-sbx", {
      id: "sbx-persist-1",
      name: "reload-secret-sbx",
      options: { name: "reload-secret-sbx", image: "alpine", config: sbxCfg },
      config: sbxCfg,
      createdAt: new Date("2026-01-01T00:00:00Z"),
      updatedAt: new Date("2026-01-01T00:00:00Z"),
      lastFailureMessage: null,
      sandbox: Sandbox.fromPersistedRecord({
        id: "sbx-persist-1",
        name: "reload-secret-sbx",
        options: { name: "reload-secret-sbx", image: "alpine", config: sbxCfg },
        config: sbxCfg,
        createdAt: new Date("2026-01-01T00:00:00Z"),
        updatedAt: new Date("2026-01-01T00:00:00Z"),
        lastFailureMessage: null,
        sandbox: null,
        status: "stopped",
      }),
      status: "stopped",
    });
    runtime.sandboxes.set("reload-ephemeral-sbx", {
      id: "sbx-eph-1",
      name: "reload-ephemeral-sbx",
      options: { name: "reload-ephemeral-sbx", image: "alpine", config: ephCfg },
      config: ephCfg,
      createdAt: new Date("2026-01-01T00:00:00Z"),
      updatedAt: new Date("2026-01-01T00:00:00Z"),
      lastFailureMessage: null,
      sandbox: null,
      status: "stopped",
    });
    await persistCatalog();

    // Persisted raw catalog bytes must NEVER contain the literal secret value.
    const rawCatalogBytes = await backingSnapStore.load("msb-catalog-v1");
    assert.ok(rawCatalogBytes && rawCatalogBytes.length > 0);
    const rawCatalogText = new TextDecoder().decode(rawCatalogBytes);
    assert.equal(rawCatalogText.includes(secretLiteral), false, "literal secret must never persist in catalog");

    // Simulate full browser reload / mobile app restart: wipe all in-memory maps.
    runtime.sandboxes.clear();
    runtime.volumes.clear();
    runtime.snapshots.clear();
    runtime.snapshotGroups.clear();
    resetCatalogState();

    // Re-hydrate volumes, snapshot groups, checkpoints, and sandboxes automatically.
    const hydratedVol = await Volume.get("reload-vol");
    assert.equal((await hydratedVol.info()).quotaMib, 12);
    assert.deepEqual((await hydratedVol.info()).labels, [["tier", "cache"]]);

    const hydratedGrp = await Snapshot.get("reload-lessons");
    assert.equal((await hydratedGrp.head())?.id, ckpt.id);
    assert.equal((await Checkpoint.get(ckpt.id)).storeKey, "snap-reload-1");

    const listed = await Sandbox.list();
    assert.ok(listed.sandboxes.some((s) => s.name === "reload-secret-sbx"));
    assert.equal(listed.sandboxes.some((s) => s.name === "reload-ephemeral-sbx"), false);

    const hydratedSbx = await Sandbox.get("reload-secret-sbx");
    assert.equal(await hydratedSbx.status(), "stopped");
    assert.equal((await hydratedSbx.config()).labels.team, "web");
    await assert.rejects(() => hydratedSbx.exec("echo", ["hi"]), SandboxNotRunningError);
    assert.throws(() => hydratedSbx.fs(), SandboxNotRunningError);

    // Starting a persisted sandbox whose secret value was redacted must fail closed.
    await assert.rejects(() => Sandbox.start("reload-secret-sbx"), InvalidConfigError);

    // Deletions must also persist across a second reload.
    await Sandbox.remove("reload-secret-sbx");
    await Volume.remove("reload-vol");
    await hydratedGrp.remove();

    runtime.sandboxes.clear();
    runtime.volumes.clear();
    runtime.snapshots.clear();
    runtime.snapshotGroups.clear();
    resetCatalogState();

    assert.equal((await Sandbox.list()).sandboxes.some((s) => s.name === "reload-secret-sbx"), false);
    assert.equal((await Volume.list()).some((v) => v.name === "reload-vol"), false);
    assert.equal((await Snapshot.list()).some((g) => g.name === "reload-lessons"), false);
  } finally {
    runtime.sandboxes.delete("reload-secret-sbx");
    runtime.sandboxes.delete("reload-ephemeral-sbx");
    runtime.volumes.delete("reload-vol");
    runtime.snapshotGroups.delete("reload-lessons");
    Microsandbox.reset();
  }
});

test("CatalogStore handles rollback, store isolation, URL redaction, clearHead, WebView store binding, and custom volumes", async () => {
  const {
    CatalogStore,
    Checkpoint,
    MemoryShare,
    MemorySnapshotStore,
    Microsandbox,
    Snapshot,
    SnapshotNotFoundError,
    Volume,
    VolumeNotFoundError,
  } = await import("../dist/index.js");
  const { captureSnapshot, lookupCheckpoint } = await import("../dist/resources.js");
  const { resetCatalogState } = await import("../dist/catalog.js");

  const reload = () => {
    runtime.volumes.clear();
    runtime.snapshots.clear();
    runtime.snapshotGroups.clear();
    runtime.sandboxes.clear();
    resetCatalogState();
  };

  try {
    // 1) Switching CatalogStore isolates store A from store B.
    const storeA = CatalogStore.memory();
    const storeB = CatalogStore.memory();
    const snapStore = new MemorySnapshotStore();
    Microsandbox.configure({ catalogStore: storeA, snapshotStore: snapStore });
    await Volume.builder("vol-a").create();
    Microsandbox.configure({ catalogStore: storeB });
    await Volume.builder("vol-b").create();
    assert.deepEqual(
      (await storeA.load()).volumes.map((v) => v.name),
      ["vol-a"],
    );
    assert.deepEqual(
      (await storeB.load()).volumes.map((v) => v.name),
      ["vol-b"],
    );

    // 2) Signed image URLs & proxy URLs are redacted in persisted catalog & metadata.
    const signedToken = "signed-download-secret-token";
    const sbxCfg = await Sandbox.builder("redacted-url-sbx")
      .image(`https://user:pass@example.org/disk.img?token=${signedToken}#frag`)
      .network((n) => n.secretEnvSimple("ENV", "literal-value-123", "example.org"))
      .build();
    const capture = (name) =>
      captureSnapshot("rb-group", { name }, async () => ({
        config: sbxCfg,
        sourceSandbox: "redacted-url-sbx",
        encoded: new Uint8Array([1, 2]),
        storeKey: name,
        store: snapStore,
      }));
    await capture("old");
    const serialized = JSON.stringify(await storeB.load());
    assert.equal(serialized.includes(signedToken), false, "signed URL query token must not persist");
    assert.equal(serialized.includes("user:pass"), false, "URL userinfo must not persist");
    assert.equal(serialized.includes("literal-value-123"), false, "network secret must not persist");
    assert.equal(serialized.includes("https://example.org/disk.img"), true, "base image URL preserved");

    // 3) Failed persistCatalog rolls back snapshot group head & members so no dangling pointer survives.
    const origSave = storeB.save.bind(storeB);
    storeB.save = async () => {
      throw new Error("quota");
    };
    await assert.rejects(() => capture("new"), /quota/);
    assert.equal((await (await Snapshot.get("rb-group")).head())?.id, "rb-group/old");
    assert.equal(await snapStore.load("new"), null);
    storeB.save = origSave;
    await Volume.builder("vol-c").create();
    const durableGrp = (await storeB.load()).snapshotGroups.find((g) => g.name === "rb-group");
    assert.equal(durableGrp.head, "rb-group/old");
    assert.deepEqual(durableGrp.members, ["rb-group/old"]);

    // 4) WebViewRuntimeHost binds hydrated checkpoints to its native snapshotStore, clearHead is respected,
    //    and custom shareBackend volumes are not persisted as empty MemoryShares.
    const nativeStore = new MemorySnapshotStore();
    const host = new WebViewRuntimeHost(
      { onFromNative: () => () => {}, sendToNative() {} },
      { snapshotStore: nativeStore, persistCatalogInSnapshotStore: true },
    );
    const plainCfg = await Sandbox.builder("wv-src").image("alpine").build();
    await captureSnapshot("wv-grp", { name: "one" }, async () => ({
      config: plainCfg,
      sourceSandbox: "wv-src",
      encoded: new Uint8Array([9]),
      storeKey: "one",
      store: nativeStore,
    }));
    await (await Snapshot.get("wv-grp")).clearHead();
    const customShare = new MemoryShare();
    await Volume.builder("custom-vol").shareBackend(customShare).create();

    reload();
    assert.equal(await (await Snapshot.get("wv-grp")).head(), null);
    await assert.rejects(() => Checkpoint.get("wv-grp"), SnapshotNotFoundError);
    assert.equal(lookupCheckpoint("wv-grp/one").store, nativeStore);
    await host.dispatch("msb.snapshot.remove", { name: "wv-grp/one" });
    assert.equal(await nativeStore.load("one"), null);

    await assert.rejects(() => Volume.get("custom-vol"), VolumeNotFoundError);
    const rebound = await Volume.builder("custom-vol").shareBackend(customShare).create();
    assert.equal(rebound.name, "custom-vol");
    assert.equal(runtime.volumes.get("custom-vol").share, customShare);

    // 5) Concurrent writes cannot leak a rolled-back capture into durable storage.
    const concStore = CatalogStore.memory();
    const concSnap = new MemorySnapshotStore();
    Microsandbox.configure({ catalogStore: concStore, snapshotStore: concSnap });
    const concOrigSave = concStore.save.bind(concStore);
    let volPromise;
    concStore.save = async (st) => {
      if (st.snapshotGroups.some((g) => g.name === "conc-grp")) {
        // Trigger a concurrent Volume.create() while captureSnapshot's persist is in-flight & about to fail.
        if (!volPromise) {
          volPromise = Volume.builder("conc-vol").create();
        }
        await new Promise((r) => setTimeout(r, 15));
        throw new Error("delayed-quota");
      }
      return concOrigSave(st);
    };
    const capOutcome = await captureSnapshot("conc-grp", { name: "bad" }, async () => ({
      config: plainCfg,
      sourceSandbox: "wv-src",
      encoded: new Uint8Array([7]),
      storeKey: "conc-bad",
      store: concSnap,
    })).then(
      () => "fulfilled",
      () => "rejected",
    );
    assert.equal(capOutcome, "rejected");
    assert.ok(volPromise, "concurrent Volume.create must have been scheduled during failed save");
    await volPromise;
    assert.equal(await concSnap.load("conc-bad"), null);
    const concDurable = await concStore.load();
    assert.equal(concDurable.snapshotGroups.some((g) => g.name === "conc-grp"), false);
    assert.equal(concDurable.volumes.some((v) => v.name === "conc-vol"), true);

    // 6) Delayed hydration from store A cannot import A's volumes into store B,
    //    active sandboxes from store A are not persisted into store B, and stale Snapshot handles cannot delete B's group.
    const slowA = CatalogStore.memory();
    const fastB = CatalogStore.memory();
    Microsandbox.configure({ catalogStore: slowA, snapshotStore: concSnap });
    await Volume.builder("slow-a-vol").create();
    const grpInA = await Snapshot.open("shared-grp");
    await captureSnapshot("shared-grp", { name: "c1" }, async () => ({
      config: plainCfg,
      sourceSandbox: "wv-src",
      encoded: new Uint8Array([3]),
      storeKey: "a-c1",
      store: concSnap,
    }));
    // Simulate active sandbox belonging to store A's generation.
    const { getCatalogGeneration } = await import("../dist/catalog.js");
    runtime.sandboxes.set("active-in-a", {
      id: "sbx-a-live",
      name: "active-in-a",
      options: { name: "active-in-a", image: "alpine", config: plainCfg },
      config: plainCfg,
      createdAt: new Date(),
      updatedAt: new Date(),
      lastFailureMessage: null,
      sandbox: Sandbox.fromPersistedRecord({
        id: "sbx-a-live",
        name: "active-in-a",
        options: { name: "active-in-a", image: "alpine", config: plainCfg },
        config: plainCfg,
        createdAt: new Date(),
        updatedAt: new Date(),
        lastFailureMessage: null,
        sandbox: null,
        status: "running",
      }),
      status: "running",
      catalogGeneration: getCatalogGeneration(),
    });
    // Start a delayed load from slowA, then switch to fastB mid-flight.
    const origLoadA = slowA.load.bind(slowA);
    let releaseLoadA;
    slowA.load = () => new Promise((resolve) => { releaseLoadA = () => resolve(origLoadA()); });
    reload();
    const pendingHydrate = Volume.list();
    await new Promise((r) => setTimeout(r, 5));
    Microsandbox.configure({ catalogStore: fastB });
    await Volume.builder("fast-b-vol").create();
    releaseLoadA();
    await pendingHydrate;
    assert.deepEqual(
      (await fastB.load()).volumes.map((v) => v.name),
      ["fast-b-vol"],
    );
    assert.equal(
      (await fastB.load()).sandboxes.some((s) => s.name === "active-in-a"),
      false,
      "active sandbox from store A must not persist into store B",
    );
    // Stale group handle from store A must fail and not remove store B's identically named group.
    await captureSnapshot("shared-grp", { name: "c1" }, async () => ({
      config: plainCfg,
      sourceSandbox: "wv-src",
      encoded: new Uint8Array([4]),
      storeKey: "b-c1",
      store: concSnap,
    }));
    await assert.rejects(() => grpInA.remove(), SnapshotNotFoundError);
    assert.equal((await (await Snapshot.get("shared-grp")).head())?.id, "shared-grp/c1");
    assert.ok(await concSnap.load("b-c1"));

    // 7) Relative and protocol-relative signed image URLs are redacted.
    const { redactSandboxConfig } = await import("../dist/resources.js");
    const relCfg = await Sandbox.builder("rel-url-sbx")
      .image("/assets/alpine.erofs?token=rel-secret#frag")
      .build();
    const protoRelCfg = await Sandbox.builder("proto-rel-sbx")
      .image("//user:pass@cdn.example.org/alpine.erofs?sig=proto-secret")
      .build();
    assert.equal(redactSandboxConfig(relCfg).image, "/assets/alpine.erofs");
    assert.equal(redactSandboxConfig(protoRelCfg).image, "//cdn.example.org/alpine.erofs");

    // 8) Cleared head forbids raw-key fallback in Sandbox.restore("group").
    await (await Snapshot.get("shared-grp")).clearHead();
    await concSnap.save("shared-grp", new Uint8Array([1, 2, 3]));
    await assert.rejects(
      () => Sandbox.restore("shared-grp").snapshotStore(concSnap).restore(),
      SnapshotNotFoundError,
    );

    // 9) attachFlutterWebBridge preserves an already-configured snapshotStore.
    const { attachFlutterWebBridge } = await import("../dist/webview-host.js");
    const preStore = new MemorySnapshotStore();
    await preStore.save("pre-existing", new Uint8Array([42]));
    Microsandbox.configure({ snapshotStore: preStore });
    const flutterHost = attachFlutterWebBridge();
    assert.deepEqual(await flutterHost.snapshotStore.load("pre-existing"), new Uint8Array([42]));
    flutterHost.close();

    // 10) pause() rejects immediately when vm.snapshot() rejects before commit.
    const dummySbx = Sandbox.fromPersistedRecord({
      id: "sbx-pause-err",
      name: "pause-err",
      options: { name: "pause-err", image: "alpine", config: plainCfg },
      config: plainCfg,
      createdAt: new Date(),
      updatedAt: new Date(),
      lastFailureMessage: null,
      sandbox: null,
      status: "running",
    });
    dummySbx._status = "running";
    dummySbx.vm = { snapshot: () => Promise.reject(new Error("vm-snapshot-failed")) };
    await assert.rejects(() => dummySbx.pause(), /vm-snapshot-failed/);

    // 11) Failed Checkpoint.destroy(), Snapshot.remove(), and Volume.remove() commit catalog before deleting bytes and roll back cleanly.
    const delStore = CatalogStore.memory();
    const delSnap = new MemorySnapshotStore();
    Microsandbox.configure({ catalogStore: delStore, snapshotStore: delSnap });
    await Volume.builder("del-vol").create();
    await captureSnapshot("del-grp", { name: "c1" }, async () => ({
      config: plainCfg,
      sourceSandbox: "wv-src",
      encoded: new Uint8Array([5, 6]),
      storeKey: "del-k1",
      store: delSnap,
    }));
    const delOrigSave = delStore.save.bind(delStore);
    delStore.save = async () => { throw new Error("disk-full"); };
    await assert.rejects(() => Volume.remove("del-vol"), /disk-full/);
    await assert.rejects(() => Checkpoint.remove("del-grp/c1"), /disk-full/);
    await assert.rejects(() => (Snapshot.get("del-grp").then((g) => g.remove())), /disk-full/);
    assert.ok(await delSnap.load("del-k1"), "checkpoint bytes must remain intact when catalog save fails");
    delStore.save = delOrigSave;
    await Volume.builder("del-vol-2").create();
    const afterFailedDeletes = await delStore.load();
    assert.equal(afterFailedDeletes.volumes.some((v) => v.name === "del-vol"), true);
    assert.equal(afterFailedDeletes.checkpoints.some((c) => c.metadata.id === "del-grp/c1"), true);

    // 12) Active sandbox handle from store A with the same name as a saved sandbox in store B must not erase B's saved sandbox.
    const storeShadowA = CatalogStore.memory();
    const storeShadowB = CatalogStore.memory();
    await storeShadowB.save({
      version: 1,
      sandboxes: [{
        id: "sbx-b-saved",
        name: "shared-sbx",
        config: plainCfg,
        createdAt: "2026-01-01T00:00:00.000Z",
        updatedAt: "2026-01-01T00:00:00.000Z",
        lastFailureMessage: null,
      }],
      volumes: [],
      checkpoints: [],
      snapshotGroups: [],
      seqs: { sandboxIdSeq: 2, volumeSeq: 1, snapshotSeq: 1 },
    });
    Microsandbox.configure({ catalogStore: storeShadowA, snapshotStore: delSnap });
    const genA = getCatalogGeneration();
    runtime.sandboxes.set("shared-sbx", {
      id: "sbx-a-active",
      name: "shared-sbx",
      options: { name: "shared-sbx", image: "alpine", config: plainCfg },
      config: plainCfg,
      createdAt: new Date(),
      updatedAt: new Date(),
      lastFailureMessage: null,
      sandbox: Sandbox.fromPersistedRecord({
        id: "sbx-a-active",
        name: "shared-sbx",
        options: { name: "shared-sbx", image: "alpine", config: plainCfg },
        config: plainCfg,
        createdAt: new Date(),
        updatedAt: new Date(),
        lastFailureMessage: null,
        sandbox: null,
        status: "running",
      }),
      status: "running",
      catalogGeneration: genA,
    });
    Microsandbox.configure({ catalogStore: storeShadowB });
    await Volume.builder("b-other-vol").create();
    const loadedShadowB = await storeShadowB.load();
    assert.equal(
      loadedShadowB.sandboxes.some((s) => s.id === "sbx-b-saved" && s.name === "shared-sbx"),
      true,
      "active handle from store A must not erase store B's saved sandbox",
    );

    // 13) In-flight capture from store A fails cleanly if catalog switches to store B before publication.
    const switchA = CatalogStore.memory();
    const switchB = CatalogStore.memory();
    Microsandbox.configure({ catalogStore: switchA, snapshotStore: delSnap });
    await assert.rejects(
      () => captureSnapshot("switch-grp", { name: "c1" }, async () => {
        Microsandbox.configure({ catalogStore: switchB });
        return {
          config: plainCfg,
          sourceSandbox: "wv-src",
          encoded: new Uint8Array([8]),
          storeKey: "switch-k1",
          store: delSnap,
        };
      }),
      /catalog store changed/,
    );
    assert.equal(await delSnap.load("switch-k1"), null);
    assert.equal((await switchB.load())?.snapshotGroups.length ?? 0, 0);

    // 14) Failed save on store A that rejects AFTER switching to store B must NOT roll back into store B's registry.
    const rbA = CatalogStore.memory();
    const rbB = CatalogStore.memory();
    Microsandbox.configure({ catalogStore: rbA, snapshotStore: delSnap });
    await captureSnapshot("rb-cross", { name: "c1" }, async () => ({
      config: plainCfg,
      sourceSandbox: "wv-src",
      encoded: new Uint8Array([11]),
      storeKey: "rb-a-c1",
      store: delSnap,
    }));
    let rejectSaveA;
    rbA.save = () => new Promise((_, reject) => { rejectSaveA = reject; });
    const pendingDelA = Checkpoint.remove("rb-cross/c1").then(
      () => "fulfilled",
      () => "rejected",
    );
    await new Promise((r) => setTimeout(r, 5));
    Microsandbox.configure({ catalogStore: rbB });
    await captureSnapshot("rb-cross", { name: "c1" }, async () => ({
      config: plainCfg,
      sourceSandbox: "wv-src",
      encoded: new Uint8Array([22]),
      storeKey: "rb-b-c1",
      store: delSnap,
    }));
    rejectSaveA(new Error("late-a-failure"));
    assert.equal(await pendingDelA, "rejected");
    assert.equal(lookupCheckpoint("rb-cross/c1").storeKey, "rb-b-c1", "A rollback must never overwrite B");

    // 15) Pre-hydration synchronous Checkpoint.register does not collide with persisted grp/ckpt-1.
    const preHydrateStore = CatalogStore.memory();
    Microsandbox.configure({ catalogStore: preHydrateStore, snapshotStore: delSnap });
    await captureSnapshot("pre-grp", {}, async () => ({
      config: plainCfg,
      sourceSandbox: "wv-src",
      encoded: new Uint8Array([33]),
      storeKey: "persisted-k1",
      store: delSnap,
    }));
    const persistedId = (await (await Snapshot.get("pre-grp")).head()).id;
    reload();
    runtime.snapshotSeq = 1;
    const regCkpt = Checkpoint.register("pre-grp", "wv-src", 1, plainCfg, delSnap, "registered-k2");
    assert.notEqual(regCkpt.id, persistedId, "pre-hydration auto ID must not collide with persisted ckpt-1");
    const preGrpAfter = await Snapshot.get("pre-grp");
    const membersAfter = (await preGrpAfter.checkpoints()).map((c) => c.id);
    assert.ok(membersAfter.includes(persistedId), "persisted checkpoint must survive pre-hydration register");
    assert.ok(membersAfter.includes(regCkpt.id), "registered checkpoint must also be present");

    // 16) Cross-store Sandbox.remove, Sandbox.restore, Volume.ensureMountShare, and capturing reservations are isolated by generation.
    const isoA = CatalogStore.memory();
    const isoB = CatalogStore.memory();
    await isoB.save({
      version: 1,
      sandboxes: [{
        id: "sbx-iso-b",
        name: "iso-sbx",
        config: plainCfg,
        createdAt: "2026-01-01T00:00:00.000Z",
        updatedAt: "2026-01-01T00:00:00.000Z",
        lastFailureMessage: null,
      }],
      volumes: [],
      checkpoints: [],
      snapshotGroups: [],
      seqs: { sandboxIdSeq: 2, volumeSeq: 1, snapshotSeq: 1 },
    });
    let releaseIsoA;
    isoA.load = () => new Promise((resolve) => { releaseIsoA = () => resolve(null); });
    Microsandbox.configure({ catalogStore: isoA, snapshotStore: delSnap });
    const removeFromA = Sandbox.remove("iso-sbx");
    const restoreFromA = Sandbox.restore("iso-grp").restore();
    const getRunningFromA = Sandbox.getRunning("iso-sbx");
    await new Promise((r) => setTimeout(r, 5));
    Microsandbox.configure({ catalogStore: isoB });
    await captureSnapshot("iso-grp", { name: "c1" }, async () => ({
      config: plainCfg,
      sourceSandbox: "wv-src",
      encoded: new Uint8Array([44]),
      storeKey: "iso-b-c1",
      store: delSnap,
    }));
    releaseIsoA();
    await assert.rejects(() => removeFromA, /catalog store changed/);
    await assert.rejects(() => restoreFromA, /catalog store changed/);
    await assert.rejects(() => getRunningFromA, /catalog store changed/);
    assert.equal((await Sandbox.get("iso-sbx")).id, "sbx-iso-b", "A remove must never delete B's sandbox");

    // ensureMountShare started on A must not return B's share when switching during A's delayed save.
    const mntA = CatalogStore.memory();
    const mntB = CatalogStore.memory();
    let releaseSaveMntA;
    mntA.save = () => new Promise((resolve) => { releaseSaveMntA = resolve; });
    Microsandbox.configure({ catalogStore: mntA, snapshotStore: delSnap });
    const shareFromA = Volume.ensureMountShare({ kind: "named", name: "mnt-vol", guest: "/data", namedMode: "create", readonly: false, noexec: false, nosuid: false, nodev: false });
    await new Promise((r) => setTimeout(r, 5));
    Microsandbox.configure({ catalogStore: mntB });
    await Volume.builder("mnt-vol").create();
    releaseSaveMntA();
    await assert.rejects(() => shareFromA, /catalog store changed/);

    // Pending capture reservation on store A must not block a same-named capture on store B.
    let releaseCapA;
    const capA = captureSnapshot("res-grp", { name: "same" }, async () => {
      await new Promise((resolve) => { releaseCapA = resolve; });
      return { config: plainCfg, sourceSandbox: "wv-src", encoded: new Uint8Array([1]), storeKey: "res-a", store: delSnap };
    });
    await new Promise((r) => setTimeout(r, 5));
    const capBStore = CatalogStore.memory();
    Microsandbox.configure({ catalogStore: capBStore, snapshotStore: delSnap });
    const capB = await captureSnapshot("res-grp", { name: "same" }, async () => ({
      config: plainCfg,
      sourceSandbox: "wv-src",
      encoded: new Uint8Array([2]),
      storeKey: "res-b",
      store: delSnap,
    }));
    assert.equal(capB.checkpoint.id, "res-grp/same");
    releaseCapA();
    await assert.rejects(() => capA, /catalog store changed/);
  } finally {
    reload();
    Microsandbox.reset();
  }
});
