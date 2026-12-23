import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import {
  Job, NetworkPolicyBuilder, Sandbox, SandboxAlreadyExistsError, Snapshot,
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
  const original = await Snapshot.get(group);
  assert.deepEqual(original.metadata.config.network.secrets, [secret]);
  await sandbox.rotateSecret(secret.envVar, "rotated-secret");
  const second = await sandbox.snapshotWith(group, () => ({ name: "two" }));
  const all = [created, second, await Snapshot.list(), await Snapshot.get(group),
    await host.dispatch("msb.snapshot.list", {}), await host.dispatch("msb.snapshot.get", { name })];
  assert.deepEqual(all[4].items[0].config.network.secrets, [wireSecret]);
  assert.deepEqual(all[5].config.network.secrets, [wireSecret]);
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
