import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  InvalidConfigError,
  MiB,
  NetworkBuilderError,
  NetworkPolicy,
  Sandbox,
  SandboxNotFoundError,
  buildSandboxConfigRust,
  buildVolumeConfigRust,
  createRustBridgeClient,
  initRustCore,
  isRustCoreReady,
  rustSdkVersion,
  validateNetworkPolicyRust,
  validateSandboxNameRust,
} from "../dist/index.js";
import "../dist/node.js";

describe("sdk/wasm (microsandbox-wasm) Rust core integration", () => {
  it("loads compiled sdk/rust Wasm core and validates sandbox names + RFC 2181 network policies", async () => {
    await initRustCore();
    assert.equal(isRustCoreReady(), true);

    const version = await rustSdkVersion();
    assert.match(version, /^\d+\.\d+\.\d+/);

    await validateSandboxNameRust("web-sandbox-1");
    await assert.rejects(() => validateSandboxNameRust(""), InvalidConfigError);
    await assert.rejects(() => validateSandboxNameRust("bad/name"), InvalidConfigError);

    const validPolicy = NetworkPolicy.builder()
      .defaultDeny()
      .egress((r) => r.tcp().port(443).allowDomain("api.example.com"))
      .build();
    const canonical = await validateNetworkPolicyRust(validPolicy);
    assert.equal(canonical.default_egress, "deny");
    assert.equal(Array.isArray(canonical.rules), true);

    const invalidDomainPolicy = NetworkPolicy.builder()
      .defaultDeny()
      .egress((r) => r.tcp().port(443).allowDomain("bad..domain!"))
      .build();
    await assert.rejects(
      () => validateNetworkPolicyRust(invalidDomainPolicy),
      NetworkBuilderError,
    );

    const invalidIcmpIngressPolicy = {
      defaultEgress: "deny",
      defaultIngress: "deny",
      rules: [
        {
          direction: "ingress",
          action: "allow",
          protocols: ["icmpv4"],
          ports: [],
          destination: { kind: "any" },
        },
      ],
    };
    await assert.rejects(
      () => validateNetworkPolicyRust(invalidIcmpIngressPolicy),
      NetworkBuilderError,
    );
  });

  it("Sandbox.builder().build() automatically validates through real sdk/rust Wasm builder", async () => {
    const cfg = await Sandbox.builder("rust-validated")
      .image("alpine")
      .cpus(2)
      .memory(MiB(256))
      .network((n) =>
        n.policy(
          NetworkPolicy.builder()
            .defaultDeny()
            .egress((r) => r.tcp().port(443).allowDomain("registry.npmjs.org")),
        ),
      )
      .build();
    assert.equal(cfg.name, "rust-validated");

    const rustCanonical = await buildSandboxConfigRust(cfg);
    assert.equal(rustCanonical.name, "rust-validated");
    assert.equal(rustCanonical.resources.cpus, 2);
    assert.equal(rustCanonical.resources.memory_mib, 256);

    await assert.rejects(
      () => Sandbox.builder("invalid/slash-name").image("alpine").build(),
      InvalidConfigError,
    );

    await assert.rejects(
      () =>
        Sandbox.builder("bad-net-sbx")
          .image("alpine")
          .network((n) =>
            n.policy(
              NetworkPolicy.builder()
                .defaultDeny()
                .egress((r) => r.tcp().port(443).allowDomain("not..valid!")),
            ),
          )
          .build(),
      NetworkBuilderError,
    );

    const volCfg = await buildVolumeConfigRust({ name: "data", kind: "dir", quotaMib: 64 });
    assert.equal(volCfg.name, "data");
    await assert.rejects(() => buildVolumeConfigRust({ name: "" }), InvalidConfigError);
  });

  it("WasmBridgeClient drives sdk/rust BridgeContext over a host JS RPC transport", async () => {
    const calls = [];
    const client = await createRustBridgeClient(async (method, paramsJson) => {
      const params = JSON.parse(paramsJson);
      calls.push({ method, params });
      switch (method) {
        case "msb.sandbox.create":
          return JSON.stringify({
            sandboxId: "sbx-wasm-1",
            name: params.config.name,
            createdAt: "2026-12-10T20:00:00Z",
          });
        case "msb.sandbox.info":
          if (params.name === "missing") {
            throw JSON.stringify({
              code: "SANDBOX_NOT_FOUND",
              message: "sandbox `missing` not found",
            });
          }
          return JSON.stringify({
            id: "sbx-wasm-1",
            name: params.name,
            status: "running",
            createdAt: "2026-12-10T20:00:00Z",
          });
        case "msb.sandbox.list":
          return JSON.stringify({
            items: [{ id: "sbx-wasm-1", name: "wasm-demo", status: "running" }],
            nextCursor: null,
          });
        case "msb.sandbox.metrics":
          return JSON.stringify({
            cpuPercent: 7.5,
            memoryBytes: 24_000_000,
            memoryLimitBytes: 134_217_728,
            uptimeMs: 1200,
          });
        case "msb.sandbox.logs":
          return JSON.stringify({
            entries: [{ timestamp: 1765400000000, source: "stdout", line: "boot ok\n" }],
          });
        case "msb.volume.create":
          return JSON.stringify({
            id: "vol-wasm-1",
            name: params.name,
            kind: params.kind,
            quotaMib: params.quotaMib,
          });
        case "msb.volume.list":
          return JSON.stringify({
            items: [{ id: "vol-wasm-1", name: "shared", kind: "dir", quotaMib: 32 }],
          });
        default:
          return JSON.stringify({});
      }
    });

    try {
      const created = await client.createSandbox({
        name: "wasm-demo",
        image: "alpine",
        cpus: 1,
        memoryMib: 128,
        network: { enabled: false },
      });
      assert.equal(created.name, "wasm-demo");

      const listed = await client.listSandboxes();
      assert.equal(listed.items.length, 1);
      assert.equal(listed.items[0].name, "wasm-demo");

      const metrics = await client.sandboxMetrics("wasm-demo");
      assert.equal(metrics.memoryLimitBytes, 134_217_728);
      assert.equal(metrics.uptimeMs, 1200);

      const logs = await client.sandboxLogs("wasm-demo", { tail: 10 });
      assert.equal(logs.length, 1);
      assert.equal(logs[0].line, "boot ok\n");

      await assert.rejects(() => client.getSandbox("missing"), SandboxNotFoundError);

      const vol = await client.createVolume({ name: "shared", kind: "dir", quotaMib: 32 });
      assert.equal(vol.name, "shared");
      const vols = await client.listVolumes();
      assert.equal(vols.items[0].name, "shared");

      await client.stopSandbox("wasm-demo");
      await client.removeSandbox("wasm-demo");
      await client.removeVolume("shared");

      assert.ok(calls.some((c) => c.method === "msb.sandbox.create"));
      assert.ok(calls.some((c) => c.method === "msb.sandbox.metrics"));
      assert.ok(calls.some((c) => c.method === "msb.volume.create"));
    } finally {
      client.free();
    }
  });

  it("rejects malformed policy fields instead of rewriting them to allow/any/public", async () => {
    await initRustCore();
    await assert.rejects(
      () =>
        validateNetworkPolicyRust({
          defaultEgress: "allow",
          rules: [{ direction: "egress", action: "unknown", destination: { kind: "any" } }],
        }),
      InvalidConfigError,
    );
    await assert.rejects(
      () =>
        validateNetworkPolicyRust({
          defaultEgress: "deny",
          rules: [{ direction: "egress", action: "allow", destination: { kind: "madeup" } }],
        }),
      InvalidConfigError,
    );
    await assert.rejects(
      () =>
        validateNetworkPolicyRust({
          defaultEgress: "deny",
          rules: [
            {
              direction: "egress",
              action: "allow",
              ports: [{ start: 70000, end: 70000 }],
              destination: { kind: "any" },
            },
          ],
        }),
      InvalidConfigError,
    );
    await assert.rejects(
      () =>
        validateNetworkPolicyRust({
          defaultEgress: "deny",
          rules: [
            {
              direction: "egress",
              action: "allow",
              destination: { kind: "group", group: "not-a-group" },
            },
          ],
        }),
      InvalidConfigError,
    );
  });
});
