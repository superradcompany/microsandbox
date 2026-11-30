import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  CborEnvelopeCodec, decodeEnvelope, decodeFrame, encodeEnvelope, encodeFrame, encodeRecord,
  readRecord, readUint, required, type ByteTransport,
} from "@microsandbox/protocol-client";
import {
  CreateSandbox, ModifySandbox, RestoreSnapshot, ProvideInputs, SupervisorClient, SupervisorClientError, decodeCatalogEvent, decodeOperationAccepted, decodeRevisionCompactedDetails, decodeWelcome,
  type SupervisorClientConfig, type SupervisorHello,
} from "../src/index.js";

const fixtures = JSON.parse(readFileSync(new URL("../../../protocol-fixtures/supervisor-v1.json", import.meta.url), "utf8")) as {
  preamble_hex: string;
  cases: Array<{ name: string; type: string; id: number; flags: number; generation: number; frame_hex: string }>;
};
const byName = (name: string) => fixtures.cases.find(value => value.name === name)!;
const raw = (name: string) => decodeFrame(Buffer.from(byName(name).frame_hex, "hex"));
const frame = (name: string) => new CborEnvelopeCodec().decode(raw(name));

const requestId = Uint8Array.from([0x01, 0x89, 0xab, 0xcd, 0xef, 0x70, 0x70, 0x01, 0x80, 2, 3, 4, 5, 6, 7, 8]);
const hello: SupervisorHello = {
  protocol: "msb.supervisor", min_generation: 1, max_generation: 1,
  implementation_version: "0.7.6", client_instance_id: new Uint8Array(16).fill(0x11),
  canonical_home_digest: new Uint8Array(32).fill(0x44),
  requested_limits: { max_frame_size: 256 * 1024, max_in_flight: 1_024, max_watches: 256 },
  resume_catalog_revision: 41n,
};

describe("generation-one Rust and TypeScript wire agreement", () => {
  it("pins MSBS plus the exact hello frame", () => {
    expect(fixtures.preamble_hex).toBe("4d534253");
    const encoded = encodeFrame({ id: 0, flags: 0, body: encodeEnvelope({
      v: 1, t: "supervisor.hello", p: encodeRecord(hello),
    }) });
    expect(Buffer.from(encoded).toString("hex")).toBe(byName("hello").frame_hex);
  });

  it("decodes the pinned welcome, accepted mutation, and watch event", () => {
    expect(decodeWelcome(frame("welcome").payload, hello)).toMatchObject({
      generation: 1, current_catalog_revision: 42n, oldest_catalog_revision: 7n,
      launch_profile: "service_managed",
    });
    expect(decodeOperationAccepted(frame("operation_accepted").payload)).toMatchObject({
      catalog_revision: 43n, lifecycle: "pending", already_terminal: false,
    });
    expect(decodeCatalogEvent(frame("catalog_event"))).toMatchObject({
      catalog_revision: 44n, sandbox: { name: "demo", desired_state: "running", observed_state: "starting" },
    });
    const codec = new CborEnvelopeCodec();
    const error = codec.decode({ id: 19, flags: 1, body: encodeEnvelope({
      v: 1, t: "supervisor.error", p: encodeRecord({
        code: "revision_compacted", retry_class: "after_revision", safe_action: "wait_for_revision", message: "resume later",
      }),
    }) });
    expect(() => decodeCatalogEvent(error)).toThrow(SupervisorClientError);
  });

  it("pins a portable create intent without JSON conversion", () => {
    const request = new CreateSandbox({
      durable: { mutation: {
        supervisor_request_id: requestId, expected_catalog_revision: 42n,
        intent: {
          sandbox_lineage_id: new Uint8Array(16).fill(0x33), name: "demo",
          spec: { schema_generation: 1, cbor: Uint8Array.of(0xa0) },
          create_options: {
            registry_insecure: true, registry_ca_certs: [Uint8Array.of(0x30, 0x31)],
            replace_existing: true, replace_timeout_ms: 5_000n,
          },
          isolation_profile: "linux-v1",
        },
      } },
    });
    const message = request.message();
    const encoded = encodeFrame({ id: 17, flags: 0, body: encodeEnvelope({ v: 1, t: message.type, p: message.payload }) });
    expect(Buffer.from(encoded).toString("hex")).toBe(byName("sandbox_create").frame_hex);
    expect(() => new CreateSandbox({
      durable: { mutation: {
        supervisor_request_id: new Uint8Array(16),
        intent: {
          sandbox_lineage_id: new Uint8Array(16).fill(0x33), name: "invalid",
          spec: { schema_generation: 1, cbor: Uint8Array.of(0xa0) },
          create_options: { registry_insecure: false, replace_existing: false, replace_timeout_ms: 0n },
          isolation_profile: "linux-v1",
        },
      } },
    })).toThrow();
  });

  it("pins transient input delivery without JSON conversion", () => {
    const request = new ProvideInputs({
      operation_id: new Uint8Array(16).fill(0x22),
      origin_supervisor_request_id: requestId,
      delivery: {
        input_delivery_id: new Uint8Array(16).fill(0x66),
        inputs: [{
          kind: "registry_auth", slot_id: 1,
          auth: { username: "fixture-user", password: "fixture-token" },
        }],
      },
    });
    const message = request.message();
    const encoded = encodeFrame({ id: 21, flags: 0, body: encodeEnvelope({ v: 1, t: message.type, p: message.payload }) });
    expect(Buffer.from(encoded).toString("hex")).toBe(byName("operation_provide_inputs").frame_hex);
  });

  it("encodes inline rotation values only in the transient part of a mixed modification", () => {
    const sentinel = "test-only-inline-rotation";
    const message = new ModifySandbox({
      durable: {
        mutation: { supervisor_request_id: requestId, intent: {
          sandbox: {kind: "name", name: "compiler"}, apply_policy: "no_restart",
          patch: {schema_generation: 1, cbor: encodeRecord({labels: [["team", "ci"]], secrets: [{name: "TOKEN"}]})},
        } },
        input_requirements: [{kind: "inline_secret", slot_id: 1}],
      },
      transient_inputs: {input_delivery_id: new Uint8Array(16).fill(0x66),
        inputs: [{kind: "inline_secret", slot_id: 1, value: sentinel}]},
    }).message();
    expect(message.type).toBe("sandbox.modify");
    const fields = readRecord(message.payload);
    expect(Buffer.from(required(fields, "durable")).includes(sentinel)).toBe(false);
    expect(Buffer.from(required(fields, "transient_inputs")).includes(sentinel)).toBe(true);
  });

  it("never sends explicit limits as a profile-only create or restore", () => {
    const spec = { schema_generation: 1, cbor: Uint8Array.of(0xa0) };
    for (const jail_limits of [undefined, { runtime_scratch_mib: 32, max_open_files: 8192 }, { max_tasks: 0 },
      { disk_read_bytes_per_sec: 1n << 34n, disk_read_iops: 8192n }]) {
      for (const profile of ["none", "linux-jail-v1"]) {
        const intent = { name: "compiler", sandbox_lineage_id: new Uint8Array(16).fill(1),
          create_options: { registry_insecure:false, replace_existing:false, replace_timeout_ms:0n, ...(jail_limits ? {jail_limits} : {}) }, isolation_profile:profile };
        const create = () => new CreateSandbox({ durable: { mutation: { supervisor_request_id:requestId, intent: {...intent, spec} } } }).message();
        const restore = () => new RestoreSnapshot({ durable: { mutation: { supervisor_request_id:requestId, intent: {...intent, options:spec} } } }).message();
        if (profile === "none" && jail_limits) { expect(create).toThrow(); expect(restore).toThrow(); continue; }
        const suffix = jail_limits ? ".limited" : "";
        expect(create().type).toBe("sandbox.create" + suffix);
        expect(restore().type).toBe("snapshot.restore" + suffix);
      }
    }
  });

  it("decodes typed catalog-compaction recovery details", () => {
    const details = decodeRevisionCompactedDetails(encodeRecord({
      oldest_available_revision: 7n,
      current_catalog_revision: 44n,
      compact_snapshot_token: Uint8Array.of(1, 2, 3),
    }));
    expect(details).toEqual({
      oldest_available_revision: 7n,
      current_catalog_revision: 44n,
      compact_snapshot_token: Uint8Array.of(1, 2, 3),
    });
  });
});

it("performs MSBS setup with caller identity and canonical-home binding", async () => {
  const welcome = raw("welcome");
  const bytes = encodeFrame(welcome);
  let offset = 0;
  const writes: Uint8Array[] = [];
  const transport: ByteTransport = {
    async read(maxBytes) {
      if (offset === bytes.length) return null;
      const chunk = bytes.subarray(offset, Math.min(bytes.length, offset + maxBytes));
      offset += chunk.length;
      return chunk;
    },
    async write(value) { writes.push(Uint8Array.from(value)); },
    async close() {},
  };
  const config: SupervisorClientConfig = {
    implementationVersion: "0.7.6", clientInstanceId: hello.client_instance_id,
    canonicalHomeDigest: hello.canonical_home_digest, resumeCatalogRevision: 41n,
    expectedHostPolicy: new Map([["deployment_profile", new Uint8Array(32).fill(0x66)]]),
  };
  const client = await SupervisorClient.connectTransport(transport, config);
  expect(Buffer.from(writes[0]!).toString("hex")).toBe(fixtures.preamble_hex);
  expect(Buffer.from(writes[1]!).toString("hex")).toBe(byName("hello").frame_hex);
  expect(client.ready.welcome.supervisor_instance_id).toEqual(new Uint8Array(16).fill(0x55));
  await client.close();
  offset = 0;
  writes.length = 0;
  await expect(SupervisorClient.connectTransport(transport, {
    ...config, expectedHostPolicy: new Map([["deployment_profile", new Uint8Array(32).fill(0x77)]]),
  })).rejects.toMatchObject({code: "invalid_options", delivery: "not_sent", message: expect.stringContaining("deployment_profile")});
  expect(writes).toHaveLength(2); // MSBS + hello, no application frame or retry.
});

it("clamps default watches to the configured in-flight ceiling", async () => {
  const welcome = encodeFrame({ id: 0, flags: 1, body: encodeEnvelope({
    v: 1, t: "supervisor.welcome", p: encodeRecord({
      protocol: "msb.supervisor", generation: 1, implementation_version: "test",
      supervisor_instance_id: new Uint8Array(16).fill(0x55),
      canonical_home_digest: hello.canonical_home_digest,
      effective_limits: { max_frame_size: 256 * 1024, max_in_flight: 4, max_watches: 4 },
      current_catalog_revision: 0n, oldest_catalog_revision: 0n, launch_profile: "autostarted",
      host_policy: {},
    }),
  }) });
  let offset = 0;
  const writes: Uint8Array[] = [];
  const transport: ByteTransport = {
    async read(maxBytes) {
      if (offset === welcome.length) return null;
      const chunk = welcome.subarray(offset, Math.min(welcome.length, offset + maxBytes));
      offset += chunk.length;
      return chunk;
    },
    async write(value) { writes.push(Uint8Array.from(value)); },
    async close() {},
  };
  const client = await SupervisorClient.connectTransport(transport, {
    implementationVersion: "test", clientInstanceId: hello.client_instance_id,
    canonicalHomeDigest: hello.canonical_home_digest,
  }, { limits: { maxInFlight: 4 } });
  const opening = decodeEnvelope(decodeFrame(writes[1]!).body);
  const limits = readRecord(required(readRecord(opening.p), "requested_limits"));
  expect(readUint(required(limits, "max_watches"), 32)).toBe(4n);
  await client.close();
});

it("returns connector configuration failures as Promise rejections", async () => {
  const connection = SupervisorClient.connectConnector({
    async connect() { throw new Error("connector must not run"); },
  }, {
    implementationVersion: "test", clientInstanceId: hello.client_instance_id,
    canonicalHomeDigest: hello.canonical_home_digest, maxWatches: 0,
  });
  expect(connection).toBeInstanceOf(Promise);
  await expect(connection).rejects.toBeDefined();
});
