import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { encodeRecord, readBool, readRecord, readText, required } from "@microsandbox/protocol-client";
import {
  CreateSnapshot, CreateSnapshotArchive, ForkSandbox,
  type SnapshotCaptureOptions, type ForkSandboxOptions,
  type SandboxConstruction,
} from "../src/index.js";

const fixtures = JSON.parse(readFileSync(new URL("../../../protocol-fixtures/supervisor-typed-options-v1.json", import.meta.url), "utf8")) as Record<string, string>;
const snapshot: SnapshotCaptureOptions = {
  guest_flush: "required", name: "checkpoint", group: "nightly", dest_dir: "/var/tmp/snapshots",
  labels: [["purpose", "restore-test"]], force: true, record_integrity: true, full: true,
};
const fork: ForkSandboxOptions = { guest_flush: "skip", record_integrity: false };
const id = Uint8Array.from([0, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 1]);

it("encodes construction inputs decoded by Rust without losing authorization or workload", () => {
  const spec = { name: "fixture", network: { interface: {
    ipv4_address: [172, 16, 0, 6],
    ipv6_address: [253, 66, 109, 115, 0, 98, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2],
  } } };
  const payload: SandboxConstruction<typeof spec, never> = {
    spec, caller: null,
    resources: { allow_missing: false, inherit: true, captured: ["/disk"], mapped: ["/data"] },
    external_mount_policy: "strict",
    restore: { source: { kind: "id", value: "parity:full" }, disk_only: false, cow_memory: true, base: null },
    workload: { kind: "background" }, original_command: { kind: "restore", command: null },
    init_owns_workload: false, init_workload_arg_count: 0,
  };
  expect(Buffer.from(encodeRecord(payload)).toString("hex")).toBe(fixtures.construction);
});

it("encodes exactly the typed option bytes decoded and re-encoded by Rust", () => {
  expect(Buffer.from(encodeRecord(snapshot)).toString("hex")).toBe(fixtures.snapshot_capture);
  expect(Buffer.from(encodeRecord(fork)).toString("hex")).toBe(fixtures.fork_options);
  const decoded = readRecord(Buffer.from(fixtures.snapshot_capture!, "hex"));
  expect(readText(required(decoded, "name"))).toBe("checkpoint");
  expect(readBool(required(decoded, "full"))).toBe(true);
  expect(decoded.has("schema_generation")).toBe(false);
  expect(decoded.has("cbor")).toBe(false);
});

it("embeds capture and fork fields in the request rather than another encoded document", () => {
  const sandbox = { kind: "name" as const, name: "source" };
  const requests = [
    new CreateSnapshot({ supervisor_request_id: id, intent: { sandbox, options: snapshot } }),
    new CreateSnapshotArchive({ supervisor_request_id: id, intent: { sandbox, options: snapshot, output_path: "/var/tmp/capture.tar", plain_tar: true } }),
    new ForkSandbox({ supervisor_request_id: id, intent: { sandbox, children: [], options: fork } }),
  ];
  for (const request of requests) {
    const mutation = readRecord(request.message().payload);
    const intent = readRecord(required(mutation, "intent"));
    const options = readRecord(required(intent, "options"));
    expect(options.has("guest_flush")).toBe(true);
    expect(options.has("schema_generation")).toBe(false);
    expect(options.has("cbor")).toBe(false);
    expect(options.has("source_sandbox")).toBe(false);
  }
});
