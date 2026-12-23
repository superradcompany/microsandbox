import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";

// Keep the override local to the child: NAPI_RS_NATIVE_LIBRARY_PATH also affects
// native dependencies of the test runner. Normally use the package's raw loader.
const nativePath = process.env.MSB_TEST_NATIVE_LIBRARY_PATH ??
  fileURLToPath(new URL("../../native/index.cjs", import.meta.url));

// A native crash must fail the suite without killing Vitest. Batch all receiver
// probes into one isolated child process so we exercise every real N-API
// receiver-unwrapping boundary in <1s instead of spawning 84 Node processes.
const batchReceiverProbe = String.raw`
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const [nativePath, casesJson] = process.argv.slice(1);
const cases = JSON.parse(casesJson);
const native = createRequire(import.meta.url)(nativePath);
const results = {};

for (const [key, className, methodName, receiverKind] of cases) {
  // Emit a progress marker to stderr before each probe so a native crash
  // identifies the exact class, method, and receiver in childDiagnostic.
  process.stderr.write("probe: " + key + "\n");
  let errorDetail = null;
  try {
    const NativeClass = native[className];
    assert.equal(typeof NativeClass, "function", "native class must be exported");

    let invoke;
    if (receiverKind === "constructor") {
      invoke = () => Reflect.construct(NativeClass, []);
    } else {
      // Read the accessor itself without invoking it on the unwrapped prototype.
      // This exercises the getter's native receiver check, not a JS property read.
      const getterName = methodName.startsWith("get:") ? methodName.slice(4) : null;
      const method = getterName === null ? NativeClass.prototype[methodName]
        : Object.getOwnPropertyDescriptor(NativeClass.prototype, getterName)?.get;
      assert.equal(typeof method, "function", "native method must exist");
      let receiver;
      switch (receiverKind) {
        case "null": receiver = null; break;
        case "plain": receiver = {}; break;
        case "prototype": receiver = Object.create(NativeClass.prototype); break;
        case "wrong-class":
        case "wrong-class-prototype": {
          // Both constructors are pure builders; neither starts a VM. The other
          // native class supplies a genuine wrapped pointer with the wrong type.
          const OtherClass = className === "SnapshotBuilder"
            ? native.SandboxBuilder : native.SnapshotBuilder;
          receiver = new OtherClass("receiver-probe");
          if (receiverKind === "wrong-class-prototype") {
            Object.setPrototypeOf(receiver, NativeClass.prototype);
          }
          break;
        }
        default: assert.fail("unknown receiver probe");
      }
      const args = methodName === "exists" ? ["/unused"]
        : methodName === "cpus" ? [1]
        : methodName === "label" ? ["key", "value"] : [];
      invoke = () => Reflect.apply(method, receiver, args);
    }

    let rejected = false;
    try {
      await invoke();
    } catch (error) {
      assert.ok(error instanceof Error, "expected a JavaScript error");
      assert.ok(error.message.length > 0, "error must explain the refusal");
      if (receiverKind === "constructor") {
        assert.match(error.message, /constructor/i);
      } else {
        // A later SDK or VM failure is not evidence of receiver validation.
        assert.match(error.message,
          /illegal invocation|failed to unwrap|not an instance|type tag check failed|cannot borrow a null native value/i);
      }
      rejected = true;
    }
    assert.ok(rejected, "malformed receiver or factory-only constructor was accepted");
  } catch (failure) {
    errorDetail = failure instanceof Error ? failure.stack ?? failure.message : String(failure);
  }
  results[key] = errorDetail;
}
process.stdout.write(JSON.stringify(results));
`;

describe("native receiver validation", () => {
  const methods = [
    // The three PR pointer findings originate in generated N-API conversions
    // for these classes. Exercise their actual receiver boundary as well.
    ["Context", "get:kind"],
    ["SnapshotMetadata", "get:stateKind"],
    ["SandboxSshOps", "openClient"],
    ["SandboxFsOps", "exists"],
    ["Sandbox", "fs"],
    ["LogStream", "recv"],
    ["Job", "inspect"],
    ["JobAttachment", "recv"],
    ["JobLogStream", "next"],
    ["SandboxBuilder", "cpus"],
    ["SnapshotBuilder", "label"],
    ["SnapshotBuilder", "build"],
    ["SnapshotArchive", "get:id"],
    ["SnapshotArchive", "get:descriptorDigest"],
    ["SnapshotArchive", "get:path"],
  ] as const;

  const receivers = [
    "null",
    "plain",
    "prototype",
    "wrong-class",
    "wrong-class-prototype",
  ] as const;

  const constructorClasses = [
    "SnapshotMetadata",
    "SandboxSshOps",
    "SandboxFsOps",
    "Sandbox",
    "LogStream",
    "SnapshotArchive",
    "Job",
    "JobAttachment",
    "JobLogStream",
  ] as const;

  const allCases: [string, string, string, string][] = [];
  for (const [className, method] of methods) {
    for (const receiver of receivers) {
      allCases.push([`${className}.${method}:${receiver}`, className, method, receiver]);
    }
  }
  for (const className of constructorClasses) {
    allCases.push([`${className}.constructor:constructor`, className, "constructor", "constructor"]);
  }

  let results: Record<string, string | null> = {};
  let childDiagnostic = "";
  let childOk = false;

  beforeAll(() => {
    const child = spawnSync(process.execPath, [
      "--input-type=module", "--eval", batchReceiverProbe,
      nativePath, JSON.stringify(allCases),
    ], {
      encoding: "utf8",
      timeout: 30_000,
      maxBuffer: 1024 * 1024,
    });
    childDiagnostic = `status=${child.status} signal=${child.signal} error=${child.error ?? "none"}\n${child.stderr ?? ""}`;
    if (!child.error && child.signal === null && child.status === 0) {
      results = JSON.parse(child.stdout);
      childOk = true;
    }
  });

  for (const [key, className, method, receiver] of allCases) {
    const title = receiver === "constructor"
      ? `${className} rejects direct construction without crashing`
      : `${className}.${method} rejects a ${receiver} receiver without crashing`;
    it(title, () => {
      expect(childOk, childDiagnostic).toBe(true);
      expect(key in results, `missing probe result for ${key}`).toBe(true);
      expect(results[key], `${key}\n${results[key] ?? ""}`).toBeNull();
    });
  }
});
