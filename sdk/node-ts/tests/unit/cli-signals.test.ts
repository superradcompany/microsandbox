import { type ChildProcess, spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

const cli = resolve("bin/microsandbox.cjs");
let root: string;
let msbPid: number | undefined;

/** Write a fake `msb` and return the environment that selects it. */
function fakeMsb(content: string, mode: number): NodeJS.ProcessEnv {
  const msb = join(root, process.platform === "win32" ? "msb.exe" : "msb");
  const library = join(root, "libkrunfw");
  writeFileSync(msb, content);
  chmodSync(msb, mode);
  writeFileSync(library, "fixture library");
  return { ...process.env, MSB_PATH: msb, MSB_LIBKRUNFW_PATH: library };
}

/** Run the CLI with a fake `msb` that loops until a signal ends it. */
async function startCli(trap: string): Promise<{ shim: ChildProcess; output: () => string }> {
  const script = `#!/bin/sh\n${trap}\necho "ready $$"\nwhile :; do sleep 0.05; done\n`;
  const shim = spawn(process.execPath, [cli], {
    env: fakeMsb(script, 0o755),
    stdio: ["ignore", "pipe", "inherit"],
  });
  let output = "";
  while (!output.includes("\n")) output += String((await once(shim.stdout!, "data"))[0]);
  msbPid = Number(output.match(/ready (\d+)/)![1]);
  shim.stdout!.on("data", (chunk) => { output += String(chunk); });
  return { shim, output: () => output };
}

beforeEach(() => { root = mkdtempSync(join(tmpdir(), "msb-signals-")); });
afterEach(() => {
  if (msbPid !== undefined) {
    try { process.kill(msbPid, "SIGKILL"); } catch { /* already gone */ }
    msbPid = undefined;
  }
  rmSync(root, { recursive: true, force: true });
});

// Windows has no signals to forward; the console delivers Ctrl+C to both processes.
describe.skipIf(process.platform === "win32")("CLI signals", () => {
  it.each(["SIGINT", "SIGTERM", "SIGHUP"] as const)("lets msb handle %s and returns its exit code", async (signal) => {
    const { shim, output } = await startCli(`trap 'echo stopped; exit 7' ${signal.slice(3)}`);
    shim.kill(signal);
    expect(await once(shim, "close")).toEqual([7, null]);
    expect(output()).toContain("stopped");
  }, 10_000);

  it("ends with the signal that ended msb", async () => {
    const { shim } = await startCli("");
    shim.kill("SIGTERM");
    expect(await once(shim, "exit")).toEqual([null, "SIGTERM"]);
    expect(() => process.kill(msbPid!, 0)).toThrow("ESRCH");
  }, 10_000);
});

it("reports an msb that cannot be started", () => {
  const result = spawnSync(process.execPath, [cli], { env: fakeMsb("not a program", 0o644), encoding: "utf8" });
  expect(result.status).toBe(127);
  expect(result.stderr).toContain("microsandbox: failed to run");
});
