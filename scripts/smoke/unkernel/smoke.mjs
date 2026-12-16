// End-to-end Phase 1 smoke test:
// Boots Microsandbox's unmodified aarch64 `agentd` as PID 1 inside `unkernel`
// (Linux-on-Wasm) over an Alpine EROFS root + tmpfs overlay, connects the
// TypeScript `@microsandbox/agent-client` over `AF_VSOCK` (`VsockTransport`),
// and verifies exec + filesystem round-trips + clean shutdown.

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { createKernel, fetchDistro, openDistroDisk } from "unkernel";
import { typedMessage } from "@microsandbox/agent-client";

import { UnkernelAgentHost } from "./host.mjs";
import { buildAgentdInitrd } from "./initrd.mjs";

const CONTROL_PORT = 5000;
const decoder = new TextDecoder();
const encoder = new TextEncoder();

const repoRoot = resolve(fileURLToPath(new URL("../../..", import.meta.url)));
const targetDir = process.env.CARGO_TARGET_DIR ?? resolve(repoRoot, "target");
const agentdPath = process.env.MSB_AGENTD_BIN
  ?? resolve(targetDir, "aarch64-unknown-linux-musl/release/agentd");

async function runExec(client, cmd, args = []) {
  const stream = await client.openStream(
    typedMessage("core.exec.request", { cmd, args, env: [], tty: false }),
  );
  let stdout = "";
  let stderr = "";
  let exitCode = null;
  let pid = null;

  for await (const frame of stream) {
    const payload = frame.decodePayload();
    if (frame.type === "core.exec.started") {
      pid = payload.pid;
    } else if (frame.type === "core.exec.stdout") {
      stdout += decoder.decode(payload.data);
    } else if (frame.type === "core.exec.stderr") {
      stderr += decoder.decode(payload.data);
    } else if (frame.type === "core.exec.exited") {
      exitCode = payload.code;
    } else if (frame.type === "core.exec.failed") {
      throw new Error(`exec failed: ${payload.message ?? JSON.stringify(payload)}`);
    }
  }
  return { pid, stdout, stderr, exitCode };
}

async function main() {
  console.log(`[1/5] Loading static aarch64 agentd from ${agentdPath}`);
  const agentdBytes = await readFile(agentdPath);
  const initrd = buildAgentdInitrd(agentdBytes);
  console.log(`      initrd built: ${(initrd.length / (1024 * 1024)).toFixed(2)} MiB`);

  console.log("[2/5] Fetching/opening Alpine aarch64 EROFS image");
  const distroPath = await fetchDistro("alpine", {
    releaseUrl:
      process.env.UNKERNEL_RELEASE_URL ||
      "https://github.com/pithings/unkernel/releases/download/v0.3.0-261208-e33fa0c/",
  });
  const distroDisk = await openDistroDisk(distroPath);

  console.log("[3/5] Booting unkernel with agentd as PID 1 (backend=unkernel)");
  const consoleLines = [];
  const vm = await createKernel({
    initrd,
    disks: [distroDisk],
    memoryMiB: 256,
    cmdline: [
      "console=hvc0",
      "rdinit=/init",
      "microsandbox.backend=unkernel",
      `microsandbox.vsock_control_port=${CONTROL_PORT}`,
      "microsandbox.runtime_fs=tmpfs",
      "microsandbox.aslr=0",
    ].join(" "),
  });

  vm.onOutput((bytes) => {
    const text = decoder.decode(bytes);
    consoleLines.push(text);
    if (process.env.MSB_WASM_VERBOSE === "1") {
      process.stdout.write(text);
    }
  });

  const listener = vm.vsock.listen(CONTROL_PORT);

  try {
    const host = await UnkernelAgentHost.bootstrap(listener, {
      init_failure_ack: true,
      block_root: {
        kind: "oci-erofs",
        lower: "/dev/wda",
        upper: { kind: "tmpfs", size_mib: 64 },
      },
      hostname: "msb-unkernel",
    });

    const ready = host.ready;
    console.log(
      `      agentd ready! version=${ready.agent_version} ` +
      `boot=${(Number(ready.boot_time_ns) / 1e6).toFixed(1)}ms ` +
      `init=${(Number(ready.init_time_ns) / 1e6).toFixed(1)}ms`,
    );

    const client = await host.connectClient();

    console.log("[4/5] Running exec + fs protocol checks over AF_VSOCK");
    const execRes = await runExec(client, "/bin/sh", [
      "-c",
      "uname -s -m && cat /etc/alpine-release && hostname && echo hello-from-unkernel",
    ]);
    assert.equal(execRes.exitCode, 0, `expected exit 0, got ${execRes.exitCode}, stderr=${execRes.stderr}`);
    assert.match(execRes.stdout, /Linux/);
    assert.match(execRes.stdout, /msb-unkernel/);
    assert.match(execRes.stdout, /hello-from-unkernel/);
    console.log("      exec OK:\n" + execRes.stdout.trim().split("\n").map((l) => `        ${l}`).join("\n"));

    // Filesystem round-trip via core.fs.request (OpenFile -> Write -> CloseHandle -> Read).
    const testPath = "/tmp/msb-unkernel-smoke.txt";
    const testBody = "microsandbox agentd inside unkernel wasm!\n";

    const openWriteResp = (await client.request(
      typedMessage("core.fs.request", {
        op: {
          OpenFile: {
            path: testPath,
            options: {
              read: false,
              write: true,
              create: true,
              truncate: true,
              append: false,
              create_new: false,
              mode: null,
            },
          },
        },
      }),
    )).decodePayload();
    assert.equal(openWriteResp.ok, true, `OpenFile(write) failed: ${JSON.stringify(openWriteResp)}`);
    const writeHandle = openWriteResp.data.Handle;

    const writeStream = await client.openStream(
      typedMessage("core.fs.request", {
        op: { Write: { handle: writeHandle, offset: 0, len: null } },
      }),
    );
    await writeStream.send(typedMessage("core.fs.data", { data: encoder.encode(testBody) }));
    await writeStream.send(typedMessage("core.fs.data", { data: new Uint8Array(0) }));
    const writeDone = (await writeStream.next())?.decodePayload();
    assert.equal(writeDone?.ok, true, `Write failed: ${JSON.stringify(writeDone)}`);

    const closeWriteResp = (await client.request(
      typedMessage("core.fs.request", { op: { CloseHandle: { handle: writeHandle } } }),
    )).decodePayload();
    assert.equal(closeWriteResp.ok, true, `CloseHandle failed: ${JSON.stringify(closeWriteResp)}`);

    // Read it back through both exec and core.fs.request (OpenFile -> Read -> CloseHandle).
    const catRes = await runExec(client, "/bin/cat", [testPath]);
    assert.equal(catRes.exitCode, 0);
    assert.equal(catRes.stdout, testBody);

    const openReadResp = (await client.request(
      typedMessage("core.fs.request", {
        op: {
          OpenFile: {
            path: testPath,
            options: {
              read: true,
              write: false,
              create: false,
              truncate: false,
              append: false,
              create_new: false,
              mode: null,
            },
          },
        },
      }),
    )).decodePayload();
    assert.equal(openReadResp.ok, true, `OpenFile(read) failed: ${JSON.stringify(openReadResp)}`);
    const readHandle = openReadResp.data.Handle;

    const readStream = await client.openStream(
      typedMessage("core.fs.request", {
        op: { Read: { handle: readHandle, offset: 0, len: null } },
      }),
    );
    let readText = "";
    for await (const frame of readStream) {
      const payload = frame.decodePayload();
      if (frame.type === "core.fs.data") {
        readText += decoder.decode(payload.data);
      } else if (frame.type === "core.fs.response") {
        assert.equal(payload.ok, true, `Read failed: ${JSON.stringify(payload)}`);
      }
    }
    assert.equal(readText, testBody);

    const closeReadResp = (await client.request(
      typedMessage("core.fs.request", { op: { CloseHandle: { handle: readHandle } } }),
    )).decodePayload();
    assert.equal(closeReadResp.ok, true, `CloseHandle(read) failed: ${JSON.stringify(closeReadResp)}`);
    console.log("      fs write + exec cat + fs read round-trip OK!");

    console.log("[5/5] Shutting down cleanly");
    const shutdown = await client.openStream(typedMessage("core.shutdown", {}));
    shutdown.close();
    const exit = await Promise.race([
      vm.exited,
      new Promise((_, reject) => setTimeout(() => reject(new Error("guest shutdown timed out")), 5000)),
    ]);
    console.log(`      guest exited: kind=${exit.kind} code=${exit.code}`);
    await client.close();
  } catch (err) {
    console.error("\n--- Guest console output ---");
    console.error(consoleLines.join(""));
    console.error("----------------------------\n");
    throw err;
  } finally {
    listener.close();
    vm.stop();
    await vm.exited.catch(() => {});
  }

  console.log("\nPASS: agentd booted and passed exec + fs smoke tests inside unkernel!");
}

await main();
