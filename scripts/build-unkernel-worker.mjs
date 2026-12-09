#!/usr/bin/env node
// Build a standalone, self-contained `unkernel-worker` native executable using
// Node.js Single Executable Applications (`node --build-sea`).
//
// The resulting binary bundles `scripts/smoke/unkernel/runner.mjs`,
// `@microsandbox/unkernel-runtime`, the `unkernel` JS runtime, and
// `unkernel.wasm` as an embedded SEA asset so `msb` (`MSB_VM_BACKEND=unkernel`)
// can run without requiring Node.js or `node_modules` at runtime.
//
// Usage:
//   node scripts/build-unkernel-worker.mjs [--output build/unkernel-worker]

import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(scriptDir, "..");

function parseOutputPath(argv) {
  let out = resolve(
    repoRoot,
    "build",
    process.platform === "win32" ? "unkernel-worker.exe" : "unkernel-worker",
  );
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--output" || argv[i] === "-o") {
      if (!argv[i + 1]) {
        throw new Error(`${argv[i]} requires a path`);
      }
      out = resolve(argv[++i]);
    }
  }
  return out;
}

function findUnkernelWasm() {
  const candidates = [
    resolve(repoRoot, "scripts/smoke/unkernel/node_modules/unkernel/dist/unkernel.wasm"),
    resolve(repoRoot, "packages/unkernel-runtime/node_modules/unkernel/dist/unkernel.wasm"),
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error(
    "unkernel.wasm not found; run `npm install` in scripts/smoke/unkernel or packages/unkernel-runtime first",
  );
}

function run(cmd, args, opts = {}) {
  execFileSync(cmd, args, { stdio: "inherit", ...opts });
}

function main() {
  const [major] = process.versions.node.split(".").map(Number);
  if (major < 25) {
    throw new Error(
      `building standalone unkernel-worker requires Node.js >= 25.5 (--build-sea), found v${process.versions.node}`,
    );
  }

  const outputPath = parseOutputPath(process.argv.slice(2));
  const wasmPath = findUnkernelWasm();
  const runtimeDir = resolve(repoRoot, "packages/unkernel-runtime");
  const runtimeDist = join(runtimeDir, "dist/node.js");
  if (!existsSync(runtimeDist)) {
    console.log("==> Building @microsandbox/unkernel-runtime...");
    run("npm", ["run", "build"], { cwd: runtimeDir });
  }

  const tmpDir = mkdtempSync(join(tmpdir(), "msb-unkernel-sea-"));
  try {
    const bundlePath = join(tmpDir, "runner.bundle.mjs");
    const seaConfigPath = join(tmpDir, "sea-config.json");
    const entryPath = resolve(repoRoot, "scripts/smoke/unkernel/runner.mjs");

    console.log("==> Bundling unkernel runner...");
    run(
      "npx",
      [
        "--yes",
        "esbuild",
        entryPath,
        "--bundle",
        "--platform=node",
        "--format=esm",
        "--target=node24",
        "--external:node:sea",
        `--outfile=${bundlePath}`,
      ],
      { cwd: repoRoot },
    );

    mkdirSync(dirname(outputPath), { recursive: true });
    const seaConfig = {
      main: bundlePath,
      mainFormat: "module",
      output: outputPath,
      disableExperimentalSEAWarning: true,
      useSnapshot: false,
      useCodeCache: false,
      assets: {
        "unkernel.wasm": wasmPath,
      },
    };
    writeFileSync(seaConfigPath, JSON.stringify(seaConfig, null, 2));

    console.log(`==> Building Node SEA executable -> ${outputPath}`);
    run(process.execPath, [`--build-sea=${seaConfigPath}`], { cwd: repoRoot });

    if (process.platform === "darwin") {
      console.log("==> Ad-hoc signing macOS executable...");
      run("codesign", ["--force", "-s", "-", outputPath]);
    }

    console.log(`Built standalone unkernel-worker: ${outputPath}`);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

main();
