#!/usr/bin/env node
// Build `unkernel` host worker distribution artifacts:
//
// 1. Lean JS + WASM bundle (`--bundle-dir <dir>`):
//    Produces a self-contained 2-file directory (`runner.mjs` + `unkernel.wasm`,
//    zero `node_modules`) runnable with any Node.js >= 24.
//
// 2. Standalone SEA binary (`--output <path>`, default):
//    Uses Node.js Single Executable Applications (`node --build-sea`, requires
//    Node.js >= 25.5) to produce a single `unkernel-worker` executable with
//    `unkernel.wasm` embedded so `msb --vm-backend unkernel` needs no Node.js
//    at runtime.
//
// Usage:
//   node scripts/build-unkernel-worker.mjs [--output build/unkernel-worker]
//   node scripts/build-unkernel-worker.mjs --bundle-dir ~/.microsandbox/unkernel

import { execFileSync } from "node:child_process";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(scriptDir, "..");

function parseArgs(argv) {
  let outputPath = resolve(
    repoRoot,
    "build",
    process.platform === "win32" ? "unkernel-worker.exe" : "unkernel-worker",
  );
  let bundleDir = null;

  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--output" || argv[i] === "-o") {
      if (!argv[i + 1]) {
        throw new Error(`${argv[i]} requires a path`);
      }
      outputPath = resolve(argv[++i]);
    } else if (argv[i] === "--bundle-dir") {
      if (!argv[i + 1]) {
        throw new Error(`${argv[i]} requires a directory path`);
      }
      bundleDir = resolve(argv[++i]);
    } else {
      throw new Error(`unknown argument: ${argv[i]}`);
    }
  }
  return { outputPath, bundleDir };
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

function ensureRuntimeBuilt() {
  const runtimeDir = resolve(repoRoot, "packages/unkernel-runtime");
  const runtimeDist = join(runtimeDir, "dist/node.js");
  if (!existsSync(runtimeDist)) {
    console.log("==> Building @microsandbox/unkernel-runtime...");
    run("npm", ["run", "build"], { cwd: runtimeDir });
  }
}

function bundleRunner(outfile) {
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
      `--outfile=${outfile}`,
    ],
    { cwd: repoRoot },
  );
}

function atomicInstall(src, dest) {
  mkdirSync(dirname(dest), { recursive: true });
  const tmp = `${dest}.tmp.${process.pid}`;
  copyFileSync(src, tmp);
  renameSync(tmp, dest);
}

function main() {
  const { outputPath, bundleDir } = parseArgs(process.argv.slice(2));
  const [major] = process.versions.node.split(".").map(Number);
  const wasmPath = findUnkernelWasm();
  ensureRuntimeBuilt();

  const tmpDir = mkdtempSync(join(tmpdir(), "msb-unkernel-build-"));
  try {
    const bundlePath = join(tmpDir, "runner.bundle.mjs");
    bundleRunner(bundlePath);

    if (bundleDir) {
      if (major < 24) {
        throw new Error(
          `unkernel bundle requires Node.js >= 24 at runtime, found v${process.versions.node}`,
        );
      }
      mkdirSync(bundleDir, { recursive: true });
      const runnerDest = join(bundleDir, "runner.mjs");
      const wasmDest = join(bundleDir, "unkernel.wasm");
      atomicInstall(bundlePath, runnerDest);
      atomicInstall(wasmPath, wasmDest);
      console.log(`Installed self-contained unkernel bundle -> ${bundleDir}`);
      console.log(`  - ${runnerDest}`);
      console.log(`  - ${wasmDest}`);
      return;
    }

    if (major < 25) {
      throw new Error(
        `building standalone unkernel-worker requires Node.js >= 25.5 (--build-sea), found v${process.versions.node} (use --bundle-dir for Node >= 24)`,
      );
    }

    const seaConfigPath = join(tmpDir, "sea-config.json");
    mkdirSync(dirname(outputPath), { recursive: true });
    const tmpExe = `${outputPath}.tmp.${process.pid}`;
    const seaConfig = {
      main: bundlePath,
      mainFormat: "module",
      output: tmpExe,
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
      run("codesign", ["--force", "-s", "-", tmpExe]);
    }

    renameSync(tmpExe, outputPath);
    console.log(`Built standalone unkernel-worker: ${outputPath}`);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

main();
