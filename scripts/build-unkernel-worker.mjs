#!/usr/bin/env node
// Build wasm runtime host worker distribution artifacts:
//
// 1. Lean JS + WASM bundle (`--bundle-dir <dir>`):
//    Produces a self-contained directory (`runner.mjs` + `unkernel*.wasm`,
//    zero `node_modules`) runnable with any Node.js >= 24.
//
// 2. Standalone SEA binary (`--output <path>`, default):
//    Uses Node.js Single Executable Applications (`node --build-sea`, requires
//    Node.js >= 25.5) to produce a single `msb-wasm-worker` executable with
//    `unkernel.wasm` embedded so `msb run --runtime wasm` needs no Node.js
//    at runtime.
//
// Usage:
//   node scripts/build-unkernel-worker.mjs [--output build/msb-wasm-worker]
//   node scripts/build-unkernel-worker.mjs --bundle-dir ~/.microsandbox/wasm

import { execFileSync } from "node:child_process";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(scriptDir, "..");

function parseArgs(argv) {
  let outputPath = resolve(
    repoRoot,
    "build",
    process.platform === "win32" ? "msb-wasm-worker.exe" : "msb-wasm-worker",
  );
  let bundleDir = null;
  let agentdPath = null;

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
    } else if (argv[i] === "--agentd") {
      if (!argv[i + 1]) {
        throw new Error(`${argv[i]} requires a path`);
      }
      agentdPath = resolve(argv[++i]);
    } else {
      throw new Error(`unknown argument: ${argv[i]}`);
    }
  }
  return { outputPath, bundleDir, agentdPath };
}

function isAarch64Elf(path) {
  if (!existsSync(path)) {
    return false;
  }
  const bytes = readFileSync(path);
  return (
    bytes.length >= 20 &&
    bytes[0] === 0x7f &&
    bytes[1] === 0x45 &&
    bytes[2] === 0x4c &&
    bytes[3] === 0x46 &&
    (bytes[18] | (bytes[19] << 8)) === 183
  );
}

function findAarch64Agentd(explicitPath) {
  if (explicitPath) {
    if (!isAarch64Elf(explicitPath)) {
      throw new Error(`${explicitPath} is not a valid aarch64 Linux ELF agentd binary`);
    }
    return explicitPath;
  }
  const candidate = resolve(repoRoot, "build/agentd");
  return isAarch64Elf(candidate) ? candidate : null;
}

const runtimeDir = resolve(repoRoot, "packages/wasm");
const runtimeRequire = createRequire(join(runtimeDir, "package.json"));

function run(cmd, args, opts = {}) {
  execFileSync(cmd, args, { stdio: "inherit", ...opts });
}

function quoteCmdArg(arg) {
  const escaped = String(arg).replace(/"/g, '""');
  return /[\s"&|<>^()!]/.test(escaped) ? `"${escaped}"` : escaped;
}

function runNpmTool(tool, args, opts = {}) {
  if (process.platform === "win32") {
    const bundledCli = join(
      dirname(process.execPath),
      "node_modules",
      "npm",
      "bin",
      `${tool}-cli.js`,
    );
    if (existsSync(bundledCli)) {
      run(process.execPath, [bundledCli, ...args], opts);
      return;
    }
    const comspec = process.env.ComSpec || "cmd.exe";
    const commandLine = [quoteCmdArg(`${tool}.cmd`), ...args.map(quoteCmdArg)].join(" ");
    execFileSync(comspec, ["/d", "/s", "/c", `"${commandLine}"`], {
      stdio: "inherit",
      windowsVerbatimArguments: true,
      ...opts,
    });
    return;
  }
  run(tool, args, opts);
}

// A checkout may still have dependencies from an earlier runtime release.
// Keep the runner and the kernel it ships on the SDK's locked versions.
function ensureRuntimeInstalled() {
  const { packages } = runtimeRequire("./package-lock.json");
  const ready = ["@superradcompany/wakrun", "unkernel", "esbuild"].every((name) => {
    const key = `node_modules/${name}`;
    const manifest = join(runtimeDir, key, "package.json");
    return existsSync(manifest) && runtimeRequire(manifest).version === packages[key].version;
  });
  if (!ready) {
    runNpmTool("npm", ["ci", "--no-audit", "--no-fund"], { cwd: runtimeDir });
  }
}

function bundleRunner(outfile) {
  console.log("==> Bundling wasm runner...");
  runtimeRequire("esbuild").buildSync({
    entryPoints: [resolve(repoRoot, "scripts/smoke/unkernel/runner.mjs")],
    bundle: true,
    platform: "node",
    format: "esm",
    target: "node24",
    external: ["node:sea"],
    outfile,
  });
}

function atomicInstall(src, dest) {
  mkdirSync(dirname(dest), { recursive: true });
  const tmp = `${dest}.tmp.${process.pid}`;
  copyFileSync(src, tmp);
  renameSync(tmp, dest);
}

function main() {
  const { outputPath, bundleDir, agentdPath } = parseArgs(process.argv.slice(2));
  const [major] = process.versions.node.split(".").map(Number);
  ensureRuntimeInstalled();
  // Resolve both kernels from the same SDK installation as the runner.
  const wasmPath = runtimeRequire.resolve("unkernel/unkernel.wasm");
  const wasm64Path = join(dirname(wasmPath), "unkernel-m64.wasm");
  const aarch64Agentd = findAarch64Agentd(agentdPath);

  const tmpDir = mkdtempSync(join(tmpdir(), "msb-unkernel-build-"));
  try {
    const bundlePath = join(tmpDir, "runner.bundle.mjs");
    bundleRunner(bundlePath);

    if (bundleDir) {
      if (major < 24) {
        throw new Error(
          `wasm bundle requires Node.js >= 24 at runtime, found v${process.versions.node}`,
        );
      }
      mkdirSync(bundleDir, { recursive: true });
      const runnerDest = join(bundleDir, "runner.mjs");
      const wasmDest = join(bundleDir, "unkernel.wasm");
      atomicInstall(bundlePath, runnerDest);
      atomicInstall(wasmPath, wasmDest);
      console.log(`Installed self-contained wasm bundle -> ${bundleDir}`);
      console.log(`  - ${runnerDest}`);
      console.log(`  - ${wasmDest}`);
      if (existsSync(wasm64Path)) {
        const wasm64Dest = join(bundleDir, "unkernel-m64.wasm");
        atomicInstall(wasm64Path, wasm64Dest);
        console.log(`  - ${wasm64Dest}`);
      }
      if (aarch64Agentd) {
        const agentdDest = join(bundleDir, "agentd-aarch64");
        atomicInstall(aarch64Agentd, agentdDest);
        console.log(`  - ${agentdDest}`);
      }
      return;
    }

    if (major < 25) {
      throw new Error(
        `building standalone msb-wasm-worker requires Node.js >= 25.5 (--build-sea), found v${process.versions.node} (use --bundle-dir for Node >= 24)`,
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
        ...(existsSync(wasm64Path) ? { "unkernel-m64.wasm": wasm64Path } : {}),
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
    console.log(`Built standalone msb-wasm-worker: ${outputPath}`);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

main();
