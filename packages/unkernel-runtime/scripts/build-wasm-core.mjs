#!/usr/bin/env node
// Build `sdk/wasm` (`microsandbox-wasm`) with `--profile release-small`,
// generate `wasm-bindgen --target web` ES modules into `packages/unkernel-runtime/wasm/`,
// and optimize with `wasm-opt -Oz` when available.

import { execFileSync } from "node:child_process";
import { mkdirSync, renameSync, statSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = dirname(fileURLToPath(import.meta.url));
const pkgDir = resolve(scriptDir, "..");
const repoRoot = resolve(pkgDir, "../..");
const outDir = resolve(pkgDir, "wasm");

execFileSync(
  "cargo",
  [
    "build",
    "-p",
    "microsandbox-wasm",
    "--target",
    "wasm32-unknown-unknown",
    "--profile",
    "release-small",
  ],
  { cwd: repoRoot, stdio: "inherit" },
);

const metadata = JSON.parse(
  execFileSync("cargo", ["metadata", "--format-version", "1", "--no-deps"], {
    cwd: repoRoot,
    encoding: "utf8",
  }),
);
const wasmIn = resolve(
  metadata.target_directory,
  "wasm32-unknown-unknown/release-small/microsandbox_wasm.wasm",
);

mkdirSync(outDir, { recursive: true });
execFileSync("wasm-bindgen", ["--target", "web", "--out-dir", outDir, wasmIn], {
  cwd: repoRoot,
  stdio: "inherit",
});

const wasmOut = resolve(outDir, "microsandbox_wasm_bg.wasm");
try {
  const tmpOut = `${wasmOut}.opt`;
  execFileSync(
    "wasm-opt",
    [
      "-Oz",
      "--strip-debug",
      "--strip-producers",
      "--enable-bulk-memory",
      "--enable-nontrapping-float-to-int",
      "--enable-sign-ext",
      "--enable-mutable-globals",
      wasmOut,
      "-o",
      tmpOut,
    ],
    { cwd: repoRoot, stdio: "inherit" },
  );
  renameSync(tmpOut, wasmOut);
} catch {
  console.warn("wasm-opt not available; keeping unoptimized wasm-bindgen output");
}

const size = statSync(wasmOut).size;
console.log(`Built microsandbox-wasm -> ${wasmOut} (${(size / 1024).toFixed(1)} KiB raw)`);
