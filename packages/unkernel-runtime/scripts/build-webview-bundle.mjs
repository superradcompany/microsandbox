#!/usr/bin/env node
// Build the self-contained WebView runtime bundle shared by the Swift (iOS/macOS)
// and Kotlin (Android) SDKs:
//   - index.html (auto-boots attachWindowWebViewHost)
//   - runtime.mjs (esbuild browser bundle of @microsandbox/unkernel/webview-host)
//   - unkernel.wasm (and unkernel-m64.wasm if present)
//   - agentd-aarch64 (if staged in packages/unkernel-runtime/assets or build/agentd)
//
// Usage:
//   node packages/unkernel-runtime/scripts/build-webview-bundle.mjs --out <dir>

import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = dirname(fileURLToPath(import.meta.url));
const pkgDir = resolve(scriptDir, "..");
const repoRoot = resolve(pkgDir, "../..");

const outArgIdx = process.argv.indexOf("--out");
const outDir =
  outArgIdx >= 0 && process.argv[outArgIdx + 1]
    ? resolve(process.argv[outArgIdx + 1])
    : resolve(pkgDir, "dist/webview-bundle");

mkdirSync(outDir, { recursive: true });

// Ensure TS build is current.
execFileSync("npm", ["run", "build"], { cwd: pkgDir, stdio: "inherit" });

const entryWrapper = resolve(outDir, ".entry.mjs");
writeFileSync(
  entryWrapper,
  `import { attachWindowWebViewHost } from ${JSON.stringify(resolve(pkgDir, "dist/webview-host.js"))};
attachWindowWebViewHost({
  defaultImageBaseUrl: new URL("./images/", globalThis.location?.href ?? "msb-app://local/").href,
  defaultAgentdUrl: new URL("./agentd-aarch64", globalThis.location?.href ?? "msb-app://local/").href,
  defaultKernelUrl: new URL("./unkernel.wasm", globalThis.location?.href ?? "msb-app://local/").href,
  defaultAsyncifyKernelUrl: new URL("./unkernel-asyncify.wasm", globalThis.location?.href ?? "msb-app://local/").href,
});
`,
);

execFileSync(
  "npx",
  [
    "--yes",
    "esbuild",
    entryWrapper,
    "--bundle",
    "--platform=browser",
    "--format=esm",
    "--target=es2022",
    `--outfile=${join(outDir, "runtime.mjs")}`,
  ],
  { cwd: repoRoot, stdio: "inherit" },
);

const html = `<!doctype html>
<html>
  <head>
    <meta charset="utf-8" />
    <title>Microsandbox Mobile Runtime</title>
  </head>
  <body>
    <script type="module" src="./runtime.mjs"></script>
  </body>
</html>
`;
writeFileSync(join(outDir, "index.html"), html);

const allowMissing = process.argv.includes("--allow-missing-assets");

const wasmSrc = resolve(pkgDir, "node_modules/unkernel/dist/unkernel.wasm");
if (!existsSync(wasmSrc)) {
  if (!allowMissing) {
    throw new Error(`Missing required unkernel.wasm at ${wasmSrc}`);
  }
} else {
  copyFileSync(wasmSrc, join(outDir, "unkernel.wasm"));
  const asyncifyDest = join(outDir, "unkernel-asyncify.wasm");
  try {
    execFileSync(
      "wasm-opt",
      [
        "--enable-bulk-memory",
        "--enable-threads",
        "--enable-simd",
        "--enable-sign-ext",
        "--enable-mutable-globals",
        "--enable-nontrapping-float-to-int",
        "--enable-multivalue",
        "--enable-reference-types",
        "--enable-tail-call",
        "--asyncify",
        "--pass-arg=asyncify-imports@unkernel.wasm_switch_to,unkernel.wasm_snapshot_point,wasi_snapshot_preview1.poll_oneoff,wasi_snapshot_preview1.sched_yield,wasi_snapshot_preview1.proc_exit",
        "-O1",
        wasmSrc,
        "-o",
        asyncifyDest,
      ],
      { stdio: "inherit" },
    );
  } catch (err) {
    if (!allowMissing) {
      throw new Error(
        `Failed to build required unkernel-asyncify.wasm via wasm-opt (pass --allow-missing-assets to bypass): ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    console.warn("warning: wasm-opt not available; skipping unkernel-asyncify.wasm (iOS/macOS <= 26 fallback)");
  }
}
const agentdCandidates = [
  resolve(pkgDir, "assets/agentd-aarch64"),
  resolve(repoRoot, "build/agentd"),
];
const agentdSrc = agentdCandidates.find((p) => existsSync(p));
if (agentdSrc) {
  copyFileSync(agentdSrc, join(outDir, "agentd-aarch64"));
} else if (!allowMissing) {
  throw new Error(
    `Missing required agentd-aarch64 binary (checked: ${agentdCandidates.join(", ")})`,
  );
}

console.log(`Built WebView runtime bundle -> ${outDir}`);
