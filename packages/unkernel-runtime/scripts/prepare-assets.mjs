#!/usr/bin/env node
// Stage the static aarch64 `agentd` binary into `packages/unkernel-runtime/assets/agentd-aarch64`
// so frontend bundlers (Vite, Next.js, Webpack, Rollup) and published npm tarballs
// can resolve it automatically without manual fetch wiring.

import { copyFileSync, existsSync, mkdirSync, readFileSync, renameSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = dirname(fileURLToPath(import.meta.url));
const pkgDir = resolve(scriptDir, "..");
const repoRoot = resolve(pkgDir, "../..");

function isAarch64Elf(filePath) {
  if (!existsSync(filePath)) return false;
  const buf = readFileSync(filePath);
  return (
    buf.length >= 20 &&
    buf[0] === 0x7f &&
    buf[1] === 0x45 &&
    buf[2] === 0x4c &&
    buf[3] === 0x46 &&
    (buf[18] | (buf[19] << 8)) === 183
  );
}

const explicitPath = process.argv[2] ? resolve(process.argv[2]) : null;
const candidates = [
  explicitPath,
  process.env.MSB_AGENTD_BIN ? resolve(process.env.MSB_AGENTD_BIN) : null,
  resolve(repoRoot, "build/agentd"),
  process.env.MSB_HOME ? resolve(process.env.MSB_HOME, "unkernel/agentd-aarch64") : null,
  process.env.HOME ? resolve(process.env.HOME, ".microsandbox/unkernel/agentd-aarch64") : null,
].filter(Boolean);

const source = candidates.find((p) => isAarch64Elf(p));
if (!source) {
  throw new Error(
    `no valid aarch64 Linux ELF agentd binary found (checked: ${candidates.join(", ")})`,
  );
}

const destDir = resolve(pkgDir, "assets");
const dest = resolve(destDir, "agentd-aarch64");
mkdirSync(destDir, { recursive: true });
const tmp = `${dest}.tmp.${process.pid}`;
copyFileSync(source, tmp);
renameSync(tmp, dest);

console.log(`Staged aarch64 agentd -> ${dest} (from ${source})`);
