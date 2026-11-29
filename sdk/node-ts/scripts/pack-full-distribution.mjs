import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const [directory, destination] = process.argv.slice(2);
if (!directory || !destination) throw new Error("Expected staged full package and output directory");

const [pack] = JSON.parse(execFileSync("npm", [
  "pack", "--json", "--ignore-scripts", "--pack-destination", resolve(destination),
], { cwd: directory, encoding: "utf8" }));
const tarball = resolve(destination, pack.filename);
const manifest = JSON.parse(execFileSync("tar", ["-xOf", tarball, "package/package.json"], { encoding: "utf8" }));
assert.equal(manifest.name, "microsandbox");

// Check the packed manifest against the platform packages that ship alongside it.
// The build checkout can legitimately have no platform dependencies after pruning.
const platforms = fileURLToPath(new URL("../npm/", import.meta.url));
for (const target of readdirSync(platforms, { withFileTypes: true }).filter(entry => entry.isDirectory())) {
  const platform = JSON.parse(readFileSync(join(platforms, target.name, "package.json"), "utf8"));
  assert.equal(platform.version, manifest.version, `${platform.name} and microsandbox must ship together`);
  assert.equal(manifest.optionalDependencies?.[platform.name], platform.version,
    `Packed microsandbox must depend on ${platform.name}@${platform.version}`);
}

console.log(tarball);
