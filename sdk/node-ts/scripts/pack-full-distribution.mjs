import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

// Node cannot exec npm.cmd directly. Use the npm CLI bundled with Windows Node.
export const npm = process.platform === "win32"
  ? [process.execPath, join(dirname(process.execPath), "node_modules/npm/bin/npm-cli.js")]
  : ["npm"];

export function pack(directory, destination) {
  const [command, ...prefix] = npm;
  const [metadata] = JSON.parse(execFileSync(command, [
    ...prefix, "pack", "--json", "--ignore-scripts", "--pack-destination", resolve(destination),
  ], { cwd: directory, encoding: "utf8" }));
  return resolve(destination, metadata.filename);
}

export function packedManifest(tarball) {
  return JSON.parse(execFileSync("tar", ["-xOf", tarball, "package/package.json"], { encoding: "utf8" }));
}

export function packFull(directory, destination) {
  const tarball = pack(directory, destination);
  const manifest = packedManifest(tarball);
  assert.equal(manifest.name, "microsandbox");

  // The build checkout can have no platform dependencies after pruning.
  // Compare the consumer manifest to the platform packages that actually ship.
  const platforms = fileURLToPath(new URL("../npm/", import.meta.url));
  for (const target of readdirSync(platforms, { withFileTypes: true }).filter(entry => entry.isDirectory())) {
    const platform = JSON.parse(readFileSync(join(platforms, target.name, "package.json"), "utf8"));
    assert.equal(platform.version, manifest.version, `${platform.name} and microsandbox must ship together`);
    assert.equal(manifest.optionalDependencies?.[platform.name], platform.version,
      `Packed microsandbox must depend on ${platform.name}@${platform.version}`);
  }
  return tarball;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const [directory, destination] = process.argv.slice(2);
  if (!directory || !destination) throw new Error("Expected staged full package and output directory");
  console.log(packFull(directory, destination));
}
