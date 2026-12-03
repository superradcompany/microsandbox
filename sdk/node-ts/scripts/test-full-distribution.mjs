import { execFile, execFileSync } from "node:child_process";
import { createReadStream } from "node:fs";
import { mkdir, mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { npm, pack, packedManifest, packFull } from "./pack-full-distribution.mjs";

const run = promisify(execFile);
const sdk = fileURLToPath(new URL("../", import.meta.url));
const suffix = process.platform === "win32" ? "-msvc" : process.platform === "linux" ? "-gnu" : "";
const target = `${process.platform}-${process.arch}${suffix}`;
const temp = await mkdtemp(join(tmpdir(), "npm-candidate-"));
const installOnly = process.argv[2] === "--install-only";
const output = process.argv[installOnly ? 3 : 2];
const packs = output ? resolve(output) : join(temp, "packs");

try {
  if (!installOnly) {
    await mkdir(packs, { recursive: true });
    const stage = join(temp, "staged");
    execFileSync(process.execPath, [join(sdk, "scripts/prepare-platform-package.mjs"), target], { stdio: "inherit" });
    execFileSync(process.execPath, [join(sdk, "scripts/stage-distribution.mjs"), "--full", "--out", stage], { stdio: "inherit" });
    packFull(join(stage, "full"), packs);
    pack(join(stage, "core"), packs);
    pack(join(sdk, "../../packages/microsandbox-types/typescript"), packs);
    pack(join(sdk, "npm", target), packs);
  }
  await testInstall();
} finally {
  await rm(temp, { recursive: true, force: true });
}

async function testInstall() {
  const packages = new Map();
  const files = new Map();
  for (const name of await readdir(packs)) {
    if (!name.endsWith(".tgz")) continue;
    const path = join(packs, name);
    const manifest = packedManifest(path);
    packages.set(manifest.name, { manifest, path });
    files.set("/" + name, path);
  }

  // Stand in for the registry until this version is public. npm receives only
  // the full tarball; it must resolve every transitive dependency itself.
  const server = createServer((req, res) => {
    const key = decodeURIComponent(req.url);
    if (files.has(key)) {
      createReadStream(files.get(key)).pipe(res);
      return;
    }
    const candidate = packages.get(key.slice(1));
    if (!candidate) { res.writeHead(404).end(); return; }
    const { manifest, path } = candidate;
    const dist = { tarball: `http://127.0.0.1:${server.address().port}/${basename(path)}` };
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify({ name: manifest.name, "dist-tags": { latest: manifest.version },
      versions: { [manifest.version]: { ...manifest, dist } } }));
  });
  await new Promise((ready, reject) => server.once("error", reject).listen(0, "127.0.0.1", ready));
  try {
    const cwd = join(temp, "consumer");
    await mkdir(cwd);
    await writeFile(join(cwd, "package.json"), '{"name":"candidate-consumer","private":true}\n');
    const env = Object.fromEntries(Object.entries(process.env).filter(([k]) =>
      !k.toUpperCase().startsWith("MSB_") && k.toUpperCase() !== "NODE_PATH"));
    env.MSB_HOME = join(temp, "msb-home");
    const full = packages.get("microsandbox");
    const [command, ...prefix] = npm;
    await run(command, [...prefix, "install", "--ignore-scripts", "--include=optional", "--no-audit", "--no-fund",
      "--cache", join(temp, "npm-cache"), "--registry", `http://127.0.0.1:${server.address().port}`, full.path], { cwd, env });
    const { stdout } = await run(process.execPath, ["--input-type=module", "-e", `
      import assert from "node:assert/strict";
      import { createRequire } from "node:module";
      import { execFileSync } from "node:child_process";
      import { LocalContext, RemoteContext, Sandbox, isRuntimeInstalled } from "microsandbox";
      const require = createRequire(import.meta.url);
      const platform = require("@superradcompany/microsandbox-" + process.argv[1] + "/package.json");
      assert.equal(platform.version, process.argv[2]);
      assert.equal(new RemoteContext({apiKey:"fixture", url:"http://127.0.0.1:1"}).kind, "remote");
      assert.equal(new LocalContext().kind, "local");
      assert.ok(isRuntimeInstalled());
      const version = execFileSync(process.execPath, ["node_modules/microsandbox/bin/microsandbox.cjs", "--version"], {encoding:"utf8"});
      assert.equal(version.trim(), "msb " + platform.version);
      if (process.argv[3] === "--boot") {
        const name = "npm-candidate";
        const sandbox = await Sandbox.builder(name).image("ghcr.io/superradcompany/ci/alpine:3.22")
          .cpus(1).memory(256).maxDurationSeconds(180).create();
        try {
          await sandbox.fs().write("/tmp/marker", "from-npm");
          const result = await sandbox.exec("cat", ["/tmp/marker"]);
          assert.equal(result.code, 0);
          assert.equal(result.stdout(), "from-npm");
        } finally {
          await sandbox.stop();
          await Sandbox.remove(name);
        }
        console.log("Candidate SDK guest boot, file I/O, exec and cleanup passed.");
      }
    `, target, full.manifest.version, process.argv.includes("--boot") ? "--boot" : ""], { cwd, env });
    process.stdout.write(stdout);
    console.log(`Installed only ${basename(full.path)}. ${target} addon, contexts and packaged CLI passed.`);
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
}
