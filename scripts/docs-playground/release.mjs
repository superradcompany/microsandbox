import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { lstatSync, readFileSync, writeFileSync } from "node:fs";
import { extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { recipes } from "./demos/recipes.js";
import { presets } from "./images.mjs";

const run = promisify(execFile);
const dir = fileURLToPath(new URL("../../docs/playground-assets/", import.meta.url));
const receipt = new URL("../../build/playground-release.json", import.meta.url);
const types = { ".mjs": "text/javascript", ".gz": "application/gzip", ".woff2": "font/woff2" };
const disks = new Set([
  "kernel", "agentd", "shell",
  ...Object.entries(presets).map(([id, preset]) => preset.disk ?? id),
  ...recipes.map(item => item.image),
]);
export const releaseFiles = [
  ...Array.from(disks, disk => disk + ".gz"),
  "terminal.mjs", "worker.mjs", "windows.mjs", "python.mjs",
  "demos.mjs", "demo-worker.mjs", "workspace.mjs",
  "maple-mono-400.woff2", "maple-mono-700.woff2",
].sort();

const hash = bytes => createHash("sha256").update(bytes).digest("hex");

// Never walk the generated directory. It can contain obsolete images and
// local experiments. Reject symlinks even when the basename is expected.
export function inventory(directory) {
  const files = releaseFiles.map(name => {
    const path = join(directory, name);
    const stat = lstatSync(path);
    if (!stat.isFile() || !stat.size) throw new Error("Invalid playground asset " + name);
    return { name, bytes: stat.size, sha256: hash(readFileSync(path)) };
  });
  return { release: hash(JSON.stringify(files)).slice(0, 24), files };
}

// A partial build may leave older files on disk. Count only images that the
// build just produced, even when the older files still have valid checksums.
export function recordBuild(sizes) {
  const missing = Array.from(disks).filter(name => !sizes[name]);
  const record = missing.length ? { missing } : inventory(dir);
  writeFileSync(receipt, JSON.stringify(record, null, 2) + "\n");
  if (record.release) console.log("Playground release", record.release);
}

export async function verify(response, file) {
  const origin = response.headers.get("access-control-allow-origin");
  const type = response.headers.get("content-type")?.split(";")[0];
  if (response.status !== 200 || !["*", "https://docs.microsandbox.dev"].includes(origin) ||
      type !== types[extname(file.name)] || !response.body) {
    throw new Error(`Invalid response for ${file.name} (HTTP ${response.status}, ${type}, origin ${origin})`);
  }
  if (file.name.endsWith(".gz") && response.headers.has("content-encoding")) {
    throw new Error("Remove Content-Encoding from " + file.name + ". The VM handles gzip.");
  }
  const digest = createHash("sha256");
  for await (const part of response.body) digest.update(part);
  if (digest.digest("hex") !== file.sha256) throw new Error("Checksum mismatch for " + file.name);
}

async function main() {
  const [mode, ...extra] = process.argv.slice(2);
  if (extra.length || ![undefined, "--upload", "--verify"].includes(mode)) {
    throw new Error("Usage: node scripts/docs-playground/release.mjs [--upload | --verify]");
  }
  const record = JSON.parse(readFileSync(receipt, "utf8"));
  if (record.missing) throw new Error("Build the missing images first: " + record.missing.join(", "));
  const { release, files } = inventory(dir);
  if (release !== record.release) throw new Error("The assets changed since the last build. Rebuild before publishing.");
  const prefix = "playground/" + release + "/";
  const url = "https://assets.microsandbox.dev/" + prefix;
  const total = files.reduce((sum, file) => sum + file.bytes, 0);
  console.log(url, files.length, "files,", (total / 2 ** 20).toFixed(1), "MiB");
  if (!mode) {
    for (const file of files) console.log(file.name, file.bytes, file.sha256);
    return;
  }

  // Verify over HTTPS while the next upload runs. A fixed limit keeps a
  // build with dozens of images from launching dozens of Wrangler processes.
  const pending = [...files].sort((a, b) => a.bytes - b.bytes);
  async function transfer() {
    while (pending.length) {
      const file = pending.shift();
      const target = url + file.name;
      if (mode === "--upload") {
        // An interrupted release can resume without re-uploading large
        // images. Keep any cached 404 from the probe off the canonical URL.
        const probe = await fetch(target + "?probe=" + Date.now(), { method: "HEAD", redirect: "error" });
        if (probe.status === 404) {
          console.log("Uploading", file.name);
          await run(process.env.WRANGLER || "wrangler", [
            "r2", "object", "put", "microsandbox-assets/" + prefix + file.name,
            "--remote", "--file", join(dir, file.name), "--content-type", types[extname(file.name)],
            "--cache-control", "public, max-age=31536000, immutable",
          ]);
        } else if (probe.status !== 200) {
          throw new Error(`Could not check ${file.name} (HTTP ${probe.status})`);
        }
      }
      const response = await fetch(target, {
        headers: { Origin: "https://docs.microsandbox.dev", "Accept-Encoding": "identity" },
        redirect: "error",
      });
      await verify(response, file);
      console.log("Verified", file.name);
    }
  }
  try {
    await Promise.all(Array.from({ length: 4 }, transfer));
  } catch (error) {
    // Let in-flight checks finish, but start no new writes after a failure.
    pending.length = 0;
    throw error;
  }
  console.log("Verified all assets. Set the release in docs/playground.js to", release);
}

if (import.meta.main) await main();
