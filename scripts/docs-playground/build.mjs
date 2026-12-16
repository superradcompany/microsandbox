// Run after building the packages workspace. Guest assets load only when readers launch a session.
import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";
import { buildDemos } from "./demos/build.mjs";
import { presets, readImage } from "./images.mjs";
import { recordBuild } from "./release.mjs";

const root = fileURLToPath(new URL("../../", import.meta.url));
const out = resolve(root, "docs/playground-assets");
// Resolve from the SDK so both a workspace install and an SDK-local install work.
const sdk = createRequire(resolve(root, "packages/wasm/package.json"));
const kernel = readFileSync(sdk.resolve("unkernel/unkernel.wasm"));
const agent = readFileSync(process.env.MSB_AGENTD_BIN || resolve(root, "build/agentd"));
if (agent.readUInt32BE() !== 0x7f454c46 || agent.readUInt16LE(18) !== 183) {
  throw new Error("Set MSB_AGENTD_BIN to a static aarch64 Linux guest agent.");
}
if (!process.argv[2]) throw new Error("Pass the path to alpine.erofs as the first argument.");
const alpine = readFileSync(process.argv[2]);
if (createHash("sha256").update(alpine).digest("hex") !== "dc82c43f120ba8e0ff9444dc80da489519c8e97fcd9c979b99630e12f297046a") {
  throw new Error("Use the pinned Alpine EROFS image listed in README.md.");
}
mkdirSync(out, { recursive: true });
const sizes = {};
function compress(name, bytes) {
  const compressed = gzipSync(bytes, { level: 9 });
  writeFileSync(resolve(out, name + ".gz"), compressed);
  sizes[name] = compressed.length;
}

compress("kernel", kernel);
compress("agentd", agent);
compress("shell", readFileSync(resolve(root, "build/shell.tar")));
const home = resolve(process.env.MSB_PLAYGROUND_HOME || resolve(root, "build/playground-images"));
const choices = {};
for (const [id, preset] of Object.entries(presets)) {
  // A changed guest format gets its own URL, even when the launcher ID stays the same.
  const disk = preset.disk ?? id;
  if (id !== "alpine" && !preset.source) {
    const override = id === "desktop" && process.argv[3];
    const path = override || resolve(root, "build", disk + ".erofs");
    // Optional images are independent. Keep shell-only builds usable.
    if (!override && !existsSync(path)) {
      console.warn("Skipping " + preset.name + ". See scripts/docs-playground/README.md to build " + disk + ".erofs.");
      continue;
    }
    compress(disk, readFileSync(path));
  } else if (id === "alpine") compress(id, alpine);
  else compress(id, readImage(home, preset));
  const bytes = sizes.kernel + sizes.agentd + sizes[disk] + (id === "python" ? 0 : sizes.shell);
  choices[id] = { name: preset.name, version: preset.version, bytes, disk };
  console.log(preset.name, (bytes / 1e6).toFixed(1), "MB");
}

// A blob URL has no directory. Give relative URLs in both the SDK and guest
// code the original worker URL while keeping native module URLs in local builds.
const workerFlags = [
  "--loader:.py=text", "--inject:./scripts/docs-playground/worker-activity.js",
  "--banner:js=const msbWorkerURL = globalThis.__msbWorkerURL ?? import.meta.url;",
  "--define:import.meta.url=msbWorkerURL",
];
execFileSync(process.env.ESBUILD || "esbuild", [
  "scripts/docs-playground/worker.js", "--bundle", ...workerFlags, "--format=esm", "--platform=browser",
  "--define:IMAGES=" + JSON.stringify(choices),
  "--target=es2022", "--minify", "--outfile=docs/playground-assets/worker.mjs",
], { cwd: root, stdio: "inherit" });

// Both the shell and the Python workspace use these cacheable font files.
const require = createRequire(import.meta.url);
for (const weight of [400, 700]) {
  const path = require.resolve(`@fontsource/maple-mono/files/maple-mono-latin-${weight}-normal.woff2`);
  copyFileSync(path, resolve(out, `maple-mono-${weight}.woff2`));
}

// Keep xterm and its stylesheet out of Mintlify’s site-wide script bundle.
const launcherPackages = ["@xterm/xterm", "@xterm/addon-fit", "@fontsource/maple-mono"];
const notices = launcherPackages
  .map(name => readFileSync(require.resolve(name + "/LICENSE"), "utf8"))
  .join("\n");
execFileSync(process.env.ESBUILD || "esbuild", [
  "scripts/docs-playground/terminal.js", "--bundle", "--format=esm", "--platform=browser",
  "--define:IMAGES=" + JSON.stringify(choices),
  "--banner:js=/*\n" + notices + "\n*/",
  "--external:./windows.mjs", "--external:./demos.mjs", "--external:./python.mjs", "--loader:.css=text", "--target=es2022", "--minify", "--outfile=docs/playground-assets/terminal.mjs",
], { cwd: root, stdio: "inherit" });

// Load the compositor, wallpapers and vector dock icons for both graphical sessions.
if (choices.desktop || choices.freedoom) {
  execFileSync(process.env.ESBUILD || "esbuild", [
    "scripts/docs-playground/windows.js", "--bundle", "--format=esm", "--platform=browser",
    "--loader:.svg=dataurl", "--loader:.css=text", "--target=es2022", "--minify",
    "--outfile=docs/playground-assets/windows.mjs",
  ], { cwd: root, stdio: "inherit" });
}

// Include notices for all editor dependencies, including transitive packages.
if (choices.python) {
  const { packages } = JSON.parse(readFileSync(new URL("package-lock.json", import.meta.url), "utf8"));
  const licenses = Object.keys(packages)
    .filter(dir => dir && !launcherPackages.some(name => dir === "node_modules/" + name))
    .map(dir => readFileSync(new URL(dir + "/LICENSE", import.meta.url), "utf8"));
  execFileSync(process.env.ESBUILD || "esbuild", [
    "scripts/docs-playground/python.js", "--bundle", "--format=esm", "--platform=browser",
    "--banner:js=/*\n" + [...new Set(licenses)].join("\n") + "\n*/",
    "--target=es2022", "--minify", "--outfile=docs/playground-assets/python.mjs",
  ], { cwd: root, stdio: "inherit" });
}

buildDemos({ root, sizes, compress, sdk, workerFlags });
recordBuild(sizes);
