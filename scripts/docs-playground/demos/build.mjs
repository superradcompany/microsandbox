import { createRequire } from "node:module";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { resolve } from "node:path";
import { recipes } from "./recipes.js";

export function buildDemos({ root, sizes, compress, sdk }) {
  const images = {};
  // Keep optional workloads out of the distro picker. An absent image
  // removes every corresponding launch action, including direct links.
  for (const name of new Set(recipes.map(item => item.image))) {
    const path = resolve(root, "build", name + ".erofs");
    if (!existsSync(path)) continue;
    const disk = readFileSync(path);
    if (!sizes[name]) compress(name, disk);
    const bytes = sizes.kernel + sizes.agentd + sizes[name] + sizes.shell;
    images[name] = { bytes, identity: createHash("sha256").update(disk).digest("hex") };
    console.log("Example image", name, (bytes / 1e6).toFixed(1), "MB");
  }
  function bundle(file, output, flags) {
    execFileSync(process.env.ESBUILD || "esbuild", [
      "scripts/docs-playground/demos/" + file, "--bundle", "--format=esm", "--platform=browser",
      "--target=es2022", "--minify", ...flags, "--outfile=docs/playground-assets/" + output,
    ], { cwd: root, stdio: "inherit" });
  }
  const require = createRequire(import.meta.url);
  const licenses = ["@xterm/xterm", "@xterm/addon-fit"]
    .map(name => readFileSync(require.resolve(name + "/LICENSE"), "utf8")).join("\n");
  bundle("workspace.js", "workspace.mjs", ["--loader:.css=text", "--banner:js=/*\n" + licenses + "\n*/"]);
  bundle("client.js", "demos.mjs", ["--external:./workspace.mjs", "--define:DEMO_IMAGES=" + JSON.stringify(images)]);
  bundle("worker.js", "demo-worker.mjs", ["--loader:.py=text", "--inject:./scripts/docs-playground/worker-activity.js", "--alias:unkernel=" + sdk.resolve("unkernel/web")]);
}
