// Run the docs launchers in the browser with Mintlify's worker policy.
// By default both origins stay local. --live reads the pinned R2 release.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { releaseFiles } from "./release.mjs";

const sdk = createRequire(new URL("../../packages/wasm/package.json", import.meta.url));
const { chromium } = sdk("playwright");
const docs = new URL("../../docs/", import.meta.url);
const read = name => readFileSync(new URL(name, docs), "utf8");
const [mode, ...extra] = process.argv.slice(2);
if (extra.length || (mode !== undefined && mode !== "--live")) {
  throw new Error("Usage: node scripts/docs-playground/check-hosting.mjs [--live]");
}
const live = mode === "--live";
const source = read("playground.js");
const launcher = live ? source : source.replace(/const release = "[^"]*";/, 'const release = "test";');
const release = launcher.match(/const release = "([a-f0-9]{24}|test)";/)?.[1];
if (!release || (live && release === "test")) throw new Error("Pin the verified release in docs/playground.js first.");
const origin = "https://docs.microsandbox.dev";
const prefix = `https://assets.microsandbox.dev/playground/${release}/`;
const policy = "worker-src 'self' blob:; script-src 'self' 'unsafe-inline' 'unsafe-eval' https:; connect-src 'self' https:; font-src 'self' https:";
const requested = [];
const browser = await chromium.launch({ chromiumSandbox: true, channel: process.env.MSB_BROWSER_CHANNEL || undefined });

try {
  const page = await browser.newPage();
  page.setDefaultTimeout(live ? 120000 : 20000);
  await page.route("**/*", route => {
    const url = route.request().url();
    if (url.startsWith(prefix)) {
      const name = url.slice(prefix.length);
      if (!releaseFiles.includes(name)) return route.abort();
      requested.push(name);
      if (live) return route.continue();
      return route.fulfill({
        path: fileURLToPath(new URL("playground-assets/" + name, docs)),
        contentType: name.endsWith(".mjs") ? "text/javascript" : name.endsWith(".gz") ? "application/gzip" : "font/woff2",
        headers: { "Access-Control-Allow-Origin": "*" },
      });
    }
    if (!url.startsWith(origin + "/")) return route.abort();
    const path = new URL(url).pathname;
    // Mintlify serves these small illustrations directly from the docs repo.
    if (/^\/images\/playground\/[a-z]+\.svg$/.test(path)) {
      return route.fulfill({ body: read(path.slice(1)), contentType: "image/svg+xml" });
    }
    if (!route.request().isNavigationRequest()) return route.abort();
    const host = path === "/playground" ? '<div id="msb-playground-host"></div>' :
      `<div id="msb-guide-switch" data-page="${path}"></div>`;
    // Load the guide script first to check that it waits for the release pin.
    return route.fulfill({
      contentType: "text/html", headers: { "Content-Security-Policy": policy },
      body: `<!doctype html><style>${read("playground.css")}</style><body>${host}
        <script>${read("examples.js")}</script><script>${launcher}</script>`,
    });
  });
  await page.goto(origin + "/playground");
  await page.locator(".pg-picker").first().waitFor();
  const artwork = page.locator(".pg-picker img");
  assert.ok(await artwork.count());
  await artwork.evaluateAll(images => Promise.all(images.map(image => image.decode())));
  assert.ok(requested.includes("terminal.mjs"));
  assert.ok(!requested.some(file => file.endsWith(".gz") || file.endsWith("worker.mjs")));
  await page.goto(origin + "/playground#alpine");
  await page.locator(".xterm-rows").filter({ hasText: /Linux.*aarch64/ }).first().waitFor({ state: "attached" });
  assert.ok(requested.includes("alpine.gz"));
  assert.ok(await page.evaluate(async () => (await document.fonts.load('400 13px "Playground Maple Mono"')).length));
  async function runGuide(topic, command, result) {
    requested.length = 0;
    await page.goto(origin + "/desktop/wasm/how-to/" + topic + "#try");
    const rows = page.locator(".demo-panel:not(.demo-starting) .xterm-rows").first();
    await rows.filter({ hasText: command }).waitFor({ state: "attached" });
    await page.locator(".demo-panel .xterm-helper-textarea").first().focus();
    await page.keyboard.press("Enter");
    await rows.filter({ hasText: result }).waitFor({ state: "attached" });
    assert.equal(requested.filter(name => name === "demo-worker.mjs").length, 1);
  }

  await runGuide("data/redis", "redis-cli -s", "Hello from Linux");
  assert.ok(requested.includes("redis.gz"));

  // Three separate guests must start from a single worker download.
  await runGuide("automation/parallel-batch-jobs", "python3 combine.py", "Total: 384");
  assert.equal(requested.filter(name => name === "python.gz").length, 1);
  console.log("Cross-origin picker, Alpine, Maple Mono, Redis and parallel jobs passed.");
} finally {
  await browser.close();
}
