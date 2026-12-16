import { readFile } from "node:fs/promises";
import { build } from "esbuild";
import { chromium } from "playwright";

/** Bundle a browser entry and serve only the files provided by the test. */
export async function openGuestPage(t, contents, assets = {}) {
  const bundle = await build({
    stdin: { contents, resolveDir: process.cwd() },
    bundle: true, write: false, platform: "browser", format: "esm", target: "es2023",
  });
  const wasm = await readFile(new URL(import.meta.resolve("unkernel/unkernel.wasm")));
  const browser = await chromium.launch({
    channel: process.env.WAKRUN_BROWSER_CHANNEL,
    chromiumSandbox: process.platform === "darwin",
  });
  t.after(() => browser.close());
  const context = await browser.newContext({ serviceWorkers: "block" });
  // COOP/COEP enable SharedArrayBuffer in workers. Route assets in memory
  // so the page cannot fall back to a CDN or another engine installation.
  const headers = { "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Embedder-Policy": "require-corp" };
  await context.route("**/*", async (route) => {
    const url = new URL(route.request().url());
    if (url.origin !== "https://microsandbox.test") return route.abort();
    switch (url.pathname) {
      case "/":
        return route.fulfill({ headers, contentType: "text/html", body: "<!doctype html><title>Microsandbox</title>" });
      case "/machine.mjs":
        return route.fulfill({ headers, contentType: "text/javascript", body: bundle.outputFiles[0].text });
      case "/unkernel.wasm":
        return route.fulfill({ headers, contentType: "application/wasm", body: wasm });
      default:
        if (!Object.hasOwn(assets, url.pathname)) return route.abort();
        return route.fulfill({ headers, contentType: "application/octet-stream", body: assets[url.pathname] });
    }
  });
  const page = await context.newPage();
  await page.goto("https://microsandbox.test/");
  return page;
}
