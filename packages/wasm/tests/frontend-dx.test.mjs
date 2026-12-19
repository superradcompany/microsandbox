import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import { alpinePath } from "./alpine.mjs";
import {
  DEFAULT_IMAGE_BASE_URL,
  MemoryShare,
  MiB,
  Microsandbox,
  Sandbox,
  Snapshot,
  SnapshotStore,
  detectBrowserCapabilities,
  memoryRoDisk,
  resolveAgentdBytes,
  resolveImageDisk,
  resolveImageUrl,
} from "../dist/index.js";
import { attachXterm } from "../dist/xterm.js";
import { microsandboxVitePlugin } from "../dist/vite.js";
import { microsandboxHeaders, withMicrosandbox } from "../dist/next.js";
// Register Node file: URL reader for bundled agentd tests.
import "../dist/node.js";

function makeFakeElf() {
  const bytes = new Uint8Array(64);
  bytes[0] = 0x7f;
  bytes[1] = 0x45;
  bytes[2] = 0x4c;
  bytes[3] = 0x46;
  bytes[4] = 2; // ELFCLASS64
  bytes[5] = 1; // ELFDATA2LSB
  bytes[18] = 183; // EM_AARCH64
  bytes[19] = 0;
  return bytes;
}

describe("@microsandbox/wasm frontend DX", () => {
  it("resolves image preset names and URLs cleanly and rejects invalid names", () => {
    assert.equal(resolveImageUrl("alpine"), `${DEFAULT_IMAGE_BASE_URL}alpine.erofs`);
    assert.equal(resolveImageUrl("debian"), `${DEFAULT_IMAGE_BASE_URL}debian.erofs`);
    assert.equal(
      resolveImageUrl("alpine", "https://cdn.example.com/images"),
      "https://cdn.example.com/images/alpine.erofs",
    );
    assert.equal(resolveImageUrl("/local/custom.erofs"), "/local/custom.erofs");
    assert.equal(
      resolveImageUrl(new URL("https://cdn.example.com/x.erofs")),
      "https://cdn.example.com/x.erofs",
    );
    assert.throws(() => resolveImageUrl("bad/preset"), /invalid image preset name/);
    assert.throws(() => resolveImageUrl("bad name"), /invalid image preset name/);
    assert.throws(() => resolveImageUrl("  "), /non-empty/);
  });

  it("resolveImageDisk returns worker-compatible HttpDiskSpec by default and caches in OPFS/custom store", async () => {
    const spec = await resolveImageDisk("alpine", {
      imageBaseUrl: "https://cdn.example.com/msb/",
    });
    assert.equal(spec.kind, "http");
    assert.equal(spec.url, "https://cdn.example.com/msb/alpine.erofs");
    assert.equal(spec.readOnly, true);
    assert.equal(spec.ignoreValidator, true);

    const payload = new TextEncoder().encode("EROFS-IMAGE-BYTES-0123456789");
    let fetches = 0;
    const fakeFetch = async () => {
      fetches++;
      return new Response(payload, {
        status: 200,
        headers: { "content-length": String(payload.length) },
      });
    };

    const backing = new Map();
    const cacheStore = {
      async get(k) {
        return backing.get(k) ?? null;
      },
      async put(k, bytes) {
        backing.set(k, bytes);
      },
      async delete(k) {
        backing.delete(k);
      },
    };

    const progress = [];
    const disk1 = await resolveImageDisk("https://cdn.example.com/alpine.erofs", {
      cache: "opfs",
      cacheStore,
      fetchImpl: fakeFetch,
      onProgress: (p) => progress.push(p),
    });
    assert.equal(fetches, 1);
    assert.equal(progress[0]?.fromCache, false);

    const disk2 = await resolveImageDisk("https://cdn.example.com/alpine.erofs", {
      cache: "opfs",
      cacheStore,
      fetchImpl: fakeFetch,
      onProgress: (p) => progress.push(p),
    });
    assert.equal(fetches, 1, "second load should hit cache without refetching");
    assert.equal(progress[1]?.fromCache, true);

    const out = new Uint8Array(payload.length);
    disk2.read(0, [out]);
    assert.equal(new TextDecoder().decode(out), "EROFS-IMAGE-BYTES-0123456789");
    assert.equal(disk1.size, payload.length);
  });

  it("resolveAgentdBytes loads Response, fetch URL, and bundled agentd-aarch64 while rejecting non-ELF", async () => {
    const elf = makeFakeElf();
    const fromResp = await resolveAgentdBytes(new Response(elf, { status: 200 }));
    assert.equal(fromResp.length, elf.length);

    const fromFetch = await resolveAgentdBytes("https://cdn.example.com/agentd", {
      fetchImpl: async () => new Response(elf, { status: 200 }),
    });
    assert.equal(fromFetch.length, elf.length);

    await assert.rejects(
      () => resolveAgentdBytes(new Uint8Array([1, 2, 3, 4])),
      /ELF|aarch64/i,
    );

    const bundled = await resolveAgentdBytes();
    assert.ok(bundled.length > 100_000, "staged bundled agentd-aarch64 should be loaded");
  });

  it("auto-defaults worker: true in browsers for DiskSpec/image and rejects inline BlockDevice with worker: true", async () => {
    const elf = makeFakeElf();

    await assert.rejects(
      () =>
        Sandbox.builder("inline-err")
          .agentd(elf)
          .imageWith((img) => img.blockDevice(memoryRoDisk(new Uint8Array(4096))))
          .worker(true)
          .create(),
      /worker: true cannot be used with inline JS callbacks/,
    );

    const prevWindow = globalThis.window;
    const prevWorker = globalThis.Worker;
    let capturedOpts = null;
    try {
      globalThis.window = {};
      globalThis.Worker = class FakeWorker {};

      const caps = detectBrowserCapabilities();
      assert.equal(caps.isBrowser, true);
      assert.equal(caps.webWorker, true);
      assert.equal(caps.recommendedWorker, true);

      await assert.rejects(
        () =>
          Sandbox.builder("browser-auto-worker")
            .agentd(elf)
            .image("alpine")
            .createKernelImpl(async (opts) => {
              capturedOpts = opts;
              throw new Error("stop-after-capture");
            })
            .create(),
        /stop-after-capture/,
      );
      assert.equal(capturedOpts?.worker, true, "browser boot with `.image()` must default to worker: true");
      assert.equal(capturedOpts?.disks?.[0]?.kind, "http");

      capturedOpts = null;
      await assert.rejects(
        () =>
          Sandbox.builder("browser-inline-fallback")
            .agentd(elf)
            .imageWith((img) => img.blockDevice(memoryRoDisk(new Uint8Array(4096))))
            .createKernelImpl(async (opts) => {
              capturedOpts = opts;
              throw new Error("stop-after-capture");
            })
            .create(),
        /stop-after-capture/,
      );
      assert.equal(
        capturedOpts?.worker,
        undefined,
        "browser boot with inline BlockDevice must stay inline when worker is unspecified",
      );
    } finally {
      if (prevWindow === undefined) delete globalThis.window;
      else globalThis.window = prevWindow;
      if (prevWorker === undefined) delete globalThis.Worker;
      else globalThis.Worker = prevWorker;
    }
  });

  it("microsandboxVitePlugin sets COOP/COEP headers, optimizeDeps.exclude, and Range-serves local assets", () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "msb-vite-test-"));
    try {
      const fakeImage = join(tmpDir, "alpine.erofs");
      const fakeAgentd = join(tmpDir, "agentd");
      writeFileSync(fakeImage, "0123456789ABCDEF0123456789ABCDEF");
      writeFileSync(fakeAgentd, "AGENTD-PAYLOAD");

      const plugin = microsandboxVitePlugin({
        coep: "require-corp",
        agentdPath: fakeAgentd,
        imagesDir: tmpDir,
      });

      const cfg = plugin.config({ optimizeDeps: { exclude: ["existing"] } });
      assert.ok(cfg.optimizeDeps.exclude.includes("existing"));
      assert.ok(cfg.optimizeDeps.exclude.includes("unkernel"));
      assert.ok(cfg.optimizeDeps.exclude.includes("@microsandbox/wasm"));
      assert.equal(cfg.worker.format, "es");
      assert.equal(cfg.server.headers["Cross-Origin-Opener-Policy"], "same-origin");
      assert.equal(cfg.server.headers["Cross-Origin-Embedder-Policy"], "require-corp");

      let registeredMiddleware = null;
      plugin.configureServer({
        middlewares: {
          use(fn) {
            registeredMiddleware = fn;
          },
        },
      });
      assert.ok(registeredMiddleware);

      const invoke = (url, method = "GET", headers = {}) => {
        const resHeaders = {};
        let body = null;
        let nextCalled = false;
        const res = {
          statusCode: 200,
          setHeader(k, v) {
            resHeaders[k] = v;
          },
          end(b) {
            body = b ?? null;
          },
        };
        registeredMiddleware({ url, method, headers }, res, () => {
          nextCalled = true;
        });
        return { statusCode: res.statusCode, headers: resHeaders, body, nextCalled };
      };

      const appRoute = invoke("/index.html");
      assert.equal(appRoute.nextCalled, true);
      assert.equal(appRoute.headers["Cross-Origin-Opener-Policy"], "same-origin");
      assert.equal(appRoute.headers["Cross-Origin-Embedder-Policy"], "require-corp");

      const rangeResp = invoke("/__msb/images/alpine.erofs", "GET", { range: "bytes=4-11" });
      assert.equal(rangeResp.nextCalled, false);
      assert.equal(rangeResp.statusCode, 206);
      assert.equal(rangeResp.headers["Content-Range"], "bytes 4-11/32");
      assert.equal(rangeResp.headers["Cross-Origin-Resource-Policy"], "cross-origin");
      assert.equal(Buffer.from(rangeResp.body).toString("utf8"), "456789AB");

      const agentdResp = invoke("/__msb/agentd-aarch64");
      assert.equal(agentdResp.statusCode, 200);
      assert.equal(Buffer.from(agentdResp.body).toString("utf8"), "AGENTD-PAYLOAD");

      const traversal = invoke("/__msb/images/..%2F..%2Fetc%2Fpasswd");
      assert.equal(traversal.statusCode, 404);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("withMicrosandbox and microsandboxHeaders preserve existing Next.js config", async () => {
    const wrapped = withMicrosandbox(
      {
        reactStrictMode: true,
        async headers() {
          return [{ source: "/api/(.*)", headers: [{ key: "X-Custom", value: "1" }] }];
        },
        webpack(cfg) {
          cfg.customFlag = true;
          return cfg;
        },
      },
      { coep: "credentialless" },
    );

    const allHeaders = await wrapped.headers();
    assert.equal(allHeaders.length, 2);
    assert.equal(allHeaders[0].source, "/api/(.*)");
    assert.deepEqual(allHeaders[1], microsandboxHeaders({ coep: "credentialless" })[0]);
    assert.equal(allHeaders[1].headers[1].value, "credentialless");

    const webpackCfg = wrapped.webpack({ experiments: {}, module: { rules: [] } }, {});
    assert.equal(webpackCfg.customFlag, true);
    assert.equal(webpackCfg.experiments.asyncWebAssembly, true);
    assert.ok(webpackCfg.module.rules.some((r) => r.type === "asset/resource"));
  });

  it("live E2E: boots worker: true Sandbox with bundled agentd, runs exec/execWith/shell/execStream + attachXterm", async () => {
    const distroPath = await alpinePath();

    const workShare = new MemoryShare({ "greeting.txt": "hello-worker-pty\n" });
    const sandbox = await Sandbox.builder("msb-worker-xterm")
      .imageWith((img) => img.blockDevice({ kind: "file", path: distroPath, readOnly: true }))
      .worker(true)
      .memory(MiB(256))
      .env("GREET", "from-builder")
      .volume("/workspace", (v) => v.share(workShare))
      .create();

    try {
      assert.equal(sandbox.inWorker, true);
      assert.equal(sandbox.name, "msb-worker-xterm");

      // Standard exec + shell + execWith matching `microsandbox`.
      const quick = await sandbox.shell("cat /workspace/greeting.txt");
      assert.equal(quick.code, 0);
      assert.equal(quick.success, true);
      assert.equal(quick.stdout().trim(), "hello-worker-pty");

      const withEnv = await sandbox.execWith("/bin/sh", (b) =>
        b.args(["-c", "echo $GREET:$EXTRA"]).env("EXTRA", "from-exec"),
      );
      assert.equal(withEnv.code, 0);
      assert.equal(withEnv.stdout().trim(), "from-builder:from-exec");

      // Streaming execStream + AsyncIterable<ExecEvent>.
      const stream = await sandbox.shellStream("echo line1; echo err1 >&2");
      const kinds = [];
      for await (const ev of stream) {
        kinds.push(ev.kind);
      }
      assert.ok(kinds.includes("started"));
      assert.ok(kinds.includes("stdout"));
      assert.ok(kinds.includes("stderr"));
      assert.ok(kinds.includes("exited"));
      assert.equal((await stream.wait()).success, true);

      // attachXterm built directly on standard ExecHandle + ExecSink!
      const decoder = new TextDecoder();
      let output = "";
      let onDataHandler = null;
      let onResizeHandler = null;
      const fakeXterm = {
        cols: 100,
        rows: 30,
        write(data) {
          output += typeof data === "string" ? data : decoder.decode(data, { stream: true });
        },
        onData(cb) {
          onDataHandler = cb;
          return {
            dispose() {
              onDataHandler = null;
            },
          };
        },
        onResize(cb) {
          onResizeHandler = cb;
          return {
            dispose() {
              onResizeHandler = null;
            },
          };
        },
      };

      const session = await attachXterm(sandbox, fakeXterm);

      onDataHandler("stty size; echo FIRST_MARKER\n");
      for (let i = 0; i < 60 && !output.includes("FIRST_MARKER"); i++) {
        await new Promise((r) => setTimeout(r, 50));
      }
      assert.match(output, /30 100/, `expected initial PTY size 30 100 in:\n${output}`);

      onResizeHandler({ cols: 120, rows: 40 });
      await new Promise((r) => setTimeout(r, 100));
      onDataHandler("stty size; echo RESIZED_OK; exit 0\n");

      const exited = await session.exited;
      assert.equal(exited.code, 0);
      assert.equal(exited.success, true);
      assert.match(output, /40 120/, `expected resized PTY size 40 120 in:\n${output}`);
      assert.match(output, /RESIZED_OK/);

      session.dispose();
      assert.equal(onDataHandler, null);
      assert.equal(onResizeHandler, null);

      await sandbox.stop();
    } catch (err) {
      sandbox.vm.stop();
      throw err;
    }
  });

  it("Microsandbox.configure sets global defaults across Snapshot and SandboxBuilder and reset() clears them", async () => {
    try {
      const customStore = SnapshotStore.memory();
      Microsandbox.configure({
        snapshotStore: customStore,
        imageBaseUrl: "https://cdn.example.com/images/",
        imageCache: "none",
        memory64: true,
        worker: false,
      });

      assert.equal(Microsandbox.config().snapshotStore, customStore);
      assert.equal(Microsandbox.config().imageBaseUrl, "https://cdn.example.com/images/");
      assert.equal(await Snapshot.defaultStore(), customStore);

      const built = await Sandbox.builder("cfg-check").image("alpine").build();
      assert.equal(built.memory64, true);

      // Per-builder override wins over global default.
      const overridden = await Sandbox.builder("cfg-override")
        .image("alpine")
        .memory64(false)
        .build();
      assert.equal(overridden.memory64, false);

      // Partial configure merges rather than clobbering existing keys.
      Microsandbox.configure({ worker: true });
      assert.equal(Microsandbox.config().snapshotStore, customStore);
      assert.equal(Microsandbox.config().worker, true);

      // Passing undefined clears a single key.
      Microsandbox.configure({ memory64: undefined });
      assert.equal(Microsandbox.config().memory64, undefined);

      // capabilities() mirrors detectBrowserCapabilities().
      assert.deepEqual(Microsandbox.capabilities(), detectBrowserCapabilities());
    } finally {
      Microsandbox.reset();
    }

    assert.deepEqual(Microsandbox.config(), {});
    const afterReset = await Sandbox.builder("cfg-after-reset").image("alpine").build();
    assert.equal(afterReset.memory64, undefined);
  });

  it("Microsandbox.configure({ network }) layers global Wisp defaults under per-sandbox .network() and .disableNetwork()", async () => {
    const elf = makeFakeElf();
    const prevWindow = globalThis.window;
    const prevWorker = globalThis.Worker;
    let capturedOpts = null;
    try {
      globalThis.window = {};
      globalThis.Worker = class FakeWorker {};

      Microsandbox.configure({
        network: (n) => n.wisp("wss://global.wisp.test/"),
      });

      // 1) Sandbox inherits global Wisp relay automatically and stays worker-compatible.
      await assert.rejects(
        () =>
          Sandbox.builder("global-wisp")
            .agentd(elf)
            .image("alpine")
            .createKernelImpl(async (opts) => {
              capturedOpts = opts;
              throw new Error("stop-after-capture");
            })
            .create(),
        /stop-after-capture/,
      );
      assert.deepEqual(capturedOpts?.net, {
        kind: "net",
        backend: { kind: "wisp", servers: ["wss://global.wisp.test/"] },
      });
      assert.equal(capturedOpts?.worker, true);

      // 2) Per-sandbox .network((n) => n.wisp(...)) overrides the global relay.
      capturedOpts = null;
      await assert.rejects(
        () =>
          Sandbox.builder("override-wisp")
            .agentd(elf)
            .image("alpine")
            .network((n) => n.wisp(["wss://a.wisp.test/", "wss://b.wisp.test/"]))
            .createKernelImpl(async (opts) => {
              capturedOpts = opts;
              throw new Error("stop-after-capture");
            })
            .create(),
        /stop-after-capture/,
      );
      assert.deepEqual(capturedOpts?.net, {
        kind: "net",
        backend: { kind: "wisp", servers: ["wss://a.wisp.test/", "wss://b.wisp.test/"] },
      });

      // 3) Per-sandbox .disableNetwork() disables the global Wisp relay.
      capturedOpts = null;
      await assert.rejects(
        () =>
          Sandbox.builder("disable-global-wisp")
            .agentd(elf)
            .image("alpine")
            .disableNetwork()
            .createKernelImpl(async (opts) => {
              capturedOpts = opts;
              throw new Error("stop-after-capture");
            })
            .create(),
        /stop-after-capture/,
      );
      assert.equal(capturedOpts?.net, undefined);
    } finally {
      Microsandbox.reset();
      if (prevWindow === undefined) delete globalThis.window;
      else globalThis.window = prevWindow;
      if (prevWorker === undefined) delete globalThis.Worker;
      else globalThis.Worker = prevWorker;
    }
  });
});
