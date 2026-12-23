// Vite plugin (`@microsandbox/wasm/vite`) for zero-friction browser
// development with `unkernel` + `agentd`:
// - Injects COOP/COEP headers for `SharedArrayBuffer` (multi-vCPU SMP + shared worker ring)
// - Excludes `unkernel` / `@microsandbox/wasm` from `optimizeDeps` so
//   `new URL("unkernel.wasm", import.meta.url)` and Web Workers resolve intact
// - Optionally serves local `agentd` and `.erofs` images with HTTP Range support

import * as fs from "node:fs";
import { basename, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

export type CoepPolicy = "require-corp" | "credentialless" | false;
export type CoopPolicy = "same-origin" | "same-origin-allow-popups" | false;

export interface MicrosandboxVitePluginOptions {
  /** `Cross-Origin-Embedder-Policy` header value (default `"require-corp"`). */
  coep?: CoepPolicy;
  /** `Cross-Origin-Opener-Policy` header value (default `"same-origin"`). */
  coop?: CoopPolicy;
  /** URL prefix for optional local dev asset middleware (default `"/__msb"`). */
  basePath?: string;
  /** Explicit local path to `agentd` (aarch64 ELF). Defaults to the staged package asset if present. */
  agentdPath?: string;
  /** Optional local directory of `.erofs` / `.ext4` rootfs images served at `${basePath}/images/<file>`. */
  imagesDir?: string;
  /** Add `unkernel` and `@microsandbox/wasm` to `optimizeDeps.exclude` (default `true`). */
  excludeFromOptimizeDeps?: boolean;
}

export interface ConnectReq {
  url?: string;
  method?: string;
  headers: Record<string, string | string[] | undefined>;
}

export interface ConnectRes {
  statusCode: number;
  setHeader(name: string, value: string | number): void;
  end(body?: string | Uint8Array): void;
}

export type ConnectMiddleware = (req: ConnectReq, res: ConnectRes, next: () => void) => void;

export interface ViteServerLike {
  middlewares: { use(fn: ConnectMiddleware): void };
}

export interface ViteUserConfigLike {
  optimizeDeps?: { exclude?: string[] };
  assetsInclude?: string | RegExp | Array<string | RegExp>;
  worker?: { format?: "iife" | "es" };
  server?: { headers?: Record<string, string> };
  preview?: { headers?: Record<string, string> };
}

export interface VitePluginLike {
  name: string;
  config?(config: ViteUserConfigLike): ViteUserConfigLike;
  configureServer?(server: ViteServerLike): void;
  configurePreviewServer?(server: ViteServerLike): void;
}

/** Build the Cross-Origin Isolation header map needed for `SharedArrayBuffer` / SMP. */
export function buildIsolationHeaders(opts: {
  coop?: CoopPolicy;
  coep?: CoepPolicy;
} = {}): Record<string, string> {
  const headers: Record<string, string> = {};
  const coop = opts.coop === undefined ? "same-origin" : opts.coop;
  const coep = opts.coep === undefined ? "require-corp" : opts.coep;
  if (coop) headers["Cross-Origin-Opener-Policy"] = coop;
  if (coep) headers["Cross-Origin-Embedder-Policy"] = coep;
  return headers;
}

function normalizeBasePath(raw?: string): string {
  const base = (raw ?? "/__msb").trim();
  const withLead = base.startsWith("/") ? base : `/${base}`;
  return withLead.length > 1 && withLead.endsWith("/") ? withLead.slice(0, -1) : withLead;
}

function resolveDefaultAgentdPath(): string | null {
  try {
    const candidate = fileURLToPath(new URL("../assets/agentd-aarch64", import.meta.url));
    return fs.existsSync(candidate) ? candidate : null;
  } catch {
    return null;
  }
}

function serveFileWithRange(
  req: ConnectReq,
  res: ConnectRes,
  filePath: string,
  contentType: string,
): void {
  let stat: fs.Stats;
  try {
    stat = fs.statSync(filePath);
    if (!stat.isFile()) {
      res.statusCode = 404;
      res.end("Not found");
      return;
    }
  } catch {
    res.statusCode = 404;
    res.end("Not found");
    return;
  }

  const size = stat.size;
  res.setHeader("Content-Type", contentType);
  res.setHeader("Accept-Ranges", "bytes");
  res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
  res.setHeader("Cache-Control", "no-cache");

  if (req.method === "HEAD") {
    res.statusCode = 200;
    res.setHeader("Content-Length", size);
    res.end();
    return;
  }

  const rangeHeader = req.headers.range;
  const rangeStr = Array.isArray(rangeHeader) ? rangeHeader[0] : rangeHeader;
  if (rangeStr && rangeStr.startsWith("bytes=")) {
    const match = /^bytes=(\d*)-(\d*)$/.exec(rangeStr.trim());
    if (!match) {
      res.statusCode = 416;
      res.setHeader("Content-Range", `bytes */${size}`);
      res.end();
      return;
    }
    const start = match[1] ? Number(match[1]) : Math.max(0, size - Number(match[2] || 0));
    const end = match[2] ? Math.min(size - 1, Number(match[2])) : size - 1;
    if (Number.isNaN(start) || Number.isNaN(end) || start > end || start >= size) {
      res.statusCode = 416;
      res.setHeader("Content-Range", `bytes */${size}`);
      res.end();
      return;
    }
    const length = end - start + 1;
    const buf = Buffer.allocUnsafe(length);
    const fd = fs.openSync(filePath, "r");
    try {
      fs.readSync(fd, buf, 0, length, start);
    } finally {
      fs.closeSync(fd);
    }
    res.statusCode = 206;
    res.setHeader("Content-Range", `bytes ${start}-${end}/${size}`);
    res.setHeader("Content-Length", length);
    res.end(buf);
    return;
  }

  const body = fs.readFileSync(filePath);
  res.statusCode = 200;
  res.setHeader("Content-Length", body.length);
  res.end(body);
}

function resolveContainedFile(rootDir: string, filename: string): string | null {
  if (!filename || filename === "." || filename === ".." || filename.includes("/") || filename.includes("\\") || filename.includes("\0")) {
    return null;
  }
  try {
    const realRoot = fs.realpathSync(resolve(rootDir));
    const candidate = join(realRoot, basename(filename));
    const realTarget = fs.realpathSync(candidate);
    if (realTarget !== realRoot && !realTarget.startsWith(realRoot + sep)) {
      return null;
    }
    return realTarget;
  } catch {
    return null;
  }
}

/**
 * Vite plugin configuring Cross-Origin Isolation (`COOP`/`COEP`), WASM/Worker
 * bundling hygiene, and optional Range-capable local serving of `agentd` and
 * `.erofs` rootfs images.
 *
 * @example
 * ```ts
 * // vite.config.ts
 * import { defineConfig } from "vite";
 * import { microsandboxVitePlugin } from "@microsandbox/wasm/vite";
 *
 * export default defineConfig({
 *   plugins: [microsandboxVitePlugin()],
 * });
 * ```
 */
export function microsandboxVitePlugin(options: MicrosandboxVitePluginOptions = {}): VitePluginLike {
  const headers = buildIsolationHeaders({ coop: options.coop, coep: options.coep });
  const basePath = normalizeBasePath(options.basePath);
  const excludeDeps = options.excludeFromOptimizeDeps ?? true;
  const resolvedAgentdPath = options.agentdPath ? resolve(options.agentdPath) : null;
  const resolvedImagesDir = options.imagesDir ? resolve(options.imagesDir) : null;

  const middleware: ConnectMiddleware = (req, res, next) => {
    for (const [k, v] of Object.entries(headers)) {
      res.setHeader(k, v);
    }

    const pathname = (req.url ?? "").split("?")[0] ?? "";
    if (pathname === `${basePath}/agentd-aarch64`) {
      const target = resolvedAgentdPath ?? resolveDefaultAgentdPath();
      if (target) {
        serveFileWithRange(req, res, target, "application/octet-stream");
        return;
      }
    }

    const imagesPrefix = `${basePath}/images/`;
    if (resolvedImagesDir && pathname.startsWith(imagesPrefix)) {
      let name: string;
      try {
        name = decodeURIComponent(pathname.slice(imagesPrefix.length));
      } catch (err) {
        if (err instanceof URIError) {
          res.statusCode = 400;
          res.end("Bad request");
          return;
        }
        throw err;
      }
      const target = resolveContainedFile(resolvedImagesDir, name);
      if (target) {
        serveFileWithRange(req, res, target, "application/octet-stream");
        return;
      }
      res.statusCode = 404;
      res.end("Not found");
      return;
    }

    next();
  };

  return {
    name: "microsandbox-wasm",
    config(userConfig: ViteUserConfigLike): ViteUserConfigLike {
      const existingExclude = userConfig.optimizeDeps?.exclude ?? [];
      const nextExclude = excludeDeps
        ? Array.from(new Set([...existingExclude, "unkernel", "@microsandbox/wasm"]))
        : existingExclude;

      const existingAssets = userConfig.assetsInclude;
      const extraAssets = ["**/*.wasm", "**/*.erofs"];
      const assetsInclude = Array.isArray(existingAssets)
        ? [...existingAssets, ...extraAssets]
        : existingAssets
          ? [existingAssets, ...extraAssets]
          : extraAssets;

      return {
        optimizeDeps: { exclude: nextExclude },
        assetsInclude,
        worker: { format: userConfig.worker?.format ?? "es" },
        server: { headers: { ...headers, ...userConfig.server?.headers } },
        preview: { headers: { ...headers, ...userConfig.preview?.headers } },
      };
    },
    configureServer(server: ViteServerLike): void {
      server.middlewares.use(middleware);
    },
    configurePreviewServer(server: ViteServerLike): void {
      server.middlewares.use(middleware);
    },
  };
}
