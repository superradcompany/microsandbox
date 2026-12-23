// Hosted rootfs image loader, bundled `agentd` resolver, OPFS image cache, and
// browser capability detection — strictly zero `node:*` imports.

import { detectMultiCpuBlocker, readOnlyDisk } from "@superradcompany/wakrun";
import type { BlockDevice, HttpDiskSpec } from "unkernel";

import { InvalidConfigError, MicrosandboxError, UnsupportedError } from "./errors.js";
import { assertAarch64Elf } from "./initrd.js";
import type {
  AgentdSource,
  AssetDownloadProgress,
  ImageCacheMode,
  ImageCacheStore,
  RuntimeCapabilities,
} from "./types.js";

/** Default release base URL hosting Wasm EROFS distro images (`alpine.erofs`, `debian.erofs`). */
export const DEFAULT_IMAGE_BASE_URL =
  "https://github.com/pithings/unkernel/releases/download/v0.3.0-261208-e33fa0c/";

/** Named rootfs presets resolved against `imageBaseUrl`. */
export const KNOWN_IMAGES: Readonly<Record<string, string>> = {
  alpine: "alpine.erofs",
  debian: "debian.erofs",
};

/**
 * Bundled static `aarch64` `agentd` asset URL next to this package.
 *
 * Frontend bundlers (Vite, Next.js/Webpack, Rollup, esbuild) recognize
 * `new URL("../assets/agentd-aarch64", import.meta.url)` and emit the binary
 * as a static asset automatically when staged via `npm run prepare:assets`.
 */
export const bundledAgentdUrl = new URL("../assets/agentd-aarch64", import.meta.url);

type LocalFileReader = (url: URL) => Promise<Uint8Array>;
let registeredLocalFileReader: LocalFileReader | null = null;

/**
 * Internal hook registered by `@microsandbox/wasm/node` so `file:`
 * URLs (such as `bundledAgentdUrl` in Node) can be read without importing `node:*`
 * in universal browser modules.
 *
 * @internal
 */
export function registerLocalFileReader(reader: LocalFileReader): void {
  registeredLocalFileReader = reader;
}

/**
 * Read a `file:` URL using the Node reader registered by `@microsandbox/wasm/node`,
 * or return `null` in browser runtimes.
 *
 * @internal
 */
export async function readLocalFileIfRegistered(url: URL): Promise<Uint8Array | null> {
  if (!registeredLocalFileReader || url.protocol !== "file:") {
    return null;
  }
  return registeredLocalFileReader(url);
}

/** Return `true` if a local Node file reader has been registered. @internal */
export function hasLocalFileReader(): boolean {
  return registeredLocalFileReader !== null;
}

/** Return `true` when running inside a browser window with Web Worker support. */
export function isBrowserRuntime(): boolean {
  return typeof globalThis.window !== "undefined" && typeof globalThis.Worker !== "undefined";
}

/**
 * Synchronously detect browser/WebView capabilities relevant to `@microsandbox/wasm`
 * (cross-origin isolation, `SharedArrayBuffer`, Web Workers, OPFS, recommended vCPUs).
 */
export function detectBrowserCapabilities(): RuntimeCapabilities {
  const isBrowser = isBrowserRuntime();
  const crossOriginIsolated = Boolean(
    (globalThis as { crossOriginIsolated?: unknown }).crossOriginIsolated,
  );
  const sharedArrayBuffer = typeof globalThis.SharedArrayBuffer !== "undefined";
  const webWorker = typeof globalThis.Worker !== "undefined";
  const opfs = typeof globalThis.navigator?.storage?.getDirectory === "function";

  const hw =
    typeof globalThis.navigator !== "undefined" && typeof globalThis.navigator.hardwareConcurrency === "number"
      ? globalThis.navigator.hardwareConcurrency
      : 2;
  const smpReady = crossOriginIsolated && sharedArrayBuffer && webWorker && !detectMultiCpuBlocker();
  const recommendedCpus = smpReady ? Math.min(4, Math.max(2, hw)) : 1;

  return {
    isBrowser,
    crossOriginIsolated,
    sharedArrayBuffer,
    webWorker,
    opfs,
    recommendedCpus,
    recommendedWorker: isBrowser && webWorker,
  };
}

/** Wrap an in-memory EROFS / raw byte buffer as a read-only Wasm [`BlockDevice`]. */
export function memoryRoDisk(bytes: Uint8Array): BlockDevice {
  return readOnlyDisk(bytes) as BlockDevice;
}

/**
 * Browser / mobile WebView persistent cache for downloaded EROFS rootfs images
 * backed by the Origin Private File System (`navigator.storage.getDirectory()`).
 */
export class OpfsImageCache implements ImageCacheStore {
  constructor(private readonly root: FileSystemDirectoryHandle) {}

  static async open(subdir = "msb-images"): Promise<OpfsImageCache> {
    const storage = globalThis.navigator?.storage;
    if (!storage?.getDirectory) {
      throw new Error("OPFS (navigator.storage.getDirectory) is unavailable in this environment");
    }
    const fhProto = (
      globalThis as { FileSystemFileHandle?: { prototype?: { createWritable?: unknown } } }
    ).FileSystemFileHandle?.prototype;
    if (typeof fhProto?.createWritable !== "function") {
      throw new Error(
        "OPFS FileSystemFileHandle.createWritable() is unavailable in this environment",
      );
    }
    const base = await storage.getDirectory();
    const dir = await base.getDirectoryHandle(subdir, { create: true });
    return new OpfsImageCache(dir);
  }

  private filename(key: string): string {
    if (!key) {
      throw new InvalidConfigError("image cache key cannot be empty");
    }
    let encoded = "";
    for (let i = 0; i < key.length; i++) {
      const cu = key.charCodeAt(i);
      const isSafe =
        (cu >= 0x30 && cu <= 0x39) || // 0-9
        (cu >= 0x41 && cu <= 0x5a) || // A-Z
        (cu >= 0x61 && cu <= 0x7a) || // a-z
        cu === 0x2d; // -
      if (isSafe) {
        encoded += key[i];
      } else if (cu <= 0xff) {
        encoded += `%${cu.toString(16).padStart(2, "0").toUpperCase()}`;
      } else {
        encoded += `%u${cu.toString(16).padStart(4, "0").toUpperCase()}`;
      }
    }
    return `${encoded}.img`;
  }

  async has(key: string): Promise<boolean> {
    try {
      await this.root.getFileHandle(this.filename(key));
      return true;
    } catch (err) {
      if ((err as { name?: string } | null)?.name === "NotFoundError") return false;
      throw err;
    }
  }

  async get(key: string): Promise<Uint8Array | null> {
    try {
      const fh = await this.root.getFileHandle(this.filename(key));
      const file = await fh.getFile();
      return new Uint8Array(await file.arrayBuffer());
    } catch (err) {
      if ((err as { name?: string } | null)?.name === "NotFoundError") return null;
      throw err;
    }
  }

  async put(key: string, bytes: Uint8Array): Promise<void> {
    const fh = await this.root.getFileHandle(this.filename(key), { create: true });
    const writable = await fh.createWritable();
    await writable.write(new Uint8Array(bytes));
    await writable.close();
  }

  async delete(key: string): Promise<void> {
    try {
      await this.root.removeEntry(this.filename(key));
    } catch (err) {
      if ((err as { name?: string } | null)?.name === "NotFoundError") return;
      throw err;
    }
  }
}

function ensureTrailingSlash(url: string | URL): string {
  const s = typeof url === "string" ? url : url.href;
  return s.endsWith("/") ? s : `${s}/`;
}

/**
 * Resolve an image preset name (e.g. `"alpine"`, `"debian"`) or direct/relative
 * URL into a concrete URL string.
 */
export function resolveImageUrl(image: string | URL, imageBaseUrl?: string | URL): string {
  if (image instanceof URL) {
    return image.href;
  }
  const trimmed = image.trim();
  if (!trimmed) {
    throw new Error("image must be a non-empty preset name or URL");
  }

  // Explicit URL or relative path ("/alpine.erofs", "./alpine.erofs", "https://...").
  if (
    /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) ||
    trimmed.startsWith("/") ||
    trimmed.startsWith("./") ||
    trimmed.startsWith("../")
  ) {
    if (
      !/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) &&
      typeof globalThis.location?.href === "string"
    ) {
      return new URL(trimmed, globalThis.location.href).href;
    }
    return trimmed;
  }

  if (trimmed.includes("..") || /\s/.test(trimmed) || trimmed.includes("/")) {
    throw new Error(
      `invalid image preset name "${trimmed}"; pass a preset like "alpine" or a URL/path starting with "/" or "https://"`,
    );
  }

  const filename =
    KNOWN_IMAGES[trimmed] ??
    (/\.(erofs|ext4)$/i.test(trimmed) ? trimmed : `${trimmed}.erofs`);
  const base = ensureTrailingSlash(imageBaseUrl ?? DEFAULT_IMAGE_BASE_URL);
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(base) && typeof globalThis.location?.href === "string") {
    return new URL(filename, new URL(base, globalThis.location.href)).href;
  }
  return new URL(filename, base).href;
}

async function fetchBytesWithProgress(
  url: string,
  opts: {
    asset: "agentd" | "image";
    signal?: AbortSignal;
    onProgress?: (p: AssetDownloadProgress) => void;
    fetchImpl?: typeof fetch;
  },
): Promise<Uint8Array> {
  const fetchFn = opts.fetchImpl ?? globalThis.fetch;
  if (typeof fetchFn !== "function") {
    throw new Error(`fetch() is unavailable; cannot download ${opts.asset} from ${url}`);
  }
  const resp = await fetchFn(url, { signal: opts.signal });
  if (!resp.ok) {
    throw new Error(`failed to fetch ${opts.asset} from ${url}: HTTP ${resp.status} ${resp.statusText}`.trim());
  }

  const contentLength = resp.headers?.get?.("content-length");
  const total = contentLength && /^\d+$/.test(contentLength) ? Number(contentLength) : null;

  if (!resp.body || typeof resp.body.getReader !== "function" || !opts.onProgress) {
    const bytes = new Uint8Array(await resp.arrayBuffer());
    opts.onProgress?.({ asset: opts.asset, url, loaded: bytes.length, total: total ?? bytes.length, fromCache: false });
    return bytes;
  }

  const reader = resp.body.getReader();
  const chunks: Uint8Array[] = [];
  let loaded = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value && value.length > 0) {
      chunks.push(value);
      loaded += value.length;
      opts.onProgress({ asset: opts.asset, url, loaded, total, fromCache: false });
    }
  }
  const out = new Uint8Array(loaded);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

async function verifyImageSha256(
  bytes: Uint8Array,
  expectedHex: string,
  url: string,
): Promise<void> {
  const expected = expectedHex.trim().toLowerCase();
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new UnsupportedError("crypto.subtle is unavailable; cannot verify image sha256");
  }
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await subtle.digest("SHA-256", copy);
  const actual = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join(
    "",
  );
  if (actual !== expected) {
    throw new MicrosandboxError(
      "io",
      `image sha256 mismatch for ${url}: expected ${expected}, got ${actual}`,
    );
  }
}

export interface ResolveImageDiskOptions {
  imageBaseUrl?: string | URL;
  cache?: ImageCacheMode;
  cacheStore?: ImageCacheStore;
  ignoreValidator?: boolean;
  prefetch?: number | false;
  sha256?: string;
  signal?: AbortSignal;
  onProgress?: (p: AssetDownloadProgress) => void;
  fetchImpl?: typeof fetch;
}

/**
 * Resolve an `image` preset or URL into either a worker-compatible `HttpDiskSpec`
 * (`cache: "range"`, default) or a cached read-only `BlockDevice` (`cache: "opfs"` or `"memory"`).
 */
export async function resolveImageDisk(
  image: string | URL,
  opts: ResolveImageDiskOptions = {},
): Promise<BlockDevice | HttpDiskSpec> {
  const url = resolveImageUrl(image, opts.imageBaseUrl);
  const mode: ImageCacheMode = opts.cache ?? "range";

  if (mode === "range") {
    const spec: HttpDiskSpec = {
      kind: "http",
      url,
      readOnly: true,
      ignoreValidator: opts.ignoreValidator ?? true,
    };
    if (opts.prefetch !== undefined) spec.prefetch = opts.prefetch;
    if (opts.sha256 !== undefined) spec.sha256 = opts.sha256;
    return spec;
  }

  if (mode === "opfs") {
    let store: ImageCacheStore | null = opts.cacheStore ?? null;
    if (!store) {
      try {
        store = await OpfsImageCache.open();
      } catch {
        store = null;
      }
    }
    if (store) {
      const cached = await store.get(url);
      if (cached && cached.length > 0) {
        let valid = true;
        if (opts.sha256 !== undefined) {
          try {
            await verifyImageSha256(cached, opts.sha256, url);
          } catch {
            valid = false;
            await store.delete(url).catch(() => {});
          }
        }
        if (valid) {
          opts.onProgress?.({
            asset: "image",
            url,
            loaded: cached.length,
            total: cached.length,
            fromCache: true,
          });
          return memoryRoDisk(cached);
        }
      }
      const fetched = await fetchBytesWithProgress(url, {
        asset: "image",
        signal: opts.signal,
        onProgress: opts.onProgress,
        fetchImpl: opts.fetchImpl,
      });
      if (opts.sha256 !== undefined) {
        await verifyImageSha256(fetched, opts.sha256, url);
      }
      await store.put(url, fetched).catch(() => {});
      return memoryRoDisk(fetched);
    }
  }

  const fetched = await fetchBytesWithProgress(url, {
    asset: "image",
    signal: opts.signal,
    onProgress: opts.onProgress,
    fetchImpl: opts.fetchImpl,
  });
  if (opts.sha256 !== undefined) {
    await verifyImageSha256(fetched, opts.sha256, url);
  }
  return memoryRoDisk(fetched);
}

export interface ResolveAgentdOptions {
  signal?: AbortSignal;
  onProgress?: (p: AssetDownloadProgress) => void;
  fetchImpl?: typeof fetch;
}

/**
 * Resolve `agentd` from raw bytes, `ArrayBuffer`, `Response`, URL string/`URL`,
 * or the package's bundled `agentd-aarch64` asset.
 */
export async function resolveAgentdBytes(
  source?: AgentdSource,
  opts: ResolveAgentdOptions = {},
): Promise<Uint8Array> {
  if (source instanceof Uint8Array) {
    assertAarch64Elf(source);
    return source;
  }
  if (source instanceof ArrayBuffer) {
    const bytes = new Uint8Array(source);
    assertAarch64Elf(bytes);
    return bytes;
  }
  if (typeof source === "object" && source !== null && "arrayBuffer" in source) {
    if (!source.ok) {
      throw new Error(`agentd Response was not ok: HTTP ${source.status} ${source.statusText}`.trim());
    }
    const bytes = new Uint8Array(await source.arrayBuffer());
    assertAarch64Elf(bytes);
    return bytes;
  }

  const isDefault = source === undefined;
  const targetUrl =
    source === undefined
      ? bundledAgentdUrl
      : source instanceof URL
        ? source
        : /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(source)
          ? new URL(source)
          : typeof globalThis.location?.href === "string"
            ? new URL(source, globalThis.location.href)
            : source;

  if (targetUrl instanceof URL && targetUrl.protocol === "file:") {
    if (registeredLocalFileReader) {
      try {
        const bytes = await registeredLocalFileReader(targetUrl);
        assertAarch64Elf(bytes);
        opts.onProgress?.({
          asset: "agentd",
          url: targetUrl.href,
          loaded: bytes.length,
          total: bytes.length,
          fromCache: true,
        });
        return bytes;
      } catch (err) {
        if (isDefault) {
          throw new Error(
            `bundled agentd-aarch64 not found at ${targetUrl.pathname}; configure bundled assets or pass \`.agentd(...)\` explicitly`,
            { cause: err },
          );
        }
        throw err;
      }
    }
    throw new Error(
      isDefault
        ? "bundled agentd-aarch64 uses a file: URL in Node; import `@microsandbox/wasm/node` or pass `.agentd(bytes)` explicitly"
        : `cannot fetch file: URL (${targetUrl.href}) without Node loader; import \`@microsandbox/wasm/node\` or pass \`.agentd(bytes)\``,
    );
  }

  const urlStr = targetUrl instanceof URL ? targetUrl.href : targetUrl;
  try {
    const bytes = await fetchBytesWithProgress(urlStr, {
      asset: "agentd",
      signal: opts.signal,
      onProgress: opts.onProgress,
      fetchImpl: opts.fetchImpl,
    });
    assertAarch64Elf(bytes);
    return bytes;
  } catch (err) {
    if (isDefault) {
      throw new Error(
        `failed to load bundled agentd-aarch64 from ${urlStr}; configure bundled assets or pass \`.agentd(...)\` (or use \`microsandboxVitePlugin()\`)`,
        { cause: err },
      );
    }
    throw err;
  }
}
