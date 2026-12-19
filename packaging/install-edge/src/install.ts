export type ScriptKind = "sh" | "ps1";
export type ClientClass =
  | "curl"
  | "wget"
  | "powershell"
  | "probe"
  | "browser"
  | "other";
export type CacheOutcome = "edge" | "kv" | "origin" | "stale" | "miss";

export interface InstallMetricLabels {
  script: ScriptKind;
  client: ClientClass;
  method: "GET" | "HEAD";
  cache: CacheOutcome;
  status: "200" | "503";
}

export interface CachedScript {
  body: string;
  etag?: string;
  sha256?: string;
  fetchedAtMs: number;
  sourceUrl: string;
}

export interface InstallEnv {
  INSTALL_CACHE?: KVNamespace;
  INSTALL_METRICS?: AnalyticsEngineDataset;
  GITHUB_REPO?: string;
  GITHUB_TOKEN?: string;
}

const DEFAULT_REPO = "superradcompany/microsandbox";
const EDGE_CACHE_TTL_SECONDS = 300;
const STALE_WHILE_REVALIDATE_SECONDS = 86_400;
const KV_REFRESH_THRESHOLD_MS = 15 * 60 * 1000;
const USER_AGENT = "microsandbox-install-edge/1.0 (+https://microsandbox.dev)";

export function kvKeyFor(kind: ScriptKind): string {
  return `script:v1:${kind}`;
}

export function filenameFor(kind: ScriptKind): string {
  return kind === "sh" ? "install.sh" : "install.ps1";
}

export function resolveScriptKind(pathname: string): ScriptKind | null {
  if (pathname === "/" || pathname === "/install.sh") return "sh";
  if (pathname === "/install.ps1") return "ps1";
  return null;
}

/**
 * Map User-Agent into a fixed 6-value enum. Raw User-Agent strings and client
 * IPs are never persisted or emitted to analytics.
 */
export function classifyClient(userAgent: string | null): ClientClass {
  if (!userAgent) return "other";
  const ua = userAgent.toLowerCase();
  if (
    ua.includes("grafana") ||
    ua.includes("synthetic") ||
    ua.includes("blackbox") ||
    ua.includes("k6/") ||
    ua.includes("msb-status")
  ) {
    return "probe";
  }
  if (ua.includes("curl/")) return "curl";
  if (ua.includes("wget/")) return "wget";
  if (ua.includes("powershell") || ua.includes("windowspowershell")) {
    return "powershell";
  }
  if (
    ua.includes("mozilla/") ||
    ua.includes("chrome/") ||
    ua.includes("safari/") ||
    ua.includes("firefox/")
  ) {
    return "browser";
  }
  return "other";
}

/**
 * Emit a single anonymous request data point to Cloudflare Workers Analytics
 * Engine (`msb_install_edge` dataset):
 *   - index1: script (`sh` | `ps1`)
 *   - blob1:  client (`curl` | `wget` | `powershell` | `probe` | `browser` | `other`)
 *   - blob2:  cache  (`edge` | `kv` | `origin` | `stale` | `miss`)
 *   - blob3:  status (`200` | `503`)
 *   - blob4:  method (`GET` | `HEAD`)
 *   - double1: 1 (request count)
 */
export function recordInstallMetric(
  dataset: AnalyticsEngineDataset | undefined,
  labels: InstallMetricLabels,
): void {
  if (!dataset) return;
  try {
    dataset.writeDataPoint({
      indexes: [labels.script],
      blobs: [labels.client, labels.cache, labels.status, labels.method],
      doubles: [1],
    });
  } catch {
    // Telemetry is best-effort and must never fail installer delivery.
  }
}

/**
 * Basic syntactic guard in addition to exact byte size + SHA-256 verification.
 */
export function isValidInstallerScript(
  kind: ScriptKind,
  body: string,
  repo: string,
): boolean {
  if (!body || body.length < 100 || body.length > 512 * 1024) return false;
  if (body.trimStart().startsWith("<")) return false;
  if (kind === "sh") {
    return (
      body.startsWith("#!/bin/sh") &&
      body.includes(`GITHUB_REPO="${repo}"`)
    );
  }
  return body.includes(repo);
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

interface ExpectedReleaseAsset {
  downloadUrl: string;
  size: number;
  sha256: string;
}

async function fetchExpectedAsset(
  repo: string,
  kind: ScriptKind,
  token: string | undefined,
  fetcher: typeof fetch,
): Promise<ExpectedReleaseAsset | null> {
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "User-Agent": USER_AGENT,
  };
  if (token?.trim()) {
    headers.Authorization = `Bearer ${token.trim()}`;
  }
  const resp = await fetcher(
    `https://api.github.com/repos/${repo}/releases/latest`,
    { headers, signal: AbortSignal.timeout(10_000) },
  );
  if (resp.status !== 200) return null;
  const release = (await resp.json()) as {
    assets?: Array<{
      name?: string;
      size?: number;
      digest?: string;
      browser_download_url?: string;
    }>;
  };
  const asset = release.assets?.find((a) => a.name === filenameFor(kind));
  if (
    !asset ||
    typeof asset.size !== "number" ||
    asset.size <= 0 ||
    typeof asset.digest !== "string" ||
    !asset.digest.startsWith("sha256:") ||
    !asset.browser_download_url
  ) {
    return null;
  }
  return {
    downloadUrl: asset.browser_download_url,
    size: asset.size,
    sha256: asset.digest.slice("sha256:".length).toLowerCase(),
  };
}

export async function refreshScript(
  env: InstallEnv,
  kind: ScriptKind,
  fetcher: typeof fetch = fetch,
  nowMs: number = Date.now(),
): Promise<{
  ok: boolean;
  script: CachedScript | null;
}> {
  const repo = (env.GITHUB_REPO || DEFAULT_REPO).trim();
  const key = kvKeyFor(kind);

  let existing: CachedScript | null = null;
  if (env.INSTALL_CACHE) {
    try {
      existing = await env.INSTALL_CACHE.get<CachedScript>(key, "json");
    } catch {
      existing = null;
    }
  }

  let validated: CachedScript | null = null;
  try {
    const expected = await fetchExpectedAsset(
      repo,
      kind,
      env.GITHUB_TOKEN,
      fetcher,
    );
    if (expected) {
      // If KV already holds the exact SHA-256 of the latest release, touch
      // fetchedAtMs without re-downloading the asset body.
      if (existing && existing.sha256 === expected.sha256) {
        validated = { ...existing, fetchedAtMs: nowMs };
      } else {
        const response = await fetcher(expected.downloadUrl, {
          headers: { "User-Agent": USER_AGENT },
          redirect: "follow",
          signal: AbortSignal.timeout(10_000),
        });
        // Require exact HTTP 200 (never accept HTTP 206 partial content).
        if (response.status === 200) {
          const bytes = new Uint8Array(await response.arrayBuffer());
          const actualSha = await sha256Hex(bytes);
          const body = new TextDecoder().decode(bytes);
          if (
            bytes.byteLength === expected.size &&
            actualSha === expected.sha256 &&
            isValidInstallerScript(kind, body, repo)
          ) {
            validated = {
              body,
              etag: response.headers.get("etag") ?? `"${actualSha}"`,
              sha256: actualSha,
              fetchedAtMs: nowMs,
              sourceUrl: expected.downloadUrl,
            };
          }
        }
      }
    }
  } catch {
    validated = null;
  }

  if (validated) {
    // Persist best-effort so a KV write limit never turns a verified origin
    // fetch into a 503.
    if (env.INSTALL_CACHE) {
      try {
        await env.INSTALL_CACHE.put(key, JSON.stringify(validated));
      } catch {
        // Keep serving the validated script even if KV write fails.
      }
    }
    return { ok: true, script: validated };
  }

  return { ok: false, script: existing };
}

export async function serveInstallerScript(
  request: Request,
  env: InstallEnv,
  kind: ScriptKind,
  options: {
    fetcher?: typeof fetch;
    nowMs?: number;
    edgeCache?: Cache | null;
    waitUntil?: (promise: Promise<unknown>) => void;
  } = {},
): Promise<{
  response: Response;
  cacheOutcome: CacheOutcome;
  client: ClientClass;
  metricLabels: InstallMetricLabels;
}> {
  const fetcher = options.fetcher ?? fetch;
  const nowMs = options.nowMs ?? Date.now();
  const client = classifyClient(request.headers.get("user-agent"));
  const method: "GET" | "HEAD" = request.method === "HEAD" ? "HEAD" : "GET";
  const isHead = method === "HEAD";
  const cacheKey = new Request(`https://install.microsandbox.dev/install.${kind}`);

  // 1. Check Cloudflare edge cache first for sub-20ms responses.
  if (options.edgeCache) {
    try {
      const hit = await options.edgeCache.match(cacheKey);
      if (hit) {
        const headers = new Headers(hit.headers);
        headers.set("X-MSB-Cache", "edge");
        const response = new Response(isHead ? null : hit.body, {
          status: 200,
          headers,
        });
        return {
          response,
          cacheOutcome: "edge",
          client,
          metricLabels: {
            script: kind,
            client,
            method,
            cache: "edge",
            status: "200",
          },
        };
      }
    } catch {
      // Fall through to KV.
    }
  }

  // 2. Check KV backing store (survives GitHub Releases outages).
  let cached: CachedScript | null = null;
  if (env.INSTALL_CACHE) {
    try {
      cached = await env.INSTALL_CACHE.get<CachedScript>(kvKeyFor(kind), "json");
    } catch {
      cached = null;
    }
  }

  let script = cached;
  let cacheOutcome: CacheOutcome = "kv";

  if (!script) {
    const refreshed = await refreshScript(env, kind, fetcher, nowMs);
    script = refreshed.script;
    cacheOutcome = script ? "origin" : "miss";
  } else if (nowMs - script.fetchedAtMs > KV_REFRESH_THRESHOLD_MS) {
    cacheOutcome = "stale";
    if (options.waitUntil) {
      options.waitUntil(refreshScript(env, kind, fetcher, nowMs));
    }
  }

  if (!script) {
    const response = new Response(
      isHead ? null : "Installer script temporarily unavailable.\n",
      {
        status: 503,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "no-store",
          "X-MSB-Cache": "miss",
        },
      },
    );
    return {
      response,
      cacheOutcome: "miss",
      client,
      metricLabels: {
        script: kind,
        client,
        method,
        cache: "miss",
        status: "503",
      },
    };
  }

  const headers = new Headers({
    "Content-Type": "text/plain; charset=utf-8",
    "Cache-Control": `public, max-age=${EDGE_CACHE_TTL_SECONDS}, stale-while-revalidate=${STALE_WHILE_REVALIDATE_SECONDS}`,
    "X-Content-Type-Options": "nosniff",
    "X-MSB-Cache": cacheOutcome,
  });
  if (script.etag) {
    headers.set("ETag", script.etag);
  }

  if (options.edgeCache) {
    const toStore = new Response(script.body, { status: 200, headers });
    const putPromise = options.edgeCache.put(cacheKey, toStore).catch(() => {});
    if (options.waitUntil) {
      options.waitUntil(putPromise);
    } else {
      await putPromise;
    }
  }

  const response = new Response(isHead ? null : script.body, {
    status: 200,
    headers,
  });
  return {
    response,
    cacheOutcome,
    client,
    metricLabels: {
      script: kind,
      client,
      method,
      cache: cacheOutcome,
      status: "200",
    },
  };
}
