type ScriptKind = "sh" | "ps1";
type ClientClass = "curl" | "wget" | "powershell" | "probe" | "browser" | "other";
type CacheOutcome = "edge" | "kv" | "origin" | "stale" | "miss";

interface CachedScript {
  body: string;
  etag?: string;
  sha256?: string;
  fetchedAtMs: number;
}

export interface Env {
  INSTALL_CACHE?: KVNamespace;
  INSTALL_METRICS?: AnalyticsEngineDataset;
  GITHUB_REPO?: string;
  GITHUB_TOKEN?: string;
}

const DEFAULT_REPO = "superradcompany/microsandbox";
const EDGE_TTL_S = 300;
const SWR_S = 86_400;
const KV_REFRESH_MS = 15 * 60 * 1000;
const USER_AGENT = "microsandbox-install-edge/1.0 (+https://microsandbox.dev)";

const kvKey = (kind: ScriptKind) => `script:v1:${kind}`;
const filename = (kind: ScriptKind) => (kind === "sh" ? "install.sh" : "install.ps1");

function resolveKind(pathname: string): ScriptKind | null {
  if (pathname === "/" || pathname === "/install.sh") return "sh";
  if (pathname === "/install.ps1") return "ps1";
  return null;
}

function classifyClient(uaHeader: string | null): ClientClass {
  const ua = (uaHeader ?? "").toLowerCase();
  if (/grafana|synthetic|blackbox|k6\/|msb-status/.test(ua)) return "probe";
  if (ua.includes("curl/")) return "curl";
  if (ua.includes("wget/")) return "wget";
  if (ua.includes("powershell")) return "powershell";
  if (/mozilla\/|chrome\/|safari\/|firefox\//.test(ua)) return "browser";
  return "other";
}

function recordMetric(
  dataset: AnalyticsEngineDataset | undefined,
  script: ScriptKind,
  client: ClientClass,
  cache: CacheOutcome,
  status: "200" | "503",
  method: "GET" | "HEAD",
): void {
  try {
    dataset?.writeDataPoint({
      indexes: [script],
      blobs: [client, cache, status, method],
      doubles: [1],
    });
  } catch {
    // Best-effort telemetry; never fail installer delivery.
  }
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

function isValidScript(kind: ScriptKind, body: string, repo: string): boolean {
  if (body.length < 100 || body.length > 512 * 1024 || body.trimStart().startsWith("<")) {
    return false;
  }
  return kind === "sh"
    ? body.startsWith("#!/bin/sh") && body.includes(`GITHUB_REPO="${repo}"`)
    : body.includes(repo);
}

async function refreshScript(env: Env, kind: ScriptKind): Promise<CachedScript | null> {
  const repo = (env.GITHUB_REPO || DEFAULT_REPO).trim();
  const key = kvKey(kind);
  const nowMs = Date.now();

  let existing: CachedScript | null = null;
  try {
    existing = (await env.INSTALL_CACHE?.get<CachedScript>(key, "json")) ?? null;
  } catch {
    existing = null;
  }

  let validated: CachedScript | null = null;
  let failureReason:
    | "github_meta_error"
    | "missing_asset"
    | "download_error"
    | "integrity_mismatch"
    | "exception"
    | null = null;

  try {
    const headers: Record<string, string> = {
      Accept: "application/vnd.github+json",
      "User-Agent": USER_AGENT,
    };
    if (env.GITHUB_TOKEN?.trim()) {
      headers.Authorization = `Bearer ${env.GITHUB_TOKEN.trim()}`;
    }

    const metaRes = await fetch(`https://api.github.com/repos/${repo}/releases/latest`, {
      headers,
      signal: AbortSignal.timeout(10_000),
    });
    if (metaRes.status !== 200) {
      failureReason = "github_meta_error";
    } else {
      const release = (await metaRes.json()) as {
        assets?: Array<{
          name?: string;
          size?: number;
          digest?: string;
          browser_download_url?: string;
        }>;
      };
      const asset = release.assets?.find((a) => a.name === filename(kind));
      if (
        !asset ||
        typeof asset.size !== "number" ||
        asset.size <= 0 ||
        typeof asset.digest !== "string" ||
        !asset.digest.startsWith("sha256:") ||
        !asset.browser_download_url
      ) {
        failureReason = "missing_asset";
      } else {
        const expectedSha = asset.digest.slice("sha256:".length).toLowerCase();
        if (existing?.sha256 === expectedSha) {
          validated = { ...existing, fetchedAtMs: nowMs };
        } else {
          const dlRes = await fetch(asset.browser_download_url, {
            headers: { "User-Agent": USER_AGENT },
            redirect: "follow",
            signal: AbortSignal.timeout(10_000),
          });
          // Require exact HTTP 200 (never accept HTTP 206 partial content).
          if (dlRes.status !== 200) {
            failureReason = "download_error";
          } else {
            const bytes = new Uint8Array(await dlRes.arrayBuffer());
            const actualSha = await sha256Hex(bytes);
            const body = new TextDecoder().decode(bytes);
            if (
              bytes.byteLength === asset.size &&
              actualSha === expectedSha &&
              isValidScript(kind, body, repo)
            ) {
              validated = {
                body,
                etag: dlRes.headers.get("etag") ?? `"${actualSha}"`,
                sha256: actualSha,
                fetchedAtMs: nowMs,
              };
            } else {
              failureReason = "integrity_mismatch";
            }
          }
        }
      }
    }
  } catch {
    failureReason = "exception";
  }

  if (validated) {
    try {
      await env.INSTALL_CACHE?.put(key, JSON.stringify(validated));
    } catch {
      console.warn(JSON.stringify({ event: "install_kv_put_failed", script: kind }));
    }
    return validated;
  }

  console.warn(
    JSON.stringify({
      event: "install_refresh_failed",
      script: kind,
      reason: failureReason ?? "unknown",
      hasFallback: Boolean(existing),
    }),
  );
  return existing;
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/healthz") {
      return new Response("ok\n", {
        status: 200,
        headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
      });
    }
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method Not Allowed\n", { status: 405, headers: { Allow: "GET, HEAD" } });
    }

    const kind = resolveKind(url.pathname);
    if (!kind) {
      return new Response("Not Found\n", {
        status: 404,
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      });
    }

    const client = classifyClient(request.headers.get("user-agent"));
    const method: "GET" | "HEAD" = request.method === "HEAD" ? "HEAD" : "GET";
    const isHead = method === "HEAD";
    const cacheKey = new Request(`https://install.microsandbox.dev/install.${kind}`);

    // 1. Edge cache
    try {
      const hit = await caches.default.match(cacheKey);
      if (hit) {
        const headers = new Headers(hit.headers);
        headers.set("X-MSB-Cache", "edge");
        recordMetric(env.INSTALL_METRICS, kind, client, "edge", "200", method);
        return new Response(isHead ? null : hit.body, { status: 200, headers });
      }
    } catch {
      // Fall through to KV.
    }

    // 2. KV cache (or origin refresh on cold miss)
    let script: CachedScript | null = null;
    try {
      script = (await env.INSTALL_CACHE?.get<CachedScript>(kvKey(kind), "json")) ?? null;
    } catch {
      script = null;
    }

    let outcome: CacheOutcome = "kv";
    if (!script) {
      script = await refreshScript(env, kind);
      outcome = script ? "origin" : "miss";
    } else if (Date.now() - script.fetchedAtMs > KV_REFRESH_MS) {
      outcome = "stale";
      ctx.waitUntil(refreshScript(env, kind));
    }

    if (!script) {
      recordMetric(env.INSTALL_METRICS, kind, client, "miss", "503", method);
      return new Response(isHead ? null : "Installer script temporarily unavailable.\n", {
        status: 503,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "no-store",
          "X-MSB-Cache": "miss",
        },
      });
    }

    const headers = new Headers({
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": `public, max-age=${EDGE_TTL_S}, stale-while-revalidate=${SWR_S}`,
      "X-Content-Type-Options": "nosniff",
      "X-MSB-Cache": outcome,
    });
    if (script.etag) headers.set("ETag", script.etag);

    ctx.waitUntil(
      caches.default.put(cacheKey, new Response(script.body, { status: 200, headers })).catch(() => {}),
    );
    recordMetric(env.INSTALL_METRICS, kind, client, outcome, "200", method);
    return new Response(isHead ? null : script.body, { status: 200, headers });
  },

  async scheduled(_controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(Promise.all([refreshScript(env, "sh"), refreshScript(env, "ps1")]));
  },
};
