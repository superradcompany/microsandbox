import { describe, expect, it, vi } from "vitest";
import {
  classifyClient,
  isValidInstallerScript,
  kvKeyFor,
  recordInstallMetric,
  refreshScript,
  resolveScriptKind,
  serveInstallerScript,
} from "../src/install";

function makeMemoryKv(options: { failPut?: boolean } = {}): KVNamespace {
  const store = new Map<string, string>();
  return {
    async get(key: string, type?: string) {
      const val = store.get(key) ?? null;
      if (val === null) return null;
      return type === "json" ? JSON.parse(val) : val;
    },
    async put(key: string, value: string) {
      if (options.failPut) throw new Error("KV write rate limit exceeded");
      store.set(key, value);
    },
  } as unknown as KVNamespace;
}

const VALID_SH = `#!/bin/sh
set -eu
GITHUB_REPO="superradcompany/microsandbox"
# padded so length exceeds minimum installer validation size
echo "installing microsandbox from $GITHUB_REPO"
`;

const VALID_PS1 = `# Microsandbox Windows installer
$ErrorActionPreference = "Stop"
$GITHUB_REPO = "superradcompany/microsandbox"
Write-Host "Installing microsandbox from $GITHUB_REPO"
`;

async function sha256(text: string): Promise<string> {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function makeGitHubReleaseFetcher(
  body: string,
  options: {
    assetName?: string;
    downloadStatus?: number;
    expectedBody?: string;
  } = {},
) {
  const expectedBody = options.expectedBody ?? body;
  const assetName = options.assetName ?? "install.sh";
  const expectedSize = new TextEncoder().encode(expectedBody).byteLength;
  const downloadUrl = `https://github.com/superradcompany/microsandbox/releases/download/v0.8.6/${assetName}`;

  return vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.endsWith("/releases/latest")) {
      const expectedDigest = `sha256:${await sha256(expectedBody)}`;
      return new Response(
        JSON.stringify({
          tag_name: "v0.8.6",
          assets: [
            {
              name: assetName,
              size: expectedSize,
              digest: expectedDigest,
              browser_download_url: downloadUrl,
            },
          ],
        }),
        { status: 200 },
      );
    }
    if (url === downloadUrl) {
      return new Response(body, {
        status: options.downloadStatus ?? 200,
        headers: { etag: '"v0.8.6"' },
      });
    }
    return new Response("not found", { status: 404 });
  });
}

describe("install.microsandbox.dev edge worker", () => {
  it("classifies bounded client classes and script paths", () => {
    expect(resolveScriptKind("/")).toBe("sh");
    expect(resolveScriptKind("/install.sh")).toBe("sh");
    expect(resolveScriptKind("/install.ps1")).toBe("ps1");
    expect(resolveScriptKind("/other")).toBeNull();

    expect(classifyClient("curl/8.7.1")).toBe("curl");
    expect(classifyClient("Wget/1.21.4")).toBe("wget");
    expect(
      classifyClient("Mozilla/5.0 (Windows NT; WindowsPowerShell/5.1)"),
    ).toBe("powershell");
    expect(classifyClient("Grafana-Synthetic-Monitoring/1.0")).toBe("probe");
    expect(classifyClient("Mozilla/5.0 (Macintosh; Intel Mac OS X)")).toBe(
      "browser",
    );
    expect(classifyClient(null)).toBe("other");
  });

  it("emits anonymous bounded Analytics Engine data points", () => {
    const points: AnalyticsEngineDataPoint[] = [];
    const dataset = {
      writeDataPoint(point?: AnalyticsEngineDataPoint) {
        if (point) points.push(point);
      },
    } as AnalyticsEngineDataset;

    recordInstallMetric(dataset, {
      script: "sh",
      client: "curl",
      method: "GET",
      cache: "edge",
      status: "200",
    });

    expect(points).toEqual([
      {
        indexes: ["sh"],
        blobs: ["curl", "edge", "200", "GET"],
        doubles: [1],
      },
    ]);
  });

  it("rejects truncated bodies and HTTP 206 partial content so KV is never poisoned", async () => {
    expect(
      isValidInstallerScript(
        "sh",
        "<html>502 Bad Gateway</html>",
        "superradcompany/microsandbox",
      ),
    ).toBe(false);
    expect(
      isValidInstallerScript("sh", VALID_SH, "superradcompany/microsandbox"),
    ).toBe(true);
    expect(
      isValidInstallerScript("ps1", VALID_PS1, "superradcompany/microsandbox"),
    ).toBe(true);

    const kv = makeMemoryKv();
    await kv.put(
      kvKeyFor("sh"),
      JSON.stringify({
        body: VALID_SH,
        etag: '"v1"',
        sha256: "old-digest",
        fetchedAtMs: 1_000,
        sourceUrl:
          "https://github.com/superradcompany/microsandbox/releases/download/v0.8.5/install.sh",
      }),
    );

    const truncated = VALID_SH.slice(0, VALID_SH.length - 10);
    const truncatedFetch = makeGitHubReleaseFetcher(truncated, {
      expectedBody: VALID_SH,
    });
    const r1 = await refreshScript(
      { INSTALL_CACHE: kv, GITHUB_REPO: "superradcompany/microsandbox" },
      "sh",
      truncatedFetch as unknown as typeof fetch,
      61_000,
    );
    expect(r1.ok).toBe(false);
    expect(r1.script?.body).toBe(VALID_SH);

    const partialFetch = makeGitHubReleaseFetcher(VALID_SH, {
      downloadStatus: 206,
    });
    const r2 = await refreshScript(
      { INSTALL_CACHE: kv, GITHUB_REPO: "superradcompany/microsandbox" },
      "sh",
      partialFetch as unknown as typeof fetch,
      62_000,
    );
    expect(r2.ok).toBe(false);
    expect(r2.script?.body).toBe(VALID_SH);
  });

  it("serves validated origin script even when KV write fails, and suppresses HEAD 503 body", async () => {
    const failingKv = makeMemoryKv({ failPut: true });
    const goodFetch = makeGitHubReleaseFetcher(VALID_SH);

    const okRes = await serveInstallerScript(
      new Request("https://install.microsandbox.dev/", {
        headers: { "User-Agent": "curl/8.7.1" },
      }),
      { INSTALL_CACHE: failingKv, GITHUB_REPO: "superradcompany/microsandbox" },
      "sh",
      { fetcher: goodFetch as unknown as typeof fetch, nowMs: 10_000 },
    );
    expect(okRes.response.status).toBe(200);
    expect(okRes.cacheOutcome).toBe("origin");
    expect(await okRes.response.text()).toBe(VALID_SH);

    const downFetch = (async () =>
      new Response("down", { status: 503 })) as typeof fetch;
    const headMiss = await serveInstallerScript(
      new Request("https://install.microsandbox.dev/", { method: "HEAD" }),
      {
        INSTALL_CACHE: makeMemoryKv(),
        GITHUB_REPO: "superradcompany/microsandbox",
      },
      "sh",
      { fetcher: downFetch, nowMs: 20_000 },
    );
    expect(headMiss.response.status).toBe(503);
    expect(await headMiss.response.text()).toBe("");
    expect(headMiss.metricLabels.method).toBe("HEAD");
    expect(headMiss.metricLabels.status).toBe("503");
  });

  it("serves from KV when warm and refreshes stale entries in the background", async () => {
    const kv = makeMemoryKv();
    const fetchMock = makeGitHubReleaseFetcher(VALID_SH);

    const first = await serveInstallerScript(
      new Request("https://install.microsandbox.dev/", {
        headers: { "User-Agent": "curl/8.7.1" },
      }),
      { INSTALL_CACHE: kv, GITHUB_REPO: "superradcompany/microsandbox" },
      "sh",
      { fetcher: fetchMock as unknown as typeof fetch, nowMs: 10_000 },
    );
    expect(first.response.status).toBe(200);
    expect(first.cacheOutcome).toBe("origin");
    expect(first.metricLabels.method).toBe("GET");
    expect(await first.response.text()).toBe(VALID_SH);
    expect(fetchMock).toHaveBeenCalledTimes(2);

    const second = await serveInstallerScript(
      new Request("https://install.microsandbox.dev/install.sh", {
        headers: { "User-Agent": "Grafana-Synthetic-Monitoring" },
      }),
      { INSTALL_CACHE: kv, GITHUB_REPO: "superradcompany/microsandbox" },
      "sh",
      { fetcher: fetchMock as unknown as typeof fetch, nowMs: 20_000 },
    );
    expect(second.cacheOutcome).toBe("kv");
    expect(second.client).toBe("probe");
    expect(fetchMock).toHaveBeenCalledTimes(2);

    const bg: Promise<unknown>[] = [];
    const third = await serveInstallerScript(
      new Request("https://install.microsandbox.dev/", { method: "HEAD" }),
      { INSTALL_CACHE: kv, GITHUB_REPO: "superradcompany/microsandbox" },
      "sh",
      {
        fetcher: fetchMock as unknown as typeof fetch,
        nowMs: 10_000 + 20 * 60 * 1000,
        waitUntil: (p) => bg.push(p),
      },
    );
    expect(third.cacheOutcome).toBe("stale");
    expect(third.response.status).toBe(200);
    expect(third.metricLabels.method).toBe("HEAD");
    expect(await third.response.text()).toBe("");
    await Promise.all(bg);
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });
});
