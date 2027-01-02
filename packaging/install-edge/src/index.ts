import installSh from "../../../scripts/install.sh";
import installPs1 from "../../../scripts/install.ps1";

type ScriptKind = "sh" | "ps1";
type ClientClass = "curl" | "wget" | "powershell" | "probe" | "browser" | "other";

export interface Env {
  INSTALL_METRICS?: AnalyticsEngineDataset;
}

const SCRIPTS: Record<ScriptKind, string> = {
  sh: installSh,
  ps1: installPs1,
};

function resolveKind(pathname: string): ScriptKind | null {
  if (pathname === "/" || pathname === "/install.sh") return "sh";
  if (pathname === "/windows" || pathname === "/windows/" || pathname === "/install.ps1") {
    return "ps1";
  }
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

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const { pathname } = new URL(request.url);
    if (pathname === "/healthz") {
      return new Response("ok\n", {
        headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
      });
    }
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method Not Allowed\n", { status: 405, headers: { Allow: "GET, HEAD" } });
    }

    const kind = resolveKind(pathname);
    if (!kind) {
      return new Response("Not Found\n", {
        status: 404,
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      });
    }

    const method: "GET" | "HEAD" = request.method === "HEAD" ? "HEAD" : "GET";
    const client = classifyClient(request.headers.get("user-agent"));
    try {
      env.INSTALL_METRICS?.writeDataPoint({
        indexes: [kind],
        blobs: [client, "bundled", "200", method],
        doubles: [1],
      });
    } catch {
      // Best-effort telemetry; never fail installer delivery.
    }

    return new Response(method === "HEAD" ? null : SCRIPTS[kind], {
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "public, max-age=300",
        "X-Content-Type-Options": "nosniff",
      },
    });
  },
};
