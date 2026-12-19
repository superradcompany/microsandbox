import {
  recordInstallMetric,
  refreshScript,
  resolveScriptKind,
  serveInstallerScript,
  type InstallEnv,
} from "./install";

export type Env = InstallEnv;

export default {
  async fetch(
    request: Request,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/healthz") {
      return new Response("ok\n", {
        status: 200,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "no-store",
        },
      });
    }

    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method Not Allowed\n", {
        status: 405,
        headers: { Allow: "GET, HEAD" },
      });
    }

    const kind = resolveScriptKind(url.pathname);
    if (!kind) {
      return new Response("Not Found\n", {
        status: 404,
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      });
    }

    const edgeCache = typeof caches !== "undefined" ? caches.default : null;
    const result = await serveInstallerScript(request, env, kind, {
      edgeCache,
      waitUntil: (promise) => ctx.waitUntil(promise),
    });

    recordInstallMetric(env.INSTALL_METRICS, result.metricLabels);

    return result.response;
  },

  async scheduled(
    _controller: ScheduledController,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<void> {
    const nowMs = Date.now();
    ctx.waitUntil(
      Promise.all([
        refreshScript(env, "sh", fetch, nowMs),
        refreshScript(env, "ps1", fetch, nowMs),
      ]),
    );
  },
};
