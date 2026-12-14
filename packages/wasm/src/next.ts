// Next.js config helper (`@microsandbox/wasm/next`) for
// Cross-Origin Isolation headers (`COOP`/`COEP`) and WASM/binary asset rules
// — strictly zero `node:*` imports and zero dependency on `next`.

export type NextCoepPolicy = "require-corp" | "credentialless" | false;
export type NextCoopPolicy = "same-origin" | "same-origin-allow-popups" | false;

export interface MicrosandboxNextOptions {
  /** Route pattern receiving COOP/COEP headers (default `"/(.*)"`). */
  source?: string;
  /** `Cross-Origin-Embedder-Policy` header value (default `"require-corp"`). */
  coep?: NextCoepPolicy;
  /** `Cross-Origin-Opener-Policy` header value (default `"same-origin"`). */
  coop?: NextCoopPolicy;
  /** Configure webpack `asyncWebAssembly` and `.erofs`/`agentd` asset rules (default `true`). */
  configureWebpack?: boolean;
}

export interface NextHeaderEntry {
  source: string;
  headers: Array<{ key: string; value: string }>;
}

export interface WebpackConfigLike {
  experiments?: Record<string, unknown>;
  module?: { rules?: Array<Record<string, unknown>> };
  [key: string]: unknown;
}

export interface NextConfigLike {
  headers?: () => Promise<NextHeaderEntry[]> | NextHeaderEntry[];
  webpack?: (config: WebpackConfigLike, context: unknown) => WebpackConfigLike;
  [key: string]: unknown;
}

/**
 * Return the Next.js `headers()` entry enabling Cross-Origin Isolation
 * (`SharedArrayBuffer` for multi-vCPU SMP and shared Web Worker transport).
 */
export function microsandboxHeaders(options: MicrosandboxNextOptions = {}): NextHeaderEntry[] {
  const source = options.source ?? "/(.*)";
  const coop = options.coop === undefined ? "same-origin" : options.coop;
  const coep = options.coep === undefined ? "require-corp" : options.coep;
  const headers: Array<{ key: string; value: string }> = [];

  if (coop) {
    headers.push({ key: "Cross-Origin-Opener-Policy", value: coop });
  }
  if (coep) {
    headers.push({ key: "Cross-Origin-Embedder-Policy", value: coep });
  }
  if (headers.length === 0) return [];
  return [{ source, headers }];
}

/**
 * Wrap a `next.config.mjs` / `next.config.ts` object to add COOP/COEP headers
 * and webpack WASM/binary asset rules for `@microsandbox/wasm`.
 *
 * @example
 * ```js
 * // next.config.mjs
 * import { withMicrosandbox } from "@microsandbox/wasm/next";
 *
 * export default withMicrosandbox({
 *   reactStrictMode: true,
 * });
 * ```
 */
export function withMicrosandbox<T extends NextConfigLike = NextConfigLike>(
  nextConfig: T = {} as T,
  options: MicrosandboxNextOptions = {},
): T {
  const extraHeaders = microsandboxHeaders(options);
  const existingHeaders = nextConfig.headers;
  const existingWebpack = nextConfig.webpack;
  const configureWebpack = options.configureWebpack ?? true;

  const wrapped: NextConfigLike = {
    ...nextConfig,
    async headers(): Promise<NextHeaderEntry[]> {
      const base = existingHeaders ? await existingHeaders() : [];
      return [...base, ...extraHeaders];
    },
  };

  if (configureWebpack) {
    wrapped.webpack = (config: WebpackConfigLike, context: unknown): WebpackConfigLike => {
      const next = existingWebpack ? existingWebpack(config, context) : config;
      next.experiments = {
        ...next.experiments,
        asyncWebAssembly: true,
        layers: true,
      };
      next.module = next.module ?? {};
      next.module.rules = [
        ...(next.module.rules ?? []),
        {
          test: /(\.erofs|agentd-aarch64)$/,
          type: "asset/resource",
        },
      ];
      return next;
    };
  }

  return wrapped as T;
}
