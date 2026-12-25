import type { NetworkPolicy } from "./policy/types.js";
import type { ViolationAction } from "./violation-action.js";

/** Inclusive port range in TCP/UDP terms. */
export interface PublishedPort {
  readonly hostPort: number;
  readonly guestPort: number;
  readonly protocol: "tcp" | "udp";
  readonly hostBind: string;
}

/** DNS interception configuration. */
export interface DnsConfig {
  readonly nameservers: readonly string[];
  readonly rebindProtection: boolean | null;
  readonly queryTimeoutMs: number | null;
}

/** Host-scoped upstream CA certificate path. */
export interface ScopedUpstreamCaCert {
  readonly pattern: string;
  readonly path: string;
}

/** Host-scoped upstream certificate verification override. */
export interface ScopedVerifyUpstream {
  readonly pattern: string;
  readonly verify: boolean;
}

/** TLS interception configuration. */
export interface TlsConfig {
  readonly enabled: boolean;
  readonly bypass: readonly string[];
  readonly verifyUpstream: boolean | null;
  readonly interceptedPorts: readonly number[];
  readonly blockQuicOnIntercept: boolean;
  readonly upstreamCaCert: readonly string[];
  readonly scopedUpstreamCaCert: readonly ScopedUpstreamCaCert[];
  readonly scopedVerifyUpstream: readonly ScopedVerifyUpstream[];
  readonly interceptCa: { readonly certPath: string | null; readonly keyPath: string | null };
  readonly cache: { readonly capacity: number; readonly validityHours: number };
}

/** One token bucket of a rate limiter: starts full, refills continuously. */
export interface TokenBucketConfig {
  readonly size: number;
  readonly refillTimeMs: number;
  readonly oneTimeBurst: number;
}

/** Rate limiter for one direction. A missing bucket means unlimited. */
export interface RateLimiterConfig {
  readonly bandwidth?: TokenBucketConfig;
  readonly ops?: TokenBucketConfig;
}

/** Local network rate limits grouped by traffic direction. */
export interface NetworkRateLimiterConfig {
  readonly egress?: RateLimiterConfig;
  readonly ingress?: RateLimiterConfig;
}

/** Where in the HTTP request the secret value can be substituted. */
export interface SecretSubstitution {
  readonly headers?: boolean;
  /**
   * When set and non-empty, restrict header substitution to these field
   * names (for example `["authorization"]`). A placeholder in any other
   * header is treated as a disabled location.
   */
  readonly headerFields?: readonly string[];
  readonly query?: boolean;
  readonly body?: boolean;
}

/** Host-side source for secret material. */
export type SecretSource =
  | { readonly kind: "env"; readonly var: string }
  | { readonly kind: "store"; readonly reference: string };

/** Constructors for host-side secret sources. */
export const SecretSource = {
  /** Resolve the secret from this host environment variable at sandbox start. */
  env(variable: string): Extract<SecretSource, { kind: "env" }> {
    return { kind: "env", var: variable };
  },

  /** Resolve the secret from this host secret-store reference. */
  store(reference: string): Extract<SecretSource, { kind: "store" }> {
    return { kind: "store", reference };
  },
} as const;

/** A single secret entry — built via `SecretBuilder`. */
export interface SecretEntry {
  readonly envVar: string;
  readonly value: string;
  readonly source?: SecretSource;
  readonly placeholder: string;
  readonly allowedHosts: readonly ("any" | { readonly exact: string } | { readonly wildcard: string })[];
  readonly passthroughHosts: SecretEntry["allowedHosts"];
  readonly violationAction?: ViolationAction;
  readonly requireTlsIdentity: boolean;
  readonly substitution: SecretSubstitution;
}

/** Proxy used for outbound sandbox connections. */
export type OutboundProxy =
  | {
      readonly protocol: "http_connect";
      readonly address: string;
      readonly credentials?: {
        readonly username: string;
        readonly password: SecretSource;
      };
    }
  | {
      readonly protocol: "socks4";
      readonly address: string;
      readonly userId?: string;
    }
  | {
      readonly protocol: "socks5";
      readonly address: string;
      readonly credentials?: {
        readonly username: string;
        readonly password: SecretSource;
      };
    };

/** Built network configuration produced by `NetworkBuilder.build()`. */
export interface NetworkConfig {
  readonly enabled: boolean;
  readonly ports: readonly PublishedPort[];
  readonly policy: NetworkPolicy | null;
  readonly dns: DnsConfig | null;
  readonly tls: TlsConfig | null;
  readonly secrets: {
    readonly secrets: readonly SecretEntry[];
    readonly violationAction: ViolationAction;
  };
  /** @deprecated Use maxTcpConnections instead. */
  readonly maxConnections: number | null;
  readonly maxTcpConnections: number | null;
  readonly maxUdpConnections?: number | null;
  /** Accept-queue depth for published TCP port listeners. Absent means the default, 1024. */
  readonly tcpAcceptQueueSize?: number | null;
  /** Set the active inbound TCP cap; zero is unlimited. Omitted uses the runtime default. */
  readonly maxInboundTcpConnections?: number | null;
  readonly strict: boolean;
  readonly rateLimiter: NetworkRateLimiterConfig | null;
  readonly interface?: {
    readonly ipv4Pool?: string | null;
    readonly ipv6Pool?: string | null;
    readonly ipv4Address?: string | null;
    readonly ipv6Address?: string | null;
    readonly mac?: readonly number[] | null;
    readonly mtu?: number | null;
  };
  readonly nat64Prefixes: readonly string[];
  readonly trustHostCas: boolean;
  /** Canonical proxy configuration for outbound connections. */
  readonly outboundProxy: OutboundProxy | null;
  /**
   * Local HTTP denial responses use JSON by default. In JSON mode, networkDenyMessage and secretDenyMessage
   * override their respective JSON messages without interpolation.
   */
  readonly http: { readonly denyResponse: boolean; readonly denyResponseFormat: "text" | "json"; readonly denyMessage?: string | null; readonly networkDenyMessage?: string | null; readonly secretDenyMessage?: string | null };
}
