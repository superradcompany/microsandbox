import { napi, type NapiNetworkModifyOptions } from "../napi.js";
import type {
  TokenBucketConfig,
  ScopedUpstreamCaCert,
  ScopedVerifyUpstream,
} from "../../network-config.js";
import type {
  NetworkModification,
  NetworkInterfaceModification,
  DnsModification,
  InterceptCaModification,
  CertCacheModification,
  TlsModification,
  HttpModification,
  RateLimitModification,
  NetworkRateLimitModification,
} from "../../modify.js";

export interface NetworkInterfaceModificationNative {
  mac?: readonly number[];
  clearMac?: boolean;
  mtu?: number;
  clearMtu?: boolean;
  ipv4Address?: string;
  clearIpv4Address?: boolean;
  ipv4Pool?: string;
  clearIpv4Pool?: boolean;
  ipv6Address?: string;
  clearIpv6Address?: boolean;
  ipv6Pool?: string;
  clearIpv6Pool?: boolean;
}

export interface DnsModificationNative {
  rebindProtection?: boolean;
  nameservers?: readonly string[];
  queryTimeoutMs?: number;
}

export interface InterceptCaModificationNative {
  certPath?: string;
  clearCertPath?: boolean;
  keyPath?: string;
  clearKeyPath?: boolean;
}

export interface CertCacheModificationNative {
  capacity?: number;
  validityHours?: number;
}

export interface TlsModificationNative {
  enabled?: boolean;
  interceptedPorts?: readonly number[];
  bypass?: readonly string[];
  verifyUpstream?: boolean;
  blockQuicOnIntercept?: boolean;
  upstreamCaCert?: readonly string[];
  scopedUpstreamCaCert?: readonly ScopedUpstreamCaCert[];
  scopedVerifyUpstream?: readonly ScopedVerifyUpstream[];
  interceptCa?: InterceptCaModificationNative;
  cache?: CertCacheModificationNative;
}

export interface HttpModificationNative {
  denyResponse?: boolean;
  denyMessage?: string;
  clearDenyMessage?: boolean;
  denyResponseFormat?: "json" | "text";
  networkDenyMessage?: string;
  clearNetworkDenyMessage?: boolean;
  secretDenyMessage?: string;
  clearSecretDenyMessage?: boolean;
}

export interface RateLimitModificationNative {
  bandwidth?: TokenBucketConfig;
  clearBandwidth?: boolean;
  ops?: TokenBucketConfig;
  clearOps?: boolean;
}

export interface NetworkRateLimitModificationNative {
  egress?: RateLimitModificationNative;
  clearEgress?: boolean;
  ingress?: RateLimitModificationNative;
  clearIngress?: boolean;
}

function interfaceToNative(
  value: NetworkInterfaceModification | undefined,
): NetworkInterfaceModificationNative | undefined {
  if (value === undefined) return undefined;
  return checkedFields("interface", value, {
    clearMac: cleared(value.mac),
    mac: value.mac ?? undefined,
    clearMtu: cleared(value.mtu),
    mtu: value.mtu ?? undefined,
    clearIpv4Address: cleared(value.ipv4Address),
    ipv4Address: value.ipv4Address ?? undefined,
    clearIpv4Pool: cleared(value.ipv4Pool),
    ipv4Pool: value.ipv4Pool ?? undefined,
    clearIpv6Address: cleared(value.ipv6Address),
    ipv6Address: value.ipv6Address ?? undefined,
    clearIpv6Pool: cleared(value.ipv6Pool),
    ipv6Pool: value.ipv6Pool ?? undefined,
  });
}

function dnsToNative(
  value: DnsModification | undefined,
): DnsModificationNative | undefined {
  if (value === undefined) return undefined;
  return checkedFields("dns", value, {
    rebindProtection: value.rebindProtection,
    nameservers: value.nameservers,
    queryTimeoutMs: value.queryTimeoutMs,
  });
}

function interceptCaToNative(
  value: InterceptCaModification | undefined,
): InterceptCaModificationNative | undefined {
  if (value === undefined) return undefined;
  return checkedFields("interceptCa", value, {
    clearCertPath: cleared(value.certPath),
    certPath: value.certPath ?? undefined,
    clearKeyPath: cleared(value.keyPath),
    keyPath: value.keyPath ?? undefined,
  });
}

function certCacheToNative(
  value: CertCacheModification | undefined,
): CertCacheModificationNative | undefined {
  if (value === undefined) return undefined;
  return checkedFields("certCache", value, {
    capacity: value.capacity,
    validityHours: value.validityHours,
  });
}

function tlsToNative(
  value: TlsModification | undefined,
): TlsModificationNative | undefined {
  if (value === undefined) return undefined;
  return checkedFields("tls", value, {
    enabled: value.enabled,
    interceptedPorts: value.interceptedPorts,
    bypass: value.bypass,
    verifyUpstream: value.verifyUpstream,
    blockQuicOnIntercept: value.blockQuicOnIntercept,
    upstreamCaCert: value.upstreamCaCert,
    scopedUpstreamCaCert: value.scopedUpstreamCaCert,
    scopedVerifyUpstream: value.scopedVerifyUpstream,
    interceptCa: interceptCaToNative(value.interceptCa),
    cache: certCacheToNative(value.cache),
  });
}

function httpToNative(
  value: HttpModification | undefined,
): HttpModificationNative | undefined {
  if (value === undefined) return undefined;
  return checkedFields("http", value, {
    denyResponse: value.denyResponse,
    clearDenyMessage: cleared(value.denyMessage),
    denyMessage: value.denyMessage ?? undefined,
    denyResponseFormat: value.denyResponseFormat,
    clearNetworkDenyMessage: cleared(value.networkDenyMessage),
    networkDenyMessage: value.networkDenyMessage ?? undefined,
    clearSecretDenyMessage: cleared(value.secretDenyMessage),
    secretDenyMessage: value.secretDenyMessage ?? undefined,
  });
}

function rateLimitToNative(
  value: RateLimitModification | undefined,
): RateLimitModificationNative | undefined {
  if (value === undefined) return undefined;
  return checkedFields("rateLimit", value, {
    clearBandwidth: cleared(value.bandwidth),
    bandwidth: value.bandwidth ?? undefined,
    clearOps: cleared(value.ops),
    ops: value.ops ?? undefined,
  });
}

function rateLimiterToNative(
  value: NetworkRateLimitModification | undefined,
): NetworkRateLimitModificationNative | undefined {
  if (value === undefined) return undefined;
  return checkedFields("rateLimiter", value, {
    clearEgress: cleared(value.egress),
    egress: rateLimitToNative(value.egress ?? undefined),
    clearIngress: cleared(value.ingress),
    ingress: rateLimitToNative(value.ingress ?? undefined),
  });
}

export function networkSettingsToNative(
  value: NetworkModification,
): NapiNetworkModifyOptions {
  const lists = [value.rulesReplace, value.rulesAdd, value.rulesPrepend, value.rulesRemove];
  if (value.replace && !(value.replace instanceof napi.NetworkPolicyBuilder)) {
    checkKeys("network policy", value.replace, ["defaultEgress", "defaultIngress", "rules"]);
    if (value.replace.rules) lists.push(value.replace.rules);
  }
  for (const list of lists) {
    for (const rule of list ?? []) {
      checkKeys("network rule", rule, ["direction", "action", "protocols", "destination", "ports"]);
      if (rule.destination) {
        const kind = rule.destination.kind;
        checkKeys("rule destination", rule.destination, ["kind", kind === "domainSuffix" ? "suffix" : kind]);
      }
      for (const range of rule.ports ?? []) checkKeys("port range", range, ["start", "end"]);
    }
  }
  checkPorts(value.portsReplace);
  checkPorts(value.portsRemove);
  checkPorts(value.portsAdd);
  for (const cert of value.tls?.scopedUpstreamCaCert ?? []) checkKeys("scopedUpstreamCaCert", cert, ["pattern", "path"]);
  for (const verify of value.tls?.scopedVerifyUpstream ?? []) checkKeys("scopedVerifyUpstream", verify, ["pattern", "verify"]);
  for (const direction of [value.rateLimiter?.egress, value.rateLimiter?.ingress]) {
    for (const bucket of [direction?.bandwidth, direction?.ops]) {
      if (bucket) checkKeys("token bucket", bucket, ["size", "oneTimeBurst", "refillTimeMs"]);
    }
  }
  const proxy = value.outboundProxy;
  if (proxy) {
    checkKeys("outboundProxy", proxy, ["protocol", "address", proxy.protocol === "socks4" ? "userId" : "credentials"]);
    if (proxy.protocol !== "socks4" && proxy.credentials) {
      checkKeys("proxy credentials", proxy.credentials, ["username", "password"]);
      checkKeys("proxy password source", proxy.credentials.password, ["kind", "var"]);
    }
  }
  return checkedFields("network", value, {
    enabled: value.enabled,
    interface: interfaceToNative(value.interface),
    portsReplace: value.portsReplace,
    portsAdd: value.portsAdd,
    portsRemove: value.portsRemove,
    dns: dnsToNative(value.dns),
    tls: tlsToNative(value.tls),
    strict: value.strict,
    clearMaxTcpConnections: cleared(value.maxTcpConnections),
    maxTcpConnections: value.maxTcpConnections ?? undefined,
    clearMaxInboundTcpConnections: cleared(value.maxInboundTcpConnections),
    maxInboundTcpConnections: value.maxInboundTcpConnections ?? undefined,
    clearMaxUdpConnections: cleared(value.maxUdpConnections),
    maxUdpConnections: value.maxUdpConnections ?? undefined,
    clearTcpAcceptQueueSize: cleared(value.tcpAcceptQueueSize),
    tcpAcceptQueueSize: value.tcpAcceptQueueSize ?? undefined,
    clearRateLimiter: cleared(value.rateLimiter),
    rateLimiter: rateLimiterToNative(value.rateLimiter ?? undefined),
    nat64Prefixes: value.nat64Prefixes,
    trustHostCAs: value.trustHostCAs,
    http: httpToNative(value.http),
    clearOutboundProxy: cleared(value.outboundProxy),
    outboundProxy: value.outboundProxy ?? undefined,
    secretViolationAction: value.secretViolationAction,
  }, ["replace", "rulesReplace", "rulesAdd", "rulesPrepend", "rulesRemove", "defaultIngress", "defaultEgress"]);
}

/** Map an explicit null to the native clear flag; omission stays omitted. */
function cleared(value: unknown): true | undefined {
  return value === null ? true : undefined;
}

/** Reject properties the binding would otherwise discard during conversion. */
function checkedFields<T extends object>(
  section: string, input: object, converted: T, additional: readonly string[] = [],
): T {
  checkKeys(section, input, [...Object.keys(converted).filter(key => !key.startsWith("clear")), ...additional]);
  return converted;
}

export function checkPorts(ports?: readonly object[], removed?: readonly object[]): void {
  for (const port of ports ?? []) checkKeys("published port", port, ["hostPort", "guestPort", "hostBind", "protocol"]);
  for (const port of removed ?? []) checkKeys("port removal", port, ["hostPort", "hostBind", "protocol"]);
}

export function checkKeys(section: string, input: object, allowed: readonly string[]): void {
  for (const [key, value] of Object.entries(input)) {
    if (value !== undefined && !allowed.includes(key)) throw new TypeError(`Unknown ${section} option: ${key}`);
  }
}
