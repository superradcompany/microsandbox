/** Wire records for the framed live network operation. */
import type { Destination, NetworkPolicy } from "@microsandbox/types";
import { readArray, readBool, readRecord, readText, readUint, required, WireError } from "@microsandbox/protocol-client";

export type PublishedPort = { host_port: number; guest_port: number; host_bind: string; protocol: "tcp" | "udp" };
type Count = number | bigint;
type Credentials = { username: string; password: { kind: "env"; var: string } | { kind: "store"; reference: string } };

/** The executor accepts resolved policy and port replacements plus sparse live settings. */
export type LiveNetworkModification = {
  replace?: NetworkPolicy;
  ports_replace?: PublishedPort[];
  dns?: { nameservers?: string[]; rebind_protection?: boolean; query_timeout_ms?: Count };
  tls?: {
    enabled?: boolean; intercepted_ports?: number[]; bypass?: string[]; verify_upstream?: boolean;
    block_quic_on_intercept?: boolean; upstream_ca_cert?: string[];
    scoped_upstream_ca_cert?: { pattern: string; path: string }[];
    scoped_verify_upstream?: { pattern: string; verify: boolean }[];
    intercept_ca?: { cert_path?: string | null; key_path?: string | null };
    cache?: { capacity?: Count; validity_hours?: Count };
  };
  http?: {
    deny_response?: boolean; deny_response_format?: "text" | "json"; deny_message?: string | null;
    network_deny_message?: string | null; secret_deny_message?: string | null;
  };
  strict?: boolean; max_tcp_connections?: Count | null; max_inbound_tcp_connections?: Count | null;
  max_udp_connections?: Count | null; tcp_accept_queue_size?: Count | null;
  nat64_prefixes?: string[]; trust_host_cas?: boolean;
  outbound_proxy?: { protocol: "socks4"; address: string; user_id?: string } |
    { protocol: "http_connect" | "socks5"; address: string; credentials?: Credentials } | null;
  secret_violation_action?: "block" | "block-and-log" | "block-and-terminate";
};
export type NetworkModify = { modification: LiveNetworkModification; outbound_proxy_password?: string };
export type NetworkModifyResult = { policy?: NetworkPolicy; ports?: PublishedPort[]; settings: boolean };

function choice<const T extends string>(bytes: Uint8Array, ...choices: T[]): T {
  const value = readText(bytes);
  for (const candidate of choices) if (candidate === value) return candidate;
  throw new WireError("invalid_record");
}
function port(bytes: Uint8Array): number {
  const value = Number(readUint(bytes, 32));
  if (value > 65535) throw new WireError("invalid_record");
  return value;
}
function destination(bytes: Uint8Array): Destination {
  if (bytes.length === 0) throw new WireError("invalid_record");
  if ((bytes[0]! >> 5) === 3) return choice(bytes, "any");
  const fields = readRecord(bytes);
  if (fields.size !== 1) throw new WireError("invalid_record");
  const [key, value] = fields.entries().next().value!;
  switch (key) {
    case "cidr": return { cidr: readText(value) };
    case "domain": return { domain: readText(value) };
    case "domain_suffix": return { domain_suffix: readText(value) };
    case "group": return { group: choice(value, "public", "loopback", "private", "link_local", "metadata", "multicast", "host") };
    default: throw new WireError("invalid_record");
  }
}
function policy(bytes: Uint8Array): NetworkPolicy {
  const fields = readRecord(bytes);
  return {
    default_egress: choice(required(fields, "default_egress"), "allow", "deny"),
    default_ingress: choice(required(fields, "default_ingress"), "allow", "deny"),
    rules: readArray(required(fields, "rules")).map(bytes => {
      const rule = readRecord(bytes);
      return {
        direction: choice(required(rule, "direction"), "ingress", "egress", "any"),
        action: choice(required(rule, "action"), "allow", "deny"),
        destination: destination(required(rule, "destination")),
        protocols: readArray(required(rule, "protocols")).map(v => choice(v, "tcp", "udp", "icmpv4", "icmpv6")),
        ports: readArray(required(rule, "ports")).map(v => {
          const range = readRecord(v);
          return { start: port(required(range, "start")), end: port(required(range, "end")) };
        }),
      };
    }),
  };
}

export function decodeNetworkModifyResult(bytes: Uint8Array): NetworkModifyResult {
  const fields = readRecord(bytes);
  const result: NetworkModifyResult = { settings: fields.has("settings") && readBool(required(fields, "settings")) };
  if (fields.has("policy")) result.policy = policy(required(fields, "policy"));
  if (fields.has("ports")) result.ports = readArray(required(fields, "ports")).map(bytes => {
    const record = readRecord(bytes);
    return {
      host_port: port(required(record, "host_port")), guest_port: port(required(record, "guest_port")),
      host_bind: readText(required(record, "host_bind")), protocol: choice(required(record, "protocol"), "tcp", "udp"),
    };
  });
  return result;
}
