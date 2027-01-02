import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

import { modificationPlanFromJson, modifyOptionsToNapi } from "../../dist/modify.js";

const FIXTURE_PATH = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../../../packages/protocol-fixtures/network-modify-v1.json",
);

const fixture = JSON.parse(readFileSync(FIXTURE_PATH, "utf8")) as {
  schema_version: number;
  cases: Record<string, { network: Record<string, unknown> }>;
  value_free_plan: Record<string, unknown>;
};

describe("shared network-modify-v1 fixture", () => {
  it("parses the canonical value-free modification plan", () => {
    expect(fixture.schema_version).toBe(1);
    const plan = modificationPlanFromJson(JSON.stringify(fixture.value_free_plan));
    expect(plan.sandbox).toBe("demo");
    expect(plan.applied).toBe(true);
    expect(plan.policy).toBe("no_restart");
    expect(plan.changes).toHaveLength(3);
    expect(plan.changes[0]).toMatchObject({
      kind: "config",
      field: "network.strict",
      change: "updated",
      disposition: "live",
    });
    expect(plan.changes[1]).toMatchObject({
      kind: "config",
      field: "network.tcp_accept_queue_size",
      disposition: "requires restart",
    });
    expect(plan.changes[2]).toMatchObject({
      kind: "secret",
      name: "API_KEY",
      change: "rotated",
      disposition: "live",
    });
  });

  it("matches explicit clears, omission, empty replacements, TLS settings, and limits", () => {
    const omitted = modifyOptionsToNapi({ network: {} })?.network;
    expect(omitted?.clearMaxTcpConnections).toBeUndefined();
    expect(omitted?.clearOutboundProxy).toBeUndefined();
    expect(omitted?.portsReplace).toBeUndefined();
    expect(omitted?.rulesReplace).toBeUndefined();
    expect(Object.keys(fixture.cases.omitted_fields.network)).toEqual([]);

    const clears = modifyOptionsToNapi({
      network: {
        maxTcpConnections: null,
        maxInboundTcpConnections: null,
        maxUdpConnections: null,
        tcpAcceptQueueSize: null,
        outboundProxy: null,
        http: { denyMessage: null },
        tls: { interceptCa: { certPath: null, keyPath: null } },
      },
    })?.network;
    expect(fixture.cases.explicit_clears.network.max_tcp_connections).toBeNull();
    expect(clears?.clearMaxTcpConnections).toBe(true);
    expect(clears?.clearMaxInboundTcpConnections).toBe(true);
    expect(clears?.clearMaxUdpConnections).toBe(true);
    expect(clears?.clearTcpAcceptQueueSize).toBe(true);
    expect(clears?.clearOutboundProxy).toBe(true);
    expect(clears?.http?.clearDenyMessage).toBe(true);
    expect(clears?.tls?.interceptCa?.clearCertPath).toBe(true);
    expect(clears?.tls?.interceptCa?.clearKeyPath).toBe(true);

    const expectedEmptyReplacements = fixture.cases.empty_replacements.network as {
      replace: {
        rules: [];
        default_egress: "deny";
        default_ingress: "deny";
      };
      ports_replace: [];
    };
    const emptyReplacements = modifyOptionsToNapi({
      network: {
        replace: {
          rules: [],
          defaultEgress: expectedEmptyReplacements.replace.default_egress,
          defaultIngress: expectedEmptyReplacements.replace.default_ingress,
        },
        portsReplace: [],
      },
    })?.network;
    expect(emptyReplacements?.portsReplace).toEqual(expectedEmptyReplacements.ports_replace);
    expect(emptyReplacements?.replace).toEqual({
      rules: expectedEmptyReplacements.replace.rules,
      defaultEgress: expectedEmptyReplacements.replace.default_egress,
      defaultIngress: expectedEmptyReplacements.replace.default_ingress,
    });

    const emptyRules = modifyOptionsToNapi({
      network: { rulesReplace: [] },
    })?.network;
    expect(emptyRules?.rulesReplace).toEqual(fixture.cases.empty_rules_replace.network.rules_replace);

    const expectedTls = fixture.cases.tls_settings.network as {
      tls: {
        enabled: boolean;
        intercepted_ports: number[];
        bypass: string[];
        verify_upstream: boolean;
        block_quic_on_intercept: boolean;
        upstream_ca_cert: string[];
        scoped_upstream_ca_cert: { pattern: string; path: string }[];
        scoped_verify_upstream: { pattern: string; verify: boolean }[];
        intercept_ca: { cert_path: string; key_path: string };
        cache: { capacity: number; validity_hours: number };
      };
      trust_host_cas: boolean;
    };
    const tls = modifyOptionsToNapi({
      network: {
        tls: {
          enabled: expectedTls.tls.enabled,
          interceptedPorts: expectedTls.tls.intercepted_ports,
          bypass: expectedTls.tls.bypass,
          verifyUpstream: expectedTls.tls.verify_upstream,
          blockQuicOnIntercept: expectedTls.tls.block_quic_on_intercept,
          upstreamCaCert: expectedTls.tls.upstream_ca_cert,
          scopedUpstreamCaCert: expectedTls.tls.scoped_upstream_ca_cert,
          scopedVerifyUpstream: expectedTls.tls.scoped_verify_upstream,
          interceptCa: {
            certPath: expectedTls.tls.intercept_ca.cert_path,
            keyPath: expectedTls.tls.intercept_ca.key_path,
          },
          cache: {
            capacity: expectedTls.tls.cache.capacity,
            validityHours: expectedTls.tls.cache.validity_hours,
          },
        },
        trustHostCAs: expectedTls.trust_host_cas,
      },
    })?.network;
    expect(tls?.trustHostCAs).toBe(expectedTls.trust_host_cas);
    expect(tls?.tls).toEqual({
      enabled: expectedTls.tls.enabled,
      interceptedPorts: expectedTls.tls.intercepted_ports,
      bypass: expectedTls.tls.bypass,
      verifyUpstream: expectedTls.tls.verify_upstream,
      blockQuicOnIntercept: expectedTls.tls.block_quic_on_intercept,
      upstreamCaCert: expectedTls.tls.upstream_ca_cert,
      scopedUpstreamCaCert: expectedTls.tls.scoped_upstream_ca_cert,
      scopedVerifyUpstream: expectedTls.tls.scoped_verify_upstream,
      interceptCa: {
        certPath: expectedTls.tls.intercept_ca.cert_path,
        keyPath: expectedTls.tls.intercept_ca.key_path,
      },
      cache: {
        capacity: expectedTls.tls.cache.capacity,
        validityHours: expectedTls.tls.cache.validity_hours,
      },
    });

    const expectedLimits = fixture.cases.connection_limits_and_security.network as {
      dns: { nameservers: string[]; rebind_protection: boolean; query_timeout_ms: number };
      http: { deny_response: boolean; deny_response_format: "json"; deny_message: string };
      strict: boolean;
      max_tcp_connections: number;
      max_inbound_tcp_connections: number;
      max_udp_connections: number;
      tcp_accept_queue_size: number;
      nat64_prefixes: string[];
      secret_violation_action: "block-and-log";
    };
    const limits = modifyOptionsToNapi({
      network: {
        dns: {
          nameservers: expectedLimits.dns.nameservers,
          rebindProtection: expectedLimits.dns.rebind_protection,
          queryTimeoutMs: expectedLimits.dns.query_timeout_ms,
        },
        http: {
          denyResponse: expectedLimits.http.deny_response,
          denyResponseFormat: expectedLimits.http.deny_response_format,
          denyMessage: expectedLimits.http.deny_message,
        },
        strict: expectedLimits.strict,
        maxTcpConnections: expectedLimits.max_tcp_connections,
        maxInboundTcpConnections: expectedLimits.max_inbound_tcp_connections,
        maxUdpConnections: expectedLimits.max_udp_connections,
        tcpAcceptQueueSize: expectedLimits.tcp_accept_queue_size,
        nat64Prefixes: expectedLimits.nat64_prefixes,
        secretViolationAction: expectedLimits.secret_violation_action,
      },
    })?.network;
    expect(limits?.dns).toEqual({
      nameservers: expectedLimits.dns.nameservers,
      rebindProtection: expectedLimits.dns.rebind_protection,
      queryTimeoutMs: expectedLimits.dns.query_timeout_ms,
    });
    expect(limits?.http).toEqual({
      denyResponse: expectedLimits.http.deny_response,
      denyResponseFormat: expectedLimits.http.deny_response_format,
      denyMessage: expectedLimits.http.deny_message,
    });
    expect(limits?.strict).toBe(expectedLimits.strict);
    expect(limits?.maxTcpConnections).toBe(expectedLimits.max_tcp_connections);
    expect(limits?.maxInboundTcpConnections).toBe(expectedLimits.max_inbound_tcp_connections);
    expect(limits?.maxUdpConnections).toBe(expectedLimits.max_udp_connections);
    expect(limits?.tcpAcceptQueueSize).toBe(expectedLimits.tcp_accept_queue_size);
    expect(limits?.nat64Prefixes).toEqual(expectedLimits.nat64_prefixes);
    expect(limits?.secretViolationAction).toBe(expectedLimits.secret_violation_action);
  });
});
