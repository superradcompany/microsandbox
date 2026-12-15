// Universal browser + Node bridge into `sdk/wasm` (`microsandbox-wasm`),
// compiling the real `sdk/rust` builders, defaults, `NetworkPolicy` validator,
// and `BridgeContext` to WebAssembly — strictly zero `node:*` imports.

import type { BuiltNetworkPolicy, NetworkConfig, SandboxConfig } from "./builders.js";
import {
  InvalidConfigError,
  MicrosandboxError,
  NetworkBuilderError,
  SandboxAlreadyExistsError,
  SandboxNotFoundError,
  SandboxNotRunningError,
  UnsupportedError,
  VolumeAlreadyExistsError,
  VolumeNotFoundError,
} from "./errors.js";
import { readLocalFileIfRegistered } from "./images.js";

/** Bundled `microsandbox-wasm` `.wasm` module URL next to this package. */
export const bundledWasmCoreUrl = new URL("../wasm/microsandbox_wasm_bg.wasm", import.meta.url);

/** Bundled `wasm-bindgen` JS glue URL next to this package. */
export const bundledWasmCoreJsUrl = new URL("../wasm/microsandbox_wasm.js", import.meta.url);

/** Raw RPC callback invoked by `sdk/rust`'s [`BridgeContext`] for lifecycle operations. */
export type RustBridgeRpcCallback = (
  method: string,
  paramsJson: string,
) => Promise<string> | string;

/** Typed handle over `sdk/wasm`'s `WasmBridgeClient`. */
export interface RustBridgeClient {
  createSandbox(spec: SandboxConfig | Record<string, unknown>): Promise<Record<string, unknown>>;
  getSandbox(name: string): Promise<Record<string, unknown>>;
  listSandboxes(): Promise<{ items: Array<{ name: string }>; nextCursor?: string | null }>;
  startSandbox(name: string): Promise<Record<string, unknown>>;
  stopSandbox(name: string): Promise<void>;
  killSandbox(name: string): Promise<void>;
  removeSandbox(name: string): Promise<void>;
  sandboxMetrics(name: string): Promise<Record<string, unknown>>;
  sandboxLogs(
    name: string,
    opts?: { tail?: number; sinceMs?: number },
  ): Promise<Array<{ timestampMs: number; line: string }>>;
  createVolume(spec: Record<string, unknown>): Promise<Record<string, unknown>>;
  getVolume(name: string): Promise<Record<string, unknown>>;
  listVolumes(): Promise<{ items: Array<{ name: string }> }>;
  removeVolume(name: string): Promise<void>;
  free(): void;
}

/** Outbound proxy dial target returned by `WasmNetworkSession`. */
export interface WasmOutboundProxyTarget {
  kind: "httpConnect" | "socks4" | "socks5";
  host: string;
  port: number;
}

/** Result of evaluating an outbound TCP/UDP connect against Rust `NetworkPolicy`. */
export interface WasmConnectEvaluation {
  decision: "allow" | "deny" | "defer_until_hostname";
  httpDenyEnabled: boolean;
}

/** Result of inspecting TLS ClientHello SNI against Rust `NetworkPolicy`. */
export interface WasmSniEvaluation {
  decision: "allow" | "deny" | "need_more";
  sni: string | null;
}

/** Result of advancing a sans-I/O Rust proxy handshake (TCP CONNECT or SOCKS5 UDP ASSOCIATE). */
export interface WasmProxyHandshakeStep {
  status: "need_more" | "send" | "connected";
  bytes?: Uint8Array;
  boundHost?: string;
  boundPort?: number;
}

/** Result of scanning/substituting one guest-to-upstream chunk through Rust `SecretsHandler`. */
export interface WasmSecretStreamStep {
  action: "forward" | "block" | "block_and_log" | "block_and_terminate";
  data?: Uint8Array;
  denyResponse?: Uint8Array;
}

/** Result of feeding encrypted TLS bytes into one side of [`WasmTlsMitmStreamHandle`]. */
export interface WasmTlsMitmStep {
  toGuest: Uint8Array;
  toUpstream: Uint8Array;
  action: "allow" | "block" | "block_and_log" | "block_and_terminate";
  peerClosed: boolean;
}

/** Pinned DNS resolver configuration extracted from Rust `NetworkConfig`. */
export interface WasmDnsConfig {
  nameservers: Array<{ host: string; port: number }>;
  queryTimeoutMs: number;
}

/** Filtered IP answers parsed from an RFC 1035 DNS wire response. */
export interface WasmDnsWireResult {
  rcode: number;
  ips: string[];
}

/** Decoded RFC 1928 SOCKS5 UDP datagram. */
export interface WasmDecodedSocks5UdpDatagram {
  host: string;
  port: number;
  payload: Uint8Array;
}

/** Typed handle over `sdk/wasm`'s `WasmProxyHandshake`. */
export interface WasmProxyHandshakeHandle {
  takeInitialBytes(): Uint8Array;
  feed(bytes: Uint8Array): WasmProxyHandshakeStep;
  free(): void;
}

/** Typed handle over `sdk/wasm`'s `WasmTlsMitmStream`. */
export interface WasmTlsMitmStreamHandle {
  takeInitialUpstreamBytes(): Uint8Array;
  feedGuestTls(bytes: Uint8Array): WasmTlsMitmStep;
  feedUpstreamTls(bytes: Uint8Array): WasmTlsMitmStep;
  closeGuest(): Uint8Array;
  closeUpstream(): Uint8Array;
  free(): void;
}

/** Typed handle over `sdk/wasm`'s `WasmSecretStream`. */
export interface WasmSecretStreamHandle {
  processGuestBytes(bytes: Uint8Array): WasmSecretStreamStep;
  observeUpstream(bytes: Uint8Array): void;
  free(): void;
}

/** Typed handle over `sdk/wasm`'s `WasmNetworkSession` (`crates/network` `core` feature). */
export interface WasmNetworkSessionHandle {
  guestSecretEnv(): Array<{ key: string; value: string }>;
  outboundProxy(): WasmOutboundProxyTarget | null;
  hasSecrets(): boolean;
  hasPlainHttpSecrets(): boolean;
  httpDenyResponseEnabled(): boolean;
  caCertPem(): string | null;
  isInterceptedTlsPort(port: number): boolean;
  shouldInterceptTls(sni: string | null, port: number): boolean;
  openTlsMitmStream(sni: string, ip: string, port: number): WasmTlsMitmStreamHandle;
  rotateSecret(name: string, value: string): void;
  removeSecret(name: string): void;
  setSecretAllowedHosts(name: string, hosts: readonly string[]): void;
  acquireTcpSlot(): boolean;
  releaseTcpSlot(): void;
  acquireUdpSlot(): boolean;
  releaseUdpSlot(): void;
  checkRateLimit(direction: "egress" | "ingress", bytes: number, ops: number, nowMs: number): boolean;
  dnsConfig(): WasmDnsConfig;
  buildDnsQuery(id: number, name: string, qtype: number): Uint8Array;
  parseAndFilterDnsResponse(name: string, expectedId: number, wireBytes: Uint8Array): WasmDnsWireResult;
  openSocks5UdpHandshake(): WasmProxyHandshakeHandle;
  encodeSocks5UdpDatagram(host: string, port: number, payload: Uint8Array): Uint8Array;
  decodeSocks5UdpDatagram(datagram: Uint8Array): WasmDecodedSocks5UdpDatagram;
  checkDnsName(name: string): boolean;
  filterAndCacheDnsIps(name: string, ips: readonly string[]): string[];
  cacheSyntheticDnsBinding(name: string, ip: string): void;
  evaluateConnect(host: string, port: number, protocol: "tcp" | "udp"): WasmConnectEvaluation;
  evaluateSni(host: string, port: number, firstFlight: Uint8Array): WasmSniEvaluation;
  buildHttpDenyResponse(firstFlight: Uint8Array, host: string): Uint8Array | null;
  openProxyHandshake(targetHost: string, targetPort: number): WasmProxyHandshakeHandle;
  openSecretStream(host: string, ip: string, port: number): WasmSecretStreamHandle;
  free(): void;
}

interface RawWasmProxyHandshake {
  takeInitialBytes(): Uint8Array;
  feed(bytes: Uint8Array): string;
  free(): void;
}

interface RawWasmTlsMitmStream {
  takeInitialUpstreamBytes(): Uint8Array;
  feedGuestTls(bytes: Uint8Array): string;
  feedUpstreamTls(bytes: Uint8Array): string;
  closeGuest(): Uint8Array;
  closeUpstream(): Uint8Array;
  free(): void;
}

interface RawWasmSecretStream {
  processGuestBytes(data: Uint8Array): string;
  observeUpstream(data: Uint8Array): void;
  free(): void;
}

interface RawWasmNetworkSession {
  guestSecretEnvJson(): string;
  outboundProxyJson(): string | undefined;
  hasSecrets(): boolean;
  hasPlainHttpSecrets(): boolean;
  httpDenyResponseEnabled(): boolean;
  caCertPem(): string | undefined;
  isInterceptedTlsPort(port: number): boolean;
  shouldInterceptTls(sni: string | undefined | null, port: number): boolean;
  openTlsMitmStream(sni: string, ip: string, port: number): RawWasmTlsMitmStream;
  rotateSecret(name: string, value: string): void;
  removeSecret(name: string): void;
  setSecretAllowedHosts(name: string, hostsJson: string): void;
  acquireTcpSlot(): boolean;
  releaseTcpSlot(): void;
  acquireUdpSlot(): boolean;
  releaseUdpSlot(): void;
  checkRateLimit(direction: string, bytes: number, ops: number, nowMs: number): boolean;
  dnsConfigJson(): string;
  buildDnsQuery(id: number, name: string, qtype: number): Uint8Array;
  parseAndFilterDnsResponse(name: string, expectedId: number, wireBytes: Uint8Array): string;
  openSocks5UdpHandshake(): RawWasmProxyHandshake;
  encodeSocks5UdpDatagram(host: string, port: number, payload: Uint8Array): Uint8Array;
  decodeSocks5UdpDatagram(datagram: Uint8Array): string;
  checkDnsName(name: string): boolean;
  filterAndCacheDnsIps(name: string, ipsJson: string): string;
  cacheSyntheticDnsBinding(name: string, ip: string): void;
  evaluateConnect(host: string, port: number, protocol: string): string;
  evaluateSni(host: string, port: number, firstFlight: Uint8Array): string;
  buildHttpDenyResponse(firstFlight: Uint8Array, host: string): Uint8Array | undefined;
  openProxyHandshake(targetHost: string, targetPort: number): RawWasmProxyHandshake;
  openSecretStream(host: string, ip: string, port: number): RawWasmSecretStream;
  free(): void;
}

interface RawWasmBridgeClient {
  createSandbox(specJson: string): Promise<string>;
  getSandbox(name: string): Promise<string>;
  listSandboxes(): Promise<string>;
  startSandbox(name: string): Promise<string>;
  stopSandbox(name: string): Promise<void>;
  killSandbox(name: string): Promise<void>;
  removeSandbox(name: string): Promise<void>;
  sandboxMetrics(name: string): Promise<string>;
  sandboxLogs(name: string, tail?: number | null, sinceMs?: number | null): Promise<string>;
  createVolume(specJson: string): Promise<string>;
  getVolume(name: string): Promise<string>;
  listVolumes(): Promise<string>;
  removeVolume(name: string): Promise<void>;
  free(): void;
}

interface RawWasmModule {
  default(moduleOrPath?: { module_or_path: unknown } | unknown): Promise<unknown>;
  initSync(module: { module: BufferSource | WebAssembly.Module } | BufferSource): unknown;
  sdkVersion(): string;
  validateSandboxName(name: string): void;
  validateNetworkPolicyJson(policyJson: string): string;
  buildSandboxConfigJson(specJson: string): Promise<string>;
  buildVolumeConfigJson(specJson: string): string;
  WasmBridgeClient: new (rpc: RustBridgeRpcCallback) => RawWasmBridgeClient;
  WasmNetworkSession: new (networkConfigJson: string, envJson?: string | null) => RawWasmNetworkSession;
}

let cachedModule: RawWasmModule | null = null;
let initPromise: Promise<RawWasmModule> | null = null;

function mapRustError(err: unknown): Error {
  if (err instanceof MicrosandboxError) return err;
  const raw = typeof err === "string" ? err : err instanceof Error ? err.message : String(err);
  try {
    const parsed = JSON.parse(raw) as { code?: string; message?: string };
    if (parsed && typeof parsed.code === "string" && typeof parsed.message === "string") {
      switch (parsed.code) {
        case "INVALID_CONFIG":
          return new InvalidConfigError(parsed.message);
        case "NETWORK_BUILDER":
          return new NetworkBuilderError(parsed.message);
        case "SANDBOX_NOT_FOUND":
          return new SandboxNotFoundError(parsed.message);
        case "SANDBOX_ALREADY_EXISTS":
          return new SandboxAlreadyExistsError(parsed.message);
        case "SANDBOX_NOT_RUNNING":
          return new SandboxNotRunningError(parsed.message);
        case "VOLUME_NOT_FOUND":
          return new VolumeNotFoundError(parsed.message);
        case "VOLUME_ALREADY_EXISTS":
          return new VolumeAlreadyExistsError(parsed.message);
        case "UNSUPPORTED":
          return new UnsupportedError(parsed.message);
        default:
          return new MicrosandboxError("custom", parsed.message);
      }
    }
  } catch {
    // Not a JSON envelope; fall through.
  }
  return err instanceof Error ? err : new MicrosandboxError("custom", raw);
}

/** Return `true` once the `sdk/wasm` (`microsandbox-wasm`) Rust core is initialized. */
export function isRustCoreReady(): boolean {
  return cachedModule !== null;
}

/**
 * Initialize the compiled `sdk/wasm` (`microsandbox-wasm`) Rust core once.
 *
 * Accepts optional Wasm bytes, `WebAssembly.Module`, `Response`, or `URL`.
 * When omitted, loads `bundledWasmCoreUrl` via Node's registered file reader
 * (in Node) or `fetch()` (in browsers).
 */
export async function initRustCore(
  wasmInput?: BufferSource | WebAssembly.Module | Response | URL | string,
): Promise<void> {
  if (cachedModule) return;
  if (initPromise && wasmInput === undefined) {
    await initPromise;
    return;
  }

  const loader = (async (): Promise<RawWasmModule> => {
    const mod = (await import(bundledWasmCoreJsUrl.href)) as RawWasmModule;
    let source: unknown = wasmInput;
    if (source === undefined) {
      const localBytes = await readLocalFileIfRegistered(bundledWasmCoreUrl);
      source = localBytes ?? bundledWasmCoreUrl;
    }
    await mod.default({ module_or_path: source });
    cachedModule = mod;
    return mod;
  })();

  if (wasmInput === undefined) {
    initPromise = loader;
  }
  try {
    await loader;
  } catch (err) {
    if (initPromise === loader) initPromise = null;
    throw err;
  }
}

async function requireRustCore(): Promise<RawWasmModule> {
  if (!cachedModule) {
    await initRustCore();
  }
  if (!cachedModule) {
    throw new MicrosandboxError("custom", "microsandbox-wasm Rust core failed to initialize");
  }
  return cachedModule;
}

/** Return the compiled `sdk/rust` crate version from `microsandbox-wasm`. */
export async function rustSdkVersion(): Promise<string> {
  const mod = await requireRustCore();
  return mod.sdkVersion();
}

/** Validate a sandbox name using the canonical `sdk/rust` validator. */
export async function validateSandboxNameRust(name: string): Promise<void> {
  const mod = await requireRustCore();
  try {
    mod.validateSandboxName(name);
  } catch (err) {
    throw mapRustError(err);
  }
}

/**
 * Validate a `BuiltNetworkPolicy` using `microsandbox-network`'s pure-Rust
 * RFC 2181 DNS validator, CIDR/IP parser, and port-range checks.
 */
export async function validateNetworkPolicyRust(
  policy: BuiltNetworkPolicy,
): Promise<Record<string, unknown>> {
  const mod = await requireRustCore();
  try {
    const canonical = mod.validateNetworkPolicyJson(JSON.stringify(policy));
    return JSON.parse(canonical) as Record<string, unknown>;
  } catch (err) {
    throw mapRustError(err);
  }
}

/**
 * Build and validate a portable `SandboxConfig` through the real `sdk/rust`
 * `SandboxBuilder`. Returns the canonical `sdk/rust` `SandboxConfig` JSON object.
 */
export async function buildSandboxConfigRust(
  config: SandboxConfig | Record<string, unknown>,
): Promise<Record<string, unknown>> {
  const mod = await requireRustCore();
  try {
    const canonical = await mod.buildSandboxConfigJson(JSON.stringify(config));
    return JSON.parse(canonical) as Record<string, unknown>;
  } catch (err) {
    throw mapRustError(err);
  }
}

/** Validate and normalize a portable volume config through `sdk/rust`. */
export async function buildVolumeConfigRust(
  spec: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  const mod = await requireRustCore();
  try {
    const canonical = mod.buildVolumeConfigJson(JSON.stringify(spec));
    return JSON.parse(canonical) as Record<string, unknown>;
  } catch (err) {
    throw mapRustError(err);
  }
}

/**
 * Create a [`RustBridgeClient`] driven by `sdk/rust`'s [`BridgeContext`] over a
 * host JS RPC callback (e.g. `WebViewRuntimeHost` or direct Wasm runtime handler).
 */
export async function createRustBridgeClient(
  rpc: RustBridgeRpcCallback,
): Promise<RustBridgeClient> {
  const mod = await requireRustCore();
  const raw = new mod.WasmBridgeClient(rpc);

  const wrap = async <T>(fn: () => Promise<T>): Promise<T> => {
    try {
      return await fn();
    } catch (err) {
      throw mapRustError(err);
    }
  };

  return {
    createSandbox: (spec) =>
      wrap(async () => JSON.parse(await raw.createSandbox(JSON.stringify(spec)))),
    getSandbox: (name) => wrap(async () => JSON.parse(await raw.getSandbox(name))),
    listSandboxes: () => wrap(async () => JSON.parse(await raw.listSandboxes())),
    startSandbox: (name) => wrap(async () => JSON.parse(await raw.startSandbox(name))),
    stopSandbox: (name) => wrap(() => raw.stopSandbox(name)),
    killSandbox: (name) => wrap(() => raw.killSandbox(name)),
    removeSandbox: (name) => wrap(() => raw.removeSandbox(name)),
    sandboxMetrics: (name) => wrap(async () => JSON.parse(await raw.sandboxMetrics(name))),
    sandboxLogs: (name, opts) =>
      wrap(async () =>
        JSON.parse(await raw.sandboxLogs(name, opts?.tail ?? null, opts?.sinceMs ?? null)),
      ),
    createVolume: (spec) =>
      wrap(async () => JSON.parse(await raw.createVolume(JSON.stringify(spec)))),
    getVolume: (name) => wrap(async () => JSON.parse(await raw.getVolume(name))),
    listVolumes: () => wrap(async () => JSON.parse(await raw.listVolumes())),
    removeVolume: (name) => wrap(() => raw.removeVolume(name)),
    free: () => raw.free(),
  };
}

function decodeBase64(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function wrapProxyHandshake(hs: RawWasmProxyHandshake): WasmProxyHandshakeHandle {
  return {
    takeInitialBytes: () => hs.takeInitialBytes(),
    feed: (bytes) => {
      try {
        const parsed = JSON.parse(hs.feed(bytes)) as {
          status: "need_more" | "send" | "connected";
          bytesBase64?: string;
          boundHost?: string | null;
          boundPort?: number | null;
        };
        return {
          status: parsed.status,
          ...(parsed.bytesBase64 ? { bytes: decodeBase64(parsed.bytesBase64) } : {}),
          ...(typeof parsed.boundHost === "string" ? { boundHost: parsed.boundHost } : {}),
          ...(typeof parsed.boundPort === "number" ? { boundPort: parsed.boundPort } : {}),
        };
      } catch (err) {
        throw mapRustError(err);
      }
    },
    free: () => hs.free(),
  };
}

/**
 * Create a [`WasmNetworkSessionHandle`] backed by `crates/network` (`core` feature)
 * compiled into `microsandbox-wasm`.
 */
export async function createWasmNetworkSession(
  networkConfig: NetworkConfig | Record<string, unknown>,
  env?: Readonly<Record<string, string>>,
): Promise<WasmNetworkSessionHandle> {
  const mod = await requireRustCore();
  let raw: RawWasmNetworkSession;
  try {
    raw = new mod.WasmNetworkSession(
      JSON.stringify(networkConfig),
      env ? JSON.stringify(env) : null,
    );
  } catch (err) {
    throw mapRustError(err);
  }

  return {
    guestSecretEnv: () =>
      JSON.parse(raw.guestSecretEnvJson()) as Array<{ key: string; value: string }>,
    outboundProxy: () => {
      const json = raw.outboundProxyJson();
      return json ? (JSON.parse(json) as WasmOutboundProxyTarget) : null;
    },
    hasSecrets: () => raw.hasSecrets(),
    hasPlainHttpSecrets: () => raw.hasPlainHttpSecrets(),
    httpDenyResponseEnabled: () => raw.httpDenyResponseEnabled(),
    caCertPem: () => raw.caCertPem() ?? null,
    isInterceptedTlsPort: (port) => raw.isInterceptedTlsPort(port),
    shouldInterceptTls: (sni, port) => raw.shouldInterceptTls(sni ?? undefined, port),
    openTlsMitmStream: (sni, ip, port) => {
      let stream: RawWasmTlsMitmStream;
      try {
        stream = raw.openTlsMitmStream(sni, ip, port);
      } catch (err) {
        throw mapRustError(err);
      }
      const parseStep = (rawJson: string): WasmTlsMitmStep => {
        const parsed = JSON.parse(rawJson) as {
          toGuestBase64?: string;
          toUpstreamBase64?: string;
          action?: "allow" | "block" | "block_and_log" | "block_and_terminate";
          peerClosed?: boolean;
        };
        return {
          toGuest: parsed.toGuestBase64 ? decodeBase64(parsed.toGuestBase64) : new Uint8Array(0),
          toUpstream: parsed.toUpstreamBase64 ? decodeBase64(parsed.toUpstreamBase64) : new Uint8Array(0),
          action: parsed.action ?? "allow",
          peerClosed: Boolean(parsed.peerClosed),
        };
      };
      return {
        takeInitialUpstreamBytes: () => stream.takeInitialUpstreamBytes(),
        feedGuestTls: (bytes) => {
          try {
            return parseStep(stream.feedGuestTls(bytes));
          } catch (err) {
            throw mapRustError(err);
          }
        },
        feedUpstreamTls: (bytes) => {
          try {
            return parseStep(stream.feedUpstreamTls(bytes));
          } catch (err) {
            throw mapRustError(err);
          }
        },
        closeGuest: () => stream.closeGuest(),
        closeUpstream: () => stream.closeUpstream(),
        free: () => stream.free(),
      };
    },
    rotateSecret: (name, value) => {
      try {
        raw.rotateSecret(name, value);
      } catch (err) {
        throw mapRustError(err);
      }
    },
    removeSecret: (name) => raw.removeSecret(name),
    setSecretAllowedHosts: (name, hosts) => {
      try {
        raw.setSecretAllowedHosts(name, JSON.stringify(hosts));
      } catch (err) {
        throw mapRustError(err);
      }
    },
    acquireTcpSlot: () => raw.acquireTcpSlot(),
    releaseTcpSlot: () => raw.releaseTcpSlot(),
    acquireUdpSlot: () => raw.acquireUdpSlot(),
    releaseUdpSlot: () => raw.releaseUdpSlot(),
    checkRateLimit: (direction, bytes, ops, nowMs) =>
      raw.checkRateLimit(direction, bytes, ops, nowMs),
    dnsConfig: () => JSON.parse(raw.dnsConfigJson()) as WasmDnsConfig,
    buildDnsQuery: (id, name, qtype) => {
      try {
        return raw.buildDnsQuery(id, name, qtype);
      } catch (err) {
        throw mapRustError(err);
      }
    },
    parseAndFilterDnsResponse: (name, expectedId, wireBytes) => {
      try {
        return JSON.parse(
          raw.parseAndFilterDnsResponse(name, expectedId, wireBytes),
        ) as WasmDnsWireResult;
      } catch (err) {
        throw mapRustError(err);
      }
    },
    openSocks5UdpHandshake: () => {
      let hs: RawWasmProxyHandshake;
      try {
        hs = raw.openSocks5UdpHandshake();
      } catch (err) {
        throw mapRustError(err);
      }
      return wrapProxyHandshake(hs);
    },
    encodeSocks5UdpDatagram: (host, port, payload) => {
      try {
        return raw.encodeSocks5UdpDatagram(host, port, payload);
      } catch (err) {
        throw mapRustError(err);
      }
    },
    decodeSocks5UdpDatagram: (datagram) => {
      try {
        const parsed = JSON.parse(raw.decodeSocks5UdpDatagram(datagram)) as {
          host: string;
          port: number;
          payloadBase64: string;
        };
        return {
          host: parsed.host,
          port: parsed.port,
          payload: decodeBase64(parsed.payloadBase64),
        };
      } catch (err) {
        throw mapRustError(err);
      }
    },
    checkDnsName: (name) => raw.checkDnsName(name),
    filterAndCacheDnsIps: (name, ips) => {
      try {
        return JSON.parse(raw.filterAndCacheDnsIps(name, JSON.stringify(ips))) as string[];
      } catch (err) {
        throw mapRustError(err);
      }
    },
    cacheSyntheticDnsBinding: (name, ip) => raw.cacheSyntheticDnsBinding(name, ip),
    evaluateConnect: (host, port, protocol) =>
      JSON.parse(raw.evaluateConnect(host, port, protocol)) as WasmConnectEvaluation,
    evaluateSni: (host, port, firstFlight) =>
      JSON.parse(raw.evaluateSni(host, port, firstFlight)) as WasmSniEvaluation,
    buildHttpDenyResponse: (firstFlight, host) => raw.buildHttpDenyResponse(firstFlight, host) ?? null,
    openProxyHandshake: (targetHost, targetPort) => {
      let hs: RawWasmProxyHandshake;
      try {
        hs = raw.openProxyHandshake(targetHost, targetPort);
      } catch (err) {
        throw mapRustError(err);
      }
      return wrapProxyHandshake(hs);
    },
    openSecretStream: (host, ip, port) => {
      let stream: RawWasmSecretStream;
      try {
        stream = raw.openSecretStream(host, ip, port);
      } catch (err) {
        throw mapRustError(err);
      }
      return {
        processGuestBytes: (bytes) => {
          const parsed = JSON.parse(stream.processGuestBytes(bytes)) as {
            action: "forward" | "block" | "block_and_log" | "block_and_terminate";
            dataBase64?: string;
            denyResponseBase64?: string | null;
          };
          return {
            action: parsed.action,
            ...(parsed.dataBase64 !== undefined ? { data: decodeBase64(parsed.dataBase64) } : {}),
            ...(parsed.denyResponseBase64
              ? { denyResponse: decodeBase64(parsed.denyResponseBase64) }
              : {}),
          };
        },
        observeUpstream: (bytes) => stream.observeUpstream(bytes),
        free: () => stream.free(),
      };
    },
    free: () => raw.free(),
  };
}
