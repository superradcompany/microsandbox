// Universal browser + Node bridge into `sdk/wasm` (`microsandbox-wasm`),
// compiling the real `sdk/rust` builders, defaults, `NetworkPolicy` validator,
// and `BridgeContext` to WebAssembly — strictly zero `node:*` imports.

import type { BuiltNetworkPolicy, SandboxConfig } from "./builders.js";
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
 * host JS RPC callback (e.g. `WebViewRuntimeHost` or direct `unkernel` handler).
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
