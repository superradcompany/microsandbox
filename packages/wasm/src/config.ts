// App-wide default configuration for `@microsandbox/wasm`.
//
// Applies across `Sandbox`, `Volume`, and `Snapshot`. Any option set directly
// on a `SandboxBuilder` or method call overrides the global default.

import type { RegistryRecord } from "./sandbox.js";
import type { StoredVolume, StoredSnapshot, StoredSnapshotGroup } from "./resources.js";
import type { NetworkBuilder, SandboxConfig } from "./builders.js";
import type { CatalogStore } from "./catalog.js";
import { switchCatalogStore } from "./catalog.js";
import { detectBrowserCapabilities } from "./images.js";
import type {
  AgentdSource,
  AssetDownloadProgress,
  ImageCacheMode,
  RuntimeCapabilities,
  ShareBackend,
  SnapshotStore,
  SandboxOptions,
} from "./types.js";

/**
 * App-wide defaults shared across `Sandbox`, `Volume`, and `Snapshot`.
 *
 * Pass to [`Microsandbox.configure()`]. Per-sandbox builder options always take
 * precedence over global defaults.
 */
export interface MicrosandboxConfig {
  /** Default persistence backend for `snapshot()`, `checkpoint()`, `fork()`, and `Sandbox.restore()`. */
  snapshotStore?: SnapshotStore;
  /** Persistence backend for browser/WebView sandbox, volume, and snapshot catalog metadata. */
  catalogStore?: CatalogStore;
  /** Default network configuration applied before per-sandbox `.network()` calls (for example `(n) => n.wisp("wss://wisp.example.com/")`). */
  network?: (b: NetworkBuilder) => NetworkBuilder;
  /** Default base URL used to resolve preset image names like `"alpine"`. */
  imageBaseUrl?: string;
  /** Default browser image caching strategy (`"opfs"`, `"none"`, or a custom store). */
  imageCache?: ImageCacheMode;
  /** Default `agentd-aarch64` binary source (URL, bytes, or `Response`). */
  agentd?: AgentdSource;
  /** Default Web Worker mode for browser sandboxes. */
  worker?: boolean;
  /** Default `memory64` flag for > 4 GiB sandboxes. */
  memory64?: boolean;
  /** Custom `fetch` implementation used when downloading images or assets. */
  fetchImpl?: typeof fetch;
  /** Default host-path share resolver for mounted directories/files. */
  hostShareResolver?: (hostPath: string, readonly: boolean) => ShareBackend;
  /** Default progress callback for image and runtime asset downloads. */
  onAssetProgress?: (progress: AssetDownloadProgress) => void;
}

/** State owned by the default SDK runtime. This module is internal to the package. */
class RuntimeContext {
  config: MicrosandboxConfig = {};
  readonly volumes = new Map<string, StoredVolume>();
  readonly sandboxes = new Map<string, RegistryRecord>();
  readonly snapshots = new Map<string, StoredSnapshot>();
  readonly snapshotGroups = new Map<string, StoredSnapshotGroup>();
  readonly restoration = new WeakMap<StoredSnapshot["metadata"], { config: SandboxConfig; options?: SandboxOptions }>();
  readonly creating = new Set<string>();
  readonly capturing = new Set<string>();
  volumeSeq = 1;
  snapshotSeq = 1;
  sandboxIdSeq = 1;
  jobIdSeq = 1;
  logCursorSeq = 1;
}

export const runtime = new RuntimeContext();

/**
 * Global SDK configuration and runtime introspection for `@microsandbox/wasm`.
 */
export const Microsandbox = {
  /**
   * Merge `config` into the app-wide defaults used by `Sandbox`, `Volume`, and
   * `Snapshot`. Passing `undefined` for a key clears that key back to its
   * built-in default.
   */
  configure(config: MicrosandboxConfig): void {
    const next: MicrosandboxConfig = { ...runtime.config };
    for (const [key, value] of Object.entries(config) as Array<
      [keyof MicrosandboxConfig, MicrosandboxConfig[keyof MicrosandboxConfig]]
    >) {
      if (value === undefined) {
        delete next[key];
      } else {
        (next as Record<string, unknown>)[key] = value;
      }
    }
    const prevCatalogStore = runtime.config.catalogStore;
    const catalogChanged = "catalogStore" in config && config.catalogStore !== prevCatalogStore;
    runtime.config = next;
    if (catalogChanged) switchCatalogStore();
  },

  /** Return a frozen snapshot of the current global configuration. */
  config(): Readonly<MicrosandboxConfig> {
    return Object.freeze({ ...runtime.config });
  },

  /** Clear all global overrides back to built-in defaults. */
  reset(): void {
    const hadCustomCatalog = runtime.config.catalogStore !== undefined;
    runtime.config = {};
    if (hadCustomCatalog) {
      switchCatalogStore();
    }
  },

  /** Inspect current browser / runtime capabilities (COOP/COEP, SharedArrayBuffer, OPFS, JSPI). */
  capabilities(): RuntimeCapabilities {
    return detectBrowserCapabilities();
  },
} as const;
