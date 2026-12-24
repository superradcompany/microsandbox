// Persistent catalog storage for `@microsandbox/wasm` (browser & mobile WebViews).
//
// Persists redacted sandbox configs, named volume metadata, and snapshot group /
// checkpoint indexes across page reloads and mobile app restarts with zero `node:*`
// imports and zero raw credential persistence.

import type { SandboxConfig } from "./builders.js";
import type {
  RedactedSandboxConfig,
  SnapshotMetadata,
  StoredSnapshot,
  StoredSnapshotGroup,
  StoredVolume,
  VolumeKind,
} from "./resources.js";
import type { RegistryRecord, Sandbox } from "./sandbox.js";
import type { SnapshotStore } from "./types.js";
import { getDefaultSnapshotStore } from "./snapshot.js";
import { Microsandbox, runtime } from "./config.js";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface PersistedSandboxRecord {
  readonly id: string;
  readonly name: string;
  readonly config: RedactedSandboxConfig;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly lastFailureMessage: string | null;
}

export interface PersistedVolumeRecord {
  readonly id: string;
  readonly name: string;
  readonly kind: VolumeKind;
  readonly quotaMib: number | null;
  readonly capacityBytes: number | null;
  readonly diskFormat: string | null;
  readonly diskFstype: string | null;
  readonly labels: readonly (readonly [string, string])[];
  readonly createdAt: string;
}

export interface PersistedCheckpointRecord {
  readonly metadata: SnapshotMetadata;
  readonly storeKey: string;
}

export interface PersistedSnapshotGroupRecord {
  readonly name: string;
  readonly head: string | null;
  readonly members: readonly string[];
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface CatalogState {
  readonly version: 1;
  readonly sandboxes: readonly PersistedSandboxRecord[];
  readonly volumes: readonly PersistedVolumeRecord[];
  readonly checkpoints: readonly PersistedCheckpointRecord[];
  readonly snapshotGroups: readonly PersistedSnapshotGroupRecord[];
  readonly seqs: {
    readonly sandboxIdSeq: number;
    readonly volumeSeq: number;
    readonly snapshotSeq: number;
  };
}

/** Persistence backend for browser/WebView sandbox, volume, and snapshot metadata. */
export interface CatalogStore {
  load(): Promise<CatalogState | null>;
  save(state: CatalogState): Promise<void>;
  clear(): Promise<void>;
}

// ---------------------------------------------------------------------------
// Backing Store Implementations
// ---------------------------------------------------------------------------

const IDB_CATALOG_STORE = "catalog";
const IDB_CATALOG_KEY = "state";
const DEFAULT_SNAPSHOT_CATALOG_KEY = "msb-catalog-v1";

/** Ephemeral in-memory `CatalogStore` (used in Node / headless tests / opt-out). */
export class MemoryCatalogStore implements CatalogStore {
  private state: CatalogState | null = null;

  async load(): Promise<CatalogState | null> {
    return this.state ? structuredCloneCompat(this.state) : null;
  }

  async save(state: CatalogState): Promise<void> {
    this.state = structuredCloneCompat(state);
  }

  async clear(): Promise<void> {
    this.state = null;
  }
}

/**
 * Browser / WebView persistent `CatalogStore` backed by IndexedDB.
 * Works natively across Chrome, Firefox, Safari, iOS WKWebView, and Android WebView.
 */
export class IndexedDbCatalogStore implements CatalogStore {
  constructor(private readonly db: IDBDatabase) {}

  static async open(dbName = "msb-catalog"): Promise<IndexedDbCatalogStore> {
    const idb = globalThis.indexedDB;
    if (!idb) {
      throw new Error("IndexedDB (globalThis.indexedDB) is unavailable in this environment");
    }
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const req = idb.open(dbName, 1);
      req.onupgradeneeded = () => {
        const database = req.result;
        if (!database.objectStoreNames.contains(IDB_CATALOG_STORE)) {
          database.createObjectStore(IDB_CATALOG_STORE);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error ?? new Error("Failed to open IndexedDB catalog store"));
    });
    return new IndexedDbCatalogStore(db);
  }

  async load(): Promise<CatalogState | null> {
    return new Promise<CatalogState | null>((resolve, reject) => {
      const tx = this.db.transaction(IDB_CATALOG_STORE, "readonly");
      const req = tx.objectStore(IDB_CATALOG_STORE).get(IDB_CATALOG_KEY);
      req.onsuccess = () => {
        const val = req.result;
        resolve(isValidCatalogState(val) ? val : null);
      };
      req.onerror = () => reject(req.error ?? new Error("IndexedDB catalog load failed"));
    });
  }

  async save(state: CatalogState): Promise<void> {
    const copy = structuredCloneCompat(state);
    await new Promise<void>((resolve, reject) => {
      const tx = this.db.transaction(IDB_CATALOG_STORE, "readwrite");
      tx.objectStore(IDB_CATALOG_STORE).put(copy, IDB_CATALOG_KEY);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("IndexedDB catalog save failed"));
      tx.onabort = () => reject(tx.error ?? new Error("IndexedDB catalog save aborted"));
    });
  }

  async clear(): Promise<void> {
    await new Promise<void>((resolve, reject) => {
      const tx = this.db.transaction(IDB_CATALOG_STORE, "readwrite");
      tx.objectStore(IDB_CATALOG_STORE).delete(IDB_CATALOG_KEY);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("IndexedDB catalog clear failed"));
      tx.onabort = () => reject(tx.error ?? new Error("IndexedDB catalog clear aborted"));
    });
  }
}

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder();

/**
 * Adapt any [`SnapshotStore`] (such as native mobile `DiskSnapshotStore` via
 * `store.*` RPCs, `OpfsSnapshotStore`, or `MemorySnapshotStore`) into a
 * [`CatalogStore`] storing redacted JSON under a reserved key.
 */
export class SnapshotStoreCatalogAdapter implements CatalogStore {
  constructor(
    private readonly store: SnapshotStore,
    private readonly key = DEFAULT_SNAPSHOT_CATALOG_KEY,
  ) {}

  async load(): Promise<CatalogState | null> {
    const raw = await this.store.load(this.key);
    if (!raw || raw.length === 0) return null;
    try {
      const parsed: unknown = JSON.parse(utf8Decoder.decode(raw));
      return isValidCatalogState(parsed) ? parsed : null;
    } catch {
      return null;
    }
  }

  async save(state: CatalogState): Promise<void> {
    const bytes = utf8Encoder.encode(JSON.stringify(state));
    await this.store.save(this.key, bytes);
  }

  async clear(): Promise<void> {
    await this.store.remove(this.key);
  }
}

let cachedDefaultCatalogStore: Promise<CatalogStore> | null = null;

/** Companion factories for [`CatalogStore`] backends. */
export const CatalogStore = {
  /**
   * Open the best available persistent catalog store:
   * tries IndexedDB (browsers, Safari, iOS WKWebView, Android WebView) and falls
   * back to an ephemeral in-memory store (Node / restricted contexts).
   */
  async open(name = "msb-catalog"): Promise<CatalogStore> {
    try {
      return await IndexedDbCatalogStore.open(name);
    } catch {
      // Fall through to in-memory catalog (Node / headless / restricted contexts)
    }
    return new MemoryCatalogStore();
  },

  /** Open an IndexedDB-backed persistent catalog store. */
  indexedDb(dbName = "msb-catalog"): Promise<IndexedDbCatalogStore> {
    return IndexedDbCatalogStore.open(dbName);
  },

  /** Adapt an existing `SnapshotStore` (e.g. mobile `DiskSnapshotStore` or OPFS) into a `CatalogStore`. */
  fromSnapshotStore(
    store: SnapshotStore,
    key = DEFAULT_SNAPSHOT_CATALOG_KEY,
  ): SnapshotStoreCatalogAdapter {
    return new SnapshotStoreCatalogAdapter(store, key);
  },

  /** Create an ephemeral in-memory catalog store. */
  memory(): MemoryCatalogStore {
    return new MemoryCatalogStore();
  },
} as const;

// ---------------------------------------------------------------------------
// Hydration & Serialized Persistence Hooks (internal to @microsandbox/wasm)
// ---------------------------------------------------------------------------

interface CatalogHooks {
  redactConfig(config: SandboxConfig): RedactedSandboxConfig;
  createPersistedSandbox(record: RegistryRecord): Sandbox;
  createHydratedVolumeShare(quotaMib: number | null): Promise<StoredVolume["share"]>;
}

let catalogHooks: CatalogHooks | null = null;
let hydratedStore: CatalogStore | null = null;
let hydrateInFlight: Promise<void> | null = null;
let mutationChain: Promise<unknown> = Promise.resolve();
let catalogGeneration = 0;
const shadowedPersistedSandboxes = new Map<string, PersistedSandboxRecord>();

/** @internal Register runtime hooks once modules finish loading. */
export function registerCatalogHooks(hooks: CatalogHooks): void {
  catalogHooks = hooks;
}

/** @internal Current catalog store generation (incremented on store switch). */
export function getCatalogGeneration(): number {
  return catalogGeneration;
}

/** @internal Whether the active catalog store has already completed initial hydration. */
export function isCatalogHydrated(): boolean {
  return hydratedStore !== null;
}

function assertCatalogGeneration(expectedGen: number): void {
  if (expectedGen !== catalogGeneration) {
    throw new Error("catalog store changed while operation was in flight");
  }
}

/** @internal Clear cached hydration state (used by reload tests). */
export function resetCatalogState(): void {
  shadowedPersistedSandboxes.clear();
  hydratedStore = null;
  hydrateInFlight = null;
}

/**
 * @internal Switch to a different `CatalogStore`, dropping catalog-owned entries
 * from the previous store so they are never copied into the new store while
 * preserving any currently active running/paused VM handles.
 */
export function switchCatalogStore(): void {
  catalogGeneration++;
  shadowedPersistedSandboxes.clear();
  runtime.volumes.clear();
  runtime.snapshots.clear();
  runtime.snapshotGroups.clear();
  for (const [name, rec] of Array.from(runtime.sandboxes.entries())) {
    if (rec.status === "stopped" || rec.status === "crashed" || rec.sandbox === null) {
      runtime.sandboxes.delete(name);
    }
  }
  hydratedStore = null;
  hydrateInFlight = null;
  mutationChain = Promise.resolve();
}

async function resolveCatalogStore(): Promise<CatalogStore> {
  const configured = Microsandbox.config().catalogStore;
  if (configured) return configured;
  if (!cachedDefaultCatalogStore) {
    cachedDefaultCatalogStore = CatalogStore.open();
  }
  return cachedDefaultCatalogStore;
}

/** @internal Hydrate in-memory registries once from the active `CatalogStore`. */
export async function ensureCatalogHydrated(): Promise<void> {
  const gen = catalogGeneration;
  const store = await resolveCatalogStore();
  if (gen !== catalogGeneration) return;
  if (hydratedStore === store) return;
  if (hydrateInFlight) {
    await hydrateInFlight;
    if (gen !== catalogGeneration) return;
    if (hydratedStore === store) return;
  }

  const run = (async () => {
    const state = await store.load();
    if (gen !== catalogGeneration) return;
    if (state && catalogHooks) {
      const snapStore = Microsandbox.config().snapshotStore ?? (await getDefaultSnapshotStore());
      if (gen !== catalogGeneration) return;

      const hydratedShares: Array<{ vol: PersistedVolumeRecord; share: StoredVolume["share"] }> = [];
      for (const vol of state.volumes) {
        if (runtime.volumes.has(vol.name)) continue;
        const share = await catalogHooks.createHydratedVolumeShare(vol.quotaMib);
        if (gen !== catalogGeneration) return;
        hydratedShares.push({ vol, share });
      }

      runtime.sandboxIdSeq = Math.max(runtime.sandboxIdSeq, state.seqs.sandboxIdSeq || 1);
      runtime.volumeSeq = Math.max(runtime.volumeSeq, state.seqs.volumeSeq || 1);
      runtime.snapshotSeq = Math.max(runtime.snapshotSeq, state.seqs.snapshotSeq || 1);

      for (const { vol, share } of hydratedShares) {
        if (runtime.volumes.has(vol.name)) continue;
        const storedVol: StoredVolume = {
          id: vol.id,
          name: vol.name,
          kind: vol.kind,
          quotaMib: vol.quotaMib,
          capacityBytes: vol.capacityBytes,
          diskFormat: vol.diskFormat,
          diskFstype: vol.diskFstype,
          labels: vol.labels.map(([k, v]) => [k, v] as [string, string]),
          createdAt: new Date(vol.createdAt),
          share,
        };
        runtime.volumes.set(vol.name, storedVol);
      }

      for (const grp of state.snapshotGroups) {
        const existingGrp = runtime.snapshotGroups.get(grp.name);
        if (existingGrp) {
          // Merge persisted members ahead of any pre-hydration synchronous Checkpoint.register entries.
          const merged = [...grp.members];
          for (const id of existingGrp.members) {
            if (!merged.includes(id)) merged.push(id);
          }
          existingGrp.members.length = 0;
          existingGrp.members.push(...merged);
          if (existingGrp.head === null && grp.head !== null) {
            existingGrp.head = grp.head;
          }
          continue;
        }
        const storedGrp: StoredSnapshotGroup = {
          name: grp.name,
          head: grp.head,
          members: [...grp.members],
          createdAt: grp.createdAt,
          updatedAt: grp.updatedAt,
        };
        runtime.snapshotGroups.set(grp.name, storedGrp);
      }

      for (const ckpt of state.checkpoints) {
        if (runtime.snapshots.has(ckpt.metadata.id)) continue;
        const frozenMeta = Object.freeze({ ...ckpt.metadata });
        const storedSnap: StoredSnapshot = {
          metadata: frozenMeta,
          store: snapStore,
          storeKey: ckpt.storeKey,
        };
        runtime.restoration.set(frozenMeta, {
          config: frozenMeta.config as unknown as SandboxConfig,
        });
        runtime.snapshots.set(frozenMeta.id, storedSnap);
      }

      for (const sbx of state.sandboxes) {
        const existing = runtime.sandboxes.get(sbx.name);
        if (existing) {
          // An active sandbox handle from a previous store generation occupies this name;
          // retain the current store's persisted record separately so writes never erase it.
          if (existing.catalogGeneration !== undefined && existing.catalogGeneration !== gen) {
            shadowedPersistedSandboxes.set(sbx.name, sbx);
          }
          continue;
        }
        const cfg = sbx.config as unknown as SandboxConfig;
        const createdAt = new Date(sbx.createdAt);
        const updatedAt = new Date(sbx.updatedAt);
        const rec: RegistryRecord = {
          id: sbx.id,
          name: sbx.name,
          options: {
            name: cfg.name,
            ...(cfg.image ? { image: cfg.image } : {}),
            cpus: cfg.cpus,
            memoryMiB: cfg.memoryMib,
            ...(cfg.maxCpus !== undefined ? { maxCpus: cfg.maxCpus } : {}),
            ...(cfg.maxMemoryMib !== undefined ? { maxMemoryMiB: cfg.maxMemoryMib } : {}),
            hostname: cfg.hostname,
            ...(cfg.workdir !== undefined ? { workdir: cfg.workdir } : {}),
            shell: cfg.shell,
            env: { ...cfg.env },
            config: cfg,
          },
          config: cfg,
          createdAt,
          updatedAt,
          sandbox: null,
          status: "stopped",
          lastFailureMessage: sbx.lastFailureMessage,
          catalogGeneration: gen,
        };
        rec.sandbox = catalogHooks.createPersistedSandbox(rec);
        runtime.sandboxes.set(sbx.name, rec);
      }
    }
    if (gen === catalogGeneration) {
      hydratedStore = store;
    }
  })();

  hydrateInFlight = run;
  try {
    await run;
  } finally {
    if (hydrateInFlight === run) hydrateInFlight = null;
  }
}

function buildCatalogSnapshot(): CatalogState {
  const redact = catalogHooks?.redactConfig;
  const sandboxes: PersistedSandboxRecord[] = [];
  const emittedSandboxNames = new Set<string>();
  for (const rec of runtime.sandboxes.values()) {
    if (!rec.config || rec.config.ephemeral) continue;
    if (rec.catalogGeneration !== undefined && rec.catalogGeneration !== catalogGeneration) {
      continue;
    }
    const createdAt = rec.createdAt instanceof Date ? rec.createdAt : new Date();
    const updatedAt = rec.updatedAt instanceof Date ? rec.updatedAt : createdAt;
    emittedSandboxNames.add(rec.name);
    sandboxes.push({
      id: rec.id,
      name: rec.name,
      config: redact ? redact(rec.config) : (rec.config as unknown as RedactedSandboxConfig),
      createdAt: createdAt.toISOString(),
      updatedAt: updatedAt.toISOString(),
      lastFailureMessage: rec.lastFailureMessage ?? null,
    });
  }
  for (const shadowed of shadowedPersistedSandboxes.values()) {
    if (!emittedSandboxNames.has(shadowed.name)) {
      sandboxes.push(shadowed);
    }
  }

  const volumes: PersistedVolumeRecord[] = [];
  for (const vol of runtime.volumes.values()) {
    if (vol.customShare) continue;
    volumes.push({
      id: vol.id,
      name: vol.name,
      kind: vol.kind,
      quotaMib: vol.quotaMib,
      capacityBytes: vol.capacityBytes,
      diskFormat: vol.diskFormat,
      diskFstype: vol.diskFstype,
      labels: vol.labels.map(([k, v]) => [k, v] as const),
      createdAt: vol.createdAt.toISOString(),
    });
  }

  const checkpoints: PersistedCheckpointRecord[] = [];
  for (const snap of runtime.snapshots.values()) {
    checkpoints.push({
      metadata: snap.metadata,
      storeKey: snap.storeKey,
    });
  }

  const snapshotGroups: PersistedSnapshotGroupRecord[] = [];
  for (const grp of runtime.snapshotGroups.values()) {
    snapshotGroups.push({
      name: grp.name,
      head: grp.head,
      members: [...grp.members],
      createdAt: grp.createdAt,
      updatedAt: grp.updatedAt,
    });
  }

  return {
    version: 1,
    sandboxes,
    volumes,
    checkpoints,
    snapshotGroups,
    seqs: {
      sandboxIdSeq: runtime.sandboxIdSeq,
      volumeSeq: runtime.volumeSeq,
      snapshotSeq: runtime.snapshotSeq,
    },
  };
}

/**
 * @internal Serialize an in-memory catalog mutation together with its durable
 * write and rollback so concurrent callers never observe or persist uncommitted
 * state from a failed write.
 */
export async function withCatalogMutation<T>(
  fn: () => Promise<T>,
  expectedGen = catalogGeneration,
): Promise<T> {
  assertCatalogGeneration(expectedGen);
  const run = async (): Promise<T> => {
    assertCatalogGeneration(expectedGen);
    await ensureCatalogHydrated();
    assertCatalogGeneration(expectedGen);
    return fn();
  };
  const next = mutationChain.then(run, run);
  if (expectedGen === catalogGeneration) {
    mutationChain = next.then(
      () => undefined,
      () => undefined,
    );
  }
  return next;
}

/** @internal Persist the current catalog directly (must run inside `withCatalogMutation`). */
export async function persistCatalogDirect(expectedGen = catalogGeneration): Promise<void> {
  assertCatalogGeneration(expectedGen);
  const store = await resolveCatalogStore();
  assertCatalogGeneration(expectedGen);
  if (hydratedStore !== store) {
    await ensureCatalogHydrated();
    assertCatalogGeneration(expectedGen);
  }
  const snapshot = buildCatalogSnapshot();
  await store.save(snapshot);
}

/** @internal Serialize and persist current runtime catalog state in order. */
export async function persistCatalog(expectedGen = catalogGeneration): Promise<void> {
  await withCatalogMutation(() => persistCatalogDirect(expectedGen), expectedGen);
}

function isValidCatalogState(value: unknown): value is CatalogState {
  if (!value || typeof value !== "object") return false;
  const obj = value as Record<string, unknown>;
  return (
    obj.version === 1 &&
    Array.isArray(obj.sandboxes) &&
    Array.isArray(obj.volumes) &&
    Array.isArray(obj.checkpoints) &&
    Array.isArray(obj.snapshotGroups) &&
    typeof obj.seqs === "object" &&
    obj.seqs !== null
  );
}

function structuredCloneCompat<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}
