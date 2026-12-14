// Mobile & browser VM snapshot persistence helpers.
// Keeps iOS/Android WebView sandboxes under Jetsam memory limits by parking
// and persisting guest memory to OPFS (or a custom native store) on background.

import type { SnapshotStore as SnapshotStoreInterface } from "./types.js";

/** Re-export `SnapshotStore` interface alongside its companion factory object. */
export type SnapshotStore = SnapshotStoreInterface;

/** In-memory [`SnapshotStore`] for tests and ephemeral tab reloads. */
export class MemorySnapshotStore implements SnapshotStore {
  private readonly blobs = new Map<string, Uint8Array>();

  async save(id: string, encoded: Uint8Array): Promise<void> {
    this.blobs.set(id, Uint8Array.from(encoded));
  }

  async load(id: string): Promise<Uint8Array | null> {
    const found = this.blobs.get(id);
    return found ? Uint8Array.from(found) : null;
  }

  async remove(id: string): Promise<void> {
    this.blobs.delete(id);
  }
}

/**
 * Browser / mobile WebView [`SnapshotStore`] backed by the Origin Private File
 * System (`navigator.storage.getDirectory()`).
 *
 * Note: Safari / iOS WebKit does not expose `FileSystemFileHandle.createWritable()`
 * on the main thread; `open()` detects this and throws so callers can fall back to
 * [`IndexedDbSnapshotStore`] (or use [`SnapshotStore.open()`]).
 */
export class OpfsSnapshotStore implements SnapshotStore {
  constructor(private readonly root: FileSystemDirectoryHandle) {}

  static async open(subdir = "msb-snapshots"): Promise<OpfsSnapshotStore> {
    const storage = globalThis.navigator?.storage;
    if (!storage?.getDirectory) {
      throw new Error("OPFS (navigator.storage.getDirectory) is unavailable in this environment");
    }
    const fhProto = (
      globalThis as { FileSystemFileHandle?: { prototype?: { createWritable?: unknown } } }
    ).FileSystemFileHandle?.prototype;
    if (typeof fhProto?.createWritable !== "function") {
      throw new Error(
        "OPFS FileSystemFileHandle.createWritable() is unavailable in this environment (e.g. Safari main thread); use SnapshotStore.indexedDb() or SnapshotStore.open()",
      );
    }
    const base = await storage.getDirectory();
    const dir = await base.getDirectoryHandle(subdir, { create: true });
    return new OpfsSnapshotStore(dir);
  }

  private filename(id: string): string {
    if (!id) {
      throw new Error("snapshot id cannot be empty");
    }
    // Encode UTF-16 code units bijectively so even lone surrogates (e.g.
    // "\ud800" vs "\ufffd") and path separators ("a/b" vs "a_b") map to
    // distinct, traversal-safe filenames.
    let encoded = "";
    for (let i = 0; i < id.length; i++) {
      const cu = id.charCodeAt(i);
      const isSafe =
        (cu >= 0x30 && cu <= 0x39) || // 0-9
        (cu >= 0x41 && cu <= 0x5a) || // A-Z
        (cu >= 0x61 && cu <= 0x7a) || // a-z
        cu === 0x2d; // -
      if (isSafe) {
        encoded += id[i];
      } else if (cu <= 0xff) {
        encoded += `%${cu.toString(16).padStart(2, "0").toUpperCase()}`;
      } else {
        encoded += `%u${cu.toString(16).padStart(4, "0").toUpperCase()}`;
      }
    }
    return `${encoded}.snap`;
  }

  async save(id: string, encoded: Uint8Array): Promise<void> {
    const fh = await this.root.getFileHandle(this.filename(id), { create: true });
    if (typeof fh.createWritable !== "function") {
      throw new Error(
        "OPFS FileSystemFileHandle.createWritable() is unavailable; use SnapshotStore.indexedDb() or SnapshotStore.open()",
      );
    }
    const writable = await fh.createWritable();
    await writable.write(new Uint8Array(encoded));
    await writable.close();
  }

  async load(id: string): Promise<Uint8Array | null> {
    try {
      const fh = await this.root.getFileHandle(this.filename(id));
      const file = await fh.getFile();
      return new Uint8Array(await file.arrayBuffer());
    } catch (err) {
      if ((err as { name?: string } | null)?.name === "NotFoundError") return null;
      throw err;
    }
  }

  async remove(id: string): Promise<void> {
    try {
      await this.root.removeEntry(this.filename(id));
    } catch (err) {
      if ((err as { name?: string } | null)?.name === "NotFoundError") return;
      throw err;
    }
  }
}

const IDB_STORE_NAME = "snapshots";

/**
 * Persistent browser / iOS Safari [`SnapshotStore`] backed by IndexedDB.
 * Works on Safari / iOS WebKit main thread (where OPFS `createWritable()` is
 * unavailable) and persists across page reloads.
 */
export class IndexedDbSnapshotStore implements SnapshotStore {
  constructor(private readonly db: IDBDatabase) {}

  static async open(dbName = "msb-snapshots"): Promise<IndexedDbSnapshotStore> {
    const idb = globalThis.indexedDB;
    if (!idb) {
      throw new Error("IndexedDB (globalThis.indexedDB) is unavailable in this environment");
    }
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const req = idb.open(dbName, 1);
      req.onupgradeneeded = () => {
        const database = req.result;
        if (!database.objectStoreNames.contains(IDB_STORE_NAME)) {
          database.createObjectStore(IDB_STORE_NAME);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error ?? new Error("Failed to open IndexedDB snapshot store"));
    });
    return new IndexedDbSnapshotStore(db);
  }

  async save(id: string, encoded: Uint8Array): Promise<void> {
    const copy = new Uint8Array(encoded);
    await new Promise<void>((resolve, reject) => {
      const tx = this.db.transaction(IDB_STORE_NAME, "readwrite");
      tx.objectStore(IDB_STORE_NAME).put(copy, id);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("IndexedDB snapshot save failed"));
      tx.onabort = () => reject(tx.error ?? new Error("IndexedDB snapshot save aborted"));
    });
  }

  async load(id: string): Promise<Uint8Array | null> {
    return new Promise<Uint8Array | null>((resolve, reject) => {
      const tx = this.db.transaction(IDB_STORE_NAME, "readonly");
      const req = tx.objectStore(IDB_STORE_NAME).get(id);
      req.onsuccess = () => {
        const val = req.result;
        if (val == null) resolve(null);
        else if (val instanceof Uint8Array) resolve(new Uint8Array(val));
        else if (val instanceof ArrayBuffer) resolve(new Uint8Array(val));
        else if (ArrayBuffer.isView(val)) {
          resolve(new Uint8Array(val.buffer, val.byteOffset, val.byteLength).slice());
        } else {
          resolve(null);
        }
      };
      req.onerror = () => reject(req.error ?? new Error("IndexedDB snapshot load failed"));
    });
  }

  async remove(id: string): Promise<void> {
    await new Promise<void>((resolve, reject) => {
      const tx = this.db.transaction(IDB_STORE_NAME, "readwrite");
      tx.objectStore(IDB_STORE_NAME).delete(id);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("IndexedDB snapshot remove failed"));
      tx.onabort = () => reject(tx.error ?? new Error("IndexedDB snapshot remove aborted"));
    });
  }
}

let cachedDefaultStore: Promise<SnapshotStore> | null = null;

/**
 * Companion factories for [`SnapshotStore`] backends.
 *
 * When no store is passed to `SandboxBuilder.snapshotStore()`, sandboxes
 * automatically use the default store (`SnapshotStore.open()`: OPFS →
 * IndexedDB → Memory).
 */
export const SnapshotStore = {
  /**
   * Open the best available persistent store for the current environment:
   * tries OPFS (when `createWritable()` is supported), then IndexedDB
   * (Safari / iOS WebKit & HTTP contexts), and finally an in-memory store.
   */
  async open(name = "msb-snapshots"): Promise<SnapshotStore> {
    try {
      return await OpfsSnapshotStore.open(name);
    } catch {
      // Fall through to IndexedDB (e.g. Safari main thread without OPFS createWritable)
    }
    try {
      return await IndexedDbSnapshotStore.open(name);
    } catch {
      // Fall through to ephemeral in-memory store (e.g. Node / restricted contexts)
    }
    return new MemorySnapshotStore();
  },

  /** Open an OPFS-backed persistent snapshot store. */
  opfs(subdir = "msb-snapshots"): Promise<OpfsSnapshotStore> {
    return OpfsSnapshotStore.open(subdir);
  },

  /** Open an IndexedDB-backed persistent snapshot store. */
  indexedDb(dbName = "msb-snapshots"): Promise<IndexedDbSnapshotStore> {
    return IndexedDbSnapshotStore.open(dbName);
  },

  /** Create an ephemeral in-memory snapshot store. */
  memory(): MemorySnapshotStore {
    return new MemorySnapshotStore();
  },
} as const;

/**
 * Lazily open and cache the process/tab-wide default [`SnapshotStore`]
 * (OPFS → IndexedDB → Memory).
 * @internal
 */
export function getDefaultSnapshotStore(): Promise<SnapshotStore> {
  if (!cachedDefaultStore) {
    cachedDefaultStore = SnapshotStore.open();
  }
  return cachedDefaultStore;
}

/**
 * Wire mobile/browser background events (`visibilitychange` / `pagehide`) to a
 * suspend callback so hidden sandboxes release RAM before iOS Jetsam kills the WebView.
 *
 * Returns an unsubscribe function.
 */
export function attachPageLifecycle(opts: {
  onBackground: () => void | Promise<void>;
  onForeground?: () => void | Promise<void>;
}): () => void {
  const doc = globalThis.document;
  const win = globalThis.window;
  if (!doc || !win) return () => {};

  const onVisibility = () => {
    if (doc.visibilityState === "hidden") {
      void opts.onBackground();
    } else if (doc.visibilityState === "visible") {
      void opts.onForeground?.();
    }
  };
  const onPageHide = () => {
    void opts.onBackground();
  };

  doc.addEventListener("visibilitychange", onVisibility);
  win.addEventListener("pagehide", onPageHide);

  return () => {
    doc.removeEventListener("visibilitychange", onVisibility);
    win.removeEventListener("pagehide", onPageHide);
  };
}
