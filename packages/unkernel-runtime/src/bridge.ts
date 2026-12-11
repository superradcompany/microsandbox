// Typed host-bridge adapters for native mobile apps (iOS WKScriptMessageHandler,
// Android JavascriptInterface, React Native WebView, Capacitor).
//
// Lets a hidden WKWebView running `unkernel` delegate networking (TCP/DNS ->
// native Rust `SmoltcpNetwork` / host sockets, removing the need for a Wisp
// relay server) and host filesystem shares directly to the enclosing native app.

import type { NetBackend, NetConnection, NetConnectionEvents } from "unkernel";
import { LINUX_ERRNO, ShareError } from "./p9-server.js";
import type { ShareBackend, ShareDirEntry, ShareFileHandle, ShareStat, SnapshotStore } from "./types.js";

/** One JSON-serializable RPC request sent from WebView JS to the native host. */
export interface NativeBridgeRequest {
  id: number;
  method: string;
  params: Record<string, unknown>;
}

/** One RPC response or unsolicited stream event sent from the native host to WebView JS. */
export interface NativeBridgeMessage {
  id?: number;
  result?: unknown;
  error?: { code?: number; message: string };
  event?: string;
  params?: Record<string, unknown>;
}

/** Minimal transport implemented by an iOS WKWebView / Android WebView bridge. */
export interface NativeBridgeTransport {
  postMessage(message: NativeBridgeRequest): void;
  onMessage(handler: (message: NativeBridgeMessage) => void): () => void;
}

/** Multiplexed RPC + event channel over a [`NativeBridgeTransport`]. */
export class NativeBridgeClient {
  private nextId = 1;
  private readonly pending = new Map<
    number,
    { resolve: (value: unknown) => void; reject: (err: Error) => void }
  >();
  private readonly listeners = new Map<string, Set<(params: Record<string, unknown>) => void>>();
  private readonly unsubscribe: () => void;

  constructor(private readonly transport: NativeBridgeTransport) {
    this.unsubscribe = transport.onMessage((msg) => {
      if (msg.event) {
        const set = this.listeners.get(msg.event);
        if (set) {
          for (const fn of set) fn(msg.params ?? {});
        }
        return;
      }
      if (msg.id === undefined) return;
      const entry = this.pending.get(msg.id);
      if (!entry) return;
      this.pending.delete(msg.id);
      if (msg.error) {
        entry.reject(
          msg.error.code !== undefined
            ? new ShareError(msg.error.code, msg.error.message)
            : new Error(msg.error.message),
        );
      } else {
        entry.resolve(msg.result);
      }
    });
  }

  call<T = unknown>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    const id = this.nextId++;
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
      this.transport.postMessage({ id, method, params });
    });
  }

  on(event: string, handler: (params: Record<string, unknown>) => void): () => void {
    let set = this.listeners.get(event);
    if (!set) {
      set = new Set();
      this.listeners.set(event, set);
    }
    set.add(handler);
    return () => { set!.delete(handler); };
  }

  close(): void {
    this.unsubscribe();
    for (const entry of this.pending.values()) {
      entry.reject(new Error("native bridge closed"));
    }
    this.pending.clear();
    this.listeners.clear();
  }
}

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!);
  return btoa(binary);
}

function fromBase64(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

/**
 * Create an `unkernel` [`NetBackend`] that forwards guest TCP/DNS calls over
 * a [`NativeBridgeClient`] to the enclosing iOS/Android native app (e.g., into
 * Rust `SmoltcpNetwork` or host sockets), removing the need for an external Wisp proxy.
 */
export function createNativeBridgeNet(bridge: NativeBridgeClient): NetBackend {
  const active = new Map<number, NetConnectionEvents>();

  bridge.on("net.data", (p) => {
    const ev = active.get(Number(p.connId));
    if (ev && typeof p.data === "string") ev.onData(fromBase64(p.data));
  });
  bridge.on("net.end", (p) => {
    active.get(Number(p.connId))?.onEnd();
  });
  bridge.on("net.close", (p) => {
    const id = Number(p.connId);
    const ev = active.get(id);
    active.delete(id);
    ev?.onClose(typeof p.error === "string" ? new Error(p.error) : null);
  });

  return {
    async lookup(name: string): Promise<string[]> {
      const res = await bridge.call<{ addresses: string[] }>("net.lookup", { name });
      return res.addresses ?? [];
    },

    connect(addr: { host: string; port: number }, events: NetConnectionEvents): NetConnection {
      let connId: number | null = null;
      let closed = false;
      let bufferedBytes = 0;
      const queued: Uint8Array[] = [];

      void bridge
        .call<{ connId: number }>("net.connect", { host: addr.host, port: addr.port })
        .then(({ connId: id }) => {
          if (closed) {
            void bridge.call("net.destroy", { connId: id }).catch(() => {});
            return;
          }
          connId = id;
          active.set(id, events);
          events.onConnect();
          for (const chunk of queued.splice(0)) {
            void bridge
              .call("net.write", { connId: id, data: toBase64(chunk) })
              .finally(() => {
                bufferedBytes = Math.max(0, bufferedBytes - chunk.length);
                if (!closed) events.onDrain();
              })
              .catch(() => {});
          }
        })
        .catch((err) => {
          if (!closed) {
            closed = true;
            events.onClose(err instanceof Error ? err : new Error(String(err)));
          }
        });

      return {
        get buffered(): number {
          return bufferedBytes;
        },
        write(data: Uint8Array): void {
          if (closed) return;
          const copy = Uint8Array.from(data);
          bufferedBytes += copy.length;
          if (connId === null) {
            queued.push(copy);
          } else {
            void bridge
              .call("net.write", { connId, data: toBase64(copy) })
              .finally(() => {
                bufferedBytes = Math.max(0, bufferedBytes - copy.length);
                if (!closed) events.onDrain();
              })
              .catch(() => {});
          }
        },
        end(): void {
          if (connId !== null) void bridge.call("net.end", { connId }).catch(() => {});
        },
        pause(): void {
          if (connId !== null) void bridge.call("net.pause", { connId }).catch(() => {});
        },
        resume(): void {
          if (connId !== null) void bridge.call("net.resume", { connId }).catch(() => {});
        },
        destroy(): void {
          if (closed) return;
          closed = true;
          if (connId !== null) {
            active.delete(connId);
            void bridge.call("net.destroy", { connId }).catch(() => {});
          }
        },
      };
    },
  };
}

/**
 * Create a [`ShareBackend`] that proxies 9P2000.L filesystem operations across
 * a [`NativeBridgeClient`] to the enclosing iOS/Android app's native sandbox storage.
 */
export function createNativeBridgeShare(
  bridge: NativeBridgeClient,
  shareId: string,
  opts: { readonly?: boolean } = {},
): ShareBackend {
  const readonly = Boolean(opts.readonly);
  return {
    readonly,
    stat: (parts) => bridge.call<ShareStat>("fs.stat", { shareId, parts }),
    readdir: (parts) => bridge.call<ShareDirEntry[]>("fs.readdir", { shareId, parts }),
    async open(parts, openOpts): Promise<ShareFileHandle> {
      const { handleId } = await bridge.call<{ handleId: number }>("fs.open", {
        shareId,
        parts,
        opts: openOpts,
      });
      return {
        async read(offset: number, length: number): Promise<Uint8Array> {
          const { data } = await bridge.call<{ data: string }>("fs.read", { handleId, offset, length });
          return fromBase64(data);
        },
        async write(offset: number, data: Uint8Array): Promise<number> {
          if (readonly) throw new ShareError(LINUX_ERRNO.EROFS);
          const { bytesWritten } = await bridge.call<{ bytesWritten: number }>("fs.write", {
            handleId,
            offset,
            data: toBase64(data),
          });
          return bytesWritten;
        },
        async close(): Promise<void> {
          await bridge.call("fs.close", { handleId });
        },
      };
    },
    mkdir: (parts, mode) => bridge.call<void>("fs.mkdir", { shareId, parts, mode }),
    unlink: (parts, isDir) => bridge.call<void>("fs.unlink", { shareId, parts, isDir }),
    rename: (oldParts, newParts) => bridge.call<void>("fs.rename", { shareId, oldParts, newParts }),
  };
}

/**
 * Create a [`SnapshotStore`] backed by native mobile disk storage over
 * [`NativeBridgeClient`] (`store.save`, `store.load`, `store.remove`), avoiding
 * WebView OPFS quota eviction.
 */
export function createNativeBridgeSnapshotStore(bridge: NativeBridgeClient): SnapshotStore {
  return {
    async save(id: string, encoded: Uint8Array): Promise<void> {
      await bridge.call("store.save", { id, data: toBase64(encoded) });
    },
    async load(id: string): Promise<Uint8Array | null> {
      const res = await bridge.call<{ data?: string | null }>("store.load", { id });
      return typeof res.data === "string" ? fromBase64(res.data) : null;
    },
    async remove(id: string): Promise<void> {
      await bridge.call("store.remove", { id });
    },
  };
}
