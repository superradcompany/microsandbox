// Typed host-bridge adapters for native mobile apps (iOS WKScriptMessageHandler,
// Android JavascriptInterface, React Native WebView, Capacitor).
//
// Lets a hidden WKWebView running `unkernel` delegate networking (TCP/DNS ->
// native Rust `SmoltcpNetwork` / host sockets, removing the need for a Wisp
// relay server) and host filesystem shares directly to the enclosing native app.

import type { Kernel, NetBackend, NetConnection, NetConnectionEvents, NetDevice } from "unkernel";
import { LINUX_ERRNO, ShareError } from "./p9-server.js";
import type {
  NativeNetworkBootstrap,
  ShareBackend,
  ShareDirEntry,
  ShareFileHandle,
  ShareStat,
  SnapshotStore,
} from "./types.js";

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
  interface ActiveConn {
    events: NetConnectionEvents;
    connected: boolean;
    closed: boolean;
    asyncDrain: boolean;
    onDrainAck: () => void;
    onCloseInternal: (err: Error | null) => void;
  }

  type BufferedEvent =
    | { kind: "connected" }
    | { kind: "data"; data: Uint8Array }
    | { kind: "end" }
    | { kind: "drain" }
    | { kind: "close"; error: Error | null };

  const active = new Map<number, ActiveConn>();
  const earlyEvents = new Map<number, BufferedEvent[]>();

  function deliverEvent(entry: ActiveConn, ev: BufferedEvent): void {
    if (entry.closed) return;
    switch (ev.kind) {
      case "connected":
        if (!entry.connected) {
          entry.connected = true;
          entry.events.onConnect();
        }
        break;
      case "data":
        if (!entry.connected) {
          entry.connected = true;
          entry.events.onConnect();
        }
        entry.events.onData(ev.data);
        break;
      case "end":
        entry.events.onEnd();
        break;
      case "drain":
        entry.onDrainAck();
        break;
      case "close":
        entry.onCloseInternal(ev.error);
        break;
    }
  }

  function dispatchOrBuffer(id: number, ev: BufferedEvent): void {
    const entry = active.get(id);
    if (entry) {
      deliverEvent(entry, ev);
      return;
    }
    let queue = earlyEvents.get(id);
    if (!queue) {
      queue = [];
      earlyEvents.set(id, queue);
    }
    queue.push(ev);
  }

  bridge.on("net.connected", (p) => {
    dispatchOrBuffer(Number(p.connId), { kind: "connected" });
  });
  bridge.on("net.data", (p) => {
    if (typeof p.data === "string") {
      dispatchOrBuffer(Number(p.connId), { kind: "data", data: fromBase64(p.data) });
    }
  });
  bridge.on("net.end", (p) => {
    dispatchOrBuffer(Number(p.connId), { kind: "end" });
  });
  bridge.on("net.drain", (p) => {
    dispatchOrBuffer(Number(p.connId), { kind: "drain" });
  });
  bridge.on("net.close", (p) => {
    const id = Number(p.connId);
    const err = typeof p.error === "string" && p.error.length > 0 ? new Error(p.error) : null;
    if (active.has(id)) {
      const entry = active.get(id)!;
      active.delete(id);
      deliverEvent(entry, { kind: "close", error: err });
    } else {
      dispatchOrBuffer(id, { kind: "close", error: err });
    }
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
      let asyncDrain = false;
      let pendingPause: boolean | null = null;
      let pendingEnd = false;
      const queued: Uint8Array[] = [];
      const inFlightWriteSizes: number[] = [];

      const closeLocal = (err: Error | null) => {
        if (closed) return;
        closed = true;
        if (connId !== null) active.delete(connId);
        events.onClose(err);
      };

      const releaseOneWrite = (size: number) => {
        bufferedBytes = Math.max(0, bufferedBytes - size);
        if (!closed) events.onDrain();
      };

      const sendChunk = (id: number, chunk: Uint8Array) => {
        if (asyncDrain) {
          inFlightWriteSizes.push(chunk.length);
          void bridge
            .call("net.write", { connId: id, data: toBase64(chunk) })
            .catch((err) => {
              const idx = inFlightWriteSizes.indexOf(chunk.length);
              if (idx >= 0) inFlightWriteSizes.splice(idx, 1);
              bufferedBytes = Math.max(0, bufferedBytes - chunk.length);
              closeLocal(err instanceof Error ? err : new Error(String(err)));
            });
        } else {
          void bridge
            .call("net.write", { connId: id, data: toBase64(chunk) })
            .then(() => {
              releaseOneWrite(chunk.length);
            })
            .catch((err) => {
              bufferedBytes = Math.max(0, bufferedBytes - chunk.length);
              closeLocal(err instanceof Error ? err : new Error(String(err)));
            });
        }
      };

      void bridge
        .call<{ connId: number; connected?: boolean; asyncDrain?: boolean }>("net.connect", {
          host: addr.host,
          port: addr.port,
        })
        .then(({ connId: id, connected, asyncDrain: useAsyncDrain }) => {
          const buffered = earlyEvents.get(id);
          earlyEvents.delete(id);

          if (closed) {
            void bridge.call("net.destroy", { connId: id }).catch(() => {});
            return;
          }

          connId = id;
          asyncDrain = Boolean(useAsyncDrain);

          const entry: ActiveConn = {
            events,
            connected: false,
            closed: false,
            asyncDrain,
            onDrainAck: () => {
              if (!asyncDrain) return;
              const size = inFlightWriteSizes.shift();
              if (size !== undefined) releaseOneWrite(size);
            },
            onCloseInternal: (err) => {
              entry.closed = true;
              closeLocal(err);
            },
          };
          active.set(id, entry);

          // Backward-compatible default: if host didn't explicitly indicate `connected: false`,
          // the socket is already connected before reply (e.g., Android Socket.connect / mocks).
          if (connected !== false) {
            deliverEvent(entry, { kind: "connected" });
          }

          if (buffered) {
            for (const ev of buffered) {
              deliverEvent(entry, ev);
              if (closed) break;
            }
          }

          if (!closed) {
            if (pendingPause === true) {
              void bridge.call("net.pause", { connId: id }).catch(() => {});
            } else if (pendingPause === false) {
              void bridge.call("net.resume", { connId: id }).catch(() => {});
            }
            for (const chunk of queued.splice(0)) {
              sendChunk(id, chunk);
            }
            if (pendingEnd) {
              void bridge.call("net.end", { connId: id }).catch(() => {});
            }
          }
        })
        .catch((err) => {
          closeLocal(err instanceof Error ? err : new Error(String(err)));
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
            sendChunk(connId, copy);
          }
        },
        end(): void {
          if (closed) return;
          if (connId === null) {
            pendingEnd = true;
          } else {
            void bridge.call("net.end", { connId }).catch(() => {});
          }
        },
        pause(): void {
          if (closed) return;
          if (connId === null) {
            pendingPause = true;
          } else {
            void bridge.call("net.pause", { connId }).catch(() => {});
          }
        },
        resume(): void {
          if (closed) return;
          if (connId === null) {
            pendingPause = false;
          } else {
            void bridge.call("net.resume", { connId }).catch(() => {});
          }
        },
        destroy(): void {
          if (closed) return;
          closed = true;
          if (connId !== null) {
            const entry = active.get(connId);
            if (entry) entry.closed = true;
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
      if (readonly && (openOpts.write || openOpts.create || openOpts.truncate || openOpts.append)) {
        throw new ShareError(LINUX_ERRNO.EROFS);
      }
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
    mkdir: async (parts, mode) => {
      if (readonly) throw new ShareError(LINUX_ERRNO.EROFS);
      await bridge.call<void>("fs.mkdir", { shareId, parts, mode });
    },
    unlink: async (parts, isDir) => {
      if (readonly) throw new ShareError(LINUX_ERRNO.EROFS);
      await bridge.call<void>("fs.unlink", { shareId, parts, isDir });
    },
    rename: async (oldParts, newParts) => {
      if (readonly) throw new ShareError(LINUX_ERRNO.EROFS);
      await bridge.call<void>("fs.rename", { shareId, oldParts, newParts });
    },
  };
}

/**
 * Active native `SmoltcpNetwork` L2 session bridged into `unkernel`'s `kwnet` device.
 */
export interface NativeFrameNetworkSession {
  sessionId: number;
  bootstrap: NativeNetworkBootstrap;
  device: NetDevice;
  rotateSecret(name: string, value: string): Promise<void>;
  removeSecret(name: string): Promise<void>;
  setSecretAllowedHosts(name: string, hosts: readonly string[]): Promise<void>;
}

/**
 * Create an `unkernel` [`NetDevice`] exchanging raw L2 Ethernet frames with the
 * enclosing native app's Rust `SmoltcpNetwork` session (`net.txFrames` / `net.rxFrames`).
 *
 * Outgoing guest frames are microtask-batched into a single `net.txFrames` RPC per turn
 * so TCP bursts cross the WebView boundary in one hop.
 */
export function createNativeFrameNetDevice(
  bridge: NativeBridgeClient,
  sessionId: number,
  macBytes: readonly number[],
): NetDevice {
  let kernel: Kernel | null = null;
  let closed = false;
  let pendingRx: Uint8Array[] = [];
  let txBatch: string[] = [];
  let flushScheduled = false;

  const flushTx = () => {
    flushScheduled = false;
    if (closed || txBatch.length === 0) {
      txBatch = [];
      return;
    }
    const frames = txBatch;
    txBatch = [];
    void bridge.call("net.txFrames", { sessionId, frames }).catch(() => {
      // Session teardown races with trailing guest frames; ignore after close.
    });
  };

  const unsubscribe = bridge.on("net.rxFrames", (params) => {
    if (closed || Number(params.sessionId) !== sessionId) return;
    const rawFrames = params.frames;
    if (!Array.isArray(rawFrames) || rawFrames.length === 0) return;

    for (const item of rawFrames) {
      if (typeof item !== "string") continue;
      const frame = fromBase64(item);
      if (kernel) {
        kernel.receiveFrame(frame);
      } else if (pendingRx.length < 256) {
        pendingRx.push(frame);
      }
    }
  });

  return {
    mac: Uint8Array.from(macBytes.slice(0, 6)),
    attach(k: Kernel): void {
      if (closed) return;
      kernel = k;
      if (pendingRx.length > 0) {
        const queued = pendingRx;
        pendingRx = [];
        for (const frame of queued) {
          k.receiveFrame(frame);
        }
      }
    },
    send(frame: Uint8Array): void {
      if (closed) return;
      txBatch.push(toBase64(frame));
      if (!flushScheduled) {
        flushScheduled = true;
        queueMicrotask(flushTx);
      }
    },
    close(): void {
      if (closed) return;
      closed = true;
      kernel = null;
      pendingRx = [];
      txBatch = [];
      unsubscribe();
      void bridge.call("net.closeSession", { sessionId }).catch(() => {});
    },
  };
}

/**
 * Open an in-process Rust `SmoltcpNetwork` session on the enclosing native host.
 *
 * Returns `null` only when the native host does not implement `net.openSession`
 * (allowing callers to fall back to [`createNativeBridgeNet`]). Configuration or
 * validation errors returned by the native host are rethrown verbatim.
 */
export async function openNativeNetworkSession(
  bridge: NativeBridgeClient,
  networkConfig: unknown,
): Promise<NativeFrameNetworkSession | null> {
  let res: { sessionId: number; bootstrap: NativeNetworkBootstrap };
  try {
    res = await bridge.call<{ sessionId: number; bootstrap: NativeNetworkBootstrap }>(
      "net.openSession",
      { config: networkConfig },
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (message.includes("unsupported net bridge method") || message.includes("unsupported host bridge method")) {
      return null;
    }
    throw err;
  }

  const macBytes =
    Array.isArray(res.bootstrap?.macBytes) && res.bootstrap.macBytes.length === 6
      ? res.bootstrap.macBytes
      : [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
  const device = createNativeFrameNetDevice(bridge, res.sessionId, macBytes);
  return {
    sessionId: res.sessionId,
    bootstrap: res.bootstrap,
    device,
    async rotateSecret(name: string, value: string): Promise<void> {
      await bridge.call("net.rotateSecret", { sessionId: res.sessionId, name, value });
    },
    async removeSecret(name: string): Promise<void> {
      await bridge.call("net.removeSecret", { sessionId: res.sessionId, name });
    },
    async setSecretAllowedHosts(name: string, hosts: readonly string[]): Promise<void> {
      await bridge.call("net.setSecretAllowedHosts", {
        sessionId: res.sessionId,
        name,
        hosts: [...hosts],
      });
    },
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
