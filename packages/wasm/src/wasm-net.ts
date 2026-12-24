// Universal browser & Node `NetBackend` wrapper powered by `crates/network` (`core` feature)
// (`sdk/wasm`'s `WasmNetworkSession`) — strictly zero `node:*` imports.
//
// Enforces the exact same Rust `NetworkPolicy`, DNS rebinding protection, pinned DNS-over-UDP,
// HTTP 403 deny synthesis, TLS SNI checks, inline pure-Rust TLS MITM + HTTPS secret injection,
// HTTP CONNECT / SOCKS4 / SOCKS5 TCP & UDP proxy handshakes, connection caps, and token-bucket
// rate limits across browsers and Node.

import type { NetBackend, NetConnection, NetConnectionEvents } from "unkernel";

import type {
  WasmNetworkSessionHandle,
  WasmProxyHandshakeHandle,
  WasmSecretStreamHandle,
  WasmTlsMitmStreamHandle,
} from "./wasm-core.js";

type NetDatagramEvents = Parameters<NonNullable<NetBackend["udp"]>>[1];
type NetDatagramSocket = ReturnType<NonNullable<NetBackend["udp"]>>;

/** Maximum bytes buffered while classifying a denied HTTP/1.x first flight or inspecting SNI. */
const MAX_INSPECT_BUFFER_BYTES = 16 * 1024;

/** Maximum TCP slice size used when pacing against a token-bucket bandwidth limiter. */
const RATE_LIMIT_SLICE_BYTES = 1460;

/** Poll interval in ms when pacing a rate-limited TCP write queue. */
const RATE_LIMIT_RETRY_MS = 20;

/** DNS record type constants (RFC 1035). */
const DNS_TYPE_A = 1;
const DNS_TYPE_AAAA = 28;

/** Options for [`wrapNetBackendWithWasmNetwork`]. */
export interface WasmNetworkWrapOptions {
  /**
   * Set to `true` when `inner` is the synthetic Wisp backend (`wispBackend()`
   * without a custom DNS resolver), which hands out `198.18.0.0/15` placeholder IPs
   * mapped internally to guest domain names.
   */
  syntheticWispIps?: boolean;

  /** Callback triggered when a secret leak matches `violationAction: "block-and-terminate"`. */
  onTerminate?: () => void;
}

function nowMs(): number {
  return typeof performance !== "undefined" && typeof performance.now === "function"
    ? performance.now()
    : Date.now();
}

function isSyntheticWispIpv4(ip: string): boolean {
  const parts = ip.split(".");
  if (parts.length !== 4) return false;
  const a = Number(parts[0]);
  const b = Number(parts[1]);
  return a === 198 && (b === 18 || b === 19);
}

function isIpLiteral(host: string): boolean {
  if (host.includes(":")) return true;
  const parts = host.split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d+$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}

function isUnspecifiedIp(host: string): boolean {
  return host === "0.0.0.0" || host === "::" || host === "0:0:0:0:0:0:0:0";
}

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  if (a.length === 0) return b;
  if (b.length === 0) return a;
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function createClosedConnection(events: NetConnectionEvents, error: Error | null): NetConnection {
  queueMicrotask(() => {
    events.onClose(error);
  });
  return {
    buffered: 0,
    write() {},
    end() {},
    pause() {},
    resume() {},
    destroy() {},
  };
}

function createHttpDenyConnection(
  session: WasmNetworkSessionHandle,
  logicalHost: string,
  events: NetConnectionEvents,
  onDone: () => void,
  isFreed: () => boolean,
  activeClosers: Set<() => void>,
): NetConnection {
  let closed = false;
  let inspected: Uint8Array = new Uint8Array(0);

  const finish = (err: Error | null) => {
    if (closed) return;
    closed = true;
    activeClosers.delete(forceClose);
    onDone();
    events.onClose(err);
  };
  const forceClose = () => finish(new Error("network session closed"));
  activeClosers.add(forceClose);

  queueMicrotask(() => {
    if (!closed && !isFreed()) events.onConnect();
  });

  return {
    buffered: 0,
    write(chunk: Uint8Array) {
      if (closed || isFreed()) return;
      inspected = concatBytes(inspected, chunk);
      const response = session.buildHttpDenyResponse(inspected, logicalHost);
      if (response) {
        events.onData(response);
        events.onEnd();
        finish(null);
        return;
      }
      if (inspected.length >= MAX_INSPECT_BUFFER_BYTES || inspected.includes(0x0a)) {
        finish(new Error(`network policy denied egress to ${logicalHost}`));
      }
    },
    end() {
      if (closed || isFreed()) return;
      const response = session.buildHttpDenyResponse(inspected, logicalHost);
      if (response) {
        events.onData(response);
        events.onEnd();
        finish(null);
      } else {
        finish(new Error(`network policy denied egress to ${logicalHost}`));
      }
    },
    pause() {},
    resume() {},
    destroy() {
      finish(null);
    },
  };
}

/**
 * Send one RFC 1035 DNS UDP query through `udpFactory` and filter/cache the reply in Rust.
 */
function queryNameserverUdp(
  udpFactory: NonNullable<NetBackend["udp"]>,
  session: WasmNetworkSessionHandle,
  nameserver: { host: string; port: number },
  name: string,
  qtype: number,
  queryId: number,
  timeoutMs: number,
  isFreed: () => boolean,
  activeClosers: Set<() => void>,
): Promise<string[] | null> {
  return new Promise((resolve) => {
    let settled = false;
    let handle: NetDatagramSocket | null = null;
    let timer: ReturnType<typeof setTimeout> | null = null;

    const finish = (result: string[] | null) => {
      if (settled) return;
      settled = true;
      activeClosers.delete(cancelQuery);
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      try {
        handle?.close();
      } catch {
        // Ignore close errors on already-closed sockets.
      }
      resolve(result);
    };
    const cancelQuery = () => finish(null);
    if (isFreed()) {
      finish(null);
      return;
    }
    activeClosers.add(cancelQuery);

    let queryWire: Uint8Array;
    try {
      queryWire = session.buildDnsQuery(queryId, name, qtype);
    } catch {
      finish([]);
      return;
    }

    timer = setTimeout(() => finish(null), Math.max(200, timeoutMs));

    try {
      handle = udpFactory(nameserver, {
        onMessage(packet) {
          if (settled || isFreed()) return;
          try {
            const parsed = session.parseAndFilterDnsResponse(name, queryId, packet);
            finish(parsed.ips);
          } catch {
            // Ignore unrelated or malformed UDP packets until timeout.
          }
        },
        onClose() {
          finish(null);
        },
      });
      handle.send(queryWire);
    } catch {
      finish(null);
    }
  });
}

/**
 * Wrap any Wasm [`NetBackend`] (Browser Wisp `wispBackend`, Node `direct`, or custom)
 * with the Rust `crates/network` (`core` feature) [`WasmNetworkSessionHandle`].
 */
export function wrapNetBackendWithWasmNetwork(
  inner: NetBackend,
  session: WasmNetworkSessionHandle,
  opts: WasmNetworkWrapOptions = {},
): NetBackend {
  const syntheticIpToDomain = new Map<string, string>();
  const activeClosers = new Set<() => void>();
  const proxyTarget = session.outboundProxy();
  const hasSecrets = session.hasSecrets();
  const dnsConfig = session.dnsConfig();
  let nextDnsQueryId = Math.floor(Math.random() * 0xffff) || 1;
  let freed = false;

  const takeRateLimitedSlice = (
    direction: "egress" | "ingress",
    queue: Uint8Array[],
  ): Uint8Array | null => {
    while (queue.length > 0 && queue[0]!.length === 0) {
      queue.shift();
    }
    if (queue.length === 0 || freed) return null;
    const next = queue[0]!;
    let sliceLen = Math.min(next.length, RATE_LIMIT_SLICE_BYTES);
    const now = nowMs();
    while (sliceLen > 0) {
      if (session.checkRateLimit(direction, sliceLen, 1, now)) {
        if (sliceLen === next.length) {
          return queue.shift()!;
        }
        const slice = next.subarray(0, sliceLen);
        queue[0] = next.subarray(sliceLen);
        return slice;
      }
      if (sliceLen === 1) break;
      sliceLen = Math.floor(sliceLen / 2);
    }
    return null;
  };

  const allocDnsId = (): number => {
    nextDnsQueryId = ((nextDnsQueryId + 1) & 0xffff) || 1;
    return nextDnsQueryId;
  };

  /**
   * Open a direct or outbound-proxied TCP connection, optionally wrapping the stream in
   * `WasmTlsMitmStream` (for intercepted TLS) or `WasmSecretStream` (for plain HTTP).
   *
   * Caller owns acquiring the TCP slot and passing `releaseSlot`.
   */
  const openDirectOrProxied = (
    dialHost: string,
    dialPort: number,
    logicalHost: string,
    logicalPort: number,
    events: NetConnectionEvents,
    releaseSlot: () => void,
    preBufferedWrites: Uint8Array[] = [],
    tlsMitmSni: string | null = null,
    suppressInitialConnect = false,
  ): NetConnection => {
    let closed = false;
    let secretStream: WasmSecretStreamHandle | null = null;
    let tlsMitm: WasmTlsMitmStreamHandle | null = null;
    let handshake: WasmProxyHandshakeHandle | null = null;
    let tunnelReady = proxyTarget === null;
    let pendingEnd = false;
    let upstreamEnded = false;
    let rateTimer: ReturnType<typeof setTimeout> | null = null;
    const pendingWrites: Uint8Array[] = [...preBufferedWrites];
    const MAX_INGRESS_QUEUE_BYTES = 4 * 1024 * 1024;
    let ingressRateTimer: ReturnType<typeof setTimeout> | null = null;
    let ingressPaused = false;
    let guestPaused = false;
    let upstreamPaused = false;
    let pendingUpstreamEnd = false;
    let pendingUpstreamClose = false;
    let ingressQueuedBytes = 0;
    const ingressQueue: Uint8Array[] = [];
    let upstream: NetConnection | null = null;

    const pauseUpstream = () => {
      if (!upstreamPaused) {
        upstreamPaused = true;
        upstream?.pause();
      }
    };

    const resumeUpstream = () => {
      if (upstreamPaused && !guestPaused && !ingressPaused) {
        upstreamPaused = false;
        upstream?.resume();
      }
    };

    const writeUpstream = (data: Uint8Array) => {
      if (!upstream || closed || upstreamEnded || data.length === 0) return;
      upstream.write(data);
    };

    const endUpstream = () => {
      if (!upstream || closed || upstreamEnded) return;
      upstreamEnded = true;
      upstream.end();
    };

    const cleanup = () => {
      if (rateTimer !== null) {
        clearTimeout(rateTimer);
        rateTimer = null;
      }
      if (ingressRateTimer !== null) {
        clearTimeout(ingressRateTimer);
        ingressRateTimer = null;
      }
      ingressQueue.length = 0;
      ingressQueuedBytes = 0;
      if (handshake) {
        handshake.free();
        handshake = null;
      }
      if (tlsMitm) {
        tlsMitm.free();
        tlsMitm = null;
      }
      if (secretStream) {
        secretStream.free();
        secretStream = null;
      }
    };

    const closeAll = (err: Error | null) => {
      if (closed) return;
      closed = true;
      activeClosers.delete(forceClose);
      cleanup();
      releaseSlot();
      upstream?.destroy();
      events.onClose(err);
    };
    const forceClose = () => closeAll(new Error("network session closed"));

    const ipArg = isIpLiteral(dialHost) ? dialHost : "0.0.0.0";
    if (tlsMitmSni !== null) {
      try {
        tlsMitm = session.openTlsMitmStream(tlsMitmSni, ipArg, logicalPort);
      } catch (err) {
        cleanup();
        releaseSlot();
        return createClosedConnection(events, err instanceof Error ? err : new Error(String(err)));
      }
    } else if (hasSecrets) {
      secretStream = session.openSecretStream(logicalHost, ipArg, logicalPort);
    }

    if (proxyTarget) {
      try {
        handshake = session.openProxyHandshake(logicalHost, logicalPort);
      } catch (err) {
        cleanup();
        releaseSlot();
        return createClosedConnection(events, err instanceof Error ? err : new Error(String(err)));
      }
    }

    activeClosers.add(forceClose);

    const forwardGuestBytes = (chunk: Uint8Array): boolean => {
      if (!upstream || closed) return false;

      if (tlsMitm) {
        let step;
        try {
          step = tlsMitm.feedGuestTls(chunk);
        } catch (err) {
          closeAll(err instanceof Error ? err : new Error(String(err)));
          return false;
        }
        if (step.toGuest.length > 0) {
          events.onData(step.toGuest);
        }
        if (step.action !== "allow") {
          events.onEnd();
          if (step.action === "block_and_terminate") {
            opts.onTerminate?.();
          }
          closeAll(
            new Error(
              `HTTPS request to ${logicalHost}:${logicalPort} blocked by secret policy (${step.action})`,
            ),
          );
          return false;
        }
        if (step.toUpstream.length > 0) {
          writeUpstream(step.toUpstream);
        }
        if (step.peerClosed) {
          const alert = tlsMitm.closeGuest();
          if (alert.length > 0) writeUpstream(alert);
        }
        return true;
      }

      if (!secretStream) {
        writeUpstream(chunk);
        return true;
      }

      const step = secretStream.processGuestBytes(chunk);
      if (step.action === "forward") {
        if (step.data && step.data.length > 0) {
          writeUpstream(step.data);
        }
        return true;
      }

      if (step.denyResponse && step.denyResponse.length > 0) {
        events.onData(step.denyResponse);
        events.onEnd();
      }
      if (step.action === "block_and_terminate") {
        opts.onTerminate?.();
      }
      closeAll(
        new Error(`request to ${logicalHost}:${logicalPort} blocked by secret policy (${step.action})`),
      );
      return false;
    };

    const scheduleRateFlush = () => {
      if (closed || freed || rateTimer !== null) return;
      rateTimer = setTimeout(() => {
        rateTimer = null;
        flushPendingToTunnel();
      }, RATE_LIMIT_RETRY_MS);
    };

    const flushPendingToTunnel = () => {
      if (!upstream || closed || freed || !tunnelReady) return;
      while (pendingWrites.length > 0) {
        const slice = takeRateLimitedSlice("egress", pendingWrites);
        if (!slice) {
          if (pendingWrites.length > 0) scheduleRateFlush();
          return;
        }
        if (!forwardGuestBytes(slice)) return;
      }
      if (pendingEnd) {
        pendingEnd = false;
        if (tlsMitm) {
          const alert = tlsMitm.closeGuest();
          if (alert.length > 0) writeUpstream(alert);
        } else {
          endUpstream();
        }
      }
    };

    const beginActiveStream = () => {
      if (!suppressInitialConnect) {
        events.onConnect();
      }
      if (tlsMitm && upstream) {
        const clientHello = tlsMitm.takeInitialUpstreamBytes();
        if (clientHello.length > 0) {
          writeUpstream(clientHello);
        }
      }
      flushPendingToTunnel();
    };

    const applyUpstreamChunk = (chunk: Uint8Array) => {
      if (closed || chunk.length === 0) return;

      if (tlsMitm) {
        let step;
        try {
          step = tlsMitm.feedUpstreamTls(chunk);
        } catch (err) {
          closeAll(err instanceof Error ? err : new Error(String(err)));
          return;
        }
        if (step.toUpstream.length > 0) {
          writeUpstream(step.toUpstream);
        }
        if (step.toGuest.length > 0) {
          events.onData(step.toGuest);
        }
        if (step.peerClosed) {
          events.onEnd();
        }
        return;
      }

      secretStream?.observeUpstream(chunk);
      events.onData(chunk);
    };

    const finishUpstreamEnd = () => {
      if (closed) return;
      if (tlsMitm) {
        const alert = tlsMitm.closeUpstream();
        if (alert.length > 0) events.onData(alert);
      }
      events.onEnd();
    };

    const scheduleIngressFlush = () => {
      if (closed || freed || guestPaused || ingressRateTimer !== null) return;
      ingressRateTimer = setTimeout(() => {
        ingressRateTimer = null;
        flushIngressQueue();
      }, RATE_LIMIT_RETRY_MS);
    };

    const flushIngressQueue = () => {
      if (closed || freed || guestPaused) return;
      while (ingressQueue.length > 0) {
        if (guestPaused) return;
        const slice = takeRateLimitedSlice("ingress", ingressQueue);
        if (!slice) {
          if (ingressQueue.length > 0) {
            ingressPaused = true;
            pauseUpstream();
            scheduleIngressFlush();
          }
          return;
        }
        ingressQueuedBytes -= slice.length;
        if (ingressQueue.length === 0) {
          ingressPaused = false;
        }
        applyUpstreamChunk(slice);
        if (closed || freed || guestPaused) return;
      }
      ingressPaused = false;
      resumeUpstream();
      if (pendingUpstreamEnd) {
        pendingUpstreamEnd = false;
        finishUpstreamEnd();
        if (closed || freed || guestPaused) return;
      }
      if (pendingUpstreamClose) {
        pendingUpstreamClose = false;
        closed = true;
        activeClosers.delete(forceClose);
        cleanup();
        releaseSlot();
        events.onClose(null);
      }
    };

    const deliverUpstreamBytes = (chunk: Uint8Array) => {
      if (closed || freed || chunk.length === 0) return;
      if (!guestPaused && ingressQueue.length === 0 && chunk.length <= RATE_LIMIT_SLICE_BYTES) {
        if (session.checkRateLimit("ingress", chunk.length, 1, nowMs())) {
          applyUpstreamChunk(chunk);
          return;
        }
      }
      if (ingressQueuedBytes + chunk.length > MAX_INGRESS_QUEUE_BYTES) {
        closeAll(new Error("ingress rate-limit buffer exceeded"));
        return;
      }
      ingressQueue.push(new Uint8Array(chunk));
      ingressQueuedBytes += chunk.length;
      if (!guestPaused) {
        flushIngressQueue();
      }
    };

    const connectTarget = proxyTarget
      ? { host: proxyTarget.host, port: proxyTarget.port }
      : { host: dialHost, port: dialPort };

    upstream = inner.connect(connectTarget, {
      onConnect() {
        if (closed) return;
        if (handshake) {
          const initial = handshake.takeInitialBytes();
          if (initial.length > 0) upstream?.write(initial);
          return;
        }
        beginActiveStream();
      },
      onData(chunk) {
        if (closed) return;
        if (handshake && !tunnelReady) {
          try {
            const step = handshake.feed(chunk);
            if (step.status === "send" && step.bytes && step.bytes.length > 0) {
              upstream?.write(step.bytes);
              return;
            }
            if (step.status === "connected") {
              tunnelReady = true;
              handshake.free();
              handshake = null;
              beginActiveStream();
              if (step.bytes && step.bytes.length > 0 && !closed) {
                deliverUpstreamBytes(step.bytes);
              }
            }
          } catch (err) {
            closeAll(err instanceof Error ? err : new Error(String(err)));
          }
          return;
        }

        deliverUpstreamBytes(chunk);
      },
      onEnd() {
        if (closed || freed) return;
        if (!tunnelReady) {
          closeAll(new Error("outbound proxy closed connection before completing handshake"));
          return;
        }
        if (ingressQueue.length > 0 || guestPaused) {
          pendingUpstreamEnd = true;
          return;
        }
        finishUpstreamEnd();
      },
      onDrain() {
        if (!closed && !freed && tunnelReady) events.onDrain();
      },
      onClose(err) {
        if (closed) return;
        if (err === null && tunnelReady && (ingressQueue.length > 0 || guestPaused)) {
          pendingUpstreamClose = true;
          return;
        }
        closed = true;
        activeClosers.delete(forceClose);
        cleanup();
        releaseSlot();
        events.onClose(
          !tunnelReady && !err
            ? new Error("outbound proxy closed connection before completing handshake")
            : err,
        );
      },
    });

    return {
      get buffered() {
        let queued = 0;
        for (const chunk of pendingWrites) queued += chunk.length;
        return queued + (upstream?.buffered ?? 0);
      },
      write(chunk: Uint8Array) {
        if (closed) return;
        pendingWrites.push(new Uint8Array(chunk));
        if (tunnelReady && rateTimer === null) {
          flushPendingToTunnel();
        }
      },
      end() {
        if (closed) return;
        pendingEnd = true;
        if (tunnelReady && pendingWrites.length === 0 && rateTimer === null) {
          pendingEnd = false;
          if (tlsMitm) {
            const alert = tlsMitm.closeGuest();
            if (alert.length > 0) writeUpstream(alert);
          } else {
            endUpstream();
          }
        }
      },
      pause() {
        guestPaused = true;
        if (ingressRateTimer !== null) {
          clearTimeout(ingressRateTimer);
          ingressRateTimer = null;
        }
        pauseUpstream();
      },
      resume() {
        if (!guestPaused) return;
        guestPaused = false;
        if (closed || freed) return;
        if (ingressQueue.length > 0 || pendingUpstreamEnd || pendingUpstreamClose) {
          flushIngressQueue();
        }
        if (!closed && !freed) {
          resumeUpstream();
        }
      },
      destroy() {
        closeAll(null);
      },
    };
  };

  /**
   * Peek the guest's first flight to extract TLS ClientHello SNI for either deferred SNI
   * policy evaluation (`requireSniPolicy === true`) or inline TLS MITM interception.
   */
  const openSniInspectConnection = (
    dialHost: string,
    dialPort: number,
    logicalHost: string,
    events: NetConnectionEvents,
    releaseSlot: () => void,
    requireSniPolicy: boolean,
  ): NetConnection => {
    let closed = false;
    let active: NetConnection | null = null;
    let firstFlight: Uint8Array = new Uint8Array(0);
    let pendingEnd = false;

    const closeSni = (err: Error | null) => {
      if (closed) return;
      closed = true;
      activeClosers.delete(forceCloseSni);
      if (active) {
        active.destroy();
      } else {
        releaseSlot();
        events.onClose(err);
      }
    };
    const forceCloseSni = () => closeSni(new Error("network session closed"));
    activeClosers.add(forceCloseSni);

    const failDenied = (hostLabel: string) => {
      if (closed) return;
      if (!freed && session.httpDenyResponseEnabled()) {
        const resp = session.buildHttpDenyResponse(firstFlight, hostLabel);
        if (resp) {
          events.onData(resp);
          events.onEnd();
          closed = true;
          activeClosers.delete(forceCloseSni);
          releaseSlot();
          events.onClose(null);
          return;
        }
      }
      closed = true;
      activeClosers.delete(forceCloseSni);
      releaseSlot();
      events.onClose(new Error(`network policy denied egress to ${hostLabel}:${dialPort}`));
    };

    const promoteToActive = (resolvedHost: string, mitmSni: string | null) => {
      const buffered = firstFlight;
      firstFlight = new Uint8Array(0);
      activeClosers.delete(forceCloseSni);
      // Guest already received onConnect() to elicit ClientHello; suppress duplicate onConnect().
      active = openDirectOrProxied(
        dialHost,
        dialPort,
        resolvedHost,
        dialPort,
        {
          onConnect() {},
          onData: (d) => events.onData(d),
          onEnd: () => events.onEnd(),
          onDrain: () => events.onDrain(),
          onClose: (e) => {
            closed = true;
            events.onClose(e);
          },
        },
        releaseSlot,
        [buffered],
        mitmSni,
        true,
      );
      if (pendingEnd) {
        pendingEnd = false;
        active.end();
      }
    };

    queueMicrotask(() => {
      if (!closed && !active) events.onConnect();
    });

    return {
      get buffered() {
        return active ? active.buffered : firstFlight.length;
      },
      write(chunk: Uint8Array) {
        if (closed || freed) return;
        if (active) {
          active.write(chunk);
          return;
        }

        firstFlight = concatBytes(firstFlight, chunk);
        const sniEval = session.evaluateSni(dialHost, dialPort, firstFlight);
        if (sniEval.decision === "need_more" && firstFlight.length < MAX_INSPECT_BUFFER_BYTES) {
          return;
        }

        if (requireSniPolicy && sniEval.decision !== "allow") {
          failDenied(sniEval.sni ?? logicalHost);
          return;
        }

        const resolvedHost = sniEval.sni ?? logicalHost;
        const mitmSni =
          sniEval.sni && session.shouldInterceptTls(sniEval.sni, dialPort) ? sniEval.sni : null;
        promoteToActive(resolvedHost, mitmSni);
      },
      end() {
        if (closed || freed) return;
        if (active) {
          active.end();
          return;
        }
        pendingEnd = true;
        if (requireSniPolicy) {
          failDenied(logicalHost);
        } else {
          promoteToActive(logicalHost, null);
        }
      },
      pause() {
        active?.pause();
      },
      resume() {
        active?.resume();
      },
      destroy() {
        closeSni(null);
      },
    };
  };

  /**
   * Open an RFC 1928 SOCKS5 `UDP ASSOCIATE` relay session backed by a TCP control channel
   * plus a UDP relay socket, framing/unframing every datagram through Rust.
   */
  const openSocks5UdpRelay = (
    udpFactory: NonNullable<NetBackend["udp"]>,
    logicalHost: string,
    logicalPort: number,
    events: NetDatagramEvents,
    releaseSlot: () => void,
  ): NetDatagramSocket => {
    let closed = false;
    let associated = false;
    let control: NetConnection | null = null;
    let relayUdp: NetDatagramSocket | null = null;
    let hs: WasmProxyHandshakeHandle | null = null;
    const pendingPayloads: Uint8Array[] = [];

    const closeAll = (err: Error | null = null) => {
      if (closed) return;
      closed = true;
      activeClosers.delete(forceCloseRelay);
      if (hs) {
        hs.free();
        hs = null;
      }
      try {
        relayUdp?.close();
      } catch {
        // ignore
      }
      relayUdp = null;
      try {
        control?.destroy();
      } catch {
        // ignore
      }
      control = null;
      releaseSlot();
      events.onClose(err);
    };
    const forceCloseRelay = () => closeAll(new Error("network session closed"));
    activeClosers.add(forceCloseRelay);

    try {
      hs = session.openSocks5UdpHandshake();
    } catch (err) {
      queueMicrotask(() => closeAll(err instanceof Error ? err : new Error(String(err))));
      return { send() {}, close() { closeAll(); } };
    }

    const sendFramed = (payload: Uint8Array) => {
      if (closed || freed || !relayUdp) return;
      if (!session.checkRateLimit("egress", payload.length, 1, nowMs())) {
        return;
      }
      try {
        const framed = session.encodeSocks5UdpDatagram(logicalHost, logicalPort, payload);
        relayUdp.send(framed);
      } catch (err) {
        closeAll(err instanceof Error ? err : new Error(String(err)));
      }
    };

    control = inner.connect(
      { host: proxyTarget!.host, port: proxyTarget!.port },
      {
        onConnect() {
          if (closed || freed || !hs) return;
          const init = hs.takeInitialBytes();
          if (init.length > 0) control?.write(init);
        },
        onData(chunk) {
          if (closed || freed || !hs || associated) return;
          try {
            const step = hs.feed(chunk);
            if (step.status === "send" && step.bytes && step.bytes.length > 0) {
              control?.write(step.bytes);
              return;
            }
            if (step.status === "connected") {
              associated = true;
              hs.free();
              hs = null;
              const rawHost = step.boundHost ?? proxyTarget!.host;
              const relayHost = isUnspecifiedIp(rawHost) ? proxyTarget!.host : rawHost;
              const relayPort = step.boundPort ?? proxyTarget!.port;

              relayUdp = udpFactory(
                { host: relayHost, port: relayPort },
                {
                  onMessage(datagram) {
                    if (closed || freed) return;
                    try {
                      const decoded = session.decodeSocks5UdpDatagram(datagram);
                      if (!session.checkRateLimit("ingress", decoded.payload.length, 1, nowMs())) {
                        return;
                      }
                      events.onMessage(decoded.payload);
                    } catch {
                      // Drop malformed SOCKS5 UDP datagrams.
                    }
                  },
                  onClose(err) {
                    closeAll(err);
                  },
                },
              );

              while (pendingPayloads.length > 0 && !closed) {
                sendFramed(pendingPayloads.shift()!);
              }
            }
          } catch (err) {
            closeAll(err instanceof Error ? err : new Error(String(err)));
          }
        },
        onEnd() {
          closeAll(new Error("SOCKS5 UDP control connection closed"));
        },
        onDrain() {},
        onClose(err) {
          closeAll(err ?? new Error("SOCKS5 UDP control connection closed"));
        },
      },
    );

    return {
      send(data: Uint8Array) {
        if (closed) return;
        if (!associated) {
          pendingPayloads.push(new Uint8Array(data));
          return;
        }
        sendFramed(data);
      },
      close() {
        closeAll();
      },
    };
  };

  return {
    async lookup(name: string): Promise<string[]> {
      if (freed || !session.checkDnsName(name)) {
        return [];
      }

      // When explicit DNS nameservers are configured and UDP is available, resolve directly
      // over RFC 1035 UDP queries (bypassing synthetic Wisp placeholders and enforcing full
      // DNS rebind protection + IP policy filtering in Rust).
      if (dnsConfig.nameservers.length > 0 && inner.udp) {
        const collected: string[] = [];
        const seen = new Set<string>();

        for (const ns of dnsConfig.nameservers) {
          const [v4, v6] = await Promise.all([
            queryNameserverUdp(
              inner.udp,
              session,
              ns,
              name,
              DNS_TYPE_A,
              allocDnsId(),
              dnsConfig.queryTimeoutMs,
              () => freed,
              activeClosers,
            ),
            queryNameserverUdp(
              inner.udp,
              session,
              ns,
              name,
              DNS_TYPE_AAAA,
              allocDnsId(),
              dnsConfig.queryTimeoutMs,
              () => freed,
              activeClosers,
            ),
          ]);
          if (freed) return [];

          const responded = v4 !== null || v6 !== null;
          for (const ip of [...(v4 ?? []), ...(v6 ?? [])]) {
            if (!seen.has(ip)) {
              seen.add(ip);
              collected.push(ip);
            }
          }
          if (responded) break;
        }

        return collected;
      }

      const addrs = inner.lookup ? await inner.lookup(name) : [];
      if (freed || addrs.length === 0) return [];

      if (opts.syntheticWispIps && addrs.every(isSyntheticWispIpv4)) {
        const normalized = name.trim().replace(/\.+$/, "").toLowerCase();
        for (const ip of addrs) {
          syntheticIpToDomain.set(ip, normalized);
          session.cacheSyntheticDnsBinding(normalized, ip);
        }
        return addrs;
      }

      return session.filterAndCacheDnsIps(name, addrs);
    },

    connect(addr: { host: string; port: number }, events: NetConnectionEvents): NetConnection {
      if (freed) {
        return createClosedConnection(events, new Error("network session closed"));
      }
      const logicalHost = syntheticIpToDomain.get(addr.host) ?? addr.host;
      const evalRes = session.evaluateConnect(logicalHost, addr.port, "tcp");

      if (!session.acquireTcpSlot()) {
        return createClosedConnection(
          events,
          new Error(`TCP connection limit reached for ${logicalHost}:${addr.port}`),
        );
      }
      let slotReleased = false;
      const releaseSlot = () => {
        if (slotReleased) return;
        slotReleased = true;
        if (!freed) session.releaseTcpSlot();
      };

      if (evalRes.decision === "deny") {
        if (evalRes.httpDenyEnabled) {
          return createHttpDenyConnection(
            session,
            logicalHost,
            events,
            releaseSlot,
            () => freed,
            activeClosers,
          );
        }
        releaseSlot();
        return createClosedConnection(
          events,
          new Error(`network policy denied egress to ${logicalHost}:${addr.port}`),
        );
      }

      if (evalRes.decision === "defer_until_hostname") {
        return openSniInspectConnection(addr.host, addr.port, logicalHost, events, releaseSlot, true);
      }

      if (session.isInterceptedTlsPort(addr.port)) {
        return openSniInspectConnection(
          addr.host,
          addr.port,
          logicalHost,
          events,
          releaseSlot,
          false,
        );
      }

      return openDirectOrProxied(addr.host, addr.port, logicalHost, addr.port, events, releaseSlot);
    },

    udp: inner.udp
      ? (addr, events) => {
          if (freed) {
            queueMicrotask(() => events.onClose(new Error("network session closed")));
            return { send() {}, close() {} };
          }
          const logicalHost = syntheticIpToDomain.get(addr.host) ?? addr.host;
          const evalRes = session.evaluateConnect(logicalHost, addr.port, "udp");
          if (evalRes.decision !== "allow") {
            queueMicrotask(() => {
              events.onClose(
                Object.assign(
                  new Error(`network policy denied UDP egress to ${logicalHost}:${addr.port}`),
                  { code: "ECONNREFUSED" },
                ),
              );
            });
            return { send() {}, close() {} };
          }

          if (!session.acquireUdpSlot()) {
            queueMicrotask(() => {
              events.onClose(
                new Error(`UDP connection limit reached for ${logicalHost}:${addr.port}`),
              );
            });
            return { send() {}, close() {} };
          }
          let slotReleased = false;
          const releaseSlot = () => {
            if (slotReleased) return;
            slotReleased = true;
            if (!freed) session.releaseUdpSlot();
          };

          if (proxyTarget?.kind === "socks5") {
            return openSocks5UdpRelay(inner.udp!, logicalHost, addr.port, events, releaseSlot);
          }

          let closed = false;
          const forceCloseUdp = () => {
            if (closed) return;
            closed = true;
            activeClosers.delete(forceCloseUdp);
            releaseSlot();
            raw.close();
          };
          const raw = inner.udp!(addr, {
            onMessage(packet) {
              if (closed || freed) return;
              if (!session.checkRateLimit("ingress", packet.length, 1, nowMs())) {
                return;
              }
              events.onMessage(packet);
            },
            onClose(err) {
              if (closed) return;
              closed = true;
              activeClosers.delete(forceCloseUdp);
              releaseSlot();
              events.onClose(err);
            },
          });
          activeClosers.add(forceCloseUdp);

          return {
            send(data: Uint8Array) {
              if (closed || freed) return;
              if (!session.checkRateLimit("egress", data.length, 1, nowMs())) {
                return;
              }
              raw.send(data);
            },
            close() {
              if (closed) return;
              closed = true;
              activeClosers.delete(forceCloseUdp);
              releaseSlot();
              raw.close();
            },
          };
        }
      : undefined,

    close() {
      if (!freed) {
        freed = true;
        for (const closeConn of Array.from(activeClosers)) {
          try {
            closeConn();
          } catch {
            // Ignore shutdown errors on individual sockets.
          }
        }
        activeClosers.clear();
        session.free();
      }
      inner.close?.();
    },
  };
}
