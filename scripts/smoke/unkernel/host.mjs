// Runtime-agnostic host bridge between an unkernel AF_VSOCK connection and
// @microsandbox/agent-client. Performs the one-shot agentd boot handshake
// (core.bootstrap -> core.init.resolved/ack -> core.ready), then presents a
// standard ByteTransport (with the 8-byte relay prologue + Ready frame) so
// AgentClient works unmodified in Node, browsers, and mobile WebViews.

import { decode, encode } from "cbor-x";
import { AgentClient, VsockTransport } from "@microsandbox/agent-client";
import { encodeFrame, readRawFrame } from "@microsandbox/protocol-client";

const BOOTSTRAP_PROTOCOL_VERSION = 12;

function encodeControlFrame(type, payload, id = 0, flags = 0) {
  const body = Uint8Array.from(encode({
    v: BOOTSTRAP_PROTOCOL_VERSION,
    t: type,
    p: Uint8Array.from(encode(payload)),
  }));
  return encodeFrame({ id, flags, body });
}

function decodeEnvelope(rawFrame) {
  const env = decode(rawFrame.body);
  return {
    id: rawFrame.id,
    flags: rawFrame.flags,
    version: env.v,
    type: env.t,
    payload: decode(env.p),
  };
}

/**
 * ByteTransport wrapper that replays a fixed prefix (8-byte relay prologue +
 * captured `core.ready` frame) before delegating reads/writes to the live
 * VsockTransport.
 */
class PrefixedByteTransport {
  #prefix;
  #offset = 0;
  #inner;

  constructor(prefix, inner) {
    this.#prefix = prefix;
    this.#inner = inner;
  }

  async read(maxBytes) {
    if (this.#offset < this.#prefix.length) {
      const end = Math.min(this.#prefix.length, this.#offset + maxBytes);
      const slice = this.#prefix.subarray(this.#offset, end);
      this.#offset = end;
      return slice;
    }
    return this.#inner.read(maxBytes);
  }

  write(bytes) {
    return this.#inner.write(bytes);
  }

  close() {
    return this.#inner.close();
  }
}

/**
 * Host controller for an `agentd` instance running inside `unkernel`.
 */
export class UnkernelAgentHost {
  #transport;
  #readyFrameBytes;
  #readyPayload;
  #initResolved;

  constructor(transport, readyFrameBytes, readyPayload, initResolved) {
    this.#transport = transport;
    this.#readyFrameBytes = readyFrameBytes;
    this.#readyPayload = readyPayload;
    this.#initResolved = initResolved;
  }

  get ready() {
    return this.#readyPayload;
  }

  get initResolved() {
    return this.#initResolved;
  }

  /**
   * Wait for `agentd` to connect on `listener`, send `bootstrap`, complete the
   * init handshake, and return once `core.ready` arrives.
   *
   * @param {{ accept(): Promise<import("@microsandbox/agent-client").VsockStreamLike> }} listener
   * @param {Record<string, unknown>} bootstrap Typed `GuestBootstrap` object.
   */
  static async bootstrap(listener, bootstrap) {
    const conn = await listener.accept();
    const transport = new VsockTransport(conn);

    // 1. Send typed one-shot GuestBootstrap (id=0, flags=0).
    await transport.write(encodeControlFrame("core.bootstrap", bootstrap, 0, 0));

    // 2. Drive the init handshake until core.ready arrives.
    let initResolved = null;
    for (;;) {
      const queued = await readRawFrame(transport);
      if (!queued) {
        throw new Error("agentd closed control vsock before sending core.ready");
      }
      const msg = decodeEnvelope(queued.frame);

      if (msg.type === "core.init.resolved") {
        initResolved = msg.payload;
        await transport.write(encodeControlFrame("core.init.ack", {}, 0, 0));
        continue;
      }

      if (msg.type === "core.error") {
        if (bootstrap.init_failure_ack) {
          await transport.write(encodeControlFrame("core.init.ack", { failure: true }, 0, 0));
        }
        throw new Error(`agentd startup failed: ${msg.payload?.message ?? JSON.stringify(msg.payload)}`);
      }

      if (msg.type === "core.ready") {
        const readyFrameBytes = encodeFrame(queued.frame);
        return new UnkernelAgentHost(transport, readyFrameBytes, msg.payload, initResolved);
      }

      throw new Error(`unexpected pre-ready message from agentd: ${msg.type}`);
    }
  }

  /**
   * Connect a standard `@microsandbox/agent-client` `AgentClient` to the booted guest.
   */
  async connectClient(options) {
    const prologue = new Uint8Array(8);
    const view = new DataView(prologue.buffer);
    view.setUint32(0, 1);
    view.setUint32(4, 0x7fffffff);

    const prefix = new Uint8Array(prologue.length + this.#readyFrameBytes.length);
    prefix.set(prologue, 0);
    prefix.set(this.#readyFrameBytes, prologue.length);

    return AgentClient.connectTransport(new PrefixedByteTransport(prefix, this.#transport), options);
  }

  async close() {
    await this.#transport.close();
  }
}
