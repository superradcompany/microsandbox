import { ClientError } from "./error.js";
import type { ByteTransport } from "./transport.js";

/** Duplex Web Streams surface (e.g. unkernel VsockConnection, TransformStream pairs). */
export type WebStreamLike = {
  readonly readable: ReadableStream<Uint8Array>;
  readonly writable: WritableStream<Uint8Array>;
  close?: () => void | Promise<void>;
};

/** Ordered byte transport over standard Web Streams; works in Node, browsers, and mobile WebViews. */
export class WebStreamTransport implements ByteTransport {
  private readonly reader: ReadableStreamDefaultReader<Uint8Array>;
  private readonly writer: WritableStreamDefaultWriter<Uint8Array>;
  private remainder?: Uint8Array;
  private offset = 0;
  private reading = false;
  private closed = false;

  constructor(private readonly stream: WebStreamLike) {
    this.reader = stream.readable.getReader();
    this.writer = stream.writable.getWriter();
  }

  async read(maxBytes: number): Promise<Uint8Array | null> {
    if (!Number.isSafeInteger(maxBytes) || maxBytes < 1) throw new ClientError("invalid_options");
    if (this.reading) throw new ClientError("receiving");
    this.reading = true;
    try {
      for (;;) {
        if (this.remainder) {
          const end = Math.min(this.remainder.length, this.offset + maxBytes);
          const slice = this.remainder.subarray(this.offset, end);
          this.offset = end;
          if (this.offset === this.remainder.length) {
            this.remainder = undefined;
            this.offset = 0;
          }
          return slice;
        }
        if (this.closed) return null;
        let next: ReadableStreamReadResult<Uint8Array>;
        try { next = await this.reader.read(); }
        catch {
          if (this.closed) return null;
          throw new ClientError("io");
        }
        if (next.done) return null;
        if (next.value.length === 0) continue;
        this.remainder = next.value;
        this.offset = 0;
      }
    } finally { this.reading = false; }
  }

  async write(bytes: Uint8Array): Promise<void> {
    if (this.closed) throw new ClientError("closed");
    try {
      await this.writer.ready;
      await this.writer.write(bytes);
    } catch {
      if (this.closed) throw new ClientError("closed");
      throw new ClientError("io");
    }
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.remainder = undefined;
    this.offset = 0;
    await Promise.allSettled([
      this.reader.cancel(),
      this.writer.close(),
      Promise.resolve().then(() => this.stream.close?.()),
    ]);
  }
}
