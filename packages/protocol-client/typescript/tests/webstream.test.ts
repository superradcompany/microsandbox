import { describe, expect, it } from "vitest";
import { WebStreamTransport } from "../src/index.js";

function duplexPair() {
  const aToB = new TransformStream<Uint8Array, Uint8Array>(undefined, { highWaterMark: 16 }, { highWaterMark: 16 });
  const bToA = new TransformStream<Uint8Array, Uint8Array>(undefined, { highWaterMark: 16 }, { highWaterMark: 16 });
  let aClosed = false;
  let bClosed = false;
  return {
    a: { readable: bToA.readable, writable: aToB.writable, close() { aClosed = true; } },
    b: { readable: aToB.readable, writable: bToA.writable, close() { bClosed = true; } },
    closed: () => ({ aClosed, bClosed }),
  };
}

describe("Web Streams byte transport", () => {
  it("preserves fragmented/coalesced chunks, maxBytes slicing, and EOF boundaries", async () => {
    const pair = duplexPair();
    const client = new WebStreamTransport(pair.a);
    const peer = new WebStreamTransport(pair.b);

    await peer.write(new Uint8Array([1, 2, 3, 4, 5]));
    expect(await client.read(2)).toEqual(new Uint8Array([1, 2]));
    expect(await client.read(2)).toEqual(new Uint8Array([3, 4]));
    expect(await client.read(4)).toEqual(new Uint8Array([5]));

    await peer.close();
    expect(await client.read(1)).toBeNull();
    await client.close();
    expect(pair.closed()).toEqual({ aClosed: true, bClosed: true });
  });

  it("rejects concurrent reads and writes after close", async () => {
    const pair = duplexPair();
    const client = new WebStreamTransport(pair.a);

    const first = client.read(4);
    await expect(client.read(4)).rejects.toMatchObject({ code: "receiving" });
    await client.close();
    expect(await first).toBeNull();
    await expect(client.write(new Uint8Array([1]))).rejects.toMatchObject({ code: "closed" });
    await new WebStreamTransport(pair.b).close();
  });
});
