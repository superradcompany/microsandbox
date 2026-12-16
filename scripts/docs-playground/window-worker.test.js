import test from "node:test";
import assert from "node:assert/strict";
import { windowSession } from "./window-worker.js";

test("X11 messages preserve dialog owners and UTF-8 titles across stream chunks", async t => {
  const messages = [], writes = [];
  const previous = globalThis.postMessage;
  globalThis.postMessage = message => messages.push(message.frame);
  t.after(() => { globalThis.postMessage = previous; });

  const bytes = new TextEncoder().encode("window 12 3 4 200 180 0 5 Adie résumé 1\npaint 12 4 5 2 1 more\n");
  const split = bytes.indexOf(0xc3) + 1;
  const buffer = new Uint8ClampedArray(16);
  const guest = {
    async execStream(program, args) {
      assert.equal(program, "/usr/bin/start-windows");
      assert.deepEqual(args, ["3840", "3020", "2"]);
      return {
        takeStdin: () => ({ write: text => writes.push(text) }),
        async *[Symbol.asyncIterator]() {
          for (const data of [bytes.slice(0, split), bytes.slice(split)]) yield { kind: "stdout", data };
        },
      };
    },
    display: { frame: () => ({ data: buffer, width: 2, height: 2 }) },
  };
  const session = windowSession(guest, { workspace: { width: 3840, height: 3020, scale: 2 } });
  await session.run();
  assert.equal(messages[0].title, "résumé 1");
  assert.equal(messages[0].owner, 5);
  assert.equal(messages[1].more, true);
  assert.equal(messages[1].data.length, 8);
  assert.equal(messages[1].data.buffer, buffer.buffer);
  assert.deepEqual(writes, []);
  const painted = { type: "painted", pixels: messages[1].data };
  await session.receive(painted);
  await session.receive(painted);
  const command = { type: "window", id: 12 };
  await session.receive({ ...command, op: "geometry", bounds: [0, 4, 702, 600] });
  await session.receive({ ...command, op: "geometry", bounds: [0, 4, "22\nc 5", 1] });
  for (const op of ["focus", "minimize", "close"]) await session.receive({ ...command, op });
  assert.deepEqual(writes, ["a\n", "g 12 0 4 702 600\n", "f 12\n", "m 12\n", "c 12\n"]);
});
