import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { isMainThread, parentPort, Worker } from "node:worker_threads";
import { presets } from "./images.mjs";
import { profile } from "./performance.mjs";
import { promptDetector } from "./shell.js";
import { sessionClock, watchSession } from "./activity.js";

if (!isMainThread) {
  // Substitute only the browser message port and same-origin asset fetch.
  globalThis.self = globalThis;
  globalThis.location = new URL("../../docs/playground-assets/worker.mjs", import.meta.url);
  globalThis.fetch = async url => new Response(readFileSync(url));
  globalThis.postMessage = message => parentPort.postMessage(message);
  await import(location.href);
  parentPort.on("message", data => self.onmessage({ data }));
} else {
  test("a paused session keeps its remaining time and honors timer cancellation", async () => {
    const clock = sessionClock();
    const calls = [];
    clock.after(() => calls.push("before"), 20);
    clock.pause(true);
    const cancelled = clock.after(() => calls.push("cancelled"), 5);
    clock.after(() => calls.push("during"), 5);
    await delay(35);
    assert.deepEqual(calls, []);
    clock.cancel(cancelled);
    clock.pause(false);
    await delay(35);
    assert.deepEqual(calls, ["during", "before"]);
  });

  test("a hidden tab and a detached article must both return before any CPU resumes", t => {
    const doc = globalThis.document = new EventTarget();
    const win = globalThis.window = new EventTarget();
    t.after(() => { delete globalThis.document; delete globalThis.window; });
    doc.hidden = false;
    const root = Object.assign(new EventTarget(), { isConnected: true, querySelector: () => null });
    const control = new AbortController();
    const activity = watchSession(root, control.signal);
    const track = () => {
      const calls = [];
      activity.track({ postMessage: message => calls.push(message.paused), terminate: () => calls.push("stop") });
      return calls;
    };
    const first = track();
    doc.hidden = true;
    doc.dispatchEvent(new Event("visibilitychange"));
    const second = track();
    root.isConnected = false;
    root.dispatchEvent(new Event("msb-session-change"));
    doc.hidden = false;
    doc.dispatchEvent(new Event("visibilitychange"));
    assert.deepEqual(first, [true]);
    root.isConnected = true;
    root.dispatchEvent(new Event("msb-session-change"));
    win.dispatchEvent(new Event("pagehide"));
    win.dispatchEvent(new Event("pageshow"));
    control.abort();
    assert.deepEqual(first, [true, false, true, false, "stop"]);
    assert.deepEqual(second, first);
  });

  test("a Zsh prompt can span multiple terminal writes", () => {
    const ready = promptDetector();
    const bytes = text => new TextEncoder().encode(text);
    assert.equal(ready(bytes("~ ❯ \x1b[?2")), false);
    assert.equal(ready(bytes("004h")), true);
  });

  test("idle sessions stay paused across navigation and wake on the first keystroke", async t => {
    const doc = globalThis.document = new EventTarget();
    globalThis.window = new EventTarget();
    t.after(() => { delete globalThis.document; delete globalThis.window; });
    const root = Object.assign(new EventTarget(), { isConnected: true, querySelector: () => null });
    const control = new AbortController();
    const activity = watchSession(root, control.signal);
    const calls = [], indicator = [];
    activity.track({ postMessage: message => calls.push(message.paused), terminate() {} });
    activity.idleAfter(15, idle => indicator.push(idle));
    await delay(35);
    for (doc.hidden of [true, false]) doc.dispatchEvent(new Event("visibilitychange"));
    root.dispatchEvent(new Event("pointermove"));
    assert.deepEqual(calls, [true]);
    root.dispatchEvent(new Event("keydown"));
    assert.deepEqual(calls, [true, false]);
    await delay(35);
    assert.deepEqual(calls, [true, false, true]);
    control.abort();
    root.dispatchEvent(new Event("click"));
    assert.deepEqual(indicator, calls);
  });

  if (process.env.MSB_TEST_DEMOS === "1") {
    for (const image of Object.keys(presets)) {
      const disk = presets[image].disk ?? image;
      if (!existsSync(new URL("../../docs/playground-assets/" + disk + ".gz", import.meta.url))) continue;
      const graphical = image === "desktop" || image === "freedoom";
      const cli = !graphical && image !== "python";
      test("Playground · " + image, { timeout: 40000 }, async t => {
        const worker = new Worker(new URL(import.meta.url));
        t.after(() => worker.terminate());
        const size = graphical ? { width: 1024, height: 1024, dpi: 96,
          workspace: { width: 1280, height: 800, scale: 1, game: image === "freedoom" } } : undefined;
        let gameWindow;
        const measure = profile(t, worker, graphical ? 10 : 5);
        const decoder = new TextDecoder();
        let output = "";
        await new Promise((resolve, reject) => {
          worker.once("error", reject);
          worker.on("message", ({ type, frame, data, text }) => {
            if (type === "error") reject(new Error(text));
            if (frame?.op === "window" && frame.name === "freedoom") gameWindow = frame.id;
            if (type === "frame" && frame.op === "paint") {
              worker.postMessage({ type: "painted", pixels: frame.data }, [frame.data.buffer]);
              // xterm may draw first. Only the game's own surface proves it launched.
              if (!frame.more && (image !== "freedoom" || frame.id === gameWindow)) resolve();
            }
            if (type === "editor") resolve();
            if (type === "ready" && cli) {
              worker.postMessage({ type: "input", data: "echo $ZSH_VERSION; whence p10k\r" });
            }
            if (type === "output") {
              output += decoder.decode(data, { stream: true });
              if (/5\.9\r?\np10k\r?\n/.test(output)) resolve();
            }
          });
          worker.postMessage({ type: "start", image, rows: 20, cols: 100, size });
        });
        await measure();
      });
    }

    test("an active Linux process stops advancing and resumes in the same shell", { timeout: 30000 }, async t => {
      const worker = new Worker(new URL(import.meta.url));
      t.after(() => worker.terminate());
      let text = "", ready = false;
      const decoder = new TextDecoder();
      worker.on("message", msg => {
        if (msg.type === "output") text += decoder.decode(msg.data);
        if (msg.type === "ready") ready = true;
        if (msg.type === "error") assert.fail(msg.text);
      });
      const send = data => worker.postMessage(data);
      async function until(predicate) {
        for (let i = 0; i < 500 && !t.signal.aborted; i++) {
          if (predicate()) return;
          await delay(20);
        }
        assert.fail(text.slice(-400));
      }
      send({ type: "start", image: "alpine", rows: 20, cols: 100 });
      await until(() => ready);
      send({ type: "input", data: "echo $$ > original; for i in $(seq 1 15); do echo step$i; sleep .05; done; echo $$; cat original\r" });
      await until(() => text.includes("step2"));
      send({ type: "visibility", paused: true });
      await delay(100);
      const stopped = text;
      await delay(350);
      assert.equal(text, stopped);
      assert.doesNotMatch(stopped, /step15/);
      send({ type: "visibility", paused: false });
      await until(() => /step15\r?\n(\d+)\r?\n\1\r?\n/.test(text));

      // A timer-only pause would pass the sleep test but would still let
      // a compute-bound shell loop run. This loop never calls sleep.
      send({ type: "input", data: "i=0; while :; do i=$((i+1)); if [ $((i%200)) = 0 ]; then echo busy$i; fi; done\r" });
      await until(() => /busy\d+/.test(text));
      send({ type: "visibility", paused: true });
      await delay(100);
      const atPause = text.length;
      await delay(240);
      assert.equal(text.length, atPause);
      send({ type: "visibility", paused: false });
      await until(() => text.length > atPause);
      send({ type: "input", data: "\x03" });
    });
  }
}
