import assert from "node:assert/strict";
import test from "node:test";
import { windowSession } from "./window-worker.js";

// The X server sends ready just once. Only the game image includes Freedoom.
for (const game of [false, true]) {
  test(game ? "Freedoom and xterm launch as separate X11 apps" : "Desktop only starts xterm", async () => {
    const launches = [];
    const guest = {
      async execStream(program) {
        assert.equal(program, "/usr/bin/start-windows");
        return {
          takeStdin: () => ({ write() {} }),
          async *[Symbol.asyncIterator]() {
            yield { kind: "stdout", data: new TextEncoder().encode("ready\n") };
          },
        };
      },
      async execStreamWith(program, configure) {
        if (program === "/usr/bin/freedoom") {
          const b = {
            args(args) { assert.ok(args.includes("/freedoom1.wad")); return this; },
            cwd() { return this; },
            envs(env) { assert.equal(env.DISPLAY, ":0"); return this; },
          };
          configure(b);
        }
        launches.push(program);
        return [];
      },
    };
    const session = windowSession(guest, { workspace: { width: 2048, height: 1440, scale: 2, game } });
    await session.run();
    assert.deepEqual(launches, game ? ["/usr/bin/freedoom", "/usr/bin/terminal"] : ["/usr/bin/terminal"]);
    if (!game) {
      await session.receive({ type: "window", op: "open", app: "freedoom" });
      assert.deepEqual(launches, ["/usr/bin/terminal"]);
    }
  });
}
