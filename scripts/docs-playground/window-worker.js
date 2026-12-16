// The renderer requests an app by name only. Every process below runs in the
// same Linux VM, including programs opened by another app or from the shell.
const programs = {
  terminal: ["terminal"], files: ["PathFinder", "/root"], editor: ["adie", "/root/hello.txt"],
  calculator: ["calculator"], clock: ["xclock"], eyes: ["xeyes", "+shape"],
};

export function windowSession(guest, size) {
  const { width, height, scale, game } = size.workspace;
  const available = game ? {
    ...programs, freedoom: ["freedoom", "-iwad", "/freedoom1.wad", "-warp", "1", "1", "-skill", "2", "-nosound"],
  } : programs;
  let input, pixels, waiting;
  const send = message => postMessage({ type: "frame", frame: message });
  const write = line => input.write(line + "\n");

  async function launch(app, first = false) {
    if (!Object.hasOwn(available, app)) return;
    const [name, ...args] = available[app];
    if (first) args.push("-e", "sh", "/usr/share/msb/welcome-hd");
    const process = await guest.execStreamWith("/usr/bin/" + name, b => b.args(args).cwd("/root").envs({
      HOME: "/root", DISPLAY: ":0", LANG: "C.UTF-8", MSB_SCALE: String(scale),
      XENVIRONMENT: "/usr/share/msb/Xresources",
    }));
    for await (const event of process) {
      if (event.kind === "exited" && event.code) send({ op: "failed", app });
    }
  }

  async function receive(event) {
    if (event.type === "painted") {
      if (!waiting) return;
      pixels = new Uint8ClampedArray(event.pixels.buffer);
      waiting = false;
      return write("a");
    }
    if (!input || event.type !== "window") return;
    const { op, id, bounds } = event;
    if (op === "open") return launch(event.app).catch(() => send({ op: "failed", app: event.app }));
    if (!Number.isSafeInteger(id)) return;
    if (op === "geometry") {
      if (bounds?.length === 4 && bounds.every(Number.isSafeInteger)) return write("g " + id + " " + bounds.join(" "));
    } else if (["focus", "minimize", "close"].includes(op)) {
      return write(op[0] + " " + id);
    }
  }

  function handle(line) {
    if (line === "ready") {
      if (game) launch("freedoom").catch(() => send({ op: "failed", app: "freedoom" }));
      launch("terminal", true).catch(() => send({ op: "failed", app: "terminal" }));
      return;
    }
    const [op, wid, sx, sy, sw, sh, flag, owner, name, ...title] = line.split(" ");
    const id = +wid, x = +sx, y = +sy, w = +sw, h = +sh;
    if (!Number.isSafeInteger(id) || id < 1) return;
    if (op === "gone") return send({ op, id });
    if (![x, y, w, h].every(Number.isSafeInteger) || w < 1 || h < 1 || w > 8192 || h > 8192) return;
    if (op === "paint" && !waiting) {
      const frame = guest.display.frame(pixels);
      if (!frame || w * h > frame.width * frame.height) throw new Error("Invalid desktop update");
      waiting = true;
      const data = frame.data.subarray(0, w * h * 4);
      postMessage({ type: "frame", frame: { op, id, x, y, w, h, data, more: flag === "more" } }, [data.buffer]);
    } else if (op === "window" || op === "bounds") {
      send({ op, id, x, y, w, h, popup: flag === "1", owner: +owner || 0, name, title: title.join(" ").replace(/[\x00-\x1f]/g, "") });
    }
  }

  async function run() {
    const bridge = await guest.execStream("/usr/bin/start-windows", [width, height, scale].map(String));
    input = await bridge.takeStdin();
    if (!input) throw new Error("Couldn’t connect to the window manager.");
    // The command stream can split a UTF-8 title or bundle multiple changes.
    const decoder = new TextDecoder();
    let partial = "";
    for await (const event of bridge) {
      if (event.kind === "exited") throw new Error("The Linux display stopped.");
      if (event.kind !== "stdout") continue;
      const lines = (partial + decoder.decode(event.data, { stream: true })).split("\n");
      partial = lines.pop();
      if (partial.length > 4096) throw new Error("Invalid desktop message");
      for (const line of lines) handle(line);
    }
  }
  return { run, receive };
}
