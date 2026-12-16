import { windowSession } from "./window-worker.js";

// Acknowledge each frame after the browser paints it. While a frame is in
// flight, coalesce changes and let the VM keep running without queuing pixels.
export function displaySession(guest, size) {
  const display = guest.display;
  const windows = size.workspace && windowSession(guest, size);
  let dirty = false, pending = false, pixels;

  function paint() {
    if (pending || !dirty) return;
    const frame = display.frame(pixels);
    if (!frame) return;
    pending = true;
    dirty = false;
    postMessage({ type: "frame", frame }, [frame.data.buffer]);
  }

  function receive(event) {
    if (windows && (event.type === "painted" || event.type === "window")) return windows.receive(event);
    switch (event.type) {
      case "painted":
        pixels = event.pixels;
        pending = false;
        paint();
        break;
      case "key": display.key(event.code, event.down); break;
      case "pointer":
        display.moveTo(event.x, event.y);
        if (event.button !== undefined) display.button(event.button, event.down);
        break;
      case "wheel": display.wheel(event.steps); break;
      case "release": display.releaseAll(); break;
    }
  }

  async function run() {
    if (windows) return windows.run();
    const { width, height } = size;
    const process = await guest.execStream("/usr/bin/start-desktop", [String(width), String(height)]);
    const decoder = new TextDecoder();
    let errors = "";
    for await (const event of process) {
      if (event.kind === "stderr") errors = (errors + decoder.decode(event.data)).slice(-1000);
      if (event.kind === "stdout") {
        // The fbdev bridge uses stdout only to signal a fresh frame.
        dirty = true;
        paint();
      }
      if (event.kind === "exited") {
        console.error("Desktop exited", event.code, errors);
        throw new Error("The desktop stopped. Select Desktop to start a new session.");
      }
    }
  }

  return { run, receive };
}
