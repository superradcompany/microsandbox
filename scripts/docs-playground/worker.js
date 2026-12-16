import { bin, installShell, promptDetector, shellEnv } from "./shell.js";
import { setPaused } from "./worker-activity.js";
import { Sandbox, memoryRoDisk } from "../../packages/wasm/src/index.ts";

import { displaySession } from "./desktop-worker.js";
import { pythonSession } from "./python-worker.js";
import viz from "./viz.py";

// The entire guest lives in one disposable worker. Stop also works during Wasm compilation.
let app;
let shell;
let stdin;
let resume;
// Use the exact generated sizes even if the host streams a response without Content-Length.
let totalBytes;
let completed = 0;
function progress(stage, loaded, total) {
  postMessage({ type: "progress", stage, loaded, total });
}

// Report wire bytes, not decompressed sizes. A proxy may omit Content-Length.
async function download(name, label) {
  progress(label, completed, totalBytes);
  const response = await fetch(new URL(name + ".gz", self.location.href));
  if (!response.ok || !response.body) throw new Error(label + " failed (HTTP " + response.status + ")");
  let loaded = 0;
  const measured = response.body.pipeThrough(new TransformStream({
    transform(chunk, controller) {
      loaded += chunk.byteLength;
      progress(label, completed + loaded, totalBytes);
      controller.enqueue(chunk);
    },
  }));
  const stream = measured.pipeThrough(new DecompressionStream("gzip"));
  const bytes = new Uint8Array(await new Response(stream).arrayBuffer());
  completed += loaded;
  return bytes;
}

async function start({ image, rows, cols, size }) {
  if (!Object.hasOwn(IMAGES, image)) throw new Error("Unknown playground image.");
  const preset = IMAGES[image];
  totalBytes = preset.bytes;
  const kernel = await download("kernel", "Downloading the kernel");
  const root = await download(preset.disk ?? image, "Downloading " + preset.name);
  const agent = await download("agentd", "Downloading the guest agent");
  const terminal = image === "python" ? null : await download("shell", "Downloading Zsh");
  progress("Preparing the kernel");
  const labels = {
    compile: "Compiling WebAssembly", compiled: "Allocating memory", memory: "Allocating memory",
    instantiate: "Starting the kernel", start: "Booting Linux",
  };
  // The browser worker has no host network backend. Guest loopback still works.
  const builder = Sandbox.builder("playground")
    .disableNetwork().worker(false).cpus(1).memory(256)
    .kernel(kernel).agentd(agent).rootBlockDevice(memoryRoDisk(root))
    .onProgress(({ stage }) => { if (labels[stage]) progress(labels[stage]); });
  if (size) builder.hostname("msb").display({ width: size.width, height: size.height, dpi: size.dpi });
  // Large screens need room for the X server and the redirected client surfaces.
  if (size?.workspace) {
    const large = size.workspace.width * size.workspace.height > 6000000;
    builder.memory(large ? 384 : 256);
  }
  const guest = await builder.create();
  if (terminal) await installShell(guest, terminal);
  if (size) {
    progress(image === "desktop" ? "Starting the desktop" : "Starting Freedoom");
    app = displaySession(guest, size);
    return app.run();
  }
  if (image === "python") {
    // Keep the small plotting helper next to the user's scripts. The stock
    // Alpine image stays unchanged and imports work across interpreter runs.
    await guest.fs().write("/root/viz.py", viz);
    app = pythonSession(guest);
    postMessage({ type: "editor" });
    return;
  }
  progress("Opening the shell");
  return runShell(guest, rows, cols);
}

async function runShell(guest, rows, cols) {
  shell = await guest.execStreamWith(bin + "zsh", b =>
    b.args(["-di"]).tty(true).ttySize(rows, cols).cwd("/root").envs(shellEnv()));
  stdin = await shell.takeStdin();
  if (!stdin) throw new Error("The terminal couldn’t connect to shell input.");
  // Wait for the first prompt before the UI sends any commands. Sending
  // input earlier can echo it twice as the shell enables line editing.
  const atPrompt = promptDetector();
  let opening = true;

  // Pause at a high-water mark until xterm has parsed the preceding batch. A noisy
  // guest mustn't queue unlimited postMessage events on the browser's main thread.
  let pending = 0;
  for await (const event of shell) {
    if (event.kind === "exited") break;
    if (event.kind !== "stdout" && event.kind !== "stderr") continue;
    if (opening && atPrompt(event.data)) {
      opening = false;
      postMessage({ type: "ready" });
    }
    pending += event.data.byteLength;
    const drain = pending >= 65536;
    postMessage({ type: "output", data: event.data, drain });
    if (drain) {
      await new Promise(resolve => { resume = resolve; });
      pending = 0;
    }
  }
  postMessage({ type: "exit" });
}

self.onmessage = async ({ data }) => {
  if (data.type === "visibility") return setPaused(data.paused);
  try {
    if (data.type === "start") await start(data);
    else if (data.type === "input") await stdin?.write(data.data);
    else if (data.type === "resize") await shell?.resize(data.rows, data.cols);
    else if (data.type === "drained") resume?.();
    else if (app) await app.receive(data);
  } catch (error) {
    postMessage({ type: "error", text: error.message });
  }
};
