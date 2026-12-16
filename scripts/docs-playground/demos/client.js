import { watchSession } from "../activity.js";
import { loadWorker } from "../worker-loader.js";
import { mountDrive } from "../drive.js";
import { available, recipes } from "./recipes.js";

export const demos = available(DEMO_IMAGES);
// A paused demo still has a guide. Old links should reach the instructions
// without starting a VM or prompting for a package download.
export const pausedDemos = recipes.filter(item => item.paused).map(({ id, topic }) => ({ id, topic }));
const downloadSize = item => DEMO_IMAGES[item.image].bytes + (item.npm?.bytes ?? 0);
const mb = item => (downloadSize(item) / 1e6).toFixed(1) + " MB";
export const downloadLabel = item => item.tool + " · " + mb(item) + " on first use";

function element(tag, className, text) {
  const node = document.createElement(tag);
  node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

// The three parallel jobs share a download, but each launches its own
// worker, kernel, guest memory and filesystem.
async function assets(item, signal, update) {
  const { identity } = DEMO_IMAGES[item.image];
  const bytes = downloadSize(item);
  let loaded = 0;
  async function fetchFile(name, pkg) {
    const url = pkg ? "https://registry.npmjs.org/" + pkg.path : new URL(name + ".gz", import.meta.url);
    let response;
    try {
      response = await fetch(url, { signal, credentials: "omit", referrerPolicy: "no-referrer" });
    } catch (error) {
      if (!pkg || signal.aborted) throw error;
      throw new Error("Couldn’t download " + name + " from registry.npmjs.org. Check your connection and try again.");
    }
    if (!response.ok || !response.body) throw new Error("Could not download " + name + " (HTTP " + response.status + ").");
    let received = 0;
    const stream = response.body.pipeThrough(new TransformStream({
      transform(chunk, controller) {
        received += chunk.byteLength;
        if (pkg && received > pkg.bytes) throw new Error("Unexpected package size.");
        loaded += chunk.byteLength;
        update("Downloading " + item.tool, Math.min(bytes, loaded));
        controller.enqueue(chunk);
      },
    }));
    // A CLI archive must be verified before unpacking it. The other
    // assets are first-party gzip files, streamed directly into the VM.
    const body = pkg ? stream : stream.pipeThrough(new DecompressionStream("gzip"));
    return new Uint8Array(await new Response(body).arrayBuffer());
  }
  const [kernel, agentd, disk, terminal, archive] = await Promise.all([
    fetchFile("kernel"), fetchFile("agentd"), fetchFile(item.image), fetchFile("shell"),
    item.npm && fetchFile(item.tool, item.npm),
  ]);
  return { kernel, agentd, disk, identity, terminal, archive };
}

// File requests can overlap with output and keystrokes. Match replies by
// sequence number and let the terminal stream flow independently.
function vm(signal, progress, fail, activity, createWorker) {
  const worker = activity.track(createWorker());
  const pending = new Map();
  let seq = 0;
  function stop() {
    activity.stop(worker);
    for (const { reject } of pending.values()) reject(signal.reason);
    pending.clear();
  }
  signal.addEventListener("abort", stop, { once: true });
  worker.onerror = event => fail(new Error(event.message || "Couldn’t start Linux."));
  worker.onmessage = ({ data }) => {
    if (data.phase) return progress(data.phase);
    if (data.type) return machine.receive(data);
    const request = pending.get(data.seq);
    if (!request) {
      if (data.error) fail(new Error(data.error));
      return;
    }
    pending.delete(data.seq);
    if (data.error) request.reject(new Error(data.error));
    else request.resolve(data.result);
  };
  const machine = {
    stop,
    send: message => worker.postMessage(message),
    request(op, params = {}, transfer = []) {
      return new Promise((resolve, reject) => {
        signal.throwIfAborted();
        pending.set(++seq, { resolve, reject });
        worker.postMessage({ ...params, op, seq }, transfer);
      });
    },
  };
  return machine;
}

export function mountDemo(host, item, backToPlayground) {
  const controller = new AbortController();
  const { signal } = controller;
  const activity = watchSession(host.closest("#msb-playground") ?? host, signal);
  const box = element("div", "demo-panel not-prose");
  box.setAttribute("role", "region");
  box.setAttribute("aria-label", item.title);
  if (item.interactive) box.classList.add("demo-interactive");
  host.replaceChildren(box);
  if (backToPlayground) {
    const bar = element("div", "demo-bar");
    const back = element("button", "", "Back to Playground");
    back.type = "button";
    back.onclick = backToPlayground;
    bar.append(element("strong", "", item.title), back);
    box.append(bar);
  }
  const boot = element("div", "demo-boot");
  box.append(boot);
  const bytes = downloadSize(item);
  let timeout, clock, retrySession;
  function guard() {
    activity.cancel(timeout);
    timeout = activity.after(() => fail(new Error("Startup stalled. Check your connection and try again.")), 90000);
  }
  function cleanup() {
    controller.abort();
    activity.cancel(timeout);
    activity.cancel(clock);
  }
  function fail(error) {
    if (signal.aborted) return;
    cleanup();
    box.classList.remove("demo-starting");
    const retry = element("button", "demo-run", "Retry");
    retry.type = "button";
    retry.onclick = () => { retrySession = mountDemo(host, item, backToPlayground); };
    boot.className = "demo-failure";
    boot.setAttribute("role", "alert");
    boot.replaceChildren(element("span", "", error.message), retry);
    boot.hidden = false;
  }
  async function start() {
    guard();
    const draw = mountDrive(boot, item.tool, bytes, activity.now(), false, activity.now);
    if (item.tool.length > 7) boot.querySelector(".pg-drive text").setAttribute("font-size", 68 / item.tool.length);
    boot.querySelector(".pg-stage").setAttribute("role", "status");
    let phase = "Preparing " + item.tool, loaded = 0;
    const progress = (text, amount = bytes) => {
      if (signal.aborted) return;
      if (amount > loaded || text !== phase) guard();
      phase = text;
      loaded = amount;
    };
    draw(phase, loaded);
    clock = activity.every(() => draw(phase, loaded), 120);
    // The directory and the article's collapsed state never load xterm.
    const [files, { mountWorkspace }, createWorker] = await Promise.all([
      assets(item, signal, progress), import("./workspace.mjs"), loadWorker("demo-worker.mjs", signal),
    ]);
    signal.throwIfAborted();
    progress("Booting Linux");
    const jobs = item.id === "parallel" ? item.value.split("\n").length : 1;
    const workers = Array.from({ length: jobs }, () => vm(signal, progress, fail, activity, createWorker));
    const buffers = [files.kernel.buffer, files.agentd.buffer, files.disk.buffer, files.terminal.buffer];
    if (files.archive) buffers.push(files.archive.buffer);
    const results = await Promise.all(workers.map((machine, index) =>
      machine.request("start", { ...files, id: item.id, index }, index === jobs - 1 ? buffers : [])));
    signal.throwIfAborted();
    // Keep the first VM as the live workspace once the other jobs finish.
    for (const extra of workers.slice(1)) extra.stop();
    progress(item.interactive ? "Opening " + item.tool : "Opening the terminal");
    // Leave the same download and elapsed-time indicator in place while
    // an interactive program initializes. OpenCode can take over a minute.
    if (item.interactive) {
      activity.cancel(timeout);
      timeout = activity.after(() => fail(new Error(item.tool + " took too long to start.")), 180000);
    }
    box.classList.add("demo-starting");
    await mountWorkspace(box, workers[0], signal, item, jobs > 1 ? results : undefined, activity);
    box.classList.remove("demo-starting");
    boot.hidden = true;
    activity.cancel(timeout);
    activity.cancel(clock);
  }
  // Large tools require a deliberate download, including on shared #try links.
  if (item.npm || bytes > 100e6) {
    const notice = element("div", "demo-confirm");
    const download = element("button", "demo-run", "Download " + mb(item));
    download.type = "button";
    download.onclick = () => start().catch(fail);
    notice.append(element("p", "", item.detail), download);
    if (item.npm) notice.append(element("small", "", item.tool + " downloads directly from npm."));
    boot.append(notice);
  } else start().catch(fail);
  return () => {
    if (retrySession) return retrySession();
    cleanup();
    box.remove();
  };
}
