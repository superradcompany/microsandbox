import { bindInterrupt } from "./terminal-keys.js";
import { watchSession } from "./activity.js";
import { loadWorker } from "./worker-loader.js";
import { demos, mountDemo } from "./demos.mjs";
import { mountDisplay } from "./desktop.js";
import { mountDrive } from "./drive.js";
import { mountPicker, isShell } from "./picker.js";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import stylesheet from "@xterm/xterm/css/xterm.css";
import { terminalTheme } from "./terminal-theme.js";

function icon(path) {
  return `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor"
    stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="${path}"/></svg>`;
}

// Cache by image for the life of this document. Keep the actual terminal,
// editor and desktop nodes with the worker, including their event handlers.
const paused = new Map();

function currentPage() {
  const id = location.hash.slice(1);
  if (demos.some(item => item.id === id)) return id;
  if (id === "doom" && IMAGES.freedoom) return "freedoom";
  return Object.hasOwn(IMAGES, id) || id === "terminal" ? id : "";
}

export function mount(host) {
  const path = location.pathname;
  let active, previous, startupError;

  function leave(discard = false) {
    if (!active) return;
    const view = active;
    const { root, id } = view;
    active = undefined;
    previous = id;
    view.stop = undefined;
    root.remove();
    if (discard || !id || id === "terminal") view.dispose();
    else {
      paused.set(id, view);
      root.dispatchEvent(new Event("msb-session-change"));
    }
  }

  function backToImages(error) {
    if (!active || location.pathname !== path) return;
    const id = active.id;
    startupError = error;
    leave(true);
    if (id && history.state?.msbImage === id) history.back();
    else {
      history.replaceState({ ...history.state, msbImage: null }, "", path + location.search);
      restore();
    }
  }

  function open(id) {
    history.pushState({ msbImage: id }, "", "#" + id);
    restore();
  }

  function restore() {
    if (location.pathname !== path || !host.isConnected) return leave();
    const id = currentPage();
    if (id === active?.id) return;
    leave();
    const saved = paused.get(id);
    paused.delete(id);
    active = saved ?? { root: document.createElement("div"), id };
    active.root.id = "msb-playground";
    host.replaceChildren(active.root);
    // Rebind Stop to the current router after Mintlify remounts the page.
    active.stop = backToImages;
    if (saved) active.root.dispatchEvent(new Event("msb-session-change"));
    else active.dispose = mountView(active, previous, startupError, open);
    startupError = undefined;
  }

  window.addEventListener("popstate", restore);
  window.addEventListener("hashchange", restore);
  restore();
  return () => {
    window.removeEventListener("popstate", restore);
    window.removeEventListener("hashchange", restore);
    leave();
  };
}

function mountView(view, previous, startupError, open) {
  const { root, id } = view;
  const controller = new AbortController();
  const activity = watchSession(root, controller.signal);
  const backToImages = error => view.stop?.(error);
  root.dataset.state = "choosing";
  root.innerHTML = `
    <div class="pg-bar">
      <span class="pg-name"></span>
      <span class="pg-stats"></span>
      <button type="button" class="pg-resume" data-resume hidden>Resume</button>
      <span class="pg-state" role="status" hidden></span>
      <button type="button" class="pg-interrupt" aria-label="Interrupt command" title="Interrupt command (Ctrl+C)" hidden>^C</button>
      <button type="button" class="pg-clear" aria-label="Clear terminal" title="Clear terminal" hidden>
        ${icon("M3 14l11-11 7 7-10 10H9l-6-6zM8 9l7 7M10 20h11")}
      </button>
      <button type="button" class="pg-power" hidden></button>
      <button type="button" class="pg-expand"></button>
    </div>
    <div class="pg-selector">
      <h1 id="pg-title"></h1>
      <div class="pg-picker" role="group" aria-labelledby="pg-title"></div>
      <div class="pg-error" role="alert" hidden></div>
    </div>
    <div class="pg-screen" hidden></div>
    <div class="pg-python" hidden></div>
    <div class="pg-viewport" hidden></div>
    <div class="pg-boot" hidden></div>`;
  const style = document.createElement("style");
  style.textContent = stylesheet;
  root.prepend(style);

  let bar = document.getElementById("navbar");
  const screen = root.querySelector(".pg-screen");
  const stats = root.querySelector(".pg-stats");
  const lab = root.querySelector(".pg-python");
  let display, python;
  const viewport = root.querySelector(".pg-viewport");
  const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)");
  const boot = root.querySelector(".pg-boot");
  const selector = root.querySelector(".pg-selector");
  const errorText = root.querySelector(".pg-error");
  const name = root.querySelector(".pg-name");
  const status = root.querySelector(".pg-state");
  const interrupt = root.querySelector(".pg-interrupt");
  const clear = root.querySelector(".pg-clear");
  const power = root.querySelector(".pg-power");
  const expand = root.querySelector(".pg-expand");
  const term = new Terminal({
    theme: terminalTheme(root), fontFamily: 'Menlo, "SFMono-Regular", Consolas, monospace',
    fontSize: 13, lineHeight: 1.23, scrollback: 2500,
    cursorBlink: !reducedMotion.matches,
    cursorStyle: "block", disableStdin: true,
  });
  const fit = new FitAddon();
  term.loadAddon(fit);
  // xterm caches its cell dimensions. Change the family only after Maple
  // has loaded so it measures real glyphs even on a cold, direct shell link.
  let disposed = false;
  document.fonts.load('400 13px "Playground Maple Mono"').then(faces => {
    if (disposed || !faces.length) return;
    term.options.fontFamily = getComputedStyle(root).fontFamily;
    layout();
  }, () => { /* Keep the system monospace if the font is unavailable. */ });
  const themeObserver = new MutationObserver(() => { if (root.isConnected) term.options.theme = terminalTheme(root); });
  themeObserver.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });

  // Mintlify has different header heights on mobile. Leave room for the soft keyboard.
  function layout() {
    if (!root.isConnected) return;
    if (bar) root.style.setProperty("--pg-top", Math.ceil(bar.getBoundingClientRect().bottom) + "px");
    const visual = window.visualViewport;
    const inset = visual && visual.scale === 1 ? Math.max(0, innerHeight - visual.height - visual.offsetTop) : 0;
    root.style.setProperty("--pg-keyboard", inset + "px");
    if (viewport.hidden || !viewport.clientWidth || !term.element) return;
    const fontSize = viewport.clientWidth < 500 ? 12 : 13;
    if (term.options.fontSize !== fontSize) term.options.fontSize = fontSize;
    fit.fit();
  }
  const observer = new ResizeObserver(layout);
  if (bar) observer.observe(bar);
  observer.observe(viewport);
  root.addEventListener("msb-session-change", () => {
    if (!root.isConnected) return;
    if (bar) observer.unobserve(bar);
    bar = document.getElementById("navbar");
    if (bar) observer.observe(bar);
    term.options.theme = terminalTheme(root);
    layout();
    // Back/Forward reattaches the same desktop. The guest still has its
    // active window, but removing the host from the document lost DOM focus.
    if (root.dataset.image === "freedoom" && root.dataset.state === "running" &&
        document.activeElement === document.body && matchMedia("(pointer: fine)").matches) {
      display?.canvas.focus({ preventScroll: true });
    }
  }, { signal: controller.signal });
  window.visualViewport?.addEventListener("resize", layout);
  window.visualViewport?.addEventListener("scroll", layout);
  layout();

  function button(node, title, path) {
    node.title = title;
    node.setAttribute("aria-label", title);
    node.innerHTML = icon(path);
  }
  // Fill the tab even in embedded browsers that disallow the Fullscreen API.
  function setExpanded(expanded) {
    root.toggleAttribute("data-expanded", expanded);
    const view = ({ desktop: "desktop", freedoom: "game", python: "editor" })[root.dataset.image] ?? "terminal";
    if (expanded) {
      button(expand, "Restore " + view, "M3 8h5V3m8 0v5h5M3 16h5v5m8 0v-5h5");
    } else {
      button(expand, "Expand " + view, "M8 3H3v5m18 0V3h-5M3 16v5h5m8 0h5v-5");
    }
  }
  setExpanded(false);
  expand.onclick = () => {
    setExpanded(!root.hasAttribute("data-expanded"));
    if (root.dataset.state === "running") (display ?? python?.editor ?? term).focus();
  };
  clear.onclick = () => {
    cancelListing();
    term.clear();
    term.focus();
  };
  viewport.onclick = () => term.focus();

  let worker, timer, timeout, frame, listingTimer;

  // /bin can fill several screens. Let readers see uname first, but flush the
  // second command before the first keystroke so it never lands mid-command.
  function cancelListing() {
    activity.cancel(listingTimer);
    listingTimer = undefined;
  }
  function runListing() {
    cancelListing();
    worker?.postMessage({ type: "input", data: "ls /bin\r" });
  }

  function send(data) {
    if (root.dataset.state !== "running") return;
    if (data.type === "input" && listingTimer !== undefined) runListing();
    worker?.postMessage(data);
  }
  // Phone keyboards usually have no Ctrl key. Send the same byte as a hardware keyboard.
  const interruptCommand = () => {
    cancelListing();
    send({ type: "input", data: "\x03" });
    term.focus();
  };
  interrupt.onclick = interruptCommand;
  bindInterrupt(viewport, term, interruptCommand);
  term.onData(data => send({ type: "input", data }));
  term.onBinary(value => send({ type: "input", data: Uint8Array.from(value, ch => ch.charCodeAt(0)) }));
  term.onResize(size => send({ type: "resize", ...size }));

  function disposeWorker() {
    activity.cancel(timer);
    activity.cancel(timeout);
    cancelListing();
    cancelAnimationFrame(frame);
    frame = undefined;
    display?.dispose();
    python?.editor.destroy();
    display = python = undefined;
    lab.hidden = true;
    lab.replaceChildren();
    activity.stop(worker);
    worker = undefined;
  }

  let closeDemo;
  function show() {
    if (Object.hasOwn(IMAGES, id)) return start(id);
    root.dataset.image = id;
    const item = demos.find(example => example.id === id);
    if (item) {
      selector.hidden = true;
      const demo = document.createElement("div");
      demo.className = "pg-example";
      selector.after(demo);
      closeDemo = mountDemo(demo, item, () => backToImages());
    } else {
      errorText.hidden = !startupError;
      errorText.textContent = startupError || "";
      mountPicker(selector, open, icon)(id, previous);
    }
  }

  async function start(image) {
    disposeWorker();
    const preset = IMAGES[image];
    term.options.disableStdin = true;
    interrupt.hidden = clear.hidden = true;
    root.dataset.image = image;
    root.dataset.state = "starting";
    selector.hidden = true;
    const game = image === "freedoom";
    const graphical = image === "desktop" || game;
    const editor = image === "python";
    screen.hidden = !graphical;
    viewport.hidden = graphical || editor;
    setExpanded(root.hasAttribute("data-expanded"));
    boot.hidden = status.hidden = power.hidden = false;
    name.textContent = [preset.name, preset.version].filter(Boolean).join(" ");
    if (!viewport.hidden) {
      if (!term.element) term.open(viewport);
      term.textarea.setAttribute("aria-label", preset.name + " terminal");
      layout();
      term.options.screenReaderMode = false;
      term.reset();
    }
    status.textContent = "Starting";
    button(power, "Cancel startup", "M6 6l12 12M18 6L6 18");
    power.onclick = () => backToImages();

    const since = performance.now();
    const updateDrive = mountDrive(boot, image, preset.bytes, activity.now(), isShell(image), activity.now);
    let stage = "Loading Wasm", loaded = 0;
    function draw() {
      frame = undefined;
      updateDrive(stage, loaded);
    }
    function scheduleDraw() {
      if (frame === undefined) frame = requestAnimationFrame(draw);
    }
    draw();
    timer = activity.every(() => {
      if (loaded >= preset.bytes) scheduleDraw();
    }, 100);
    timeout = activity.after(() => backToImages("Startup timed out. Select an image to retry."), 180000);

    try {
      if (!window.DecompressionStream || !window.WebAssembly) {
        throw new Error("This browser needs WebAssembly and gzip decompression to start Linux.");
      }
      const createWorker = await loadWorker("worker.mjs", controller.signal);
      if (disposed) return;
      const session = worker = activity.track(createWorker());
      function reveal(target) {
        if (session !== worker) return;
        activity.cancel(timer);
        activity.cancel(timeout);
        cancelAnimationFrame(frame);
        boot.hidden = true;
        root.dataset.state = "running";
        status.removeAttribute("aria-label");
        status.textContent = "Running";
        const resume = root.querySelector(".pg-resume");
        resume.onclick = () => target.focus();
        activity.idleAfter(30000, paused => {
          resume.hidden = !paused;
          status.hidden = paused;
          term.options.cursorBlink = !paused && !reducedMotion.matches;
        });
        button(power, isShell(image) ? "Stop and choose an image" : "Stop and return to playground", "M20 12H4m7-7-7 7 7 7");
        if (!activity.paused && matchMedia("(pointer: fine)").matches &&
            (document.activeElement === document.body || root.contains(document.activeElement))) target.focus();
      }
      if (graphical) {
        // Keep the original single-screen X11 session available for comparison.
        if (!game && new URLSearchParams(location.search).get("display") === "classic") {
          display = mountDisplay(screen, session, reveal, stats, since);
        } else {
          const { mountWindows } = await import("./windows.mjs");
          if (session !== worker) return;
          display = mountWindows(screen, session, reveal, stats, since, game);
        }
      }
      session.onerror = event => {
        if (session === worker) backToImages(event.message || "Couldn’t load the Linux worker.");
      };
      session.onmessage = async ({ data }) => {
        if (session !== worker) return;
        switch (data.type) {
          case "progress":
            if (stage !== data.stage) status.setAttribute("aria-label", data.stage);
            stage = data.stage;
            if (data.total) loaded = data.loaded;
            scheduleDraw();
            break;
          case "ready":
            activity.cancel(timer);
            activity.cancel(timeout);
            cancelAnimationFrame(frame);
            // Let the disk slide in on cache hits. The shell and xterm already
            // process output underneath it, and slower boots incur no extra wait.
            session.postMessage({ type: "input", data: "uname -srm\r" });
            stage = "Shell ready";
            status.setAttribute("aria-label", stage);
            draw();
            const remaining = reducedMotion.matches ? 0 : Math.max(0, 1100 - (performance.now() - since));
            timeout = activity.after(() => {
              if (session !== worker) return;
              reveal(term);
              term.options.screenReaderMode = true;
              interrupt.hidden = clear.hidden = false;
              listingTimer = activity.after(runListing, reducedMotion.matches ? 0 : 950);
              term.options.disableStdin = false;
              send({ type: "resize", cols: term.cols, rows: term.rows });
            }, remaining);
            break;
          case "frame": display.present(data.frame); break;
          case "editor":
            try {
              // Only load CodeMirror when Python opens.
              const { mountPython } = await import("./python.mjs");
              if (session !== worker) return;
              lab.hidden = false;
              python = mountPython(lab, session);
              reveal(python.editor);
            } catch (error) {
              if (session === worker) backToImages("Couldn’t open the Python editor. " + error.message);
            }
            break;
          case "text":
          case "finished": python.receive(data); break;
          case "output":
            term.write(data.data, data.drain ? () => session.postMessage({ type: "drained" }) : undefined);
            break;
          case "exit": backToImages(); break;
          case "error": backToImages(data.text || "Linux couldn’t start."); break;
        }
      };
      worker.postMessage({ type: "start", image, size: display?.size, cols: term.cols, rows: term.rows });
    } catch (error) {
      if (!disposed) backToImages(error.message);
    }
  }

  show();
  return () => {
    disposed = true;
    controller.abort();
    closeDemo?.();
    disposeWorker();
    observer.disconnect();
    themeObserver.disconnect();
    window.visualViewport?.removeEventListener("resize", layout);
    window.visualViewport?.removeEventListener("scroll", layout);
    root.removeAttribute("data-expanded");
    delete root.dataset.state;
    delete root.dataset.image;
    term.dispose();
    root.replaceChildren();
  };
}
