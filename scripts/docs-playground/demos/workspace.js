import { bindInterrupt } from "../terminal-keys.js";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import stylesheet from "@xterm/xterm/css/xterm.css";
import { terminalTheme } from "../terminal-theme.js";
import { zip } from "./archive.js";
import { preview } from "./preview.js";

function icon(path) {
  return `<svg width="16" height="16" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor"
    stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="${path}"/></svg>`;
}

const download = icon("M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5");
const expand = icon("M8 3H3v5m18 0V3h-5M3 16v5h5m8 0h5v-5");
const restore = icon("M3 8h5V3m8 0v5h5M3 16h5v5m8 0v-5h5");
const fileIcon = icon("M14 2H5v20h14V7zM14 2v6h5M9 12h6m-6 4h4");
const codeIcon = icon("m7 7-5 5 5 5M17 7l5 5-5 5m-4-14-3 18");
const imageIcon = icon("M3 4h18v16H3zM3 17l6-6 6 6m-2-2 4-4 4 4M16 8h.01");
const patchIcon = icon("M4 8h8M8 4v8m4 4h8");

function save(blob, name) {
  const link = document.createElement("a");
  link.download = name;
  link.href = URL.createObjectURL(blob);
  link.click();
  // Let the browser start consuming this URL before releasing the backing blob.
  setTimeout(() => URL.revokeObjectURL(link.href), 30000);
}

function fileButton(path, mark, select) {
  const button = document.createElement("button");
  button.type = "button";
  button.dataset.path = path;
  button.title = path;
  const ext = path.split(".").pop().toLowerCase();
  const code = /^(py|js|json|jsonl|sh|tf|sql)$/.test(ext);
  button.dataset.kind = code ? "code" : "file";
  button.innerHTML = code ? codeIcon : /^(patch|diff)$/.test(ext) ? patchIcon :
    /^(jpg|png|svg|mp4|webm|gif)$/.test(ext) ? imageIcon : fileIcon;
  const label = document.createElement("span");
  label.textContent = path;
  button.append(label);
  if (mark) {
    const status = document.createElement("span");
    status.textContent = mark;
    status.className = "wb-mark";
    status.dataset.change = mark;
    status.title = mark === "+" ? "New file" : "Modified file";
    status.setAttribute("aria-label", status.title);
    button.append(status);
  }
  button.onclick = () => select(path);
  return button;
}

export async function mountWorkspace(box, vm, signal, item, results, activity) {
  const root = document.createElement("div");
  root.className = "wb-window";
  root.inert = true;
  root.innerHTML = `
    <div class="wb-tools">
      <span class="wb-location">
        <svg width="20" height="20" viewBox="0 0 24 24" aria-hidden="true">
          <path d="M8.6 2.5 21.5 9l-6.4 12.6L2.4 15z" fill="none" stroke="currentColor" stroke-width="2"/>
          <path d="M8 10h6v6H8z" fill="currentColor"/>
        </svg>/workspace
      </span>
      <span class="wb-hint"></span>
      <button type="button" class="wb-resume" data-resume hidden>Resume</button>
      <button type="button" class="wb-interrupt" aria-label="Interrupt command" title="Interrupt command (Ctrl+C)">^C</button>
      <button type="button" class="wb-toggle">${icon("M3 5h7l2 3h9v12H3z")}Files<span></span></button>
      <button type="button" class="wb-zip" aria-label="Download workspace as ZIP" title="Download workspace as ZIP">${download}</button>
      <button type="button" class="wb-size" aria-label="Expand workspace" title="Expand workspace">${expand}</button>
    </div>
    <div class="wb-body">
      <div class="wb-main">
        <div class="wb-tabs" hidden>
          <button type="button" class="wb-terminal">Terminal</button>
          <button type="button" class="wb-shell" hidden>Zsh</button>
          <button type="button" class="wb-file" hidden></button>
          <button type="button" hidden class="wb-close" aria-label="Close file" title="Close file">${icon("M6 6l12 12M6 18 18 6")}</button>
          <button type="button" hidden class="wb-save" aria-label="Download file" title="Download file">${download}</button>
        </div>
        <div class="wb-viewport"></div>
        <div class="wb-document" tabindex="0" hidden></div>
        <button type="button" class="wb-reopen" hidden>Open a new shell</button>
      </div>
      <div class="wb-tree" role="group" aria-label="Workspace files"></div>
    </div>
    <div class="wb-notice" role="status" hidden></div>`;
  const style = document.createElement("style");
  style.textContent = stylesheet;
  const dialog = document.createElement("dialog");
  dialog.className = "wb-dialog";
  dialog.setAttribute("aria-label", "Expanded workspace");
  box.append(style, root, dialog);
  const get = name => root.querySelector(".wb-" + name);
  const viewport = get("viewport"), tree = get("tree"), toggle = get("toggle");
  const archive = get("zip"), size = get("size"), tabs = get("tabs");
  const fileTab = get("file"), terminalTab = get("terminal"), saveFile = get("save");
  const documentView = get("document"), notice = get("notice"), reopen = get("reopen");
  const hint = get("hint");
  const agent = item.interactive === "agent";
  const shellTab = get("shell");
  let active = "cli";
  if (item.interactive) {
    tabs.hidden = shellTab.hidden = false;
    terminalTab.textContent = item.tool;
    terminalTab.setAttribute("aria-pressed", "true");
    shellTab.setAttribute("aria-pressed", "false");
  }
  hint.textContent = agent ? "Offline · No sign-in" : "Press Enter to run";
  hint.title = agent ? "This VM has no internet access. Don’t enter credentials here." : "You can edit this command before running it.";
  let selected, release, timer, notification, request = 0, ready = false;
  let files = [], baseline;
  const term = new Terminal({
    theme: terminalTheme(box), fontFamily: 'Menlo, "SFMono-Regular", Consolas, monospace',
    fontSize: 13, lineHeight: 1.23, scrollback: 2500,
    cursorBlink: !matchMedia("(prefers-reduced-motion: reduce)").matches,
    disableStdin: true, screenReaderMode: true,
  });
  const fit = new FitAddon();
  term.loadAddon(fit);
  // Keep the PTY viewport laid out behind the preview. A display:none
  // terminal cannot measure the two rows taken up by the new tab strip.
  function layout(follow = false) {
    if (signal.aborted || !viewport.clientWidth || !term.element) return;
    const fontSize = viewport.clientWidth < 480 ? 12 : 13;
    if (term.options.fontSize !== fontSize) term.options.fontSize = fontSize;
    // Adding the file tab takes two rows from the viewport. Keep the
    // live prompt visible unless the reader scrolled up to inspect output.
    const { viewportY, baseY } = term.buffer.active;
    fit.fit();
    if (follow || viewportY === baseY) {
      requestAnimationFrame(() => {
        if (!signal.aborted) term.scrollToBottom();
      });
    }
  }
  const resize = new ResizeObserver(() => layout());
  const theme = new MutationObserver(() => { if (box.isConnected) term.options.theme = terminalTheme(box); });
  signal.addEventListener("abort", () => {
    activity.cancel(timer);
    clearTimeout(notification);
    theme.disconnect();
    resize.disconnect();
    term.dispose();
    release?.();
    if (dialog.open) dialog.close();
    dialog.remove();
    style.remove();
    root.remove();
  }, { once: true });

  function report(error) {
    if (signal.aborted) return;
    notice.textContent = error.message;
    notice.hidden = false;
    clearTimeout(notification);
    notification = setTimeout(() => { notice.hidden = true; }, 5000);
  }
  function showTree(open) {
    tree.hidden = !open;
    toggle.setAttribute("aria-pressed", String(open));
  }
  // Collapse on narrow layouts until the reader explicitly chooses a pane.
  const compact = new ResizeObserver(() => showTree(!item.interactive && root.clientWidth >= 540));
  compact.observe(root);
  signal.addEventListener("abort", () => compact.disconnect(), { once: true });
  showTree(!item.interactive && root.clientWidth >= 540);
  toggle.onclick = () => {
    compact.disconnect();
    showTree(tree.hidden);
  };
  function fullscreen(open) {
    // Move the existing terminal into the browser's top layer. Recreating
    // it here would lose scrollback, focus and the running foreground job.
    if (open) {
      dialog.append(root);
      dialog.showModal();
    } else {
      dialog.close();
      box.insertBefore(root, dialog);
    }
    size.title = open ? "Restore workspace" : "Expand workspace";
    size.setAttribute("aria-label", size.title);
    size.innerHTML = open ? restore : expand;
    layout();
    if (viewport.inert) documentView.focus({ preventScroll: true });
    else term.focus();
  }
  size.onclick = () => fullscreen(!dialog.open);
  // xterm consumes Escape before the native dialog's cancel action.
  // Handle it during capture only when the workspace is expanded.
  dialog.addEventListener("keydown", event => {
    if (event.key !== "Escape" || !dialog.open) return;
    event.preventDefault();
    event.stopPropagation();
    fullscreen(false);
  }, true);
  dialog.onclose = () => {
    if (!signal.aborted && root.parentElement === dialog && !dialog.open) fullscreen(false);
  };
  dialog.oncancel = event => {
    event.preventDefault();
    fullscreen(false);
  };

  let followPrompt = true;
  function displayFile(show) {
    if (show && !viewport.inert) followPrompt = term.buffer.active.viewportY === term.buffer.active.baseY;
    viewport.inert = show;
    documentView.hidden = saveFile.hidden = !show;
    get("interrupt").hidden = show;
    hint.hidden = show || !hint.textContent;
    reopen.hidden = show || ready;
    tabs.hidden = !selected && !item.interactive;
    fileTab.hidden = get("close").hidden = !selected;
    fileTab.setAttribute("aria-pressed", String(show));
    highlightTerminal();
    for (const row of tree.children) row.setAttribute("aria-pressed", String(show && row.dataset.path === selected));
    layout(followPrompt);
    if (show) {
      // An initial preview may finish while the reader is elsewhere on
      // the page. Only move focus after an action inside the workspace.
      if (root.contains(document.activeElement)) documentView.focus({ preventScroll: true });
    } else {
      documentView.querySelector("video")?.pause();
      term.focus();
    }
  }
  async function showFile(path, refresh = false) {
    const key = ++request;
    release?.();
    release = undefined;
    fileTab.textContent = fileTab.title = selected = path;
    if (!refresh) {
      documentView.textContent = "Reading file…";
      displayFile(true);
    }
    try {
      const [file] = await vm.request("read", { path });
      if (signal.aborted || request !== key) return;
      release = preview(documentView, file);
    } catch (error) {
      if (!signal.aborted && request === key) documentView.textContent = error.message;
    }
  }
  function highlightTerminal() {
    terminalTab.setAttribute("aria-pressed", String(!viewport.inert && active === "cli"));
    shellTab.setAttribute("aria-pressed", String(!viewport.inert && active === "shell"));
  }
  // tmux also changes windows when the user quits a program with the
  // keyboard. Mirror that in the tabs without closing a file preview.
  term.onTitleChange(title => {
    if (title !== "msb:cli" && title !== "msb:shell") return;
    active = title.slice(4);
    highlightTerminal();
  });
  async function select(name) {
    if (ready && item.interactive && name !== active) {
      try {
        await vm.request("select", { window: name });
      } catch (error) {
        report(error);
        return;
      }
    }
    if (!signal.aborted) displayFile(false);
  }
  terminalTab.onclick = () => select("cli");
  shellTab.onclick = () => select("shell");
  fileTab.onclick = () => showFile(selected);
  get("close").onclick = () => {
    ++request;
    selected = undefined;
    release?.();
    release = undefined;
    documentView.replaceChildren();
    displayFile(false);
  };
  async function downloadFiles(button, path) {
    button.disabled = true;
    try {
      const entries = await vm.request("read", { path });
      if (signal.aborted) return;
      if (path) save(new Blob([entries[0].bytes]), path.split("/").pop());
      else save(zip(entries), "workspace.zip");
    } catch (error) {
      report(error);
    } finally {
      button.disabled = false;
    }
  }
  archive.onclick = () => downloadFiles(archive);
  saveFile.onclick = () => downloadFiles(saveFile, selected);

  function render(next) {
    const changed = (before, after) => before?.size !== after?.size || before?.modified !== after?.modified;
    const previous = files;
    files = next;
    toggle.querySelector("span").textContent = files.length;
    archive.disabled = !files.length;
    const rows = files.map(file => {
      const original = baseline.get(file.path);
      const mark = !original ? "+" : changed(original, file) ? "M" : "";
      const row = fileButton(file.path, mark, showFile);
      row.setAttribute("aria-pressed", String(!documentView.hidden && selected === file.path));
      return row;
    });
    tree.replaceChildren(...rows);
    if (!selected) return;
    const active = file => file.path === selected;
    if (!next.some(active)) get("close").click();
    else if (!documentView.hidden && changed(previous.find(active), next.find(active))) showFile(selected, true);
  }
  async function refresh() {
    // Serialize polls. A slow filesystem must never queue multiple walks.
    try {
      if (!activity.paused) {
        const next = await vm.request("list");
        if (!signal.aborted && JSON.stringify(files) !== JSON.stringify(next)) render(next);
      }
    } catch (error) {
      if (notice.hidden) report(error);
    } finally {
      if (!signal.aborted) timer = activity.after(refresh, tree.hidden ? 5000 : 1000);
    }
  }

  term.open(viewport);
  viewport.onclick = () => term.focus();
  // A parked panel has no inherited styles or dimensions. Re-read both
  // when it is reattached, including after a theme change on another page.
  (box.closest("#msb-playground") ?? box.parentElement).addEventListener("msb-session-change", () => {
    if (!box.isConnected) return;
    term.options.theme = terminalTheme(box);
    layout();
  }, { signal });
  theme.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });
  resize.observe(viewport);
  layout();
  document.fonts.load('400 13px "Playground Maple Mono"').then(faces => {
    if (signal.aborted || !faces.length) return;
    term.options.fontFamily = getComputedStyle(box).getPropertyValue("--pg-mono").trim();
    layout();
  }, () => { /* Keep the system monospace when the font is unavailable. */ });

  const send = data => { if (ready) vm.send({ type: "input", data }); };
  // Touch keyboards often have no Ctrl key. Send the PTY interrupt byte
  // so the foreground program decides what to do with it.
  const interruptCommand = () => {
    if (!agent) hint.textContent = "";
    send("\x03");
    term.focus();
  };
  get("interrupt").onclick = interruptCommand;
  bindInterrupt(viewport, term, interruptCommand);
  term.onKey(() => {
    if (!agent) hint.textContent = "";
  });
  term.onData(send);
  term.onBinary(data => send(Uint8Array.from(data, char => char.charCodeAt(0))));
  term.onResize(({ rows, cols }) => { if (ready) vm.send({ type: "resize", rows, cols }); });
  vm.receive = message => {
    if (message.type === "output") {
      term.write(message.data, () => { if (message.drain) vm.send({ type: "drained" }); });
    } else if (message.type === "ready") {
      ready = true;
      // The worker waits for Zsh's line editor. Leave the command
      // editable and let the reader press Enter.
      if (message.command) send(message.command);
      term.options.disableStdin = false;
      vm.send({ type: "resize", rows: term.rows, cols: term.cols });
    } else if (message.type === "exit") {
      ready = false;
      term.options.disableStdin = true;
      reopen.hidden = viewport.inert;
    }
  };
  const open = results => vm.request("open", { rows: term.rows, cols: term.cols, results });
  reopen.onclick = async () => {
    reopen.hidden = true;
    try {
      await open();
      term.focus();
    } catch (error) {
      report(error);
      reopen.hidden = viewport.inert;
    }
  };
  // Keep xterm mounted and answering terminal queries behind the loader.
  // A prompt or a program error must also reveal the terminal so the reader
  // can recover. Some TUIs switch to a blank alternate buffer during setup.
  const opened = new Promise(resolve => {
    if (!item.interactive) return resolve();
    function finish() {
      listener.dispose();
      resolve();
    }
    const listener = term.onWriteParsed(() => {
      if (!ready) return;
      const screen = term.buffer.active;
      const lines = Array.from({ length: term.rows }, (_, i) =>
        screen.getLine(screen.viewportY + i)?.translateToString(true) ?? "").join("\n");
      // Show the CLI's own first output, including setup questions or a
      // connection error. Ignore a blank redraw.
      if (agent) {
        const text = lines.trim();
        if (text) finish();
        return;
      }
      const ipython = /In \[1\]:\s*$/.test(lines);
      const failed = /Traceback|Error:|\/workspace ❯\s*$/.test(lines);
      if (!ipython && !failed) return;
      // IPython starts with the sample data loaded. Wait for its line
      // editor to be ready before inserting the editable expression.
      if (ipython) send(item.input);
      finish();
    });
    signal.addEventListener("abort", finish, { once: true });
  });
  const initial = await open(results);
  signal.throwIfAborted();
  baseline = new Map(initial.map(file => [file.path, file]));
  render(initial);
  await opened;
  signal.throwIfAborted();
  root.inert = false;
  const resume = get("resume");
  resume.onclick = () => viewport.inert ? documentView.focus() : term.focus();
  activity.idleAfter(item.id === "opencode" ? 10000 : 30000, paused => {
    resume.hidden = !paused;
    hint.hidden = paused || viewport.inert || !hint.textContent;
    term.options.cursorBlink = !paused && !matchMedia("(prefers-reduced-motion: reduce)").matches;
  });
  refresh();
  if (item.preview) await showFile(item.preview);
  else if (!activity.paused && box.parentElement.getBoundingClientRect().top >= 0 &&
      (document.activeElement === document.body || document.activeElement?.getAttribute("aria-controls") === box.parentElement.id)
      && matchMedia("(pointer:fine)").matches) term.focus();
}
