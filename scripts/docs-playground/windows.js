import css from "./windows.css";
import { title, workArea, gameLayout, tile, snapTarget, fit, resize } from "./layout.js";
import waves from "./desktop/waves.svg";
import alpine from "./desktop/wallpaper.svg";
import mark from "./desktop/icons/mark.svg";
import folder from "./desktop/icons/files.svg";
import editor from "./desktop/icons/editor.svg";
import clock from "./desktop/icons/clock.svg";
import eyes from "./desktop/icons/eyes.svg";

// esbuild's SVG data URLs may include literal quotes, including in CSS urls.
const url = asset => asset.replaceAll('"', "%22");

// Only known icons and labels go into templates. X11 titles are always text.
const desktopApps = {
  files: ["Files", folder, 760, 478],
  terminal: ["Terminal", null, 586, 372],
  editor: ["Text Editor", editor, 670, 430],
  calculator: ["Calculator", null, 550, 390],
  clock: ["Clock", clock, 270, 306],
  eyes: ["Eyes", eyes, 214, 164],
};
const names = { xterm: "terminal", pathfinder: "files", adie: "editor", xclock: "clock", xeyes: "eyes", calculator: "calculator" };
const layouts = {
  left: "Left half", right: "Right half", full: "Fill workspace",
  "top-left": "Top left", "top-right": "Top right", "bottom-left": "Bottom left", "bottom-right": "Bottom right",
};
const glyph = d => '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="' + d + '"/></svg>';
function icon(app) {
  const src = desktopApps[app]?.[1];
  let art = src && '<img draggable="false" alt="" src="' + url(src) + '">';
  if (app === "freedoom") art = '<svg viewBox="0 0 48 48" fill="none"><path fill="#381a2a" d="M9 16Q11 11 18 13L24 15L30 13Q37 11 39 16L44 33Q44 40 38 39L30 32H18L10 39Q4 40 4 33Z"/><path stroke="#ffefd2" stroke-width="3.5" stroke-linecap="round" d="M12 23h9m-4.5-4.5v9"/><circle cx="30" cy="25" r="2.6" fill="#ffac43"/><circle cx="35" cy="20" r="2.6" fill="#ffefd2"/></svg>';
  if (app === "terminal") art = glyph("m5 7 5 5-5 5m7 0h7");
  if (app === "calculator") art = glyph("M6 4h12M6 10h1m4 0h1m-6 4h1m4 0h1m-6 4h1m4 0h1m5-8v8");
  return '<i class="icon ' + app + '">' + art + '</i>';
}

function place(node, box) {
  Object.assign(node.style, { left: box.x + "px", top: box.y + "px", width: box.w + "px", height: box.h + "px" });
}

export function mountWindows(container, session, onReady, stats, since, game = false) {
  const apps = game ? { freedoom: ["Freedoom", null, 640, 516], ...desktopApps } : desktopApps;
  let firstGame, firstTerminal;
  const host = document.createElement("div");
  host.style.cssText = "width:100%;height:100%;min-height:0;overflow:hidden;outline:none";
  host.tabIndex = 0;
  host.setAttribute("role", "application");
  host.setAttribute("aria-label", game ? "Freedoom on Alpine Linux" : "Linux desktop. Escape releases the keyboard.");
  container.replaceChildren(host);
  // Keep Mintlify typography, button resets and article styles out of the desktop.
  const shadow = host.attachShadow({ mode: "open" });
  shadow.innerHTML = `<style>${css}</style>
    <div class="desk">
      <div class="wall"></div>
      <header>
        <button class="mark" aria-label="Applications"><img src="${url(mark)}" alt=""></button>
        <button class="app">Desktop</button>
        <button class="window">Window</button>
        <button class="view">View</button>
        <div class="space"></div>
        <button class="search" aria-label="Search apps">${glyph("M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0Zm-2 5 6 6")}</button>
        <button class="tiles" aria-label="Arrange windows">${glyph("M4 4h16q2 0 2 2v12q0 2-2 2H4q-2 0-2-2V6q0-2 2-2Zm8 0v16m0-8h10")}</button>
        <button class="time"></button>
      </header>
      <div class="snap" hidden></div>
      <div class="dock" role="toolbar" aria-label="Dock"></div>
      <div class="menu" hidden></div>
      <div class="notice" role="status" hidden></div>
    </div>`;
  const get = selector => shadow.querySelector(selector);
  const desk = get(".desk"), dock = get(".dock"), menu = get(".menu"), preview = get(".snap");
  const clients = new Map();
  const send = message => session.postMessage(message);
  function action(op, win, extra) {
    send({ type: "window", op, id: win?.id, ...extra });
  }
  const motion = matchMedia("(prefers-reduced-motion: no-preference)");
  function open(app) {
    action("open", null, { app });
    if (motion.matches) dock.querySelector('[data-app="' + app + '"] .icon')?.animate(
      [{ translate: "0 0" }, { translate: "0 -13px", offset: .42 }, { translate: "0 0" }],
      { duration: 360, easing: "ease-out" }
    );
  }
  const scale = Math.min(2, Math.ceil(window.devicePixelRatio || 1));
  // The backing X screen includes room to expand the playground. Its pixels
  // never travel as one image. The SDK framebuffer carries reusable strips.
  const width = Math.min(5120, scale * Math.max(1200, screen.width, innerWidth, host.clientWidth));
  const height = Math.min(3456, scale * Math.max(1000, screen.height, innerHeight, host.clientHeight));
  const size = { width: 1024, height: 1024, dpi: 96, workspace: { width, height, scale, game } };
  let ratio, area = workArea(710, 520), active, depth = 0, dragging, started, frames = 0, time, noticeTimer, hoverTimer;
  let wallpaper = 0, pendingFrame;
  const windows = () => [...clients.values()].filter(c => !c.popup).sort((a, b) => b.z - a.z);
  const visible = () => windows().filter(c => !c.minimized);
  const toLocal = e => {
    const rect = desk.getBoundingClientRect();
    return { x: Math.round((e.clientX - rect.left) / ratio), y: Math.round((e.clientY - rect.top) / ratio) };
  };
  function applyWallpaper(index) {
    wallpaper = index;
    get(".wall").style.backgroundImage = 'url("' + url(index ? alpine : waves) + '")';
  }
  applyWallpaper(0);

  function sync(win) {
    const { x, y, w, h } = win.box;
    place(win.node, win.box);
    const bounds = [x, y + title, w, h - title].map(n => n * scale);
    // Move the native surface, but keep it at the engine's resolution.
    // Only CSS scales the live frame, including when tiled or zoomed.
    if (win.app === "freedoom") {
      bounds[2] = win.canvas.width;
      bounds[3] = win.canvas.height;
    }
    if (win.bounds?.every((n, i) => n === bounds[i])) return;
    win.bounds = bounds;
    action("geometry", win, { bounds });
  }

  function layout() {
    if (!host.clientWidth || !host.clientHeight) return;
    // The game can use a narrower workspace on portrait screens.
    // X11 still needs room for arbitrary apps and a drawable backing screen.
    const portrait = game && host.clientHeight > host.clientWidth;
    ratio = Math.max(host.clientWidth * scale / width, host.clientHeight * scale / height,
      Math.min(1, host.clientWidth / (portrait ? 448 : 710), host.clientHeight / (portrait ? 680 : 520)));
    const w = Math.floor(host.clientWidth / ratio), h = Math.floor(host.clientHeight / ratio);
    desk.style.width = w + "px";
    desk.style.height = h + "px";
    desk.style.transform = "scale(" + ratio + ")";
    area = workArea(w, h);
    for (const win of windows()) {
      if (win === firstGame && !win.moved) win.free = win.box = gameLayout(area);
      win.box = win.side ? tile(area, win.side) : fit(win.box, area);
      sync(win);
    }
    closeMenu();
  }
  const observer = new ResizeObserver(layout);
  observer.observe(host);
  layout();

  function refresh() {
    for (const win of windows()) win.node.classList.toggle("active", win === active);
    get(".app").textContent = active ? apps[active.app][0] : "Desktop";
    for (const button of dock.querySelectorAll("[data-app]")) {
      button.classList.toggle("live", windows().some(win => win.app === button.dataset.app));
    }
    get(".tiles").disabled = !active;
  }

  // Animate the existing surface to the exact preview location. A restore
  // during the transition cancels the pending hide without remapping X11.
  function dockTransition(win, restoring) {
    win.animation?.cancel();
    win.node.hidden = false;
    win.node.inert = !restoring;
    if (!motion.matches) {
      win.node.hidden = !restoring;
      return;
    }
    const rect = win.thumbnail.getBoundingClientRect(), base = desk.getBoundingClientRect();
    const x = (rect.left + rect.width / 2 - base.left) / ratio - win.box.x - win.box.w / 2;
    const y = (rect.top + rect.height / 2 - base.top) / ratio - win.box.y - win.box.h / 2;
    win.animation = win.node.animate([
      { transform: "translate(0,0) scale(1)", opacity: 1 },
      { transform: "translate(" + x + "px," + y + "px) scale(.075)", opacity: .25 }
    ], { duration: 230, direction: restoring ? "reverse" : "normal", easing: "cubic-bezier(.4,0,.2,1)" });
    win.animation.onfinish = () => { win.node.hidden = win.minimized; };
  }

  function focus(win) {
    if (win && (win.popup || !clients.has(win.id))) return;
    active = win;
    if (win) {
      if (win.minimized) dockTransition(win, true);
      win.minimized = false;
      win.thumbnail?.remove();
      win.thumbnail = null;
      win.node.hidden = false;
      win.z = ++depth;
      win.node.style.zIndex = win.z;
      action("focus", win);
    }
    refresh();
    host.focus({ preventScroll: true });
  }

  function minimize(win) {
    if (!win || win.minimized || !clients.has(win.id)) return;
    win.minimized = true;
    const thumb = document.createElement("button");
    thumb.className = "thumb";
    thumb.setAttribute("aria-label", "Restore " + win.caption.textContent);
    thumb.title = "Restore " + win.caption.textContent;
    thumb.innerHTML = icon(win.app);
    const source = win.canvas;
    if (source) {
      const shot = document.createElement("canvas");
      shot.width = 100;
      shot.height = 68;
      shot.getContext("2d").drawImage(source, 0, 0, 100, 68);
      thumb.prepend(shot);
    } else thumb.classList.add("icon-only");
    thumb.onclick = () => focus(win);
    win.thumbnail = thumb;
    dock.append(thumb);
    dockTransition(win, false);
    action("minimize", win);
    if (active === win) focus(visible()[0]);
  }

  function arrange(win, side) {
    if (!win || !clients.has(win.id)) return;
    focus(win);
    win.moved = true;
    if (!win.side) win.free = { ...win.box };
    win.side = side;
    win.box = side ? tile(area, side) : fit(win.free, area);
    sync(win);
  }
  const zoom = win => arrange(win, win.side === "full" ? "" : "full");
  function showDesktop() {
    if (visible().length) visible().reverse().forEach(minimize);
    else windows().reverse().forEach(focus);
  }

  function closeMenu() {
    clearTimeout(hoverTimer);
    menu.hidden = true;
    menu.replaceChildren();
    menu.className = "menu";
    for (const el of shadow.querySelectorAll("[aria-expanded]")) el.removeAttribute("aria-expanded");
  }
  function menuButton(label, run, art = "", hint = "") {
    const btn = document.createElement("button");
    btn.innerHTML = art + "<span></span><small></small>";
    btn.querySelector("span").textContent = label;
    btn.querySelector("small").textContent = hint;
    btn.onclick = () => { closeMenu(); host.focus({ preventScroll: true }); run(); };
    menu.append(btn);
    return btn;
  }
  function separator() { menu.append(document.createElement("hr")); }
  function appList() {
    for (const [app, [label]] of Object.entries(apps)) menuButton(label, () => open(app), icon(app));
  }
  function popup(anchor, fill, point) {
    const toggle = anchor?.hasAttribute("aria-expanded");
    closeMenu();
    if (toggle) return;
    anchor?.setAttribute("aria-expanded", "true");
    menu.hidden = false;
    fill();
    const pos = anchor?.getBoundingClientRect(), base = desk.getBoundingClientRect();
    const x = point?.x ?? (pos.left - base.left) / ratio;
    const y = point?.y ?? (pos.bottom - base.top) / ratio + 5;
    menu.style.left = Math.max(6, Math.min(x, desk.clientWidth - menu.offsetWidth - 6)) + "px";
    menu.style.top = Math.max(4, Math.min(y, desk.clientHeight - menu.offsetHeight - 6)) + "px";
  }

  function layoutMenu(win) {
    if (!win) return;
    const grid = document.createElement("div");
    grid.className = "arrange";
    menu.append(grid);
    for (const [key, label] of Object.entries(layouts)) {
      const btn = menuButton(label, () => arrange(win, key), '<i class="mini ' + key + '"></i>');
      btn.title = label;
      btn.classList.toggle("selected", win.side === key);
      grid.append(btn);
    }
    const other = visible().find(candidate => candidate !== win);
    if (other) menuButton("Tile two windows", () => {
      const left = win.box.x <= other.box.x;
      arrange(other, left ? "right" : "left");
      arrange(win, left ? "left" : "right");
    });
    if (win.side) menuButton("Restore size", () => arrange(win, ""));
    separator();
    menuButton("Minimize", () => minimize(win));
  }
  function windowList() {
    if (active) layoutMenu(active);
    if (active && windows().length) separator();
    for (const win of windows()) {
      menuButton(win.caption.textContent, () => focus(win), icon(win.app), win.minimized ? "Hidden" : win === active ? "✓" : "");
    }
    if (!windows().length) appList();
  }
  function viewMenu() {
    menuButton(visible().length ? "Show desktop" : "Restore windows", showDesktop);
    separator();
    for (const [i, label] of ["Waves", "Alpine sunset"].entries()) {
      const b = menuButton(label, () => applyWallpaper(i), '<i class="swatch"></i>', i === wallpaper ? "✓" : "");
      b.querySelector("i").style.backgroundImage = 'url("' + url(i ? alpine : waves) + '")';
    }
  }
  function search() {
    menu.classList.add("spotlight");
    const field = document.createElement("input");
    field.placeholder = "Search apps";
    field.setAttribute("aria-label", field.placeholder);
    menu.append(field);
    appList();
    field.oninput = () => {
      for (const b of menu.querySelectorAll("button")) b.hidden = !b.textContent.toLowerCase().includes(field.value.toLowerCase());
    };
    field.onkeydown = e => {
      if (e.key === "Enter") menu.querySelector("button:not([hidden])")?.click();
      if (e.key === "ArrowDown") menu.querySelector("button:not([hidden])")?.focus();
    };
    field.focus();
  }
  get(".mark").onclick = e => popup(e.currentTarget, appList);
  get(".app").onclick = e => popup(e.currentTarget, () => {
    if (!active) return appList();
    menuButton("New " + apps[active.app][0], () => open(active.app), icon(active.app));
    separator();
    menuButton("Minimize", () => minimize(active));
    menuButton("Close window", () => action("close", active), "", "Alt F4");
  });
  get(".window").onclick = e => popup(e.currentTarget, windowList);
  get(".view").onclick = e => popup(e.currentTarget, viewMenu);
  get(".tiles").onclick = e => popup(e.currentTarget, () => layoutMenu(active));
  get(".search").onclick = e => popup(e.currentTarget, search);
  get(".time").onclick = () => open("clock");
  get(".wall").oncontextmenu = e => { e.preventDefault(); popup(null, viewMenu, toLocal(e)); };
  desk.addEventListener("pointerdown", e => {
    if (!menu.contains(e.target) && !e.target.closest("[aria-expanded]")) closeMenu();
  }, true);
  for (const [app, [label]] of Object.entries(apps)) {
    const button = document.createElement("button");
    button.dataset.app = app;
    button.setAttribute("aria-label", label);
    button.innerHTML = icon(app);
    button.onclick = e => {
      const win = windows().find(w => w.app === app);
      if (win && !e.shiftKey) focus(win);
      else open(app);
    };
    button.oncontextmenu = e => {
      e.preventDefault();
      popup(null, () => {
        menuButton("New " + label, () => open(app), icon(app));
        for (const win of windows().filter(w => w.app === app)) menuButton(win.caption.textContent, () => focus(win));
      }, toLocal(e));
    };
    dock.append(button);
  }

  // The drag preview and the committed layout use exactly the same rectangle.
  // Moving the existing canvas locally keeps dragging independent of VM speed.
  function startDrag(e, win, edge = "") {
    if (e.button || e.target.closest("button")) return;
    e.preventDefault();
    const handle = e.currentTarget;
    handle.setPointerCapture(e.pointerId);
    const start = toLocal(e);
    const initial = { ...win.box };
    let origin = initial, pendingSide = "", moved = false;
    dragging = win;
    handle.onpointermove = event => {
      const at = toLocal(event);
      const dx = at.x - start.x, dy = at.y - start.y;
      if (!moved && Math.abs(dx) + Math.abs(dy) < 3) return;
      if (!moved && !edge && win.side) {
        origin = { ...win.free, x: start.x - win.free.w * (start.x - initial.x) / initial.w, y: initial.y };
      }
      moved = true;
      if (edge) win.box = resize(origin, edge, dx, dy, area);
      else {
        win.box = fit({ ...origin, x: origin.x + dx, y: origin.y + dy }, area);
        pendingSide = snapTarget(at.x, at.y, area);
        preview.hidden = !pendingSide;
        if (pendingSide) place(preview, tile(area, pendingSide));
      }
      place(win.node, win.box);
    };
    function end(event) {
      handle.onpointermove = handle.onpointerup = handle.onlostpointercapture = null;
      dragging = null;
      preview.hidden = true;
      if (event.type !== "pointerup" || !moved) {
        win.box = initial;
        place(win.node, initial);
        return;
      }
      if (pendingSide) {
        if (!win.side) win.free = initial;
        win.box = tile(area, pendingSide);
      }
      win.moved = true;
      win.side = pendingSide;
      sync(win);
    }
    handle.onpointerup = handle.onlostpointercapture = end;
  }

  function makeClient(frame) {
    const name = frame.name?.toLowerCase();
    const owner = clients.get(frame.owner);
    const isGame = game && name === "freedoom";
    const app = owner?.app ?? (isGame ? "freedoom" : Object.hasOwn(names, name) ? names[name] : "terminal");
    const node = document.createElement("section");
    node.className = frame.popup ? "popup" : "client " + app;
    const canvas = document.createElement("canvas");
    canvas.width = frame.w;
    canvas.height = frame.h;
    const win = { id: frame.id, app, popup: frame.popup, canvas, node, z: 0 };
    clients.set(win.id, win);
    desk.append(node);
    if (!win.popup) {
      const [, , w, h] = apps[app];
      const count = windows().length - 1;
      const offset = (count % 5) * 25;
      if (!owner && app === "freedoom") firstGame ??= win;
      if (!owner && app === "terminal") firstTerminal ??= win;
      win.box = win === firstGame ? gameLayout(area) : fit({
        x: count ? (area.w - w) / 2 + offset : Math.min(145, area.w * .078),
        y: count ? (area.h - h) / 2 + area.y + offset : Math.max(area.y + 18, area.h * .14),
        w, h,
      }, area);
      // Preserve the requested size of native save dialogs and confirmations.
      if (owner?.box) {
        node.classList.add("dialog");
        const w = Math.ceil(frame.w / scale), h = Math.ceil(frame.h / scale) + title;
        win.box = fit({ x: owner.box.x + (owner.box.w - w) / 2, y: owner.box.y + 34, w, h }, area);
      }
      win.free = win.box;
      node.innerHTML = `<div class="title">
        <div class="lights"><button aria-label="Close" class="red">×</button>
        <button aria-label="Minimize" class="yellow">−</button>
        <button aria-label="Zoom" class="green">⤢</button></div>
        <span></span>
      </div>`;
      const top = node.querySelector(".title");
      win.caption = top.querySelector("span");
      node.addEventListener("pointerdown", e => {
        if (active !== win || !e.target.closest(".navigation")) focus(win);
      }, true);
      top.onpointerdown = e => { e.preventDefault(); startDrag(e, win); };
      top.ondblclick = e => { if (!e.target.closest("button")) zoom(win); };
      top.querySelector(".red").onclick = () => action("close", win);
      top.querySelector(".yellow").onclick = () => minimize(win);
      const green = top.querySelector(".green");
      green.onclick = () => { closeMenu(); zoom(win); };
      green.onpointerenter = e => {
        if (e.pointerType !== "mouse" || dragging || !menu.hidden) return;
        hoverTimer = setTimeout(() => popup(green, () => layoutMenu(win)), 480);
      };
      green.onpointerleave = () => clearTimeout(hoverTimer);
      for (const edge of ["n", "s", "e", "w", "ne", "nw", "se", "sw"]) {
        const grip = document.createElement("div");
        grip.className = "grip " + edge;
        grip.onpointerdown = e => startDrag(e, win, edge);
        node.append(grip);
      }
      sync(win);
      // X11 maps both apps asynchronously. A slow xterm must not steal
      // the first keystroke from the game or cover its window.
      if (win === firstTerminal && active === firstGame && firstGame) focus(firstGame);
      else focus(win);
    }
    node.append(canvas);
    attachInput(canvas, win);
    return win;
  }

  function attachInput(canvas, win) {
    canvas.oncontextmenu = e => e.preventDefault();
    canvas.onpointerdown = canvas.onpointerup = canvas.onpointermove = e => {
      if (!e.isPrimary) return;
      if (e.type === "pointerdown") {
        e.preventDefault();
        canvas.setPointerCapture(e.pointerId);
        host.focus({ preventScroll: true });
      }
      forward(e, win);
    };
    canvas.onpointercancel = release;
    canvas.onwheel = e => {
      if (e.ctrlKey) return;
      e.preventDefault();
      forward(e, win);
      if (e.deltaY) send({ type: "wheel", steps: -Math.sign(e.deltaY) });
    };
  }

  // Keep X11 pointer grabs (e.g. an open menu) and Eyes working off-canvas.
  desk.addEventListener("pointermove", e => {
    if (!dragging && e.target.tagName !== "CANVAS" && e.isPrimary) forward(e);
  });
  get(".wall").onpointerdown = get(".wall").onpointerup = e => {
    if (desk.querySelector(".popup")) forward(e);
  };
  function forward(e, win) {
    const at = toLocal(e);
    const data = { type: "pointer", x: at.x * scale / width, y: at.y * scale / height };
    // Map clicks on the scaled viewport back to the small X11 surface.
    if (win?.app === "freedoom") {
      const rect = win.canvas.getBoundingClientRect();
      const [x, y, w, h] = win.bounds;
      const clamp = v => Math.max(0, Math.min(1, v));
      data.x = (x + 1 + clamp((e.clientX - rect.left) / rect.width) * (w - 2)) / width;
      data.y = (y + 1 + clamp((e.clientY - rect.top) / rect.height) * (h - 2)) / height;
    }
    if (e.type === "pointerdown" || e.type === "pointerup") {
      data.button = e.button;
      data.down = e.type === "pointerdown";
    }
    send(data);
  }
  function release() { send({ type: "release" }); }
  window.addEventListener("blur", release);
  host.onblur = release;
  host.onkeydown = host.onkeyup = e => {
    const down = e.type === "keydown";
    if (e.code === "Escape" && down && !menu.hidden) {
      closeMenu();
      host.focus({ preventScroll: true });
      return;
    }
    if (shadow.activeElement) {
      if (down && !menu.hidden && !shadow.activeElement.matches("input") && ["ArrowDown", "ArrowUp"].includes(e.code)) {
        e.preventDefault();
        const choices = [...menu.querySelectorAll("button:not([hidden])")];
        const i = choices.indexOf(shadow.activeElement);
        choices[(i + (e.code === "ArrowDown" ? 1 : -1) + choices.length) % choices.length]?.focus();
      }
      return;
    }
    if (e.code === "Escape" && down && active?.app !== "freedoom" && !desk.querySelector(".popup")) return host.blur();
    if (e.metaKey || (e.code === "Tab" && e.shiftKey)) return;
    e.preventDefault();
    e.stopPropagation();
    if (e.repeat) return;
    if (e.altKey && down) {
      if (e.code === "Tab") return focus(windows().at(-1));
      if (e.code === "F4" && active) return action("close", active);
      if (e.ctrlKey && e.code === "KeyT") return open("terminal");
      if (e.code === "ArrowLeft") return arrange(active, "left");
      if (e.code === "ArrowRight") return arrange(active, "right");
      if (e.code === "ArrowUp") return arrange(active, "full");
      if (e.code === "ArrowDown") return arrange(active, "");
    }
    if (active) send({ type: "key", code: e.code, down });
  };

  function tick() {
    const clock = get(".time");
    const date = area.w < 520 ? {} : { weekday: "short", day: "numeric", month: "short" };
    const label = new Date().toLocaleString("en-GB", {
      ...date, hour: "2-digit", minute: "2-digit",
    }).replaceAll(",", "");
    if (clock.textContent !== label) clock.textContent = label;
    if (!started) return;
    const rate = Math.round(frames * 1000 / (performance.now() - time));
    const text = started + "s boot · " + (rate ? rate + " fps" : "Idle");
    if (stats.textContent !== text) stats.textContent = text;
    time = performance.now();
    frames = 0;
  }
  tick();
  const timer = setInterval(tick, 1000);
  function present(f) {
    let win = clients.get(f.id);
    if (f.op === "failed") {
      if (f.app === "freedoom" && !started) onReady(host);
      const notice = get(".notice");
      notice.hidden = false;
      notice.textContent = "Couldn’t open " + apps[f.app][0];
      clearTimeout(noticeTimer);
      noticeTimer = setTimeout(() => { notice.hidden = true; }, 3500);
      return;
    }
    if (f.op === "paint") {
      const { x, y, w, h, data } = f;
      if (win) {
        // A full Retina repaint spans several strips. Keep the previous
        // canvas on screen until X11 has supplied the last row of the new one.
        const canvas = win.pending ?? win.canvas;
        canvas.getContext("2d", { alpha: false }).putImageData(new ImageData(data, w, h), x, y);
        if (win.pending && y + h === canvas.height) {
          canvas.setAttribute("aria-label", win.caption?.textContent ?? "");
          attachInput(canvas, win);
          win.canvas.replaceWith(canvas);
          win.canvas = canvas;
          win.pending = null;
        }
        win.node.classList.add("painted");
        if (!started && (!game || win === firstGame)) {
          time = performance.now();
          started = ((time - since) / 1000).toFixed(1);
          stats.textContent = started + "s boot";
          stats.title = width + " × " + height + " X11 display · " + scale + "× · Window updates per second";
          onReady(host);
        }
        // Count completed repaints, at most once per host animation frame.
        if (!f.more && !pendingFrame) pendingFrame = requestAnimationFrame(() => {
          frames++;
          pendingFrame = undefined;
        });
      }
      session.postMessage({ type: "painted", pixels: data }, [data.buffer]);
      return;
    }
    if (f.op === "window") {
      if (!win) win = makeClient(f);
      if (win.caption) {
        const label = win.app === "files" ? f.title.replace(/^Files\s+(?:—\s+)?/, "") : f.title;
        win.caption.textContent = label || apps[win.app][0];
        win.canvas.setAttribute("aria-label", win.caption.textContent);
      }
    }
    if (!win) return;
    if (f.op === "gone") {
      win.animation?.cancel();
      win.node.remove();
      win.thumbnail?.remove();
      clients.delete(win.id);
      if (win === firstGame) firstGame = undefined;
      if (active === win) focus(visible()[0]);
      else refresh();
      return;
    }
    if (win.popup) {
      place(win.node, { x: f.x / scale, y: f.y / scale, w: f.w / scale, h: f.h / scale });
    }
    const surface = win.pending ?? win.canvas;
    if (surface.width !== f.w || surface.height !== f.h) {
      win.pending = document.createElement("canvas");
      win.pending.width = f.w;
      win.pending.height = f.h;
    }
  }
  return {
    size, present, canvas: host,
    focus: () => focus(active),
    dispose() {
      observer.disconnect();
      window.removeEventListener("blur", release);
      clearInterval(timer);
      cancelAnimationFrame(pendingFrame);
      clearTimeout(hoverTimer);
      clearTimeout(noticeTimer);
      host.remove();
      stats.textContent = "";
    },
  };
}
