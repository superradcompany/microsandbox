const $ = (selector) => document.querySelector(selector);
const keys = ["vm", "cloud", "wasm", "web"];
const glyph = {
  terminal: "m4 6 6 6-6 6m8 0h8",
  cloud: "M6 18a5 5 0 1 1 1.8-9.7A6 6 0 0 1 19 11a3.5 3.5 0 0 1 0 7Z",
  monitor: "M4 4h16v12H4zm4 16h8m-4-4v4",
  window: "M3 4h18v16H3zM3 9h18M6 6.5h.1m3 0h.1",
  chip: "M5 5h14v14H5zm4 4h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3",
  arrow: "M4 12h16m-6-6 6 6-6 6",
  ne: "M5 19 19 5M6 5h13v13",
  down: "m6 9 6 6 6-6",
  next: "m9 6 6 6-6 6",
  sun: "M16 12a4 4 0 1 1-8 0 4 4 0 1 1 8 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5",
  moon: "M20.6 14A9 9 0 0 1 10 3.4a9 9 0 1 0 10.6 10.6Z",
  search: "M17 10.5a6.5 6.5 0 1 1-13 0 6.5 6.5 0 1 1 13 0Zm-2 5L21 21",
  layers: "m2 7 10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5",
  file: "M5 3h9l5 5v13H5zM13 3v6h6m-10 4h6m-6 4h5",
  copy: "M9 9h11v12H9zM5 15H3V3h11v2",
  check: "m4 12 5 5L20 6",
  compare: "M3 4h18v16H3zM3 9h18M3 14h18M9 4v16m6-16v16",
  code: "m7 7-5 5 5 5m10-10 5 5-5 5m-3-14-4 18",
  globe: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M3 12h18M12 3q8 9 0 18-8-9 0-18",
  book: "M5 20V5q0-2 2-2h12v14H7q-4 0-2 3 0 1 2 1h12M9 7h6",
  lock: "M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3m-4 4v3",
  home: "M3 10 12 3l9 7v11h-6v-7H9v7H3z",
  menu: "M3 6h18M3 12h18M3 18h18",
  plus: "M4 12h16M12 4v16",
  help: "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0M9 9a3 3 0 1 1 4 3c-1 .3-1 1-1 2m0 3h.01",
  play: "M5 3v18l15-9z",
  key: "M14 4a5 5 0 1 1 0 10l-7 7H3v-4l7-7a5 5 0 0 1 4-6zm2 4h.01",
};
function icon(name, size = 18) {
  return `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.7" aria-hidden="true"><path d="${glyph[name]}"/></svg>`;
}
function ext(href, label, ico = "") {
  return `<a href="${href}" target="_blank" rel="noopener">${ico ? icon(ico) : ""}${label}${icon("ne", 14)}</a>`;
}
function navLink(href, label, active, ico = "") {
  return `<a href="#${href}" ${active ? 'aria-current="page"' : ""}>${ico ? icon(ico) : ""}${label}</a>`;
}
let current = { key: "cloud", task: "run", lang: "cli" };
const route = (task = current.task, key = current.key, lang = current.lang) =>
  task + "/" + key + (lang === "ts" && key !== "web" && task !== "save" ? "/ts" : "");
function mast(view) {
  const links =
    navLink("start", "Get started", view === "start") +
    navLink("tour/" + current.key, "Walkthrough", view === "tour") +
    navLink(route(), "Guides", view === "guide") +
    navLink("compare", "Compare features", view === "compare");
  const references = refs.map(([i, label, path]) => ext(docRoot + path, label, i)).join("");
  const dark = document.documentElement.dataset.theme === "dark";
  $("#mast").innerHTML = `<div class="top wrap">
    <a class="brand" href="#start"><img src="assets/mark.svg" alt="">microsandbox<span>/</span><b>docs</b></a>
    <nav aria-label="Documentation">${links}<details><summary>Reference ${icon("down", 13)}</summary><div class="popover">${references}</div></details></nav>
    <button class="search" aria-label="Search guides" data-search>${icon("search")}<span>Search docs</span><kbd>⌘ K</kbd></button>
    <button class="theme" aria-label="Use ${dark ? "light" : "dark"} theme" data-theme-toggle>${icon(dark ? "sun" : "moon", 20)}</button>
    <a class="dash" href="https://dashboard.microsandbox.dev" target="_blank" rel="noopener">Dashboard ${icon("ne", 14)}</a>
    <details class="mobile"><summary aria-label="Menu">${icon("menu", 21)}</summary><div class="popover">${links}${Object.keys(
      topics,
    )
      .map((t) =>
        navLink(route(t), topics[t].title, view === "guide" && current.task === t, topics[t].icon),
      )
      .join("")}${references}${ext("https://dashboard.microsandbox.dev", "Dashboard")}</div></details>
  </div>`;
}
function art(key) {
  return `<div class="picture ${key}">${artwork[key]}</div>`;
}
const preview = '<span class="preview">Preview</span>';
function landing() {
  const choice = (key) => {
    const p = places[key];
    return `<a class="choice ${key}" href="#run/${key}">
      ${art(key)}<div class="caption">
        <h2>${p.title}${p.preview ? preview : ""}</h2>
        <p>${p.intro}</p>
        <span class="cta">${p.link} ${icon("arrow")}</span>
      </div></a>`;
  };
  const items = [
    ["terminal", "Follow a command", "#tour/" + current.key],
    ["code", "Choose an SDK", docRoot + "/sdk/overview"],
    ["layers", "Save a snapshot", "#save/" + current.key],
    ["compare", "Compare features", "#compare"],
  ];
  return `<div class="landing wrap">
    <section class="opening"><h1>Where do you want to run Linux?</h1>
    <p>Each sandbox has its own Linux kernel and filesystem. Start one and run your first command.</p></section>
    <div class="choices">${["vm", "cloud", "web"].map(choice).join("")}</div>
    <a class="wasmlink wasm" href="#run/wasm">${icon("chip", 21)}<strong>No hardware virtualization?</strong> <span>Unkernel runs Linux locally with WebAssembly, even without KVM.</span>${preview}<b>Try local Wasm ${icon("arrow")}</b></a>
    <section class="shortcuts"><h2>More ways to get started</h2>
    <div>${items.map(([ic, txt, path]) => `<a href="${path}" ${path[0] === "#" ? "" : 'target="_blank" rel="noopener"'}>${icon(ic, 19)}${txt}${icon(path[0] === "#" ? "arrow" : "ne", 15)}</a>`).join("")}</div></section>
  </div>`;
}
function escapeText(txt) {
  return txt.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}
function highlight(str) {
  const tokens =
    /("[^"\n]*"|'[^'\n]*')|\b(const|import|from|await|try|finally|new|msb|curl|export)\b|(--[\w-]+)|(\b(?:Sandbox|OpfsSnapshotStore)\b)/g;
  return escapeText(str).replace(
    tokens,
    (match, quoted, word, flag) =>
      `<span class="${quoted ? "str" : word ? "kw" : flag ? "flag" : "type"}">${match}</span>`,
  );
}
function block(code, title, output) {
  return `<div class="snippet">
    <div class="filebar">${icon(title.endsWith(".ts") ? "code" : "terminal", 17)}${title}<button class="copy" aria-label="Copy ${title} code">${icon("copy", 16)}<span>Copy</span></button></div>
    <pre tabindex="0"><code>${highlight(code)}</code></pre>
    ${output ? `<div class="output"><span>Expected output</span><code>${output}</code></div>` : ""}</div>`;
}
function sidebar() {
  return `<aside class="side"><div class="group">Start here</div>
    ${navLink("start", "Get started", false, "home")}
    ${navLink("tour/" + current.key, "Walkthrough", false, "play")}
    ${navLink("compare", "Compare features", false, "compare")}
    <div class="group">Guides</div>
    ${Object.keys(topics)
      .map((t) => navLink(route(t), topics[t].title, t === current.task, topics[t].icon))
      .join("")}
    <div class="group">Reference</div>
    ${refs.map(([ic, l, path]) => ext(docRoot + path, l, ic)).join("")}</aside>`;
}
function guide() {
  const { task, key, lang } = current;
  const p = places[key],
    g = example(task, key, lang);
  const next = task === "run" ? "file" : task === "file" ? "save" : "run";
  const toggle = task !== "save" && key !== "web";
  const setupInfo =
    g.setup && !(lang === "ts" && key === "vm")
      ? `<details class="extra"><summary>${g.setup.label} ${icon("plus", 16)}</summary>
    <p>${g.setup.body}</p>${g.setup.code ? block(g.setup.code, key === "web" ? "vite.config.ts" : "Bash") : ""}</details>`
      : "";
  const setupIntro =
    task !== "save" && lang === "cli" && ["cloud", "vm"].includes(key)
      ? `<a href="${docRoot}/cli/overview#install" target="_blank" rel="noopener">Install the CLI</a> if you don’t have it yet. `
      : "";
  const action = {
    vm: ["wasm", "Use Wasm without KVM"],
    cloud: ["vm", "Run it locally"],
    wasm: ["web", "Use the browser SDK"],
    web: ["wasm", "Use Wasm from the CLI"],
  }[key];
  return `<div class="guide wrap ${key}">${sidebar()}
    <article>
      <div class="crumbs"><a href="#start">Docs</a>${icon("next", 13)}Guides ${icon("next", 13)}<strong>${topics[task].title}</strong></div>
      <nav aria-label="Environment" class="locations">${keys.map((k) => navLink(route(task, k), places[k].label, key === k, places[k].icon)).join("")}</nav>
      <h1>${g.title}</h1><p class="lead">${g.lead}</p>
      <h2>Before you start ${p.preview ? preview : ""}</h2>
      <p>${setupIntro}${g.need}</p>${setupInfo}
      <div class="runrow"><h2>${g.heading}</h2>${toggle ? `<div class="switch">${navLink(route(task, key, "cli"), "CLI", lang === "cli")}${navLink(route(task, key, "ts"), "TypeScript", lang === "ts")}</div>` : ""}</div>
      ${block(g.code, g.label, g.output)}
      <p>${g.result} ${g.after}</p>
      <details class="extra problem"><summary>${icon("help", 17)}${g.issue} ${icon("plus", 16)}</summary><p>${g.fix}</p></details>
      <a class="nextpage" href="#${route(next)}">Next <strong>${topics[next].title}</strong>${icon("arrow")}</a>
    </article>
    <aside class="margin"><div class="plate">${art(key)}<div class="group">${task === "save" ? "What gets saved" : "Where it runs"}</div>
      <p>${g.why || p.why}</p><ol>${(g.path || p.path).map((l) => `<li>${l}</li>`).join("")}</ol></div>
      <a href="#${route(task, action[0])}">${action[1]} ${icon("arrow", 15)}</a>
      ${key === "cloud" ? ext(docRoot + "/cloud/pricing", "Plans and pricing") : ""}
    </aside></div>`;
}
function compare() {
  return `<div class="matrix wrap">
    <div class="opening"><h1>What works where?</h1>
      <p>Unkernel runs Linux as WebAssembly. You can use it from the local CLI or embed it in a web app.</p>
    </div>
    <div class="tablebox" tabindex="0" role="region" aria-label="Feature comparison">
    <table><thead><tr><th scope="col"><span class="group">Environment</span><small>Pick one to get started</small></th>
    ${keys.map((k) => `<th class="${k}" scope="col"><a href="#run/${k}">${art(k)}<strong>${places[k].label} ${icon("arrow", 15)}</strong><small>${places[k].tech}${places[k].preview ? " · Preview" : ""}</small></a></th>`).join("")}</tr></thead>
    <tbody>${comparison
      .map(
        ([q, t, answers, note], i) => `<tr>
      <th scope="row"><button data-row="${i}" aria-expanded="false" aria-controls="note-${i}">${icon("plus", 16)}${q}</button></th>
      ${keys.map((k, j) => `<td><a href="#${t}/${k}">${answers[j]}</a></td>`).join("")}</tr>
      <tr class="explain" id="note-${i}" hidden><td colspan="5">${note}</td></tr>`,
      )
      .join("")}</tbody></table></div>
    <p class="hint">Expand a row for details. Select a cell to open the guide for that environment.</p>
    <section class="onphone">${keys.map((k, j) => `<details class="${k}"><summary>${icon(places[k].icon)}${places[k].label} ${places[k].preview ? preview : ""}${icon("plus")}</summary>${comparison.map(([q, t, a]) => `<a href="#${t}/${k}"><strong>${q}</strong><span>${a[j]}</span></a>`).join("")}</details>`).join("")}</section>
    </div>`;
}
function render() {
  const [task, key, lang] = location.hash.slice(1).split("/");
  const view =
    task === "tour"
      ? "tour"
      : Object.hasOwn(topics, task)
        ? "guide"
        : task === "compare"
          ? "compare"
          : "start";
  if (view === "guide")
    current = { task, key: keys.includes(key) ? key : "cloud", lang: lang === "ts" ? "ts" : "cli" };
  if (view === "tour") current = { task: "run", key: keys.includes(key) ? key : "cloud", lang: "cli" };
  mast(view);
  $("#content").innerHTML =
    view === "tour" ? tour() : view === "guide" ? guide() : view === "compare" ? compare() : landing();
  document.title = $("h1").textContent + " · microsandbox docs";
  $("#content").focus({ preventScroll: true });
  window.scrollTo(0, 0);
}
const finder = $("#finder");
function results() {
  const query = $("#query").value.toLowerCase().trim();
  const words = query.replace(/snapshots/g,"snapshot").split(/\s+/);
  const matches = [
    ["start", "Choose an environment", "get started machine home", "home"],
    ["tour/" + current.key, "Walkthrough", "how it works first command", "play"],
    ["compare", "Compare features", "available support compatibility limits", "compare"],
  ];
  // Index the selected environment explicitly. “No cloud account” on a local guide would otherwise match “cloud”.
  for (const [id, t] of Object.entries(topics))
    for (const key of keys) {
      const p = places[key];
      const extra =
        key === "wasm"
          ? "no kvm without virtualization webassembly"
          : key === "web"
            ? "webassembly wasm vite javascript"
            : key === "cloud"
              ? "remote api hosted credentials key"
              : "native hardware virtualization libkrun";
      matches.push([
        id + "/" + key,
        t.title + " · " + p.label,
        [t.find, p.title, p.tech, extra].join(" "),
        p.icon,
      ]);
    }
  $("#results").innerHTML =
    matches
      .filter(([_, l, w]) => words.every((s) => (l + " " + w).toLowerCase().includes(s)))
      .map(([href, l, _, ic]) => navLink(href, l, false, ic))
      .join("") || "<p>No matching guides. Try “command” or “file”.</p>";
}
function openSearch() {
  $("#query").value = "";
  results();
  finder.showModal();
  $("#query").focus();
}
$("#query").oninput = results;
$("#query").onkeydown = (e) => {
  if (e.key === "Enter") {
    e.preventDefault();
    $("#results a")?.click();
  }
  if (e.key === "ArrowDown") {
    e.preventDefault();
    $("#results a")?.focus();
  }
};
document.addEventListener("keydown", (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    openSearch();
  }
  if (e.key === "Escape") document.querySelectorAll("header details").forEach((d) => (d.open = false));
});
document.addEventListener("click", async (e) => {
  const el = e.target.closest("button,a");
  // Keep the current route when the skip link moves focus to the guide.
  if (el?.matches(".skip")) {
    e.preventDefault();
    $("#content").focus();
    return;
  }
  document.querySelectorAll("header details").forEach((d) => {
    if (!d.contains(e.target) || el?.tagName === "A") d.open = false;
  });
  if (e.target === finder || el?.closest("#results")) finder.close();
  if (!el) return;
  if (el.matches("[data-search]")) openSearch();
  if (el.matches("[data-theme-toggle]")) {
    const root = document.documentElement;
    const dark = root.dataset.theme === "dark";
    root.dataset.theme = dark ? "light" : "dark";
    el.innerHTML = icon(dark ? "moon" : "sun", 20);
    el.setAttribute("aria-label", dark ? "Use dark theme" : "Use light theme");
  }
  if (el.matches("[data-row]")) {
    const row = $("#note-" + el.dataset.row);
    row.hidden = !row.hidden;
    el.setAttribute("aria-expanded", String(!row.hidden));
  }
  if (el.matches(".copy")) {
    const code = el.closest(".snippet").querySelector("code");
    const old = el.innerHTML;
    try {
      await navigator.clipboard.writeText(code.textContent);
      el.innerHTML = icon("check", 16) + " Copied";
      $("#status").textContent = "Code copied";
    } catch {
      const selection = getSelection();
      selection.selectAllChildren(code);
      el.textContent = "Selected";
      $("#status").textContent = "Press Control C or Command C to copy";
    }
    setTimeout(() => {
      el.innerHTML = old;
      $("#status").textContent = "";
    }, 1600);
  }
});
window.addEventListener("hashchange", render);
render();
