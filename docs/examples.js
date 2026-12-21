// Keep Mintlify's individual pages and URLs. Within Guide, neighboring pages
// with the same topic path are alternatives, not consecutive reading steps.
(() => {
  const labels = { native: "Native VM", wasm: "Wasm VM", cloud: "Cloud", web: "Browser", mobile: "Mobile" };
  const key = "msb-guide-platform";
  // Prefer the last explicitly selected runtime that the topic supports.
  // Reading a Cloud guide, for instance, should not erase a Wasm preference.
  let preferences = [];
  try {
    preferences = (localStorage.getItem(key) || "").split(",").filter(name => Object.hasOwn(labels, name));
  } catch { /* Storage can be disabled. The current tab still works. */ }

  function route(path) {
    const match = path.match(/^\/(?:desktop\/(native|wasm)|(cloud|mobile|web))\/(.+?)\/?$/);
    if (!match || /^(changelog|migrations)\//.test(match[3])) return;
    return { platform: match[1] || match[2], topic: match[3] };
  }

  function remember(platform) {
    preferences = [platform, ...preferences.filter(name => name !== platform)];
    try {
      localStorage.setItem(key, preferences.join(","));
    } catch { /* Continue with the in-memory choice. */ }
  }

  function preferred(pages) {
    for (const platform of preferences) {
      const match = pages.find(page => page.platform === platform);
      if (match) return match;
    }
    return pages[0];
  }

  // Keep Back and Forward at the same results without adding a history entry
  // for each keystroke. A fresh visit to Guide starts with the full list.
  const searches = new Map();
  const paused = new Map();
  let library, loading, session;
  const demoFor = topic => library?.demos.find(item => "how-to/" + item.topic === topic);

  // Leave the ordinary MDX links and runtime switch usable on a docs-only
  // build. The optional module lists precisely the images built for this site.
  function loadExamples() {
    // Mintlify can load the site scripts in either order.
    if (!window.__msbPlayground) return;
    loading ??= import(window.__msbPlayground.base + "demos.mjs").then(module => {
      library = module;
      refreshCatalog?.();
      sync();
    }, () => console.warn("Browser examples unavailable. Build the playground assets to enable them."));
  }

  const entryKey = () => window.navigation?.currentEntry?.key ?? location.pathname;
  const normalize = text => text.toLowerCase().replace(/[\s./-]+/g, "");

  function setExpanded(button, expanded) {
    const label = expanded ? "Close demo" : paused.has(location.pathname) ? "Resume demo" : button.dataset.action;
    button.setAttribute("aria-expanded", String(expanded));
    button.setAttribute("aria-label", label + " · " + button.dataset.title);
    button.textContent = expanded ? "Close" : label;
  }

  function leaveDemo(discard = false) {
    if (!session) return;
    const { button, panel, dispose, path } = session;
    session = undefined;
    // The dialog lives in the top layer. Return its contents to the panel
    // before detaching, so Back restores a usable workspace.
    panel.querySelector("dialog[open]")?.close();
    panel.remove();
    if (discard) dispose();
    else {
      paused.set(path, { panel, dispose });
      panel.dispatchEvent(new Event("msb-session-change"));
    }
    setExpanded(button, false);
    button.removeAttribute("aria-controls");
  }

  function clearDemo() {
    // Only pop entries we pushed. Closing a shared link must leave the
    // reader in the guide, even if they arrived from a different site.
    leaveDemo(true);
    if (history.state?.msbDemo?.page === location.pathname) history.back();
    else {
      history.replaceState(history.state, "", location.pathname + location.search);
    }
  }

  function disclosure(item) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "msb-run-demo";
    button.dataset.example = item.id;
    button.dataset.title = item.title;
    // Some guides demonstrate one step, such as restoring a volume,
    // without installing the agent named in the article.
    button.dataset.action = item.action ?? "Run demo";
    button.title = "Run in your browser · " + library.downloadLabel(item);
    setExpanded(button, false);
    button.onclick = () => {
      if (session?.button === button) return clearDemo();
      const msbDemo = { page: location.pathname };
      history.pushState({ ...history.state, msbDemo }, "", "#try");
      sync();
    };
    return button;
  }

  let directory, refreshCatalog;
  function mountCatalog() {
    const catalog = document.getElementById("msb-examples");
    if (!catalog || catalog === directory) return;
    const input = catalog.querySelector('input[type="search"]');
    if (!input || !catalog.querySelector("li a")) return;
    const status = catalog.querySelector(".msb-match-count");
    directory = catalog;
    const sections = [...catalog.querySelectorAll("section")].map(section => {
      const title = section.querySelector("h2").textContent;
      const entries = [...section.querySelectorAll("li")].map(row => {
        // The directory lists every runtime. The older, scoped indexes
        // contain one article link per example.
        const name = row.querySelector(".msb-example-name");
        const links = [...row.querySelectorAll(".msb-versions a, :scope > a[href]")];
        const pages = links.map(link => ({ ...route(link.pathname), link }));
        const label = (name ?? links[0]).textContent;
        const text = [title, label, ...pages.map(page => labels[page.platform])];
        let shortcut;
        if (name) {
          shortcut = document.createElement("a");
          shortcut.textContent = label;
          name.replaceChildren(shortcut);
          for (const { link, platform } of pages) {
            link.setAttribute("aria-label", labels[platform] + " · " + label);
          }
        }
        const topic = pages[0]?.topic;
        return { row, pages, shortcut, topic, text: normalize(text.join(" ")) };
      });
      return { section, entries };
    });

    // Build platform & interactive-demo filter chips when multi-platform versions exist.
    const bar = catalog.querySelector(".msb-catalog-bar");
    const availablePlatforms = new Set(sections.flatMap(s => s.entries.flatMap(e => e.pages.map(p => p.platform))));
    let activeFilter = "all";
    const chipButtons = [];
    let demoChip;
    if (bar && availablePlatforms.size > 1 && !bar.querySelector(".msb-filter-chips")) {
      const chips = document.createElement("div");
      chips.className = "msb-filter-chips";
      chips.setAttribute("role", "group");
      chips.setAttribute("aria-label", "Filter by runtime");
      const specs = [
        { id: "all", label: "All" },
        ...["native", "wasm", "cloud", "web", "mobile"].filter(id => availablePlatforms.has(id)).map(id => ({ id, label: labels[id] })),
        { id: "demo", label: "Try in browser", hidden: true },
      ];
      for (const spec of specs) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "msb-filter-chip";
        btn.dataset.filter = spec.id;
        btn.setAttribute("aria-pressed", String(spec.id === "all"));
        btn.textContent = spec.label;
        if (spec.hidden) {
          btn.hidden = true;
          demoChip = btn;
        }
        btn.addEventListener("click", () => {
          activeFilter = spec.id;
          for (const other of chipButtons) {
            other.setAttribute("aria-pressed", String(other.dataset.filter === activeFilter));
          }
          if (spec.id !== "all" && spec.id !== "demo") remember(spec.id);
          filter();
        });
        chipButtons.push(btn);
        chips.append(btn);
      }
      bar.append(chips);
    }

    function filter() {
      if (demoChip && library?.demos?.length) {
        demoChip.hidden = false;
      }
      const query = input.value.trim();
      const terms = query ? query.split(/\s+/).map(normalize) : [];
      const runtime =
        (activeFilter !== "all" && activeFilter !== "demo" ? activeFilter : undefined) ??
        terms.find(term => Object.hasOwn(labels, term));
      let count = 0;
      for (const { section, entries } of sections) {
        let matches = 0;
        for (const { row, pages, shortcut, topic, text } of entries) {
          const textMatch = terms.every(term => text.includes(term));
          const chipMatch =
            activeFilter === "all" ||
            (activeFilter === "demo"
              ? Boolean(topic && demoFor(topic))
              : pages.some(p => p.platform === activeFilter));
          row.hidden = !(textMatch && chipMatch);
          if (shortcut) shortcut.href = (pages.find(p => p.platform === runtime) ?? preferred(pages)).link.pathname;
          if (!row.hidden) matches++;
        }
        section.hidden = !matches;
        count += matches;
      }
      status.textContent =
        !query && activeFilter === "all"
          ? ""
          : count
            ? count + (count === 1 ? " example" : " examples")
            : "No matching examples. Try a different filter or keyword.";
    }

    refreshCatalog = filter;
    input.value = searches.get(entryKey()) ?? "";
    input.addEventListener("input", () => {
      const key = entryKey();
      if (input.value) searches.set(key, input.value);
      else searches.delete(key);
      if (searches.size > 50) searches.delete(searches.keys().next().value);
      filter();
    });
    input.parentElement.hidden = false;
    loadExamples();
    filter();
  }

  // Bookmarks from the old directory go straight to the corresponding
  // article. Replacing the entry keeps Back from bouncing through the index.
  function openBookmark(current, playground = false) {
    const id = location.hash.slice(playground ? 1 : "#demo-".length);
    const paused = library?.pausedDemos?.find(demo => demo.id === id);
    // The playground handles its own live demos and image picker.
    const item = paused || (!playground && library?.demos.find(demo => demo.id === id));
    if (!item) return;
    const runtime = current?.platform ?? preferred([{ platform: "native" }, { platform: "wasm" }]).platform;
    location.replace("/desktop/" + runtime + "/how-to/" + item.topic + location.search + (paused ? "" : "#try"));
  }

  function mountExercise(path, article) {
    // Mintlify updates the URL before replacing the directory with an
    // article. Wait for its runtime switch to avoid a second, transient button.
    const parent = document.getElementById("msb-guide-switch");
    let button = document.querySelector("[data-guide-demo]");
    if (button && (!article || button.dataset.guideDemo !== path || button.parentElement !== parent)) {
      button.remove();
      button = undefined;
    }
    if (article && parent && !button) {
      button = disclosure(article);
      button.dataset.guideDemo = path;
      parent.append(button);
    }
    const open = article && location.hash === "#try";
    if (session && (!open || session.button !== button || !session.panel.isConnected)) leaveDemo();
    if (!button || !open || session) return;

    const saved = paused.get(path);
    paused.delete(path);
    const panel = saved?.panel ?? document.createElement("div");
    panel.id = "msb-demo-" + article.id;
    panel.className = "msb-guide-demo";
    parent.after(panel);
    setExpanded(button, true);
    button.setAttribute("aria-controls", panel.id);
    session = { button, panel, path, dispose: saved?.dispose ?? library.mountDemo(panel, article) };
    if (saved) panel.dispatchEvent(new Event("msb-session-change"));
  }

  // Mintlify mounts each group on expansion. Read the available destinations
  // from that group so adding a page to docs.json also adds its switch link.
  function collect(nav) {
    const groups = new Map();
    for (const link of nav.querySelectorAll("li > a[href]")) {
      const target = route(link.pathname);
      if (!target) continue;
      const list = link.closest("ul");
      if (!groups.has(list)) groups.set(list, new Map());
      const topics = groups.get(list);
      if (!topics.has(target.topic)) topics.set(target.topic, []);
      topics.get(target.topic).push({ ...target, link, row: link.parentElement });
    }
    return groups;
  }

  function renderSwitch(pages, path) {
    const header = document.getElementById("header");
    if (!header) return;
    const old = document.getElementById("msb-guide-switch");
    if (old?.dataset.page === path) return;
    old?.remove();
    if (pages.length < 2) {
      // A single-runtime example still needs context when opened from Guide.
      if (pages[0].topic.startsWith("how-to/")) {
        header.querySelector(".eyebrow")?.setAttribute("data-msb-scope", labels[pages[0].platform]);
      }
      return;
    }

    const bar = document.createElement("nav");
    bar.id = "msb-guide-switch";
    bar.dataset.page = path;
    bar.setAttribute("aria-label", "Platform for this guide");
    for (const { platform, link } of pages) {
      const choice = document.createElement("a");
      choice.href = link.pathname;
      choice.textContent = labels[platform];
      if (link.pathname === path) choice.setAttribute("aria-current", "page");
      bar.append(choice);
    }
    header.after(bar);
  }

  // Use the next topic within this section, skipping copies of the current
  // article and examples that are unavailable for this platform.
  function paginate(topics, current, platform) {
    const nav = document.getElementById("pagination");
    if (!nav) return;
    const pages = [...topics.values()].map(group => group.find(page => page.platform === platform)).filter(Boolean);
    const index = pages.findIndex(page => page.topic === current);
    for (const link of nav.querySelectorAll("a[rel]")) {
      const prev = link.rel === "prev";
      const neighbor = pages[index + (prev ? -1 : 1)];
      const path = neighbor?.link.pathname || (prev && current.startsWith("how-to/") ? "/guide" : "");
      link.toggleAttribute("data-msb-end", !path);
      if (!path || link.pathname === path) continue;
      const title = neighbor?.row.dataset.title || "All examples";
      link.setAttribute("href", path);
      link.setAttribute("aria-label", (prev ? "Previous: " : "Next: ") + title);
      link.dataset.msbTopic = "";
      link.removeAttribute("data-msb-other-platform");
      const name = link.querySelector("div");
      if (name) name.textContent = title;
    }
  }

  let lastPath;
  function sync() {
    const path = location.pathname.replace(/\/$/, "");
    const current = route(path);
    const bar = document.getElementById("msb-guide-switch");
    if (bar && bar.dataset.page !== path) bar.remove();
    if (path !== lastPath) {
      document.querySelector("#header [data-msb-scope]")?.removeAttribute("data-msb-scope");
      lastPath = path;
    }
    const index = path === "/guide" || current?.topic === "how-to/overview";
    if (index) {
      mountCatalog();
      if (location.hash.startsWith("#demo-")) {
        loadExamples();
        openBookmark(current);
      }
    } else if (path === "/playground" && location.hash) {
      loadExamples();
      openBookmark(current, true);
    } else if (current?.topic.startsWith("how-to/")) loadExamples();

    // On phones Mintlify mounts a second copy in the navigation drawer.
    for (const nav of document.querySelectorAll("#navigation-items")) {
      if (!nav.querySelector('a[href="/guide"]')) continue;
      for (const topics of collect(nav).values()) {
        const active = topics.get(current?.topic);
        if (active?.some(page => page.link.pathname === path)) {
          renderSwitch(active, path);
          if (current.topic !== "how-to/overview" && [...topics.values()].some(group => group.length > 1)) {
            paginate(topics, current.topic, current.platform);
          }
        }
        for (const [topic, pages] of topics) {
          const selected = pages.find(page => page.link.pathname === path) || preferred(pages);
          for (const page of pages) {
            // Old catalog bookmarks still work. Guide is the single entry point.
            const extraIndex = topic === "how-to/overview" && page.link.pathname !== path;
            page.row.toggleAttribute("data-msb-alternate", page !== selected || extraIndex);
          }
        }
      }
    }
    mountExercise(path, demoFor(current?.topic));
  }

  window.addEventListener("msb-playground-ready", sync, { once: true });
  window.addEventListener("hashchange", sync);
  window.addEventListener("popstate", sync);
  window.addEventListener("pageshow", sync);

  // Reuse Mintlify's router when the sidebar has the target mounted. A
  // modified click or a copied link always uses the real platform URL.
  document.addEventListener("click", event => {
    if (event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const link = event.target.closest?.("a[href]");
    if (!link) return;
    // When a reader comes from a platform tab, open Guide in that context.
    if (link.pathname === "/guide" && !document.querySelector('#navigation-items a[href="/guide"]')) {
      const origin = route(location.pathname);
      if (origin) remember(origin.platform);
    }
    if (link.closest(".msb-versions")) remember(route(link.pathname).platform);
    if (!link.matches("#msb-guide-switch a, #pagination a[data-msb-topic]")) return;
    if (link.closest("#msb-guide-switch")) remember(route(link.pathname).platform);
    if (link.pathname === location.pathname) {
      event.preventDefault();
      sync();
      return;
    }
    const target = document.querySelector(`#sidebar #navigation-items a[href="${CSS.escape(link.pathname)}"]`);
    if (target) {
      event.preventDefault();
      event.stopPropagation();
      target.click();
    } else {
      // The link's original router destination can differ after a switch.
      event.stopPropagation();
    }
  }, true);

  const observer = new MutationObserver(records => {
    // Code highlighting and terminal output also mutate the document.
    // Only rebuild when navigation or an article is mounted or updated.
    if (location.pathname.replace(/\/$/, "") !== lastPath) return sync();
    const containers = "#navigation-items, #pagination, #header, #msb-examples";
    for (const { target, addedNodes } of records) {
      if (target.closest?.("#navigation-items, #pagination") ||
          [...addedNodes].some(node => node.matches?.(containers) || node.querySelector?.(containers))) {
        sync();
        return;
      }
    }
  });
  observer.observe(document.documentElement, { subtree: true, childList: true });
  sync();
})();
