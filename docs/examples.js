// Keep Mintlify's individual pages and URLs. Within Guide, neighboring pages
// with the same topic path are alternatives, not consecutive reading steps.
(() => {
  const labels = { native: "Desktop", cloud: "Cloud" };
  const key = "msb-guide-platform";
  // Prefer the last explicitly selected environment that the topic supports.
  let preferences = [];
  try {
    preferences = (localStorage.getItem(key) || "").split(",").filter(name => Object.hasOwn(labels, name));
  } catch { /* Storage can be disabled. The current tab still works. */ }

  function route(path) {
    const match = path.match(/^\/(?:desktop\/(native)|(cloud))\/(.+?)\/?$/);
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
  const entryKey = () => window.navigation?.currentEntry?.key ?? location.pathname;
  const normalize = text => text.toLowerCase().replace(/[\s./-]+/g, "");

  let directory;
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

    // Build environment filter chips when multi-environment versions exist.
    const bar = catalog.querySelector(".msb-catalog-bar");
    const availablePlatforms = new Set(sections.flatMap(s => s.entries.flatMap(e => e.pages.map(p => p.platform))));
    let activeFilter = "all";
    const chipButtons = [];
    if (bar && availablePlatforms.size > 1 && !bar.querySelector(".msb-filter-chips")) {
      const chips = document.createElement("div");
      chips.className = "msb-filter-chips";
      chips.setAttribute("role", "group");
      chips.setAttribute("aria-label", "Filter by environment");
      const specs = [
        { id: "all", label: "All" },
        ...["native", "cloud"].filter(id => availablePlatforms.has(id)).map(id => ({ id, label: labels[id] })),
      ];
      for (const spec of specs) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "msb-filter-chip";
        btn.dataset.filter = spec.id;
        btn.setAttribute("aria-pressed", String(spec.id === "all"));
        btn.textContent = spec.label;
        btn.addEventListener("click", () => {
          activeFilter = spec.id;
          for (const other of chipButtons) {
            other.setAttribute("aria-pressed", String(other.dataset.filter === activeFilter));
          }
          if (spec.id !== "all") remember(spec.id);
          filter();
        });
        chipButtons.push(btn);
        chips.append(btn);
      }
      bar.append(chips);
    }

    function filter() {
      const query = input.value.trim();
      const terms = query ? query.split(/\s+/).map(normalize) : [];
      const runtime =
        (activeFilter !== "all" ? activeFilter : undefined) ??
        terms.find(term => Object.hasOwn(labels, term));
      let count = 0;
      for (const { section, entries } of sections) {
        let matches = 0;
        for (const { row, pages, shortcut, text } of entries) {
          const textMatch = terms.every(term => text.includes(term));
          const chipMatch = activeFilter === "all" || pages.some(p => p.platform === activeFilter);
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

    input.value = searches.get(entryKey()) ?? "";
    input.addEventListener("input", () => {
      const key = entryKey();
      if (input.value) searches.set(key, input.value);
      else searches.delete(key);
      if (searches.size > 50) searches.delete(searches.keys().next().value);
      filter();
    });
    input.parentElement.hidden = false;
    filter();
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
    }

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
  }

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
