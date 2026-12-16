// Mintlify links both Desktop menu items to their respective quickstarts.
// Keep the reader on the same topic where both runtimes have a guide, and
// render a persistent Native VM / Wasm VM switch below the header on Desktop pages.
(() => {
  const desktop = /^\/desktop\/(native|wasm)\/(.+?)\/?$/;
  const runtimes = [
    { id: "native", label: "Native VM", icon: "/images/native.svg" },
    { id: "wasm", label: "Wasm VM", icon: "/images/wasm.svg" },
  ];

  // Mintlify synthesizes hover on the trigger and on the portaled popup from
  // mouseover/out. Leave click, touch, focus and keyboard events to its menu.
  function desktopMenu(element) {
    const trigger = element?.closest?.('#navbar button.nav-tabs-item[aria-haspopup="menu"]');
    if (trigger?.textContent.trim() === "Desktop") return trigger;
    const popup = element?.closest?.('[role="menu"]');
    return popup?.querySelector('.nav-dropdown-item[href^="/desktop/"]') ? popup : null;
  }

  function skipHover(event) {
    const from = desktopMenu(event.target);
    const to = desktopMenu(event.relatedTarget);
    if (from !== to && (from || to)) event.stopPropagation();
  }

  document.addEventListener("mouseover", skipHover, true);
  document.addEventListener("mouseout", skipHover, true);

  function sharedTopic(topic) {
    // Runtime-specific setup, releases, and troubleshooting have no counterpart.
    if (/^(?:changelog|troubleshooting|how-to\/(?:docker|guest))(?:\/|$)/.test(topic)) return false;
    if (topic.startsWith("security/")) return ["security/network", "security/secrets"].includes(topic);
    if (topic.startsWith("migrations/")) return topic === "migrations/overview";
    return !["sdk/setup", "getting-started/versions", "how-to/sandboxing/kubernetes"].includes(topic);
  }

  function destinationFor(targetRuntime, topic) {
    if (sharedTopic(topic)) return `/desktop/${targetRuntime}/${topic}`;
    return `/desktop/${targetRuntime}/quickstart`;
  }

  function switchRuntime(event) {
    const link = event.target.closest?.('a[href^="/desktop/"]');
    if (!link || !link.closest('[role="menu"]')) return;
    const current = location.pathname.match(desktop);
    const target = link.pathname.match(desktop);
    if (!current || !target || current[1] === target[1] || !sharedTopic(current[2])) return;
    if (current[2] === "quickstart") return;

    // Pointer and keyboard users can also copy the matching URL or open a new
    // tab. On activation, let the browser follow it instead of the router's
    // original quickstart URL.
    link.setAttribute("href", `/desktop/${target[1]}/${current[2]}`);
    if (event.type === "click") event.stopPropagation();
  }

  for (const type of ["pointerover", "focusin", "click"]) {
    document.addEventListener(type, switchRuntime, true);
  }

  let lastPath;
  function syncDesktopSwitch() {
    const path = location.pathname.replace(/\/$/, "");
    const match = path.match(desktop);
    const existing = document.getElementById("msb-desktop-switch");

    // Examples (`how-to/`) and Changelog/Migration pages have their own navigation context.
    const isDesktopDoc =
      match &&
      !match[2].startsWith("how-to/") &&
      !match[2].startsWith("changelog/") &&
      !match[2].startsWith("migrations/");

    if (!isDesktopDoc) {
      existing?.remove();
      document.querySelector("#header .eyebrow[data-msb-redundant-eyebrow]")?.removeAttribute("data-msb-redundant-eyebrow");
      lastPath = path;
      return;
    }

    const header = document.getElementById("header");
    if (!header) return;
    if (existing?.dataset.page === path) return;
    existing?.remove();

    const [, activeRuntime, topic] = match;
    const isShared = sharedTopic(topic);

    const nav = document.createElement("nav");
    nav.id = "msb-desktop-switch";
    nav.dataset.page = path;
    nav.setAttribute("aria-label", "Desktop runtime");

    const group = document.createElement("div");
    group.className = "msb-runtime-pills";

    for (const rt of runtimes) {
      const a = document.createElement("a");
      a.href = rt.id === activeRuntime ? path : destinationFor(rt.id, topic);
      if (rt.id === activeRuntime) {
        a.setAttribute("aria-current", "page");
      } else if (!isShared) {
        a.title = `Open ${rt.label} quickstart (this page is ${activeRuntime === "native" ? "Native VM" : "Wasm VM"}-specific)`;
      }
      const img = document.createElement("img");
      img.src = rt.icon;
      img.alt = "";
      img.width = 16;
      img.height = 16;
      img.setAttribute("aria-hidden", "true");
      const span = document.createElement("span");
      span.textContent = rt.label;
      a.append(img, span);
      group.append(a);
    }

    nav.append(group);

    if (!isShared) {
      const note = document.createElement("span");
      note.className = "msb-runtime-note";
      note.textContent = `${activeRuntime === "native" ? "Native VM" : "Wasm VM"} only`;
      nav.append(note);
    }

    header.before(nav);
    const eyebrow = header.querySelector(".eyebrow");
    if (eyebrow) {
      const label = eyebrow.textContent?.trim();
      eyebrow.toggleAttribute("data-msb-redundant-eyebrow", label === "Native VM" || label === "Wasm VM");
    }
    lastPath = path;
  }

  window.addEventListener("popstate", syncDesktopSwitch);
  window.addEventListener("pageshow", syncDesktopSwitch);

  const observer = new MutationObserver(() => {
    const path = location.pathname.replace(/\/$/, "");
    const existing = document.getElementById("msb-desktop-switch");
    if (path !== lastPath || (path.match(desktop) && !existing && document.getElementById("header"))) {
      syncDesktopSwitch();
    }
  });
  observer.observe(document.documentElement, { subtree: true, childList: true });
  syncDesktopSwitch();
})();
