// Mintlify links both Desktop menu items to their respective quickstarts.
// Keep the reader on the same topic where both runtimes have a guide.
(() => {
  const desktop = /^\/desktop\/(native|wasm)\/(.+?)\/?$/;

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
})();
