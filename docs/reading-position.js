// On Back/Forward, native scroll restoration can run against the outgoing
// article. A short page then clips the saved position of a longer guide.
(() => {
  const positions = new Map();
  const key = () => window.navigation?.currentEntry?.key ?? location.pathname;
  let pending;
  function remember() {
    if (pending || location.hash || document.getElementById("msb-playground")) return;
    positions.set(key(), scrollY);
    if (positions.size > 100) positions.delete(positions.keys().next().value);
  }

  function cancel() {
    cancelAnimationFrame(pending);
    pending = undefined;
  }

  window.addEventListener("scroll", remember, { passive: true });
  document.addEventListener("click", event => {
    if (event.target.closest?.("a[href]")) remember();
  }, true);
  window.addEventListener("popstate", () => {
    cancel();
    const entry = key();
    const top = positions.get(entry);
    // The router owns heading links and the terminal owns its image history.
    if (location.hash || top === undefined) return;
    const deadline = performance.now() + 1000;
    let settled = 0;
    function restore() {
      if (entry !== key() || performance.now() > deadline) return cancel();
      const active = document.querySelector('#sidebar a[aria-current="page"]');
      if ((!active || active.pathname === location.pathname) &&
          document.documentElement.scrollHeight >= top + innerHeight - 1) {
        // Wait for both the router and the browser to finish their layout passes.
        if (Math.abs(scrollY - top) > 1) {
          window.scrollTo({ top, behavior: "instant" });
          settled = 0;
        } else if (++settled === 3) {
          return cancel();
        }
      }
      pending = requestAnimationFrame(restore);
    }
    pending = requestAnimationFrame(restore);
  }, true);

  // A reader's next scroll, key press or click always wins.
  for (const event of ["wheel", "touchstart", "pointerdown", "keydown", "pagehide"]) {
    window.addEventListener(event, cancel, { passive: true });
  }
})();
