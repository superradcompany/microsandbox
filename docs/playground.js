(() => {
  // Mintlify swaps the article on navigation. Load xterm only while the playground is open.
  if (window.__msbPlayground) return;
  window.__msbPlayground = true;
  let current;
  let dispose;

  function unmount() {
    current = undefined;
    dispose?.();
    dispose = undefined;
  }

  async function sync() {
    const root = document.getElementById("msb-playground-host");
    if ((current?.root ?? null) === root) return;
    unmount();
    if (!root) return;

    // A navigation or pagehide can complete while the module is still downloading.
    const session = current = { root };
    root.textContent = "Opening playground…";
    try {
      const { mount } = await import("/playground-assets/terminal.mjs");
      if (session === current) dispose = mount(root);
    } catch {
      if (session !== current) return;
      root.textContent = "Couldn’t open the playground. ";
      const retry = document.createElement("button");
      retry.textContent = "Reload";
      retry.onclick = () => location.reload();
      root.append(retry);
    }
  }

  new MutationObserver(sync).observe(document.documentElement, { childList: true, subtree: true });
  window.addEventListener("pagehide", event => { if (!event.persisted) unmount(); });
  window.addEventListener("pageshow", sync);
  sync();
})();
