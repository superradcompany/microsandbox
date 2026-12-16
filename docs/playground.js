(() => {
  // Mintlify swaps the article on navigation. Load xterm only while the playground is open.
  if (window.__msbPlayground) return;
  // Pin the launcher, worker and guest images together. A local Mintlify
  // preview always uses the files produced by scripts/docs-playground/build.mjs.
  const release = "e6e9f6559aa4f4e88e99eaf2";
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(location.hostname);
  const base = release && !local
    ? `https://assets.microsandbox.dev/playground/${release}/`
    : "/playground-assets/";
  window.__msbPlayground = { base };
  for (const weight of [400, 700]) {
    const source = `url("${base}maple-mono-${weight}.woff2") format("woff2")`;
    document.fonts.add(new FontFace("Playground Maple Mono", source, { weight: String(weight), display: "swap" }));
  }
  window.dispatchEvent(new Event("msb-playground-ready"));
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
      const { mount } = await import(base + "terminal.mjs");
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
