// Use a fixed guest mode for the session. Scaling the canvas on resize keeps
// every window in place and avoids restarting X when the user expands the tab.
export function mountDisplay(container, session, onReady, stats, since) {
  const canvas = document.createElement("canvas");
  const ratio = Math.min(2.5, Math.max(0.53, container.clientWidth / container.clientHeight));
  // Keep within the framebuffer's one-megapixel limit.
  const height = Math.floor(Math.min(Math.sqrt(990000 / ratio), Math.max(520, container.clientHeight, 704 / ratio)));
  const width = Math.floor(height * ratio);

  let raf, frames = 0, started, timer, lastTick;
  const send = data => session.postMessage(data);
  function release() {
    send({ type: "release" });
  }
  window.addEventListener("blur", release);

  canvas.width = width;
  canvas.height = height;
  canvas.style.setProperty("--screen-aspect", width / height);
  canvas.setAttribute("aria-label", "Linux desktop. Press Escape to release the keyboard.");
  canvas.tabIndex = 0;
  const ctx = canvas.getContext("2d", { alpha: false });
  canvas.onblur = release;
  canvas.onkeydown = canvas.onkeyup = key;
  function key(event) {
    if (event.code === "Escape" && event.type === "keydown") return canvas.blur();
    // Leave browser shortcuts and traversal available outside the guest.
    if (event.metaKey || (event.code === "Tab" && event.shiftKey)) return;
    event.preventDefault();
    event.stopPropagation();
    if (!event.repeat) send({ type: "key", code: event.code, down: event.type === "keydown" });
  }
  container.replaceChildren(canvas);
  canvas.oncontextmenu = event => event.preventDefault();
  canvas.onpointerdown = canvas.onpointerup = canvas.onpointermove = event => {
    if (!event.isPrimary) return;
    const rect = canvas.getBoundingClientRect();
    const data = {
      type: "pointer",
      x: (event.clientX - rect.left) / rect.width,
      y: (event.clientY - rect.top) / rect.height,
    };
    if (event.type !== "pointermove") {
      data.button = event.button;
      data.down = event.type === "pointerdown";
      if (data.down) {
        canvas.focus({ preventScroll: true });
        canvas.setPointerCapture(event.pointerId);
      }
    }
    send(data);
  };
  canvas.onpointercancel = release;
  canvas.onwheel = event => {
    if (event.ctrlKey) return;
    event.preventDefault();
    if (event.deltaY) send({ type: "wheel", steps: -Math.sign(event.deltaY) });
  };

  function present(frame) {
    raf = requestAnimationFrame(() => {
      const { data, width, height } = frame;
      if (ctx) ctx.putImageData(new ImageData(data, width, height), 0, 0);
      session.postMessage({ type: "painted", pixels: data }, [data.buffer]);
      if (started === undefined) {
        lastTick = performance.now();
        started = ((lastTick - since) / 1000).toFixed(1);
        stats.textContent = started + "s boot";
        stats.title = width + " × " + height + " • Frames drawn in the last second";
        timer = setInterval(() => {
          const now = performance.now();
          const fps = Math.round(frames * 1000 / (now - lastTick));
          const label = started + "s boot · " + (fps ? fps + " fps" : "Idle");
          if (stats.textContent !== label) stats.textContent = label;
          frames = 0;
          lastTick = now;
        }, 1000);
        onReady(canvas);
      } else frames++;
    });
  }

  return {
    size: { width, height, dpi: 96 }, present,
    get canvas() { return canvas; },
    focus: () => canvas?.focus({ preventScroll: true }),
    dispose() {
      window.removeEventListener("blur", release);
      clearInterval(timer);
      cancelAnimationFrame(raf);
      canvas?.remove();
      stats.textContent = "";
    },
  };
}
