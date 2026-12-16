// Deadlines count time spent on the page. A startup or Python timeout
// must not expire just because the reader opened a different guide.
export function sessionClock() {
  const timers = new Set();
  let pausedAt, elapsed = 0;
  const now = () => (pausedAt ?? performance.now()) - elapsed;
  function arm(timer) {
    if (pausedAt !== undefined) return;
    timer.id = globalThis.setTimeout(() => {
      if (timer.interval) {
        timer.deadline = now() + timer.interval;
        arm(timer);
      } else timers.delete(timer);
      timer.fn();
    }, Math.max(0, timer.deadline - now()));
  }
  function after(fn, delay = 0, ...args) {
    const timer = { fn: () => fn(...args), deadline: now() + delay };
    timers.add(timer);
    arm(timer);
    return timer;
  }
  function every(fn, delay) {
    const timer = after(fn, delay);
    timer.interval = delay;
    return timer;
  }
  function cancel(timer) {
    if (timers.delete(timer)) globalThis.clearTimeout(timer.id);
  }
  function pause(value) {
    if (value === (pausedAt !== undefined)) return;
    if (value) {
      pausedAt = performance.now();
      for (const timer of timers) globalThis.clearTimeout(timer.id);
    } else {
      elapsed += performance.now() - pausedAt;
      pausedAt = undefined;
      for (const timer of timers) arm(timer);
    }
  }
  return { now, after, every, cancel, pause };
}

// A page can leave the screen in two ways. Mintlify detaches its article
// in the same document, while the browser can hide the entire document.
export function watchSession(root, signal) {
  const clock = sessionClock();
  const workers = new Set();
  let away = false, idle = false, paused;
  function sync() {
    const next = idle || away || document.hidden || !root.isConnected;
    if (next === paused) return;
    paused = next;
    clock.pause(paused);
    for (const worker of workers) worker.postMessage({ type: "visibility", paused });
    if (paused) root.querySelector("video")?.pause();
  }
  root.addEventListener("msb-session-change", sync, { signal });
  document.addEventListener("visibilitychange", sync, { signal });
  window.addEventListener("pagehide", () => { away = true; sync(); }, { signal });
  window.addEventListener("pageshow", () => { away = false; sync(); }, { signal });
  signal.addEventListener("abort", () => {
    clock.pause(true);
    for (const worker of workers) worker.terminate();
    workers.clear();
  }, { once: true });
  sync();
  return {
    ...clock,
    get paused() { return paused; },
    // Arm this only once the prompt or first frame is usable. Guest
    // output and filesystem refreshes must never keep an idle CPU alive.
    idleAfter(ms, onChange) {
      let timer;
      function wake(event) {
        // A Resume button must survive pointerdown long enough to receive
        // its click and put keyboard focus back in the terminal.
        if (event?.type !== "click" && event?.target?.hasAttribute?.("data-resume")) return;
        if (event?.type === "pointermove" && !event.buttons && !document.pointerLockElement) return;
        if (idle) {
          idle = false;
          sync();
          onChange(false);
        }
        clock.cancel(timer);
        timer = clock.after(() => {
          idle = true;
          sync();
          onChange(true);
        }, ms);
      }
      for (const type of ["keydown", "pointerdown", "pointermove", "wheel", "paste", "input", "click"]) {
        root.addEventListener(type, wake, { signal, capture: true, passive: true });
      }
      wake();
    },
    track(worker) {
      workers.add(worker);
      if (paused) worker.postMessage({ type: "visibility", paused });
      return worker;
    },
    stop(worker) {
      if (workers.delete(worker)) worker.terminate();
    },
  };
}
