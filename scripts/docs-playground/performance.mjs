// Opt-in performance checks use a single test process, one guest at a
// time (except the parallel example), with artifacts already on disk.
import { setTimeout as delay } from "node:timers/promises";

export function profile(t, worker, seconds) {
  const start = performance.now();
  return async () => {
    if (process.env.MSB_PROFILE_DEMOS !== "1") return;
    const startup = (performance.now() - start) / 1000;
    async function sample() {
      const before = process.cpuUsage();
      const since = performance.now();
      await delay(1000);
      const cpu = process.cpuUsage(before);
      return (cpu.user + cpu.system) / (10 * (performance.now() - since));
    }
    const waiting = await sample();
    worker.postMessage({ type: "visibility", paused: true });
    await delay(250);
    const paused = await sample();
    worker.postMessage({ type: "visibility", paused: false });
    t.diagnostic(`Ready in ${startup.toFixed(2)}s. No input ${waiting.toFixed(1)}% CPU. Paused ${paused.toFixed(1)}% CPU.`);
    // Keep functional coverage running even on a slower host.
    if (startup > seconds || waiting > 25 || paused > 5) {
      t.diagnostic(`Over budget (${seconds}s, 25% waiting, 5% paused)`);
      if (process.env.MSB_ENFORCE_BUDGETS === "1") t.after(() => { throw new Error("Demo exceeded its performance budget"); });
    }
  };
}
