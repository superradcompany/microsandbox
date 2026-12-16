import { sessionClock } from "./activity.js";

// Each docs worker owns a single inline Linux CPU. Its asynchronous Wasm
// imports yield control to the worker event loop. Hold the continuation at
// that boundary so the *same* CPU, open PTY and mounted files can resume.
// esbuild scopes these bindings to the two worker bundles. Nothing on the
// page, in the SDK or in the browser's global WebAssembly object is patched.
const clock = sessionClock();
let held, release;

export function setPaused(paused) {
  if (paused === Boolean(held)) return;
  clock.pause(paused);
  if (paused) {
    held = new Promise(resolve => { release = resolve; });
  } else {
    held = undefined;
    release();
    release = undefined;
  }
}

function continueWhenActive(value) {
  return held ? held.then(() => continueWhenActive(value)) : value;
}

const NativeSuspending = globalThis.WebAssembly?.Suspending;
const Suspending = NativeSuspending && function (fn) {
  return new NativeSuspending((...args) => {
    const result = fn(...args);
    // Synchronous kernel calls must stay synchronous.
    return result instanceof Promise ? result.then(continueWhenActive) : result;
  });
};
const { after, every, cancel } = clock;
export { Suspending as "WebAssembly.Suspending", after as setTimeout, cancel as clearTimeout,
  every as setInterval, cancel as clearInterval };
