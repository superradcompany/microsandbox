// Drop-in WebAssembly JSPI (`WebAssembly.Suspending` / `WebAssembly.promising`)
// polyfill backed by Binaryen's `--asyncify` exports for engines without native
// JSPI (Safari and `WKWebView` on iOS <= 26 and macOS <= 26).
//
// Strictly zero `node:*` imports.

const SCRATCH_SIZE = 32768; // 32 KiB temporary unwind/rewind window (saved & restored byte-for-byte)

interface AsyncifyExports {
  asyncify_start_unwind(addr: number): void;
  asyncify_stop_unwind(): void;
  asyncify_start_rewind(addr: number): void;
  asyncify_stop_rewind(): void;
  asyncify_get_state(): number;
  memory?: WebAssembly.Memory;
  [key: string]: unknown;
}

interface AsyncifyContext {
  exports: AsyncifyExports | null;
  memory: WebAssembly.Memory | null;
}

interface AsyncifyFiber {
  scratchAddr: number;
  savedStack: Uint8Array | null;
  savedHostBytes: Uint8Array | null;
  pendingPromise: Promise<unknown> | null;
  resumeValue: unknown;
  resumeError: unknown;
  hasError: boolean;
}

type WebAssemblyWithJspi = typeof WebAssembly & {
  Suspending?: new (fn: (...args: unknown[]) => unknown) => unknown;
  promising?: (fn: (...args: unknown[]) => unknown) => (...args: unknown[]) => Promise<unknown>;
};

let polyfillInstalled = false;

/** Return `true` if the host JS engine natively implements WebAssembly JSPI. */
export function hasNativeJspi(): boolean {
  if (polyfillInstalled) return false;
  const wa = WebAssembly as WebAssemblyWithJspi;
  return (
    typeof wa === "object" &&
    typeof wa.Suspending === "function" &&
    typeof wa.promising === "function"
  );
}

/** Return `true` if the Asyncify-backed JSPI polyfill is active in this runtime. */
export function isAsyncifyJspiActive(): boolean {
  return polyfillInstalled;
}

/**
 * Install the Asyncify-backed `WebAssembly.Suspending` and `WebAssembly.promising`
 * polyfill when native WebAssembly JSPI is absent (or when `force: true` in tests).
 *
 * Returns `true` if the polyfill was installed, or `false` if native JSPI is already present.
 */
export function installAsyncifyJspiPolyfill(opts: { force?: boolean } = {}): boolean {
  const wa = WebAssembly as WebAssemblyWithJspi;
  if (
    !opts.force &&
    !polyfillInstalled &&
    typeof wa === "object" &&
    typeof wa.Suspending === "function" &&
    typeof wa.promising === "function"
  ) {
    return false;
  }
  if (polyfillInstalled && !opts.force) {
    return true;
  }

  const suspendingTag = Symbol("AsyncifySuspending");
  const exportToCtx = new WeakMap<(...args: unknown[]) => unknown, AsyncifyContext>();
  let activeFiber: AsyncifyFiber | null = null;

  class PolyfillSuspending {
    readonly fn: (...args: unknown[]) => unknown;
    readonly [suspendingTag] = true;

    constructor(fn: (...args: unknown[]) => unknown) {
      if (typeof fn !== "function") {
        throw new TypeError("WebAssembly.Suspending requires a function");
      }
      this.fn = fn;
    }
  }

  function wrapImportFn(ctx: AsyncifyContext, origFn: (...args: unknown[]) => unknown) {
    return function asyncifyImportWrapper(...args: unknown[]): unknown {
      const ex = ctx.exports!;
      const state = ex.asyncify_get_state();

      // State 2 = REWINDING: we just reached the exact suspended call site.
      if (state === 2) {
        ex.asyncify_stop_rewind();
        const fiber = activeFiber!;
        if (fiber.savedHostBytes && ctx.memory) {
          new Uint8Array(ctx.memory.buffer).set(fiber.savedHostBytes, fiber.scratchAddr);
          fiber.savedHostBytes = null;
        }
        if (fiber.hasError) {
          const err = fiber.resumeError;
          fiber.hasError = false;
          fiber.resumeError = undefined;
          throw err;
        }
        const val = fiber.resumeValue;
        fiber.resumeValue = undefined;
        return val;
      }

      // State 0 = NORMAL: invoke the JS host function.
      const result = origFn(...args);
      if (result && typeof (result as PromiseLike<unknown>).then === "function") {
        const fiber = activeFiber;
        if (!fiber || !ctx.memory) {
          throw new Error("Asyncify Suspending import called outside WebAssembly.promising()");
        }
        fiber.pendingPromise = result as Promise<unknown>;
        const memU8 = new Uint8Array(ctx.memory.buffer);
        const scratchAddr = fiber.scratchAddr;
        fiber.savedHostBytes = memU8.slice(scratchAddr, scratchAddr + SCRATCH_SIZE);

        const dv = new DataView(ctx.memory.buffer);
        dv.setInt32(scratchAddr, scratchAddr + 8, true);
        dv.setInt32(scratchAddr + 4, scratchAddr + SCRATCH_SIZE, true);

        ex.asyncify_start_unwind(scratchAddr);
        // Match i64 vs i32 return expectation (e.g. wasm_switch_to returns i64 on memory64/i64 tasks).
        return typeof args[0] === "bigint" ? 0n : 0;
      }
      return result;
    };
  }

  function wrapImports(ctx: AsyncifyContext, imports?: WebAssembly.Imports): WebAssembly.Imports | undefined {
    if (!imports) return imports;
    const wrapped: WebAssembly.Imports = {};
    for (const [modName, modObj] of Object.entries(imports)) {
      if (!modObj || typeof modObj !== "object") {
        wrapped[modName] = modObj;
        continue;
      }
      const nextMod: WebAssembly.ModuleImports = {};
      for (const [key, val] of Object.entries(modObj)) {
        if (val && typeof val === "object" && suspendingTag in val) {
          nextMod[key] = wrapImportFn(ctx, (val as unknown as PolyfillSuspending).fn);
        } else {
          if (val instanceof WebAssembly.Memory) {
            ctx.memory = val;
          }
          nextMod[key] = val;
        }
      }
      wrapped[modName] = nextMod;
    }
    return wrapped;
  }

  function attachInstance(ctx: AsyncifyContext, instance: WebAssembly.Instance): void {
    const exportsObj = instance.exports as unknown as AsyncifyExports;
    ctx.exports = exportsObj;
    if (!ctx.memory && exportsObj.memory instanceof WebAssembly.Memory) {
      ctx.memory = exportsObj.memory;
    }
    if (typeof exportsObj.asyncify_start_unwind === "function") {
      for (const val of Object.values(exportsObj)) {
        if (typeof val === "function") {
          exportToCtx.set(val as (...args: unknown[]) => unknown, ctx);
        }
      }
    }
  }

  const origInstantiate = WebAssembly.instantiate.bind(WebAssembly);
  (WebAssembly as unknown as { instantiate: (source: unknown, imports?: WebAssembly.Imports) => Promise<unknown> }).instantiate =
    async function patchedInstantiate(source: unknown, imports?: WebAssembly.Imports) {
      const ctx: AsyncifyContext = { exports: null, memory: null };
      const wrappedImports = wrapImports(ctx, imports);
      const res = await (origInstantiate as (s: unknown, i?: WebAssembly.Imports) => Promise<unknown>)(
        source,
        wrappedImports,
      );
      const instance =
        res instanceof WebAssembly.Instance
          ? res
          : (res as WebAssembly.WebAssemblyInstantiatedSource).instance;
      attachInstance(ctx, instance);
      return res;
    };

  const OrigInstance = WebAssembly.Instance;
  WebAssembly.Instance = new Proxy(OrigInstance, {
    construct(target, argArray, newTarget) {
      const [mod, imports] = argArray as [WebAssembly.Module, WebAssembly.Imports | undefined];
      const ctx: AsyncifyContext = { exports: null, memory: null };
      const wrappedImports = wrapImports(ctx, imports);
      const instance = Reflect.construct(target, [mod, wrappedImports], newTarget) as WebAssembly.Instance;
      attachInstance(ctx, instance);
      return instance;
    },
  });

  function polyfillPromising(fn: (...args: unknown[]) => unknown) {
    if (typeof fn !== "function") {
      throw new TypeError("WebAssembly.promising requires a Wasm export function");
    }
    return function promisingWrapper(...args: unknown[]): Promise<unknown> {
      const ctx = exportToCtx.get(fn);
      if (!ctx || !ctx.memory || typeof ctx.exports?.asyncify_start_unwind !== "function") {
        return Promise.resolve().then(() => fn(...args));
      }
      const ex = ctx.exports;
      const memory = ctx.memory;
      const scratchAddr = ((memory.buffer.byteLength - SCRATCH_SIZE) & ~15) >>> 0;
      if (memory.buffer.byteLength < SCRATCH_SIZE || scratchAddr + SCRATCH_SIZE > memory.buffer.byteLength) {
        return Promise.reject(
          new RangeError(
            `Asyncify linear memory (${memory.buffer.byteLength} bytes) is incompatible with scratch window`,
          ),
        );
      }

      const fiber: AsyncifyFiber = {
        scratchAddr,
        savedStack: null,
        savedHostBytes: null,
        pendingPromise: null,
        resumeValue: undefined,
        resumeError: undefined,
        hasError: false,
      };

      return new Promise((resolve, reject) => {
        function step(rewinding: boolean): void {
          const prevFiber = activeFiber;
          activeFiber = fiber;
          let ret: unknown;
          try {
            if (rewinding && fiber.savedStack) {
              const memU8 = new Uint8Array(memory.buffer);
              fiber.savedHostBytes = memU8.slice(scratchAddr, scratchAddr + fiber.savedStack.length);
              memU8.set(fiber.savedStack, scratchAddr);
              fiber.savedStack = null;
              ex.asyncify_start_rewind(scratchAddr);
            }
            ret = fn(...args);
          } catch (err) {
            if (fiber.savedHostBytes) {
              new Uint8Array(memory.buffer).set(fiber.savedHostBytes, scratchAddr);
              fiber.savedHostBytes = null;
            }
            if (ex.asyncify_get_state() !== 0) {
              try { ex.asyncify_stop_unwind(); } catch { /* ignore */ }
              try { ex.asyncify_stop_rewind(); } catch { /* ignore */ }
            }
            activeFiber = prevFiber;
            reject(err);
            return;
          }

          try {
            const state = ex.asyncify_get_state();
            if (state === 1) {
              ex.asyncify_stop_unwind();
              const dv = new DataView(memory.buffer);
              const endPtr = dv.getUint32(scratchAddr, true);
              const usedBytes = endPtr - scratchAddr;
              if (usedBytes < 8 || usedBytes > SCRATCH_SIZE) {
                if (fiber.savedHostBytes) {
                  new Uint8Array(memory.buffer).set(fiber.savedHostBytes, scratchAddr);
                  fiber.savedHostBytes = null;
                }
                throw new RangeError(
                  `Asyncify unwind stack overflow or corruption (used ${usedBytes} bytes, limit ${SCRATCH_SIZE})`,
                );
              }
              const memU8 = new Uint8Array(memory.buffer);
              fiber.savedStack = memU8.slice(scratchAddr, scratchAddr + usedBytes);
              if (fiber.savedHostBytes) {
                memU8.set(fiber.savedHostBytes, scratchAddr);
                fiber.savedHostBytes = null;
              }
              const promise = fiber.pendingPromise;
              fiber.pendingPromise = null;
              activeFiber = prevFiber;

              if (promise) {
                promise.then(
                  (val) => {
                    fiber.resumeValue = val;
                    fiber.hasError = false;
                    step(true);
                  },
                  (err) => {
                    fiber.resumeError = err;
                    fiber.hasError = true;
                    step(true);
                  },
                );
              }
              return;
            }

            activeFiber = prevFiber;
            resolve(ret);
          } catch (postErr) {
            activeFiber = prevFiber;
            reject(postErr);
          }
        }

        step(false);
      });
    };
  }

  wa.Suspending = PolyfillSuspending as unknown as typeof wa.Suspending;
  wa.promising = polyfillPromising;
  polyfillInstalled = true;
  return true;
}
