// Mintlify allows workers from the docs origin and blob URLs. A cross-origin
// module import inside a blob is still blocked, so fetch the self-contained
// bundle once, even for the guide that starts three independent VMs.
export async function loadWorker(file, signal) {
  const url = new URL(file, import.meta.url);
  if (url.origin === location.origin) return () => new Worker(url, { type: "module" });

  const response = await fetch(url, { signal, credentials: "omit" });
  if (!response.ok) throw new Error(`Couldn’t load the Linux worker (HTTP ${response.status}).`);
  const bundle = new Blob([
    `globalThis.__msbWorkerURL = ${JSON.stringify(url.href)};\n`,
    await response.blob(),
  ], { type: "text/javascript" });

  return () => {
    signal.throwIfAborted();
    const src = URL.createObjectURL(bundle);
    try {
      return new Worker(src, { type: "module" });
    } finally {
      URL.revokeObjectURL(src);
    }
  };
}
