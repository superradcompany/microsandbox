// CLI packages are data, never imported into the docs origin. Check the
// compressed tarball before reading the one executable the guest can run.
export async function cliFiles(pkg, archive) {
  const digest = await crypto.subtle.digest("SHA-512", archive);
  if (archive.length !== pkg.bytes || btoa(String.fromCharCode(...new Uint8Array(digest))) !== pkg.sha512) {
    throw new Error("The CLI package did not match the pinned release.");
  }
  // The Node CLI needs its full package tree. Unpack it in the guest.
  if (!pkg.file) return { "cli.tgz": archive };
  const stream = new Blob([archive]).stream().pipeThrough(new DecompressionStream("gzip"));
  const tar = new Uint8Array(await new Response(stream).arrayBuffer());
  const decoder = new TextDecoder();
  for (let i = 0; i + 512 <= tar.length && tar[i];) {
    const field = (offset, width) => decoder.decode(tar.subarray(i + offset, i + offset + width)).split("\0")[0];
    const size = parseInt(field(124, 12), 8);
    const end = i + 512 + size;
    if (!Number.isSafeInteger(size) || size < 0 || end > tar.length) break;
    if (field(0, 100) === pkg.file) {
      const data = tar.subarray(i + 512, end);
      return { [pkg.file.split("/").pop()]: { data, mode: 0o755 } };
    }
    i += 512 + Math.ceil(size / 512) * 512;
  }
  throw new Error("The CLI package is missing its Linux executable.");
}

// On one virtual CPU, Bun's concurrent collector competes with the
// main thread. Keep the JIT enabled and skip background downloads.
export const openCodeEnv = {
  BUN_JSC_useConcurrentGC: "false",
  OPENCODE_DISABLE_AUTOUPDATE: "1",
  OPENCODE_DISABLE_MODELS_FETCH: "1",
  OPENCODE_DISABLE_DEFAULT_PLUGINS: "1",
};
