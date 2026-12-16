import { fetchDistro } from "unkernel";
import { DEFAULT_IMAGE_BASE_URL } from "../dist/index.js";

// The kernel package and the distro images have separate release tags.
export async function alpinePath() {
  return process.env.MSB_WASM_ALPINE_EROFS || fetchDistro("alpine", {
    releaseUrl: process.env.UNKERNEL_RELEASE_URL || DEFAULT_IMAGE_BASE_URL,
  });
}

// CI also passes this disk to the native relay tests.
if (import.meta.main) console.log(await alpinePath());
