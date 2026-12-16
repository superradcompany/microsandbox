import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { basename, resolve } from "node:path";

// Pin Linux arm64 manifests. The preview must never depend on a moving registry tag.
export const presets = {
  desktop: { name: "Desktop", version: "Alpine" },
  freedoom: { name: "Freedoom", disk: "freedoom-x11" },
  python: { name: "Python Viz", version: "3.14" },
  alpine: { name: "Alpine Linux", version: "3.24.4" },
  busybox: {
    name: "BusyBox", version: "1.37.0",
    source: "busybox",
    digest: "a4b7bbbb14a7e50bec3f6cbc4e2560c9b6792a7ae7062637bdfc25793817d4ff",
  },
  wolfi: {
    name: "Wolfi", version: "Base",
    source: "cgr.dev/chainguard/wolfi-base",
    digest: "831945960607f72f269b1b0c024d5261e3fd203e4652663956df91ea6017a610",
  },
  debian: {
    name: "Debian slim", version: "12",
    source: "debian",
    digest: "2c7d65beae867ab7d97e2dac88cd42dc17224fe1bc8e763c350bc2ce34962a1f",
  },
};

export function readImage(home, { source, digest }) {
  const cache = resolve(home, "cache");
  const descriptor = resolve(cache, "vmdk", `sha256_${digest}.vmdk`);
  if (!existsSync(descriptor)) {
    execFileSync("msb", ["image", "pull", "--materialize", "layered", `${source}@sha256:${digest}`], {
      env: { ...process.env, MSB_HOME: home }, stdio: "inherit",
    });
  }

  // msb's layered disk is a flat list of EROFS extents. Unkernel needs a single
  // byte buffer. Only accept whole, local extents in the expected cache directories.
  const lines = readFileSync(descriptor, "utf8").split(/\r?\n/).filter(line => /^(RW|RDONLY|NOACCESS) /.test(line));
  if (lines.length < 2) throw new Error("Missing image extents for " + source);
  return Buffer.concat(lines.map((line, i) => {
    const match = /^RW (\d+) FLAT "([^"]+)" 0$/.exec(line);
    const file = match && basename(match[2]);
    if (!file || !/^sha256_[a-f0-9]{64}\.erofs$/.test(file) || (i === 0 && file !== `sha256_${digest}.erofs`)) {
      throw new Error("Unexpected disk layout for " + source);
    }
    const bytes = readFileSync(resolve(cache, i === 0 ? "fsmeta" : "layers", file));
    if (bytes.length !== Number(match[1]) * 512) throw new Error("Incomplete EROFS extent " + file);
    return bytes;
  }));
}
