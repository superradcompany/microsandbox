// Pure-JS SVR4 newc cpio builder for a minimal agentd-only initramfs.
// Runtime-agnostic (works in Node, browsers, and mobile WebViews).

const encoder = new TextEncoder();

function hex8(value) {
  return (value >>> 0).toString(16).padStart(8, "0");
}

function align4(len) {
  return (len + 3) & ~3;
}

function cpioEntry({ name, mode, data = new Uint8Array(0), ino, nlink = 1 }) {
  const nameBytes = encoder.encode(`${name}\0`);
  const headerStr =
    "070701" + // magic (newc)
    hex8(ino) +
    hex8(mode) +
    hex8(0) + // uid
    hex8(0) + // gid
    hex8(nlink) +
    hex8(0) + // mtime
    hex8(data.length) +
    hex8(0) + // devmajor
    hex8(0) + // devminor
    hex8(0) + // rdevmajor
    hex8(0) + // rdevminor
    hex8(nameBytes.length) +
    hex8(0); // check

  const headerBytes = encoder.encode(headerStr);
  const nameEnd = align4(headerBytes.length + nameBytes.length);
  const totalLen = align4(nameEnd + data.length);
  const out = new Uint8Array(totalLen);
  out.set(headerBytes, 0);
  out.set(nameBytes, headerBytes.length);
  out.set(data, nameEnd);
  return out;
}

/**
 * Build an uncompressed newc cpio initramfs with `agentdBytes` installed at `/init`.
 * @param {Uint8Array} agentdBytes Static aarch64 Linux `agentd` ELF binary.
 * @returns {Uint8Array}
 */
export function buildAgentdInitrd(agentdBytes) {
  const dirs = ["dev", "proc", "sys", "newroot", ".msb"];
  const chunks = [];
  let ino = 1;

  for (const dir of dirs) {
    chunks.push(cpioEntry({ name: dir, mode: 0o040755, ino: ino++, nlink: 2 }));
  }

  chunks.push(cpioEntry({ name: "init", mode: 0o100755, data: agentdBytes, ino: ino++, nlink: 1 }));
  chunks.push(cpioEntry({ name: "TRAILER!!!", mode: 0, ino: 0, nlink: 1 }));

  const total = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const archive = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    archive.set(chunk, offset);
    offset += chunk.length;
  }
  return archive;
}
