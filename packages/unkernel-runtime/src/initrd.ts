// Pure-TS SVR4 newc cpio builder for a minimal agentd-only initramfs.
// Zero Node dependencies — works identically in browsers, mobile WebViews, and Node.

const encoder = new TextEncoder();

function hex8(value: number): string {
  return (value >>> 0).toString(16).padStart(8, "0");
}

function align4(len: number): number {
  return (len + 3) & ~3;
}

function cpioEntry(opts: {
  name: string;
  mode: number;
  data?: Uint8Array;
  ino: number;
  nlink?: number;
}): Uint8Array {
  const data = opts.data ?? new Uint8Array(0);
  const nlink = opts.nlink ?? 1;
  const nameBytes = encoder.encode(`${opts.name}\0`);
  const headerStr =
    "070701" +
    hex8(opts.ino) +
    hex8(opts.mode) +
    hex8(0) +
    hex8(0) +
    hex8(nlink) +
    hex8(0) +
    hex8(data.length) +
    hex8(0) +
    hex8(0) +
    hex8(0) +
    hex8(0) +
    hex8(nameBytes.length) +
    hex8(0);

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
 * Verify that `bytes` starts with an AArch64 little-endian 64-bit ELF header.
 */
export function assertAarch64Elf(bytes: Uint8Array): void {
  const valid =
    bytes.length >= 20 &&
    bytes[0] === 0x7f &&
    bytes[1] === 0x45 &&
    bytes[2] === 0x4c &&
    bytes[3] === 0x46 &&
    bytes[4] === 2 &&
    bytes[5] === 1 &&
    (bytes[18]! | (bytes[19]! << 8)) === 183;
  if (!valid) {
    throw new Error("agentd binary must be a static aarch64 Linux ELF executable");
  }
}

/**
 * Build an uncompressed SVR4 `newc` cpio initramfs with `agentdBytes` at `/init`.
 */
export function buildAgentdInitrd(agentdBytes: Uint8Array): Uint8Array {
  assertAarch64Elf(agentdBytes);

  const dirs = ["dev", "proc", "sys", "newroot", ".msb"];
  const chunks: Uint8Array[] = [];
  let ino = 1;

  for (const dir of dirs) {
    chunks.push(cpioEntry({ name: dir, mode: 0o040755, ino: ino++, nlink: 2 }));
  }

  chunks.push(cpioEntry({ name: "init", mode: 0o100755, data: agentdBytes, ino: ino++, nlink: 1 }));
  chunks.push(cpioEntry({ name: "TRAILER!!!", mode: 0, ino: 0, nlink: 1 }));

  let total = 0;
  for (const chunk of chunks) total += chunk.length;
  const archive = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    archive.set(chunk, offset);
    offset += chunk.length;
  }
  return archive;
}
