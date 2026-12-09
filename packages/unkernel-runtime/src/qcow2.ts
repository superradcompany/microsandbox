// Universal (browser, mobile WebView, and Node) QCOW2 v2/v3 BlockDevice
// implementation with copy-on-write cluster allocation and multi-layer backing
// chains. Contains zero `node:` imports.

import { F_RO, type BlockDevice } from "unkernel";

const QCOW2_MAGIC = 0x514649fb;
const COPIED_FLAG = 1n << 63n;
const COMPRESSED_FLAG = 1n << 62n;
const ZERO_CLUSTER_FLAG = 1n;
const OFFSET_MASK = 0x00ff_ffff_ffff_fe00n;
const INCOMPAT_DIRTY_BIT = 1n << 0n;

/**
 * Synchronous byte-range backing storage for [`Qcow2BlockDevice`].
 *
 * Implement over a `Uint8Array` ([`MemoryBlockStorage`]), an OPFS
 * `FileSystemSyncAccessHandle` in browsers/mobile WebViews, or a Node file
 * descriptor (`NodeFdStorage` in `@microsandbox/unkernel-runtime/node`).
 */
export interface RandomAccessStorage {
  /** Current physical backing length in bytes. */
  readonly size: number;
  /** Read `target.length` bytes starting at `offset` (zero-padding past EOF). */
  readAt(offset: number, target: Uint8Array): void;
  /** Write `data` starting at `offset`, extending the backing storage if needed. */
  writeAt?(offset: number, data: Uint8Array): void;
  /** Flush pending host writes to durable media. */
  flush?(): void;
  /** Close underlying handles. */
  close?(): void;
}

/** Growable in-memory [`RandomAccessStorage`] for browser overlays and tests. */
export class MemoryBlockStorage implements RandomAccessStorage {
  private buf: Uint8Array;
  private length: number;

  constructor(initial?: Uint8Array) {
    if (initial) {
      this.buf = new Uint8Array(initial.length);
      this.buf.set(initial);
      this.length = initial.length;
    } else {
      this.buf = new Uint8Array(0);
      this.length = 0;
    }
  }

  get size(): number {
    return this.length;
  }

  readAt(offset: number, target: Uint8Array): void {
    if (offset >= this.length) {
      target.fill(0);
      return;
    }
    const avail = Math.min(target.length, this.length - offset);
    target.set(this.buf.subarray(offset, offset + avail), 0);
    if (avail < target.length) {
      target.fill(0, avail);
    }
  }

  writeAt(offset: number, data: Uint8Array): void {
    const end = offset + data.length;
    if (end > this.buf.length) {
      let nextCap = Math.max(65536, this.buf.length);
      while (nextCap < end) nextCap *= 2;
      const grown = new Uint8Array(nextCap);
      grown.set(this.buf.subarray(0, this.length), 0);
      this.buf = grown;
    }
    this.buf.set(data, offset);
    if (end > this.length) {
      this.length = end;
    }
  }

  /** Return a snapshot copy of the current backing image bytes. */
  toBytes(): Uint8Array {
    return this.buf.slice(0, this.length);
  }
}

export interface Qcow2BlockDeviceOptions {
  /** Disallow guest writes (sets `F_RO`). */
  readOnly?: boolean;
  /** Next-older layer in a multi-layer chain (read when this layer has an unallocated cluster). */
  backing?: BlockDevice;
  /** Stable disk identity for `unkernel`'s `BlockDevice.snapshotState()`. */
  identity?: string;
}

/**
 * Create a valid empty QCOW2 v3 image in `storage` with the requested `virtualSize`.
 */
export function createQcow2Image(
  storage: RandomAccessStorage,
  virtualSize: number,
  opts: { clusterBits?: number } = {},
): void {
  if (!storage.writeAt) {
    throw new Error("createQcow2Image requires writable RandomAccessStorage");
  }
  const clusterBits = opts.clusterBits ?? 16;
  const clusterSize = 1 << clusterBits;
  const l2Entries = clusterSize / 8;
  const totalClusters = Math.ceil(virtualSize / clusterSize);
  const l1Size = Math.max(1, Math.ceil(totalClusters / l2Entries));
  const l1Clusters = Math.ceil((l1Size * 8) / clusterSize);

  const refcountTableOffset = clusterSize;
  const refcountBlockOffset = 2 * clusterSize;
  const l1TableOffset = 3 * clusterSize;
  const initialClusters = 3 + l1Clusters;

  const header = new Uint8Array(clusterSize);
  const dv = new DataView(header.buffer);
  dv.setUint32(0, QCOW2_MAGIC, false);
  dv.setUint32(4, 3, false); // version 3
  dv.setBigUint64(8, 0n, false); // backing_file_offset
  dv.setUint32(16, 0, false); // backing_file_size
  dv.setUint32(20, clusterBits, false);
  dv.setBigUint64(24, BigInt(virtualSize), false);
  dv.setUint32(32, 0, false); // crypt_method
  dv.setUint32(36, l1Size, false);
  dv.setBigUint64(40, BigInt(l1TableOffset), false);
  dv.setBigUint64(48, BigInt(refcountTableOffset), false);
  dv.setUint32(56, 1, false); // refcount_table_clusters
  dv.setUint32(60, 0, false); // nb_snapshots
  dv.setBigUint64(64, 0n, false); // snapshots_offset
  dv.setBigUint64(72, 0n, false); // incompatible_features
  dv.setBigUint64(80, 0n, false); // compatible_features
  dv.setBigUint64(88, 0n, false); // autoclear_features
  dv.setUint32(96, 4, false); // refcount_order (16-bit refcounts)
  dv.setUint32(100, 104, false); // header_length
  storage.writeAt(0, header);

  const refcountTable = new Uint8Array(clusterSize);
  new DataView(refcountTable.buffer).setBigUint64(0, BigInt(refcountBlockOffset), false);
  storage.writeAt(refcountTableOffset, refcountTable);

  const refcountBlock = new Uint8Array(clusterSize);
  const rbdv = new DataView(refcountBlock.buffer);
  for (let c = 0; c < initialClusters; c++) {
    rbdv.setUint16(c * 2, 1, false);
  }
  storage.writeAt(refcountBlockOffset, refcountBlock);

  const zeroCluster = new Uint8Array(clusterSize);
  for (let i = 0; i < l1Clusters; i++) {
    storage.writeAt(l1TableOffset + i * clusterSize, zeroCluster);
  }
}

/**
 * Pure-JS/TS QCOW2 v2/v3 [`BlockDevice`] supporting read/write copy-on-write
 * allocation and arbitrary multi-layer backing chains (`raw` / `vmdk` / `qcow2`).
 */
export class Qcow2BlockDevice implements BlockDevice {
  readonly size: number;
  readonly flags: number;
  readonly readOnly: boolean;

  private readonly version: number;
  private readonly clusterBits: number;
  private readonly clusterSize: number;
  private readonly l2Entries: number;
  private readonly l1Size: number;
  private readonly l1TableOffset: number;
  private readonly refcountTableOffset: number;
  private readonly refcountTableClusters: number;
  private readonly refcountBits: number;
  private readonly refcountEntriesPerBlock: number;
  private readonly l1Table: BigUint64Array;
  private readonly l2Cache = new Map<number, BigUint64Array>();
  private readonly backing?: BlockDevice & { close?(): void };
  private nextAllocOffset: number;
  private readonly snapshotIdentity: string;
  private writeGen = 0;
  private dirtySinceSeal = false;

  constructor(
    private readonly storage: RandomAccessStorage,
    opts: Qcow2BlockDeviceOptions = {},
  ) {
    this.backing = opts.backing;
    this.readOnly = Boolean(opts.readOnly || !storage.writeAt);
    this.flags = this.readOnly ? F_RO : 0;
    this.snapshotIdentity = opts.identity ?? `qcow2:mem:${storage.size}`;

    if (storage.size < 72) {
      throw new Error(`qcow2 image is truncated (${storage.size} bytes)`);
    }

    const hdr = new Uint8Array(Math.min(112, storage.size));
    storage.readAt(0, hdr);
    const dv = new DataView(hdr.buffer, hdr.byteOffset, hdr.byteLength);

    const magic = dv.getUint32(0, false);
    if (magic !== QCOW2_MAGIC) {
      throw new Error(`invalid qcow2 magic: 0x${magic.toString(16)}`);
    }
    this.version = dv.getUint32(4, false);
    if (this.version !== 2 && this.version !== 3) {
      throw new Error(`unsupported qcow2 version: ${this.version}`);
    }

    this.clusterBits = dv.getUint32(20, false);
    if (this.clusterBits < 9 || this.clusterBits > 21) {
      throw new Error(`unsupported qcow2 cluster_bits: ${this.clusterBits}`);
    }
    this.clusterSize = 1 << this.clusterBits;
    this.l2Entries = this.clusterSize / 8;

    const virtualSize = dv.getBigUint64(24, false);
    if (virtualSize > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error(`qcow2 virtual size exceeds safe integer range: ${virtualSize}`);
    }
    this.size = Number(virtualSize);

    const cryptMethod = dv.getUint32(32, false);
    if (cryptMethod !== 0) {
      throw new Error(`encrypted qcow2 images are not supported (crypt_method=${cryptMethod})`);
    }

    this.l1Size = dv.getUint32(36, false);
    this.l1TableOffset = Number(dv.getBigUint64(40, false));
    this.refcountTableOffset = Number(dv.getBigUint64(48, false));
    this.refcountTableClusters = dv.getUint32(56, false);

    let refcountOrder = 4;
    if (this.version === 3 && hdr.length >= 104) {
      const incompat = dv.getBigUint64(72, false);
      const unknownIncompat = incompat & ~INCOMPAT_DIRTY_BIT;
      if (unknownIncompat !== 0n) {
        throw new Error(
          `unsupported qcow2 incompatible feature bits: 0x${unknownIncompat.toString(16)}`,
        );
      }
      refcountOrder = dv.getUint32(96, false);
    }
    this.refcountBits = 1 << refcountOrder;
    if (this.refcountBits !== 16 && this.refcountBits !== 32 && this.refcountBits !== 64) {
      throw new Error(`unsupported qcow2 refcount_bits: ${this.refcountBits}`);
    }
    this.refcountEntriesPerBlock = (this.clusterSize * 8) / this.refcountBits;

    // Load L1 table into memory (big-endian u64 entries).
    const l1Bytes = new Uint8Array(this.l1Size * 8);
    if (this.l1Size > 0) {
      storage.readAt(this.l1TableOffset, l1Bytes);
    }
    this.l1Table = new BigUint64Array(this.l1Size);
    const l1dv = new DataView(l1Bytes.buffer);
    for (let i = 0; i < this.l1Size; i++) {
      this.l1Table[i] = l1dv.getBigUint64(i * 8, false);
    }

    // Track cluster-aligned end of file for new CoW allocations.
    this.nextAllocOffset = Math.ceil(storage.size / this.clusterSize) * this.clusterSize;
  }

  read(off: number, views: Uint8Array[]): void {
    let cursor = off;
    for (const view of views) {
      this.readRange(cursor, view);
      cursor += view.length;
    }
  }

  write(off: number, views: Uint8Array[]): void {
    if (this.readOnly || !this.storage.writeAt) {
      throw new Error("qcow2 block device is read-only");
    }
    if (!this.dirtySinceSeal) {
      this.writeGen += 1;
      this.dirtySinceSeal = true;
    }
    let cursor = off;
    for (const view of views) {
      this.writeRange(cursor, view);
      cursor += view.length;
    }
  }

  flush(): void {
    this.storage.flush?.();
  }

  snapshotState(): { name: string; identity: string; gen: number } {
    return {
      name: this.snapshotIdentity,
      identity: this.snapshotIdentity,
      gen: this.writeGen,
    };
  }

  snapshotSeal(): { state: { name: string; identity: string; gen: number }; done: Promise<void> } {
    this.flush();
    this.dirtySinceSeal = false;
    return {
      state: this.snapshotState(),
      done: Promise.resolve(),
    };
  }

  close(): void {
    this.l2Cache.clear();
    this.storage.close?.();
    this.backing?.close?.();
  }

  private readRange(guestOff: number, target: Uint8Array): void {
    let pos = 0;
    while (pos < target.length) {
      const cur = guestOff + pos;
      const clusterIndex = Math.floor(cur / this.clusterSize);
      const offsetInCluster = cur - clusterIndex * this.clusterSize;
      const chunkLen = Math.min(target.length - pos, this.clusterSize - offsetInCluster);
      const dest = target.subarray(pos, pos + chunkLen);

      const entry = this.lookupL2Entry(clusterIndex);
      if (entry === null) {
        this.readUnallocated(cur, dest);
      } else if ((entry & COMPRESSED_FLAG) !== 0n) {
        throw new Error(`compressed qcow2 cluster at index ${clusterIndex} is not supported`);
      } else if ((entry & ZERO_CLUSTER_FLAG) !== 0n) {
        dest.fill(0);
      } else {
        const hostOffset = Number(entry & OFFSET_MASK);
        if (hostOffset === 0) {
          this.readUnallocated(cur, dest);
        } else {
          this.storage.readAt(hostOffset + offsetInCluster, dest);
        }
      }

      pos += chunkLen;
    }
  }

  private readUnallocated(guestOff: number, dest: Uint8Array): void {
    if (this.backing && guestOff < this.backing.size) {
      const fromBacking = Math.min(dest.length, this.backing.size - guestOff);
      this.backing.read(guestOff, [dest.subarray(0, fromBacking)]);
      if (fromBacking < dest.length) {
        dest.fill(0, fromBacking);
      }
    } else {
      dest.fill(0);
    }
  }

  private writeRange(guestOff: number, data: Uint8Array): void {
    const writeAt = this.storage.writeAt!;
    let pos = 0;
    while (pos < data.length) {
      const cur = guestOff + pos;
      const clusterIndex = Math.floor(cur / this.clusterSize);
      const offsetInCluster = cur - clusterIndex * this.clusterSize;
      const chunkLen = Math.min(data.length - pos, this.clusterSize - offsetInCluster);
      const src = data.subarray(pos, pos + chunkLen);

      const l1Index = Math.floor(clusterIndex / this.l2Entries);
      const l2Index = clusterIndex % this.l2Entries;
      if (l1Index >= this.l1Size) {
        throw new Error(`qcow2 write past virtual disk size (cluster ${clusterIndex})`);
      }

      const l2 = this.ensureMutableL2(l1Index);
      const existing = l2[l2Index];
      const existingHost = Number(existing & OFFSET_MASK);
      const isZero = (existing & ZERO_CLUSTER_FLAG) !== 0n;
      const isCompressed = (existing & COMPRESSED_FLAG) !== 0n;
      const isMutable = (existing & COPIED_FLAG) !== 0n && !isZero && !isCompressed && existingHost !== 0;

      if (isMutable) {
        writeAt.call(this.storage, existingHost + offsetInCluster, src);
      } else {
        if (isCompressed) {
          throw new Error(`cannot overwrite compressed qcow2 cluster ${clusterIndex}`);
        }
        const newHost = this.allocZeroedCluster();
        const clusterBuf = new Uint8Array(this.clusterSize);
        if (offsetInCluster !== 0 || chunkLen !== this.clusterSize) {
          const clusterGuestStart = clusterIndex * this.clusterSize;
          if (!isZero && existingHost !== 0) {
            this.storage.readAt(existingHost, clusterBuf);
          } else if (!isZero) {
            this.readUnallocated(clusterGuestStart, clusterBuf);
          }
        }
        clusterBuf.set(src, offsetInCluster);
        writeAt.call(this.storage, newHost, clusterBuf);

        const newEntry = BigInt(newHost) | COPIED_FLAG;
        l2[l2Index] = newEntry;
        const l2Host = Number(this.l1Table[l1Index] & OFFSET_MASK);
        const entryBytes = new Uint8Array(8);
        new DataView(entryBytes.buffer).setBigUint64(0, newEntry, false);
        writeAt.call(this.storage, l2Host + l2Index * 8, entryBytes);
      }

      pos += chunkLen;
    }
  }

  private lookupL2Entry(clusterIndex: number): bigint | null {
    const l1Index = Math.floor(clusterIndex / this.l2Entries);
    if (l1Index >= this.l1Size) return null;
    const l1Entry = this.l1Table[l1Index];
    const l2Offset = Number(l1Entry & OFFSET_MASK);
    if (l2Offset === 0) return null;
    const l2 = this.loadL2(l1Index, l2Offset);
    return l2[clusterIndex % this.l2Entries];
  }

  private loadL2(l1Index: number, l2Offset: number): BigUint64Array {
    let table = this.l2Cache.get(l1Index);
    if (table) return table;
    const raw = new Uint8Array(this.clusterSize);
    this.storage.readAt(l2Offset, raw);
    table = new BigUint64Array(this.l2Entries);
    const dv = new DataView(raw.buffer);
    for (let i = 0; i < this.l2Entries; i++) {
      table[i] = dv.getBigUint64(i * 8, false);
    }
    this.l2Cache.set(l1Index, table);
    return table;
  }

  private ensureMutableL2(l1Index: number): BigUint64Array {
    const writeAt = this.storage.writeAt!;
    const current = this.l1Table[l1Index];
    const currentOffset = Number(current & OFFSET_MASK);
    if (currentOffset !== 0 && (current & COPIED_FLAG) !== 0n) {
      return this.loadL2(l1Index, currentOffset);
    }

    const newL2Offset = this.allocZeroedCluster();
    const newL2 = new BigUint64Array(this.l2Entries);
    if (currentOffset !== 0) {
      const old = this.loadL2(l1Index, currentOffset);
      const copyBytes = new Uint8Array(this.clusterSize);
      const dv = new DataView(copyBytes.buffer);
      for (let i = 0; i < this.l2Entries; i++) {
        // Clear COPIED_FLAG on cloned L2 entries so shared clusters CoW on write.
        const cloned = old[i] & ~COPIED_FLAG;
        newL2[i] = cloned;
        dv.setBigUint64(i * 8, cloned, false);
      }
      writeAt.call(this.storage, newL2Offset, copyBytes);
    }

    const newL1Entry = BigInt(newL2Offset) | COPIED_FLAG;
    this.l1Table[l1Index] = newL1Entry;
    this.l2Cache.set(l1Index, newL2);
    const l1Bytes = new Uint8Array(8);
    new DataView(l1Bytes.buffer).setBigUint64(0, newL1Entry, false);
    writeAt.call(this.storage, this.l1TableOffset + l1Index * 8, l1Bytes);
    return newL2;
  }

  private allocZeroedCluster(): number {
    const writeAt = this.storage.writeAt!;
    const offset = this.nextAllocOffset;
    this.nextAllocOffset += this.clusterSize;
    writeAt.call(this.storage, offset, new Uint8Array(this.clusterSize));
    this.setClusterRefcount(offset / this.clusterSize, 1);
    return offset;
  }

  private setClusterRefcount(hostClusterIndex: number, value: number): void {
    const writeAt = this.storage.writeAt!;
    const rtIndex = Math.floor(hostClusterIndex / this.refcountEntriesPerBlock);
    const rbIndex = hostClusterIndex % this.refcountEntriesPerBlock;
    const maxRtEntries = (this.refcountTableClusters * this.clusterSize) / 8;
    if (rtIndex >= maxRtEntries) {
      throw new Error(`qcow2 refcount table capacity exceeded (cluster ${hostClusterIndex})`);
    }

    const rtEntryBytes = new Uint8Array(8);
    this.storage.readAt(this.refcountTableOffset + rtIndex * 8, rtEntryBytes);
    let rbOffset = Number(new DataView(rtEntryBytes.buffer).getBigUint64(0, false) & OFFSET_MASK);

    if (rbOffset === 0) {
      rbOffset = this.nextAllocOffset;
      this.nextAllocOffset += this.clusterSize;
      writeAt.call(this.storage, rbOffset, new Uint8Array(this.clusterSize));
      const newRt = new Uint8Array(8);
      new DataView(newRt.buffer).setBigUint64(0, BigInt(rbOffset), false);
      writeAt.call(this.storage, this.refcountTableOffset + rtIndex * 8, newRt);
      // Mark the newly allocated refcount block's own cluster refcount = 1.
      this.writeRefcountEntry(rbOffset, rbOffset / this.clusterSize, rtIndex, 1);
    }

    this.writeRefcountEntry(rbOffset, hostClusterIndex, rtIndex, value);
  }

  private writeRefcountEntry(
    rbOffset: number,
    hostClusterIndex: number,
    expectedRtIndex: number,
    value: number,
  ): void {
    const writeAt = this.storage.writeAt!;
    const actualRt = Math.floor(hostClusterIndex / this.refcountEntriesPerBlock);
    if (actualRt !== expectedRtIndex) {
      this.setClusterRefcount(hostClusterIndex, value);
      return;
    }
    const rbIndex = hostClusterIndex % this.refcountEntriesPerBlock;
    const bytesPerEntry = this.refcountBits / 8;
    const buf = new Uint8Array(bytesPerEntry);
    const dv = new DataView(buf.buffer);
    if (this.refcountBits === 16) dv.setUint16(0, value, false);
    else if (this.refcountBits === 32) dv.setUint32(0, value, false);
    else dv.setBigUint64(0, BigInt(value), false);
    writeAt.call(this.storage, rbOffset + rbIndex * bytesPerEntry, buf);
  }
}
