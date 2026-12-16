// The SDK snapshot stays opaque. Refer to slices of assets the browser
// already verified, including unaligned copies of Bun's embedded modules.
// Each record says how many literal bytes to copy, followed by one match.
// Source zero denotes a run of zero bytes. Other sources are one-based.
const stride = 64;
const minimum = 128;
const indexOf = word => Math.imul(word, 0x9e3779b1) >>> 8;

export function pack(snapshot, sources) {
  // Index one candidate per hash bucket. A collision only costs us a
  // possible match since we compare every byte before recording a copy.
  const locations = new Uint32Array(1 << 24);
  const ids = new Uint8Array(locations.length);
  sources.forEach((bytes, i) => {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
    for (let offset = 0; offset + minimum <= bytes.length; offset += stride) {
      const word = view.getUint32(offset, true);
      if (!word) continue;
      const key = indexOf(word);
      locations[key] = offset;
      ids[key] = i + 1;
    }
  });

  const records = [];
  const literals = new Uint8Array(snapshot.length);
  const input = new DataView(snapshot.buffer, snapshot.byteOffset, snapshot.length);
  let written = 0, start = 0;
  for (let pos = 0; pos + minimum <= snapshot.length;) {
    const word = input.getUint32(pos, true);
    const key = indexOf(word);
    const id = word ? ids[key] : 0;
    let length = 0, offset = 0;
    if (id) {
      const src = sources[id - 1];
      offset = locations[key];
      while (pos + length < snapshot.length && snapshot[pos + length] === src[offset + length]) length++;
      if (length >= minimum) {
        // The first indexed byte can fall in the middle of a longer match.
        while (pos > start && offset && snapshot[pos - 1] === src[offset - 1]) {
          pos--;
          offset--;
          length++;
        }
      }
    } else if (!word) {
      while (snapshot[pos + length] === 0) length++;
    }
    if (length < minimum) {
      pos += word ? 1 : length;
      continue;
    }
    records.push(pos - start, id, offset, length);
    literals.set(snapshot.subarray(start, pos), written);
    written += pos - start;
    pos += length;
    start = pos;
  }
  literals.set(snapshot.subarray(start), written);
  written += snapshot.length - start;
  const header = new DataView(new ArrayBuffer(4 + 4 * records.length));
  header.setUint32(0, records.length / 4, true);
  records.forEach((v, i) => header.setUint32(4 + i * 4, v, true));
  const out = new Uint8Array(header.byteLength + written);
  out.set(new Uint8Array(header.buffer));
  out.set(literals.subarray(0, written), header.byteLength);
  return out;
}

export function unpack(delta, sources, size) {
  if (delta.length < 4) throw new Error("Invalid snapshot header");
  const index = new DataView(delta.buffer, delta.byteOffset, delta.length);
  const end = 4 + 16 * index.getUint32(0, true);
  if (end > delta.length || size > 1200 * 1024 * 1024) throw new Error("Invalid snapshot size");
  const bytes = new Uint8Array(size);
  let pos = 0, cursor = end;
  for (let i = 4; i < end; i += 16) {
    const count = index.getUint32(i, true);
    const id = index.getUint32(i + 4, true);
    const offset = index.getUint32(i + 8, true);
    const length = index.getUint32(i + 12, true);
    const src = sources[id - 1];
    if (cursor + count > delta.length || pos + count + length > size ||
        (id && (!src || offset + length > src.length))) throw new Error("Invalid snapshot reference");
    bytes.set(delta.subarray(cursor, cursor + count), pos);
    cursor += count;
    pos += count;
    if (id) bytes.set(src.subarray(offset, offset + length), pos);
    pos += length;
  }
  if (pos + delta.length - cursor !== size) throw new Error("Incomplete snapshot");
  bytes.set(delta.subarray(cursor), pos);
  return bytes;
}
