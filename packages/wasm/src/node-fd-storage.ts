import * as fs from "node:fs";

import type { RandomAccessStorage } from "./qcow2.js";

// Managed disk restore must inspect the descriptor used for I/O. Wakrun
// 0.1.1 keeps its descriptor private and does not expose stat() yet.
export class NodeFdStorage implements RandomAccessStorage {
  private readonly fd: number;
  private length: number;
  private readonly readOnly: boolean;

  constructor(path: string, opts: { readOnly?: boolean } = {}) {
    this.readOnly = Boolean(opts.readOnly);
    this.fd = fs.openSync(path, this.readOnly ? "r" : "r+");
    this.length = fs.fstatSync(this.fd).size;
  }

  /** Inspect the open backing file without resolving its path again. */
  stat(): fs.BigIntStats {
    return fs.fstatSync(this.fd, { bigint: true });
  }

  get size(): number {
    return this.length;
  }

  readAt(offset: number, target: Uint8Array): void {
    let done = 0;
    while (done < target.length) {
      const n = fs.readSync(this.fd, target, done, target.length - done, offset + done);
      if (n === 0) {
        target.fill(0, done);
        break;
      }
      done += n;
    }
  }

  writeAt(offset: number, data: Uint8Array): void {
    if (this.readOnly) {
      throw new Error("NodeFdStorage is read-only");
    }
    let done = 0;
    while (done < data.length) {
      const n = fs.writeSync(this.fd, data, done, data.length - done, offset + done);
      if (n === 0) throw new Error("short write on NodeFdStorage");
      done += n;
    }
    if (offset + data.length > this.length) {
      this.length = offset + data.length;
    }
  }

  flush(): void {
    if (!this.readOnly) {
      fs.fdatasyncSync(this.fd);
    }
  }

  close(): void {
    fs.closeSync(this.fd);
  }
}
