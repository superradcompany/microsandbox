// Guest filesystem API matching `microsandbox` (`sdk/node-ts`'s `SandboxFsOps`,
// `FsReadStream`, `FsWriteSink`, `FsEntry`, `FsMetadata`) routed over `agentd`'s
// `core.fs.request` protocol — strictly zero `node:*` imports.

import { typedMessage, type AgentClient } from "@microsandbox/agent-client";
import type { InboundFrame } from "@microsandbox/protocol-client";

import { MicrosandboxError } from "./errors.js";
import {
  MSG_CORE_FS_DATA,
  MSG_CORE_FS_REQUEST,
  MSG_CORE_FS_RESPONSE,
} from "./protocol-constants.js";

const decoder = new TextDecoder();
const encoder = new TextEncoder();

export type FsEntryKind = "file" | "directory" | "symlink" | "other";

export interface FsEntry {
  readonly path: string;
  readonly kind: FsEntryKind;
  readonly size: number;
  readonly mode: number;
  readonly modified: Date | null;
}

export interface FsMetadata {
  readonly kind: FsEntryKind;
  readonly size: number;
  readonly mode: number;
  readonly readonly: boolean;
  readonly modified: Date | null;
  readonly created: Date | null;
}

interface RawFsEntryInfo {
  path: string;
  kind: string;
  size: number | bigint;
  mode: number;
  modified?: number | bigint | null;
  mtime?: number | bigint | null;
}

interface RawFsResponse {
  ok: boolean;
  error?: string | null;
  data?: {
    Handle?: number;
    Stat?: RawFsEntryInfo;
    List?: RawFsEntryInfo[];
    Path?: string;
    Data?: Uint8Array;
  } | null;
}

function normalizeKind(kind: string): FsEntryKind {
  if (kind === "file") return "file";
  if (kind === "dir" || kind === "directory") return "directory";
  if (kind === "symlink") return "symlink";
  return "other";
}

function toDate(secs?: number | bigint | null): Date | null {
  if (secs === null || secs === undefined) return null;
  return new Date(Number(secs) * 1000);
}

function toFsEntry(raw: RawFsEntryInfo): FsEntry {
  return {
    path: raw.path,
    kind: normalizeKind(raw.kind),
    size: Number(raw.size),
    mode: raw.mode,
    modified: toDate(raw.modified ?? raw.mtime),
  };
}

function toFsMetadata(raw: RawFsEntryInfo): FsMetadata {
  return {
    kind: normalizeKind(raw.kind),
    size: Number(raw.size),
    mode: raw.mode,
    readonly: (raw.mode & 0o222) === 0,
    modified: toDate(raw.modified ?? raw.mtime),
    created: null,
  };
}

/** Streaming reader returned by `sandbox.fs().readStream(path)`. */
export class FsReadStream implements AsyncIterable<Uint8Array>, AsyncDisposable {
  private done = false;

  /** @internal */
  constructor(
    private readonly client: AgentClient,
    private readonly handle: number,
    private readonly stream: { next(): Promise<InboundFrame | null>; close(): void },
    private readonly path: string,
  ) {}

  private async cleanup(): Promise<void> {
    if (this.done) return;
    this.done = true;
    this.stream.close();
    await this.client
      .request(typedMessage(MSG_CORE_FS_REQUEST, { op: { CloseHandle: { handle: this.handle } } }))
      .catch(() => {});
  }

  async recv(): Promise<Uint8Array | null> {
    if (this.done) return null;
    for (;;) {
      const frame = await this.stream.next();
      if (!frame) {
        await this.cleanup();
        return null;
      }
      if (frame.type === MSG_CORE_FS_DATA) {
        const { data } = frame.decodePayload<{ data: Uint8Array }>();
        if (data.length === 0) continue;
        return data instanceof Uint8Array ? data : new Uint8Array(data);
      }
      if (frame.type === MSG_CORE_FS_RESPONSE) {
        const resp = frame.decodePayload<RawFsResponse>();
        await this.cleanup();
        if (!resp.ok) {
          throw new MicrosandboxError("sandboxFsOps", `fs.read(${this.path}) failed: ${resp.error ?? "unknown"}`);
        }
        return null;
      }
    }
  }

  /** Drain the stream into a single buffer. */
  async collect(): Promise<Uint8Array> {
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const c = await this.recv();
      if (c === null) break;
      chunks.push(c);
      total += c.byteLength;
    }
    const out = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) {
      out.set(c, off);
      off += c.byteLength;
    }
    return out;
  }

  async *[Symbol.asyncIterator](): AsyncIterator<Uint8Array> {
    try {
      for (;;) {
        const item = await this.recv();
        if (item === null) return;
        yield item;
      }
    } finally {
      await this.cleanup();
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.cleanup();
  }
}

/** Streaming writer returned by `sandbox.fs().writeStream(path)`. */
export class FsWriteSink implements AsyncDisposable {
  private closed = false;

  /** @internal */
  constructor(
    private readonly client: AgentClient,
    private readonly handle: number,
    private readonly stream: {
      send(msg: ReturnType<typeof typedMessage>): Promise<void>;
      next(): Promise<InboundFrame | null>;
      close(): void;
    },
    private readonly path: string,
  ) {}

  async write(data: Uint8Array | string): Promise<void> {
    if (this.closed) {
      throw new MicrosandboxError("sandboxFsOps", `fs.writeStream(${this.path}) is already closed`);
    }
    const bytes = typeof data === "string" ? encoder.encode(data) : data;
    if (bytes.length === 0) return;
    await this.stream.send(typedMessage(MSG_CORE_FS_DATA, { data: bytes }));
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    try {
      await this.stream.send(typedMessage(MSG_CORE_FS_DATA, { data: new Uint8Array(0) }));
      const done = (await this.stream.next())?.decodePayload<RawFsResponse>();
      if (done && !done.ok) {
        throw new MicrosandboxError("sandboxFsOps", `fs.write(${this.path}) failed: ${done.error ?? "unknown"}`);
      }
    } finally {
      this.stream.close();
      await this.client
        .request(typedMessage(MSG_CORE_FS_REQUEST, { op: { CloseHandle: { handle: this.handle } } }))
        .catch(() => {});
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

/** Guest filesystem operations matching `microsandbox`'s `SandboxFsOps`. */
export class SandboxFsOps {
  /** @internal */
  constructor(private readonly client: AgentClient) {}

  private async requestOp(op: Record<string, unknown>, label: string): Promise<RawFsResponse> {
    const resp = (
      await this.client.request(typedMessage(MSG_CORE_FS_REQUEST, { op }))
    ).decodePayload<RawFsResponse>();
    if (!resp.ok) {
      throw new MicrosandboxError("sandboxFsOps", `${label} failed: ${resp.error ?? "unknown"}`);
    }
    return resp;
  }

  async readStream(path: string): Promise<FsReadStream> {
    const openResp = await this.requestOp(
      {
        OpenFile: {
          path,
          options: {
            read: true,
            write: false,
            create: false,
            truncate: false,
            append: false,
            create_new: false,
            mode: null,
          },
        },
      },
      `fs.read(${path})`,
    );
    const handle = openResp.data?.Handle;
    if (handle === undefined) {
      throw new MicrosandboxError("sandboxFsOps", `fs.read(${path}) missing file handle`);
    }
    try {
      const stream = await this.client.openStream(
        typedMessage(MSG_CORE_FS_REQUEST, { op: { Read: { handle, offset: 0, len: null } } }),
      );
      return new FsReadStream(this.client, handle, stream, path);
    } catch (err) {
      await this.client
        .request(typedMessage(MSG_CORE_FS_REQUEST, { op: { CloseHandle: { handle } } }))
        .catch(() => {});
      throw err;
    }
  }

  async read(path: string): Promise<Uint8Array> {
    const stream = await this.readStream(path);
    return stream.collect();
  }

  async readToString(path: string): Promise<string> {
    return decoder.decode(await this.read(path));
  }

  async writeStream(path: string): Promise<FsWriteSink> {
    const openResp = await this.requestOp(
      {
        OpenFile: {
          path,
          options: {
            read: false,
            write: true,
            create: true,
            truncate: true,
            append: false,
            create_new: false,
            mode: null,
          },
        },
      },
      `fs.write(${path})`,
    );
    const handle = openResp.data?.Handle;
    if (handle === undefined) {
      throw new MicrosandboxError("sandboxFsOps", `fs.write(${path}) missing file handle`);
    }
    try {
      const stream = await this.client.openStream(
        typedMessage(MSG_CORE_FS_REQUEST, { op: { Write: { handle, offset: 0, len: null } } }),
      );
      return new FsWriteSink(this.client, handle, stream, path);
    } catch (err) {
      await this.client
        .request(typedMessage(MSG_CORE_FS_REQUEST, { op: { CloseHandle: { handle } } }))
        .catch(() => {});
      throw err;
    }
  }

  async write(path: string, data: Uint8Array | string): Promise<void> {
    const sink = await this.writeStream(path);
    try {
      await sink.write(data);
    } finally {
      await sink.close();
    }
  }

  async list(path: string): Promise<FsEntry[]> {
    const resp = await this.requestOp({ List: { path } }, `fs.list(${path})`);
    return (resp.data?.List ?? []).map(toFsEntry);
  }

  async mkdir(path: string): Promise<void> {
    await this.requestOp({ Mkdir: { path, mode: null, user: null } }, `fs.mkdir(${path})`);
  }

  async removeDir(path: string): Promise<void> {
    await this.requestOp({ RemoveDir: { path, recursive: true } }, `fs.removeDir(${path})`);
  }

  async remove(path: string): Promise<void> {
    await this.requestOp({ Remove: { path } }, `fs.remove(${path})`);
  }

  async copy(from: string, to: string): Promise<void> {
    await this.requestOp({ Copy: { src: from, dst: to } }, `fs.copy(${from}, ${to})`);
  }

  async rename(from: string, to: string): Promise<void> {
    await this.requestOp({ Rename: { src: from, dst: to } }, `fs.rename(${from}, ${to})`);
  }

  async stat(path: string): Promise<FsMetadata> {
    const resp = await this.requestOp(
      { Stat: { path, follow_symlink: true } },
      `fs.stat(${path})`,
    );
    if (!resp.data?.Stat) {
      throw new MicrosandboxError("sandboxFsOps", `fs.stat(${path}) missing stat payload`);
    }
    return toFsMetadata(resp.data.Stat);
  }

  async exists(path: string): Promise<boolean> {
    const resp = (
      await this.client.request(
        typedMessage(MSG_CORE_FS_REQUEST, { op: { Stat: { path, follow_symlink: true } } }),
      )
    ).decodePayload<RawFsResponse>();
    return resp.ok;
  }
}
