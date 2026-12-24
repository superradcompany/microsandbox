// Command execution API matching `microsandbox` (`sdk/node-ts`):
// `ExecOutput`, `ExecHandle`, `ExecSink`, `ExecEvent`, `ExitStatus`, and `ExecOptionsBuilder`.
// Strictly zero `node:*` imports.

import { typedMessage, type AgentClient } from "@microsandbox/agent-client";
import type { InboundFrame } from "@microsandbox/protocol-client";

import { ExecFailedError, ExecTimeoutError } from "./errors.js";
import {
  MSG_CORE_EXEC_EXITED,
  MSG_CORE_EXEC_FAILED,
  MSG_CORE_EXEC_REQUEST,
  MSG_CORE_EXEC_RESIZE,
  MSG_CORE_EXEC_SIGNAL,
  MSG_CORE_EXEC_STARTED,
  MSG_CORE_EXEC_STDERR,
  MSG_CORE_EXEC_STDIN,
  MSG_CORE_EXEC_STDOUT,
} from "./protocol-constants.js";
import type { ExecRlimit } from "./types.js";

const decoder = new TextDecoder();
const encoder = new TextEncoder();

/** Process exit status matching `microsandbox`. */
export interface ExitStatus {
  readonly code: number;
  readonly success: boolean;
}

/** Stdin handling mode for command execution (matching `microsandbox`). */
export type StdinMode = "null" | "pipe" | "bytes";

/** Stdin specification matching `microsandbox`. */
export type Stdin =
  | { readonly mode: "null" }
  | { readonly mode: "pipe" }
  | { readonly mode: "bytes"; readonly data: Uint8Array };

/** POSIX resource limit identifier (matching `microsandbox`). */
export type RlimitResource =
  | "as"
  | "core"
  | "cpu"
  | "data"
  | "fsize"
  | "locks"
  | "memlock"
  | "msgqueue"
  | "nice"
  | "nofile"
  | "nproc"
  | "rss"
  | "rtprio"
  | "rttime"
  | "sigpending"
  | "stack"
  | (string & {});

/** Resource limit tuple matching `microsandbox`. */
export type Rlimit = ExecRlimit;

/** Event emitted by `Sandbox.execStream` and friends (identical to `microsandbox`). */
export type ExecEvent =
  | { kind: "started"; pid: number }
  | { kind: "stdout"; data: Uint8Array }
  | { kind: "stderr"; data: Uint8Array }
  | { kind: "exited"; code: number };

/** Collected command execution output matching `microsandbox`'s `ExecOutput`. */
export class ExecOutput {
  private readonly exitCode: number;
  private readonly stdoutBuf: Uint8Array;
  private readonly stderrBuf: Uint8Array;

  /** @internal */
  constructor(code: number, stdout: Uint8Array, stderr: Uint8Array) {
    this.exitCode = code;
    this.stdoutBuf = stdout;
    this.stderrBuf = stderr;
  }

  get code(): number {
    return this.exitCode;
  }

  get success(): boolean {
    return this.exitCode === 0;
  }

  get status(): ExitStatus {
    return { code: this.exitCode, success: this.exitCode === 0 };
  }

  /** Decode stdout as UTF-8. Lossy on invalid sequences. */
  stdout(): string {
    return decoder.decode(this.stdoutBuf);
  }

  /** Decode stderr as UTF-8. Lossy on invalid sequences. */
  stderr(): string {
    return decoder.decode(this.stderrBuf);
  }

  /** Raw stdout bytes. */
  stdoutBytes(): Uint8Array {
    return new Uint8Array(this.stdoutBuf);
  }

  /** Raw stderr bytes. */
  stderrBytes(): Uint8Array {
    return new Uint8Array(this.stderrBuf);
  }
}

type StreamSenderLike = {
  send(msg: ReturnType<typeof typedMessage>): Promise<void>;
  close(): void;
};

type StreamReceiverLike = {
  next(): Promise<InboundFrame | null>;
  close(): void;
};

/** Stdin writer returned by `ExecHandle.takeStdin()` (matching `microsandbox`). */
export class ExecSink implements AsyncDisposable {
  private closed = false;

  /** @internal */
  constructor(
    private readonly sender: StreamSenderLike,
    private readonly isTty: boolean,
    private readonly isClosed: () => boolean,
  ) {}

  /** Write data to the process's stdin. */
  async write(data: Uint8Array | string): Promise<void> {
    if (this.closed || this.isClosed()) return;
    const bytes = typeof data === "string" ? encoder.encode(data) : data;
    if (bytes.length === 0) return;
    await this.sender.send(typedMessage(MSG_CORE_EXEC_STDIN, { data: bytes }));
  }

  /** Close the sink. Sends EOF in non-TTY pipe mode; PTY mode stays open. */
  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    if (!this.isTty && !this.isClosed()) {
      await this.sender
        .send(typedMessage(MSG_CORE_EXEC_STDIN, { data: new Uint8Array(0) }))
        .catch(() => {});
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

function concatBytes(chunks: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

/** Streaming execution handle returned by `Sandbox.execStream` (matching `microsandbox`). */
export class ExecHandle implements AsyncIterable<ExecEvent>, AsyncDisposable {
  private stdinTaken = false;
  private ended = false;
  private terminalStatus: ExitStatus | null = null;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private timedOut = false;

  /** @internal */
  constructor(
    private readonly sender: StreamSenderLike,
    private readonly receiver: StreamReceiverLike,
    private readonly isTty: boolean,
    private readonly timeoutMs?: number,
  ) {
    if (timeoutMs !== undefined && timeoutMs > 0) {
      this.timer = setTimeout(() => {
        this.timedOut = true;
        void this.kill().catch(() => {});
      }, timeoutMs);
    }
  }

  private clearTimer(): void {
    if (this.timer !== null) {
      clearTimeout(this.timer);
      this.timer = null;
    }
  }

  private finish(status?: ExitStatus): void {
    if (status && !this.terminalStatus) {
      this.terminalStatus = status;
    }
    if (!this.ended) {
      this.ended = true;
      this.clearTimer();
      this.receiver.close();
      this.sender.close();
    }
  }

  /** Receive the next event, or `null` once the stream ends. */
  async recv(): Promise<ExecEvent | null> {
    if (this.ended) return null;
    for (;;) {
      const frame = await this.receiver.next();
      if (!frame) {
        this.finish();
        if (this.timedOut) {
          throw new ExecTimeoutError(`exec timed out after ${this.timeoutMs ?? 0}ms`);
        }
        return null;
      }
      const payload = frame.decodePayload<Record<string, unknown>>();
      if (frame.type === MSG_CORE_EXEC_STARTED) {
        return { kind: "started", pid: Number(payload.pid) };
      }
      if (frame.type === MSG_CORE_EXEC_STDOUT) {
        const raw = payload.data as Uint8Array;
        return { kind: "stdout", data: raw instanceof Uint8Array ? raw : new Uint8Array(raw) };
      }
      if (frame.type === MSG_CORE_EXEC_STDERR) {
        const raw = payload.data as Uint8Array;
        return { kind: "stderr", data: raw instanceof Uint8Array ? raw : new Uint8Array(raw) };
      }
      if (frame.type === MSG_CORE_EXEC_EXITED) {
        const code = Number(payload.code);
        this.finish({ code, success: code === 0 });
        if (this.timedOut) {
          throw new ExecTimeoutError(`exec timed out after ${this.timeoutMs ?? 0}ms`);
        }
        return { kind: "exited", code };
      }
      if (frame.type === MSG_CORE_EXEC_FAILED) {
        this.finish();
        throw new ExecFailedError(String(payload.message ?? JSON.stringify(payload)));
      }
      // Non-terminal events like core.exec.stdin.error: continue reading.
    }
  }

  /** Take ownership of the stdin sink. Returns `null` after the first call. */
  async takeStdin(): Promise<ExecSink | null> {
    if (this.stdinTaken) return null;
    this.stdinTaken = true;
    return new ExecSink(this.sender, this.isTty, () => this.ended);
  }

  /** Wait for exit, or return the terminal outcome already observed by wait, collect, or recv. */
  async wait(): Promise<ExitStatus> {
    if (this.terminalStatus) return this.terminalStatus;
    for (;;) {
      const ev = await this.recv();
      if (ev === null) break;
    }
    return this.terminalStatus ?? { code: -1, success: false };
  }

  /** Drain stdout/stderr and wait for exit. Retains completion for later waits, not output. */
  async collect(): Promise<ExecOutput> {
    const stdoutChunks: Uint8Array[] = [];
    const stderrChunks: Uint8Array[] = [];
    for (;;) {
      const ev = await this.recv();
      if (ev === null) break;
      if (ev.kind === "stdout") stdoutChunks.push(ev.data);
      else if (ev.kind === "stderr") stderrChunks.push(ev.data);
    }
    const code = this.terminalStatus?.code ?? -1;
    return new ExecOutput(code, concatBytes(stdoutChunks), concatBytes(stderrChunks));
  }

  /** Send a POSIX signal number (e.g. `2` for SIGINT, `15` for SIGTERM, `9` for SIGKILL). */
  async signal(signal: number): Promise<void> {
    if (this.ended) return;
    await this.sender.send(typedMessage(MSG_CORE_EXEC_SIGNAL, { signal: Math.floor(signal) }));
  }

  /** Send `SIGKILL` to terminate the guest process. */
  async kill(): Promise<void> {
    await this.signal(9);
  }

  /** Resize the pseudo-terminal for this exec session. */
  async resize(rows: number, cols: number): Promise<void> {
    if (this.ended) return;
    const safeRows = Math.max(1, Math.min(65535, Math.floor(rows)));
    const safeCols = Math.max(1, Math.min(65535, Math.floor(cols)));
    await this.sender.send(typedMessage(MSG_CORE_EXEC_RESIZE, { rows: safeRows, cols: safeCols }));
  }

  async *[Symbol.asyncIterator](): AsyncIterator<ExecEvent> {
    for (;;) {
      const ev = await this.recv();
      if (ev === null) return;
      yield ev;
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.kill().catch(() => undefined);
    this.finish();
  }
}

export interface BuiltExecOptions {
  args: string[];
  cwd: string | null;
  user: string | null;
  env: string[];
  tty: boolean;
  rows: number;
  cols: number;
  rlimits: ExecRlimit[];
  timeoutMs?: number;
  stdinMode: "null" | "pipe" | "bytes";
  stdinBytes?: Uint8Array;
}

/** Fluent command execution options builder matching `microsandbox`. */
export class ExecOptionsBuilder {
  private readonly _args: string[] = [];
  private _cwd: string | null = null;
  private _user: string | null = null;
  private readonly _env = new Map<string, string>();
  private _tty = false;
  private _rows = 24;
  private _cols = 80;
  private readonly _rlimits: ExecRlimit[] = [];
  private _timeoutMs: number | undefined;
  private _stdinMode: "null" | "pipe" | "bytes" = "null";
  private _stdinBytes: Uint8Array | undefined;

  arg(arg: string): this {
    this._args.push(arg);
    return this;
  }

  args(args: readonly string[]): this {
    this._args.push(...args);
    return this;
  }

  cwd(cwd: string): this {
    this._cwd = cwd;
    return this;
  }

  user(user: string): this {
    this._user = user;
    return this;
  }

  env(key: string, value: string): this {
    this._env.set(key, value);
    return this;
  }

  envs(vars: Record<string, string>): this {
    for (const [k, v] of Object.entries(vars)) {
      this._env.set(k, v);
    }
    return this;
  }

  timeoutMilliseconds(ms: number): this {
    this._timeoutMs = ms;
    return this;
  }

  stdinNull(): this {
    this._stdinMode = "null";
    this._stdinBytes = undefined;
    return this;
  }

  stdinPipe(): this {
    this._stdinMode = "pipe";
    this._stdinBytes = undefined;
    return this;
  }

  stdinBytes(data: Uint8Array | string): this {
    this._stdinMode = "bytes";
    this._stdinBytes = typeof data === "string" ? encoder.encode(data) : Uint8Array.from(data);
    return this;
  }

  tty(enabled: boolean): this {
    this._tty = enabled;
    return this;
  }

  /** Set initial PTY dimensions (`rows`, `cols`) when `tty(true)` is enabled. */
  ttySize(rows: number, cols: number): this {
    this._rows = Math.max(1, Math.min(65535, Math.floor(rows)));
    this._cols = Math.max(1, Math.min(65535, Math.floor(cols)));
    return this;
  }

  rlimit(resource: string, limit: number): this {
    this._rlimits.push({ resource: resource.toLowerCase(), soft: limit, hard: limit });
    return this;
  }

  rlimitRange(resource: string, soft: number, hard: number): this {
    this._rlimits.push({ resource: resource.toLowerCase(), soft, hard });
    return this;
  }

  /** @internal */
  build(defaults?: { cwd?: string | null; user?: string | null; env?: ReadonlyMap<string, string> }): BuiltExecOptions {
    const mergedEnv = new Map<string, string>(defaults?.env);
    for (const [k, v] of this._env) mergedEnv.set(k, v);
    return {
      args: [...this._args],
      cwd: this._cwd ?? defaults?.cwd ?? null,
      user: this._user ?? defaults?.user ?? null,
      env: Array.from(mergedEnv.entries(), ([k, v]) => `${k}=${v}`),
      tty: this._tty,
      rows: this._rows,
      cols: this._cols,
      rlimits: [...this._rlimits],
      timeoutMs: this._timeoutMs,
      stdinMode: this._stdinMode,
      stdinBytes: this._stdinBytes,
    };
  }
}

/** @internal Open an `ExecHandle` over `agentd`'s `core.exec.request` stream. */
export async function startExecStream(
  client: AgentClient,
  cmd: string,
  opts: BuiltExecOptions,
): Promise<ExecHandle> {
  const stream = await client.openStream(
    typedMessage(MSG_CORE_EXEC_REQUEST, {
      cmd,
      args: opts.args,
      env: opts.env,
      cwd: opts.cwd,
      user: opts.user,
      tty: opts.tty,
      rows: opts.rows,
      cols: opts.cols,
      rlimits: opts.rlimits,
    }),
  );
  const { sender, receiver } = stream.split();
  const handle = new ExecHandle(sender, receiver, opts.tty, opts.timeoutMs);

  if (opts.stdinMode === "bytes" && opts.stdinBytes) {
    if (opts.stdinBytes.length > 0) {
      await sender.send(typedMessage(MSG_CORE_EXEC_STDIN, { data: opts.stdinBytes }));
    }
    if (!opts.tty) {
      await sender.send(typedMessage(MSG_CORE_EXEC_STDIN, { data: new Uint8Array(0) }));
    }
  }

  return handle;
}
