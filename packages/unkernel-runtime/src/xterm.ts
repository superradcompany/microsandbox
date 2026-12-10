// Zero-dependency `xterm.js` (and compatible terminal widget) adapter for
// `@microsandbox/unkernel` built directly on top of standard `Sandbox` + `ExecHandle`
// — strictly zero `node:*` imports.

import type { ExecHandle, ExecSink, ExitStatus } from "./exec.js";
import type { Sandbox } from "./sandbox.js";

/** Disposable event subscription returned by `xterm.js` listeners. */
export interface XtermDisposable {
  dispose(): void;
}

/**
 * Minimal structural interface satisfied by `@xterm/xterm` (v5/v6), legacy
 * `xterm` (v4), and custom browser terminal widgets.
 */
export interface XtermLike {
  cols: number;
  rows: number;
  write(data: string | Uint8Array): void;
  onData(listener: (data: string) => void): XtermDisposable;
  onBinary?(listener: (data: string) => void): XtermDisposable;
  onResize?(listener: (size: { cols: number; rows: number }) => void): XtermDisposable;
}

/** Options for [`attachTerminal`]. */
export interface AttachTerminalOptions {
  /** Send an initial `handle.resize(terminal.rows, terminal.cols)` on attach (default `true`). */
  syncInitialSize?: boolean;
  /** Callback invoked when the underlying guest process exits. */
  onExit?: (status: ExitStatus) => void;
  /** Callback invoked if forwarding input or resize to the guest fails. */
  onError?: (err: unknown) => void;
}

/** Options for [`attachXterm`]. */
export interface AttachXtermOptions extends AttachTerminalOptions {
  /** Interactive shell command (default `"/bin/sh"`). */
  cmd?: string;
  /** Arguments passed to `cmd`. */
  args?: readonly string[];
  /** Working directory inside the guest. */
  cwd?: string;
  /** Guest user override. */
  user?: string;
  /** Environment variables (default `{ TERM: "xterm-256color" }`). */
  env?: Record<string, string>;
}

/** Active terminal <-> `ExecHandle` binding returned by [`attachTerminal`] / [`attachXterm`]. */
export interface TerminalAttachment {
  /** Underlying standard `ExecHandle`. */
  readonly handle: ExecHandle;
  /** Resolves with `{ code, success }` when the attached process exits. */
  readonly exited: Promise<ExitStatus>;
  /** Detach all terminal listeners (does not kill the guest process unless `kill: true`). */
  dispose(opts?: { kill?: boolean }): void;
}

function binaryStringToBytes(data: string): Uint8Array {
  const out = new Uint8Array(data.length);
  for (let i = 0; i < data.length; i++) {
    out[i] = data.charCodeAt(i) & 0xff;
  }
  return out;
}

/**
 * Bind an already-started PTY [`ExecHandle`] (from `sandbox.execStreamWith(..., b => b.tty(true))`)
 * to an `xterm.js` `Terminal` instance.
 */
export async function attachTerminal(
  handle: ExecHandle,
  terminal: XtermLike,
  opts: AttachTerminalOptions = {},
): Promise<TerminalAttachment> {
  let disposed = false;
  const handleError = opts.onError ?? (() => {});
  const stdin: ExecSink | null = await handle.takeStdin();

  const dataDisp = terminal.onData((input) => {
    if (!disposed && stdin) {
      void stdin.write(input).catch(handleError);
    }
  });

  const binaryDisp = terminal.onBinary?.((input) => {
    if (!disposed && stdin) {
      void stdin.write(binaryStringToBytes(input)).catch(handleError);
    }
  });

  const resizeDisp = terminal.onResize?.(({ cols, rows }) => {
    if (!disposed) {
      void handle.resize(rows, cols).catch(handleError);
    }
  });

  if ((opts.syncInitialSize ?? true) && terminal.cols > 0 && terminal.rows > 0) {
    void handle.resize(terminal.rows, terminal.cols).catch(handleError);
  }

  const exited = (async (): Promise<ExitStatus> => {
    let status: ExitStatus = { code: -1, success: false };
    try {
      for await (const ev of handle) {
        if (disposed) break;
        if (ev.kind === "stdout" || ev.kind === "stderr") {
          terminal.write(ev.data);
        } else if (ev.kind === "exited") {
          status = { code: ev.code, success: ev.code === 0 };
        }
      }
      if (!disposed) {
        opts.onExit?.(status);
      }
      return status;
    } catch (err) {
      if (!disposed) handleError(err);
      throw err;
    }
  })();

  return {
    handle,
    exited,
    dispose(disposeOpts?: { kill?: boolean }): void {
      if (disposed) return;
      disposed = true;
      dataDisp.dispose();
      binaryDisp?.dispose();
      resizeDisp?.dispose();
      if (disposeOpts?.kill) {
        void handle.kill().catch(() => {});
      }
    },
  };
}

/**
 * Spawn an interactive PTY shell inside `sandbox` using standard `sandbox.execStreamWith`
 * and attach it to an `xterm.js` `Terminal` instance.
 *
 * @example
 * ```ts
 * import { Terminal } from "@xterm/xterm";
 * import { Sandbox } from "@microsandbox/unkernel";
 * import { attachXterm } from "@microsandbox/unkernel/xterm";
 *
 * const sandbox = await Sandbox.builder("demo").image("alpine").create();
 * const term = new Terminal();
 * term.open(document.getElementById("terminal")!);
 * const session = await attachXterm(sandbox, term);
 * ```
 */
export async function attachXterm(
  sandbox: Sandbox,
  terminal: XtermLike,
  opts: AttachXtermOptions = {},
): Promise<TerminalAttachment> {
  const { cmd = "/bin/sh", args = [], cwd, user, env, syncInitialSize, onExit, onError } = opts;
  const cols = terminal.cols > 0 ? terminal.cols : 80;
  const rows = terminal.rows > 0 ? terminal.rows : 24;

  const handle = await sandbox.execStreamWith(cmd, (b) => {
    b.args(args).tty(true).ttySize(rows, cols).envs(env ?? { TERM: "xterm-256color" });
    if (cwd) b.cwd(cwd);
    if (user) b.user(user);
    return b;
  });

  return attachTerminal(handle, terminal, {
    syncInitialSize: syncInitialSize ?? false,
    onExit,
    onError,
  });
}
