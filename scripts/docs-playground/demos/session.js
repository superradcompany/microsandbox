import { bin, shellEnv, promptDetector } from "../shell.js";

// The shell and the file browser use the same guest. Only pass relative
// regular file paths to the UI, never device nodes or navigation segments.
const root = "/workspace";
const limit = 32 * 1024 * 1024;

export async function listFiles(fs) {
  const files = [];
  const folders = [""];
  for (const folder of folders) {
    for (const entry of await fs.list(root + "/" + folder)) {
      const name = entry.path.split("/").pop();
      if (!name || name.startsWith(".") || name === "__pycache__" || /[\\:\x00-\x1f]/.test(name)) continue;
      const path = folder + name;
      if (entry.kind === "directory") folders.push(path + "/");
      if (entry.kind === "file") files.push({ path, size: entry.size, modified: entry.modified?.getTime() });
      if (files.length + folders.length > 256) throw new Error("The workspace can show up to 255 files and folders.");
    }
  }
  return files.sort((a, b) => a.path.localeCompare(b.path));
}

export async function readFiles(fs, path) {
  // Recheck the directory, then enforce the byte limit during streaming
  // too. A command in the terminal may still be writing to a file.
  const files = (await listFiles(fs)).filter(file => path === undefined || file.path === path);
  if (!files.length) throw new Error("No matching files in /workspace.");
  let remaining = limit;
  for (const file of files) {
    if (file.size > remaining) throw new Error("Download up to 32 MiB at a time.");
    const stream = await fs.readStream(root + "/" + file.path);
    const parts = [];
    for await (const part of stream) {
      remaining -= part.length;
      if (remaining < 0) throw new Error("Download up to 32 MiB at a time.");
      parts.push(part);
    }
    file.bytes = new Uint8Array(await new Blob(parts).arrayBuffer());
  }
  return files;
}

// Only full-screen demos need a multiplexer. Both windows share the same
// VM, environment and workspace. Closing one reveals the other, and clicking
// its tab later starts a fresh process without restarting Linux.
export async function openWindows(guest, vars, program, rows, cols) {
  async function mux(...args) {
    const result = await guest.execWith(bin + "tmux", b => b.cwd(root).envs(vars).args(["-u", ...args]));
    if (result.exitCode) throw new Error(result.stderr() || "Couldn’t switch terminal.");
    return result.stdout().trim();
  }
  const zsh = [bin + "zsh", "-di"];
  // tmux automatically resumes a stopped pane leader. Give OpenCode
  // its own child process so it stays stopped while Zsh has focus.
  const cli = ["/bin/sh", "-c", program === "opencode"
    ? `sh -c 'echo $$ >/tmp/msb-opencode.pid; exec opencode'; exit $?`
    : "exec " + program];
  await mux("-f", "/opt/msb-shell/etc/tmux.conf", "new-session", "-d", "-s", "msb", "-n", "shell",
    "-x", String(cols), "-y", String(rows), ...zsh);
  await mux("new-window", "-t", "msb:", "-n", "cli", "-c", root, ...cli);
  if (program === "opencode") {
    // Also resume when the reader exits Zsh with Ctrl+D. In that case
    // tmux selects the app itself and the browser never sends "select".
    await mux("set-hook", "-t", "msb", "session-window-changed",
      `run-shell 'if [ "#{window_name}" = cli ]; then kill -CONT "$(cat /tmp/msb-opencode.pid)"; fi'`);
  }
  return async name => {
    if (name !== "cli" && name !== "shell") throw new Error("Unknown terminal.");
    const windows = (await mux("list-windows", "-t", "msb", "-F", "#{window_name}")).split("\n");
    if (windows.includes(name)) await mux("select-window", "-t", "msb:" + name);
    else await mux("new-window", "-t", "msb:", "-n", name, "-c", root, ...(name === "cli" ? cli : zsh));
    if (program === "opencode" && name === "shell" && windows.includes("cli")) {
      const result = await guest.exec("/bin/sh", ["-c", 'kill -STOP "$(cat /tmp/msb-opencode.pid)"']);
      if (result.exitCode) throw new Error("Couldn’t pause OpenCode.");
    }
  };
}

export async function openShell(guest, { rows, cols }, command, env, program) {
  const vars = shellEnv(env);
  const select = program && await openWindows(guest, vars, program, rows, cols);
  const shell = await guest.execStreamWith(bin + (program ? "tmux" : "zsh"), builder =>
    builder.args(program ? ["-u", "attach-session", "-t", "msb"] : ["-di"])
      .tty(true).ttySize(rows, cols).cwd(root).envs(vars));
  const atPrompt = promptDetector();
  const input = await shell.takeStdin();
  if (!input) throw new Error("Couldn’t open shell input.");
  let resume;
  async function pump() {
    let opening = true, pending = 0;
    for await (const event of shell) {
      if (event.kind === "exited") break;
      if (event.kind !== "stdout" && event.kind !== "stderr") continue;
      pending += event.data.length;
      const drain = pending >= 65536;
      if (opening && (program || atPrompt(event.data))) {
        opening = false;
        postMessage({ type: "ready", command });
      }
      postMessage({ type: "output", data: event.data, drain });
      // Bound the in-flight output of commands like `yes` until xterm catches up.
      if (drain) {
        await new Promise(resolve => { resume = resolve; });
        pending = 0;
      }
    }
    postMessage({ type: "exit" });
  }
  return {
    pump, select,
    input: data => input.write(data),
    resize: (rows, cols) => shell.resize(rows, cols),
    drained: () => resume?.(),
  };
}
