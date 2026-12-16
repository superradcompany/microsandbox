// Run a fresh interpreter for each edit. The filesystem belongs to the VM and
// survives runs, so a script can create files for the next run to read.
export function pythonSession(guest) {
  let current;

  async function receive({ type, source, filename = "main.py" }) {
    if (type === "stop") {
      if (current) {
        current.stopped = true;
        await current.process?.kill();
      }
      return;
    }
    if (type !== "run" || current) return;
    const run = current = {};
    const decoder = new TextDecoder();
    let result = "Stopped";
    try {
      // Tracebacks should refer to the file currently selected in the editor.
      if (!/^[a-z]+\.py$/.test(filename)) throw new Error("Invalid Python filename");
      await guest.fs().write("/root/" + filename, source);
      if (run.stopped) return;
      run.process = await guest.execStreamWith("/usr/bin/python3", b =>
        b.cwd("/root").args(["-Bu", filename]).timeoutMilliseconds(30000));
      if (run.stopped) await run.process.kill();
      // Bound each run even if the program prints forever. Batch small writes
      // instead of sending a UI update for every separate print argument.
      let bytes = 0, buffer = "", flushTimer;
      const flush = () => {
        if (buffer) postMessage({ type: "text", text: buffer });
        buffer = "";
        flushTimer = undefined;
      };
      try {
        for await (const event of run.process) {
          if (event.kind === "exited") {
            result = "Exit " + event.code;
          } else if (event.data && !run.stopped) {
            bytes += event.data.length;
            if (bytes > 128 * 1024) {
              buffer += "\nOutput limit reached (128 KB).\n";
              run.stopped = true;
              await run.process.kill();
            } else {
              buffer += decoder.decode(event.data, { stream: true });
              flushTimer ??= setTimeout(flush, 32);
            }
          }
        }
      } finally {
        clearTimeout(flushTimer);
        buffer += decoder.decode();
        flush();
      }
    } catch (error) {
      result = "Error";
      postMessage({ type: "text", text: error.message });
    } finally {
      current = undefined;
      postMessage({ type: "finished", result: run.stopped ? "Stopped" : result });
    }
  }

  return { receive };
}
