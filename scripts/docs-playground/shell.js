// Keep each image's /bin/sh intact. Zsh, its loader and its modules live
// together so the same bundle works on BusyBox, glibc and musl.
export const bin = "/opt/msb-shell/bin/";
export function shellEnv(extra = {}) {
  return {
    HOME: "/root", TERM: "xterm-256color", COLORTERM: "truecolor", LANG: "C.UTF-8",
    PYTHONDONTWRITEBYTECODE: "1", ...extra,
    PATH: bin.slice(0, -1) + ":" + (extra.PATH ?? "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"),
    SHELL: bin + "zsh", ZDOTDIR: "/opt/msb-shell/etc", TERMINFO: "/opt/msb-shell/terminfo",
  };
}

export async function installShell(guest, archive) {
  const stream = await guest.fs().writeStream("/tmp/msb-shell.tar");
  try {
    // Keep each write below the agent's message limit.
    for (let i = 0; i < archive.length; i += 262144) {
      await stream.write(archive.subarray(i, i + 262144));
    }
  } finally {
    await stream.close();
  }
  const result = await guest.exec("/bin/sh", ["-ec",
    "mkdir -p /opt /root && tar -xf /tmp/msb-shell.tar -C /opt && rm /tmp/msb-shell.tar"]);
  if (result.exitCode) throw new Error("Couldn’t install Zsh. " + result.stderr());
}

// ZLE enables bracketed paste when it can accept input. A PTY read can
// split the escape sequence anywhere, even in the middle of the prefix.
export function promptDetector() {
  const decoder = new TextDecoder();
  const marker = "\x1b[?2004h";
  let tail = "";
  return bytes => {
    const text = tail + decoder.decode(bytes, { stream: true });
    tail = text.slice(1 - marker.length);
    return text.includes(marker);
  };
}
