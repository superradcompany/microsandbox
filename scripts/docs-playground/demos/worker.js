import { installShell } from "../shell.js";
import { setPaused } from "../worker-activity.js";
import { Sandbox, MemoryShare, MemorySnapshotStore } from "../../../packages/wasm/src/index.ts";
import { BaseDisk } from "unkernel";
import { recipes } from "./recipes.js";
import { cliFiles, openCodeEnv } from "./cli.js";
import books from "./books.py";
import workspace from "./workspace.py";
import acp from "./acp.py";
import notebook from "./notebook.py";
import metrics from "./metrics.py";
import { listFiles, readFiles, openShell } from "./session.js";

const phase = text => postMessage({ phase: text });
let guest, terminal, command, env, program;

// Only VM setup runs outside the terminal. Keep setup logs bounded so
// failures can be shown as plain text in the loading panel.
async function execute(command, ...args) {
  const process = await guest.execStreamWith(command, b => b.args(args).timeoutMilliseconds(45000));
  const decoder = new TextDecoder();
  let output = "", bytes = 0, code;
  for await (const event of process) {
    if (event.kind === "exited") code = event.code;
    else if (event.data) {
      bytes += event.data.length;
      if (bytes > 32768) {
        await process.kill();
        throw new Error("Setup output exceeds 32 KiB.");
      }
      output += decoder.decode(event.data, { stream:true });
    }
  }
  output = (output + decoder.decode()).trim();
  if (code !== 0) throw new Error(output || command + " exited without a result.");
  return output;
}

const shell = script => execute("/bin/sh", "-ec", script);
const sql = query => execute("/usr/bin/psql", "-X", "-v", "ON_ERROR_STOP=1", "-h", "/tmp", "-U", "postgres", "-c", query);

async function start({ id, kernel, agentd, disk, identity, archive, terminal: shellFiles, index = 0 }) {
  const recipe = recipes.find(r => r.id === id);
  if (!recipe) throw new Error("Unknown example.");
  const mounts = [];
  if (recipe.npm) {
    phase("Verifying the CLI");
    const share = new MemoryShare(await cliFiles(recipe.npm, archive), { readonly: true });
    mounts.push({ tag: "tools", guestPath: "/tools", share, readonly: true });
  }
  // Only this mount survives replacing the guest. It lives in worker memory
  // and disappears on Close, even when the reader arrived via a shared link.
  if (recipe.stateDir) {
    mounts.push({ tag: "state", guestPath: recipe.stateDir, share: new MemoryShare() });
  }
  phase("Starting Linux");
  // An immutable, content-addressed base lets the kernel check the disk
  // identity on resume. All writes live in the disposable VM's memory.
  const base = new BaseDisk({ size: disk.length, identity, read: (offset, length) => disk.subarray(offset, offset + length) });
  const builder = () => Sandbox.builder("example").disableNetwork().worker(false).cpus(1).mounts(mounts)
    .memory(recipe.memory ?? 192).kernel(kernel).agentd(agentd).rootBlockDevice(base);
  const started = performance.now();
  guest = await builder().create();
  const { value, stateDir } = recipe;
  if (!index && !stateDir) await installShell(guest, shellFiles);
  const snapshot = new MemorySnapshotStore();
  await shell("mkdir -p /workspace");
  const write = (name, text) => guest.fs().write("/workspace/" + name, text);
  // Keep the exact commands, inputs and outputs available for inspection
  // and reruns after the example finishes.
  switch (id) {
    case "prometheus":
    case "otelcol":
    case "alloy":
      await write("metrics.py", metrics);
      command = "python3 metrics.py " + id + " available";
      break;
    case "opencode":
    case "pi":
    case "gemini-cli":
    case "codex":
    case "claude-code":
      // Run the installed CLI from the shell so visitors can quit and
      // launch it again. Leave authentication, trust and setup to the CLI.
      program = recipe.command;
      env = { PATH: "/tools:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin" };
      if (id === "gemini-cli") {
        phase("Unpacking Gemini CLI");
        await shell(String.raw`tar -xzf /tools/cli.tgz -C /dev/shm
          mkdir -p /usr/local/bin
          printf '%s\n' '#!/bin/sh' 'exec node /dev/shm/package/bundle/gemini.js "$@"' > /usr/local/bin/gemini
          chmod +x /usr/local/bin/gemini`);
        env.GEMINI_CLI_NO_RELAUNCH = "1";
        env.GEMINI_CLI_NO_UPDATE_NOTIFIER = "1";
      } else if (id === "claude-code") {
        env.CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC = "1";
      } else if (id === "pi") {
        // Pi would otherwise try to fetch fd and ripgrep on first launch.
        env.PI_OFFLINE = "1";
        env.PATH = "/opt/pi/node_modules/.bin:" + env.PATH;
      } else if (id === "opencode") {
        Object.assign(env, openCodeEnv);
      }
      break;
    case "acp":
      await write("acp.py", acp);
      command = "python3 acp.py promptCapabilities";
      break;
    case "goose":
      await write("workspace.py", workspace);
      command = "python3 workspace.py Welcome";
      break;
    case "openclaw":
    case "hermes": {
      phase("Replacing the VM");
      await guest.fs().write(stateDir + "/note.txt", value + "\n");
      await guest.fs().write("/tmp/session", "temporary");
      await guest.stop(1000);
      guest = await builder().create();
      await shell("mkdir -p /workspace");
      await shell("test ! -e /tmp/session");
      await installShell(guest, shellFiles);
      command = "cat " + stateDir + "/note.txt | tee note.txt";
      break;
    }
    case "ssh":
      phase("Starting OpenSSH");
      await shell(`mkdir -p /root/.ssh /workspace /run/sshd
        chmod 700 /root/.ssh
        echo 'Hello from the remote workspace' > /workspace/hello.txt
        ssh-keygen -q -t ed25519 -N '' -f /tmp/client
        ssh-keygen -q -t ed25519 -N '' -f /tmp/host
        cp /tmp/client.pub /root/.ssh/authorized_keys
        awk '{print "[127.0.0.1]:2222",$1,$2}' /tmp/host.pub > /tmp/known
        /usr/sbin/sshd -f /dev/null -o ListenAddress=127.0.0.1 -o PasswordAuthentication=no -p 2222 -h /tmp/host -E /tmp/sshd.log </dev/null >/dev/null 2>&1
        for i in $(seq 1 50); do test -s /tmp/sshd.log && exit 0; sleep .05; done; exit 1`);
      await guest.fs().write("/root/.ssh/config", `Host demo
  HostName 127.0.0.1
  User root
  Port 2222
  IdentityFile /tmp/client
  UserKnownHostsFile /tmp/known
  BatchMode yes
`);
      command = "ssh demo 'cd /workspace && pwd && ls -1'";
      break;
    case "jupyter":
      await write("cell.py", value + "\n");
      await write("notebook.py", notebook);
      program = "ipython -i cell.py";
      break;
    case "preview":
      await write("index.html", "<h1>" + value + "</h1>\n");
      await write("preview.py", `import http.client, http.server, threading

with http.server.HTTPServer(('127.0.0.1', 0), http.server.SimpleHTTPRequestHandler) as site:
    threading.Thread(target=site.handle_request, daemon=True).start()
    client = http.client.HTTPConnection('127.0.0.1', site.server_port)
    client.request('GET', '/')
    response = client.getresponse()
    print(response.status, response.reason, response.getheader('Content-Type'))
    print(response.read().decode())
`);
      command = "python3 preview.py";
      break;
    case "postgres":
    case "migration": {
      phase("Preparing PostgreSQL");
      env = { PGHOST: "/tmp", PGUSER: "postgres", PGDATABASE: "postgres", PAGER: "cat" };
      await shell(`su postgres -s /bin/sh -c 'set -e
        initdb -D /tmp/db -A trust --no-locale --no-sync -E UTF8
        pg_ctl -D /tmp/db -l /tmp/postgres.log -o "-F -k /tmp -c listen_addresses= -B 256 -N 10" -w start'`);
      await sql("CREATE TABLE users(id serial PRIMARY KEY, name text); INSERT INTO users(name) VALUES ('Ada'), ('Ben'), ('Jo');");
      if (id === "postgres") {
        await write("query.sql", value + "\n");
        command = "psql -f query.sql";
      } else {
        phase("Saving a memory snapshot");
        const migration = "ALTER TABLE users ADD COLUMN plan text DEFAULT 'free';";
        await write("migration.sql", migration + "\n");
        await guest.suspend(snapshot, "baseline");
        guest = await builder().resume(snapshot, "baseline");
        await sql(migration);
        const migrated = await sql("SELECT * FROM users ORDER BY id;");
        phase("Restoring the original database");
        await guest.stop(1000);
        guest = await builder().resume(snapshot, "baseline");
        await write("migrated.txt", migrated + "\n");
        await write("compare.sql", `\\echo After migration.sql
\\! cat migrated.txt
\\echo After restoring the snapshot
SELECT * FROM users ORDER BY id;
`);
        command = "psql -f compare.sql";
      }
      break;
    }
    case "redis":
      phase("Starting Redis");
      await shell(`redis-server --daemonize yes --port 0 --unixsocket /tmp/demo.sock --save "" --dir /tmp
        for i in $(seq 1 50); do test -S /tmp/demo.sock && exit 0; sleep .05; done; exit 1`);
      await write("greeting.redis", `SET greeting "Hello from Linux" EX 5
GET greeting
TTL greeting
`);
      command = "redis-cli -s /tmp/demo.sock < greeting.redis";
      break;
    case "ffmpeg":
      phase("Generating a test video");
      await shell("ffmpeg -v error -nostdin -y -threads 1 -f lavfi -i testsrc2=size=256x144:rate=12:duration=2 -threads 1 -c:v libx264 -preset ultrafast -pix_fmt yuv420p -movflags +faststart /workspace/original.mp4");
      command = "ffmpeg -v error -stats -i original.mp4 -vf hue=s=0 -threads 1 filtered.mp4";
      break;
    case "warm": {
      const hash = `import hashlib, sys
print(hashlib.sha256(sys.argv[1].encode()).hexdigest())
`;
      await write("hash.py", hash);
      const run = () => execute("/usr/bin/python3", "/workspace/hash.py", value);
      const cold = await run();
      const coldMs = Math.round(performance.now() - started);
      phase("Saving the worker");
      await guest.suspend(snapshot, "baseline");
      const before = performance.now();
      guest = await builder().resume(snapshot, "baseline");
      const warm = await run();
      if (cold !== warm) throw new Error("The worker returned a different digest after resume.");
      await write("timings.txt", `Cold start   ${coldMs} ms\nFrom memory  ${Math.round(performance.now() - before)} ms\n`);
      command = "cat timings.txt && python3 hash.py " + value;
      break;
    }
    case "documents":
      await write("notes.txt", value + "\n");
      env = { HOME: "/tmp", SAL_USE_VCLPLUGIN: "svp" };
      // Show Writer's rendering of the source document. Leave the PDF
      // conversion itself at the prompt so the reader can edit it.
      phase("Rendering the first page");
      await shell("cd /workspace && HOME=/tmp SAL_USE_VCLPLUGIN=svp libreoffice --headless --convert-to png:writer_png_Export notes.txt");
      command = "libreoffice --headless --convert-to pdf notes.txt";
      break;
    case "scrapy":
      await write("books.py", books);
      command = "python3 books.py 'Title and price' | tee books.jsonl";
      break;
    case "checks":
      await write("test_slug.py", `import unittest
from slug import slug

class Tests(unittest.TestCase):
    def test_lowercase(self):
        self.assertEqual(slug("Linux"), "linux")
    def test_spaces(self):
        self.assertEqual(slug("Two words"), "two-words")

unittest.main()
`);
      await guest.suspend(snapshot, "baseline");
      guest = await builder().resume(snapshot, "baseline");
      await write("slug.py", value + "\n");
      command = "python3 test_slug.py -v";
      break;
    case "terraform":
      phase("Installing the local provider");
      await write("main.tf", `terraform {
  required_providers {
    random = {
      source = "hashicorp/random"
      version = "3.7.2"
    }
  }
}
variable "prefix" {}
resource "random_pet" "example" {
  prefix = var.prefix
}
`);
      await shell("cd /workspace && CHECKPOINT_DISABLE=1 /opt/terraform/terraform init -no-color -backend=false -input=false -plugin-dir=/registry");
      env = { CHECKPOINT_DISABLE: "1", PATH: "/opt/terraform:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin" };
      command = "terraform plan -var prefix=" + value;
      break;
    case "parallel": {
      const rows = value.split("\n");
      await write("sum.py", `import sys
print(sum(int(number) for number in sys.argv[1].split(",")))
`);
      const result = await execute("/usr/bin/python3", "/workspace/sum.py", rows[index]);
      await write("combine.py", `from pathlib import Path

rows = Path("results.txt").read_text().splitlines()
for row in rows:
    print(row)
total = sum(int(row.split("→")[1]) for row in rows)
print("Total:", total)
`);
      command = "python3 combine.py";
      return "VM " + (index + 1) + "   " + rows[index] + " → " + result;
    }
    default: throw new Error("This example has no startup command.");
  }
}

async function request(data) {
  switch (data.op) {
    case "start": return start(data);
    case "select": return terminal.select(data.window);
    case "list": return listFiles(guest.fs());
    case "read": return readFiles(guest.fs(), data.path);
    case "open": {
      if (data.results) await guest.fs().write("/workspace/results.txt", data.results.join("\n") + "\n");
      const files = await listFiles(guest.fs());
      terminal = await openShell(guest, data, command, env, program);
      command = undefined;
      terminal.pump().catch(error => postMessage({ error: error.message }));
      return files;
    }
    default: throw new Error("Unknown request.");
  }
}

// PTY input and flow control must keep moving while a file is being read.
self.onmessage = async ({ data }) => {
  if (data.type === "visibility") return setPaused(data.paused);
  try {
    if (data.type === "input") await terminal.input(data.data);
    else if (data.type === "resize") await terminal.resize(data.rows, data.cols);
    else if (data.type === "drained") terminal.drained();
    else postMessage({ seq: data.seq, result: await request(data) });
  } catch (error) {
    postMessage({ seq: data.seq, error: error.message });
  }
};
