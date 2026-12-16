import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { isMainThread, parentPort, Worker } from "node:worker_threads";
import { gunzipSync } from "node:zlib";
import { profile } from "./performance.mjs";
import { presets } from "./images.mjs";
import { available, recipes } from "./demos/recipes.js";

const docs = new URL("../../docs/", import.meta.url);
const asset = name => new URL("playground-assets/" + name, docs);

if (!isMainThread) {
  // Use the same bundled worker as the browser. Only adapt the message
  // transport so a failed or timed-out VM is isolated from the test process.
  globalThis.self = globalThis;
  globalThis.postMessage = message => parentPort.postMessage(message);
  await import(asset("demo-worker.mjs"));
  parentPort.on("message", data => self.onmessage({ data }));
} else {
  test("the catalog links to every desktop example on its own runtime", () => {
    const guide = readFileSync(new URL("guide.mdx", docs), "utf8");
    assert.doesNotMatch(guide, /Run demo|Demos only|#demo-|#try/);
    const rows = [...guide.matchAll(/<li>([\s\S]*?)<\/li>/g)].map(match => match[1]);
    for (const [runtime, label] of [["native", "Native VM"], ["wasm", "Wasm VM"]]) {
      const root = "desktop/" + runtime + "/how-to/";
      const files = readdirSync(new URL(root, docs), { recursive: true });
      for (const file of files.filter(path => path.endsWith(".mdx") && path !== "overview.mdx")) {
        const path = "/" + root + file.replaceAll("\\", "/").slice(0, -4);
        const link = '<a href="' + path + '">' + label + '</a>';
        assert.equal(rows.filter(row => row.includes(link)).length, 1, path);
      }
    }
    for (const row of rows) {
      const topics = [...row.matchAll(/href="\/[^"]+\/how-to\/([^"]+)"/g)].map(match => match[1]);
      assert.equal(new Set(topics).size, 1, "Each row must describe a single example");
    }
  });

  test("demo links select a unique example and resolve in both desktop guides", () => {
    const guide = readFileSync(new URL("guide.mdx", docs), "utf8");
    const ids = new Set([...Object.keys(presets), "terminal", "doom"]);
    const topics = new Set();
    for (const { id, topic } of recipes) {
      assert.match(id, /^[a-z-]+$/);
      assert.ok(!ids.has(id), id);
      assert.ok(!topics.has(topic), topic);
      ids.add(id);
      topics.add(topic);
      for (const runtime of ["native", "wasm"]) {
        const path = "desktop/" + runtime + "/how-to/" + topic;
        assert.ok(guide.includes('href="/' + path + '"'), path);
        assert.ok(existsSync(new URL(path + ".mdx", docs)), path);
      }
    }
  });

  test("each agent has an exercise and every npm archive is pinned", () => {
    const agents = readdirSync(new URL("desktop/native/how-to/agents/", docs));
    for (const file of agents.filter(file => file.endsWith(".mdx"))) {
      assert.ok(recipes.some(item => item.topic === "agents/" + file.slice(0, -4)), file);
    }
    for (const { npm } of recipes.filter(item => item.npm)) {
      assert.equal(Buffer.from(npm.sha512, "base64").length, 64);
      assert.match(npm.path, /-\d+\.\d+\.\d+\.tgz$/);
      assert.ok(npm.bytes > 0);
    }
  });

  test("agent demos launch a CLI directly or name the specific step they cover", () => {
    const commands = { codex: "codex", "claude-code": "claude --bare", opencode: "opencode", "gemini-cli": "gemini", pi: "pi" };
    for (const item of recipes.filter(item => item.topic.startsWith("agents/"))) {
      if (commands[item.id]) {
        assert.equal(item.interactive, "agent");
        assert.equal(item.command, commands[item.id]);
      } else {
        assert.ok(item.action, item.id);
      }
    }
  });

  test("a partial build advertises only exercises with a disk", () => {
    assert.deepEqual(available({}), []);
    assert.deepEqual(available({ postgres: {} }).map(item => item.id), ["migration", "postgres"]);
    assert.deepEqual(available({ python: {} }).map(item => item.id), ["preview", "parallel", "warm", "checks"]);
  });

  test("pausing OpenCode leaves other exercises on the same disk available", () => {
    const images = { agent: {} };
    const active = available(images).map(item => item.id);
    for (const id of ["claude-code", "goose", "openclaw", "hermes"]) assert.ok(active.includes(id), id);
    for (const id of ["opencode", "acp"]) assert.ok(!active.includes(id), id);
  });

  if (process.env.MSB_TEST_DEMOS === "1") {
    const { demos } = await import(asset("demos.mjs"));
    assert.ok(demos.length, "Build at least one example image first");
    // Still exercise paused recipes in local Linux tests so regressions
    // surface before we make them available to readers again.
    const paused = recipes.filter(item => item.paused && existsSync(asset(item.image + ".gz")));
    for (const item of [...demos, ...paused]) {
      test("Linux · " + item.title, { timeout: 315000 }, async t => {
        const worker = new Worker(new URL(import.meta.url));
        t.after(() => worker.terminate());
        let seq = 0, output = "";
        const decoder = new TextDecoder();
        const input = data => worker.postMessage({ type: "input", data });
        const term = new (await import("@xterm/xterm")).default.Terminal({ rows: 20, cols: 96 });
        term.onData(input);
        t.after(() => term.dispose());
        let startup, ready, title;
        term.onTitleChange(value => { title = value; });
        worker.on("message", message => {
          if (message.type === "ready") {
            ready = true;
            startup = message.command;
          }
          if (message.type === "output") {
            output += decoder.decode(message.data, { stream: true });
            term.write(message.data);
            if (message.drain) worker.postMessage({ type: "drained" });
          }
        });
        function send(data) {
          const key = ++seq;
          return new Promise((resolve, reject) => {
            worker.once("error", reject);
            function reply(message) {
              if (message.seq !== key) return;
              worker.off("message", reply);
              worker.off("error", reject);
              if (message.error) reject(new Error(message.error));
              else resolve(message.result);
            }
            worker.on("message", reply);
            worker.postMessage({ ...data, seq: key });
          });
        }
        // Wait for the actual shell to print its next prompt before typing.
        async function result(command) {
          const before = screen();
          if (command) {
            output = "";
            input(command + "\r");
          }
          const started = Date.now();
          for (;;) {
            const text = output.replace(/\x1b\[[0-9;?]*[A-Za-z]|\r/g, "");
            // tmux can redraw a row instead of emitting a newline. Read
            // the parsed screen for app windows, the full stream for logs.
            const current = screen();
            if (current !== before && current.trim().endsWith("/workspace ❯")) {
              if (item.interactive) return current;
              if (output.includes("\x1b[?2004h")) return text;
            }
            if (Date.now() - started > 90000) assert.fail(text);
            await new Promise(resolve => setTimeout(resolve, 40));
          }
        }
        const read = async path => Buffer.from((await send({ op: "read", path }))[0].bytes);

        const unpack = name => gunzipSync(readFileSync(asset(name + ".gz")));
        const disk = unpack(item.image);
        // Prefer local, pinned packages in offline build environments.
        let archive;
        if (item.npm) {
          if (process.env.MSB_DEMO_PACKAGES) {
            archive = readFileSync(join(process.env.MSB_DEMO_PACKAGES, item.id + ".tgz"));
          } else {
            const response = await fetch("https://registry.npmjs.org/" + item.npm.path);
            assert.ok(response.ok, item.npm.path);
            archive = new Uint8Array(await response.arrayBuffer());
          }
          if (item.id === "claude-code") {
            await assert.rejects(send({ op: "start", id: item.id, archive: archive.subarray(0, 20) }), /pinned release/);
          }
        }
        const params = {
          op: "start", id: item.id, kernel: unpack("kernel"), agentd: unpack("agentd"), disk,
          terminal: unpack("shell"), archive, identity: createHash("sha256").update(disk).digest("hex"),
        };
        const measure = profile(t, worker, item.interactive ? 25 : 10);
        const extras = [];
        const jobs = [send(params)];
        if (item.id === "parallel") {
          for (let index = 1; index < 3; index++) {
            const extra = new Worker(new URL(import.meta.url));
            extras.push(extra);
            t.after(() => extra.terminate());
            jobs.push(new Promise((resolve, reject) => {
              extra.on("error", reject);
              extra.on("message", message => {
                if (message.error) reject(new Error(message.error));
                if (message.result) resolve(message.result);
              });
              extra.postMessage({ ...params, index });
            }));
          }
        }
        const results = await Promise.all(jobs);
        // The real client terminates the other parallel guests as soon
        // as their jobs return. Only the workspace remains interactive.
        for (const extra of extras) await extra.terminate();
        const initial = await send({ op: "open", rows: 20, cols: 96, results: jobs.length > 1 ? results : undefined });
        if (item.preview) {
          assert.ok(initial.some(file => file.path === item.preview && file.size), item.preview);
        }
        async function until(condition, timeout = 15000) {
          const deadline = Date.now() + timeout;
          while (!condition() && !t.signal.aborted) {
            if (Date.now() > deadline) assert.fail(screen());
            await new Promise(resolve => setTimeout(resolve, 50));
          }
        }
        function screen() {
          const buffer = term.buffer.active;
          return Array.from({ length: term.rows }, (_, i) =>
            buffer.getLine(i + buffer.viewportY)?.translateToString(true)).join("\n");
        }
        await until(() => ready);
        if (item.interactive) {
          assert.equal(startup, undefined);
          if (item.interactive === "ipython") {
            await until(() => screen().includes("In [1]:"), 30000);
            await measure();
            input(item.input);
            await until(() => screen().includes(item.input));
            assert.doesNotMatch(screen(), /Out\[1\]/);
            input("\r");
            await until(() => /Out\[1\]:\s+16/.test(screen()));
            input("sum(samples)\r");
            await until(() => /Out\[2\]:\s+64/.test(screen()));
            input("\x04");
            await until(() => screen().includes("Do you really want to exit"));
            input("y\r");
            await until(() => screen().trim().endsWith("/workspace ❯"));
            assert.match(await result('python3 notebook.py "from cell import mean, samples; mean(samples)"'), /\n16\n/);
            return;
          }
          // No preselected account, provider or workspace trust. Exercise
          // the real first screen without submitting credentials or a prompt.
          assert.deepEqual(initial, []);
          const prompt = {
            codex: /Sign in with Device Code/,
            "claude-code": /Choose the text style|Auto \(match terminal\)/i,
            "gemini-cli": /Do you trust the files in this folder/,
            pi: /pi v\d/i,
            opencode: /Ask anything/,
          }[item.id];
          await until(() => prompt.test(screen()) || /\n\/workspace ❯\s*$/.test(screen()), 165000);
          assert.match(screen(), prompt);
          await measure();
          await send({ op: "select", window: "shell" });
          await until(() => title === "msb:shell" && screen().includes("/workspace ❯"));
          input('echo $ZSH_VERSION && whence p10k && pwd\r');
          await until(() => /5\.9\s+p10k\s+\/workspace/.test(screen()));
          if (item.id === "opencode") {
            input('p=$(cat /tmp/msb-opencode.pid); grep "^State:" /proc/$p/status; tr "\\0" "\\n" </proc/$p/environ | grep ^BUN_JSC_\r');
            await until(() => /State:\s+T/.test(screen()) && screen().includes("BUN_JSC_useConcurrentGC=false"));
            assert.doesNotMatch(screen(), /BUN_JSC_(?:useJIT|forceRAMSize)=/);
          }
          await send({ op: "select", window: "cli" });
          await until(() => title === "msb:cli" && prompt.test(screen()));
          if (item.id === "opencode") {
            input("sample");
            await until(() => screen().includes("sample"), 20000);
          }
          if (item.id === "codex") {
            input("\x1b[B");
            await until(() => /> 2\. Sign in with Device Code/.test(screen()));
            input("\x03");
            await until(() => screen().trim().endsWith("/workspace ❯"));
            assert.match(await result("codex --version"), /codex-cli \d+\./);
            await send({ op: "select", window: "cli" });
            await until(() => title === "msb:cli" && prompt.test(screen()), 30000);
          }
          return;
        }
        assert.doesNotMatch(startup, /[\r\n]/);
        input(startup);
        await until(() => screen().includes(startup));
        assert.equal(screen().trim(), "/workspace ❯ " + startup);
        await measure();
        // ACP opens a shell quickly but only starts the agent on Enter.
        const entered = performance.now();
        input("\r");
        const text = await result();
        if (process.env.MSB_PROFILE_DEMOS === "1") {
          t.diagnostic(`First command returned in ${((performance.now() - entered) / 1000).toFixed(2)}s.`);
        }
        switch (item.id) {
          case "acp":
            assert.match(text, /OpenCode .*ACP 1/);
            assert.match(text, /image/);
            break;
          case "goose": assert.match(text, /Applied goose.patch[\s\S]*Welcome, Ada/); break;
          case "hermes":
          case "openclaw":
            assert.ok(text.includes(item.stateDir + "/note.txt"), text);
            assert.equal((await read("note.txt")).toString().trim(), item.value);
            break;
          case "prometheus":
          case "alloy":
          case "otelcol":
            for (const field of ["available", "total"]) {
              const sample = field === "available" ? text : await result("python3 metrics.py " + item.id + " total");
              assert.match(sample, /POST .* →  200/);
              const bytes = sample.match(/microsandbox\.memory\.(\w+) +([\d,]+) bytes/);
              assert.equal(bytes[1], field);
              assert.ok(Number(bytes[2].replaceAll(",", "")) > 0);
              if (item.id === "prometheus") {
                assert.ok(sample.includes("microsandbox_memory_" + field + "_bytes"));
                assert.ok(sample.includes("Result   " + bytes[2] + " bytes"));
              } else if (item.id === "alloy") {
                assert.match(sample, /Alloy forwarded \d+ bytes/);
              } else {
                assert.ok(sample.includes("Name: microsandbox.memory." + field));
                assert.ok(sample.includes("Value: " + bytes[2].replaceAll(",", "")));
              }
            }
            break;
          case "preview": assert.match(text, /200 OK[\s\S]*<h1>Preview for pull request 42<\/h1>/); break;
          case "ssh":
            assert.match(text, /\/workspace[\s\S]*hello.txt/);
            assert.match(await result("ssh demo uname -sm"), /Linux aarch64/);
            break;
          case "migration":
            assert.match(text, /plan[\s\S]+free[\s\S]+restoring the snapshot[\s\S]+Ada/);
            assert.doesNotMatch(text.split("restoring the snapshot").pop(), /plan/);
            break;
          case "postgres":
            assert.match(text, /Ada/);
            assert.match(await result('psql -c "SELECT upper(name) FROM users;"'), /ADA/);
            break;
          case "redis": assert.match(text, /OK[\s\S]+Hello from Linux[\s\S]+[45]/); break;
          case "parallel": assert.match(text, /VM 1 .* → 60[\s\S]*VM 2 .* → 24[\s\S]*VM 3 .* → 300[\s\S]*Total: 384/); break;
          case "warm": assert.match(text, /From memory[\s\S]+7af2c7d225da/); break;
          case "checks":
            assert.match(text, /Ran 2 tests[\s\S]+OK/);
            assert.match(await result("echo 'def slug(text): return text.lower()' > slug.py && python3 test_slug.py"), /FAIL.*test_spaces/);
            break;
          case "ffmpeg": {
            assert.match(text, /filtered.mp4/);
            const video = await read("filtered.mp4");
            assert.equal(video.toString("ascii", 4, 8), "ftyp");
            assert.notDeepEqual(await read("original.mp4"), video);
            const interrupted = result("sleep 30");
            // Interrupt after the PTY echoes the command, while sleep owns it.
            await until(() => screen().includes("sleep 30") && output.includes("\x1b[?2004l"));
            input("\x03");
            assert.match(await interrupted, /\^C/);
            break;
          }
          case "scrapy":
            assert.equal((await read("books.jsonl")).toString().trim().split("\n").length, 4);
            assert.match(text, /Treasure Island[\s\S]+Frankenstein/);
            break;
          case "documents": {
            assert.match(text, /notes.pdf/);
            const pdf = await read("notes.pdf");
            assert.equal(pdf.toString("ascii", 0, 5), "%PDF-");
            assert.ok(pdf.length > 1000);
            break;
          }
          case "terraform": assert.match(text, /Plan: 1 to add, 0 to change, 0 to destroy/); break;
          default: assert.fail("Add a result check for " + item.id);
        }

        // Send arbitrary commands through the PTY and verify the file API
        // sees the same guest, including nested paths and binary data.
        assert.match(await result("tty"), /\/dev\/pts\//);
        await result("mkdir sub && printf 'ok' > 'sub/my file' && ln -s /etc/passwd link");
        const files = await send({ op: "list" });
        assert.ok(files.some(file => file.path === "sub/my file"), JSON.stringify(files));
        assert.ok(!files.some(file => file.path === "link"));
        assert.equal((await read("sub/my file")).toString(), "ok");
        await assert.rejects(read("../etc/passwd"), /No matching files/);
      });
    }
  }
}
