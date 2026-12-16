// The URL captures the reader's environment. Language is a separate choice.
// A managed cloud and an arbitrary remote endpoint can both use --remote.
const places = {
  vm: {
    label: "Local VM",
    title: "On your machine",
    link: "Local quickstart",
    icon: "monitor",
    intro: "Run a Linux VM on a laptop or server with hardware virtualization. No cloud account needed.",
    target: "a local VM",
    tech: "libkrun",
    flag: "--local",
    path: ["Your terminal", "libkrun", "Linux VM"],
    why: "Your machine runs the VM. This guide assumes you’re using libkrun, the hardware virtualization runtime.",
    need: "Check for KVM on Linux, Apple silicon on macOS, or Windows Hypervisor Platform on Windows.",
    issue: "Can’t open /dev/kvm?",
    fix: 'Run <code>msb doctor</code> to check permissions. If your host doesn’t provide KVM, try <a href="#run/wasm">Unkernel on this machine</a>.',
  },
  cloud: {
    label: "Cloud",
    title: "In the cloud",
    link: "Cloud quickstart",
    icon: "cloud",
    intro: "Run commands on Microsandbox Cloud with an API key. You don’t need a local VM.",
    target: "the cloud",
    tech: "Managed",
    flag: "--remote",
    path: ["Your computer", "Cloud API", "Linux VM"],
    why: "Your computer sends the request. Microsandbox Cloud starts the VM and sends the output back.",
    need: '<a href="https://dashboard.microsandbox.dev/api-keys" target="_blank" rel="noopener">Create an API key</a> and set <code>MSB_API_KEY</code> in your shell. You can skip local VM setup.',
    issue: "Did this run locally?",
    fix: "An API key alone won’t switch a local command to Cloud. Use <code>--remote</code> for the CLI or <code>Sandbox.remote()</code> in TypeScript. If you set <code>MSB_API_URL</code>, it selects a custom endpoint. Leave it unset for Microsandbox Cloud.",
  },
  web: {
    label: "Browser",
    title: "In a browser",
    link: "Browser quickstart",
    icon: "window",
    preview: true,
    intro: "Embed a Linux VM in your web app. Unkernel runs the kernel as WebAssembly in a browser tab.",
    target: "a browser tab",
    tech: "Unkernel",
    path: ["Your page", "Web Worker", "Linux in Wasm"],
    why: "The browser fetches the Alpine image. A Web Worker runs the Linux kernel as WebAssembly on the visitor’s device.",
    need: "This example needs a local build of <code>@microsandbox/unkernel</code> with its <code>agentd</code> asset. This preview uses a private workspace package.",
    issue: "Why won’t the VM start?",
    fix: "Check that your app serves <code>agentd-aarch64</code> and can fetch the Alpine image. For multiple CPUs, check <code>crossOriginIsolated</code> and <code>SharedArrayBuffer</code> in the browser console.",
  },
  wasm: {
    label: "Local Wasm",
    title: "Local WebAssembly",
    link: "Unkernel CLI",
    icon: "chip",
    preview: true,
    intro: "Use Unkernel from the CLI on a machine without hardware virtualization.",
    target: "a local Wasm VM",
    tech: "Unkernel",
    flag: "--unkernel",
    path: ["Your terminal", "Local worker", "Linux in Wasm"],
    why: "A worker on your machine runs Linux as WebAssembly. You can use the CLI even if the host doesn’t offer KVM.",
    need: "Use a build of <code>msb</code> from the Unkernel branch with the local worker installed. Run <code>msb self runtime list</code> to check for <code>unkernel</code>.",
    issue: "Unknown option --unkernel?",
    fix: "Check that the CLI and Unkernel worker come from the same preview build. With Node.js 24 or later, run <code>just install-unkernel</code> in the source checkout to install the worker.",
  },
};
const topics = {
  run: { title: "Run a command", icon: "terminal", find: "shell quickstart install setup uname start" },
  file: { title: "Read a file", icon: "file", find: "files filesystem Alpine cat fs text" },
  save: {
    title: "Save a snapshot",
    icon: "layers",
    find: "restore disk checkpoint suspend memory resume state",
  },
};
const docRoot = "https://docs.microsandbox.dev";
const refs = [
  ["terminal", "CLI commands", "/cli/overview"],
  ["code", "SDKs", "/sdk/overview"],
  ["globe", "Cloud REST API", "/api-reference/overview"],
  ["lock", "Security", "/security/overview"],
  ["book", "Migration guides", "/migrations/overview"],
];
const setup = {
  vm: {
    label: "Check your installation",
    body: "Run <code>msb doctor</code>. Check that libkrun is ready. If you use the preview with multiple runtimes, <code>--libkrun</code> selects the hardware VM explicitly.",
  },
  cloud: {
    label: "Set your key in Bash",
    body: "Enter the key at the prompt. This keeps it out of your shell history. The variable lasts for this shell session.",
    code: 'read -rsp "API key: " MSB_API_KEY && echo\nexport MSB_API_KEY',
  },
  web: {
    label: "Configure a Vite app",
    body: "With the workspace package linked, add the plugin to <code>vite.config.ts</code>. It sets the headers for shared memory in development. Serve the same headers in production.",
    code: `import { defineConfig } from "vite";
import { unkernelVitePlugin } from "@microsandbox/unkernel/vite";

export default defineConfig({
  plugins: [unkernelVitePlugin()],
});`,
  },
  wasm: {
    label: "Check the local worker",
    body: "From the source checkout with Node.js 24 or later, run <code>just install-unkernel</code>. Use the CLI built from the same branch.",
  },
};

// Start a fresh, temporary sandbox on every run. The browser SDK has its own lifecycle.
function example(task, key, language) {
  const p = places[key];
  const browser = key === "web",
    cloud = key === "cloud";
  if (task === "save") return snapshots(key);
  const file = task === "file",
    ts = browser || language === "ts";
  const cmd = file ? "cat /etc/alpine-release" : "uname -s";
  const result = file
    ? "The file contains the Alpine version number. The exact version depends on the image."
    : "<code>uname -s</code> reports the kernel inside the sandbox.";
  const builder = browser ? "Sandbox" : cloud ? "Sandbox.remote()" : "Sandbox.local()";
  const lines = [
    `import { Sandbox } from "${browser ? "@microsandbox/unkernel" : "microsandbox"}";`,
    "",
    `const sb = await ${builder}.builder("demo")`,
    '  .image("alpine")',
    ...(key === "wasm" ? ['  .runtime("unkernel")'] : []),
    ...(browser ? [] : ["  .ephemeral(true)"]),
    "  .create();",
    "",
    "try {",
    ...(file
      ? [
          '  const text = await sb.fs().readToString("/etc/alpine-release");',
          "  console.log(text.trim());",
        ]
      : ['  const result = await sb.exec("uname", ["-s"]);', "  console.log(result.stdout().trim());"]),
    "} finally {",
    "  await sb.stop();",
    "}",
  ];
  return {
    title: file ? `Read a file in ${p.target}` : `Run a command in ${p.target}`,
    lead: file
      ? "Read <code>/etc/alpine-release</code> to find out which version of Alpine Linux the sandbox is running."
      : browser
        ? "Start Alpine Linux in a Web Worker and print the kernel name in the browser console."
        : cloud
          ? "Start a temporary Alpine Linux sandbox on Microsandbox Cloud. Run <code>uname -s</code> and read the result in your terminal."
          : key === "wasm"
            ? "Run Alpine Linux on a host without hardware virtualization. Unkernel runs the kernel as WebAssembly in a local process."
            : "Start a temporary Alpine Linux VM on your computer. Run <code>uname -s</code> to see which kernel the VM uses.",
    need:
      p.need +
      (browser
        ? ""
        : ts
          ? key === "wasm"
            ? " Use the matching TypeScript SDK build."
            : " Install the Node.js SDK with <code>npm install microsandbox</code>."
          : ""),
    setup: setup[key],
    code: ts ? lines.join("\n") : `msb run ${p.flag} alpine -- ${cmd}`,
    label: ts ? (browser ? "main.ts" : "demo.ts") : "Terminal",
    heading: file
      ? "Read the release file"
      : browser
        ? "Run the code on the page"
        : ts
          ? "Run the script with Node.js"
          : "Run the command",
    output: file ? "" : "Linux",
    result,
    after: browser
      ? "The <code>finally</code> block shuts down the VM even if the command fails."
      : ts
        ? "The script stops the sandbox in <code>finally</code>. The ephemeral setting removes it when it stops."
        : "Because you left out <code>--name</code>, the CLI removes the sandbox as soon as the command finishes.",
    issue: p.issue,
    fix: p.fix,
    ...(ts && !browser ? { path: ["Your Node.js app", ...p.path.slice(1)] } : {}),
  };
}

function snapshots(key) {
  if (key === "cloud")
    return {
      title: "Save a cloud snapshot",
      why: "Cloud reads the stopped sandbox’s disk and saves a copy in managed storage. The sandbox stays stopped.",
      path: ["Stopped VM", "Disk snapshot", "Cloud storage"],
      lead: "A cloud snapshot saves files on disk. To capture one, stop a persistent sandbox first. Running processes won’t resume when you restore it.",
      need: "The quickstart sandbox disappears when the command finishes. To keep files, create a named sandbox on a plan that supports persistent sandboxes. Stop it before you continue.",
      setup: {
        label: "Find a sandbox you can save",
        body: "Set <code>MSB_API_KEY</code> and list eligible sandboxes. Replace <code>SANDBOX_ID</code> in the next request with the ID from this list.",
        code: 'curl https://api.microsandbox.dev/v1/sandboxes/snapshot-candidates \\\n  -H "Authorization: Bearer $MSB_API_KEY"',
      },
      label: "Cloud REST API",
      heading: "Request a disk snapshot",
      code: 'curl https://api.microsandbox.dev/v1/snapshots \\\n  -H "Authorization: Bearer $MSB_API_KEY" \\\n  -H "Content-Type: application/json" \\\n  -d \'{"kind":"disk","sandbox_id":"SANDBOX_ID","name":"ready"}\'',
      result:
        "<code>202 Accepted</code> means the request is queued. Wait for the operation to finish before restoring the snapshot.",
      after: "Use the operation ID with <code>GET /v1/snapshot-operations/{operation_id}</code>.",
      issue: "Need to save a running process?",
      fix: 'Cloud saves disk state only. For a full checkpoint with memory, run the workload in a <a href="#save/vm">local VM</a> or <a href="#save/wasm">local Wasm VM</a>.',
    };
  if (key === "web")
    return {
      title: "Suspend a browser sandbox",
      why: "The browser saves the VM’s memory in storage that belongs to your site. Clearing site data can remove it.",
      path: ["Running VM", "Memory snapshot", "Browser storage"],
      lead: "Save the VM’s memory in the browser and release its RAM. Your app can resume it later with the same image and storage.",
      need: "Use the preview browser SDK and a browser with the Origin Private File System (OPFS). Keep any writable disks and shared files available separately.",
      heading: "Save and resume the VM",
      label: "main.ts",
      code: `import { Sandbox, OpfsSnapshotStore } from "@microsandbox/unkernel";

const store = await OpfsSnapshotStore.open();
const build = () => Sandbox.builder("demo").image("alpine");
const sb = await build().create();
try {
  await sb.suspend(store, "session");
} finally {
  await sb.stop();
}

const next = await build().resume(store, "session");
try {
  console.log((await next.exec("uname", ["-s"])).stdout());
} finally {
  await next.stop();
}`,
      result:
        "The resumed VM prints <code>Linux</code>. The saved memory stays in storage for this origin.",
      after:
        'When you no longer need the saved session, call <code>await store.remove("session")</code>.',
      issue: "Can I use a CLI snapshot here?",
      fix: 'The browser SDK uses a snapshot store for encoded VM memory. Use the <a href="#save/wasm">local Unkernel CLI</a> to work with CLI disk checkpoints.',
    };
  return {
    title: "Save a local snapshot",
    why: "The saved disk stays on your computer. A new VM can start from it without changing the original.",
    path: ["Original disk", "Checkpoint", "New VM"],
    lead: "Keep a copy of the files in a sandbox so you can start another one with the same setup. A disk snapshot leaves out running processes.",
    need: `Use a stopped, persistent ${key === "vm" ? "local VM" : "Unkernel sandbox from the preview"} named <code>worker</code>. The unnamed sandbox from the quickstart has already been removed.`,
    setup: {
      label: "Create a named sandbox first",
      body: "Use a fresh name for the sandbox and for the snapshot group. This command writes a file and stops the sandbox. Its disk stays available because it has a name.",
      code: `msb run ${places[key].flag} --name worker alpine -- sh -c 'echo ready > /root/status'`,
    },
    label: "Terminal",
    heading: "Save the disk and start a copy",
    code: "msb --local snap create history --sandbox worker --name ready\nmsb --local run --from-snapshot history --checkpoint ready \\\n  -- cat /root/status",
    output: "ready",
    result:
      "The copy reads the file from the saved disk. Changes in the copy leave the checkpoint intact.",
    after:
      "The CLI removes the temporary copy when the command finishes. The original sandbox and its checkpoint remain.",
    issue: "Need to keep a process running?",
    fix: "Capture the running sandbox with <code>--full</code>. Restore it with the same runtime that captured it.",
  };
}

// One row per operation. A link always goes to instructions for that environment.
// The browser column describes the JS API separately from the local Wasm worker.
const comparison = [
  [
    "What do I need?",
    "run",
    ["Hardware virtualization", "An API key", "Unkernel worker", "Browser SDK"],
    "On Linux, a hardware VM needs KVM. If your host doesn’t offer it, the local Wasm worker can run the command on that same machine.",
  ],
  [
    "Where does Linux run?",
    "run",
    ["On your host", "On a cloud host", "On your host", "In the tab"],
    "Both Wasm options use Unkernel. The local worker accepts CLI commands. The browser SDK runs inside a web app.",
  ],
  [
    "Run a command",
    "run",
    ["CLI or SDK", "CLI or SDK", "CLI or SDK", "JavaScript SDK"],
    "The CLI sends commands to a local or remote sandbox. In a web app, call the browser SDK directly.",
  ],
  [
    "Read a file",
    "file",
    ["CLI or SDK", "CLI or SDK", "CLI or SDK", "JavaScript SDK"],
    "Read a file inside the guest without starting an SSH server. The browser also exposes fs().readToString().",
  ],
  [
    "Save the disk",
    "save",
    ["Disk checkpoint", "Stopped, persistent VM", "Disk checkpoint", "Separate storage"],
    "Cloud needs a stopped persistent sandbox. Browser suspend saves VM memory. Keep the backing storage for any writable disks separately.",
  ],
  [
    "Keep process memory",
    "save",
    ["Full checkpoint", "Unavailable", "Full checkpoint", "Suspend and resume"],
    "Full checkpoints are tied to the local runtime that captured them. In the browser, suspend the VM into a snapshot store and resume it from the same app.",
  ],
];
