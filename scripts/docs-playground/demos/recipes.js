// The reader opts into a direct npm download. Pin the exact Linux builds,
// including the integrity digests published for their tarballs.
const claude = {
  path: "@anthropic-ai/claude-code-linux-arm64-musl/-/claude-code-linux-arm64-musl-2.1.235.tgz",
  bytes: 96563488, file: "package/claude",
  sha512: "3lnumVzEgq6c1RvUOyHoM5+bwTIOLTLfW2NPcP7M2TYzth4XsElkuyyqV3moiHI+a4y0oH+uDX/rPqGNpEot2w==",
};
const opencode = {
  path: "opencode-linux-arm64-musl/-/opencode-linux-arm64-musl-1.18.4.tgz",
  bytes: 60818456, file: "package/bin/opencode",
  sha512: "kno1QJz+JoY1YqGlrxcwGKqOh2/OFKdQ4UGUCN5K2evQRIhd9EfB4JvZkjzLxTzglda8lpP+PJltjCA4DHJAJw==",
};
const gemini = {
  path: "@google/gemini-cli/-/gemini-cli-0.52.0.tgz",
  bytes: 20674763,
  sha512: "/6FvfvlcsOJtn3NAgTp5/ca9xS6nmat4otQ+NEVoT6lovmI2N5jHxtBqGtjLUo+cvBfGgtR2WmkCPxxpHjr61Q==",
};

// One entry per browser exercise. Native and Wasm articles keep their own
// routes and commands. Only exercises with a built image reach the UI.
export const recipes = [
  {
    id: "prometheus", topic: "metrics-backends/prometheus", image: "prometheus", tool: "Prometheus", memory: 448,
    title: "Query guest memory",
    detail: "Python reads /proc/meminfo in this VM and sends one sample to Prometheus over OTLP. Compare the original byte count with the PromQL result.",
  },
  {
    id: "otelcol", topic: "metrics-backends/otel-collector", image: "otelcol", tool: "OTel", memory: 384,
    title: "Inspect a metric",
    detail: "Python sends a memory reading from this VM to the OpenTelemetry Collector. Its debug exporter prints the metric name, unit and value.",
  },
  {
    id: "alloy", topic: "metrics-backends/grafana-alloy", image: "alloy", tool: "Alloy", memory: 640,
    title: "Forward a metric with Alloy",
    detail: "Python sends a memory reading from this VM to Grafana Alloy. A local receiver checks the metric that Alloy forwards. No Grafana Cloud account is needed.",
  },
  {
    id: "codex", topic: "agents/codex", image: "codex-cli", tool: "Codex", memory: 512,
    interactive: "agent", command: "codex", title: "Open Codex",
    detail: "Explore the Codex sign-in menu. This VM has no internet access, so sign-in can’t finish here.",
  },
  {
    id: "claude-code", topic: "agents/claude-code", image: "agent", tool: "Claude Code", memory: 768, npm: claude,
    interactive: "agent", command: "claude --bare", title: "Open Claude Code",
    detail: "Choose a terminal theme in Claude Code. The browser VM runs claude --bare because it has no internet access.",
  },
  // OpenCode and JetBrains ACP both take over 25 seconds to produce a
  // prompt or reply. Keep their guides and local tests available.
  {
    paused: true,
    id: "opencode", topic: "agents/opencode", image: "agent", tool: "OpenCode", memory: 1024, npm: opencode,
    interactive: "agent", command: "opencode", title: "Launch OpenCode",
    detail: "OpenCode can take a minute or two to start and uses a full CPU core on some machines. Switch to Zsh to pause it. This VM is offline.",
  },
  {
    paused: true,
    id: "acp", topic: "development/jetbrains-acp", image: "agent", tool: "OpenCode", memory: 768, npm: opencode,
    title: "Connect to OpenCode over ACP",
    detail: "A small client sends the ACP initialize request an IDE would send to OpenCode. Inspect the reply from the agent. The first connection can take a minute.",
  },
  {
    id: "jupyter", topic: "development/jupyterlab", image: "jupyter", tool: "IPython", memory: 384,
    interactive: "ipython", input: "mean(samples)", title: "Explore a dataset in IPython",
    detail: "Open IPython with the data from cell.py. Press Enter to calculate the mean, then try a different expression.",
    value: 'from statistics import mean\nsamples = [12, 17, 16, 19]',
  },
  {
    id: "gemini-cli", topic: "agents/gemini-cli", image: "node", tool: "Gemini CLI", memory: 768, npm: gemini,
    interactive: "agent", command: "gemini", title: "Open Gemini CLI",
    detail: "Gemini CLI asks whether you trust the workspace. Sign-in is unavailable in this offline VM.",
  },
  {
    id: "goose", topic: "agents/goose", image: "agent", tool: "Git",
    title: "Apply an exported patch", action: "Try Git",
    detail: "Try the patch workflow from this guide. A script creates goose.patch in Linux, checks it against a clean copy, then applies and tests the change.",
    value: "Welcome",
  },
  {
    id: "pi", topic: "agents/pi", image: "pi", tool: "Pi", memory: 512,
    interactive: "agent", command: "pi", title: "Open Pi",
    detail: "Start Pi in a Linux terminal. This VM is offline.",
  },
  {
    id: "openclaw", stateDir: "/root/.openclaw", topic: "agents/openclaw", image: "agent", tool: "Linux",
    title: "Keep a workspace across VM replacements", action: "Test storage",
    detail: "Save a note under /root/.openclaw, then start a fresh VM. The two VMs share an in-memory directory in this tab. This tests storage without running the gateway.",
    value: "Send the weekly summary on Fridays.",
  },
  {
    id: "hermes", stateDir: "/opt/data", topic: "agents/hermes-agent", image: "agent", tool: "Linux",
    title: "Restore a file in a new VM", action: "Test storage",
    detail: "Save a sample memory under /opt/data and restore it in a new Linux VM. This tests the data directory with an in-memory mount. It runs without the Hermes gateway.",
    value: "Use metric units in reports.",
  },
  {
    id: "ssh", topic: "development/vscode", image: "ssh", tool: "OpenSSH",
    title: "Connect to a workspace over SSH",
    detail: "Test the connection that a remote editor needs. An SSH client and server run on loopback inside the same Linux VM. The keys last for this session.",
  },
  {
    id: "preview", preview: "index.html", topic: "ci-cd/preview-deploys", image: "python", tool: "Python",
    title: "Serve a preview on loopback",
    detail: "Preview index.html. Switch to Terminal and press Enter to serve the page and inspect the HTTP response.",
    value: "Preview for pull request 42",
  },
  {
    id: "migration", topic: "data/migration-rehearsal", image: "postgres", tool: "PostgreSQL",
    title: "Undo a migration",
    detail: "Add a plan column to the users table, then restore the VM from a memory snapshot.",
  },
  {
    id: "ffmpeg", preview: "original.mp4", topic: "file-processing/ffmpeg", image: "ffmpeg", tool: "FFmpeg",
    title: "Filter a video",
    detail: "Preview a test clip. Switch to Terminal and press Enter to convert it to grayscale.",
  },
  {
    id: "parallel", memory: 96, topic: "automation/parallel-batch-jobs", image: "python", tool: "Python",
    title: "Run parallel jobs",
    detail: "Three VMs each add a row of numbers. Press Enter to combine their results.",
    value: ["10, 20, 30", "7, 8, 9", "100, 200"].join("\n"),
  },
  {
    id: "redis", topic: "data/redis", image: "redis", tool: "Redis",
    title: "Expire a Redis key",
    detail: "Set a key with a five-second lifetime. Redis removes it when the time runs out.",
    value: "Hello from Linux",
  },
  {
    id: "postgres", topic: "data/postgresql", image: "postgres", tool: "PostgreSQL",
    title: "Query PostgreSQL",
    detail: "Edit the query or insert a row. The sample database lasts until you close this demo.",
    value: "SELECT * FROM users ORDER BY id;",
  },
  {
    id: "warm", topic: "sandboxing/warm-workers", image: "python", tool: "Python",
    title: "Resume a worker",
    detail: "Resume a fresh copy of a prepared Python VM. Compare the time to the first result with a cold start.",
    value: "microsandbox",
  },
  {
    id: "scrapy", topic: "web-automation/scrapy", image: "scrapy", tool: "Scrapy",
    title: "Crawl a bookshop",
    detail: "Run Scrapy on two linked sample pages stored inside Linux. Choose which fields to extract.",
  },
  {
    id: "checks", topic: "ci-cd/pr-checks", image: "python", tool: "Python",
    title: "Test a patch",
    detail: "Run two tests in a clean Python VM. Remove the call to replace() to see the second test fail.",
    value: 'def slug(text):\n    return text.lower().replace(" ", "-")',
  },
  {
    id: "terraform", topic: "plugins/terraform", image: "terraform", tool: "Terraform",
    title: "Plan offline",
    detail: "Change the prefix of a random_pet resource. Terraform uses a copy of the provider inside the VM.",
    value: "microsandbox",
  },
  {
    id: "documents", preview: "notes.png", memory: 384, topic: "file-processing/libreoffice-pdf", image: "writer", tool: "LibreOffice",
    title: "Create a PDF",
    detail: "Preview the first page rendered by LibreOffice Writer. Switch to Terminal and press Enter to create notes.pdf.",
    value: "Field notes\n\n15 May  ·  North garden\n\n07:00   Set up the weather station.\n08:30   Light rain. Soil still dry below 2 cm.\n10:15   First seedlings in the east bed.\n\nNext visit\n\nCheck the rain gauge and count the seedlings.",
  },
];

export function available(images) {
  return recipes.filter(item => !item.paused && Object.hasOwn(images, item.image));
}
