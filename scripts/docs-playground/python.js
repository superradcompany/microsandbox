import { createEditor } from "./editor.js";
import { plotStream, renderPlot } from "./plot.js";

const plots = {
  "sunflower.py": `from math import cos, radians, sin, sqrt
from viz import scatter, show

# Try 137 or 144, then press Run.
angle = 137.5
seeds = 900

x, y = [], []
for i in range(seeds):
    a = radians(i * angle)
    r = sqrt(i)
    x.append(r * cos(a))
    y.append(r * sin(a))

scatter(x, y)
show("Sunflower spiral", axes=False)
`,
  "ribbons.py": `from math import cos, sin, tau
from viz import plot, show

# Rotate each ellipse by one step.
loops = 24
for i in range(loops):
    a = tau * i / loops
    x, y = [], []
    for j in range(81):
        t = tau * j / 80
        u = 1.3 + cos(t)
        v = 0.6 * sin(t)
        x.append(u * cos(a) - v * sin(a))
        y.append(u * sin(a) + v * cos(a))
    plot(x, y)

show("Ribbons", axes=False)
`,
  "dice.py": `from collections import Counter
from random import randint
from viz import bar, show

# Try 10,000 rolls. What changes?
rolls = 100
counts = Counter()
for i in range(rolls):
    total = randint(1, 6) + randint(1, 6)
    counts[total] += 1

totals = range(2, 13)
bar(totals, [counts[n] for n in totals])
show("Sum of two dice")
winner = counts.most_common(1)[0][0]
print(f"{winner} came up most often.")
`,
  "walk.py": `from random import choice
from viz import plot, show

# Each step moves up or down by one.
steps = 180
colors = ["#8965ef", "#f57b48",
          "#18a8a4"]
for color in colors:
    path = [0]
    for i in range(steps):
        step = choice([-1, 1])
        path.append(path[-1] + step)
    plot(range(len(path)), path, color)

show("Three random walks")
`,
};

const scripts = {
  "waves.py": `from math import sin, cos

# Change the frequency and run again.
frequency = 0.28
shades = " ·░▒▓█"

for y in range(16):
    row = ""
    for x in range(42):
        wave = sin(x * frequency) + cos(y / 3 + x / 7)
        row += shades[round((wave + 2) * 1.25)]
    print(row)
`,
  "files.py": `from pathlib import Path

# Run twice to see the file grow.
log = Path("visits.txt")
with log.open("a") as file:
    print("Hello from Linux!", file=file)

print(log.read_text())
print("Saved in", log.resolve())
`,
  "system.py": `import os
import sys

system = os.uname()
print("Python", sys.version.split()[0])
print(system.sysname, system.release, system.machine)
print()

with open("/proc/meminfo") as info:
    for line in list(info)[:6]:
        print(line.strip())
`,
};

const examples = { ...plots, ...scripts };
const options = group => Object.keys(group).map(file => `<option>${file}</option>`).join("");

export function mountPython(container, session) {
  container.innerHTML = `
    <div class="pg-pane">
      <div class="pg-pane-head">
        <select aria-label="Python example">
          <optgroup label="Plots">${options(plots)}</optgroup>
          <optgroup label="Text">${options(scripts)}</optgroup>
        </select>
        <button type="button" title="Run (Ctrl or ⌘ + Enter)" aria-keyshortcuts="Control+Enter Meta+Enter">Run</button>
      </div>
      <div class="pg-editor"></div>
    </div>
    <div class="pg-pane">
      <div class="pg-pane-head">
        <b class="pg-plot-title">Output</b>
        <span role="status"></span>
        <button type="button" class="pg-save" hidden>Save SVG</button>
      </div>
      <div class="pg-plot" hidden></div>
      <pre tabindex="0" aria-label="Python output"></pre>
    </div>`;
  const select = container.querySelector("select");
  const action = container.querySelector("button");
  const state = container.querySelector('[role="status"]');
  const output = container.querySelector("pre");
  const title = container.querySelector(".pg-plot-title");
  const view = container.querySelector(".pg-plot");
  const save = container.querySelector(".pg-save");
  const files = new Map();
  let receiveOutput, currentPlot;
  let filename = select.value, running = false, since;
  const { editor, newFile } = createEditor(container.querySelector(".pg-editor"), examples[filename], run);

  // Leave the previous figure in place while Python starts so repeated
  // edits don't flash a blank pane. Clear it on text, an error or an empty run.
  function clearPreviousPlot() {
    if (currentPlot || view.hidden) return;
    title.textContent = "Output";
    view.hidden = true;
    view.replaceChildren();
    output.hidden = false;
  }

  function write(text) {
    clearPreviousPlot();
    output.hidden = false;
    output.append(text);
    output.scrollTop = output.scrollHeight;
  }

  function show(plot) {
    currentPlot = renderPlot(view, plot);
    view.hidden = save.hidden = false;
    output.hidden = !output.textContent;
    title.textContent = plot.title || "Plot";
  }

  save.onclick = () => {
    // Capture the theme at download time. Standalone SVGs have no docs CSS.
    const svg = currentPlot.cloneNode(true);
    svg.setAttribute("color", getComputedStyle(view).color);
    svg.style.background = getComputedStyle(container).getPropertyValue("--pg-bg");
    const xml = new XMLSerializer().serializeToString(svg);
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([xml], { type: "image/svg+xml" }));
    link.download = filename.replace(/\.py$/, ".svg");
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  };

  function run() {
    if (!running) {
      running = select.disabled = true;
      action.textContent = "Stop";
      action.title = "Stop the current script";
      state.textContent = "Running";
      currentPlot = null;
      save.hidden = true;
      output.textContent = "";
      output.hidden = !view.hidden;
      receiveOutput = plotStream(write, show);
      since = performance.now();
      session.postMessage({ type: "run", filename, source: editor.state.doc.toString() });
    }
    // Consume the shortcut even while busy, before CodeMirror inserts a blank line.
    return true;
  }
  select.onchange = () => {
    // Each example keeps its own edits, selection and undo history.
    files.set(filename, editor.state);
    filename = select.value;
    editor.setState(files.get(filename) ?? newFile(examples[filename]));
    run();
  };
  action.onclick = () => {
    if (!running) return run();
    action.disabled = true;
    state.textContent = "Stopping";
    session.postMessage({ type: "stop" });
  };
  run();
  return {
    editor,
    receive(data) {
      if (data.type === "text") {
        receiveOutput(data.text);
      } else if (data.type === "finished") {
        receiveOutput("", true);
        clearPreviousPlot();
        running = select.disabled = action.disabled = false;
        state.textContent = data.result + " · " + Math.round(performance.now() - since) + " ms";
        action.textContent = "Run";
        action.title = "Run (Ctrl or ⌘ + Enter)";
      }
    },
  };
}
