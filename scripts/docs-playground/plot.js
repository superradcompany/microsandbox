const marker = "\x1emsb-plot:";

// stdout can split anywhere, even inside a record prefix. Stream normal text
// immediately and hold only the current figure until its newline arrives.
export function plotStream(write, show) {
  let pending = "";
  return (text, end = false) => {
    let data = pending + text;
    pending = "";
    while (data) {
      const start = data.indexOf(marker);
      if (start < 0) {
        const tail = data.lastIndexOf(marker[0]);
        if (!end && tail >= 0 && marker.startsWith(data.slice(tail))) {
          pending = data.slice(tail);
          data = data.slice(0, tail);
        }
        if (data) write(data);
        return;
      }
      if (start) write(data.slice(0, start));
      data = data.slice(start);
      const newline = data.indexOf("\n");
      if (newline < 0) {
        if (end) write("Plot interrupted.\n");
        else pending = data;
        return;
      }
      const line = data.slice(0, newline);
      data = data.slice(newline + 1);
      const plot = parsePlot(line.slice(marker.length));
      if (plot) show(plot);
      else write("Invalid plot data.\n");
    }
  };
}

// User scripts can print arbitrary data. Accept only bounded numeric series,
// plain text titles and hex colors, never guest-provided HTML, paths or URLs.
function parsePlot(json) {
  let plot;
  try { plot = JSON.parse(json); } catch { return; }
  if (typeof plot?.title !== "string" || typeof plot.axes !== "boolean" ||
      !Array.isArray(plot.series) || !plot.series.length || plot.series.length > 128) return;
  let count = 0;
  for (const s of plot.series) {
    if (!["line", "scatter", "bar"].includes(s?.kind) ||
        !(s.color === null || (typeof s.color === "string" && /^#[a-f0-9]{6}$/i.test(s.color))) ||
        !Array.isArray(s.points) || !s.points.length || (count += s.points.length) > 6000) return;
    for (const point of s.points) {
      if (!Array.isArray(point) || point.length !== 2 ||
          !point.every(n => Number.isFinite(n) && Math.abs(n) <= 1e100)) return;
    }
  }
  return plot;
}

function svgNode(parent, name, attrs, text) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", name);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  if (text !== undefined) node.textContent = text;
  parent.append(node);
  return node;
}

function bounds(values, pad = 0) {
  const min = Math.min(...values), max = Math.max(...values);
  const margin = min === max ? Math.max(1, Math.abs(min) * .05) : pad;
  return [min - margin, max + margin];
}

function ticks(min, max, count) {
  const raw = (max - min) / count;
  if (raw < 1e-300) return [min, max];
  const power = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 5, 10].find(n => n * power >= raw) * power;
  const first = Math.ceil(min / step);
  return Array.from({ length: count + 1 }, (_, i) => Number(((first + i) * step).toPrecision(6)))
    .filter(n => n <= max);
}

export function renderPlot(parent, { title, series, axes }) {
  const points = series.flatMap(s => s.points);
  const xs = points.map(p => p[0]), ys = points.map(p => p[1]);
  // Fit each bar between its neighbors even for non-integer x coordinates.
  const bars = series.some(s => s.kind === "bar");
  const positions = bars ? [...new Set(xs)].sort((a, b) => a - b) : [];
  const gaps = positions.slice(1).map((n, i) => n - positions[i]);
  const spacing = gaps.length ? Math.min(...gaps) : 1;
  const [left, right] = bounds(xs, bars ? spacing / 2 : 0);
  const [bottom, top] = bounds(bars ? [...ys, 0] : ys);
  const label = title || "Plot";
  const width = 510, height = 380;
  const x0 = axes ? 59 : 0, y0 = axes ? 16 : 0;
  const w = width - x0 - (axes ? 22 : 0), h = height - y0 - (axes ? 36 : 0);
  const dx = right - left, dy = top - bottom;
  const span = Math.max(dx, dy);
  const x = n => axes ? x0 + (n - left) / dx * w : (n - left) / span * 430;
  const y = n => axes ? y0 + (top - n) / dy * h : (top - n) / span * 430;
  const box = axes ? "0 0 510 380" : `-14 -14 ${dx / span * 430 + 28} ${dy / span * 430 + 28}`;

  parent.replaceChildren();
  const svg = svgNode(parent, "svg", {
    viewBox: box, role: "img", "aria-label": label, "font-family": "monospace", "font-size": 14,
  });
  svgNode(svg, "title", {}, label);
  if (axes) {
    const axesGroup = svgNode(svg, "g", { fill: "currentColor" });
    for (const tick of ticks(bottom, top, 6)) {
      const py = y(tick);
      svgNode(axesGroup, "line", { x1: x0, y1: py, x2: width - 22, y2: py, stroke: "currentColor", opacity: tick ? .2 : .5 });
      svgNode(axesGroup, "text", { x: x0 - 10, y: py + 5, "text-anchor": "end" }, tick);
    }
    const labels = bars && positions.length <= 14 ? positions : ticks(left, right, 7);
    for (const tick of labels) {
      svgNode(axesGroup, "text", { x: x(tick), y: height - 10, "text-anchor": "middle" }, tick);
    }
  }

  const barWidth = bars ? .74 * spacing / (axes ? dx : span) * (axes ? w : 430) : 0;
  const tint = fraction => `hsl(${256 + 140 * fraction} 85% 61%)`;
  for (const [i, s] of series.entries()) {
    const color = s.color ?? tint(i / Math.max(1, series.length - 1));
    if (s.kind === "line") {
      const coords = s.points.map(([a, b]) => x(a).toFixed(3) + "," + y(b).toFixed(3));
      svgNode(svg, "polyline", { points: coords.join(" "), fill: "none", stroke: color,
        "stroke-width": series.length > 8 ? 1.5 : 2.5, "stroke-linejoin": "round", "stroke-linecap": "round" });
      continue;
    }
    const radius = Math.min(7, 128 / Math.sqrt(s.points.length));
    for (const [j, [a, b]] of s.points.entries()) {
      const mark = s.kind === "bar"
        ? svgNode(svg, "rect", { x: x(a) - barWidth / 2, y: Math.min(y(b), y(0)),
            width: barWidth, height: Math.abs(y(b) - y(0)), fill: color, rx: 2 })
        : svgNode(svg, "circle", { cx: x(a), cy: y(b), r: radius, fill: s.color ?? tint(j / s.points.length) });
      svgNode(mark, "title", {}, Number(a.toPrecision(5)) + ", " + Number(b.toPrecision(5)));
    }
  }
  return svg;
}
