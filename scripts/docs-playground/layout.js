// Geometry is in logical pixels. Convert once at the X11 boundary, never on
// each drag tick. The shell leaves the menu bar and dock within reach.
export const bar = 32, title = 36, gap = 8;
export function workArea(width, height) {
  return { x: gap, y: bar + gap, w: width - gap * 2, h: height - bar - 100 };
}

export function tile(area, side) {
  const box = { ...area };
  if (side === "full") return box;
  box.w = Math.floor((area.w - gap) / 2);
  if (side.includes("right")) box.x += area.w - box.w;
  if (side.includes("top") || side.includes("bottom")) {
    box.h = Math.floor((area.h - gap) / 2);
    if (side.includes("bottom")) box.y += area.h - box.h;
  }
  return box;
}

export function snapTarget(x, y, area) {
  const edge = x < 24 ? "left" : x > area.x + area.w - 16 ? "right" : "";
  if (edge) {
    if (y < bar + 64) return "top-" + edge;
    if (y > area.y + area.h - 52) return "bottom-" + edge;
    return edge;
  }
  return y < bar + 12 ? "full" : "";
}

export function fit(box, area) {
  const w = Math.min(area.w, box.w), h = Math.min(area.h, box.h);
  const x = Math.max(area.x, Math.min(area.x + area.w - w, box.x));
  const y = Math.max(area.y, Math.min(area.y + area.h - h, box.y));
  return { x: Math.round(x), y: Math.round(y), w: Math.round(w), h: Math.round(h) };
}

export function resize(box, edge, dx, dy, area) {
  const { x, y, w, h } = box;
  const minW = Math.min(300, w), minH = Math.min(156, h);
  const l = edge.includes("w") ? Math.max(area.x, Math.min(x + w - minW, x + dx)) : x;
  const t = edge.includes("n") ? Math.max(area.y, Math.min(y + h - minH, y + dy)) : y;
  const r = edge.includes("e") ? Math.min(area.x + area.w, Math.max(x + minW, x + w + dx)) : x + w;
  const b = edge.includes("s") ? Math.min(area.y + area.h, Math.max(y + minH, y + h + dy)) : y + h;
  return { x: l, y: t, w: r - l, h: b - t };
}

// The 320 × 200 surface was designed for a 4:3 display. Work in
// multiples of four and three to avoid a one-pixel seam at the edges.
export function gameLayout(area) {
  const unit = Math.floor(Math.min(area.w / 4, (area.h - title) / 3));
  const w = unit * 4, h = unit * 3 + title;
  return fit({ x: area.x + (area.w - w) / 2, y: area.y + (area.h - h) / 2, w, h }, area);
}
