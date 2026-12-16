import test from "node:test";
import assert from "node:assert/strict";
import { fit, gameLayout, gap, resize, snapTarget, tile, title, workArea } from "./layout.js";

test("halves and quarters leave the menu bar and Dock clear at odd and even sizes", () => {
  for (const [w, h] of [[710, 520], [1361, 811], [1920, 1500]]) {
    const area = workArea(w, h);
    const left = tile(area, "left"), right = tile(area, "right");
    const top = tile(area, "top-left"), bottom = tile(area, "bottom-left");
    assert.deepEqual(tile(area, "full"), area);
    assert.equal(left.w, right.w);
    assert.equal(right.x + right.w, w - gap);
    assert.equal(bottom.y + bottom.h, area.y + area.h);
    assert.equal(top.w, left.w);
    assert.ok([gap, gap + 1].includes(right.x - left.x - left.w));
    assert.ok([gap, gap + 1].includes(bottom.y - top.y - top.h));
  }
});

test("dragging into each target selects its layout and moving away cancels it", () => {
  const area = workArea(1200, 800);
  for (const [x, y, side] of [
    [0, 30, "top-left"], [1199, 0, "top-right"], [0, 390, "left"], [1198, 400, "right"],
    [15, 770, "bottom-left"], [1198, 743, "bottom-right"], [710, 11, "full"], [1145, 450, ""],
  ]) assert.equal(snapTarget(x, y, area), side);
});

test("resizing clamps the moving edge and keeps the opposite corner fixed", () => {
  const area = workArea(1000, 800);
  const free = { x: 140, y: 170, w: 650, h: 400 };
  const small = resize(free, "nw", 900, 800, area);
  assert.equal(small.x + small.w, free.x + free.w);
  assert.equal(small.y + small.h, free.y + free.h);
  assert.ok(small.w >= 300 && small.h >= 156);
  const large = resize(free, "se", 800, 950, area);
  assert.deepEqual(large, fit(large, area));
  assert.deepEqual(fit(free, workArea(710, 520)), { x: 52, y: 40, w: 650, h: 388 });
  assert.deepEqual(fit(free, area), free);
});

test("Freedoom opens at 4:3 without covering the dock or menu bar", () => {
  for (const [w, h] of [[448, 680], [710, 520], [1240, 532], [1920, 1080], [2560, 1600]]) {
    const area = workArea(w, h);
    const box = gameLayout(area);
    assert.deepEqual(fit(box, area), box);
    assert.equal(box.w * 3, (box.h - title) * 4);
    assert.ok(area.w - box.w < 4 || area.h - box.h < 3);
    assert.ok(Math.abs(2 * (box.x - area.x) + box.w - area.w) <= 1);
    assert.ok(Math.abs(2 * (box.y - area.y) + box.h - area.h) <= 1);
  }
});
