import test from "node:test";
import assert from "node:assert/strict";
import { plotStream } from "./plot.js";

const marker = "\x1emsb-plot:";
const series = { kind: "scatter", points: [[2, 4], [-1, 0]], color: null };
const figure = { title: "Plot", axes: false, series: [series] };
const record = marker + JSON.stringify(figure) + "\n";

function read(...chunks) {
  const plots = [];
  let text = "";
  const receive = plotStream(chunk => text += chunk, plot => plots.push(plot));
  for (const chunk of chunks) receive(chunk);
  receive("", true);
  return { plots, text };
}

test("text and plots survive any split in the worker stream", () => {
  const stream = "before" + record + "between\n" + record + "after";
  const expected = { plots: [figure, figure], text: "beforebetween\nafter" };
  for (let i = 0; i <= stream.length; i++) {
    assert.deepEqual(read(stream.slice(0, i), stream.slice(i)), expected);
  }
  assert.deepEqual(read(...stream), expected);
});

test("ordinary output streams immediately and unrelated control characters survive", () => {
  const writes = [];
  const receive = plotStream(text => writes.push(text), assert.fail);
  receive("hello");
  assert.deepEqual(writes, ["hello"]);
  receive("\x1eother\x1ems");
  receive("", true);
  assert.equal(writes.join(""), "hello\x1eother\x1ems");
});

test("interrupted and malformed plots never dump the figure into the console", () => {
  assert.deepEqual(read(record.slice(0, -6)), { plots: [], text: "Plot interrupted.\n" });
  const invalid = [
    "bad JSON", "null", JSON.stringify({ ...figure, axes: 1 }),
    ...[
      { kind: "script" }, { color: "url(bad)" }, { points: [] }, { points: [[0, null]] },
      { points: [[1e101, 1]] }, { points: Array(6001).fill([1, 2]) },
    ].map(change => JSON.stringify({ ...figure, series: [{ ...series, ...change }] })),
  ];
  for (const json of invalid) {
    assert.deepEqual(read(marker + json + "\n" + record), {
      plots: [figure], text: "Invalid plot data.\n",
    });
  }
});
