const words = {
  py: "as assert async await break class continue def elif else except False finally for from if import in is lambda None not or and pass raise return True try while with yield",
  sql: "add alter as asc by column create default delete desc drop from group having insert int into join limit on order primary select set table text update values where",
  sh: "case cd do done echo else esac exit export fi for function if in local set test then until while",
  tf: "data default locals module output provider resource terraform variable",
  js: "as async await break case catch class const continue default else export extends false for from function if import in let new null of return throw true try var while",
  json: "false true null",
};
for (const key in words) words[key] = new Set(words[key].split(" "));
words.jsonl = words.json;
words.mjs = words.js;

function span(kind, text) {
  const node = document.createElement("span");
  node.className = "wb-" + kind;
  node.textContent = text;
  return node;
}

// A single pass per line keeps the viewer light. Never parse a guest's
// markup as HTML, even for files with a familiar extension.
function highlight(row, lang, text) {
  if (lang === "patch" || lang === "diff") {
    const kind = /^(---|\+\+\+|diff |index )/.test(text) ? "comment" :
      text.startsWith("@@") ? "keyword" : text.startsWith("+") ? "added" :
      text.startsWith("-") ? "removed" : "";
    if (kind) row.className = "wb-" + kind;
    return;
  }
  if (!Object.hasOwn(words, lang) || text.length > 2048) return;
  const tokens = /#|--|\/\/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b\d+(?:\.\d+)?\b|[A-Za-z_]\w*/g;
  const comment = lang === "sql" ? "--" : (lang === "js" || lang === "mjs") ? "//" : "#";
  let end = 0;
  row.replaceChildren();
  for (const match of text.matchAll(tokens)) {
    const token = match[0];
    const next = match.index + token.length;
    if (token === comment) {
      row.append(text.slice(end, match.index), span("comment", text.slice(match.index)));
      return;
    }
    const kind =
      /^['"]/.test(token) ? "literal" : /^\d/.test(token) ? "number" :
      words[lang].has(lang === "sql" ? token.toLowerCase() : token) ? "keyword" :
      text[next] === "(" ? "call" : "";
    if (!kind) continue;
    row.append(text.slice(end, match.index), span(kind, token));
    end = next;
  }
  row.append(text.slice(end));
}

const media = {
  png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", svg: "image/svg+xml",
  gif: "image/gif", webp: "image/webp", mp4: "video/mp4", webm: "video/webm",
};

export function preview(container, { path, bytes }) {
  const ext = path.split(".").pop().toLowerCase();
  container.replaceChildren();
  if (path === "index.html" && bytes.length < 65536) {
    // The preview deployment serves a single heading. Render that subset
    // as text and show source for anything else, including edited markup.
    const heading = new TextDecoder().decode(bytes).trim().match(/^<h1>([^<>]+)<\/h1>$/i);
    if (heading) {
      container.append(span("heading", heading[1]));
      return;
    }
  }
  if (Object.hasOwn(media, ext)) {
    const video = media[ext].startsWith("video");
    const node = document.createElement(video ? "video" : "img");
    if (video) {
      node.controls = true;
      node.muted = true;
      node.playsInline = true;
    } else {
      node.alt = path;
      if (path === "notes.png") node.className = "wb-page";
    }
    const url = URL.createObjectURL(new Blob([bytes], { type: media[ext] }));
    node.src = url;
    container.append(node);
    return () => URL.revokeObjectURL(url);
  }
  if (bytes.length > 256 * 1024 || bytes.includes(0) || ext === "pdf") {
    const size = (bytes.length / 1024).toFixed(1) + " KiB";
    container.append(span("info", path + " · " + size + "\nDownload this file to open it."));
    return;
  }
  const source = new TextDecoder().decode(bytes);
  const lines = source.split(/\r?\n/);
  const code = document.createElement("pre");
  code.className = "wb-source";
  if (lines.length > 2000 || source.length > 65536) code.textContent = source;
  else {
    if (lines.at(-1) === "") lines.pop();
    for (const text of lines) {
      const row = span("line", text);
      highlight(row, ext, text);
      code.append(row, "\n");
    }
  }
  container.append(code);
}
