import { defaultKeymap, history, historyKeymap, indentWithTab } from "@codemirror/commands";
import { pythonLanguage } from "@codemirror/lang-python";
import { bracketMatching, HighlightStyle, indentUnit, syntaxHighlighting } from "@codemirror/language";
import { EditorState } from "@codemirror/state";
import { EditorView, highlightActiveLine, highlightActiveLineGutter, keymap, lineNumbers } from "@codemirror/view";
import { tags } from "@lezer/highlight";

// Mintlify switches the palette on <html>. The editor can follow it without
// recreating the view, disturbing the selection or clearing the undo stack.
const colors = HighlightStyle.define([
  { tag: tags.keyword, color: "var(--pg-accent)", fontWeight: "600" },
  { tag: [tags.function(tags.variableName), tags.function(tags.propertyName), tags.className],
    color: "var(--py-call)" },
  { tag: [tags.number, tags.bool, tags.null, tags.escape], color: "var(--py-value)" },
  { tag: tags.string, color: "var(--py-string)" },
  { tag: tags.operator, color: "var(--py-operator)" },
  { tag: tags.comment, color: "var(--pg-muted)" },
]);

export function createEditor(parent, source, run) {
  const extensions = [
    pythonLanguage, syntaxHighlighting(colors), bracketMatching(), lineNumbers(),
    highlightActiveLine(), highlightActiveLineGutter(), history(),
    EditorState.tabSize.of(4), indentUnit.of("    "),
    EditorView.contentAttributes.of({
      "aria-label": "Python code",
      "aria-description": "Press Escape then Tab to move focus out of the editor.",
      spellcheck: "false", autocapitalize: "off", autocomplete: "off",
    }),
    EditorState.changeFilter.of(tr => tr.changes.newLength <= 65536),
    keymap.of([
      { key: "Ctrl-Enter", run }, { key: "Meta-Enter", run },
      indentWithTab, ...defaultKeymap, ...historyKeymap,
    ]),
  ];
  const newFile = doc => EditorState.create({ doc, extensions });
  const editor = new EditorView({ parent, state: newFile(source) });
  return { editor, newFile };
}
