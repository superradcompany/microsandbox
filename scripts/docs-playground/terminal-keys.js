// Some hosts treat Ctrl+C as Copy before xterm translates the key.
// Keep copying a selection, otherwise send the same byte as the toolbar.
export function bindInterrupt(viewport, term, interrupt) {
  viewport.addEventListener("keydown", event => {
    if (!event.ctrlKey || event.metaKey || event.altKey || event.shiftKey || event.isComposing) return;
    if (event.key.toLowerCase() !== "c" && event.code !== "KeyC") return;
    if (term.hasSelection()) return;
    event.preventDefault();
    event.stopPropagation();
    interrupt();
  }, { capture: true });
}
