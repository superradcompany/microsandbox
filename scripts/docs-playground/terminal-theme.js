// Mintlify resolves Light, Dark and System on <html>. Recolor the existing xterm
// buffer as well as the frame without losing the guest or its scrollback.
export function terminalTheme(root) {
  const css = getComputedStyle(root);
  const color = name => css.getPropertyValue("--pg-" + name).trim();
  const background = color("bg"), foreground = color("ink"), accent = color("accent");
  const palette = document.documentElement.classList.contains("dark") ? {
    black: "#25242c", red: "#ff858e", green: "#afbaff", yellow: "#f9bf88",
    blue: "#98bcff", magenta: "#bb8af8", cyan: "#99d7ff", white: "#e8e6ee",
    brightRed: "#ff9fa5", brightGreen: "#cbd0ff", brightYellow: "#ffdaaa",
    brightBlue: "#bfd5ff", brightCyan: "#b9e1ff", brightWhite: "#ffffff",
  } : {
    black: "#1d1a24", red: "#b23350", green: "#4149ac", yellow: "#8c530c",
    blue: "#23569b", magenta: "#7740b6", cyan: "#046080", white: "#e8e6ee",
    brightRed: "#b51744", brightGreen: "#4446a5", brightYellow: "#865500",
    brightBlue: "#2057b5", brightCyan: "#00678a", brightWhite: "#ffffff",
  };
  return {
    ...palette, background, foreground, cursor: accent, cursorAccent: background,
    brightBlack: color("muted"), brightMagenta: accent,
    selectionBackground: accent + "42", selectionInactiveBackground: accent + "26",
  };
}
