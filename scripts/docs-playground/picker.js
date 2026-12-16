// Only offer installed images. A shell-only build skips the app cards.
const shells = ["alpine", "busybox", "wolfi", "debian"].filter(id => IMAGES[id]);
const modes = ["desktop", "freedoom", "terminal", "python"].filter(id => id === "terminal" || IMAGES[id]);
const terminal = { name: "Terminal", version: shells.length + " distros" };
const minimum = Math.min(...shells.map(id => IMAGES[id].bytes));
export const isShell = id => shells.includes(id);

export function mountPicker(selector, open, icon) {
  const picker = selector.querySelector(".pg-picker");
  const shellOnly = modes.length === 1;
  const entries = shellOnly ? shells : modes;
  const download = icon("M12 3v12m-5-5 5 5 5-5M4 16v4h16v-4");
  const size = bytes => (bytes / 1e6).toFixed(1) + " MB";
  const art = id => `<img src="/images/playground/${id}.svg" alt="" width="160" height="112" />`;

  selector.querySelector("h1").textContent = shellOnly ? "Choose a Linux image" : "Linux playground";
  picker.classList.toggle("pg-shell-only", shellOnly);
  picker.style.setProperty("--columns", entries.length);
  picker.innerHTML = entries.map((id, index) => {
    const image = id === "terminal" ? terminal : IMAGES[id];
    const card = `
      <button type="button" class="pg-card" data-image="${id}" aria-keyshortcuts="${index + 1}">
        <kbd aria-hidden="true">${index + 1}</kbd>
        <span class="pg-art">${art(id)}</span>
        <span class="pg-distro">${image.name}</span>
        <span class="pg-meta">
          ${image.version ? `<span>${image.version}</span>` : ""}
          <span title="First download">${download} ${image.bytes ? size(image.bytes) : "from " + size(minimum)}</span>
        </span>
      </button>`;
    if (id !== "terminal") return card;
    // The front of the card stays in the grid to size the reverse side, even
    // when its controls are inert. Opening a terminal never moves another tile.
    return `
      <div class="pg-terminal">
        ${card}
        <div class="pg-distros" role="group" aria-label="Terminal images" id="pg-distros" inert>
          <div class="pg-distros-head">Terminal
            <button type="button" aria-label="Close terminal options" title="Close (Esc)">${icon("M6 6l12 12M18 6 6 18")}</button>
          </div>
          ${shells.map((shell, i) => `
            <button type="button" class="pg-shell" data-image="${shell}" aria-keyshortcuts="${i + 1}" style="--order:${i}">
              ${art(shell)}
              <span>${IMAGES[shell].name}<small>${IMAGES[shell].version} · ${size(IMAGES[shell].bytes)}</small></span>
              ${icon("M5 12h14m-6-6 6 6-6 6")}
            </button>`).join("")}
        </div>
      </div>`;
  }).join("");

  const cards = [...picker.querySelectorAll(".pg-card")];
  const trigger = picker.querySelector('[data-image="terminal"]');
  const panel = picker.querySelector(".pg-distros");
  const options = [...picker.querySelectorAll(".pg-shell")];
  trigger?.setAttribute("aria-controls", "pg-distros");

  function show(expanded, target) {
    if (!panel) return;
    panel.inert = !expanded;
    trigger.inert = expanded;
    trigger.setAttribute("aria-expanded", expanded);
    if (target) target.focus({ preventScroll: true, focusVisible: false });
  }
  function close() {
    // Keep old #terminal bookmarks useful without adding a step to Back.
    if (location.hash === "#terminal") history.replaceState(history.state, "", location.pathname + location.search);
    show(false, trigger);
  }
  if (panel) panel.querySelector("button").onclick = close;
  picker.onclick = event => {
    const choice = event.target.closest("button[data-image]");
    if (trigger && choice === trigger) show(true, options[0]);
    else if (choice) open(choice.dataset.image);
  };
  picker.onkeydown = event => {
    if (event.ctrlKey || event.altKey || event.metaKey) return;
    const inside = panel?.contains(event.target);
    if (event.key === "Escape" && panel && !panel.inert) {
      event.preventDefault();
      close();
      return;
    }
    // Tab can leave the list. Arrow keys and numeric shortcuts follow focus.
    const choices = inside ? options : cards.map(card => card === trigger && card.inert ? options[0] : card);
    const columns = inside ? 1 : getComputedStyle(picker).gridTemplateColumns.split(" ").length;
    const step = { ArrowLeft: -1, ArrowRight: 1, ArrowDown: columns, ArrowUp: -columns }[event.key];
    if (step) {
      event.preventDefault();
      const current = choices.indexOf(document.activeElement);
      choices[(Math.max(0, current) + step + choices.length) % choices.length].focus();
    } else if (/^[1-9]$/.test(event.key)) {
      choices[Number(event.key) - 1]?.click();
    }
  };

  return (page, previous) => {
    const expanded = !shellOnly && (page === "terminal" || isShell(previous));
    const choices = expanded ? options : cards;
    show(expanded);
    if (previous !== undefined || (matchMedia("(pointer: fine)").matches && document.activeElement === document.body)) {
      const target = choices.find(choice => choice.dataset.image === previous);
      (target ?? choices[0]).focus({ focusVisible: false });
    }
  };
}
