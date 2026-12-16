// The drawing uses a 160 × 112 pixel grid. A nested viewport clips the disk
// at the slot so it can slide behind the faceplate without moving the text.
export function mountDrive(boot, image, bytes, since, shell, now = () => performance.now()) {
  boot.innerHTML = `
    <div class="pg-loader">
      <svg class="pg-drive" viewBox="0 0 160 112" shape-rendering="crispEdges" fill="#251c40" aria-hidden="true">
        <path d="M17 104h126v3H17zM22 107h19v3H22zM119 107h19v3h-19z"/>
        <path d="M12 104V68h3v-3h3v-3h124v3h3v3h3v36z"/>
        <path fill="#a59bbd" d="M15 69h130v32H15z"/>
        <path fill="#f8f1ff" d="M18 66h124v3H18zM17 71h2v27h-2z"/>
        <path fill="#e6dff5" d="M16 69h127v2H16z"/>
        <path fill="#d5cce7" d="M19 71h124v26H19z"/>
        <path fill="#aea4c7" d="M24 73h112v9H24z"/>
        <path d="M26 74h108v6H26z"/>
        <path fill="#130e22" d="M31 75h98v3H31z"/>
        <svg width="160" height="78" overflow="hidden">
          <g class="pg-disk">
            <path d="M42 80V6h3V3h64v3h3v3h3v3h3v68z"/>
            <path fill="#7543bc" d="M45 78V6h64v3h3v3h3v66z"/>
            <path fill="#a871e0" d="M45 6h64v3H47v67h-2z"/>
            <path fill="#503086" d="M112 12h3v64h-3zM52 6h54v39H52z"/>
            <path fill="#f8f1ff" d="M54 6h50v37H54z"/>
            <path fill="#af78e4" d="M54 7h50v5H54zM93 38h7v2h-7z"/>
            <path fill="#503086" d="M54 12h50v2H54z"/>
            <path fill="#cfbfdc" d="M58 30h42v1H58zM58 35h42v1H58zM58 39h17v1H58z"/>
            <text x="79" y="25" text-anchor="middle" font-family="monospace" font-size="9" font-weight="bold" letter-spacing=".4"/>
            <path fill="#503086" d="M48 49h5v6h-5zM106 49h5v6h-5zM57 52h46v29H57z"/>
            <path fill="#a871e0" d="M49 50h3v4h-3zM107 50h3v4h-3z"/>
            <path fill="#ada5c1" d="M59 54h42v26H59z"/>
            <path fill="#d9d5e6" d="M61 56h32v22H61z"/>
            <path fill="#f8f1ff" d="M59 54h42v2H59zM64 56h3v21h-3z"/>
            <path d="M85 58h9v18h-9z"/>
            <path fill="#503086" d="M87 59h5v15h-5z"/>
          </g>
        </svg>
        <path fill="#f8f1ff" d="M26 80h108v2H26z"/>
        <path fill="#a59bbd" d="M29 82h102v1H29z"/>
        <path d="M23 89h67v6H23zM115 88h20v8h-20zM101 90h7v5h-7z"/>
        <path fill="#a59bbd" d="M116 88h17v5h-17z"/>
        <path fill="#f8f1ff" d="M116 88h17v2h-17z"/>
        <path fill="#766a90" d="M15 100h130v2H15z"/>
        <rect class="pg-lamp" x="102" y="91" width="5" height="3" fill="#503086"/>
        <g stroke-width="2" stroke-dasharray="3 1">
          <path stroke="#57476a" d="M25 92h64"/>
          <line class="pg-lights" stroke="#c48bff" x1="25" x2="25" y1="92" y2="92"/>
        </g>
      </svg>
      <div class="pg-stage"></div>
      <div class="pg-download" role="progressbar" aria-label="Download" aria-valuemin="0" aria-valuemax="100">
        <span class="pg-percent"></span><span aria-hidden="true">·</span><span class="pg-amount"></span>
      </div>
      <div class="pg-time" hidden></div>
    </div>`;

  const drive = boot.querySelector(".pg-drive");
  const lights = drive.querySelector(".pg-lights");
  const label = boot.querySelector(".pg-stage");
  const track = boot.querySelector(".pg-download");
  const percent = boot.querySelector(".pg-percent");
  const amount = boot.querySelector(".pg-amount");
  const elapsed = boot.querySelector(".pg-time");
  drive.querySelector("text").textContent = image.toUpperCase();

  let previous;
  return (stage, loaded) => {
    if (label.textContent !== stage) label.textContent = stage;
    const ms = now() - since;
    if (loaded >= bytes) elapsed.textContent = (ms / 1000).toFixed(1) + "s elapsed";
    if (loaded === previous) return;
    previous = loaded;

    // The lights measure the download only. Booting has no known duration.
    const ratio = Math.min(1, loaded / bytes);
    const value = Math.floor(ratio * 100);
    lights.setAttribute("x2", 25 + 4 * Math.floor(ratio * 16));
    track.setAttribute("aria-valuenow", value);
    percent.textContent = value + "%";
    amount.textContent = (loaded / 1e6).toFixed(1) + " / " + (bytes / 1e6).toFixed(1) + " MB";
    if (ratio < 1) {
      drive.style.setProperty("--depth", Math.round(ratio * 11) + "px");
      return;
    }

    // Let the disk label stay readable on cache hits within the shell's
    // existing startup window. The animation never blocks the guest.
    drive.style.setProperty("--seat-delay", Math.max(0, (shell ? 500 : 80) - ms) + "ms");
    drive.classList.add("pg-loaded");
    track.hidden = true;
    elapsed.hidden = false;
  };
}
