// Draw on a low-resolution grid so the same illustrations work at three sizes.
// All marks are decorative. Text beside each one describes where Linux runs.
const artwork = (() => {
  const palettes = {
    vm: ["#201631", "#41246e", "#6745a4", "#9861da", "#ba8afd", "#d8bbff", "#ebe0ff", "#fffaff"],
    cloud: ["#0d2339", "#183c68", "#205a91", "#3c87c8", "#6ab3ff", "#99d4ff", "#cff1ff", "#f3ffff"],
    web: ["#331917", "#702e20", "#ac4921", "#e07231", "#f99c4e", "#ffc789", "#ffe4c1", "#ffffef"],
    wasm: ["#0d2d29", "#0d4d41", "#197567", "#22a58c", "#50c8a5", "#8ae4c4", "#bafae3", "#effff8"],
  };
  const repeat = (n, f) => Array.from({ length: n }, (_, i) => f(i)).join("");
  function scene(kind) {
    const c = palettes[kind];
    const rect = (x, y, w, h, i) =>
      `<rect x="${x}" y="${y}" width="${w}" height="${h}" fill="${c[i]}"/>`;
    const path = (d, i) => `<path d="${d}" fill="${c[i]}"/>`;
    const star = (x, y, n) =>
      rect(x - n, y, 2 * n + 1, 1, 4) + rect(x, y - n, 1, 2 * n + 1, 4) + rect(x, y, 1, 1, 7);
    const dots = (x, y, w, h, i) =>
      repeat(h, (r) => repeat(w, (j) => ((j + r) % 2 ? "" : rect(x + j, y + r, 1, 1, i))));
    const light = (x, y) => `<g class="light">${rect(x, y, 2, 2, 6)}</g>`;
    const grid = repeat(
      9,
      (k) => rect(25 + k * 5, 83 + (k % 2) * 2, 2, 1, 3) + rect(105 + k * 5, 82 + (k % 3) * 2, 2, 1, 3),
    );
    const shadow = `<g opacity=".34">${grid}${repeat(7, (r) => dots(36 + Math.abs(3 - r) * 6, 82 + r, 90 - 12 * Math.abs(3 - r), 1, 3))}</g>`;
    const sparks =
      star(29, 43, 2) +
      star(133, 24, 2) +
      star(138, 61, 1) +
      star(44, 21, 1) +
      rect(122, 12, 1, 1, 4) +
      rect(35, 30, 1, 1, 4) +
      rect(21, 56, 1, 1, 4) +
      rect(126, 41, 1, 1, 4);
    let body = "";
    if (kind === "vm") {
      // Monitor shell, scan lines, disk slot, coiled mouse cable and keyboard.
      body =
        path("M51 12H103V14H108V16H112V18H115V65H112V69H107V72H101V76H53V72H49V68H47V16H49V14H51Z", 0) +
        path("M54 14H104V16H108V18H113V65H108V69H103V71H99V16H54Z", 3) +
        rect(103, 20, 10, 43, 2) +
        dots(105, 57, 8, 6, 1) +
        rect(104, 19, 9, 2, 4) +
        repeat(3, (i) => rect(105 + 3 * i, 28, 1, 17, 1)) +
        rect(51, 66, 49, 8, 2) +
        rect(54, 69, 44, 4, 4) +
        rect(57, 71, 36, 2, 3) +
        path("M51 14H99V16H102V66H99V68H51V66H49V16H51Z", 5) +
        rect(51, 14, 48, 2, 7) +
        rect(49, 16, 2, 49, 6) +
        rect(100, 16, 2, 50, 3) +
        rect(51, 66, 49, 2, 3) +
        rect(54, 19, 42, 35, 3) +
        rect(56, 21, 40, 32, 1) +
        rect(56, 52, 40, 2, 6) +
        rect(95, 21, 2, 32, 6) +
        rect(58, 23, 35, 27, 0) +
        rect(60, 22, 31, 29, 0) +
        repeat(8, (i) => rect(60, 25 + i * 3, 31, 1, 1)) +
        path(
          "M65 30H68V32H70V34H72V36H74V38H72V40H70V42H68V44H65V41H67V39H69V38H70V36H69V35H67V33H65Z",
          6,
        ) +
        `<g class="light">${rect(76, 41, 10, 3, 5)}</g>` +
        rect(77, 59, 17, 3, 6) +
        rect(77, 59, 17, 2, 1) +
        rect(55, 58, 5, 5, 3) +
        rect(56, 59, 2, 2, 7) +
        path("M115 61H120V63H123V65H125V72H123V75H119V78H117V73H121V71H123V66H121V64H115Z", 3) +
        rect(112, 76, 12, 7, 1) +
        rect(114, 74, 7, 1, 0) +
        rect(112, 76, 10, 5, 4) +
        rect(112, 76, 8, 3, 6) +
        rect(114, 74, 6, 2, 5) +
        rect(117, 74, 1, 3, 2) +
        path("M46 74H100V76H103V79H106V85H40V79H43V76H46Z", 0) +
        path("M47 75H99V77H102V79H104V82H42V79H44V77H47Z", 6) +
        rect(42, 81, 62, 2, 4) +
        rect(102, 81, 2, 2, 2) +
        repeat(12, (i) => rect(48 + i * 4, 76, 3, 1, 3) + rect(46 + i * 4, 78, 3, 1, 3)) +
        rect(60, 80, 23, 1, 3) +
        rect(46, 80, 11, 1, 3) +
        rect(86, 80, 12, 1, 3);
    } else if (kind === "cloud") {
      const rack = (y) =>
        path(`M53 ${y}h58v2h3v11h-3v2H53v-2h-3v-11h3Z`, 0) +
        rect(52, y + 2, 60, 10, 2) +
        rect(52, y + 2, 60, 1, 6) +
        rect(52, y + 3, 2, 9, 4) +
        rect(110, y + 3, 2, 9, 4) +
        rect(55, y + 4, 54, 7, 0) +
        repeat(8, (i) => rect(57 + i * 3, y + 5, 1, 5, 3)) +
        rect(89, y + 6, 5, 2, 3) +
        rect(99, y + 6, 2, 2, 4) +
        light(104, y + 6);
      const cloud =
        "M53 47H48V45H44V41H42V33H44V29H47V26H52V24H59V20H63V17H68V16H72V12H76V10H81V8H92V10H97V12H101V16H104V20H106V24H113V26H117V29H121V34H123V41H121V44H118V46H113V48H53Z";
      body =
        path("M52 55L61 48H103L112 55Z", 3) +
        rect(60, 50, 44, 5, 4) +
        rack(68) +
        rack(54) +
        repeat(3, (i) => rect(67 + i * 15, 46, 1, 8, 5)) +
        `<g class="float"><path d="${cloud}" stroke="${c[1]}" stroke-width="3" fill="${c[4]}"/>` +
        path(cloud, 4) +
        path(
          "M44 38V33H46V29H50V27H55V26H62V21H65V19H74V14H78V12H83V10H92V12H97V14H100V19H102V29H107V27H114V30H118V33H120V38H116V40H106V42H99V39H94V37H90V39H83V42H72V40H67V43H54V41H48V38Z",
          6,
        ) +
        path(
          "M46 35V31H49V28H54V26H62V21H66V19H73V15H77V12H81V10H91V12H96V14H98V18H95V16H90V14H83V16H79V19H77V23H75V26H72V23H66V25H64V30H60V28H55V29H51V31H49V35Z",
          7,
        ) +
        path("M95 20H99V23H101V30H104V26H111V28H106V31H102V34H97V30H94V28H90V27H95Z", 5) +
        dots(54, 43, 13, 3, 5) +
        dots(74, 42, 12, 4, 5) +
        dots(102, 42, 11, 3, 5) +
        rect(55, 46, 57, 2, 3) +
        rect(118, 39, 3, 3, 3) +
        "</g>";
    } else if (kind === "web") {
      body =
        rect(52, 22, 72, 54, 1) +
        rect(54, 24, 68, 50, 3) +
        rect(56, 26, 64, 46, 0) +
        rect(44, 16, 74, 56, 0) +
        rect(42, 18, 78, 52, 0) +
        rect(44, 18, 74, 52, 4) +
        rect(45, 17, 72, 1, 6) +
        rect(44, 18, 1, 49, 6) +
        rect(46, 26, 70, 42, 1) +
        rect(47, 27, 68, 40, 0) +
        repeat(3, (i) => rect(47 + i * 5, 20, 3, 3, 1)) +
        rect(74, 20, 39, 3, 6) +
        rect(51, 32, 10, 1, 3) +
        rect(54, 35, 8, 1, 2) +
        rect(54, 38, 5, 1, 2) +
        rect(100, 52, 10, 1, 3) +
        rect(100, 55, 4, 1, 2) +
        `<g class="float">${cube(81, 31)} </g>` +
        `<path d="M101 57V81L107 75L112 85L118 82L113 72H121Z" stroke="${c[0]}" stroke-width="4" fill="${c[7]}"/>` +
        path("M103 61V75L106 72H110L115 81L117 80L111 70H115Z", 5);
    } else {
      body =
        repeat(10, (i) => rect(55 + i * 6, 12, 3, 67, 4) + rect(49, 18 + i * 6, 69, 3, 4)) +
        rect(52, 15, 62, 61, 0) +
        rect(54, 17, 58, 57, 3) +
        rect(56, 19, 54, 53, 1) +
        rect(60, 23, 46, 45, 0) +
        cube(83, 28);
    }
    function cube(x, y) {
      return `<g transform="translate(${x} ${y})">${path("M0 0L18 9L0 18L-18 9Z", 6)}${path("M-18 9L0 18V36L-18 27Z", 4)}${path("M18 9L0 18V36L18 27Z", 2)}${path("M0 4L10 9L0 14L-10 9Z", 5)}${path("M-13 15L-4 20V30L-13 25Z", 3)}${path("M13 15L4 20V30L13 25Z", 1)}${rect(-1, 18, 2, 17, 5)}</g>`;
    }
    return `<svg aria-hidden="true" viewBox="0 0 164 94" shape-rendering="crispEdges">${shadow}${sparks}${body}</svg>`;
  }
  return Object.fromEntries(Object.keys(palettes).map((key) => [key, scene(key)]));
})();
