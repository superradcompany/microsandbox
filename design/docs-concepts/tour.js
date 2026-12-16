// The tour explains a sample command. It never evaluates the sample or contacts a sandbox.
const tourData = {
  cloud: [
    [
      "Your terminal",
      "The CLI reads your key from <code>MSB_API_KEY</code>. The <code>--remote</code> flag sends this command to Microsandbox Cloud unless you’ve configured a different API URL.",
    ],
    [
      "Cloud VM",
      "Microsandbox starts a temporary VM from the Alpine image. The CLI passes everything after <code>--</code> to the VM. Here, <code>uname -s</code> prints the kernel name.",
    ],
    [
      "Your terminal",
      "You see <code>Linux</code> in your terminal. The command exits and Cloud removes the sandbox because you left out <code>--name</code>.",
    ],
  ],
  vm: [
    [
      "Your terminal",
      "The <code>--local</code> flag keeps this request on your computer. This example assumes a standard libkrun installation.",
    ],
    [
      "Hardware VM",
      "Your computer starts a VM with its own Linux kernel. The Alpine image supplies the files and programs, including uname.",
    ],
    [
      "Your terminal",
      "The CLI prints the guest kernel’s name, even on macOS or Windows. When the command exits, the unnamed VM is removed.",
    ],
  ],
  wasm: [
    [
      "Your terminal",
      "The <code>--unkernel</code> flag selects the local WebAssembly runtime for this command. It needs the preview CLI and the Unkernel worker.",
    ],
    [
      "Local worker",
      "A worker process runs Linux as WebAssembly on your computer. The host doesn’t need hardware virtualization.",
    ],
    [
      "Your terminal",
      "The worker sends the kernel name back to your terminal. The CLI removes the unnamed sandbox when the command exits.",
    ],
  ],
  web: [
    [
      "Your page",
      "Your app uses the preview browser SDK to request an Alpine image. For this example the image loads over HTTP.",
    ],
    [
      "Web Worker",
      "Unkernel runs the kernel in a Web Worker. The SDK asks the guest agent to run uname inside Alpine.",
    ],
    [
      "Your console",
      "Your page prints <code>Linux</code> in the developer console. The script stops the VM in a <code>finally</code> block.",
    ],
  ],
};
const captions = {
  vm: "Use hardware virtualization.",
  cloud: "Use your Cloud API key.",
  wasm: "Run Unkernel without KVM.",
  web: "Embed Linux in a web app.",
};
function tour() {
  const k = current.key,
    p = places[k],
    g = example("run", k, "cli");
  const box = (out = false) =>
    `<span class="screen"><span class="screenbar"><i></i><i></i><i></i></span><span class="display">${out ? "Linux" : "&gt;_ "}</span></span>`;
  const steps = tourData[k].map(
    ([name, _], i) =>
      `<div class="station">${i === 1 ? art(k) : box(i === 2)}<span>${name}</span></div>`,
  );
  return `<div class="tour wrap ${k}">
    <section class="opening"><h1>Run your first command</h1>
      <p>Ask a sandbox which kernel it uses. The answer should be <code>Linux</code>, even on a Mac or Windows PC.</p>
    </section>
    <div class="bench">
      <div class="chooser"><h2>Where should it run?</h2>
        <nav aria-label="Environment">${keys.map((id) => `<a href="#tour/${id}" class="${id}" ${id === k ? 'aria-current="page"' : ""}>${icon(places[id].icon, 21)}<div><strong>${places[id].label}${places[id].preview ? preview : ""}</strong><p>${captions[id]}</p></div>${icon("next", 17)}</a>`).join("")}</nav>
        <a class="more" href="#compare">Compare features ${icon("arrow", 16)}</a>
      </div>
      <section class="walk">
        <div class="journey">
          <div class="lineage">${steps[0]}<span class="wire"></span>${steps[1]}<span class="wire"></span>${steps[2]}</div>
          <div class="stages" aria-label="Command walkthrough" role="group">${["Start", "Run", "Clean up"].map((name, i) => `<button data-stage="${i}" aria-pressed="${i === 0}"><span>0${i + 1}</span> ${name}</button>`).join("")}</div>
          <p id="explanation" aria-live="polite">${tourData[k][0][1]}</p>
        </div>
        ${block(g.code, g.label, g.output)}
        <a class="more" href="#run/${k}">${k === "cloud" ? "Set up your Cloud API key" : k === "web" ? "Configure the browser SDK" : k === "wasm" ? "Set up the local worker" : "Check your local setup"} ${icon("arrow", 16)}</a>
      </section>
    </div></div>`;
}
document.addEventListener("click", (event) => {
  const btn = event.target.closest("[data-stage]");
  if (!btn) return;
  const stage = Number(btn.dataset.stage);
  for (const b of document.querySelectorAll("[data-stage]"))
    b.setAttribute("aria-pressed", String(b === btn));
  document.querySelector("#explanation").innerHTML = tourData[current.key][stage][1];
});
