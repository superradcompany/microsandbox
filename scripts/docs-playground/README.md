# Linux playground

The page at `/playground` opens a launcher. Each session runs Linux in a disposable browser worker. The parallel example starts three workers. The download size includes the kernel, the guest agent, the selected filesystem and, for images with a terminal, Zsh and Powerlevel10k. The browser can cache these downloads.

Switching browser tabs or navigating to another page in the docs pauses the guest. Return with Back or Forward, pick the same image, or choose **Resume demo** in the guide to continue. Execution stops while the VM is paused. Its memory, processes, files and terminal stay in the tab. A paused VM still occupies RAM. **Stop** in Playground or **Close** in a guide releases it. Download files you want to keep before reloading, closing the tab or leaving the site.

Once the session is ready, it pauses after 30 seconds without input. OpenCode pauses after 10 seconds because its idle screen can use a full CPU core. Long commands pause too. Type, click inside the session or select **Resume** to continue.

- **Desktop** (`#desktop`) runs Alpine Linux. Click a Dock icon to open or focus an app. Shift-click to open another window. Drag a title bar to an edge or corner to tile a window. Hover over the green control for layout options or double-click the title bar to fill the workspace. The yellow control minimizes the window to a thumbnail in the Dock.
- **Freedoom** (`#freedoom`) starts [Freedoom: Phase 1](https://freedoom.github.io/) in its own window on Alpine Linux. Use the arrow keys to move and turn, Space or left click to fire, E or right click to use a door, and Escape for the game menu. Open Terminal from the Dock and run `ps` to see the game process.
- **Terminal** unfolds in place to show Alpine Linux, BusyBox, Wolfi and Debian slim. Press Escape to close it. The `#terminal` link opens the card with the choices visible. Each also has a direct link, such as `#alpine`. The shell runs `uname -srm` and `ls /bin` at startup and keeps both commands in its history.
- **Python Viz** (`#python`) opens an editable sunflower spiral. Change the angle in `sunflower.py` and press Run or Ctrl/⌘ + Enter. Choose another example to plot overlapping ellipses, roll two dice, simulate random walks or run a text script. Use Save SVG to download the current plot. Each example keeps its own edits and undo history. Press Escape then Tab to move focus out of the editor. Each run starts a fresh interpreter in `/root`. Files persist until you stop the session. Each run has a 30-second timeout and a 128 KiB output limit.

Desktop and Freedoom measure the time from launch to the first window update. The counter tracks browser frames that received at least one Linux window update. It reads Idle when no application repainted.

## Run examples from a guide

Open `/guide` to browse every example. Choose **Native VM**, **Wasm VM** or **Cloud** to read instructions for a specific runtime.

On a page with a browser demo, choose **Run demo** beside the runtime switch. A disposable Linux VM starts in this tab. **Close** discards it. You can share an open demo with a link like `/desktop/wasm/how-to/data/redis#try`. Old bookmarks like `/guide#demo-redis` open the corresponding article. Standalone links such as `/playground#redis` still work.

The OpenCode and JetBrains ACP guides are available without a **Run demo** button. Both take over 25 seconds to reach the first prompt or reply. Old demo links open the written instructions.

Terminals use Zsh with Powerlevel10k. The prompt shows your working directory and turns red when a command fails. The guest’s system scripts still use `/bin/sh`.

Shell examples start in `/workspace` with the first command ready to edit. Press Enter to run it. The video, document and deployment examples open a preview of the input first. Select **Terminal** for the command. Use Ctrl+C or the `^C` button to interrupt a command. Use **Files** to inspect scripts and results while the shell keeps running. Edit files from the shell. For example, run `echo "SELECT count(*) FROM users;" > query.sql` in the PostgreSQL demo, then run `psql -f query.sql`. Download the open file or save the listed files as a ZIP before you close the demo.

The file browser lists regular files, including files in subdirectories. It skips hidden entries, symbolic links and Python caches. It supports up to 255 entries and 32 MiB per download. Binary files without an inline preview, including PDFs, can be downloaded.

Choose **Zsh** to use the same VM while an interactive app is open. Select the app tab to return. If you quit the app, the terminal returns to Zsh and the app tab lets you launch it again. The two terminals use tmux inside Linux and share `/workspace`.

Codex, Claude Code, Gemini CLI and Pi start in a fresh Linux terminal. They run `codex`, `claude --bare`, `gemini` and `pi` in an empty workspace. Each CLI handles its own setup. Claude Code opens its theme picker with `--bare` because its default startup checks for a connection to Anthropic. The VM has no outbound network, so online sign-in and model requests can’t complete. Leave credentials out of the browser terminal. Follow the desktop guide to use your account.

In the Goose guide, **Try Git** applies a patch. In the OpenClaw and Hermes guides, **Test storage** shows which files survive VM replacement using a shared in-memory directory. Those three exercises leave the agent and gateway setup to the desktop instructions.

Claude Code and Gemini CLI ask before downloading a pinned package directly from the npm registry. The worker checks its SHA-512 digest before mounting it inside Linux. Codex and Pi are in their own images. The SSH example runs both ends of the connection on guest loopback. The notebook exercise opens IPython with `cell.py` loaded. Press Enter to evaluate `mean(samples)` or try `sum(samples)`. For a separate Jupyter kernel, exit IPython and run `python3 notebook.py "from cell import mean, samples; mean(samples)"`. The deployment example serves and requests a page inside Linux.

The metrics examples use Python to read guest memory from `/proc/meminfo` and send a gauge over OTLP/HTTP. Prometheus stores the sample and answers a PromQL query. The OpenTelemetry Collector logs the sample through its debug exporter. Grafana Alloy forwards it to a local HTTP receiver. All three examples run on loopback without a host metrics daemon.

The exercises work without an external network connection from the guest. PostgreSQL starts with three users. The migration demo applies a schema change, saves the result, then restores the VM. Run `psql -f migration.sql` to apply it again. Redis expires a key after five seconds. FFmpeg generates a test clip and transcodes it. LibreOffice Writer exports a text file to PDF after the reader confirms the larger download. Scrapy follows links between two files in the VM. Terraform uses the bundled random provider. The Python examples split a batch across three VMs, time a worker restored from memory, and test a code change. Each exercise describes its inputs separately from the full desktop instructions.

The catalog in `demos/recipes.js` maps a guide topic to its disk and startup data. Add a matching entry in `demos/worker.js` and a result check in `demos.test.js`. The public catalog skips recipes marked `paused: true` and recipes without a disk in `build/`. Linux tests still run paused recipes when their images are present. The Guide and Playground read the same generated catalog. Only opening an exercise downloads its kernel, agent and filesystem. Closing it terminates its worker and discards the files and snapshots.

## Build the assets

Use Node.js 24 or newer, the Microsandbox CLI (tested with `msb` 0.8.4) and a static Linux arm64 guest agent from the matching Microsandbox build. The default agent path is `build/agentd`. To use a different build, set `MSB_AGENTD_BIN` to its absolute path.

Run the following commands from the repository root. The SDK pins the Wasm runtime version. The build checks the Alpine image digest before writing assets.

```sh
npm --prefix scripts/docs-playground ci
npm --prefix packages ci
npm --prefix packages run build
npm --prefix packages/wasm ci
mkdir -p build
msb run --no-tty --no-stdin --net public --cpus 1 -m 640M \
  -v "$PWD/scripts/docs-playground/shell:/src:ro" -v "$PWD/build:/out" \
  alpine@sha256:1829893486be257df5049ab3b7fc95afbd0fc09d89803cbc580bda1ba5386b29 \
  -- sh /src/build.sh
msb run --no-tty --no-stdin --net public -m 1200M \
  -v "$PWD/scripts/docs-playground/node_modules/@fontsource/maple-mono:/maple:ro" \
  -v "$PWD/scripts/docs-playground/desktop:/src:ro" -v "$PWD/build:/out" \
  alpine@sha256:1829893486be257df5049ab3b7fc95afbd0fc09d89803cbc580bda1ba5386b29 \
  -- sh /src/build.sh
msb run --no-tty --no-stdin --net public -m 1200M \
  -v "$PWD/scripts/docs-playground/apps:/src:ro" -v "$PWD/build:/out" \
  alpine@sha256:1829893486be257df5049ab3b7fc95afbd0fc09d89803cbc580bda1ba5386b29 \
  -- sh /src/build.sh
msb run --no-tty --no-stdin --net public --root-disk 10G -m 1400M \
  -v "$PWD/scripts/docs-playground/demos:/src:ro" -v "$PWD/build:/out" \
  alpine@sha256:1829893486be257df5049ab3b7fc95afbd0fc09d89803cbc580bda1ba5386b29 \
  -- sh /src/build.sh
curl -fL https://github.com/pithings/unkernel/releases/download/v0.3.0-261208-e33fa0c/alpine.erofs -o build/alpine.erofs
npm exec --package=esbuild@0.25.12 -- node scripts/docs-playground/build.mjs build/alpine.erofs
```

The build VM must be Linux arm64. Build `build/shell.tar` first. Its bundled loader, Zsh modules, Powerlevel10k configuration and tmux live under `/opt/msb-shell` in each guest. `desktop/build.sh` builds the 2D X server and apps from checksummed sources and installs signed Alpine 3.24 packages into a separate root. Rebuild `build/desktop.erofs` when you change the guest files. You can pass an existing desktop image as the second image argument to `build.mjs`.

Desktop and Freedoom load `windows.mjs` on demand. The game runs as `/usr/bin/freedoom` in the guest. It draws a 320 × 200 X11 surface and receives input from the same X server as Terminal. The desktop compositor displays that surface at 4:3 and centers it when you resize or tile the window. The game skips identical frames unless X11 requests a redraw. The frame counter shows window updates, so it can fall while the game keeps running.

The second VM runs `apps/build.sh` to generate `build/freedoom-x11.erofs` and `build/python.erofs`. Pass `game` or `python` after `/src/build.sh` to build just one. The game build uses `build/desktop.erofs` from the first step. Its disk includes the Freedoom credits and license in `/usr/share/doc/freedoom`, the engine license in `/usr/share/licenses/doomgeneric`, and source and build files in `/usr/src/doomgeneric`.

The third VM runs `demos/build.sh` to build a separate filesystem for each tool. Pass one or more names after `/src/build.sh` to build a subset, for example `redis postgres`. The image names are `redis`, `postgres`, `ffmpeg`, `scrapy`, `terraform`, `writer`, `agent`, `codex-cli`, `ssh`, `jupyter`, `node`, `pi`, `prometheus`, `otelcol` and `alloy`. The Python exercises reuse the Python Viz image. Run the Node build again after changing the images or recipes.

Each optional app has its own tile. Without app images, the launcher opens the distro picker directly. Only the Guide advertises exercises.

The guest starts Xvfb without a TCP listener. The browser selects 1× or 2× at launch, with a backing screen up to 5120 × 3456 pixels. Screens above six megapixels use 384 MiB of guest memory. Smaller screens use 256 MiB. The `msb-windows` process tracks each X11 window with XComposite and XDamage. It copies changed rectangles through the SDK’s 1024 × 1024 framebuffer in strips. The worker returns an acknowledgement after the browser paints each strip. This lets Linux reuse the same buffer. The browser draws each app into its own canvas and sends final window positions, focus and input back to X11.

To compare the original single-framebuffer renderer, open `/playground?display=classic#desktop`. This starts JWM with `desktop/jwmrc` and the `msb-display` bridge.

The build uses the pinned Alpine release and three arm64 OCI manifests from `images.mjs`. It runs `msb image pull --materialize layered` for any missing images in `build/playground-images`. Set `MSB_PLAYGROUND_HOME` to move this dedicated image cache. The build joins the EROFS extents in disk order and compresses each filesystem separately.

The shell and Python editor share two self-hosted Maple Mono weights. The font includes the block characters in `waves.py`. The desktop build reads the same files from the read-only `/maple` mount for Terminal, Text Editor and Calculator. Without this mount, those apps use DejaVu Sans Mono.

Python Viz loads CodeMirror and the SVG renderer from `python.mjs` when the editor opens. The worker copies the playground's `viz.py` into `/root` at startup. CPython runs the script in Alpine and the browser draws the result. You can edit the helper and rebuild the assets without rebuilding the Linux image.

To draw a figure, import `plot`, `scatter` or `bar` from `viz`. Pass two equal-length sequences of numbers and an optional color such as `"#8965ef"`. Call `show("Title")` to display the figure. Pass `axes=False` to hide axes and use the same scale in both directions. Each figure can have up to 128 series and 6,000 points within a 120 KiB JSON record. The output pane shows the last figure and any printed text or errors.

Start Mintlify in `docs/` after building. Restart the preview when the module changes. Mintlify indexes `.mjs` assets at startup.

## Verify the preview

Run `node --test scripts/docs-playground/*.test.js` from the repository root. With the assets built, run `MSB_TEST_DEMOS=1 node --test scripts/docs-playground/activity.test.js` to check pause and resume against a live Alpine shell. Run `MSB_TEST_DEMOS=1 node --test scripts/docs-playground/demos.test.js` to boot each available exercise and check its output in the bundled Wasm worker.

The integration tests fetch the verified CLI packages from npm. To run offline, set `MSB_DEMO_PACKAGES` to a directory containing the original tarballs named `claude-code.tgz`, `gemini-cli.tgz`, `opencode.tgz` and `acp.tgz`. The last two use the same OpenCode package.

Filter Guide by PostgreSQL. Check that the directory has no demo controls. Open the migration article, choose **Run demo** and press Enter to run `psql -f compare.sql`. Check that the plan column disappears after the snapshot is restored. Open `migration.sql`, check the syntax colors and return to Terminal. Run `echo ok > result.txt` and check its contents in Files. Expand the workspace, press Escape and confirm that the prompt and file are still there. Go back to the filtered list and try the other runtime. Follow `/guide#demo-ffmpeg` and check that the video preview opens. Choose **Terminal**, press Enter and open `filtered.mp4` in Files.

To measure startup and CPU use with local images, run `MSB_TEST_DEMOS=1 MSB_PROFILE_DEMOS=1 node --test --test-concurrency=1 scripts/docs-playground/{activity,demos}.test.js`. Add `MSB_ENFORCE_BUDGETS=1` to fail the check when a measurement exceeds its budget. Run one suite at a time because CPU usage covers the test process and its workers. One full core reads as 100%. The startup budget is 5 seconds for a shell or editor, 10 seconds for a command or graphical desktop and 25 seconds for an interactive CLI. Measure from local assets to the first usable screen, excluding network time. Allow 25% of one core while waiting for input and 5% while paused. For shell demos, the profiler also reports the time from pressing Enter to the first result. OpenCode currently exceeds the startup and waiting budgets.

Open the Codex demo and confirm the download. Select **Zsh**, run `echo $ZSH_VERSION` and `whence p10k`, then return to **Codex**. Wait for the sign-in menu, use the arrow keys to move between options, then press Ctrl+C to return to the shell. Run `codex --version`. Reopen the CLI with `codex` and check that it still asks you to sign in.

Choose Desktop. Snap Terminal to the left and Text Editor to the right. Minimize Terminal with the yellow control and restore it from its thumbnail. Check that it stays tiled. Drag it out of the tile, then use the green control to maximize and restore it. Open Files, enter Documents, go back and open `hello.txt`. Edit `hello.txt`, press Ctrl+S and run `cat ~/hello.txt` in Terminal. Expand and restore the view. Press Escape to release the keyboard. Go back to the picker and start another session to verify that changes were discarded.

Choose Freedoom. Press the right arrow before clicking anywhere and check that the view turns. Switch to Terminal and check that typing there leaves the game alone. Tile the game and check that the full picture and status bar stay visible. Close it, then use the Dock to start it again. Use Back to return to the launcher.

Choose Python Viz. Change the angle from `137.5` to `137` and run the script. Check that the spiral changes and Save SVG downloads the new figure. Open `dice.py` and check that the totals appear under the bars and the most common total prints below the plot. Switch themes and check the axis labels and editor colors. Switch examples and check that Undo applies to the open file. Select `files.py` and run it twice. Check that the output gains a line each time. Run `import time; time.sleep(20)`, press Stop and verify you can run another example.

Open Terminal. Check that the other cards stay in place and the URL stays the same. Press Escape, reopen Terminal, then choose a shell and check the startup output. Press Up to recall `ls /bin`. Run `echo $$ > pid`. Test Back and Forward through the picker, terminal and a guide. Verify that `cat pid` still matches `echo $$`. Check `uname -rm` and `cat /etc/os-release` (use `busybox | head -1` for BusyBox). Change Mintlify’s theme during the session and confirm the prompt and output recolor. Run `cd /tmp`, `echo hello > greeting` and `cat greeting` as separate commands. Interrupt `sleep 60` with the toolbar’s `^C` button. Stop, choose a different image and confirm that `/tmp/greeting` is gone. To test slower startup, throttle the network and cancel during a download. Start again to check recovery.

## Profile an OpenCode snapshot

The local OpenCode test boots a fresh VM. It runs OpenCode with Bun’s concurrent collector disabled on its single virtual CPU. The JIT stays enabled. This setting applies only to the interactive OpenCode demo.

For a local snapshot experiment, build the Wasm SDK and the playground assets first. You need the `agent` image and the pinned Linux arm64 musl package at `$MSB_DEMO_PACKAGES/opencode.tgz`. From the repository root, run the following commands.

```sh
node --test scripts/docs-playground/opencode/delta.test.mjs
node scripts/docs-playground/opencode/prewarm.mjs --compact
```

The builder starts an offline guest with an empty workspace. It copies the verified executable into guest tmpfs so that a page fault after restore can still read the original file. It captures a detached tmux session before sending any keystrokes.

Use `--compact` for a smaller JavaScriptCore heap with JIT enabled. Use `--jitless` to measure the cost of compiling code in the guest. It takes several minutes to prepare and leaves JIT disabled after restore. Omit both flags to try a larger heap and faster compression. None of these options changes the normal demo.

The local experiment writes `snapshot.br` and `report.json` under `build/opencode-*`. The Brotli file stores changes relative to the verified executable, root disk, shell, agent and kernel, in that order. Add the size of those downloads when comparing first visits. The builder checks the reconstructed bytes against the original SHA-256 digest, resumes the VM, compares boot IDs, resizes the terminal, types into OpenCode and switches windows. It never submits a prompt.

Keep these files local. Restores share the captured VM’s boot ID and process state. A small transfer still requires a 1 GiB guest and temporary memory to reconstruct it.

### Reproduce the shared file failure

With the `python` image built, run `node scripts/docs-playground/opencode/mapping.mjs`. The probe reads separate offsets through an open descriptor and a memory mapping. It runs without a checkpoint first, then repeats across suspend and resume. On Wakrun 0.1.0 the second run fails the assertion for the old share. Look for `errno: 5` (I/O error) and `fault_exit: -7` (SIGBUS). The guest tmpfs control and a fresh open of the same shared path should both pass.

## Host the playground on R2

Mintlify serves the docs. The playground and the guide demos load a single version of their JavaScript, fonts and Linux images from `https://assets.microsandbox.dev/playground/<release>/`. A local preview on `localhost`, `127.0.0.1` or `[::1]` always reads the generated files in `docs/playground-assets/`. Git ignores that directory.

### Connect the domain once

Use Wrangler 4 in the Cloudflare account that owns `microsandbox.dev`. Check the account with `wrangler whoami` and set `CLOUDFLARE_ACCOUNT_ID` and `CLOUDFLARE_ZONE_ID` to the account and zone IDs. Use a new bucket dedicated to public assets. Connecting the custom domain makes every object in the bucket publicly readable. Keep the private release bucket separate.

```sh
wrangler r2 bucket create microsandbox-assets
wrangler r2 bucket cors set microsandbox-assets --file scripts/docs-playground/r2-cors.json
wrangler r2 bucket domain add microsandbox-assets --domain assets.microsandbox.dev --zone-id "$CLOUDFLARE_ZONE_ID" --min-tls 1.2
wrangler r2 bucket domain list microsandbox-assets
```

Wait for the domain and certificate to become active. The [custom domain](https://developers.cloudflare.com/r2/buckets/public-buckets/) serves the public files over HTTPS. The [CORS policy](https://developers.cloudflare.com/r2/buckets/cors/) permits browser reads from the docs and preview sites. Uploads require Cloudflare credentials. Leave public `r2.dev` access off.

### Publish a build

Build all images with the matching distribution guest agent, run the tests above and review the list of files first. The build records their SHA-256 hashes in `build/playground-release.json`. The release command refuses a partial build or files that changed after the build.

```sh
node scripts/docs-playground/release.mjs
node scripts/docs-playground/check-hosting.mjs
```

The browser check uses Playwright with Chromium and serves both origins from local files. Set `MSB_BROWSER_CHANNEL=chrome` to use an installed Chrome. It loads the picker, starts Alpine, runs Redis and checks that three parallel VMs share one worker download.

The following command uploads the listed files to a path derived from their hashes. It downloads each object through the custom domain and verifies its checksum, MIME type and CORS response. If a transfer fails, rerun the command. It skips existing uploads and still verifies every file. The browser worker decompresses the `.gz` files itself, so they must have the `application/gzip` type with no `Content-Encoding`.

```sh
node scripts/docs-playground/release.mjs --upload
```

Only after every file passes, set `release` in `docs/playground.js` to the printed ID. Run `node scripts/docs-playground/check-hosting.mjs --live` to exercise the pinned release through the public domain before deploying the docs. The test serves the local launchers in Chromium and fetches the workers, fonts and Linux images from R2.

Check `/playground#alpine` and `/desktop/wasm/how-to/data/redis#try` in a hosted preview. Confirm that Alpine prints the Linux kernel version and Redis returns `Hello from Linux` after you press Enter. To check an existing upload again, run `node scripts/docs-playground/release.mjs --verify` from the same build.

Keep the previous release available for open tabs and cached pages. To roll back, restore its ID in `docs/playground.js` and redeploy the docs. An empty ID uses same-origin files on every host.
