# Microsandbox Desktop

A Rust/Iced desktop app for local Microsandbox VMs. Uses the tiny-skia CPU renderer, native system UI fonts on macOS/Windows, bundled Geist on other platforms, and Geist Mono for code. Interface text uses a shared 115% typography scale (13–15 px for secondary text and controls) without scaling window geometry. Labels and controls request medium weight; headings use semibold and code remains regular. Supports light, pitch-black, and system themes.

The live app supports sandbox creation, list refresh, pause/resume, stop/start, guest commands, workspace text files, full checkpoints, restore into a new sandbox, and live forks. Images supports pulling registry images and deleting unused cached images. Downloads use the shared Rust image library with the local backend's registry settings and catalog; deletion never forces removal of images in use. Volumes lists reusable storage and creates directory volumes. Selected-site access uses TLS inspection and strict hostname checks; private networks stay blocked.

This is an early integration, not a complete desktop release. The console runs individual non-interactive commands (60-second limit, 256 KiB output cap); it is not a PTY. The editor opens regular UTF-8 files directly under `/workspace`, up to 1 MiB. Folder navigation, volume attachment, shared-folder/credential configuration, published ports, persistent appearance preferences, and SSH/editor integration are not implemented. The current SDK cannot edit network rules, mounts, or ports in place; the app never silently replaces a VM. Live forks can be rejected for sources with TLS, proxy, or secret resources.

Logs shows read-only command output and activity retained in this app session, even after the sandbox stops. An empty history shows “No logs recorded”.

Image pulls, sandbox creation, restore, and fork show progress from the Rust APIs. Percentages describe a measured layer or stage, never the entire operation. Other operations and stages without byte totals use an indeterminate bar; a finished progress stream never counts as operation success.

Runtime catalogs refresh in the background every second, including during foreground operations. Failed or timed-out reads show status as unknown and disable guest controls until a successful read. Stopped and paused guests show Start/Resume states in Terminal and Files; checkpoint history and configuration remain accessible. Open editor drafts survive background refreshes, and late reads cannot overwrite a newer operation result.

Sandboxes and files persist after closing the app. Running VMs remain running. The desktop uses its own catalog under `~/.microsandbox/desktop` on macOS/Linux and the local application-data directory on Windows, separate from the default CLI catalog. Settings → Storage → Folders shows the effective directories and opens them in the system file manager. `MSB_DESKTOP_HOME` overrides it for development and testing.

Settings edits the desktop home's `config.json`: CPU and memory defaults, OCI root-disk layout/capacity, metrics sampling, and runtime logging. Advanced settings cover CPU placement, huge pages, command shell, SSH inactivity timeout, and database connection limits/timeouts. The console uses the shell recorded in the guest configuration. Save validates the SDK configuration, preserves unrelated keys, replaces the file atomically, and reloads the backend. Sandbox defaults apply to new sandboxes; database options apply to the reloaded backend. Running sandboxes are not restarted or reconfigured.

Settings uses `LocalBackend::managed_config()` to identify administrator-owned fields by sparse key presence, including explicit `null`, false, and values equal to user defaults. These values appear as borderless text with a neutral lock icon and a Set by administrator tooltip; creation uses the same presentation for managed CPU/memory selectors. Hover a field to see whether it comes from the SDK default, user config, or managed policy. Configuration is observed every two seconds while Settings or sandbox creation is open; newly managed fields update and lock while unrelated drafts are retained. Invalid policy makes the controls unavailable and prevents creation until it can be verified. Entering Settings also reloads configuration when no unsaved draft exists; Reload explicitly discards edits. Saving checks current managed policy again and rejects stale policy or user-file edits. The app never writes `managed.json`.

Storage paths appear under Settings → Storage → Folders, with an Open folder action for each existing directory. Only policy-owned paths carry the Set by administrator label. Runtime version and installation information live under This device. There is no catch-all Configuration details section. Bundled runtime paths, the local backend choice, and `/workspace` are selected by the desktop rather than exposed as misleading editable global defaults. Registry/proxy credentials are never rendered. Dedicated editors for those settings, storage relocation, and metrics-registry resizing remain unimplemented. Theme controls remain in the sidebar.


The crate inherits the workspace version and root lockfile. It is not published to crates.io. Runtime discovery requires an explicit matching runtime pair, never a command found on `PATH` or an ambient cloud profile.

Only one desktop process may own a window per operating-system user. Live builds, preview builds, and copies in other folders share the same OS-backed lock, independent of `MSB_DESKTOP_HOME`. A second launch requests that the current window be restored and focused, then exits before creating a runtime or window. Focus is subject to the window manager's focus-stealing rules. Ownership releases automatically on exit or crash; lock failures prevent startup rather than opening another window. Quit and relaunch older builds to adopt this behavior.

The Volumes page lists directory and disk volumes from the local catalog. Use + to create a named directory volume; click a row to browse its folders and preview UTF-8 text files up to 1 MiB. The browser is read-only, stays within the selected volume through the SDK, and works without a running sandbox. Opened files use a distinct viewer panel: Markdown has rendered Preview and Source modes, recognized code extensions use syntax highlighting, and other text stays plain. Source text supports selection and copying while edit actions are rejected. Markdown parsing is cached per loaded file. Embedded images are shown as alternative text, raw HTML is not executed, and only explicitly clicked HTTP(S) links can open the system browser. Links and special files are listed but not opened. Disk volumes must be browsed from a sandbox where they are mounted; disk creation and attachment controls are not yet exposed.

## Run and package

Build `msb` and its embedded guest agent from this checkout using `just build-msb` (see the root development guide). Prepare a runtime directory containing `bin/msb` (`msb.exe` on Windows) and `lib/libkrunfw.5.dylib` on macOS, `lib/libkrunfw.so.5` on Linux, or `lib/libkrunfw.dll` on Windows. Firmware must match the repository's pinned firmware version. On macOS, `just build-msb` signs the runtime with the required hypervisor entitlements.

```sh
export MSB_DESKTOP_RUNTIME_DIR=/absolute/path/to/prepared/runtime
cargo run -p microsandbox-desktop --profile ci --locked

# macOS: packages this runtime alongside the desktop and checks the version.
MSB_DESKTOP_PROFILE=ci ./crates/desktop/scripts/bundle-macos.sh
```

Open `crates/desktop/build/Microsandbox.app`. The bundle locates its runtime under `Contents/Resources/runtime`; an unpackaged Linux/Windows binary looks in the adjacent `runtime/` directory. Packaging requires Python 3. The default window is 1120 × 680, with a 900 × 600 minimum. A mismatched or missing runtime produces a connection error rather than sample data.

For design work without a runtime, explicitly opt into the in-memory preview:

```sh
cargo run -p microsandbox-desktop --profile ci --locked -- --preview

# Open Settings with example administrator-controlled fields; no config files are changed.
cargo run -p microsandbox-desktop --profile ci --locked -- --preview-managed
```

## Validation

```sh
MSB_DESKTOP_PROFILE=ci ./crates/desktop/scripts/check.sh
RUSTDOCFLAGS='-D warnings' cargo doc -p microsandbox-desktop --profile ci --locked --no-deps --document-private-items
MSB_DESKTOP_RUNTIME_DIR=/absolute/path/to/prepared/runtime ./crates/desktop/scripts/e2e.sh
```

The E2E script creates an isolated temporary catalog. It verifies that saved global defaults reach new VMs and that editing defaults leaves a running guest intact. It also tests standalone image pull/deletion, protection for images in use, real Linux guest execution, file creation/editing, duplicate/traversal rejection, pause/resume, checkpoint restore, live fork, persistence across stop/start and catalog reopen, selected HTTPS access, denied network access, and bounded console output. It stops/removes only its own VMs and retains the temporary directory for diagnostics. Ordinary tests do not start VMs.

## Project layout

```text
bin/main.rs          Entry point
lib/
  bootstrap.rs       Window, renderer, and fonts
  app/               State, messages, live dispatch, preview actions, shortcuts
  runtime/           Explicit local SDK backend, owned operations, VM E2E test
  shell/             Page routing, sidebar, and window layout
  domain/            Display models and policies
  preview/           Explicit design-mode sample data
  pages/             Read-only page construction
  dialogs/           Forms and modal chrome
  components/        Shared controls, icons, typography, layout
  theme.rs           Color and font tokens
assets/              Fonts and SVGs with licenses
packaging/macos/     Bundle metadata
scripts/             Checks, real VM test, macOS packaging
docs/                Architecture and historical design notes
```

See [architecture](docs/architecture.md) for module ownership and [design history](docs/design-history.md) for earlier UI iterations.

## Shortcuts

Use Command on macOS and Control elsewhere.

| Shortcut | Action |
| --- | --- |
| ⌘K | Search |
| ⌘N | New sandbox |
| ⌘⇧B | Switch sandbox |
| ⌘0 | All sandboxes |
| ⌘1–6 | Overview, Terminal, Files, Checkpoints, Access, Logs |
| ⌘7–9 | Images, Volumes, Settings |
| ⌘\\ | Collapse or expand sidebar |
| ⌘⇧L / D / S | Light, Dark, System appearance |
| Escape | Close dialog |

File browsers offer downloads beside each file and a toolbar action for all regular files in the current folder (non-recursive). Downloads stream through the SDK into the device Downloads folder, including binary and large files. Existing files are preserved with numbered filenames; incomplete transfers are not published. The sandbox editor downloads the saved file, not unsaved edits. Design preview downloads explain that a runtime connection is required.
