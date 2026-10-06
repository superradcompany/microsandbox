# Microsandbox Desktop

A Rust/Iced desktop preview for managing local sandboxes. Uses the tiny-skia CPU renderer, bundled Geist fonts, and light, pitch-black, and system themes.

**This is an in-memory prototype.** Sandbox actions, files, metrics, access rules, and terminal commands use sample data. No VMs, host shell commands, real credentials, or network connections are created. Closing the app resets the samples.

The crate inherits the repository's workspace version and uses the root `Cargo.lock`. It is not published to crates.io. The macOS bundle reads its version from Cargo.

## Run

Run Cargo commands from the repository root or this directory. Run the scripts below from `crates/desktop`.

```sh
cargo run -p microsandbox-desktop --release --locked
```

On macOS, `run.command` runs the same command. To generate a native app bundle:

```sh
./scripts/bundle-macos.sh
```

Open `build/Microsandbox Preview.app`. Bundling requires Python 3. The default window is 1120 × 680, with a 900 × 600 minimum.

## Develop

```sh
./scripts/check.sh
```

This checks formatting, lints all targets, runs the workflow tests, and builds the release executable. Set `MSB_DESKTOP_PROFILE=ci` for the faster CI profile; the bundle script accepts the same override. If you use `just`, the equivalent commands are `just run`, `just check`, `just fmt`, `just build`, and `just bundle`.

## Project layout

```text
bin/main.rs           Entry point
lib/
  lib.rs              Module declarations and application entry export
  bootstrap.rs        Window, renderer, and bundled fonts
  app/                State, messages, routes, updates, and shortcuts
  shell/              Window layout, tabs, routing, and sidebar
  domain/             Sandbox types and policies, independent of Iced
  preview/            Sample data and simulated command responses
  pages/              One module per page
  dialogs/            Dialog content by workflow and a shared frame
  components/         Buttons, fields, sections, text, and icons
  theme.rs            Colors, fonts, and cached Iced themes
  workflow_tests.rs   Behavior checks through the application update loop
assets/               Bundled fonts and icons, including licenses
packaging/macos/      Source files for the macOS app bundle
scripts/              Repeatable checks and packaging
docs/                Architecture and historical design notes
build/                Generated local app bundle (ignored)
screenshots/          Local visual references (ignored)
```

See [architecture](docs/architecture.md) for ownership and extension rules. Earlier UI iterations and validation notes are preserved in [design history](docs/design-history.md).

## Shortcuts

Use Command on macOS and Control elsewhere.

| Shortcut | Action |
| --- | --- |
| ⌘K | Search and command palette |
| ⌘N | New sandbox |
| ⌘⇧B | Switch sandbox |
| ⌘0 | All sandboxes |
| ⌘1–6 | Overview, Terminal, Files, Checkpoints, Access, Logs |
| ⌘7–9 | Images, Volumes, Settings |
| ⌘\\ | Collapse or expand sidebar |
| ⌘⇧L / D / S | Light, Dark, System appearance |
| Escape | Close dialog |

The sample console recognizes `pwd`, `ls`, `whoami`, `python main.py`, and `clear`. It is not a terminal emulator or PTY.
