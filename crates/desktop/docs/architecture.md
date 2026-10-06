# Architecture

The desktop lives in `crates/desktop` as one member of the Microsandbox Cargo workspace. It inherits the workspace version and root lockfile, with `bin/main.rs` as the executable entry point and `lib/lib.rs` as the module root. The structure takes its main conventions from msb-cloud: clear ownership, focused modules, small entry points, explicit exports, shared presentation components, and repeatable developer commands. It does not reproduce the cloud's services, databases, deployment system, or crate graph.

## Ownership

| Area | Owns |
| --- | --- |
| `bootstrap.rs` | Iced startup, window defaults, renderer settings, embedded fonts |
| `app/state.rs` | Session state and initial preferences |
| `app/message.rs`, `routes.rs` | Events, pages, and dialogs |
| `app/update.rs` | Message dispatch, lifecycle and session transitions |
| `app/forms.rs`, `actions.rs` | Dialog prefill, validation, and applying preview changes |
| `app/search.rs`, `shortcuts.rs` | Filtering, command palette entries, key handling, subscriptions |
| `shell/view.rs`, `sidebar.rs` | Main shell, page routing, tabs, scroll bounds, sidebar |
| `domain/` | Sandbox/checkpoint data, statuses, network modes, filters; no Iced imports |
| `preview/` | Seeded sandboxes/files/images and simulated console output; no process or network I/O |
| `pages/` | Read-only view construction for each page |
| `dialogs/` | Read-only dialog content; `frame.rs` owns titles, errors, and modal chrome |
| `components/` | Shared controls and section styles; one place for icon assets/tooltips |
| `theme.rs` | Palette, typography tokens, cached Iced themes |

Views read `App` and emit `Message` values. Only the application handlers change session state. Page and dialog files use `impl App` blocks for convenient access without owning state or performing I/O. The update loop delegates larger operations to focused handlers. Models do not depend on presentation.

The preview is intentionally explicit. Sample data and commands belong in `preview/`; lifecycle and form actions in `app/` still mutate the in-memory model. This refactor does not introduce a real runtime boundary or claim production isolation. When runtime integration is added, introduce an adapter at that actual I/O boundary and return results through messages; do not execute host or sandbox operations from views.

## Adding a feature

1. Put a new page in `pages/`, or dialog content in the relevant `dialogs/` module.
2. Add the route and message variants, then wire the shared router or modal frame.
3. Implement state changes in the relevant application handler. Keep validation with the operation it protects.
4. Reuse shared components and theme values. Add assets through `components/icons.rs`.
5. Check the workflow at the update boundary, then inspect the rendered UI in both themes.

Keep module roots limited to declarations and explicit exports. Prefer a focused file per responsibility; roughly 300 lines is a useful review signal, not a reason to create arbitrary wrappers. Keep crate-private visibility unless a wider API is needed. Avoid speculative traits, extra crates, or placeholder backend layers.

## Interaction contracts

Preserve the widget IDs used by focus and scroll tasks: `main`, `files`, `terminal-input`, `terminal-output`, `search`, `sandbox-list-search`, and `dialog-name`. The Files, Terminal, and Logs pages fill the remaining height and scroll their contents internally. Other pages use the shell's vertical scroll area.

Summary/settings groups use one subtle outline around their heading, action, and contents. Data lists use aligned rows and dividers. Access uses one outlined Permissions group. Use pencils for edits, plus signs for creation, arrows/chevrons for navigation, the gear for Settings, and the hamburger for the sidebar. Icon-only controls require descriptive tooltips.

## Validation and generated files

`./scripts/check.sh` runs formatting, Clippy on all targets, workflow tests, and a release build. The workflow tests were run before and after the structural refactor; they cover creation validation, paused/stopped memory behavior, checkpoint restoration and host-access inheritance, atomic access validation, and files in the simulated console.

`packaging/macos/Info.plist` is source; `build/Microsandbox Preview.app` is generated. The bundle script respects Cargo's configured target directory. Font and icon files remain embedded and keep their licenses. Local screenshots and Cargo outputs are ignored. The lockfile stays checked in, and builds use `--locked`.

The app currently has no persistent settings or migration format. Tests and visual checks do not establish real VM, PTY, or cross-platform runtime behavior.

## Runtime integration and releases

The current application is an in-memory preview; its package version follows the runtime, but it does not yet bundle or invoke a runtime. Runtime integration must build and package the app and runtime from the same release commit, use the bundled runtime explicitly, and update them together. Installed-bundle smoke tests must verify that pairing before desktop releases are enabled.

Root Cargo commands preserve the existing default workspace members. Select `-p microsandbox-desktop` to build this app. Explicit `--workspace` commands also include the desktop and may require platform GUI build dependencies. CLI and SDK package builds do not depend on Iced. Desktop checks run separately in `.github/workflows/desktop.yml` on Linux, macOS, and Windows; the runtime Clippy and documentation jobs exclude this crate, and runtime test jobs select their packages explicitly.
