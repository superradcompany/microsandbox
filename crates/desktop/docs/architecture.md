# Architecture

The desktop lives in `crates/desktop` as one member of the Microsandbox Cargo workspace. It inherits the workspace version and root lockfile, with `bin/main.rs` as the executable entry point and `lib/lib.rs` as the module root. The structure takes its main conventions from msb-cloud: clear ownership, focused modules, small entry points, explicit exports, shared presentation components, and repeatable developer commands. It does not reproduce the cloud's services, databases, deployment system, or crate graph.

## Ownership

| Area | Owns |
| --- | --- |
| `instance.rs` | Per-user OS lock and coalesced activation requests, shared across live and preview builds |
| `bootstrap.rs` | Iced startup, window defaults, renderer settings, embedded fonts |
| `app/state.rs` | Session state and initial preferences |
| `app/message.rs`, `routes.rs` | Events, pages, and dialogs |
| `app/update.rs`, `live.rs` | Message dispatch, serialized runtime requests, result reconciliation |
| `runtime/` | Explicit local SDK scope, runtime version/path checks, real VM operations |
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

The default app connects to a local runtime. `--preview` explicitly selects the isolated sample reducer. The live reducer intercepts all runtime actions before preview handlers run. It captures owned requests, permits only one operation at a time, and reconciles authoritative results through Iced messages. Views perform no I/O. An empty catalog is valid.

Each operation runs inside `with_backend` using the captured `LocalBackend`. The desktop has a dedicated data directory and config path. It verifies the bundled executable version and resolved runtime paths before opening the database; missing artifacts and conflicting runtime overrides fail visibly. OCI input uses the explicit OCI builder to prevent an image field from being interpreted as a host filesystem path.

Creation adds `/workspace` before boot and creates a detached VM. Closing the app leaves completed VMs running. File contents are read on demand with a streaming size bound; new-file creation uses guest noclobber semantics. The command console has a timeout and output bound. Checkpoint display names are separate from their stable restore references. Host-backed resources are never automatically inherited into a fork or restore.

## Adding a feature

1. Put a new page in `pages/`, or dialog content in the relevant `dialogs/` module.
2. Add the route and message variants, then wire the shared router or modal frame.
3. Implement state changes in the relevant application handler. Keep validation with the operation it protects.
4. Reuse shared components and theme values. Add assets through `components/icons.rs`.
5. Check the workflow at the update boundary, then inspect the rendered UI in both themes.

Keep module roots limited to declarations and explicit exports. Prefer a focused file per responsibility; roughly 300 lines is a useful review signal, not a reason to create arbitrary wrappers. Keep crate-private visibility unless a wider API is needed. Avoid speculative traits, extra crates, or placeholder backend layers.

## Interaction contracts

Preserve the widget IDs used by focus and scroll tasks: `main`, `files`, `terminal-input`, `terminal-output`, `search`, `sandbox-list-search`, and `dialog-name`. The Files, Terminal, and Logs pages fill the remaining height and scroll their contents internally. Other pages use the shell's vertical scroll area. Page containers fill the width remaining beside the sidebar, including when it collapses. Keep inputs and buttons compact; do not cap the whole page width or stretch form rows to fill the window height.

Summary/settings groups use one subtle outline around their heading, action, and contents. Data lists use aligned rows and dividers. Access uses one outlined Permissions group. Use pencils for edits, plus signs for creation, arrows/chevrons for navigation, the gear for Settings, and the hamburger for the sidebar. Icon-only controls require descriptive tooltips.

## Validation and generated files

`./scripts/check.sh` runs formatting, Clippy on all targets, workflow tests, and a release build. The workflow tests were run before and after the structural refactor; they cover creation validation, paused/stopped memory behavior, checkpoint restoration and host-access inheritance, atomic access validation, and files in the simulated console.

`packaging/macos/Info.plist` is source; `build/Microsandbox.app` is generated. The bundle script respects Cargo's configured target directory. Font and icon files remain embedded and keep their licenses. Local screenshots and Cargo outputs are ignored. The lockfile stays checked in, and builds use `--locked`.

The app currently has no persistent appearance settings. An opt-in real VM test exercises the runtime adapter separately from design-preview tests. PTY behavior is not implemented; native Linux and Windows execution still need platform validation.

## Runtime integration and releases

The macOS bundle packages an explicitly supplied matching runtime pair. Prepare that pair from the same checkout as the desktop. The script checks versions and signs the nested runtime; the app checks versions again at startup. Automated distribution, signing identities, notarization, and Windows/Linux installers remain future work. Desktop CI checks source builds and documentation; VM E2E and packaging run explicitly on supported development hosts.

Root Cargo commands preserve the existing default workspace members. Select `-p microsandbox-desktop` to build this app. Explicit `--workspace` commands also include the desktop and may require platform GUI build dependencies. CLI and SDK package builds do not depend on Iced. Desktop checks run separately in `.github/workflows/desktop.yml` on Linux, macOS, and Windows; the runtime Clippy, documentation, and release-bump check jobs exclude this crate, and runtime test jobs select their packages explicitly.

Image downloads use the shared `microsandbox-image` registry and its progress stream, with the SDK backend supplying registry credentials, TLS settings, disk defaults, and catalog persistence. Creation, restore, and fork use the SDK creation-progress APIs. A watch channel coalesces UI updates; the operation result alone determines completion. Unknown totals use an animated indeterminate bar. Deletion uses `Image::remove` without force.

Catalog pages (Sandboxes, Images, Volumes, Files, and Checkpoints) use the shared table components for outlines, headings, row insets, dividers, empty states, and navigation. Files keeps its heading fixed while its rows scroll. Detail summaries and settings use sections instead of table columns.
