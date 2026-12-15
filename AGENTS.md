# AGENTS.md

These instructions are only for agents contributing changes to this repository.
Do not apply them to other repositories or to general agent behavior outside this contribution workflow.

## Scope

- Follow these guidelines when editing code, docs, tests, examples, CI, or release files for microsandbox.
- Prefer repository conventions over generic agent habits. When unsure, inspect nearby files and match their style.
- Do not create branches, commit, push, tag, publish, or open pull requests unless the human explicitly asks.
- Check `git status --short --branch` before making changes. Do not overwrite or revert user work unless explicitly asked.

## Project Map

- `sdk/rust` is the public Rust SDK crate; `sdk/python`, `sdk/node-ts`, `sdk/go`, and `sdk/ruby` contain the language SDKs and native bindings.
- `crates/cli` contains the `msb` CLI, and `crates/runtime` contains VM runtime integration.
- `crates/filesystem`, `crates/image`, `crates/network`, `crates/db`, `crates/migration`, `crates/metrics`, `crates/metrics-collector`, `crates/protocol`, `crates/utils`, and `crates/vsock` are shared internal crates.
- `crates/testing` contains shared test initialization, macros, and utilities.
- `packages/agent-client` and `packages/control-client` provide agent and host-control clients; `packages/protocol-client` supplies shared framing/transport primitives, and `packages/microsandbox-types` supplies shared types and contracts. These packages have Rust and TypeScript implementations. `packages/protocol-fixtures` contains cross-language protocol fixtures and checks.
- `crates/agentd` is the in-guest agent. It is a workspace member; the musl guest binary that ships in releases is built separately.
- `docs/` contains the documentation site, including usage guides in `docs/how-to/`, version migration guides in `docs/migrations/`, repair guides in `docs/repairs/`, and CLI/SDK references. Keep docs in sync with user-facing behavior.
- `examples/` contains runnable examples. Add new example projects only when requested or clearly required by the contribution.
- `.agents/skills/` contains repository-specific agent skills. `.github/`, `scripts/ci/`, and `scripts/smoke/` contain CI workflows, automation, and validation tooling.
- `packaging/` contains Docker and Windows package assets.
- `mcp/` and `skills/` are submodules related to agent integrations; `vendor/libkrunfw` is the kernel firmware submodule.

High-level repository layout (not exhaustive). Confirm paths against the checked-out revision before editing; submodule contents have their own layouts.

```text
.
|-- .agents/skills/
|-- .github/
|   |-- actions/
|   `-- workflows/
|-- AGENTS.md
|-- Cargo.toml
|-- Cargo.lock
|-- COMPATIBILITY.md
|-- DEVELOPMENT.md
|-- Dockerfile.agentd
|-- GUIDELINES.md
|-- justfile
|-- msb-entitlements.plist
|-- assets/
|-- crates/
|   |-- agentd/
|   |-- cli/
|   |-- db/
|   |-- filesystem/
|   |-- image/
|   |-- metrics/
|   |-- metrics-collector/
|   |-- migration/
|   |-- network/
|   |-- protocol/
|   |-- runtime/
|   |-- testing/
|   |   |-- init/
|   |   |-- macros/
|   |   `-- utils/
|   |-- utils/
|   `-- vsock/
|-- docs/
|   |-- api-reference/
|   |-- changelog/
|   |-- cli/
|   |-- cloud/
|   |-- enterprise/
|   |-- getting-started/
|   |-- how-to/
|   |-- images/
|   |-- migrations/
|   |-- networking/
|   |-- observability/
|   |-- operations/
|   |-- repairs/
|   |-- sandboxes/
|   |-- sdk/
|   |-- security/
|   `-- troubleshooting/
|-- examples/
|   |-- python/
|   |-- rust/
|   `-- typescript/
|-- mcp/
|-- packages/
|   |-- agent-client/
|   |-- control-client/
|   |-- microsandbox-types/
|   |-- protocol-client/
|   `-- protocol-fixtures/
|-- packaging/
|   |-- docker/
|   `-- winget/
|-- scripts/
|   |-- ci/
|   `-- smoke/
|-- sdk/
|   |-- go/
|   |-- node-ts/
|   |-- python/
|   |-- ruby/
|   `-- rust/
|-- skills/
`-- vendor/
    `-- libkrunfw/
```

## Design Principles

- Before making or continuing a change that may introduce a regression, breaking change, or backward-compatibility risk identified below, stop and alert the human with the likely impact and affected workflows.
- Keep changes narrowly scoped to the requested behavior. Avoid drive-by refactors, unrelated formatting, or dependency churn.
- Treat sandbox isolation, host filesystem access, networking, and secret handling as security-sensitive. Validate inputs at boundaries and avoid exposing host paths, credentials, or ambient privileges.
- For public APIs, keep the Rust SDK, CLI, Python SDK, Node SDK, Go SDK, docs, and examples consistent when they describe the same capability.
- Prefer explicit errors with useful context over silent fallbacks.

## Protected Sandbox Storage

Only `sbx/guest-state/` is exported as `/.msb`. Keep host journals, checkpoint stores, disk staging, and launch credentials outside that subtree. Guest-state contents remain untrusted: host readers must be bounded and reject symlinks/reparse points; host writers must not reuse guest-controlled links. Never add a compatibility alias that exposes host authority to the guest.

The protected-layout security exception requires patched SDKs/CLIs and a runtime advertising `protected_guest_state`. Preserve catalog admission, lifecycle ownership, migration recovery records, and downgrade refusal; do not restore insecure legacy fallback behavior.

Keep legacy migration gates off new and already-ready storage paths. Never infer macOS maintenance safety from one home's catalog or automatically set the operator's legacy-writer confirmation.

## Host Path Handling

- For every path input, identify whether it belongs to the local host, a remote backend, or the guest before resolving it. Never resolve cloud or guest paths against the SDK client's working directory.
- Resolve local host paths against their documented base once, before deferred use or persistence. Retained handles and asynchronous operations must reuse that resolved path, including their final writes. Sandbox and SDK configuration-file inputs use the contributing file's directory, including managed SDK settings.
- Making a path absolute must preserve its symlink policy. Do not substitute filesystem canonicalization or collapse parent components across symlinks without reviewing the behavior change.
- Preserve existing persisted relative paths and their legacy startup/resource-inheritance behavior. They have no reliable original base unless it was saved: do not reject, migrate, prompt about, or rewrite them during restart. Capture absolute host inputs only for new sandboxes, including new restore/branch children, without modifying their source sandbox.
- Path changes need regression coverage with different creation and consumption directories, plus missing targets and symlinks where applicable. Change process cwd only inside an isolated test subprocess. Review sandbox mounts, rootfs paths, TLS files, backend storage roots, snapshots, transfers, and generated commands when adding a new path input.

## Protocol Shape Freeze (Hard Rule)

The wire protocols — **guest `agentd`**, **host `control`**, and **local `supervisor`** — are high-risk cross-version boundaries. Treat any edit to their framing, message types, flags, or payload struct shapes as a red-alert change:

- **Stop before editing protocol shapes.** Do not add, remove, rename, retype, or repurpose fields on existing wire structs (`crates/protocol/`, `packages/*-client/`, `crates/agentd/`, `crates/runtime/lib/runner/control/`, or supervisor IPC/protocol types) without explicit human approval first.
- **Evolution must be additive and generation-bumped.** Add new capabilities as new message types (or explicitly generation-gated additive contracts) with a bumped protocol generation and send-side capability check. Do not piggyback sandbox-wide or workaround flags onto per-operation messages (such as `ExecRequest`, `Ready`, or `GuestBootstrap`) just because `#[serde(default)]` makes them parseable.
- **Release candidates (`v*-rc.*`) are shipped contracts.** Never assume a protocol field is "unreleased" based only on stable tags on `main`. Check `git tag --contains <commit>` across all tags, including `v*-rc.*` tags on release branches. Never delete or reshape a field that has appeared in any `v*` or `v*-rc.*` tag without explicit human sign-off.
- **Review agents must flag protocol mutations early.** Any PR that removes, renames, or retypes a protocol field, mutates a core payload shape without a generation bump, or deletes a field present in any `v*` or `v*-rc.*` tag is a blocking `[P1]` finding — never rubber-stamp it as safe.
- **Keep payload snapshots in sync.** `crates/protocol/tests/schema_snapshot.rs` freezes message types and generations, and `crates/protocol/tests/payload_schema_snapshot.rs` freezes core payload field shapes; never silently re-bless either snapshot without calling out the exact wire change for human review.

## Backward Compatibility Review

Backward-compatibility detection is a required part of working on this project. Surface potential compatibility breaks before making or continuing the affected change.

The review's immediate goal is proactive detection and reporting, not automatically implementing compatibility fixes. Do not silently add compatibility layers, migrations, legacy codecs, fallback paths, or downgrade behavior. When a material risk is found, explain the affected releases, components, persisted artifacts, users or workflows, the likely failure mode, and the available options; then wait for human direction as required by the Design Principles above.

SDK-to-`msb` compatibility is required in both directions for future changes:

- Newer SDKs must continue to work with older `msb` binaries for existing supported workflows.
- Newer `msb` binaries must continue to work with older SDKs for existing supported workflows.
- Apply this requirement to every language SDK and the complete SDK/runtime interaction, including binary resolution, launch arguments and JSON, inherited descriptors, startup responses, control and agent protocols, and shared persisted state. Compatibility with an already-running agent alone does not establish launch compatibility.
- A new feature unavailable in an older peer must be detected and produce a clear unsupported-feature or upgrade-required error, or use an explicitly approved fallback. It must not silently lose requested behavior or break unrelated existing functionality.
- Do not assume matching package versions or bundled binaries satisfy this requirement. Review independently installed runtimes, including those resolved from `MSB_HOME`, and use cross-version tests or historical fixtures for affected boundaries; same-version tests alone are insufficient evidence.

### Launch compatibility must survive version bumps

Package versions identify releases; they are not launch-protocol versions. Do not require SDK/runtime package-version equality, or reject a peer solely because its patch or minor version differs. For example, a v0.8.x SDK must retain supported workflows with v0.7.x runtimes. The historical v0.6.x test matrix is a minimum coverage floor, not permission to leave intervening release lines unsupported.

- Select a mutually supported launch protocol and check the capabilities required by the requested operation. Do not equate a `modern` or `machine` entry point with support for every feature in the current build.
- Reject a genuinely unsupported feature specifically, before mutation, without blocking unrelated supported operations. Never silently discard security settings, required backing, resource limits, or caller intent to make a peer appear compatible.
- Where older peers cannot advertise capabilities, use only documented, validated historical contracts. Do not remove a version guard without auditing the encoding and feature assumptions it protected, and do not spoof a runtime's version to bypass a released client's guard.
- Treat version bumps, including patch bumps with no protocol edits, as compatibility changes requiring checks. Before merging a bump or publishing a release, test the candidate SDK against actual released runtimes and actual released SDKs against the candidate runtime. Include the immediately preceding supported release line and representatives at protocol/capability boundaries; record exact versions and results.
- Cross-version tests must cover launch, execution, stop/restart, cleanup, and retained data, plus explicit unsupported-feature cases. Same-version tests, mocked version strings, a successful capability probe, or attachment to an already-running sandbox do not establish launch compatibility.
- A version-only refusal of a supported workflow is a compatibility regression, not a successful safety test. Do not make CI green by excluding that pairing, changing the assertion to accept refusal, or narrowing the support matrix without explicit human approval. If the rejecting check is already shipped in an older client, report that direction separately and keep it visible as unresolved; fixing the candidate SDK does not repair installed old clients.

Bidirectional SDK/runtime compatibility does not mean freezing the shared catalog at the oldest installed or running version. Newer SDKs and CLIs may apply validated catalog upgrades while older VM runtimes remain running. Do not add a blanket "stop all sandboxes before upgrading" gate or preserve an old catalog solely because an older runtime is present. Distinguish an older VM process continuing its database writes from an older SDK/CLI reopening the catalog and running its own schema-admission checks; test and report these separately rather than treating one as evidence for the other.

For online catalog upgrades, preserve migration serialization, transaction safety, recovery journals, and active maintenance leases. Evaluate the actual SQL and persisted-data contracts used by older runtimes; neither an additive-looking migration nor a version difference alone proves safety or incompatibility. Live tests must exercise an older VM across the upgrade, verify retained execution and data, and cover new-SDK launch, control, restart, and cleanup through older runtimes. If a concrete incompatible migration is found, report that specific conflict for a decision rather than reintroducing a blanket compatibility blocker.

If a proposed change may violate either direction, flag it before implementation and wait for human direction; this requirement does not authorize silently building adapters or choosing a breaking change. Any exception or change to the supported compatibility horizon requires explicit human direction. The known v0.6.9 ↔ v0.6.10 launch incompatibility is an accepted historical exception and must not be repaired as part of unrelated work. It does not exempt future changes from this review or requirement.

By explicit user direction on 2026-09-13, the historical SDK/runtime compatibility target for this work is v0.6.x, with v0.6.0 as the floor, against the current implementation candidate in both directions. Releases older than v0.6.0, including all v0.4.x and v0.5.x releases, are excluded from required compatibility. Preserve their historical results as diagnostic evidence. This supersedes the earlier exact-v0.5.0 exclusion. Existing codecs and capability gates are not removed or changed by this scope decision. The known v0.6.9 ↔ v0.6.10 exception remains unchanged; other v0.6.x failures are not waived.

Before changing an existing cross-version boundary, determine:

- What older component, binary, sandbox, or persisted state may interact with the change.
- Which side is the old producer or consumer.
- Whether failure would be a clean refusal, loss of functionality, stranded state, silent misinterpretation, data loss, or possible corruption.
- Whether the repository has a fixture or test using an actual older artifact or binary, rather than only same-version round trips.

Always perform this review when a change affects any of these areas:

- Host-to-guest framing, message names, flags, IDs, payload fields, version negotiation, bootstrap, or lifecycle handshakes.
- Unix sockets, Windows named pipes, path hashing, relay routing, control messages, inherited file descriptors, signals, or process-launch JSON.
- SQLite schemas, migration history, persisted configuration, downgrade behavior, journals, leases, or runtime recovery state.
- ext4, EROFS, VMDK, OCI layers, filesystem metadata, device IDs, mount tags, block paths, or other on-disk formats.
- Snapshots, archives, manifests, canonical serialization, digests, parent identities, filenames, or atomic publication order.
- Cache keys, materializer ABIs, layer ordering, whiteouts, hardlinks, xattrs, or content-addressed storage.
- The runtime, agentd, libkrun, firmware, kernel patches, virtio devices, shared-memory layouts, or package-version coupling.
- Network address derivation, MACs, interface names, DNS aliases, published ports, TCP/UDP behavior, vsock, SSH, or SFTP behavior.
- Heartbeats, boot errors, metrics, logs, lock files, runtime directories, or other files consumed across process or release boundaries.

Check each applicable compatibility direction:

1. A new host interacting with an old running sandbox and old agentd.
2. A new release opening an existing `MSB_HOME` and its database.
3. A new release reading old disks, snapshots, archives, caches, and filesystem metadata.
4. An older release encountering state written by the new release, including downgrade refusal behavior.
5. Exported artifacts moving between releases, platforms, or architectures.
6. Independently running components from different releases communicating during an upgrade.
7. A newer SDK launching and operating an older `msb` binary.
8. An older SDK launching and operating a newer `msb` binary.

Treat stable strings, numeric constants, paths, hashes, serialized field details, ordering guarantees, timing, and error interpretations as compatibility-sensitive even when they are not part of the public API.

For changes affecting persisted data or cross-version communication, read [COMPATIBILITY.md](COMPATIBILITY.md) before implementation. Follow its contract-version naming, module ownership, migration, and validation guidelines.

- Follow [compatibility code organization](COMPATIBILITY.md#compatibility-code-organization): keep previous-format adapters under the owning component’s `compat/v<major>_<minor>_<patch>/`, named for the release that introduced the format. Keep storage formats with storage, saved-config conversion with the DB, and launch contracts with the runtime.
- Keep current types and shared migration validation, locking, capture, publication, and recovery outside versioned adapters. Decoding legacy metadata never authorizes its file references or bypasses security capability checks.

## Path Handling

- Every relative path must have an explicit base directory. Never rely on the working directory at the time of eventual use.
- Resolve CLI paths against the invocation directory, config-file paths against the config file’s directory, and SDK paths against a documented base.
- Capture that base and resolve host paths before spawning asynchronous work or passing them to another process.
- Persist absolute host paths when they reference a fixed local resource that must remain the same across restarts.
- Distinguish host paths, guest paths, volume-relative paths, and resource identifiers. Do not apply host-path normalization to all strings.
- Making a path absolute, collapsing `..`, and resolving symlinks are different operations. Choose deliberately; they can select different destinations.
- Use structured path fields internally. Avoid concatenating paths into delimiter-separated strings that become ambiguous with valid filenames.
- Return explicit errors when resolution fails. Never silently substitute another directory or panic.
- Enforce filesystem containment during the operation, accounting for symlinks and concurrent changes. String-prefix checks alone are insufficient.
- Centralize path-resolution rules so CLI, SDK, and background execution cannot drift.

For path-related changes, test creation in directory A followed by use from directory B, plus relevant symlink, `..`, missing-path, and platform-specific cases. Assert the exact file or directory accessed—not just whether the operation succeeded.

## Rust Layout And Style

Follow [GUIDELINES.md](GUIDELINES.md) for the full repository coding guidelines (type-owned APIs over loose free functions, early returns, standard traits, naming, comments, structured logging, and cross-language conventions). The layout summary below highlights the structural conventions enforced across Rust crates:

- Most Rust crates use `lib/lib.rs` for library code and `bin/main.rs` for binaries. Keep using those paths for new crate entries unless the surrounding crate already does something different.
- When adding a new library or binary target, declare the path explicitly in `Cargo.toml`:

```toml
[lib]
path = "lib/lib.rs"

[[bin]]
name = "example"
path = "bin/main.rs"
```

- Keep crate roots and module roots thin. `lib.rs` and `mod.rs` should declare modules, crate attributes, and exports only. Put implementation in leaf modules such as `sandbox/config.rs`, `policy/types.rs`, or `commands/run.rs`.
- File order should be:
  1. Module docs and crate/file attributes, such as `//! ...` and `#![warn(missing_docs)]`.
  2. `use` imports.
  3. Sectioned items.
- Group imports by origin, separated by blank lines: standard library first, external crates second, then `crate::` and `super::` imports.
- Do not put `use` statements inside sections unless there is a narrow local reason, such as a test module import.
- Strongly prefer importing types at the top of the file or test module over spelling out full module paths in signatures, patterns, and function bodies. Use an import alias for name collisions; keep qualified paths when they meaningfully clarify an otherwise ambiguous name.
- Use the exact section delimiter shown below. Do not invent alternate Markdown-style, shorter, or decorative section headers.
- Include only sections that contain items. Do not add empty sections just to satisfy the full order.
- Organize Rust files with these section headers, in this order when applicable:

```rust
//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

//--------------------------------------------------------------------------------------------------
// Macros
//--------------------------------------------------------------------------------------------------

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------
```

- Re-Exports comes before Tests: `clippy::items_after_test_module` (warn by default) rejects any item after the test module, so a file that both re-exports and has tests cannot put the re-exports last.
- Aggregator files that only expose modules and public items may use `Exports` instead of `Re-Exports` when matching existing files.
- Use qualified section labels only to split large sections into obvious groups, for example `Types: Identifiers`, `Functions: Handlers`, or `Functions: Helpers`.
- Do not create a qualified section for one or two items unless the surrounding file already uses that pattern.
- Put constants and statics under `Constants`.
- Put `struct`, `enum`, `trait`, and `type` definitions under `Types`.
- Put inherent `impl Type` blocks under `Methods`, directly after the related type definitions when practical.
- Put `impl Trait for Type` blocks under `Trait Implementations`.
- Put free functions under `Functions`. If a free function is only used by one public function, place it later in `Functions: Helpers`.
- Put macros under `Macros`, not near the call site.
- Put unit tests under `Tests`, usually as `#[cfg(test)] mod tests`. Keep test-only helpers in the same section.
- Put public re-exports under `Re-Exports`, or `Exports` in root files that use the existing aggregator style.
- Keep items in dependency order inside a section: public surface first, private helpers later.
- Keep docs on public types, fields, methods, functions, and modules. This repo uses `#![warn(missing_docs)]` in public crates, so new public items should explain what they are for.
- Prefer explicit domain types over loosely typed strings, booleans, or tuples when the value crosses an API or subsystem boundary.
- Separate logical steps with blank lines: setup, early returns, normalization, validation, operations, and final results. Apply the same spacing to test setup, actions, and assertions; do not rely on `cargo fmt` to provide it.
- Prefer named intermediate values when an expression combines distinct steps, especially fallible lookups, parsing, and validation. Make each failure point easy to identify.
- Keep iterator chains simple. Prefer a straightforward loop when nested closures or branching make the logic harder to follow; do not add helpers solely to hide that complexity.
- Keep straightforward logic together. Extract helpers when they clarify a distinct responsibility or remove meaningful duplication, rather than merely shortening a function.
- Write comments to explain intent, constraints, or non-obvious behavior rather than narrating the code.
- Name values for what they currently represent. Avoid names that imply an action has already happened when the value describes a requirement or planned action.
- During refactors, conflict resolution, bug fixes, and feature work, call out any expected behavior, API, or data-format changes and wait for direction when the risk is material.
- Use `thiserror` or existing local error patterns for typed errors. Include enough context for callers to understand the failing operation.
- Keep shared library and SDK errors interface-neutral: describe the problem and remedy without CLI flags or command syntax. Add command-specific guidance in the CLI layer.
- In async code, avoid holding locks across `.await`. Prefer explicit ownership, short critical sections, and existing Tokio patterns in the surrounding module.
- Keep feature-gated code close to the feature it gates and use existing `#[cfg(feature = "...")]` patterns.
- Do not add examples under `examples/` unless requested or clearly required. Prefer tests and docs for small usage coverage.
- Run `cargo fmt` before finalizing Rust changes.

## Development Build Notes

- If you build `msb` to run it locally on macOS, make sure the binary is codesigned with `msb-entitlements.plist`; otherwise VM/runtime failures may be caused by missing entitlements instead of your code change.
- Prefer `just build` or `just build-msb` when producing a runnable local binary. The macOS recipe rebuilds `msb` and runs:

```bash
codesign --entitlements msb-entitlements.plist --force -s - build/msb
```

- If you bypass `just` and call `cargo build` directly, manually codesign the exact `msb` binary you are going to run before testing sandbox startup, protocol, networking, or filesystem behavior.

## Validation

Use focused checks for the files you touched, then broader checks when the change crosses crate, SDK, CLI, or runtime boundaries.

Common Rust checks:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build -p microsandbox-cli
```

`agentd` is a workspace member, so the workspace-wide commands above cover it. The musl guest binary that ships in releases is built separately via `just build-agentd`.

Python SDK checks:

```bash
cd sdk/python
uv sync --group dev
uv run maturin develop --release
uv run pytest
uv run ruff check .
```

Node SDK checks:

```bash
cd sdk/node-ts
npm ci
npm run build
npm test
npm run typecheck
```

Go SDK checks:

```bash
cd sdk/go
go test -count=1 .
go test -tags "smoke microsandbox_ffi_path" -count=1 -timeout 2m .
```

Integration tests may require Linux with KVM or macOS Apple Silicon support. If a needed check cannot run in the current environment, say exactly which command was skipped and why.

The full local setup and build loop is documented in `DEVELOPMENT.md`. Use `just setup`, `just build`, and `just install` when you need the full local runtime, `agentd`, or `libkrunfw` artifacts.

## Commits

- Use Conventional Commits for commit titles: `feat`, `fix`, `docs`, `style`, `refactor`, `test`, `chore`, `perf`, `ci`, or `build`.
- Use a scope when it clarifies the affected area, for example `fix(network): ...` or `docs(sdk): ...`.
- Keep the subject imperative, lowercase after the colon, no trailing period, and at most 72 characters.
- Include a commit body for non-trivial changes. Explain what changed and why.
- Use signed commits: `git commit -S`.
- Before committing, inspect the actual diff, including new, modified, and deleted files. Do not write a commit message from filenames or previous commit messages alone.
- If there is nothing to commit, say so rather than creating an empty commit.

Example:

```text
fix(network): wake smoltcp after accepted host connections

Notify the network loop after accepting a published-port connection so
pending guest traffic can make progress without waiting for another timer.
```

## Branches And Pull Requests

- You may make local edits while on `main`, but do not commit directly to `main`. Start from the latest `main` when creating a contribution branch.
- Use short, descriptive, kebab-case branch names. Avoid personal prefixes in shared documentation unless the maintainer asks for one.
- Before opening a PR, compare against the intended base branch and inspect the actual diff:

```bash
git log origin/main..HEAD --oneline
git diff origin/main..HEAD --stat
git diff origin/main..HEAD --name-status
```

- PR titles should follow Conventional Commit style and stay under 72 characters.
- PR descriptions should be plain and accurate:
  - `## TL;DR`: one or two short sentences.
  - `## Description`: a flat bullet list of core changes.
  - `## Test Plan`: concrete commands or observable checks.
- Do not use emojis in PR titles or descriptions.
- If a PR description includes an API example, verify every symbol, path, flag, type, field, and signature against the diff before writing it.

## Version And Release Changes

- Do not bump versions, publish packages, create release tags, or modify release automation unless explicitly asked.
- All released packages share a version. When a version bump is requested, check `Cargo.toml`, `sdk/node-ts/package.json`, `mcp/package.json`, and any other package metadata touched by the release process in `DEVELOPMENT.md`.
- For release or version PRs, summarize the user-visible changes since the previous version bump and run the relevant dry-run publish checks when practical.

## Documentation And Examples

- For changes under `docs/`, read [the Microsandbox docs skill](.agents/skills/microsandbox-docs/SKILL.md) for page structure, examples, version labels, and validation.
- Update docs when behavior, configuration, CLI flags, SDK APIs, or examples change.
- For persisted-format or cross-version changes, update `COMPATIBILITY.md`.
- Before documenting migration behavior, read the relevant version-to-version guide in `docs/migrations/` and use its structure and style as the reference. Keep upgrade, downgrade, migration-related diagnosis, repair, and recovery steps together as sections in that guide. Extend the existing version guide rather than creating separate pages for migration topics. Include affected versions, availability, safe actions, and data-preservation limits, and preserve old URLs with redirects when moving content.
- Keep release pages focused on shipped features and fixes, with a link to the relevant migration guide for upgrade instructions.
- Document command and API additions in their owning references and link to the applicable migration or repair guide instead of repeating it. Keep additions minimal and use maintained release-note sources; do not hand-edit generated changelogs.
- Keep SDK reference introductions to a short purpose statement and a link to the relevant usage guide, then go straight into API entries. Follow the concise structure of the execution and networking reference pages across all SDK languages.
- Start reference type sections directly with their members when the type heading is sufficient. Avoid redundant “Built by” / “Used by” rows and introductory text that repeats the member descriptions.
- Do not prepend feature walkthroughs, lifecycle summaries, implementation details, or long examples to reference pages or type sections. Put API-specific details beside the relevant member and broader explanations in the usage guides; avoid duplicating those guides in the reference.
- In SDK reference pages, wrap usage examples in a collapsed `<Accordion title="Example">`. Keep API signatures and type definitions visible outside the accordion.
- When removing reference overviews, preserve unique signatures, constraints, result fields, and resource-cleanup requirements beside the relevant member or in the linked usage guide.
- Omit field lists that only repeat documented builder options. Keep field references for returned data and properties not covered by the builder.
- Do not use tables in SDK references. Use individual method and property headings with visible signatures and the existing parameter/return blocks. Group returned hash or record fields in the existing field blocks, including types, descriptions, and defaults where needed. Preserve links and existing anchors, and avoid repeating the same description above and inside a return block.
- In Rust documentation examples, import types at the top of each snippet and use their short names in the body instead of fully qualified paths. Group standard-library imports before external-crate imports.
- Keep examples realistic and runnable. Do not invent APIs or flags.
- Prefer editing existing examples over adding new example projects unless the new example is requested or clearly fills a missing user workflow.
- Documentation should describe current behavior, not future plans, unless the page is explicitly about roadmap work.

## Agent Operating Rules

- Use `rg` or `rg --files` for repository searches.
- Read the relevant files before editing. Let existing module boundaries guide the change.
- Make the smallest coherent change that satisfies the request.
- Avoid destructive git commands such as `git reset --hard` and `git checkout --` unless explicitly requested.
- Do not edit generated artifacts, lockfiles, or submodule pointers unless the change requires it.
- If generated files or lockfiles must change, explain why in the final summary.
- Report what changed, what validation ran, and any checks that were skipped.
