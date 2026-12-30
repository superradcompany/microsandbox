# Microsandbox — Coding Guidelines

Coding style, API design, module layout, and testing conventions for this repository. See [AGENTS.md](AGENTS.md) for contributor workflow, security invariants, and validation commands, and [COMPATIBILITY.md](COMPATIBILITY.md) for cross-version contract and migration rules.

---

## Code Style

### Prefer methods on types over loose free functions

Default to methods and inherent `impl` blocks on domain structs, stateful coordinators, and trait implementations rather than exposing a bag of module-level free functions.

- **Stateful components own their operations**: if a type holds a directory, store, pool, or client, put the operations on that type (`FileSecretStore::set(&self, ...)`, `LocalSecretResolver::resolve_network(self, ...)`).
- **Borrow-scoped views for subsystem operations**: expose a lightweight handle from a parent context (`local.managed_secrets().stage_create(...)`, `sandbox.fs().read(...)`) instead of threading `&LocalContext` or `&Database` into free functions.
- **Background loops belong on the type they drive**: a `spawn_*` method and its private loop belong on the owning struct.
- **Reserve free functions for pure transforms or genuinely ownerless helpers**: deterministic data conversions, tiny leaf helpers private to one module, or FFI/CLI glue with no natural receiver.
- **Do not invent empty namespace structs** solely to hold static functions when a module or real domain type is the right abstraction.

```rust
// Good — stateful types and borrow-scoped coordinators own their behavior
pub struct LocalManagedSecrets<'a> {
    local: &'a LocalContext,
}

impl<'a> LocalManagedSecrets<'a> {
    pub(crate) fn new(local: &'a LocalContext) -> Self {
        Self { local }
    }

    pub(crate) fn stage_create(
        &self,
        owner_id: &str,
        config: &mut SandboxConfig,
    ) -> MicrosandboxResult<StagedManagedSecrets> {
        /* ... */
    }
}

let staged = local.managed_secrets().stage_create(&owner_id, &mut config)?;

// Avoid — loose public/crate free functions threading context manually
pub(crate) fn stage_create_managed_secrets(
    local: &LocalContext,
    owner_id: &str,
    config: &mut SandboxConfig,
) -> MicrosandboxResult<StagedManagedSecrets> {
    /* ... */
}
```

### Apply repeatable options through the owning builder

Decode and validate caller input at the API or FFI edge, then hand the complete option set to the owning builder instead of looping over values at each call site. Apply this to new and changed option paths; existing adapters can be migrated incrementally.

- **Provide collection builder methods for repeatable options**: expose methods such as `args`, `envs`, and `rlimits` that append a whole collection. Keep the singular method (`arg`, `env`, `rlimit`) for one-off use.
- **Apply options in one place**: shared helpers and adapters pass the decoded collection to the builder instead of reimplementing append or merge logic per entry point.
- **Keep builders authoritative**: validation and final normalization stay in the builder's `build()`, even when the edge already checked the input.
- **Do not mutate option structs behind the builder's back**: FFI adapters call builder methods rather than editing public option fields directly.

```rust
// Good — `limits` is already a Vec<Rlimit> decoded at the API/FFI edge.
let options = ExecOptionsBuilder::default().rlimits(limits).build()?;

// Avoid — every call site repeats the append loop
let mut builder = ExecOptionsBuilder::default();
for limit in limits {
    builder = builder.rlimit_range(limit.resource, limit.soft, limit.hard);
}
let options = builder.build()?;
```

### Always return early — avoid nested conditionals

Deeply nested `if`/`else` blocks obscure the main logic path. Use early returns, guard clauses, and `let-else` to handle error and edge cases upfront so the happy path reads linearly at the top indentation level. This applies across all languages in the repository (Rust, Go, TypeScript, Python, Ruby).

```rust
// Good — guard clauses exit early, happy path is flat
pub(crate) fn resolve_source(&self, source: &SecretSource) -> MicrosandboxResult<String> {
    let SecretSource::Store { reference } = source else {
        return Ok(source.literal_value().to_string());
    };

    SecretStore::verify_reference(reference)?;

    let value = self.store.get(reference)?;
    Ok(value)
}

// Avoid — nested branches push the main logic rightward
pub(crate) fn resolve_source(&self, source: &SecretSource) -> MicrosandboxResult<String> {
    if let SecretSource::Store { reference } = source {
        if SecretStore::verify_reference(reference).is_ok() {
            self.store.get(reference)
        } else {
            Err(/* ... */)
        }
    } else {
        Ok(source.literal_value().to_string())
    }
}
```

### Blank lines between logical groups

Separate the phases of a function body — guards, setup, normalization, each unit of work, and the final return — with blank lines so the structure is visible at a glance. Apply the same spacing to test setup, actions, and assertions; do not rely on `cargo fmt` to provide it.

### Named intermediate values for distinct fallible steps

When an expression chains fallible lookups, parsing, and validation, bind meaningful intermediates so each failure point is easy to identify and inspect.

### Keep iterator chains simple

Prefer a straightforward loop when nested closures, fallible operations, or branching make an iterator chain harder to follow. Keep straightforward logic together; extract a helper when it clarifies a distinct responsibility or removes meaningful duplication, not merely to shrink line count.

### Collapse function calls onto one line when possible

When a computed argument (such as `format!()`) or a long string literal is the only reason a call wraps across multiple lines, extract it into a `let` binding so the call reads cleanly on one line. Inherently multi-line builders or structured literals are fine as-is.

```rust
// Good — extract the formatted argument, keep the call compact
let path = self.namespace_dir(namespace).join(file_name);
let value = read_verified_secret(&path)?;

// Avoid — wrapping solely because of an inline format!()
let value = read_verified_secret(&self.namespace_dir(namespace).join(format!(
    "{digest}.secret"
)))?;
```

### Inline string interpolation

Use `format!("{variable}")` instead of `format!("{}", variable)` whenever the argument is a single identifier.

### Import types at the top — avoid inline module paths

Import types (structs, enums, traits) at the top of the file or test module via `use` statements, grouped by origin with blank lines: standard library first, external crates second, then `crate::` and `super::`. Avoid spelling out full module paths inline at call sites and avoid local `use` statements inside function bodies unless there is a narrow local reason (such as a `#[cfg(test)]` module). Use an alias on name collisions; keep a short module qualifier when it clarifies an otherwise ambiguous name (for example `io::Error` or `fs::metadata`).

```rust
// Good — imported at the top, scanned cleanly at the call site
use std::path::PathBuf;

use tokio::net::UnixListener;

use crate::error::MicrosandboxResult;

let listener = UnixListener::bind(&socket_path)?;

// Avoid — inline fully qualified paths
let listener = tokio::net::UnixListener::bind(&socket_path)?;
```

### Prefer standard traits over bespoke methods

When a type parses from a string, formats for display, converts from another type, or has a natural default, implement the standard Rust trait (`FromStr`, `Display`, `From`/`Into`, `TryFrom`, `Default`) instead of a custom `parse()`, `to_string_repr()`, or `convert_*()` helper.

```rust
// Good — integrates with .parse::<T>(), clap, and generic bounds
impl FromStr for SecretStoreMode {
    type Err = MicrosandboxError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "keyring" => Ok(Self::Keyring),
            "file" => Ok(Self::File),
            other => Err(MicrosandboxError::InvalidConfig(format!(
                "invalid MSB_SECRET_STORE value `{other}`; expected `keyring` or `file`"
            ))),
        }
    }
}

// Avoid — custom method duplicating FromStr
impl SecretStoreMode {
    pub fn parse(raw: &str) -> MicrosandboxResult<Self> { /* ... */ }
}
```

When an enum maps directly to a stable string representation without custom error semantics, prefer deriving `strum::Display` / `strum::EnumString` (where `strum` is already in scope) over hand-written `match` boilerplate.

When the same domain error repeatedly maps into a boundary error type, implement `From<DomainError> for BoundaryError` and use `?` rather than writing file-local mapping helpers.

### Enums and domain types over loose primitives

Prefer explicit enums and newtypes over `&str`, `String`, `bool`, or tuples when a value crosses a module, crate, or API boundary. Enums catch invalid states at compile time and eliminate ad-hoc stringly-typed branching.

### Validate at ingress, narrow types downstream

When a user-facing field has a constrained range, encode the constraint in the smallest type that fits at the public boundary (`u8` for vCPUs, `u16` for ports, `u32` for memory MiB) and carry that narrow type downstream without widening and re-casting.

### Construct structs once with complete inputs

Resolve fallible or asynchronous inputs before calling a constructor, then pass the complete set of values in. Do not construct a struct with placeholder fields and overwrite them immediately afterward — that leaves completeness dependent on every call site remembering the mutation.

### No type aliases just for convenience

Do not add type aliases that merely save keystrokes (`type SecretMap = BTreeMap<String, String>`). Inline the concrete type unless the alias adds real semantic meaning or abstracts an implementation detail across platforms.

### Constants over magic strings

Extract hardcoded environment variable names, prefixes, header names, socket paths, and protocol strings into named `const` declarations under `Constants`.

### Encapsulate multi-step operations and keep secrets internal

When callers always perform the same sequence of steps (for example validate -> normalize -> stage, or load -> decrypt -> verify), combine them into a single method so callers cannot omit a step.

If a component reads or decrypts a secret solely to consume it internally, keep the raw secret private — expose the operation that takes the owning identifier or config instead of returning raw secret material to callers that do not need it.

### One enforcement point per invariant

Enforce each invariant once at the layer that owns it. Avoid scattering defensive re-checks across inner helpers that are unreachable from real call paths; they read as load-bearing and rot over time. Structural unwraps of an `Option` that the operation cannot proceed without are not redundant re-checks — return an explicit internal error.

### Prefer derived state over redundant persisted fields

When a state can be computed reliably from authoritative persisted fields, derive it on read instead of storing a second copy that can drift out of sync.

### Keep library and SDK errors interface-neutral

Shared crate and SDK errors must describe the problem and remedy without mentioning CLI flags or command syntax. Add command-specific guidance in `crates/cli`. Use `thiserror` or the crate's existing error type, and include enough context to identify the failing operation.

### Keep entry points lean

Command handlers and `main()` should read as a linear outline: parse input, build dependencies, run the operation, format output. Put wiring and multi-step orchestration in dedicated constructors or subsystem types rather than inline in `main()`.

---

## Naming

### Scope names to their module or type

Do not repeat the module or type name in item or method names. Callers already have the module or receiver in scope.

```rust
// Good — callers write secret_store::FileSecretStore, refs.verify_patch(&patch)
mod secret_store {
    pub struct FileSecretStore { /* ... */ }
}

// Avoid — redundant module prefix
mod secret_store {
    pub struct SecretStoreFileBackend { /* ... */ }
}
```

### Prefer precise domain names over vague jargon

Choose names for the next reader, not for the author of the diff. Use plain domain nouns and verbs that reveal the role at the call site:

- **Name values for what they currently represent**: avoid names that imply an action has already happened when the value describes a requirement or planned action.
- **`verify_*` vs `ensure_*`**: use `verify_*` for check-or-refuse preconditions (`verify_reference`, `verify_existing_dir`) and `ensure_*` for operations that create or repair state (`ensure_namespace_dir`).
- **`*_reason` vs `*_message`**: `*_reason` holds a closed, machine-readable enum callers can branch on; `*_message` holds human-readable prose. Never name a free-text field `*_reason`.
- **Keep names short but unambiguous**: prefer the shortest name that is clear in context (`secrets_dir` on `FileSecretStore`, not `local_file_secret_store_dir`, and not bare `dir` when multiple directories are in scope).

---

## Module & File Organization

### Crate roots and module roots

- Most Rust crates use `lib/lib.rs` for library code and `bin/main.rs` for binaries; declare paths explicitly in `Cargo.toml`.
- Keep `lib.rs` and `mod.rs` thin: module declarations, crate attributes, and explicit `pub use` re-exports only. Put implementation in leaf modules (`sandbox/config.rs`, `secret_store/file.rs`, `commands/run.rs`).
- Prefer explicit re-exports (`pub use file::FileSecretStore;`) over glob re-exports (`pub use file::*;`).
- Keep directly related code together in self-contained modules and prefer flat hierarchies over deep nesting.
- Keep `#[cfg(feature = "...")]` gates close to the code they govern and match surrounding patterns.

### Organizing traits, backends, and large types

- **Multi-implementation traits or backends** belong in a directory module: `mod.rs` declares modules and explicit re-exports, the trait and shared surface live in a leaf module such as `backend.rs`, each backend gets its own file, and tests/mocks live in `#[cfg(test)] mod tests;` (or `mocks.rs` once a mock outgrows a few lines).
- **Separate external adapters from domain orchestration**: keep provider/storage adapters distinct from the coordinator that manages lifecycle, transactions, and cleanup. Do not leak adapter internals through trait methods just to share default behavior.
- **Split large `impl` blocks across files by concern**: Rust supports multiple `impl` blocks for the same struct; split a module when a file grows beyond ~300 lines or mixes unrelated responsibilities.

```text
secret_store/
├── mod.rs           # Thin module declarations and explicit re-exports
├── backend.rs       # Store mode dispatch and shared verification
├── keyring.rs       # OS keyring backend
├── file.rs          # File-backed store implementation
└── tests.rs         # Unit tests and mocks (#[cfg(test)] gated)
```

### Rust file layout and section headers

Order each Rust file as:

1. Module docs and crate/file attributes (`//! ...`, `#![warn(missing_docs)]`).
2. `use` imports grouped by origin (`std`, external crates, `crate::`/`super::`).
3. Sectioned items using the exact 100-column banner delimiter below.

Include only sections that contain items. Keep items in dependency order within each section (public surface first, private helpers later).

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

- `Re-Exports` always comes before `Tests` (`clippy::items_after_test_module` warns on items after a test module). Aggregator roots may use `Exports` to match existing files.
- Put `struct`, `enum`, `trait`, and `type` definitions under `Types` (or a dedicated `Traits` section right after `Trait Implementations` when matching a file that separates trait definitions).
- Use qualified labels (`Types: Identifiers`, `Functions: Helpers`) only when splitting a large section into obvious groups, not for one or two items.

---

## Concurrency, Lifecycle & Host Safety

### Lifecycle signals at the owning boundary

When a long-running worker observes process shutdown, inject the shared cancellation or shutdown signal into the constructor of the type that owns the worker instead of threading the same token through every method call. Pass per-operation cancellation to individual operations only when their lifetime differs from the owning type.

### Locks and async boundaries

- Never hold a blocking lock across `.await` in async Rust code. Keep critical sections short; use async locks only when shared operations need exclusive access across `.await`.
- Keep shared locks off slow I/O paths: when managing many independent resources (sandboxes, volumes, images), serialize per resource rather than holding one global mutex across slow disk or network I/O.

### Persistence and transactions

- Keep SQLite transactions short, open them at the write site, and commit explicitly so uncommitted transactions roll back cleanly on drop.
- For any change affecting SQLite schemas, on-disk formats, wire protocols, or cross-version state, follow expand/contract discipline and review [COMPATIBILITY.md](COMPATIBILITY.md) before implementation.

### Protected host directories and files

Never rely on the invoking process's umask for security-sensitive host files or directories. Create each protected directory ancestor with explicit restrictive permissions (`0700` dirs, `0600` files on Unix; owner-only ACLs on Windows), reject symlinks/reparse points (`O_NOFOLLOW` / equivalent), and verify ownership and permissions before reading or writing.

---

## Documentation & Comments

### Doc comments — pragmatic and quick to grok

Every public type, field, method, function, trait, and module needs a doc comment (`#![warn(missing_docs)]` is enabled on public crates). Also document private helpers that coordinate state, retries, durability, locking, or compatibility.

- **Lead with what it does and when a caller reaches for it** in one plain sentence; an em-dash carries the key qualifier or why.
- **Put genuine gotchas in a second short paragraph** after a blank line — never write a wall of text.
- **Do not restate the signature or narrate the mechanism**; the body shows how.
- **Skip `## Arguments` and `## Returns`** for self-evident signatures; include them only when parameter semantics or return guarantees are non-obvious.

```rust
/// Stage literal secrets into the managed store before persisting sandbox config —
/// ensures plaintext never enters SQLite or its WAL.
///
/// Callers must roll back the returned `StagedManagedSecrets` if database
/// persistence fails, or commit it once the row is durable.
pub(crate) fn stage_create(
    &self,
    owner_id: &str,
    config: &mut SandboxConfig,
) -> MicrosandboxResult<StagedManagedSecrets> { /* ... */ }
```

### Inline comments — plain and short

- No comment is the default; most code needs none.
- Keep comments to one line (2–3 at most) in everyday words explaining the *why*, invariant, or gotcha the reader cannot see from the code.
- Never write tombstone or diff-relative comments ("no longer", "instead of", "since the X refactor"). Comments must make sense to someone who only knows the current code; change history belongs in commit messages and PR descriptions.
- Explain a repeated invariant once at the shared definition rather than copying the comment to every call site.

---

## Structured Logging

Use `tracing` with structured key-value fields and consistent verbosity levels. Never log raw secret values, tokens, or credentials.

| Level | When to use | Examples |
| --- | --- | --- |
| **ERROR** | Unrecoverable failures, data-integrity risk | Catalog migration failed, VM runtime crashed unexpectedly |
| **WARN** | Recoverable issues, degraded cleanup/retry | Best-effort managed secret cleanup failed, stale runtime recovery |
| **INFO** | Significant lifecycle events | Sandbox created/started/stopped, image pulled, snapshot restored |
| **DEBUG** | Internal flow useful for troubleshooting | Launch arguments prepared, store mode selected, network routes configured |
| **TRACE** | Fine-grained protocol or serialization detail | Individual vsock frames, low-level parsing steps |

---

## Testing & Cross-Language Contracts

### Test organization and isolation

- Keep unit tests in `#[cfg(test)] mod tests` at the bottom of the file or in a `#[cfg(test)] mod tests;` sibling file.
- Move mocks that exceed a few lines into `mocks.rs`; gate integration-test mocks behind an explicit feature flag rather than exposing them in default builds.
- Isolate tests from ambient host state (use temporary `MSB_HOME` directories, unique sandbox names, and non-interactive/file-backed stores where headless environments lack an OS keyring). Change process cwd only inside an isolated subprocess.
- Never silently early-return from an integration test when a required host prerequisite is missing; gate it explicitly (such as `#[ignore]` or a clear feature/env check).

### Cross-language contract fixtures

When a JSON or wire shape crosses language boundaries (Rust SDK/runtime, TypeScript packages, Python, Go, and Ruby SDKs), pin the shape in shared fixtures under `packages/protocol-fixtures/` so producer and consumer tests fail immediately if either side drifts.

### Multi-language SDK parity

Keep public concepts, error semantics, and behavior consistent across `sdk/rust`, `sdk/python`, `sdk/node-ts`, `sdk/go`, and `sdk/ruby`, while writing idiomatic code in each language:

- Flat early returns and explicit error handling in every SDK.
- No global mutable state or hidden cwd dependencies for host paths.
- Keep public methods on the owning client/sandbox/store types rather than proliferating top-level helper functions.
