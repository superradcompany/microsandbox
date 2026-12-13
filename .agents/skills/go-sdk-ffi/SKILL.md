---
name: go-sdk-ffi
description: Use when adding or changing a Go SDK option that crosses the native FFI, including exec, attach, sandbox creation, jobs, inspection, or capability markers. Covers the Go option, FFI JSON shape, Rust decode/apply, provider preamble, generated header, compatibility tests, and docs.
---

# Go SDK FFI surface

A Go SDK option crosses four layers. Missing one leaves a field silently unused or makes older libraries fail with a generic parse error instead of an actionable unsupported-feature error.

Follow the repository's `AGENTS.md` for commit, compatibility, and validation rules.

## Surface map

| Layer | Files |
|---|---|
| Public option | `sdk/go/options.go`, call sites in `sdk/go/*.go` |
| Internal wire shape | `sdk/go/internal/ffi/ffi.go` |
| Dynamic loader | `sdk/go/internal/ffi/provider.h`, C preamble in `ffi.go` |
| Native adapter | `sdk/go/native/src/lib.rs`; sibling modules such as `execution_result.rs` |
| Generated header | `sdk/go/native/microsandbox_go_ffi.h` (cbindgen; never hand-edit) |
| Compatibility tests | `sdk/go/internal/ffi/surface_compat_test.go`, `sdk/go/*_compat_test.go` |
| Docs | `docs/sdk/go/` |

## Add an option

1. Add the public field to the owning config and a functional option in `sdk/go/options.go`.
2. Add the JSON field to the matching `ffi.*Options` struct in `sdk/go/internal/ffi/ffi.go`.
3. Add the field to the native `#[derive(serde::Deserialize)]` opts struct. Keep `#[serde(deny_unknown_fields)]`; use `#[serde(default)]` for new optional fields.
4. Decode and validate in the synchronous prologue, before dispatch. When the opts binding is later moved into an async block, use `std::mem::take` for fields consumed separately.
5. Apply the value in every entry point that owns the behavior. Grep for sibling entry points: collected, default, streaming, shell, owned-result, jobs, or creation.
6. Add a capability marker for new behavior:
   - `#[unsafe(no_mangle)] pub extern "C" fn msb_supports_<surface>() -> bool { true }`
   - declaration in `provider.h`
   - `provider_has_<surface>` in the C preamble
   - Go `require*` helper and probe only when the caller supplied the option
7. Place the probe before the first side effect it protects: shell lookup, progress-handle creation, or native dispatch.
8. Regenerate `microsandbox_go_ffi.h` through the native build and include it in the commit.
9. Add current-library and older-library compatibility tests. Current tests assert the marker exists; older tests assert refusal before dispatch.
10. Update the owning `docs/sdk/go` page, the config field table, and any type back-reference list.

## Native application checks

- Resolve owned-response entry points such as `msb_fs_list_owned` optionally; the symbol's presence is the capability. Keep the legacy fixed-buffer entry point compact so older SDKs retain its existing buffer reach.
- Convert Go wire values once, before the async block.
- Keep the core builder as the final authority; validate again there.
- Apply repeatable options through the owning builder for new and changed option paths, as described in [GUIDELINES.md](../../../GUIDELINES.md#apply-repeatable-options-through-the-owning-builder). Use collection methods such as `args`, `envs`, and `rlimits` instead of looping at each call site; existing adapters can be migrated incrementally.
- Preserve option-order semantics. If two options set the same concept, define last-wins or reject the combination explicitly.
- When a shared helper replaces duplicated inline configuration, verify every entry point still compiles and has coverage.

## Tests to run

```bash
cd sdk/go && go test ./...
cd sdk/go && go test -tags surface_compat ./...
cargo test -p microsandbox-go
cargo fmt --all -- --check
```

Run focused live integration tests when the change reaches the guest, and the repository's distribution checks when the change affects provider bundles.
