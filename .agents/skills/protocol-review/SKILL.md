---
name: protocol-review
description: "Mandatory protocol-safety checklist for authoring or reviewing changes touching agentd, host control, or supervisor wire protocols (`crates/protocol/`, `crates/agentd/`, `crates/runtime/`, `packages/*-client/`, or supervisor IPC). Use before editing any wire struct or when reviewing a PR that touches protocol code."
---

# Protocol Shape Freeze & Review Checklist

Microsandbox's wire protocols (`agentd`, `control`, and `supervisor`) bridge independently upgraded binaries and running VMs. Modifying existing shapes breaks mixed-version hosts, guests, SDKs, and release candidates.

## Hard Rules

1. **No in-place shape mutations**: Never delete, rename, retype, or repurpose a field, enum variant, flag bit, wire string, or header layout on a shipped protocol struct.
2. **Additive and generation-bumped**: New capabilities belong in new message types (or explicitly generation-gated additive contracts) with a bumped protocol generation and send-side capability gate. Do not overload per-operation structs (`ExecRequest`, `Ready`, `GuestBootstrap`, control ops, or supervisor payloads) with cross-cutting flags.
3. **Release candidates count as shipped**: Any field or message present in a `v*` or `v*-rc.*` tag is a shipped contract. Always verify across **all** tags before calling a field "unreleased":

```bash
git fetch --tags origin
git log -S "<field_or_type_name>" --oneline
git tag --contains <introducing_commit>
```

4. **Stop and ask the human**: Before editing any existing protocol payload struct, pause and report the affected protocols, tags (including `v*-rc.*`), mixed-version failure modes, and additive alternatives.

## Blocking `[P1]` Review Triggers

Flag as **`[P1]` blocking** whenever a diff:
- Removes, renames, or changes the type/semantics of any serialized field in `crates/protocol/`, `crates/agentd/`, `crates/runtime/lib/runner/control/`, `packages/*-client/`, or supervisor IPC types.
- Adds a field to an existing core payload (`ExecRequest`, `Ready`, `GuestBootstrap`, etc.) without a generation bump and explicit human sign-off.
- Claims a removed protocol field is "unreleased" without proving no `v*` or `v*-rc.*` tag contains it.
- Modifies a frozen prior-generation file under `crates/protocol/schema/` or re-blesses `schema_snapshot` / `payload_schema_snapshot` while dropping prior keys.

## Required Local Checks

```bash
cargo test -p microsandbox-protocol --locked --test schema_snapshot --test payload_schema_snapshot --test control_contract --test legacy_json_contract
```
