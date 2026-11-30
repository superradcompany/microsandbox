# microsandbox-jailer

Host-confinement primitives and the `msb-jailer` stage-1 launcher for the `linux-jail-v1` isolation profile.

## Overview

`microsandbox-jailer` provides the narrow Linux confinement layer used when a supervised sandbox requests `--isolation-profile linux-jail-v1`:

- **Sealed Launch Plans (`JailPlan`, `SealedPlan`)**: Deterministic CBOR-encoded plans transferred over sealed `memfd` objects, specifying exact capabilities, descriptor grants, immutable digests, credentials, mounts, environment grants, and finite resource bounds.
- **One-Shot Stage-1 Bootstrap (`msb-jailer`)**: Static Linux musl executable that enters user/mount/PID/IPC/UTS namespaces, pivots into a private minimal root filesystem projecting only explicitly granted descriptors, applies cgroup v2 (`CLONE_INTO_CGROUP`) and `rlimit` bounds, clears privileges (`PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE=0`), restricts abstract Unix sockets with Landlock, installs bootstrap seccomp, and `execveat`s the pinned `msb-jail-runtime` binary.
- **Final VMM & Broker Confinement (`vmm_policy`, `broker_policy`)**: Thread-synchronized (`SECCOMP_FILTER_FLAG_TSYNC`) syscall policies verified by digest before guest execution, plus an isolated recovery broker for supervisor restarts.
- **Per-Run Resource Limits (`cgroup`, `cpu_budget`, `limit_policy`)**: Enforces cgroup v2 memory, swap, task (`pids.max`), CPU (`cpu.max`, `cpu.weight`), and block read I/O (`io.max` `rbps`/`riops`) controls alongside `RLIMIT_NOFILE` and private runtime `/tmp` scratch caps.
- **Bundle Immutability (`verity`, `bundle_identity`)**: Supports Linux `fs-verity` measurement and verification of pinned runtime bundle artifacts.

## Non-Goals

- `linux-jail-v1` is an explicit opt-in on Linux x86_64/aarch64; direct mode remains the default, and non-Linux hosts reject `linux-jail-v1` before admission.
- Failed jail readiness or setup always fails closed and never falls back to unconfined execution.
- Strict host disk write caps for ordinary host files are not implemented by this crate and are deferred to a dedicated follow-up.
