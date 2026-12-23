//! Host-side VMM backend abstraction for `microsandbox-runtime`.
//!
//! Mirrors `crates/agentd/lib/backend/` on the host side so every VMM-specific
//! boundary lives behind [`VmBackend`]:
//!
//! - [`LibkrunBackend`] (`backend/libkrun.rs`): in-process `msb_krun` hardware
//!   virtualization (the default).
//! - [`UnkernelBackend`] (`backend/unkernel/`): out-of-process `unkernel`
//!   WebAssembly Linux runner, translating the exact same `LaunchConfig` /
//!   [`crate::vm::Config`] into an [`UnkernelLaunchSpec`] and bridging
//!   `AF_VSOCK` into [`crate::console::ConsoleSharedState`] so
//!   [`crate::relay::AgentRelay`] and every SDK work identically.

mod libkrun;
mod unkernel;
mod vm;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use libkrun::LibkrunBackend;
#[cfg(feature = "net")]
pub use unkernel::NetFrameStreamBridge;
#[cfg(unix)]
pub use unkernel::VsockDgramStreamBridge;
pub use unkernel::{
    ENV_UNKERNEL_AGENTD, ENV_UNKERNEL_ASLR, ENV_UNKERNEL_BIN, ENV_UNKERNEL_NODE,
    ENV_UNKERNEL_RESTORE, ENV_UNKERNEL_RUNNER, UNKERNEL_CHECKPOINT_MANIFEST,
    UNKERNEL_CHECKPOINT_MEMORY, UnkernelBackend, UnkernelCheckpointManifest, UnkernelDiskFormat,
    UnkernelDiskLayerSpec, UnkernelDiskSpec, UnkernelDiskTopologyEntry, UnkernelHostEndpoints,
    UnkernelLaunchPlan, UnkernelLaunchSpec, UnkernelNetSpec, UnkernelShareSpec, UnkernelVsockRoute,
    UnkernelWorkerLauncher,
};
pub(crate) use unkernel::{
    MAX_SNAPSHOT_ATTEMPT_ID_BYTES, UnkernelRunContext, UnkernelRunner, WorkerControlClient,
    WorkerResizeError, verify_snapshot_attempt_id,
};
pub use vm::{ENV_RUNTIME, ENV_VM_BACKEND, VmBackend, VmBackendKind, for_kind};
