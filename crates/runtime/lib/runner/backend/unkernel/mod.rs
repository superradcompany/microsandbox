//! Host-side `unkernel` (Linux-on-WebAssembly) VMM backend.
//!
//! Validates and translates Microsandbox's standard [`crate::vm::Config`] / `LaunchConfig`
//! into an [`UnkernelLaunchSpec`] JSON contract consumed by the `unkernel`
//! worker, while keeping [`crate::relay::AgentRelay`] and all host services
//! unchanged by bridging `AF_VSOCK` streams into [`crate::console::ConsoleSharedState`].

#[cfg(unix)]
mod dgram_bridge;
mod launcher;
#[cfg(feature = "net")]
mod net_bridge;
mod restore;
mod run;
mod spec;
mod translate;
mod worker_client;

#[cfg(test)]
mod tests;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

#[cfg(unix)]
pub use dgram_bridge::VsockDgramStreamBridge;
pub use launcher::{
    ENV_UNKERNEL_AGENTD, ENV_UNKERNEL_BIN, ENV_UNKERNEL_NODE, ENV_UNKERNEL_RUNNER,
    UnkernelWorkerLauncher,
};
#[cfg(feature = "net")]
pub use net_bridge::NetFrameStreamBridge;
pub use restore::ENV_UNKERNEL_RESTORE;
pub(crate) use run::{UnkernelRunContext, UnkernelRunner};
pub use spec::{
    UNKERNEL_CHECKPOINT_MANIFEST, UNKERNEL_CHECKPOINT_MEMORY, UnkernelCheckpointManifest,
    UnkernelDiskFormat, UnkernelDiskLayerSpec, UnkernelDiskSpec, UnkernelDiskTopologyEntry,
    UnkernelHostEndpoints, UnkernelLaunchPlan, UnkernelLaunchSpec, UnkernelNetSpec,
    UnkernelShareSpec, UnkernelVsockRoute,
};
pub use translate::{ENV_UNKERNEL_ASLR, UnkernelBackend};
pub(crate) use worker_client::{
    MAX_SNAPSHOT_ATTEMPT_ID_BYTES, WorkerControlClient, WorkerResizeError,
    verify_snapshot_attempt_id,
};
