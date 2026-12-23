//! Host control handler for `unkernel` sandboxes.
//!
//! Serves the same `control.sock` protocol (legacy JSON and framed CBOR
//! generations 1 & 2) as `libkrun` via [`super::handler::Handler`]:
//! - Reports exact `unkernel` runtime capabilities (live CPU/memory resize,
//!   pause/resume, full and disk checkpoints, local branches, root-disk growth,
//!   disk compaction, and live secret updates).
//! - Delegates live secret updates directly to `SmoltcpNetwork`'s
//!   [`SecretsHandle`](microsandbox_network::secrets::handle::SecretsHandle).
//! - Coordinates guest freeze/thaw, `worker-control.sock` holds, and durable
//!   checkpoint, branch, and disk-chain publication outside `sbx/guest-state/`.

mod branch;
mod checkpoint;
mod disk;
mod freeze;
mod handler;
mod resize;

#[cfg(all(test, unix))]
mod tests;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub(crate) use handler::{
    UnkernelCaptureAuthority, UnkernelControlConfig, UnkernelControlHandler, UnkernelDiskAuthority,
    UnkernelExternalDisk, UnkernelOwnedVolume, UnkernelOwnedVolumeSource,
};
