//! Guest-side VMM backend abstraction for `microsandbox-agentd`.
//!
//! Isolates every VMM-specific boundary behind [`GuestBackend`] so core init,
//! networking, and the agent loop stay backend-agnostic:
//!
//! - [`LibkrunBackend`] (`backend/libkrun.rs`): virtio-serial ports, virtiofs
//!   shares, virtio-blk serial discovery, IPv4/IPv6 loopback, and MAC setup.
//! - [`UnkernelBackend`] (`backend/unkernel.rs`): `AF_VSOCK` stream transport,
//!   9P2000.L-over-`AF_VSOCK` (or `tmpfs`) host shares, `kwblk` (`/dev/wd*`)
//!   disk discovery, IPv4-only loopback, and optional `kwnet` MAC tolerance.

mod guest;
mod libkrun;
#[cfg(test)]
mod tests;
#[cfg(feature = "wasm")]
mod unkernel;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use guest::{GuestBackend, HostShareFs, detect, from_cmdline};
pub use libkrun::LibkrunBackend;
#[cfg(feature = "wasm")]
pub use unkernel::{RuntimeFsMode, UnkernelBackend, UnkernelConfig};
