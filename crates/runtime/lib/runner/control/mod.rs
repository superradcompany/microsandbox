//! Host-only control on the existing socket or Windows named pipe.
//!
//! The first byte selects persistent framed CBOR or the legacy one-line JSON
//! exchange. Both formats dispatch through the same serialized host operations.

mod dispatch;
mod executor;
mod handler;
mod legacy;
mod resize;
mod resize_memory;
mod resize_observer;
mod server;
mod unkernel;
#[cfg(windows)]
mod windows;

#[cfg(all(test, feature = "net"))]
mod delivery_tests;
#[cfg(all(test, feature = "net"))]
mod legacy_tests;
#[cfg(test)]
mod tests;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use executor::RuntimeControlExecutor;
pub use handler::ControlContext;
pub use server::spawn_control_listener;
pub(crate) use server::spawn_control_listener_with_handler;
pub(crate) use unkernel::{
    UnkernelCaptureAuthority, UnkernelControlConfig, UnkernelControlHandler, UnkernelDiskAuthority,
    UnkernelExternalDisk, UnkernelOwnedVolume, UnkernelOwnedVolumeSource,
};
