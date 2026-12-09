//! Host-only control on the existing socket or Windows named pipe.
//!
//! The first byte selects persistent framed CBOR or the legacy one-line JSON
//! exchange. Both formats dispatch through the same serialized host operations.

mod dispatch;
mod handler;
mod resize;
mod resize_memory;
mod resize_observer;
mod server;
#[cfg(unix)]
mod unkernel;
#[cfg(windows)]
mod windows;

#[cfg(all(test, feature = "net"))]
mod delivery_tests;
#[cfg(test)]
mod tests;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use executor::RuntimeControlExecutor;
pub use handler::ControlContext;
pub use server::spawn_control_listener;
#[cfg(unix)]
pub(crate) use server::spawn_control_listener_with_handler;
#[cfg(unix)]
pub(crate) use unkernel::{
    UnkernelCaptureAuthority, UnkernelControlHandler, UnkernelDiskAuthority,
};

mod executor;
mod legacy;
#[cfg(all(test, feature = "net"))]
mod legacy_tests;
