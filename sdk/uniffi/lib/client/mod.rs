//! UniFFI [`NativeBridgeClient`] and domain-scoped operation modules.

#[allow(clippy::module_inception)]
mod client;
mod context;
mod exec;
mod fs;
mod jobs;
mod parse;
mod sandbox;
mod serialize;
mod service;
mod snapshot;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use client::NativeBridgeClient;
pub(crate) use context::{ensure_local_runtime_json, is_local_runtime_installed};
#[cfg(test)]
pub(crate) use serialize::sandbox_status_wire;
