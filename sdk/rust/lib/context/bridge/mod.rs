//! Portable bridge-backed [`Context`](super::Context) for `/web` (`wasm-bindgen`), iOS (`Swift`),
//! Android (`Kotlin`), and `Flutter` (`Dart`) SDK wrappers.
//!
//! Routes all lifecycle, volume, snapshot, and agent-stream operations through an
//! injected [`BridgeTransport`] so the real `sdk/rust` builders, defaults,
//! `NetworkPolicy`, validation, and `AgentClient` protocol remain the single
//! source of truth across every platform.

mod context;
mod errors;
#[cfg(feature = "net")]
mod network;
#[cfg(feature = "net")]
mod policy;
mod portable;
mod sandbox;
mod snapshot;
mod spec;
mod transport;
mod volume;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use context::BridgeContext;
pub use errors::{bridge_error_code, bridge_error_json};
#[cfg(feature = "net")]
pub use network::{parse_portable_network_config, parse_portable_outbound_proxy};
#[cfg(feature = "net")]
pub use policy::parse_portable_network_policy;
pub use spec::{build_portable_sandbox_config, build_portable_volume_config};
pub use transport::{BridgeByteStream, BridgeTransport};

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests;
