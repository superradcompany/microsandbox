//! UniFFI + C-ABI bindings over `sdk/rust` (`BridgeContext`) for Swift (iOS /
//! macOS), Kotlin (Android), and Dart (Flutter).
//!
//! Keeps `sdk/rust` as the single source of truth for sandbox & volume
//! builders, defaults, `NetworkPolicy` validation, name/hostname validation,
//! and lifecycle orchestration while delegating VM execution to the host's
//! [`NativeBridgeTransport`] (`WKWebViewEngine`, `AndroidWebViewEngine`, or
//! future native `wakrun`).

#![warn(missing_docs)]

mod c_abi;
mod client;
mod error;
#[cfg(feature = "net")]
pub mod network;
mod transport;
mod validation;

uniffi::setup_scaffolding!();

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use client::NativeBridgeClient;
pub use error::NativeBridgeError;
pub use transport::NativeBridgeTransport;
pub use validation::{
    build_sandbox_config_json, build_volume_config_json, ensure_runtime, has_cloud_runtime,
    has_local_runtime, is_runtime_installed, sdk_version, validate_network_policy_json,
    validate_sandbox_name,
};

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests;
