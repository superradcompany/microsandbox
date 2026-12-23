//! WebAssembly (`wasm-bindgen`) bindings over `sdk/rust` (`BridgeContext`).
//!
//! Exposes the real Rust `SandboxBuilder`, `NetworkPolicy` validator,
//! `VolumeBuilder`, name/config validation, and [`BridgeContext`](microsandbox::BridgeContext)
//! lifecycle orchestration to `@microsandbox/wasm` (`/web` and Node).

#![warn(missing_docs)]

mod bridge;
pub mod network;
pub(crate) mod tls;
mod validation;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use bridge::WasmBridgeClient;
pub use validation::{
    build_sandbox_config_json, build_volume_config_json, sdk_version, validate_network_policy_json,
    validate_sandbox_name,
};
