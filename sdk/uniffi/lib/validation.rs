//! Stateless UniFFI validation, config-builder, and runtime-availability entry points.

use std::sync::{Arc, OnceLock};

use microsandbox::{
    BridgeContext, Context, build_portable_sandbox_config, build_portable_volume_config,
    parse_portable_network_policy, validate_sandbox_name as rust_validate_sandbox_name,
};
use serde_json::Value;
use tokio::runtime::{Builder as RuntimeBuilder, Runtime};

use crate::client::{ensure_local_runtime_json, is_local_runtime_installed};
use crate::error::NativeBridgeError;
use crate::transport::NoopTransport;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Return the compiled `sdk/rust` / `microsandbox-uniffi` version string.
#[uniffi::export]
pub fn sdk_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Return whether this build includes the desktop local VM runtime (`msb` + `vm` / `wasm`).
#[uniffi::export]
pub fn has_local_runtime() -> bool {
    cfg!(feature = "local")
}

/// Return whether this build includes the Managed Cloud backend (`RemoteContext`).
#[uniffi::export]
pub fn has_cloud_runtime() -> bool {
    cfg!(feature = "cloud")
}

/// Return whether the runtime for this platform is installed and ready.
///
/// On desktop builds (`local` feature), checks for a complete `msb` / `libkrunfw`
/// installation; on mobile builds, returns `true` because the Wasm runtime is bundled.
#[uniffi::export]
pub fn is_runtime_installed() -> bool {
    is_local_runtime_installed()
}

/// Ensure a local runtime is ready, reusing an existing installation or downloading
/// one on desktop (`local` feature). On mobile builds, returns `{ "bundled": true }`.
#[uniffi::export]
pub fn ensure_runtime() -> Result<String, NativeBridgeError> {
    ensure_local_runtime_json()
}

/// Validate a sandbox name using the canonical `sdk/rust` rules.
#[uniffi::export]
pub fn validate_sandbox_name(name: String) -> Result<(), NativeBridgeError> {
    rust_validate_sandbox_name(&name).map_err(NativeBridgeError::from)
}

/// Validate a portable `NetworkPolicy` JSON document using `microsandbox-network`.
#[uniffi::export]
pub fn validate_network_policy_json(policy_json: String) -> Result<String, NativeBridgeError> {
    let value = parse_json(&policy_json)?;
    let policy = parse_portable_network_policy(&value).map_err(NativeBridgeError::from)?;
    serde_json::to_string(&policy).map_err(|e| NativeBridgeError::InvalidConfig {
        detail: e.to_string(),
    })
}

/// Validate and build a full `SandboxConfig` JSON through the real `sdk/rust`
/// [`SandboxBuilder`](microsandbox::sandbox::SandboxBuilder).
#[uniffi::export]
pub fn build_sandbox_config_json(spec_json: String) -> Result<String, NativeBridgeError> {
    let value = parse_json(&spec_json)?;
    let runtime = shared_validation_runtime()?;
    let ctx = BridgeContext::new(Arc::new(NoopTransport)) as Arc<dyn Context>;
    let config = runtime
        .block_on(build_portable_sandbox_config(ctx, &value))
        .map_err(NativeBridgeError::from)?;
    serde_json::to_string(&config).map_err(|e| NativeBridgeError::InvalidConfig {
        detail: e.to_string(),
    })
}

/// Validate and build a `VolumeConfig` JSON through `sdk/rust`.
#[uniffi::export]
pub fn build_volume_config_json(spec_json: String) -> Result<String, NativeBridgeError> {
    let value = parse_json(&spec_json)?;
    let config = build_portable_volume_config(&value).map_err(NativeBridgeError::from)?;
    serde_json::to_string(&config).map_err(|e| NativeBridgeError::InvalidConfig {
        detail: e.to_string(),
    })
}

/// Shared single-threaded Tokio runtime for stateless config validation calls.
fn shared_validation_runtime() -> Result<&'static Runtime, NativeBridgeError> {
    static VALIDATION_RT: OnceLock<Result<Runtime, String>> = OnceLock::new();
    match VALIDATION_RT.get_or_init(|| build_portable_runtime().map_err(|e| e.to_string())) {
        Ok(rt) => Ok(rt),
        Err(detail) => Err(NativeBridgeError::Transport {
            detail: detail.clone(),
        }),
    }
}

/// Construct a lightweight `current_thread` Tokio runtime for portable bridge clients.
pub(crate) fn build_portable_runtime() -> Result<Runtime, NativeBridgeError> {
    RuntimeBuilder::new_current_thread()
        .enable_time()
        .build()
        .map_err(|e| NativeBridgeError::Transport {
            detail: format!("failed to initialize runtime: {e}"),
        })
}

/// Parse a raw JSON string into a [`Value`], returning [`NativeBridgeError::InvalidConfig`] on syntax errors.
pub(crate) fn parse_json(raw: &str) -> Result<Value, NativeBridgeError> {
    serde_json::from_str(raw).map_err(|e| NativeBridgeError::InvalidConfig {
        detail: e.to_string(),
    })
}
