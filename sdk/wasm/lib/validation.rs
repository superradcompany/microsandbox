//! Stateless `wasm-bindgen` validation and portable config-builder entry points.

use std::sync::Arc;

use js_sys::Promise;
use microsandbox::{
    BridgeContext, Context, MicrosandboxError, build_portable_sandbox_config,
    build_portable_volume_config, parse_portable_network_policy,
    validate_sandbox_name as rust_validate_sandbox_name,
};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::future_to_promise;

use crate::bridge::{NoopTransport, err_to_js, parse_json};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Return the compiled `sdk/rust` / `microsandbox-wasm` crate version.
#[wasm_bindgen(js_name = sdkVersion)]
pub fn sdk_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Validate a sandbox name using the canonical `sdk/rust` rules.
#[wasm_bindgen(js_name = validateSandboxName)]
pub fn validate_sandbox_name(name: &str) -> Result<(), JsValue> {
    rust_validate_sandbox_name(name).map_err(err_to_js)
}

/// Validate a portable `NetworkPolicy` JSON document using `microsandbox-network`
/// (pure-Rust RFC 2181 DNS validation, CIDR/IP parsing, port-range checks).
#[wasm_bindgen(js_name = validateNetworkPolicyJson)]
pub fn validate_network_policy_json(policy_json: &str) -> Result<String, JsValue> {
    let value = parse_json(policy_json).map_err(err_to_js)?;
    let policy = parse_portable_network_policy(&value).map_err(err_to_js)?;
    serde_json::to_string(&policy)
        .map_err(|e| err_to_js(MicrosandboxError::InvalidConfig(e.to_string())))
}

/// Validate and build a full `SandboxConfig` JSON through the real `sdk/rust`
/// [`SandboxBuilder`](microsandbox::sandbox::SandboxBuilder).
#[wasm_bindgen(js_name = buildSandboxConfigJson)]
pub fn build_sandbox_config_json(spec_json: &str) -> Promise {
    let raw = spec_json.to_owned();

    future_to_promise(async move {
        let value = parse_json(&raw).map_err(err_to_js)?;
        let ctx = BridgeContext::new(Arc::new(NoopTransport)) as Arc<dyn Context>;
        let config = build_portable_sandbox_config(ctx, &value)
            .await
            .map_err(err_to_js)?;
        let serialized = serde_json::to_string(&config)
            .map_err(|e| err_to_js(MicrosandboxError::InvalidConfig(e.to_string())))?;
        Ok(JsValue::from_str(&serialized))
    })
}

/// Validate a portable `VolumeConfig` JSON through `sdk/rust`.
#[wasm_bindgen(js_name = buildVolumeConfigJson)]
pub fn build_volume_config_json(spec_json: &str) -> Result<String, JsValue> {
    let value = parse_json(spec_json).map_err(err_to_js)?;
    let config = build_portable_volume_config(&value).map_err(err_to_js)?;
    serde_json::to_string(&config)
        .map_err(|e| err_to_js(MicrosandboxError::InvalidConfig(e.to_string())))
}
