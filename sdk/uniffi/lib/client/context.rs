//! Native `LocalContext` / `RemoteContext` builders and desktop runtime availability helpers.

#[cfg(feature = "local")]
use std::path::PathBuf;
use std::sync::Arc;
#[cfg(feature = "cloud")]
use std::time::Duration;

use microsandbox::Context;
#[cfg(feature = "cloud")]
use microsandbox::RemoteContext;
#[cfg(feature = "local")]
use microsandbox::{
    LocalContext,
    config::GlobalConfig,
    setup::{InstallOptions, ensure_runtime, is_runtime_installed},
};
#[cfg(not(feature = "local"))]
use serde_json::Value;
#[cfg(any(feature = "local", feature = "cloud"))]
use serde_json::Value as JsonValue;
use serde_json::json;
#[cfg(any(feature = "local", feature = "cloud"))]
use tokio::runtime::Builder as RuntimeBuilder;
use tokio::runtime::Runtime;

use crate::error::NativeBridgeError;
#[cfg(not(any(feature = "local", feature = "cloud")))]
use crate::validation::build_portable_runtime;
#[cfg(any(feature = "local", feature = "cloud"))]
use crate::validation::parse_json;

#[cfg(feature = "local")]
use super::parse::{parse_opt_u8_positive, parse_opt_u32_positive};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Construct the Tokio runtime appropriate for the compiled native features.
pub(super) fn build_native_runtime() -> Result<Runtime, NativeBridgeError> {
    #[cfg(any(feature = "local", feature = "cloud"))]
    {
        build_io_runtime()
    }
    #[cfg(not(any(feature = "local", feature = "cloud")))]
    {
        build_portable_runtime()
    }
}

/// Construct a multi-threaded Tokio runtime with IO + time enabled when
/// `local` or `cloud` is compiled in.
#[cfg(any(feature = "local", feature = "cloud"))]
fn build_io_runtime() -> Result<Runtime, NativeBridgeError> {
    RuntimeBuilder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| NativeBridgeError::Transport {
            detail: format!("failed to initialize IO runtime: {e}"),
        })
}

/// Construct a desktop [`LocalContext`] from an optional JSON options object.
#[cfg(feature = "local")]
pub(super) fn build_local_context(
    options_json: Option<&str>,
) -> Result<Arc<dyn Context>, NativeBridgeError> {
    let mut builder = LocalContext::builder();

    if let Some(raw) = options_json
        && !raw.trim().is_empty()
    {
        let opts = parse_json(raw)?;

        if let Some(home) = opts.get("home").and_then(JsonValue::as_str) {
            builder = builder.home(PathBuf::from(home));
        }

        if let Some(dir) = opts.get("sandboxesDir").and_then(JsonValue::as_str) {
            builder = builder.sandboxes_dir(PathBuf::from(dir));
        }

        if let Some(dir) = opts.get("volumesDir").and_then(JsonValue::as_str) {
            builder = builder.volumes_dir(PathBuf::from(dir));
        }

        if let Some(dir) = opts.get("snapshotsDir").and_then(JsonValue::as_str) {
            builder = builder.snapshots_dir(PathBuf::from(dir));
        }

        if let Some(dir) = opts.get("cacheDir").and_then(JsonValue::as_str) {
            builder = builder.cache_dir(PathBuf::from(dir));
        }

        if let Some(cpus) = parse_opt_u8_positive(&opts, "defaultCpus")? {
            builder = builder.default_cpus(cpus);
        }

        if let Some(mib) = parse_opt_u32_positive(&opts, "defaultMemoryMib")? {
            builder = builder.default_memory_mib(mib);
        }
    }

    let ctx = builder.build().map_err(NativeBridgeError::from)?;
    Ok(Arc::new(ctx) as Arc<dyn Context>)
}

/// Fallback when compiled without the `local` Cargo feature (iOS / Android).
#[cfg(not(feature = "local"))]
pub(super) fn build_local_context(
    _options_json: Option<&str>,
) -> Result<Arc<dyn Context>, NativeBridgeError> {
    Err(NativeBridgeError::Unsupported {
        detail: "local desktop VM runtime is not compiled into this target build".to_owned(),
    })
}

/// Construct a Managed Cloud [`RemoteContext`] from an optional JSON options object
/// (`apiKey`, `url`, `profile`, `requestTimeoutMs`).
#[cfg(feature = "cloud")]
pub(super) fn build_cloud_context(
    options_json: Option<&str>,
) -> Result<Arc<dyn Context>, NativeBridgeError> {
    let Some(raw) = options_json.filter(|s| !s.trim().is_empty()) else {
        let ctx = RemoteContext::from_env().map_err(NativeBridgeError::from)?;
        return Ok(Arc::new(ctx) as Arc<dyn Context>);
    };

    let opts = parse_json(raw)?;

    if let Some(profile) = opts.get("profile").and_then(JsonValue::as_str) {
        let ctx = RemoteContext::from_profile(profile).map_err(NativeBridgeError::from)?;
        return Ok(Arc::new(ctx) as Arc<dyn Context>);
    }

    let mut builder = RemoteContext::builder();

    if let Some(api_key) = opts.get("apiKey").and_then(JsonValue::as_str) {
        builder = builder.api_key(api_key);
    }

    if let Some(url) = opts.get("url").and_then(JsonValue::as_str) {
        builder = builder.url(url);
    }

    if let Some(timeout_ms) = opts.get("requestTimeoutMs").and_then(JsonValue::as_u64) {
        builder = builder.request_timeout(Duration::from_millis(timeout_ms));
    }

    if let Some(ua) = opts.get("userAgent").and_then(JsonValue::as_str) {
        builder = builder.user_agent(ua);
    }

    let ctx = builder.build().map_err(NativeBridgeError::from)?;
    Ok(Arc::new(ctx) as Arc<dyn Context>)
}

/// Fallback when compiled without the `cloud` Cargo feature.
#[cfg(not(feature = "cloud"))]
pub(super) fn build_cloud_context(
    _options_json: Option<&str>,
) -> Result<Arc<dyn Context>, NativeBridgeError> {
    Err(NativeBridgeError::Unsupported {
        detail: "cloud backend is not compiled into this target build".to_owned(),
    })
}

/// Check whether the local desktop runtime (`msb` + `libkrunfw`) is installed.
/// Mobile builds bundle the in-app Wasm runtime and report `true`.
#[cfg(feature = "local")]
pub(crate) fn is_local_runtime_installed() -> bool {
    is_runtime_installed(&GlobalConfig::default())
}

/// Mobile builds bundle the in-app Wasm runtime directly.
#[cfg(not(feature = "local"))]
pub(crate) fn is_local_runtime_installed() -> bool {
    true
}

/// Reuse an existing desktop runtime or install one if missing, returning JSON
/// `{ "msbPath": ..., "libkrunfwPath": ..., "bundled": false }`.
#[cfg(feature = "local")]
pub(crate) fn ensure_local_runtime_json() -> Result<String, NativeBridgeError> {
    let runtime = build_io_runtime()?;
    let resolved = runtime
        .block_on(ensure_runtime(
            &GlobalConfig::default(),
            InstallOptions::default(),
        ))
        .map_err(NativeBridgeError::from)?;
    Ok(json!({
        "msbPath": resolved.msb_path.to_string_lossy(),
        "libkrunfwPath": resolved.libkrunfw_path.to_string_lossy(),
        "bundled": false,
    })
    .to_string())
}

/// Mobile builds bundle the in-app Wasm runtime; no external install is needed.
#[cfg(not(feature = "local"))]
pub(crate) fn ensure_local_runtime_json() -> Result<String, NativeBridgeError> {
    Ok(json!({
        "msbPath": Value::Null,
        "libkrunfwPath": Value::Null,
        "bundled": true,
    })
    .to_string())
}
