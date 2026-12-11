//! UniFFI + C-ABI bindings over `sdk/rust` (`BridgeContext`) for Swift (iOS /
//! macOS), Kotlin (Android), and Dart (Flutter).
//!
//! Keeps `sdk/rust` as the single source of truth for sandbox & volume
//! builders, defaults, `NetworkPolicy` validation, name/hostname validation,
//! and lifecycle orchestration while delegating VM execution to the host's
//! [`NativeBridgeTransport`] (`WKWebViewEngine`, `AndroidWebViewEngine`, or
//! future native `wakrun`).

#![warn(missing_docs)]

use std::sync::{Arc, OnceLock};

use chrono::DateTime;
use futures::future::BoxFuture;
use microsandbox::{
    BridgeContext, BridgeTransport, Context, MicrosandboxError, MicrosandboxResult,
    build_portable_sandbox_config, build_portable_volume_config, parse_portable_network_policy,
    validate_sandbox_name as rust_validate_sandbox_name,
};
use serde_json::{Value, json};
use tokio::runtime::{Builder as RuntimeBuilder, Runtime};

mod c_abi;

uniffi::setup_scaffolding!();

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Structured errors surfaced across Swift, Kotlin, and Dart FFI boundaries.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum NativeBridgeError {
    /// Configuration, name, hostname, or argument validation failed.
    #[error("{detail}")]
    InvalidConfig {
        /// Detailed error message.
        detail: String,
    },
    /// Network policy or DNS/CIDR/port rule validation failed.
    #[error("{detail}")]
    NetworkBuilder {
        /// Detailed error message.
        detail: String,
    },
    /// Sandbox was not found.
    #[error("{detail}")]
    SandboxNotFound {
        /// Detailed error message.
        detail: String,
    },
    /// Sandbox already exists.
    #[error("{detail}")]
    SandboxAlreadyExists {
        /// Detailed error message.
        detail: String,
    },
    /// Sandbox is not running.
    #[error("{detail}")]
    SandboxNotRunning {
        /// Detailed error message.
        detail: String,
    },
    /// Named volume was not found.
    #[error("{detail}")]
    VolumeNotFound {
        /// Detailed error message.
        detail: String,
    },
    /// Named volume already exists.
    #[error("{detail}")]
    VolumeAlreadyExists {
        /// Detailed error message.
        detail: String,
    },
    /// Operation is unsupported on this backend/platform.
    #[error("{detail}")]
    Unsupported {
        /// Detailed error message.
        detail: String,
    },
    /// Underlying host bridge transport error.
    #[error("{detail}")]
    Transport {
        /// Detailed error message.
        detail: String,
    },
}

/// Foreign-implemented RPC bridge backing [`NativeBridgeClient`].
///
/// Implemented once per mobile platform:
/// - Swift (`WKWebViewEngine`)
/// - Kotlin (`AndroidWebViewEngine`)
/// - Future native `wakrun` runtime
#[uniffi::export(with_foreign)]
pub trait NativeBridgeTransport: Send + Sync {
    /// Invoke a host runtime RPC method (e.g. `"msb.sandbox.create"`) with a
    /// JSON-encoded parameter object and return a JSON-encoded result object.
    fn call(&self, method: String, params_json: String) -> Result<String, NativeBridgeError>;
}

struct NoopTransport;

struct ForeignBridgeAdapter {
    foreign: Arc<dyn NativeBridgeTransport>,
    /// When true, invoke `foreign.call` synchronously on the caller's thread
    /// inside the `current_thread` runtime instead of hopping onto Tokio's
    /// blocking pool. Required for `dart:ffi` `NativeCallable.isolateLocal`.
    inline: bool,
}

/// Rust-backed [`BridgeContext`] client exported to Swift and Kotlin via UniFFI.
#[derive(uniffi::Object)]
pub struct NativeBridgeClient {
    runtime: Runtime,
    context: Arc<BridgeContext>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl NativeBridgeError {
    /// Return the stable cross-SDK error code string.
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig { .. } => "INVALID_CONFIG",
            Self::NetworkBuilder { .. } => "NETWORK_BUILDER",
            Self::SandboxNotFound { .. } => "SANDBOX_NOT_FOUND",
            Self::SandboxAlreadyExists { .. } => "SANDBOX_ALREADY_EXISTS",
            Self::SandboxNotRunning { .. } => "SANDBOX_NOT_RUNNING",
            Self::VolumeNotFound { .. } => "VOLUME_NOT_FOUND",
            Self::VolumeAlreadyExists { .. } => "VOLUME_ALREADY_EXISTS",
            Self::Unsupported { .. } => "UNSUPPORTED",
            Self::Transport { .. } => "TRANSPORT_ERROR",
        }
    }
}

#[uniffi::export]
impl NativeBridgeClient {
    /// Construct a new Rust [`BridgeContext`] client backed by a mobile host transport.
    #[uniffi::constructor]
    pub fn new(transport: Arc<dyn NativeBridgeTransport>) -> Result<Arc<Self>, NativeBridgeError> {
        let runtime = build_portable_runtime()?;
        let adapter = Arc::new(ForeignBridgeAdapter {
            foreign: transport,
            inline: false,
        });
        Ok(Arc::new(Self {
            runtime,
            context: BridgeContext::new(adapter),
        }))
    }

    /// Build, validate, and create a sandbox through `sdk/rust` [`BridgeContext`].
    pub fn create_sandbox(&self, spec_json: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let spec = parse_json(&spec_json)?;
            let config = build_portable_sandbox_config(ctx.clone() as Arc<dyn Context>, &spec)
                .await
                .map_err(NativeBridgeError::from)?;
            let config_json =
                serde_json::to_value(&config).map_err(|e| NativeBridgeError::InvalidConfig {
                    detail: e.to_string(),
                })?;
            let sandbox = ctx
                .sandboxes()
                .create(config)
                .await
                .map_err(NativeBridgeError::from)?;
            Ok(json!({
                "name": sandbox.name(),
                "config": config_json,
            })
            .to_string())
        })
    }

    /// Look up a sandbox by name via `sdk/rust`.
    pub fn get_sandbox(&self, name: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sandbox = ctx
                .sandboxes()
                .get(&name)
                .await
                .map_err(NativeBridgeError::from)?;
            Ok(json!({ "name": sandbox.name() }).to_string())
        })
    }

    /// List sandboxes via `sdk/rust`.
    pub fn list_sandboxes(&self) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let page = ctx
                .sandboxes()
                .list()
                .await
                .map_err(NativeBridgeError::from)?;
            let items: Vec<Value> = page
                .sandboxes
                .iter()
                .map(|sb| json!({ "name": sb.name() }))
                .collect();
            Ok(json!({
                "items": items,
                "nextCursor": page.next_cursor,
            })
            .to_string())
        })
    }

    /// Start an existing stopped sandbox by name.
    pub fn start_sandbox(&self, name: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sandbox = ctx
                .sandboxes()
                .start(&name)
                .await
                .map_err(NativeBridgeError::from)?;
            Ok(json!({ "name": sandbox.name() }).to_string())
        })
    }

    /// Gracefully stop a sandbox by name.
    pub fn stop_sandbox(&self, name: String) -> Result<(), NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            ctx.sandbox_ops()
                .stop(ctx.clone() as Arc<dyn Context>, &name)
                .await
                .map_err(NativeBridgeError::from)
        })
    }

    /// Force-kill a sandbox by name.
    pub fn kill_sandbox(&self, name: String) -> Result<(), NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            ctx.sandbox_ops()
                .kill(ctx.clone() as Arc<dyn Context>, &name)
                .await
                .map_err(NativeBridgeError::from)
        })
    }

    /// Remove a sandbox by name.
    pub fn remove_sandbox(&self, name: String) -> Result<(), NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            ctx.sandboxes()
                .remove(&name)
                .await
                .map_err(NativeBridgeError::from)
        })
    }

    /// Fetch live sandbox metrics via `sdk/rust`.
    pub fn sandbox_metrics(&self, name: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sandbox = ctx
                .sandboxes()
                .get(&name)
                .await
                .map_err(NativeBridgeError::from)?;
            let metrics = sandbox.metrics().await.map_err(NativeBridgeError::from)?;
            Ok(json!({
                "cpuPercent": metrics.cpu_percent,
                "vcpuTimeNs": metrics.vcpu_time_ns,
                "memoryBytes": metrics.memory_bytes,
                "memoryLimitBytes": metrics.memory_limit_bytes,
                "diskReadBytes": metrics.disk_read_bytes,
                "diskWriteBytes": metrics.disk_write_bytes,
                "netRxBytes": metrics.net_rx_bytes,
                "netTxBytes": metrics.net_tx_bytes,
                "uptimeMs": metrics.uptime.as_millis() as u64,
                "timestampMs": metrics.timestamp.timestamp_millis(),
            })
            .to_string())
        })
    }

    /// Fetch sandbox log entries via `sdk/rust`.
    pub fn sandbox_logs(
        &self,
        name: String,
        tail: Option<u32>,
        since_ms: Option<i64>,
    ) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let opts = microsandbox::logs::LogOptions {
                tail: tail.map(|n| n as usize),
                since: since_ms.and_then(DateTime::from_timestamp_millis),
                until: None,
                sources: Vec::new(),
            };
            let entries = ctx
                .sandbox_ops()
                .logs(ctx.clone() as Arc<dyn Context>, &name, &opts)
                .await
                .map_err(NativeBridgeError::from)?;
            let out: Vec<Value> = entries
                .iter()
                .map(|entry| {
                    json!({
                        "timestampMs": entry.timestamp.timestamp_millis(),
                        "line": String::from_utf8_lossy(&entry.data),
                    })
                })
                .collect();
            Ok(Value::Array(out).to_string())
        })
    }

    /// Validate and create a named volume via `sdk/rust`.
    pub fn create_volume(&self, spec_json: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let spec = parse_json(&spec_json)?;
            let config = build_portable_volume_config(&spec).map_err(NativeBridgeError::from)?;
            let vol = ctx
                .volumes()
                .create(config)
                .await
                .map_err(NativeBridgeError::from)?;
            Ok(json!({ "name": vol.name() }).to_string())
        })
    }

    /// Look up a named volume via `sdk/rust`.
    pub fn get_volume(&self, name: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let vol = ctx
                .volumes()
                .get(&name)
                .await
                .map_err(NativeBridgeError::from)?;
            Ok(json!({ "name": vol.name() }).to_string())
        })
    }

    /// List named volumes via `sdk/rust`.
    pub fn list_volumes(&self) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let vols = ctx
                .volumes()
                .list()
                .await
                .map_err(NativeBridgeError::from)?;
            let items: Vec<Value> = vols.iter().map(|v| json!({ "name": v.name() })).collect();
            Ok(json!({ "items": items }).to_string())
        })
    }

    /// Remove a named volume via `sdk/rust`.
    pub fn remove_volume(&self, name: String) -> Result<(), NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            ctx.volumes()
                .remove(&name)
                .await
                .map_err(NativeBridgeError::from)
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl NativeBridgeClient {
    /// Construct a client that invokes `transport.call` inline on the caller's
    /// thread rather than on a Tokio worker thread (required by `dart:ffi`
    /// `NativeCallable.isolateLocal`).
    pub(crate) fn new_inline(
        transport: Arc<dyn NativeBridgeTransport>,
    ) -> Result<Arc<Self>, NativeBridgeError> {
        let runtime = build_portable_runtime()?;
        let adapter = Arc::new(ForeignBridgeAdapter {
            foreign: transport,
            inline: true,
        });
        Ok(Arc::new(Self {
            runtime,
            context: BridgeContext::new(adapter),
        }))
    }
}

impl From<MicrosandboxError> for NativeBridgeError {
    fn from(error: MicrosandboxError) -> Self {
        let detail = error.to_string();
        match error {
            MicrosandboxError::InvalidConfig(_) | MicrosandboxError::InvalidWorkdir { .. } => {
                Self::InvalidConfig { detail }
            }
            MicrosandboxError::NetworkBuilder(_) => Self::NetworkBuilder { detail },
            MicrosandboxError::SandboxNotFound(_) => Self::SandboxNotFound { detail },
            MicrosandboxError::SandboxAlreadyExists(_) => Self::SandboxAlreadyExists { detail },
            MicrosandboxError::SandboxNotRunning(_) => Self::SandboxNotRunning { detail },
            MicrosandboxError::VolumeNotFound(_) => Self::VolumeNotFound { detail },
            MicrosandboxError::VolumeAlreadyExists(_) => Self::VolumeAlreadyExists { detail },
            MicrosandboxError::Unsupported { .. } => Self::Unsupported { detail },
            _ => Self::Transport { detail },
        }
    }
}

impl From<NativeBridgeError> for MicrosandboxError {
    fn from(error: NativeBridgeError) -> Self {
        match error {
            NativeBridgeError::InvalidConfig { detail } => Self::InvalidConfig(detail),
            NativeBridgeError::SandboxNotFound { detail } => Self::SandboxNotFound(detail),
            NativeBridgeError::SandboxAlreadyExists { detail } => {
                Self::SandboxAlreadyExists(detail)
            }
            NativeBridgeError::SandboxNotRunning { detail } => Self::SandboxNotRunning(detail),
            NativeBridgeError::VolumeNotFound { detail } => Self::VolumeNotFound(detail),
            NativeBridgeError::VolumeAlreadyExists { detail } => Self::VolumeAlreadyExists(detail),
            other => Self::Custom(other.to_string()),
        }
    }
}

impl BridgeTransport for NoopTransport {
    fn call<'a>(
        &'a self,
        _method: &'a str,
        _params: Value,
    ) -> BoxFuture<'a, MicrosandboxResult<Value>> {
        Box::pin(async { Ok(json!({})) })
    }
}

impl BridgeTransport for ForeignBridgeAdapter {
    fn call<'a>(
        &'a self,
        method: &'a str,
        params: Value,
    ) -> BoxFuture<'a, MicrosandboxResult<Value>> {
        let foreign = Arc::clone(&self.foreign);
        let inline = self.inline;
        let method = method.to_owned();
        let params_json = params.to_string();
        Box::pin(async move {
            let reply_text = if inline {
                foreign
                    .call(method, params_json)
                    .map_err(MicrosandboxError::from)?
            } else {
                tokio::task::spawn_blocking(move || foreign.call(method, params_json))
                    .await
                    .map_err(|e| MicrosandboxError::Custom(format!("bridge task failed: {e}")))?
                    .map_err(MicrosandboxError::from)?
            };
            if reply_text.trim().is_empty() {
                return Ok(json!({}));
            }
            serde_json::from_str(&reply_text).map_err(|e| {
                MicrosandboxError::Custom(format!("invalid foreign bridge RPC JSON: {e}"))
            })
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Return the compiled `sdk/rust` / `microsandbox-uniffi` version string.
#[uniffi::export]
pub fn sdk_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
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

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

fn shared_validation_runtime() -> Result<&'static Runtime, NativeBridgeError> {
    static VALIDATION_RT: OnceLock<Result<Runtime, String>> = OnceLock::new();
    match VALIDATION_RT.get_or_init(|| build_portable_runtime().map_err(|e| e.to_string())) {
        Ok(rt) => Ok(rt),
        Err(detail) => Err(NativeBridgeError::Transport {
            detail: detail.clone(),
        }),
    }
}

fn build_portable_runtime() -> Result<Runtime, NativeBridgeError> {
    RuntimeBuilder::new_current_thread()
        .enable_time()
        .build()
        .map_err(|e| NativeBridgeError::Transport {
            detail: format!("failed to initialize runtime: {e}"),
        })
}

fn parse_json(raw: &str) -> Result<Value, NativeBridgeError> {
    serde_json::from_str(raw).map_err(|e| NativeBridgeError::InvalidConfig {
        detail: e.to_string(),
    })
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    struct MockNativeTransport {
        calls: Mutex<Vec<(String, String)>>,
    }

    impl MockNativeTransport {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::new(Vec::new()),
            })
        }
    }

    impl NativeBridgeTransport for MockNativeTransport {
        fn call(&self, method: String, params_json: String) -> Result<String, NativeBridgeError> {
            self.calls
                .lock()
                .unwrap()
                .push((method.clone(), params_json));
            let reply = match method.as_str() {
                "msb.sandbox.create" => json!({
                    "sandboxId": "sbx-uniffi-1",
                    "name": "mobile-demo",
                    "createdAt": "2026-12-10T20:00:00Z"
                }),
                "msb.sandbox.info" => json!({
                    "id": "sbx-uniffi-1",
                    "name": "mobile-demo",
                    "status": "running",
                    "createdAt": "2026-12-10T20:00:00Z"
                }),
                "msb.sandbox.list" => json!({
                    "items": [{
                        "id": "sbx-uniffi-1",
                        "name": "mobile-demo",
                        "status": "running"
                    }],
                    "nextCursor": null
                }),
                "msb.sandbox.metrics" => json!({
                    "cpuPercent": 4.5,
                    "memoryBytes": 12_000_000,
                    "memoryLimitBytes": 134_217_728,
                    "uptimeMs": 250
                }),
                "msb.volume.create" => json!({
                    "id": "vol-1",
                    "name": "cache",
                    "kind": "dir",
                    "quotaMib": 64
                }),
                _ => json!({}),
            };
            Ok(reply.to_string())
        }
    }

    #[test]
    fn uniffi_validation_and_bridge_client_end_to_end() {
        assert!(!sdk_version().is_empty());
        assert!(validate_sandbox_name("valid-mobile-name".to_owned()).is_ok());
        assert!(validate_sandbox_name("".to_owned()).is_err());

        let policy_json = json!({
            "defaultEgress": "deny",
            "defaultIngress": "deny",
            "rules": [{
                "direction": "egress",
                "action": "allow",
                "protocols": ["tcp"],
                "ports": [{ "start": 443, "end": 443 }],
                "destination": { "kind": "domain", "domain": "api.example.com" }
            }]
        })
        .to_string();
        assert!(validate_network_policy_json(policy_json).is_ok());

        let bad_policy = json!({
            "defaultEgress": "deny",
            "defaultIngress": "deny",
            "rules": [{
                "direction": "egress",
                "action": "allow",
                "protocols": ["tcp"],
                "ports": [{ "start": 443, "end": 443 }],
                "destination": { "kind": "domain", "domain": "bad..domain!" }
            }]
        })
        .to_string();
        assert!(matches!(
            validate_network_policy_json(bad_policy),
            Err(NativeBridgeError::NetworkBuilder { .. })
        ));

        let transport = MockNativeTransport::new();
        let client = NativeBridgeClient::new(transport.clone()).expect("client");

        let spec = json!({
            "name": "mobile-demo",
            "image": "alpine",
            "cpus": 1,
            "memoryMib": 128,
            "network": { "enabled": false }
        })
        .to_string();
        let created: Value =
            serde_json::from_str(&client.create_sandbox(spec).expect("create")).unwrap();
        assert_eq!(created["name"], "mobile-demo");

        let listed: Value = serde_json::from_str(&client.list_sandboxes().expect("list")).unwrap();
        assert_eq!(listed["items"][0]["name"], "mobile-demo");

        let metrics: Value = serde_json::from_str(
            &client
                .sandbox_metrics("mobile-demo".to_owned())
                .expect("metrics"),
        )
        .unwrap();
        assert_eq!(metrics["memoryLimitBytes"], 134_217_728);

        let vol: Value = serde_json::from_str(
            &client
                .create_volume(
                    json!({ "name": "cache", "kind": "dir", "quotaMib": 64 }).to_string(),
                )
                .expect("volume"),
        )
        .unwrap();
        assert_eq!(vol["name"], "cache");

        // Strict policy validation rejects malformed fields instead of rewriting them.
        assert!(
            validate_network_policy_json(
                json!({
                    "defaultEgress": "allow",
                    "rules": [{
                        "direction": "egress",
                        "action": "bogus",
                        "destination": { "kind": "any" }
                    }]
                })
                .to_string(),
            )
            .is_err()
        );
        assert!(
            validate_network_policy_json(
                json!({
                    "defaultEgress": "deny",
                    "rules": [{
                        "direction": "egress",
                        "action": "allow",
                        "destination": { "kind": "unknown_kind" }
                    }]
                })
                .to_string(),
            )
            .is_err()
        );
        assert!(
            validate_network_policy_json(
                json!({
                    "defaultEgress": "deny",
                    "rules": [{
                        "direction": "egress",
                        "action": "allow",
                        "ports": [{ "start": 99999, "end": 99999 }],
                        "destination": { "kind": "any" }
                    }]
                })
                .to_string(),
            )
            .is_err()
        );
    }

    #[test]
    fn inline_c_abi_callback_runs_on_caller_thread_and_rejects_null_reply() {
        use std::ffi::{CString, c_char, c_void};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::thread::ThreadId;

        struct State {
            caller: ThreadId,
            matched: AtomicBool,
            return_null: AtomicBool,
        }

        extern "C" fn cb(
            user_data: *mut c_void,
            _method: *const c_char,
            _params: *const c_char,
        ) -> *mut c_char {
            let state = unsafe { &*(user_data as *const State) };
            state.matched.store(
                std::thread::current().id() == state.caller,
                Ordering::SeqCst,
            );
            if state.return_null.load(Ordering::SeqCst) {
                return std::ptr::null_mut();
            }
            CString::new(r#"{"items":[],"nextCursor":null}"#)
                .unwrap()
                .into_raw()
        }

        extern "C" fn free_cb(ptr: *mut c_char) {
            if !ptr.is_null() {
                let _ = unsafe { CString::from_raw(ptr) };
            }
        }

        let state = State {
            caller: std::thread::current().id(),
            matched: AtomicBool::new(false),
            return_null: AtomicBool::new(false),
        };
        let client = unsafe {
            c_abi::msb_ffi_client_new(
                cb,
                Some(free_cb),
                (&state as *const State as *mut State).cast(),
            )
        };
        assert!(!client.is_null());

        let ok_ptr = unsafe { c_abi::msb_ffi_client_list_sandboxes(client) };
        let ok_str = unsafe { std::ffi::CStr::from_ptr(ok_ptr) }
            .to_str()
            .unwrap()
            .to_owned();
        unsafe { c_abi::msb_ffi_free_string(ok_ptr) };
        assert!(
            state.matched.load(Ordering::SeqCst),
            "C-ABI callback must run on caller thread for Dart isolateLocal"
        );
        assert!(ok_str.contains(r#""ok":true"#));

        state.return_null.store(true, Ordering::SeqCst);
        let err_ptr = unsafe { c_abi::msb_ffi_client_list_sandboxes(client) };
        let err_str = unsafe { std::ffi::CStr::from_ptr(err_ptr) }
            .to_str()
            .unwrap()
            .to_owned();
        unsafe { c_abi::msb_ffi_free_string(err_ptr) };
        assert!(err_str.contains(r#""ok":false"#));

        unsafe { c_abi::msb_ffi_client_free(client) };
    }
}
