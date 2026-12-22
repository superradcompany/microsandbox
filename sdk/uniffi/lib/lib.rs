//! UniFFI + C-ABI bindings over `sdk/rust` (`BridgeContext`) for Swift (iOS /
//! macOS), Kotlin (Android), and Dart (Flutter).
//!
//! Keeps `sdk/rust` as the single source of truth for sandbox & volume
//! builders, defaults, `NetworkPolicy` validation, name/hostname validation,
//! and lifecycle orchestration while delegating VM execution to the host's
//! [`NativeBridgeTransport`] (`WKWebViewEngine`, `AndroidWebViewEngine`, or
//! future native `wakrun`).

#![warn(missing_docs)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use chrono::DateTime;
use futures::future::BoxFuture;
use microsandbox::{
    BridgeContext, BridgeTransport, ChangeState, Context, MicrosandboxError, MicrosandboxResult,
    Sandbox, ServiceError as RustServiceError, build_portable_sandbox_config,
    build_portable_volume_config, parse_portable_network_policy,
    validate_sandbox_name as rust_validate_sandbox_name,
};
use serde_json::{Value, json};
use tokio::runtime::{Builder as RuntimeBuilder, Runtime};

mod c_abi;
#[cfg(feature = "net")]
pub mod network;
mod runtime_ops;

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
    /// Snapshot was not found.
    #[error("{detail}")]
    SnapshotNotFound {
        /// Detailed error message.
        detail: String,
    },
    /// Snapshot already exists.
    #[error("{detail}")]
    SnapshotAlreadyExists {
        /// Detailed error message.
        detail: String,
    },
    /// Cloud Service was not found.
    #[error("{detail}")]
    ServiceNotFound {
        /// Detailed error message.
        detail: String,
    },
    /// Cloud Service already exists with a different target or state.
    #[error("{detail}")]
    ServiceAlreadyExists {
        /// Detailed error message.
        detail: String,
    },
    /// Cloud Service change was refused or its outcome is unknown.
    #[error("{detail}")]
    ServiceError {
        /// JSON object with structured Service error metadata:
        /// `{ "slug", "reason", "changeState", "retryAfterMs"?, "rawCode"?, "httpStatus"? }`.
        metadata_json: String,
        /// Detailed human-readable error message.
        detail: String,
    },
    /// Operation is unsupported on this backend/platform.
    #[error("{detail}")]
    Unsupported {
        /// Detailed error message.
        detail: String,
    },
    /// Connection to the backend could not be established (no request was sent; nothing changed).
    #[error("{detail}")]
    ConnectFailed {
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

/// Rust-backed [`Context`] client exported to Swift, Kotlin, and Dart.
///
/// Backed by [`BridgeContext`] on mobile Wasm/WebView targets, [`LocalContext`](microsandbox::LocalContext)
/// on desktop targets (`--features local`), or [`RemoteContext`](microsandbox::RemoteContext)
/// for Managed Cloud (`--features cloud`).
#[derive(uniffi::Object)]
pub struct NativeBridgeClient {
    runtime: Runtime,
    context: Arc<dyn Context>,
    sandboxes: Mutex<HashMap<String, Sandbox>>,
    next_handle_id: AtomicU64,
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
            Self::SnapshotNotFound { .. } => "SNAPSHOT_NOT_FOUND",
            Self::SnapshotAlreadyExists { .. } => "SNAPSHOT_ALREADY_EXISTS",
            Self::ServiceNotFound { .. } => "SERVICE_NOT_FOUND",
            Self::ServiceAlreadyExists { .. } => "SERVICE_ALREADY_EXISTS",
            Self::ServiceError { .. } => "SERVICE_ERROR",
            Self::Unsupported { .. } => "UNSUPPORTED",
            Self::ConnectFailed { .. } => "CONNECT_FAILED",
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
            context: BridgeContext::new(adapter) as Arc<dyn Context>,
            sandboxes: Mutex::new(HashMap::new()),
            next_handle_id: AtomicU64::new(0),
        }))
    }

    /// Construct a desktop [`LocalContext`](microsandbox::LocalContext) client
    /// backed by `msb` (`vm` KVM/HVF/WHP by default, or `wasm`).
    #[uniffi::constructor]
    pub fn new_local(options_json: Option<String>) -> Result<Arc<Self>, NativeBridgeError> {
        let context = runtime_ops::build_local_context(options_json.as_deref())?;
        let runtime = build_native_runtime()?;
        Ok(Arc::new(Self {
            runtime,
            context,
            sandboxes: Mutex::new(HashMap::new()),
            next_handle_id: AtomicU64::new(0),
        }))
    }

    /// Construct a Managed Cloud [`RemoteContext`](microsandbox::RemoteContext) client.
    #[uniffi::constructor]
    pub fn new_cloud(options_json: Option<String>) -> Result<Arc<Self>, NativeBridgeError> {
        let context = runtime_ops::build_cloud_context(options_json.as_deref())?;
        let runtime = build_native_runtime()?;
        Ok(Arc::new(Self {
            runtime,
            context,
            sandboxes: Mutex::new(HashMap::new()),
            next_handle_id: AtomicU64::new(0),
        }))
    }

    /// Build, validate, and create a sandbox through `sdk/rust`.
    pub fn create_sandbox(&self, spec_json: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        let (name, config_json, sandbox) = self.runtime.block_on(async move {
            let spec = parse_json(&spec_json)?;
            let config = build_portable_sandbox_config(Arc::clone(&ctx), &spec)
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
            let name = sandbox.name().to_owned();
            Ok::<_, NativeBridgeError>((name, config_json, sandbox))
        })?;

        let handle_id = self.retain_handle(sandbox);

        Ok(json!({
            "sandboxId": handle_id,
            "name": name,
            "config": config_json,
        })
        .to_string())
    }

    /// Look up a sandbox by name via `sdk/rust`, returning a unique per-handle `sandboxId`,
    /// `name`, and `info` from that single backend observation.
    pub fn get_sandbox(&self, name: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        let (sandbox, info) = self.runtime.block_on(async move {
            let record = ctx
                .sandbox_ops()
                .get(ctx.clone(), &name)
                .await
                .map_err(NativeBridgeError::from)?;
            let info = runtime_ops::serialize_sandbox_record_info(&record, ctx.kind());
            let sandbox = Sandbox::from_record(record);
            Ok::<_, NativeBridgeError>((sandbox, info))
        })?;
        let resolved_name = sandbox.name().to_owned();
        let handle_id = self.retain_handle(sandbox);
        Ok(json!({
            "sandboxId": handle_id,
            "name": resolved_name,
            "info": info,
        })
        .to_string())
    }

    /// List sandboxes via `sdk/rust`, returning `{ "items": [SandboxInfo, ...], "nextCursor": ... }`.
    pub fn list_sandboxes(&self) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime
            .block_on(async move { runtime_ops::list_sandboxes_json(&ctx).await })
    }

    /// Inspect a sandbox by name or handle token and return JSON `SandboxInfo`.
    pub fn sandbox_info(&self, name: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            runtime_ops::sandbox_info_json(&ctx, &self.sandboxes, &name).await
        })
    }

    /// Inspect a sandbox's persisted/active configuration and return portable JSON `SandboxConfig`.
    pub fn sandbox_config(&self, name: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            runtime_ops::sandbox_config_json(&ctx, &self.sandboxes, &name).await
        })
    }

    /// Start an existing stopped sandbox by name.
    pub fn start_sandbox(&self, name: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        let sandbox = self.runtime.block_on(async move {
            ctx.sandboxes()
                .start(&name)
                .await
                .map_err(NativeBridgeError::from)
        })?;
        let resolved_name = sandbox.name().to_owned();
        let handle_id = self.retain_handle(sandbox);
        Ok(json!({ "sandboxId": handle_id, "name": resolved_name }).to_string())
    }

    /// Restart an existing sandbox using its retained identity when given a handle token.
    pub fn restart_sandbox(&self, name: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        let restarted = self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
            sb.restart().await.map_err(NativeBridgeError::from)
        })?;
        let resolved_name = restarted.name().to_owned();
        let handle_id = self.retain_handle(restarted);
        Ok(json!({ "sandboxId": handle_id, "name": resolved_name }).to_string())
    }

    /// Release a retained per-handle sandbox token when discarded or deallocated by the host SDK.
    pub fn release_sandbox_handle(&self, handle_id: String) {
        if !runtime_ops::is_sandbox_handle_key(&handle_id) {
            return;
        }
        if let Ok(mut guard) = self.sandboxes.lock() {
            guard.remove(&handle_id);
        }
    }

    /// Gracefully stop a sandbox by name.
    pub fn stop_sandbox(&self, name: String) -> Result<(), NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
            sb.stop().await.map_err(NativeBridgeError::from)
        })
    }

    /// Force-kill a sandbox by name.
    pub fn kill_sandbox(&self, name: String) -> Result<(), NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
            sb.kill().await.map_err(NativeBridgeError::from)
        })
    }

    /// Stop and remove a sandbox in one operation.
    pub fn destroy_sandbox(&self, name: String) -> Result<(), NativeBridgeError> {
        let retained = self
            .sandboxes
            .lock()
            .ok()
            .and_then(|g| g.get(&name).cloned());
        let ctx = Arc::clone(&self.context);
        let destroy_key = name.clone();
        self.runtime.block_on(async move {
            if let Some(sb) = retained {
                let sb_id = sb.id();
                let sb_name = sb.name().to_owned();
                sb.destroy().await.map_err(NativeBridgeError::from)?;
                if let Ok(mut g) = self.sandboxes.lock() {
                    g.remove(&destroy_key);
                    if g.get(&sb_name).is_some_and(|cached| cached.id() == sb_id) {
                        g.remove(&sb_name);
                    }
                }
                return Ok(());
            }
            if runtime_ops::is_sandbox_handle_key(&name) {
                return Err(NativeBridgeError::SandboxNotFound {
                    detail: format!("sandbox handle '{name}' is no longer active"),
                });
            }
            let sb = ctx
                .sandboxes()
                .get(&name)
                .await
                .map_err(NativeBridgeError::from)?;
            sb.destroy().await.map_err(NativeBridgeError::from)
        })
    }

    /// Remove a sandbox by name.
    pub fn remove_sandbox(&self, name: String) -> Result<(), NativeBridgeError> {
        if let Ok(mut g) = self.sandboxes.lock() {
            g.remove(&name);
        }
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            ctx.sandboxes()
                .remove(&name)
                .await
                .map_err(NativeBridgeError::from)
        })
    }

    /// Execute a command inside a sandbox and return JSON `{ status, stdoutBase64, stderrBase64 }`.
    pub fn exec_sandbox(
        &self,
        name: String,
        cmd: String,
        options_json: Option<String>,
    ) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
            runtime_ops::exec_sandbox_json(&sb, Some(&cmd), options_json.as_deref()).await
        })
    }

    /// Execute the sandbox's default OCI entrypoint/CMD and return JSON output.
    pub fn exec_default_sandbox(
        &self,
        name: String,
        options_json: Option<String>,
    ) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
            runtime_ops::exec_sandbox_json(&sb, None, options_json.as_deref()).await
        })
    }

    /// Execute a shell script inside a sandbox and return JSON output.
    pub fn shell_sandbox(&self, name: String, script: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
            let output = sb.shell(&script).await.map_err(NativeBridgeError::from)?;
            let status = output.status();
            use base64::Engine as _;
            Ok(json!({
                "status": {
                    "code": status.code,
                    "success": status.success,
                },
                "stdoutBase64": base64::engine::general_purpose::STANDARD.encode(output.stdout_bytes()),
                "stderrBase64": base64::engine::general_purpose::STANDARD.encode(output.stderr_bytes()),
            })
            .to_string())
        })
    }

    /// Execute a command inside a sandbox over a native in-process SSH session.
    ///
    /// Pass `inactivity_timeout_secs: Some(0)` to disable the inactivity timeout.
    pub fn ssh_exec(
        &self,
        name: String,
        command: String,
        inactivity_timeout_secs: Option<u64>,
    ) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
            runtime_ops::ssh_exec_json(&sb, &command, inactivity_timeout_secs).await
        })
    }

    /// Read a guest file and return `{ "dataBase64": "..." }`.
    pub fn fs_read(&self, name: String, path: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
            runtime_ops::fs_read_json(&sb, &path).await
        })
    }

    /// Write base64-encoded bytes to a guest file.
    pub fn fs_write(
        &self,
        name: String,
        path: String,
        data_base64: String,
    ) -> Result<(), NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
            runtime_ops::fs_write_base64(&sb, &path, &data_base64).await
        })
    }

    /// List a guest directory and return a JSON array of entries.
    pub fn fs_list(&self, name: String, path: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
            runtime_ops::fs_list_json(&sb, &path).await
        })
    }

    /// Create a guest directory.
    pub fn fs_mkdir(&self, name: String, path: String) -> Result<(), NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
            sb.fs().mkdir(&path).await.map_err(NativeBridgeError::from)
        })
    }

    /// Remove a guest file.
    pub fn fs_remove(&self, name: String, path: String) -> Result<(), NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
            sb.fs().remove(&path).await.map_err(NativeBridgeError::from)
        })
    }

    /// Remove a guest directory.
    pub fn fs_remove_dir(&self, name: String, path: String) -> Result<(), NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
            sb.fs()
                .remove_dir(&path)
                .await
                .map_err(NativeBridgeError::from)
        })
    }

    /// Copy a file within the guest.
    pub fn fs_copy(&self, name: String, from: String, to: String) -> Result<(), NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
            sb.fs()
                .copy(&from, &to)
                .await
                .map_err(NativeBridgeError::from)
        })
    }

    /// Rename a file or directory within the guest.
    pub fn fs_rename(
        &self,
        name: String,
        from: String,
        to: String,
    ) -> Result<(), NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
            sb.fs()
                .rename(&from, &to)
                .await
                .map_err(NativeBridgeError::from)
        })
    }

    /// Stat a guest path and return JSON metadata.
    pub fn fs_stat(&self, name: String, path: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
            runtime_ops::fs_stat_json(&sb, &path).await
        })
    }

    /// Check whether a guest path exists.
    pub fn fs_exists(&self, name: String, path: String) -> Result<bool, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
            sb.fs().exists(&path).await.map_err(NativeBridgeError::from)
        })
    }

    /// Copy a host file into the guest.
    pub fn fs_copy_from_host(
        &self,
        name: String,
        host_path: String,
        guest_path: String,
    ) -> Result<(), NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
            runtime_ops::fs_copy_from_host(&sb, &host_path, &guest_path).await
        })
    }

    /// Copy a guest file to the host.
    pub fn fs_copy_to_host(
        &self,
        name: String,
        guest_path: String,
        host_path: String,
    ) -> Result<(), NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
            runtime_ops::fs_copy_to_host(&sb, &guest_path, &host_path).await
        })
    }

    /// Return the live sandbox status string (e.g. `"running"`, `"stopped"`).
    pub fn sandbox_status(&self, name: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
            let status = sb.status().await.map_err(NativeBridgeError::from)?;
            Ok(format!("{status:?}").to_lowercase())
        })
    }

    /// Ping a running sandbox and return JSON `{ latencyMs }`.
    pub fn sandbox_ping(&self, name: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
            let res = sb.ping().await.map_err(NativeBridgeError::from)?;
            Ok(json!({ "latencyMs": res.latency.as_secs_f64() * 1000.0 }).to_string())
        })
    }

    /// Reset a running sandbox's idle timer.
    pub fn sandbox_touch(&self, name: String) -> Result<(), NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
            let _ = sb.touch().await.map_err(NativeBridgeError::from)?;
            Ok(())
        })
    }

    /// Fetch live sandbox metrics via `sdk/rust`.
    pub fn sandbox_metrics(&self, name: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sandbox = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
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
            let entries = if runtime_ops::is_sandbox_handle_key(&name) {
                let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
                sb.logs(&opts).await.map_err(NativeBridgeError::from)?
            } else {
                ctx.sandbox_ops()
                    .logs(ctx.clone(), &name, &opts)
                    .await
                    .map_err(NativeBridgeError::from)?
            };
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

    /// Apply a live or next-start modification patch to a sandbox.
    pub fn sandbox_modify(
        &self,
        name: String,
        options_json: String,
    ) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
            runtime_ops::sandbox_modify_json(&ctx, &sb, &options_json).await
        })
    }

    /// Capture a named snapshot for a sandbox and return JSON `SnapshotMetadata`.
    pub fn sandbox_snapshot(
        &self,
        name: String,
        group: String,
        options_json: Option<String>,
    ) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
            runtime_ops::sandbox_snapshot_json(&ctx, &sb, &group, options_json.as_deref()).await
        })
    }

    /// Fork a sandbox into a new independent sibling sandbox.
    pub fn sandbox_fork(
        &self,
        name: String,
        new_name: String,
    ) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        let (forked, payload) = self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &name).await?;
            runtime_ops::sandbox_fork_json(&sb, &new_name).await
        })?;
        let handle_id = self.retain_handle(forked);
        let mut payload_val = parse_json(&payload)?;
        if let Some(obj) = payload_val.as_object_mut() {
            obj.insert("sandboxId".to_owned(), json!(handle_id));
        }
        Ok(payload_val.to_string())
    }

    /// Capture a full snapshot and stop the sandbox (suspend).
    pub fn sandbox_suspend(
        &self,
        name: String,
        snapshot_id: Option<String>,
    ) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        let lookup_name = name.clone();
        let res = self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &lookup_name).await?;
            runtime_ops::sandbox_suspend_json(&sb, snapshot_id.as_deref()).await
        })?;
        if let Ok(mut guard) = self.sandboxes.lock() {
            guard.remove(&name);
        }
        Ok(res)
    }

    /// List snapshot histories and return `{ "items": [SnapshotMetadata, ...] }`.
    pub fn list_snapshots(&self) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime
            .block_on(async move { runtime_ops::list_snapshots_json(&ctx).await })
    }

    /// Look up a named snapshot history and return JSON `SnapshotMetadata`.
    pub fn get_snapshot(&self, name: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime
            .block_on(async move { runtime_ops::get_snapshot_json(&ctx, &name).await })
    }

    /// Remove a named snapshot history.
    pub fn remove_snapshot(&self, name: String) -> Result<(), NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime
            .block_on(async move { runtime_ops::remove_snapshot(&ctx, &name).await })
    }

    /// Remove a snapshot strictly by its backend ID (never falling back to name lookup on Cloud).
    pub fn remove_snapshot_by_id(&self, id: String) -> Result<(), NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime
            .block_on(async move { runtime_ops::remove_snapshot_by_id(&ctx, &id).await })
    }

    /// Restore a sandbox from a snapshot name, ID, or path with optional JSON overrides.
    pub fn restore_snapshot(
        &self,
        snapshot: String,
        overrides_json: Option<String>,
    ) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        let (restored, payload) = self.runtime.block_on(async move {
            runtime_ops::restore_snapshot_json(&ctx, &snapshot, overrides_json.as_deref()).await
        })?;
        let handle_id = self.retain_handle(restored);
        let mut payload_val = parse_json(&payload)?;
        if let Some(obj) = payload_val.as_object_mut() {
            obj.insert("sandboxId".to_owned(), json!(handle_id));
        }
        Ok(payload_val.to_string())
    }

    /// Create a Cloud Service targeting `sandbox:port` and return JSON `ServiceInfo`.
    pub fn create_service(
        &self,
        slug: String,
        sandbox: String,
        port: u16,
    ) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            runtime_ops::create_service_json(&ctx, &slug, &sandbox, port).await
        })
    }

    /// Look up a Cloud Service by slug and return JSON `ServiceInfo`.
    pub fn get_service(&self, slug: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime
            .block_on(async move { runtime_ops::get_service_json(&ctx, &slug).await })
    }

    /// List one page of Cloud Services and return `{ "services": [...], "nextCursor": ... }`.
    pub fn list_services(&self, options_json: Option<String>) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            runtime_ops::list_services_json(&ctx, options_json.as_deref()).await
        })
    }

    /// Update a Cloud Service's target to `sandbox:port` and return JSON `ServiceInfo`.
    pub fn update_service(
        &self,
        slug: String,
        sandbox: String,
        port: u16,
    ) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            runtime_ops::update_service_json(&ctx, &slug, &sandbox, port).await
        })
    }

    /// Enable a disabled Cloud Service and return JSON `ServiceInfo`.
    pub fn enable_service(&self, slug: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime
            .block_on(async move { runtime_ops::enable_service_json(&ctx, &slug).await })
    }

    /// Disable a Cloud Service while retaining its target and return JSON `ServiceInfo`.
    pub fn disable_service(&self, slug: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime
            .block_on(async move { runtime_ops::disable_service_json(&ctx, &slug).await })
    }

    /// Remove a Cloud Service and release its slug.
    pub fn remove_service(&self, slug: String) -> Result<(), NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime
            .block_on(async move { runtime_ops::remove_service(&ctx, &slug).await })
    }

    /// Start a detached background job inside a sandbox and return JSON `JobInfo`.
    pub fn start_job(
        &self,
        sandbox_name: String,
        cmd: String,
        options_json: Option<String>,
    ) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &sandbox_name).await?;
            runtime_ops::job_start_json(&sb, &cmd, options_json.as_deref()).await
        })
    }

    /// List detached jobs inside a sandbox and return JSON `JobPage`.
    pub fn list_jobs(
        &self,
        sandbox_name: String,
        include_all: bool,
        limit: u32,
        cursor: Option<String>,
    ) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &sandbox_name).await?;
            runtime_ops::job_list_json(&sb, include_all, limit, cursor.as_deref()).await
        })
    }

    /// Inspect a detached job and return JSON `JobInfo`.
    pub fn inspect_job(
        &self,
        sandbox_name: String,
        job_id: String,
    ) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &sandbox_name).await?;
            runtime_ops::job_inspect_json(&sb, &job_id).await
        })
    }

    /// Wait for a detached job to finish and return JSON `JobExit`.
    pub fn wait_job(
        &self,
        sandbox_name: String,
        job_id: String,
    ) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &sandbox_name).await?;
            runtime_ops::job_wait_json(&sb, &job_id).await
        })
    }

    /// Send a POSIX signal to a detached job.
    pub fn signal_job(
        &self,
        sandbox_name: String,
        job_id: String,
        signal: i32,
    ) -> Result<(), NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &sandbox_name).await?;
            runtime_ops::job_signal(&sb, &job_id, signal).await
        })
    }

    /// Send SIGKILL to a detached job.
    pub fn kill_job(&self, sandbox_name: String, job_id: String) -> Result<(), NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &sandbox_name).await?;
            runtime_ops::job_kill(&sb, &job_id).await
        })
    }

    /// Read retained logs for a detached job and return a JSON array of `JobLogEntry`.
    pub fn job_logs(
        &self,
        sandbox_name: String,
        job_id: String,
        options_json: Option<String>,
    ) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            let sb = runtime_ops::resolve_sandbox(&ctx, &self.sandboxes, &sandbox_name).await?;
            runtime_ops::job_logs_json(&sb, &job_id, options_json.as_deref()).await
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl NativeBridgeClient {
    fn retain_handle(&self, sandbox: Sandbox) -> String {
        let id = self.next_handle_id.fetch_add(1, Ordering::Relaxed) + 1;
        let handle_id = format!("{}{id}", runtime_ops::SANDBOX_HANDLE_PREFIX);
        let name = sandbox.name().to_owned();
        if let Ok(mut guard) = self.sandboxes.lock() {
            guard.insert(handle_id.clone(), sandbox.clone());
            guard.insert(name, sandbox);
        }
        handle_id
    }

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
            context: BridgeContext::new(adapter) as Arc<dyn Context>,
            sandboxes: Mutex::new(HashMap::new()),
            next_handle_id: AtomicU64::new(0),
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
            MicrosandboxError::SnapshotNotFound(_) => Self::SnapshotNotFound { detail },
            MicrosandboxError::SnapshotAlreadyExists(_) => Self::SnapshotAlreadyExists { detail },
            MicrosandboxError::ServiceNotFound(_) => Self::ServiceNotFound { detail },
            MicrosandboxError::ServiceAlreadyExists(_) => Self::ServiceAlreadyExists { detail },
            MicrosandboxError::Service { slug, error } => {
                let change_state = match error.changed() {
                    ChangeState::Unchanged => "unchanged",
                    ChangeState::Unknown => "unknown",
                }
                .to_owned();
                let (reason, retry_after_ms, raw_code, http_status) = match error {
                    RustServiceError::QuotaExceeded => ("service_quota_exceeded", None, None, None),
                    RustServiceError::SandboxLimitExceeded => {
                        ("sandbox_service_limit_exceeded", None, None, None)
                    }
                    RustServiceError::Conflict => ("service_conflict", None, None, None),
                    RustServiceError::Detached => ("service_detached", None, None, None),
                    RustServiceError::TargetUnreachable { retry_after } => (
                        "target_unreachable",
                        retry_after.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
                        None,
                        None,
                    ),
                    RustServiceError::ChangesPaused { retry_after } => (
                        "service_changes_paused",
                        retry_after.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
                        None,
                        None,
                    ),
                    RustServiceError::TargetNotRunning => ("sandbox_not_running", None, None, None),
                    RustServiceError::OutcomeUnknown => ("outcome_unknown", None, None, None),
                    RustServiceError::Other { code, status, .. } => {
                        ("other", None, Some(code), Some(status))
                    }
                    _ => ("other", None, None, None),
                };
                let metadata_json = json!({
                    "slug": slug,
                    "reason": reason,
                    "changeState": change_state,
                    "retryAfterMs": retry_after_ms,
                    "rawCode": raw_code,
                    "httpStatus": http_status,
                })
                .to_string();
                Self::ServiceError {
                    metadata_json,
                    detail,
                }
            }
            MicrosandboxError::Unsupported { .. } => Self::Unsupported { detail },
            #[cfg(any(feature = "cloud", feature = "local"))]
            MicrosandboxError::Http(ref http_err) if http_err.is_connect() => {
                Self::ConnectFailed { detail }
            }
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
            NativeBridgeError::SnapshotNotFound { detail } => Self::SnapshotNotFound(detail),
            NativeBridgeError::SnapshotAlreadyExists { detail } => {
                Self::SnapshotAlreadyExists(detail)
            }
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
    runtime_ops::is_local_runtime_installed()
}

/// Ensure a local runtime is ready, reusing an existing installation or downloading
/// one on desktop (`local` feature). On mobile builds, returns `{ "bundled": true }`.
#[uniffi::export]
pub fn ensure_runtime() -> Result<String, NativeBridgeError> {
    runtime_ops::ensure_local_runtime_json()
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

fn build_native_runtime() -> Result<Runtime, NativeBridgeError> {
    #[cfg(any(feature = "local", feature = "cloud"))]
    {
        runtime_ops::build_io_runtime()
    }
    #[cfg(not(any(feature = "local", feature = "cloud")))]
    {
        build_portable_runtime()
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

pub(crate) fn parse_json(raw: &str) -> Result<Value, NativeBridgeError> {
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
        assert!(matches!(
            validate_network_policy_json("42".to_owned()),
            Err(NativeBridgeError::InvalidConfig { .. })
        ));
        assert!(matches!(
            client.restore_snapshot(
                "missing-snap".to_owned(),
                Some(json!({ "security": true }).to_string()),
            ),
            Err(NativeBridgeError::InvalidConfig { .. })
        ));
        assert!(matches!(
            client.restore_snapshot(
                "missing-snap".to_owned(),
                Some(json!({ "networkPolicy": 42 }).to_string()),
            ),
            Err(NativeBridgeError::InvalidConfig { .. })
        ));
    }

    #[test]
    fn inline_c_abi_callback_runs_on_caller_thread_and_rejects_null_reply() {
        use std::ffi::{CStr, CString, c_char, c_void};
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
        let ok_str = unsafe { CStr::from_ptr(ok_ptr) }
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
        let err_str = unsafe { CStr::from_ptr(err_ptr) }
            .to_str()
            .unwrap()
            .to_owned();
        unsafe { c_abi::msb_ffi_free_string(err_ptr) };
        assert!(err_str.contains(r#""ok":false"#));

        unsafe { c_abi::msb_ffi_client_free(client) };
    }

    #[test]
    fn runtime_capability_flags_and_constructors_match_compiled_features() {
        assert_eq!(has_local_runtime(), cfg!(feature = "local"));
        assert_eq!(has_cloud_runtime(), cfg!(feature = "cloud"));
        assert_eq!(
            c_abi::msb_ffi_has_local_runtime() != 0,
            cfg!(feature = "local")
        );
        assert_eq!(
            c_abi::msb_ffi_has_cloud_runtime() != 0,
            cfg!(feature = "cloud")
        );

        let test_home =
            std::env::temp_dir().join(format!("msb-uniffi-local-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&test_home);
        let local_opts = json!({ "home": test_home.to_string_lossy() }).to_string();
        let local_res = NativeBridgeClient::new_local(Some(local_opts));
        if cfg!(feature = "local") {
            let client = local_res.expect("local client should initialize when feature = local");
            let listed = client
                .list_sandboxes()
                .expect("list_sandboxes on LocalContext");
            let parsed: Value = serde_json::from_str(&listed).expect("valid JSON");
            assert!(parsed["items"].is_array());
            let snaps = client
                .list_snapshots()
                .expect("list_snapshots on LocalContext");
            let parsed_snaps: Value = serde_json::from_str(&snaps).expect("valid JSON");
            assert!(parsed_snaps["items"].is_array());
        } else {
            assert!(matches!(
                local_res,
                Err(NativeBridgeError::Unsupported { .. })
            ));
        }
        let _ = std::fs::remove_dir_all(&test_home);

        let cloud_res = NativeBridgeClient::new_cloud(Some(
            json!({
                "apiKey": "msb_test_key_123",
                "url": "https://api.microsandbox.invalid"
            })
            .to_string(),
        ));
        if cfg!(feature = "cloud") {
            assert!(
                cloud_res.is_ok(),
                "cloud client should initialize when feature = cloud"
            );
        } else {
            assert!(matches!(
                cloud_res,
                Err(NativeBridgeError::Unsupported { .. })
            ));
        }
    }

    #[test]
    fn portable_config_forwards_runtime_and_metrics_sample_interval() {
        let built = build_sandbox_config_json(
            json!({
                "name": "wasm-metrics-test",
                "image": "alpine",
                "runtime": "wasm",
                "metricsSampleIntervalMs": 2345,
            })
            .to_string(),
        )
        .expect("valid wasm + metricsSampleIntervalMs spec");
        let parsed: Value = serde_json::from_str(&built).expect("valid JSON");
        assert_eq!(parsed["vm_backend"], "wasm");
        assert_eq!(parsed["runtime"]["metrics_sample_interval_ms"], 2345);
        assert_eq!(parsed["runtime"]["disable_metrics_sample"], false);

        let disabled_null = build_sandbox_config_json(
            json!({
                "name": "metrics-disabled-null",
                "image": "alpine",
                "metricsSampleIntervalMs": null,
            })
            .to_string(),
        )
        .expect("valid metricsSampleIntervalMs: null spec");
        let parsed_disabled: Value = serde_json::from_str(&disabled_null).expect("valid JSON");
        assert_eq!(parsed_disabled["runtime"]["disable_metrics_sample"], true);

        let bad_runtime = build_sandbox_config_json(
            json!({
                "name": "bad-runtime-test",
                "image": "alpine",
                "runtime": "bogus",
            })
            .to_string(),
        );
        assert!(matches!(
            bad_runtime,
            Err(NativeBridgeError::InvalidConfig { .. })
        ));
    }

    #[cfg(feature = "cloud")]
    #[test]
    fn cloud_services_and_snapshots_round_trip_over_uniffi_and_c_abi() {
        use std::ffi::{CStr, CString};
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock cloud server");
        let addr = listener.local_addr().expect("mock addr");
        let stop_post_hit = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_post_hit_srv = Arc::clone(&stop_post_hit);
        let uncached_stop_hit = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let uncached_stop_hit_srv = Arc::clone(&uncached_stop_hit);

        let server = thread::spawn(move || {
            let service_json = |status: &str, sandbox: &str, port: u16| {
                json!({
                    "slug": "my-app",
                    "url": "https://my-app.msb.run",
                    "status": status,
                    "target": { "sandbox": sandbox, "port": port },
                    "created_at": "2026-06-01T12:00:00Z",
                    "updated_at": "2026-06-01T12:05:00Z"
                })
                .to_string()
            };
            let wire_manifest = microsandbox_types::snapshot::cloud_manifest::Manifest::from_bytes(
                br#"{"schema":1,"artifact":"snapshot","scope":"disk","created_at":"2026-06-01T12:00:00Z","parent":null,"image":{"ref":"docker.io/library/python:3.12","manifest_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"source_sandbox":"workshop","state":{"kind":"file","format":"raw","fstype":"ext4","upper":{"file":"upper.ext4","size_bytes":4096,"integrity":null}},"labels":{"env":"ci"},"extensions":{},"requires":[]}"#,
            )
            .expect("valid manifest");
            let manifest_digest = wire_manifest.digest().expect("manifest digest");
            let snap_json = json!({
                "kind": "disk",
                "name": "workshop-base",
                "location": { "type": "managed", "id": "snap-uuid-1" },
                "sandbox_id": "sb-uuid-1",
                "digest": manifest_digest,
                "size_bytes": 4096,
                "labels": { "env": "ci" },
                "created_at": "2026-06-01T12:00:00Z",
                "manifest": wire_manifest
            });

            let mut replaced_lookup_count = 0usize;
            let mut uncached_lookup_count = 0usize;
            let mut flaky_destroy_attempts = 0usize;
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");

                if path == "/__stop" {
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                    break;
                }

                let (status, extra_headers, body) = match (method, path) {
                    ("GET", "/v1/services/missing") => (
                        "404 Not Found",
                        "",
                        json!({ "error": { "code": "service_not_found", "message": "service not found" } }).to_string(),
                    ),
                    ("POST", "/v1/services/unreachable-app/enable") => (
                        "422 Unprocessable Entity",
                        "Retry-After: 5\r\n",
                        json!({ "error": { "code": "target_unreachable", "message": "target unreachable" } }).to_string(),
                    ),
                    ("POST", "/v1/services/paused-app/enable") => (
                        "503 Service Unavailable",
                        "Retry-After: 12\r\n",
                        json!({ "error": { "code": "service_changes_paused", "message": "service changes paused" } }).to_string(),
                    ),
                    ("POST", "/v1/services/unknown-app/enable") => (
                        "503 Service Unavailable",
                        "",
                        json!({ "error": { "code": "internal_error", "message": "upstream timeout" } }).to_string(),
                    ),
                    ("POST", "/v1/services") => {
                        ("201 Created", "", service_json("enabled", "web-1", 8080))
                    }
                    ("GET", "/v1/services/my-app") => {
                        ("200 OK", "", service_json("enabled", "web-1", 8080))
                    }
                    ("GET", p) if p.starts_with("/v1/services") => (
                        "200 OK",
                        "",
                        json!({
                            "data": [serde_json::from_str::<Value>(&service_json("enabled", "web-1", 8080)).unwrap()],
                            "next_cursor": "cursor-2",
                            "has_more": true
                        })
                        .to_string(),
                    ),
                    ("PATCH", "/v1/services/my-app") => {
                        ("200 OK", "", service_json("enabled", "web-2", 9090))
                    }
                    ("POST", "/v1/services/my-app/disable") => {
                        ("200 OK", "", service_json("disabled", "web-2", 9090))
                    }
                    ("POST", "/v1/services/my-app/enable") => {
                        ("200 OK", "", service_json("enabled", "web-2", 9090))
                    }
                    ("DELETE", "/v1/services/my-app") => ("204 No Content", "", String::new()),
                    ("GET", "/v1/snapshots/by-name/workshop-base")
                    | ("GET", "/v1/snapshots/snap-uuid-1") => ("200 OK", "", snap_json.to_string()),
                    ("GET", p) if p.starts_with("/v1/snapshots") => (
                        "200 OK",
                        "",
                        json!({
                            "data": [snap_json],
                            "next_cursor": null,
                            "has_more": false
                        })
                        .to_string(),
                    ),
                    ("DELETE", "/v1/snapshots/by-name/workshop-base")
                    | ("DELETE", "/v1/snapshots/snap-uuid-1") => {
                        ("204 No Content", "", String::new())
                    }
                    ("DELETE", "/v1/snapshots/snap-missing-uuid") => (
                        "404 Not Found",
                        "",
                        json!({ "error": { "code": "snapshot_not_found", "message": "snapshot not found" } }).to_string(),
                    ),
                    ("GET", "/v1/snapshots/by-name/snap-missing-uuid")
                    | ("DELETE", "/v1/snapshots/by-name/snap-missing-uuid") => {
                        panic!("remove_snapshot_by_id must never fall back to /by-name/ lookup");
                    }
                    ("GET", "/v1/sandboxes/by-name/workshop-target") => {
                        replaced_lookup_count += 1;
                        let (sb_id, sb_status) = if replaced_lookup_count == 1 {
                            ("sb-uuid-old", "running")
                        } else {
                            ("sb-uuid-new", "stopped")
                        };
                        (
                            "200 OK",
                            "",
                            json!({
                                "id": sb_id,
                                "org_id": "org-uuid-1",
                                "name": "workshop-target",
                                "slug": "workshop-target",
                                "status": sb_status,
                                "ephemeral": false,
                                "created_at": "2026-06-01T12:00:00Z"
                            })
                            .to_string(),
                        )
                    }
                    ("GET", "/v1/sandboxes/sb-uuid-old") => {
                        let st = if stop_post_hit_srv.load(std::sync::atomic::Ordering::SeqCst) {
                            "stopped"
                        } else {
                            "running"
                        };
                        (
                            "200 OK",
                            "",
                            json!({
                                "id": "sb-uuid-old",
                                "org_id": "org-uuid-1",
                                "name": "workshop-target",
                                "slug": "workshop-target",
                                "status": st,
                                "ephemeral": false,
                                "created_at": "2026-06-01T12:00:00Z"
                            })
                            .to_string(),
                        )
                    }
                    ("POST", p) if p.starts_with("/v1/sandboxes/sb-uuid-old/stop") => {
                        stop_post_hit_srv.store(true, std::sync::atomic::Ordering::SeqCst);
                        (
                            "200 OK",
                            "",
                            json!({
                                "id": "sb-uuid-old",
                                "org_id": "org-uuid-1",
                                "name": "workshop-target",
                                "slug": "workshop-target",
                                "status": "stopped",
                                "ephemeral": false,
                                "created_at": "2026-06-01T12:00:00Z"
                            })
                            .to_string(),
                        )
                    }
                    ("GET", "/v1/sandboxes/by-name/uncached-stop-target") => {
                        uncached_lookup_count += 1;
                        let (sb_id, sb_status) = if uncached_lookup_count == 1 {
                            ("sb-uncached-old", "running")
                        } else {
                            ("sb-uncached-new", "stopped")
                        };
                        (
                            "200 OK",
                            "",
                            json!({
                                "id": sb_id,
                                "org_id": "org-uuid-1",
                                "name": "uncached-stop-target",
                                "slug": "uncached-stop-target",
                                "status": sb_status,
                                "ephemeral": false,
                                "created_at": "2026-06-01T12:00:00Z"
                            })
                            .to_string(),
                        )
                    }
                    ("GET", "/v1/sandboxes/sb-uncached-old") => {
                        let st = if uncached_stop_hit_srv.load(std::sync::atomic::Ordering::SeqCst)
                        {
                            "stopped"
                        } else {
                            "running"
                        };
                        (
                            "200 OK",
                            "",
                            json!({
                                "id": "sb-uncached-old",
                                "org_id": "org-uuid-1",
                                "name": "uncached-stop-target",
                                "slug": "uncached-stop-target",
                                "status": st,
                                "ephemeral": false,
                                "created_at": "2026-06-01T12:00:00Z"
                            })
                            .to_string(),
                        )
                    }
                    ("POST", p) if p.starts_with("/v1/sandboxes/sb-uncached-old/stop") => {
                        uncached_stop_hit_srv.store(true, std::sync::atomic::Ordering::SeqCst);
                        (
                            "200 OK",
                            "",
                            json!({
                                "id": "sb-uncached-old",
                                "org_id": "org-uuid-1",
                                "name": "uncached-stop-target",
                                "slug": "uncached-stop-target",
                                "status": "stopped",
                                "ephemeral": false,
                                "created_at": "2026-06-01T12:00:00Z"
                            })
                            .to_string(),
                        )
                    }
                    ("GET", "/v1/sandboxes/by-name/flaky-destroy") => (
                        "200 OK",
                        "",
                        json!({
                            "id": "sb-flaky-1",
                            "org_id": "org-uuid-1",
                            "name": "flaky-destroy",
                            "slug": "flaky-destroy",
                            "status": "stopped",
                            "ephemeral": false,
                            "created_at": "2026-06-01T12:00:00Z"
                        })
                        .to_string(),
                    ),
                    ("DELETE", "/v1/sandboxes/sb-flaky-1") => {
                        flaky_destroy_attempts += 1;
                        if flaky_destroy_attempts == 1 {
                            (
                                "503 Service Unavailable",
                                "",
                                json!({ "error": { "code": "unavailable", "message": "temporary outage" } })
                                    .to_string(),
                            )
                        } else {
                            ("200 OK", "", json!({ "message": "deleted" }).to_string())
                        }
                    }
                    ("POST", p) if p.contains("/snapshots") => {
                        panic!("unexpected snapshot capture against replaced sandbox: {p}");
                    }
                    ("POST", p) if p.starts_with("/v1/sandboxes/sb-uuid-new/") => {
                        panic!("unexpected lifecycle mutation against replacement sandbox: {p}");
                    }
                    _ => (
                        "404 Not Found",
                        "",
                        json!({ "error": { "code": "not_found", "message": format!("unhandled {method} {path}") } }).to_string(),
                    ),
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let opts = json!({
            "apiKey": "msb_test_key_123",
            "url": format!("http://{addr}")
        })
        .to_string();
        let client = NativeBridgeClient::new_cloud(Some(opts.clone())).expect("cloud client");

        // Port 0 and out-of-range limit rejected locally before network I/O.
        assert!(matches!(
            client.create_service("my-app".into(), "web-1".into(), 0),
            Err(NativeBridgeError::InvalidConfig { .. })
        ));
        assert!(matches!(
            client.list_services(Some(json!({ "limit": 0 }).to_string())),
            Err(NativeBridgeError::InvalidConfig { .. })
        ));

        // Cloud Service CRUD over UniFFI NativeBridgeClient.
        let created: Value = serde_json::from_str(
            &client
                .create_service("my-app".into(), "web-1".into(), 8080)
                .expect("create_service"),
        )
        .unwrap();
        assert_eq!(created["slug"], "my-app");
        assert_eq!(created["url"], "https://my-app.msb.run");
        assert_eq!(created["status"], "enabled");
        assert_eq!(created["target"]["sandbox"], "web-1");
        assert_eq!(created["target"]["port"], 8080);

        let fetched: Value =
            serde_json::from_str(&client.get_service("my-app".into()).expect("get_service"))
                .unwrap();
        assert_eq!(fetched["slug"], "my-app");

        let page: Value = serde_json::from_str(
            &client
                .list_services(Some(json!({ "sandbox": "web-1", "limit": 10 }).to_string()))
                .expect("list_services"),
        )
        .unwrap();
        assert_eq!(page["services"].as_array().unwrap().len(), 1);
        assert_eq!(page["nextCursor"], "cursor-2");

        let updated: Value = serde_json::from_str(
            &client
                .update_service("my-app".into(), "web-2".into(), 9090)
                .expect("update_service"),
        )
        .unwrap();
        assert_eq!(updated["target"]["sandbox"], "web-2");
        assert_eq!(updated["target"]["port"], 9090);

        let disabled: Value = serde_json::from_str(
            &client
                .disable_service("my-app".into())
                .expect("disable_service"),
        )
        .unwrap();
        assert_eq!(disabled["status"], "disabled");

        let enabled: Value = serde_json::from_str(
            &client
                .enable_service("my-app".into())
                .expect("enable_service"),
        )
        .unwrap();
        assert_eq!(enabled["status"], "enabled");

        client
            .remove_service("my-app".into())
            .expect("remove_service");

        // Cloud Checkpoint / disk-snapshot CRUD over UniFFI NativeBridgeClient.
        let snaps: Value =
            serde_json::from_str(&client.list_snapshots().expect("list_snapshots")).unwrap();
        let items = snaps["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["id"], "snap-uuid-1");
        assert_eq!(items[0]["name"], "workshop-base");
        assert_eq!(items[0]["scope"], "disk");
        assert_eq!(items[0]["sourceSandbox"], "workshop");

        let snap: Value = serde_json::from_str(
            &client
                .get_snapshot("workshop-base".into())
                .expect("get_snapshot"),
        )
        .unwrap();
        assert_eq!(snap["id"], "snap-uuid-1");
        assert_eq!(snap["sourceSandbox"], "workshop");

        // Volume path strings must never trigger recursive volume deletion.
        assert!(matches!(
            client.remove_snapshot("data/subdir".into()),
            Err(NativeBridgeError::InvalidConfig { .. })
        ));

        client
            .remove_snapshot("workshop-base".into())
            .expect("remove_snapshot");

        // Stale handle deletion by ID must never fall back to /by-name/ lookup.
        assert!(matches!(
            client.remove_snapshot_by_id("snap-missing-uuid".into()),
            Err(NativeBridgeError::SnapshotNotFound { .. })
        ));

        // Documented get -> stop -> second get (after replacement) -> snapshot on ORIGINAL handle
        // must keep per-handle identity isolated so a second lookup never redirects handle 1.
        let h1_json: Value = serde_json::from_str(
            &client
                .get_sandbox("workshop-target".into())
                .expect("get_sandbox h1"),
        )
        .unwrap();
        let h1 = h1_json["sandboxId"].as_str().unwrap().to_owned();
        assert_eq!(h1_json["name"], "workshop-target");
        assert_eq!(h1_json["info"]["status"], "running");
        client.stop_sandbox(h1.clone()).expect("stop_sandbox h1");
        assert!(
            stop_post_hit.load(std::sync::atomic::Ordering::SeqCst),
            "stop_sandbox must actually issue POST /v1/sandboxes/{{id}}/stop"
        );
        // Second lookup returns the replacement sandbox with its own distinct handle.
        let h2_json: Value = serde_json::from_str(
            &client
                .get_sandbox("workshop-target".into())
                .expect("get_sandbox h2"),
        )
        .unwrap();
        let h2 = h2_json["sandboxId"].as_str().unwrap().to_owned();
        assert_ne!(h1, h2);
        assert_eq!(h2_json["info"]["status"], "stopped");
        // Snapshot AND restart on original handle h1 MUST STILL fail with SandboxReplaced even after h2 lookup!
        let replaced_err = client
            .sandbox_snapshot(h1.clone(), "should-fail".into(), None)
            .expect_err(
                "capture on h1 must refuse a replaced sandbox identity even after h2 lookup",
            );
        assert!(
            replaced_err.to_string().contains("replaced"),
            "expected SandboxReplaced error, got: {replaced_err}"
        );
        let restart_replaced_err = client
            .restart_sandbox(h1.clone())
            .expect_err("restart on h1 must refuse a replaced sandbox identity");
        assert!(
            restart_replaced_err.to_string().contains("replaced"),
            "expected SandboxReplaced error on restart, got: {restart_replaced_err}"
        );

        // Releasing a handle removes it from retained storage so it cannot grow without bound.
        client.release_sandbox_handle(h2.clone());
        assert!(matches!(
            client.sandbox_status(h2),
            Err(NativeBridgeError::SandboxNotFound { .. })
        ));

        // Failed destroy (HTTP 503) must NOT invalidate the handle before success.
        let flaky_json: Value = serde_json::from_str(
            &client
                .get_sandbox("flaky-destroy".into())
                .expect("get_sandbox flaky"),
        )
        .unwrap();
        let flaky_h = flaky_json["sandboxId"].as_str().unwrap().to_owned();
        assert!(
            client.destroy_sandbox(flaky_h.clone()).is_err(),
            "first destroy attempt returns 503"
        );
        assert_eq!(
            client
                .sandbox_status(flaky_h.clone())
                .expect("handle remains valid after failed destroy"),
            "stopped"
        );
        client
            .destroy_sandbox(flaky_h.clone())
            .expect("retry destroy succeeds");
        assert!(matches!(
            client.sandbox_status(flaky_h),
            Err(NativeBridgeError::SandboxNotFound { .. })
        ));

        // Uncached stop -> snapshot workflow (e.g. Dart) must also retain the stopped handle.
        client
            .stop_sandbox("uncached-stop-target".into())
            .expect("uncached stop_sandbox");
        assert!(
            uncached_stop_hit.load(std::sync::atomic::Ordering::SeqCst),
            "uncached stop_sandbox must actually issue POST /v1/sandboxes/{{id}}/stop"
        );
        let uncached_err = client
            .sandbox_snapshot("uncached-stop-target".into(), "should-fail".into(), None)
            .expect_err("uncached stop -> snapshot must refuse a replaced sandbox");
        assert!(
            uncached_err.to_string().contains("replaced"),
            "expected SandboxReplaced error, got: {uncached_err}"
        );

        // Malformed snapshot options (including explicit nulls) must fail locally with InvalidConfig.
        for bad_opts in [
            "42",
            r#"{"name":null}"#,
            r#"{"full":null}"#,
            r#"{"recordIntegrity":null}"#,
            r#"{"guestFlush":null}"#,
            r#"{"labels":null}"#,
            r#"{"full":"yes"}"#,
            r#"{"guestFlush":"bogus"}"#,
            r#"{"labels":{"env":123}}"#,
            r#"{"unknownKey":true}"#,
        ] {
            assert!(
                matches!(
                    client.sandbox_snapshot(
                        "workshop-target".into(),
                        "bad-opts".into(),
                        Some(bad_opts.to_owned()),
                    ),
                    Err(NativeBridgeError::InvalidConfig { .. })
                ),
                "expected InvalidConfig for malformed options: {bad_opts}"
            );
        }

        // Refused connection on a Service change maps to ConnectFailed (ChangeState::Unchanged).
        let dead_listener = TcpListener::bind("127.0.0.1:0").expect("bind dead port");
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);
        let dead_client = NativeBridgeClient::new_cloud(Some(
            json!({
                "apiKey": "msb_test_key_123",
                "url": format!("http://{dead_addr}")
            })
            .to_string(),
        ))
        .expect("dead cloud client");
        assert!(matches!(
            dead_client.enable_service("my-app".into()),
            Err(NativeBridgeError::ConnectFailed { .. })
        ));

        // Service errors preserve structured codes and retry/outcome metadata.
        assert!(matches!(
            client.get_service("missing".into()),
            Err(NativeBridgeError::ServiceNotFound { .. })
        ));
        match client.enable_service("unreachable-app".into()) {
            Err(NativeBridgeError::ServiceError { metadata_json, .. }) => {
                let meta: Value = serde_json::from_str(&metadata_json).unwrap();
                assert_eq!(meta["slug"], "unreachable-app");
                assert_eq!(meta["reason"], "target_unreachable");
                assert_eq!(meta["changeState"], "unchanged");
                assert_eq!(meta["retryAfterMs"], 5_000);
            }
            other => panic!("expected ServiceError(target_unreachable), got {other:?}"),
        }
        match client.enable_service("paused-app".into()) {
            Err(NativeBridgeError::ServiceError { metadata_json, .. }) => {
                let meta: Value = serde_json::from_str(&metadata_json).unwrap();
                assert_eq!(meta["slug"], "paused-app");
                assert_eq!(meta["reason"], "service_changes_paused");
                assert_eq!(meta["changeState"], "unchanged");
                assert_eq!(meta["retryAfterMs"], 12_000);
            }
            other => panic!("expected ServiceError(service_changes_paused), got {other:?}"),
        }
        match client.enable_service("unknown-app".into()) {
            Err(NativeBridgeError::ServiceError { metadata_json, .. }) => {
                let meta: Value = serde_json::from_str(&metadata_json).unwrap();
                assert_eq!(meta["slug"], "unknown-app");
                assert_eq!(meta["reason"], "outcome_unknown");
                assert_eq!(meta["changeState"], "unknown");
            }
            other => panic!("expected ServiceError(outcome_unknown), got {other:?}"),
        }

        // C ABI round-trip (used by Dart SDK).
        let c_opts = CString::new(opts).unwrap();
        let ffi_client = unsafe { c_abi::msb_ffi_client_new_cloud(c_opts.as_ptr()) };
        assert!(!ffi_client.is_null());

        let c_slug = CString::new("my-app").unwrap();
        let c_sb = CString::new("web-1").unwrap();
        let raw_svc = unsafe {
            c_abi::msb_ffi_client_create_service(ffi_client, c_slug.as_ptr(), c_sb.as_ptr(), 8080)
        };
        let svc_env = unsafe { CStr::from_ptr(raw_svc) }
            .to_str()
            .unwrap()
            .to_owned();
        unsafe { c_abi::msb_ffi_free_string(raw_svc) };
        let parsed_env: Value = serde_json::from_str(&svc_env).unwrap();
        assert_eq!(parsed_env["ok"], true);
        let inner: Value = serde_json::from_str(parsed_env["result"].as_str().unwrap()).unwrap();
        assert_eq!(inner["url"], "https://my-app.msb.run");

        let raw_snaps = unsafe { c_abi::msb_ffi_client_list_snapshots(ffi_client) };
        let snaps_env = unsafe { CStr::from_ptr(raw_snaps) }
            .to_str()
            .unwrap()
            .to_owned();
        unsafe { c_abi::msb_ffi_free_string(raw_snaps) };
        let parsed_snaps_env: Value = serde_json::from_str(&snaps_env).unwrap();
        assert_eq!(parsed_snaps_env["ok"], true);

        // Malformed non-null UTF-8 in optional options must fail closed with INVALID_CONFIG.
        let bad_utf8: [u8; 3] = [0xff, 0xfe, 0x00];
        let raw_bad =
            unsafe { c_abi::msb_ffi_client_list_services(ffi_client, bad_utf8.as_ptr().cast()) };
        let bad_env: Value =
            serde_json::from_str(unsafe { CStr::from_ptr(raw_bad) }.to_str().unwrap()).unwrap();
        unsafe { c_abi::msb_ffi_free_string(raw_bad) };
        assert_eq!(bad_env["ok"], false);
        assert_eq!(bad_env["code"], "INVALID_CONFIG");

        // C ABI preserves structured ServiceError fields.
        let c_unreach = CString::new("unreachable-app").unwrap();
        let raw_se =
            unsafe { c_abi::msb_ffi_client_enable_service(ffi_client, c_unreach.as_ptr()) };
        let se_env: Value =
            serde_json::from_str(unsafe { CStr::from_ptr(raw_se) }.to_str().unwrap()).unwrap();
        unsafe { c_abi::msb_ffi_free_string(raw_se) };
        assert_eq!(se_env["ok"], false);
        assert_eq!(se_env["code"], "SERVICE_ERROR");
        assert_eq!(se_env["serviceError"]["reason"], "target_unreachable");
        assert_eq!(se_env["serviceError"]["changeState"], "unchanged");
        assert_eq!(se_env["serviceError"]["retryAfterMs"], 5_000);

        // C ABI handle lookup and release prevents retained-handle leaks in Dart.
        let c_flaky = CString::new("flaky-destroy").unwrap();
        let raw_get = unsafe { c_abi::msb_ffi_client_get_sandbox(ffi_client, c_flaky.as_ptr()) };
        let get_env: Value =
            serde_json::from_str(unsafe { CStr::from_ptr(raw_get) }.to_str().unwrap()).unwrap();
        unsafe { c_abi::msb_ffi_free_string(raw_get) };
        assert_eq!(get_env["ok"], true);
        let get_inner: Value = serde_json::from_str(get_env["result"].as_str().unwrap()).unwrap();
        let c_handle = CString::new(get_inner["sandboxId"].as_str().unwrap()).unwrap();

        let raw_rel =
            unsafe { c_abi::msb_ffi_client_release_sandbox_handle(ffi_client, c_handle.as_ptr()) };
        let rel_env: Value =
            serde_json::from_str(unsafe { CStr::from_ptr(raw_rel) }.to_str().unwrap()).unwrap();
        unsafe { c_abi::msb_ffi_free_string(raw_rel) };
        assert_eq!(rel_env["ok"], true);

        let raw_after =
            unsafe { c_abi::msb_ffi_client_sandbox_status(ffi_client, c_handle.as_ptr()) };
        let after_env: Value =
            serde_json::from_str(unsafe { CStr::from_ptr(raw_after) }.to_str().unwrap()).unwrap();
        unsafe { c_abi::msb_ffi_free_string(raw_after) };
        assert_eq!(after_env["ok"], false);
        assert_eq!(after_env["code"], "SANDBOX_NOT_FOUND");

        unsafe { c_abi::msb_ffi_client_free(ffi_client) };

        if let Ok(mut stop) = std::net::TcpStream::connect(addr) {
            let _ = stop.write_all(b"GET /__stop HTTP/1.1\r\nHost: localhost\r\n\r\n");
        }
        let _ = server.join();
    }
}
