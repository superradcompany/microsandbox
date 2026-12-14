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
use std::sync::{Arc, Mutex, OnceLock};

use chrono::DateTime;
use futures::future::BoxFuture;
use microsandbox::{
    BridgeContext, BridgeTransport, Context, MicrosandboxError, MicrosandboxResult, Sandbox,
    build_portable_sandbox_config, build_portable_volume_config, parse_portable_network_policy,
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
            context: BridgeContext::new(adapter) as Arc<dyn Context>,
            sandboxes: Mutex::new(HashMap::new()),
        }))
    }

    /// Construct a desktop [`LocalContext`](microsandbox::LocalContext) client
    /// backed by `msb` (`libkrun` KVM/HVF/WHP by default, or `unkernel`).
    #[uniffi::constructor]
    pub fn new_local(options_json: Option<String>) -> Result<Arc<Self>, NativeBridgeError> {
        let context = runtime_ops::build_local_context(options_json.as_deref())?;
        let runtime = build_native_runtime()?;
        Ok(Arc::new(Self {
            runtime,
            context,
            sandboxes: Mutex::new(HashMap::new()),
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

        if let Ok(mut guard) = self.sandboxes.lock() {
            guard.insert(name.clone(), sandbox);
        }

        Ok(json!({
            "name": name,
            "config": config_json,
        })
        .to_string())
    }

    /// Look up a sandbox by name via `sdk/rust`.
    pub fn get_sandbox(&self, name: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        let sandbox = self.runtime.block_on(async move {
            ctx.sandboxes()
                .get(&name)
                .await
                .map_err(NativeBridgeError::from)
        })?;
        let resolved_name = sandbox.name().to_owned();
        if let Ok(mut guard) = self.sandboxes.lock() {
            guard.insert(resolved_name.clone(), sandbox);
        }
        Ok(json!({ "name": resolved_name }).to_string())
    }

    /// List sandboxes via `sdk/rust`, returning `{ "items": [SandboxInfo, ...], "nextCursor": ... }`.
    pub fn list_sandboxes(&self) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime
            .block_on(async move { runtime_ops::list_sandboxes_json(&ctx).await })
    }

    /// Inspect a sandbox by name and return JSON `SandboxInfo`.
    pub fn sandbox_info(&self, name: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime
            .block_on(async move { runtime_ops::sandbox_info_json(&ctx, &name).await })
    }

    /// Inspect a sandbox's persisted/active configuration and return portable JSON `SandboxConfig`.
    pub fn sandbox_config(&self, name: String) -> Result<String, NativeBridgeError> {
        let ctx = Arc::clone(&self.context);
        self.runtime
            .block_on(async move { runtime_ops::sandbox_config_json(&ctx, &name).await })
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
        if let Ok(mut guard) = self.sandboxes.lock() {
            guard.insert(resolved_name.clone(), sandbox);
        }
        Ok(json!({ "name": resolved_name }).to_string())
    }

    /// Gracefully stop a sandbox by name.
    pub fn stop_sandbox(&self, name: String) -> Result<(), NativeBridgeError> {
        let retained = self.sandboxes.lock().ok().and_then(|mut g| g.remove(&name));
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            if let Some(sb) = retained {
                sb.stop().await.map_err(NativeBridgeError::from)?;
                return Ok(());
            }
            ctx.sandbox_ops()
                .stop(ctx.clone(), &name)
                .await
                .map_err(NativeBridgeError::from)
        })
    }

    /// Force-kill a sandbox by name.
    pub fn kill_sandbox(&self, name: String) -> Result<(), NativeBridgeError> {
        let retained = self.sandboxes.lock().ok().and_then(|mut g| g.remove(&name));
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            if let Some(sb) = retained {
                sb.kill().await.map_err(NativeBridgeError::from)?;
                return Ok(());
            }
            ctx.sandbox_ops()
                .kill(ctx.clone(), &name)
                .await
                .map_err(NativeBridgeError::from)
        })
    }

    /// Stop and remove a sandbox in one operation.
    pub fn destroy_sandbox(&self, name: String) -> Result<(), NativeBridgeError> {
        let retained = self.sandboxes.lock().ok().and_then(|mut g| g.remove(&name));
        let ctx = Arc::clone(&self.context);
        self.runtime.block_on(async move {
            if let Some(sb) = retained {
                sb.destroy().await.map_err(NativeBridgeError::from)?;
                return Ok(());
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
            let entries = ctx
                .sandbox_ops()
                .logs(ctx.clone(), &name, &opts)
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
        if let Ok(mut guard) = self.sandboxes.lock() {
            guard.insert(forked.name().to_owned(), forked);
        }
        Ok(payload)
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
        if let Ok(mut guard) = self.sandboxes.lock() {
            guard.insert(restored.name().to_owned(), restored);
        }
        Ok(payload)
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

/// Return whether this build includes the desktop local VM runtime (`msb` + `libkrun` / `unkernel`).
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
}
