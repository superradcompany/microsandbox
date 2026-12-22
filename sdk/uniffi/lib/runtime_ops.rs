//! Native runtime context construction (`LocalContext`, `RemoteContext`) and
//! `Sandbox` execution / filesystem JSON dispatch helpers for `sdk/uniffi`.

use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use microsandbox::{
    Checkpoint, CloudCreateServiceRequest, CloudUpdateServiceRequest, Context, ContextKind,
    JobError, JobId, JobInfo, MicrosandboxError, Sandbox, SandboxConfig, SandboxListBuilder,
    Service, ServiceListBuilder, ServiceStatus, ServiceTarget, Snapshot, SnapshotScope,
    jobs::{JobLogOptions, JobOutputSource, JobState},
    sandbox::{FsEntryKind, RootfsSource, SandboxRecord, SandboxStatus, SecurityProfile},
    snapshot::{GuestFlush, SnapshotReference},
};
use microsandbox_types::{
    Action, Destination, DestinationGroup, Direction, NetworkPolicy, OutboundProxy, Protocol,
    SandboxLogLevel, SecretSource,
    snapshot::{
        SnapshotState,
        saved_config::{SAVED_CONFIG_EXTENSION, SavedSandboxConfig},
    },
};
use serde_json::{Map, Value, json};
#[cfg(any(feature = "local", feature = "cloud"))]
use tokio::runtime::{Builder as RuntimeBuilder, Runtime};

use crate::{NativeBridgeError, parse_json};

//--------------------------------------------------------------------------------------------------
// Functions: Context Builders
//--------------------------------------------------------------------------------------------------

/// Construct a multi-threaded Tokio runtime with IO + time enabled when
/// `local` or `cloud` is compiled in.
#[cfg(any(feature = "local", feature = "cloud"))]
pub(crate) fn build_io_runtime() -> Result<Runtime, NativeBridgeError> {
    RuntimeBuilder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| NativeBridgeError::Transport {
            detail: format!("failed to initialize IO runtime: {e}"),
        })
}

/// Construct a desktop [`LocalContext`](microsandbox::LocalContext) from an
/// optional JSON options object.
#[cfg(feature = "local")]
pub(crate) fn build_local_context(
    options_json: Option<&str>,
) -> Result<Arc<dyn Context>, NativeBridgeError> {
    use std::path::PathBuf;

    use microsandbox::LocalContext;

    let mut builder = LocalContext::builder();

    if let Some(raw) = options_json
        && !raw.trim().is_empty()
    {
        let opts = parse_json(raw)?;

        if let Some(home) = opts.get("home").and_then(Value::as_str) {
            builder = builder.home(PathBuf::from(home));
        }

        if let Some(dir) = opts.get("sandboxesDir").and_then(Value::as_str) {
            builder = builder.sandboxes_dir(PathBuf::from(dir));
        }

        if let Some(dir) = opts.get("volumesDir").and_then(Value::as_str) {
            builder = builder.volumes_dir(PathBuf::from(dir));
        }

        if let Some(dir) = opts.get("snapshotsDir").and_then(Value::as_str) {
            builder = builder.snapshots_dir(PathBuf::from(dir));
        }

        if let Some(dir) = opts.get("cacheDir").and_then(Value::as_str) {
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
pub(crate) fn build_local_context(
    _options_json: Option<&str>,
) -> Result<Arc<dyn Context>, NativeBridgeError> {
    Err(NativeBridgeError::Unsupported {
        detail: "local desktop VM runtime is not compiled into this target build".to_owned(),
    })
}

/// Construct a Managed Cloud [`RemoteContext`](microsandbox::RemoteContext) from
/// an optional JSON options object (`apiKey`, `url`, `profile`, `requestTimeoutMs`).
#[cfg(feature = "cloud")]
pub(crate) fn build_cloud_context(
    options_json: Option<&str>,
) -> Result<Arc<dyn Context>, NativeBridgeError> {
    use microsandbox::RemoteContext;

    let Some(raw) = options_json.filter(|s| !s.trim().is_empty()) else {
        let ctx = RemoteContext::from_env().map_err(NativeBridgeError::from)?;
        return Ok(Arc::new(ctx) as Arc<dyn Context>);
    };

    let opts = parse_json(raw)?;

    if let Some(profile) = opts.get("profile").and_then(Value::as_str) {
        let ctx = RemoteContext::from_profile(profile).map_err(NativeBridgeError::from)?;
        return Ok(Arc::new(ctx) as Arc<dyn Context>);
    }

    let mut builder = RemoteContext::builder();

    if let Some(api_key) = opts.get("apiKey").and_then(Value::as_str) {
        builder = builder.api_key(api_key);
    }

    if let Some(url) = opts.get("url").and_then(Value::as_str) {
        builder = builder.url(url);
    }

    if let Some(timeout_ms) = opts.get("requestTimeoutMs").and_then(Value::as_u64) {
        builder = builder.request_timeout(Duration::from_millis(timeout_ms));
    }

    if let Some(ua) = opts.get("userAgent").and_then(Value::as_str) {
        builder = builder.user_agent(ua);
    }

    let ctx = builder.build().map_err(NativeBridgeError::from)?;
    Ok(Arc::new(ctx) as Arc<dyn Context>)
}

/// Fallback when compiled without the `cloud` Cargo feature.
#[cfg(not(feature = "cloud"))]
pub(crate) fn build_cloud_context(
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
    microsandbox::setup::is_runtime_installed(&microsandbox::config::GlobalConfig::default())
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
        .block_on(microsandbox::setup::ensure_runtime(
            &microsandbox::config::GlobalConfig::default(),
            microsandbox::setup::InstallOptions::default(),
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

//--------------------------------------------------------------------------------------------------
// Functions: Sandbox Lookup & Execution
//--------------------------------------------------------------------------------------------------

/// Prefix for opaque per-handle keys retained in `NativeBridgeClient.sandboxes`.
pub(crate) const SANDBOX_HANDLE_PREFIX: &str = "__msb_handle:";

/// Return `true` if `key` is an opaque per-handle token rather than a sandbox name.
pub(crate) fn is_sandbox_handle_key(key: &str) -> bool {
    key.starts_with(SANDBOX_HANDLE_PREFIX)
}

/// Resolve a live retained `Sandbox` handle or look it up through `ctx`.
pub(crate) async fn resolve_sandbox(
    ctx: &Arc<dyn Context>,
    retained: &Mutex<HashMap<String, Sandbox>>,
    name: &str,
) -> Result<Sandbox, NativeBridgeError> {
    if let Ok(guard) = retained.lock()
        && let Some(sb) = guard.get(name)
    {
        return Ok(sb.clone());
    }

    if is_sandbox_handle_key(name) {
        return Err(NativeBridgeError::SandboxNotFound {
            detail: format!("sandbox handle '{name}' is no longer active"),
        });
    }

    let sb = ctx
        .sandboxes()
        .get(name)
        .await
        .map_err(NativeBridgeError::from)?;

    if let Ok(mut guard) = retained.lock() {
        guard.insert(name.to_owned(), sb.clone());
    }

    Ok(sb)
}

/// Execute a command or shell script inside a sandbox and return JSON output.
pub(crate) async fn exec_sandbox_json(
    sandbox: &Sandbox,
    cmd: Option<&str>,
    options_json: Option<&str>,
) -> Result<String, NativeBridgeError> {
    let opts_val = match options_json.filter(|s| !s.trim().is_empty()) {
        Some(raw) => parse_json(raw)?,
        None => json!({}),
    };

    let apply_options = move |mut b: microsandbox::sandbox::ExecOptionsBuilder| {
        if let Some(args) = opts_val.get("args").and_then(Value::as_array) {
            let strs: Vec<String> = args
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
            b = b.args(strs);
        }

        if let Some(cwd) = opts_val.get("cwd").and_then(Value::as_str) {
            b = b.cwd(cwd);
        }

        if let Some(user) = opts_val.get("user").and_then(Value::as_str) {
            b = b.user(user);
        }

        if let Some(env_obj) = opts_val.get("env").and_then(Value::as_object) {
            for (k, v) in env_obj {
                if let Some(val) = v.as_str() {
                    b = b.env(k.clone(), val.to_owned());
                }
            }
        }

        if let Some(timeout_ms) = opts_val.get("timeoutMs").and_then(Value::as_u64) {
            b = b.timeout(Duration::from_millis(timeout_ms));
        }

        if let Some(stdin_b64) = opts_val.get("stdinBase64").and_then(Value::as_str)
            && let Ok(bytes) = BASE64_STANDARD.decode(stdin_b64)
        {
            b = b.stdin_bytes(bytes);
        } else if let Some(stdin_text) = opts_val.get("stdinText").and_then(Value::as_str) {
            b = b.stdin_bytes(stdin_text.as_bytes().to_vec());
        } else if opts_val.get("stdinMode").and_then(Value::as_str) == Some("null") {
            b = b.stdin_null();
        }

        b
    };

    let output = match cmd {
        Some(program) => sandbox
            .exec_with(program, apply_options)
            .await
            .map_err(NativeBridgeError::from)?,
        None => sandbox
            .exec_default_with(apply_options)
            .await
            .map_err(NativeBridgeError::from)?,
    };

    let status = output.status();
    Ok(json!({
        "status": {
            "code": status.code,
            "success": status.success,
        },
        "stdoutBase64": BASE64_STANDARD.encode(output.stdout_bytes()),
        "stderrBase64": BASE64_STANDARD.encode(output.stderr_bytes()),
    })
    .to_string())
}

/// Execute a command inside a sandbox over a native in-process SSH session and
/// return JSON `{ status, stdoutBase64, stderrBase64 }`.
///
/// `inactivity_timeout_secs == Some(0)` disables the inactivity timeout.
#[cfg(any(feature = "local", feature = "cloud"))]
pub(crate) async fn ssh_exec_json(
    sandbox: &Sandbox,
    command: &str,
    inactivity_timeout_secs: Option<u64>,
) -> Result<String, NativeBridgeError> {
    let client = sandbox
        .ssh()
        .connect_with(|opts| match inactivity_timeout_secs {
            Some(0) => opts.disable_inactivity_timeout(),
            Some(secs) => opts.inactivity_timeout(Duration::from_secs(secs)),
            None => opts,
        })
        .await
        .map_err(NativeBridgeError::from)?;

    let output = client
        .exec(command)
        .await
        .map_err(NativeBridgeError::from)?;
    let _ = client.close().await;

    Ok(json!({
        "status": {
            "code": output.status,
            "success": output.status == 0,
        },
        "stdoutBase64": BASE64_STANDARD.encode(&output.stdout),
        "stderrBase64": BASE64_STANDARD.encode(&output.stderr),
    })
    .to_string())
}

/// Fallback when compiled without `local` or `cloud` features (mobile builds).
#[cfg(not(any(feature = "local", feature = "cloud")))]
pub(crate) async fn ssh_exec_json(
    _sandbox: &Sandbox,
    _command: &str,
    _inactivity_timeout_secs: Option<u64>,
) -> Result<String, NativeBridgeError> {
    Err(NativeBridgeError::Unsupported {
        detail: "native SSH sessions require a desktop or cloud build".to_owned(),
    })
}

//--------------------------------------------------------------------------------------------------
// Functions: Filesystem Operations
//--------------------------------------------------------------------------------------------------

/// Read a guest file and return `{ "dataBase64": "..." }`.
pub(crate) async fn fs_read_json(
    sandbox: &Sandbox,
    path: &str,
) -> Result<String, NativeBridgeError> {
    let bytes = sandbox
        .fs()
        .read(path)
        .await
        .map_err(NativeBridgeError::from)?;
    Ok(json!({
        "dataBase64": BASE64_STANDARD.encode(&bytes),
    })
    .to_string())
}

/// Write base64-encoded bytes to a guest file.
pub(crate) async fn fs_write_base64(
    sandbox: &Sandbox,
    path: &str,
    data_base64: &str,
) -> Result<(), NativeBridgeError> {
    let bytes =
        BASE64_STANDARD
            .decode(data_base64)
            .map_err(|e| NativeBridgeError::InvalidConfig {
                detail: format!("invalid base64 payload: {e}"),
            })?;
    sandbox
        .fs()
        .write(path, bytes)
        .await
        .map_err(NativeBridgeError::from)
}

/// List a guest directory and return a JSON array of `FsEntry` objects.
pub(crate) async fn fs_list_json(
    sandbox: &Sandbox,
    path: &str,
) -> Result<String, NativeBridgeError> {
    let entries = sandbox
        .fs()
        .list(path)
        .await
        .map_err(NativeBridgeError::from)?;
    let out: Vec<Value> = entries
        .into_iter()
        .map(|entry| {
            json!({
                "path": entry.path,
                "kind": fs_kind_wire(entry.kind),
                "size": entry.size,
                "mode": entry.mode,
                "uid": entry.uid,
                "gid": entry.gid,
                "modifiedMs": entry.modified.map(|dt| dt.timestamp_millis()),
            })
        })
        .collect();
    Ok(Value::Array(out).to_string())
}

/// Stat a guest path and return a JSON `FsMetadata` object.
pub(crate) async fn fs_stat_json(
    sandbox: &Sandbox,
    path: &str,
) -> Result<String, NativeBridgeError> {
    let meta = sandbox
        .fs()
        .stat(path)
        .await
        .map_err(NativeBridgeError::from)?;
    Ok(json!({
        "kind": fs_kind_wire(meta.kind),
        "size": meta.size,
        "mode": meta.mode,
        "uid": meta.uid,
        "gid": meta.gid,
        "modifiedMs": meta.modified.map(|dt| dt.timestamp_millis()),
    })
    .to_string())
}

/// Copy a host file into the guest.
pub(crate) async fn fs_copy_from_host(
    sandbox: &Sandbox,
    host_path: &str,
    guest_path: &str,
) -> Result<(), NativeBridgeError> {
    sandbox
        .fs()
        .copy_from_host(Path::new(host_path), guest_path)
        .await
        .map_err(NativeBridgeError::from)
}

/// Copy a guest file to the host.
pub(crate) async fn fs_copy_to_host(
    sandbox: &Sandbox,
    guest_path: &str,
    host_path: &str,
) -> Result<(), NativeBridgeError> {
    sandbox
        .fs()
        .copy_to_host(guest_path, Path::new(host_path))
        .await
        .map_err(NativeBridgeError::from)
}

//--------------------------------------------------------------------------------------------------
// Functions: Lifecycle, Snapshots & Jobs
//--------------------------------------------------------------------------------------------------

/// List sandboxes via `ctx.sandbox_ops()` and return JSON `{ "items": [SandboxInfo, ...], "nextCursor": ... }`.
pub(crate) async fn list_sandboxes_json(
    ctx: &Arc<dyn Context>,
) -> Result<String, NativeBridgeError> {
    let page = ctx
        .sandbox_ops()
        .list(ctx.clone(), SandboxListBuilder::default())
        .await
        .map_err(NativeBridgeError::from)?;
    let items: Vec<Value> = page
        .sandboxes
        .iter()
        .map(|record| serialize_sandbox_record_info(record, ctx.kind()))
        .collect();
    Ok(json!({
        "items": items,
        "nextCursor": page.next_cursor,
    })
    .to_string())
}

/// Inspect a sandbox by name and return JSON `SandboxInfo`.
pub(crate) async fn sandbox_info_json(
    ctx: &Arc<dyn Context>,
    retained: &Mutex<HashMap<String, Sandbox>>,
    name: &str,
) -> Result<String, NativeBridgeError> {
    let record = resolve_sandbox_record(ctx, retained, name).await?;
    Ok(serialize_sandbox_record_info(&record, ctx.kind()).to_string())
}

/// Inspect a sandbox's persisted/active configuration and return portable JSON `SandboxConfig`.
pub(crate) async fn sandbox_config_json(
    ctx: &Arc<dyn Context>,
    retained: &Mutex<HashMap<String, Sandbox>>,
    name: &str,
) -> Result<String, NativeBridgeError> {
    let record = resolve_sandbox_record(ctx, retained, name).await?;
    Ok(serialize_sandbox_record_config(&record, ctx.kind()).to_string())
}

async fn resolve_sandbox_record(
    ctx: &Arc<dyn Context>,
    retained: &Mutex<HashMap<String, Sandbox>>,
    name: &str,
) -> Result<SandboxRecord, NativeBridgeError> {
    if is_sandbox_handle_key(name) {
        let sb = resolve_sandbox(ctx, retained, name).await?;
        let record = ctx
            .sandbox_ops()
            .get(ctx.clone(), sb.name())
            .await
            .map_err(NativeBridgeError::from)?;
        if record.id() != sb.id() {
            return Err(NativeBridgeError::from(
                MicrosandboxError::SandboxReplaced {
                    name: sb.name().to_owned(),
                    expected: sb.id().to_string(),
                    actual: record.id().to_string(),
                },
            ));
        }
        return Ok(record);
    }

    ctx.sandbox_ops()
        .get(ctx.clone(), name)
        .await
        .map_err(NativeBridgeError::from)
}

/// Apply a resource/config modification patch to a sandbox and return JSON plan.
#[cfg(any(feature = "local", feature = "cloud"))]
pub(crate) async fn sandbox_modify_json(
    ctx: &Arc<dyn Context>,
    sandbox: &Sandbox,
    options_json: &str,
) -> Result<String, NativeBridgeError> {
    let opts = parse_json(options_json)?;
    let mut builder = sandbox.modify();

    let requested_cpus = parse_opt_u8_positive(&opts, "cpus")?;
    let requested_max_cpus = parse_opt_u8_positive(&opts, "maxCpus")?;
    let requested_mem = parse_opt_u32_positive(&opts, "memoryMib")?;
    let requested_max_mem = parse_opt_u32_positive(&opts, "maxMemoryMib")?;

    if let Some(cpus) = requested_cpus {
        builder = builder.cpus(cpus);
    }

    if let Some(max_cpus) = requested_max_cpus {
        builder = builder.max_cpus(max_cpus);
    }

    if let Some(mib) = requested_mem {
        builder = builder.memory(mib);
    }

    if let Some(max_mib) = requested_max_mem {
        builder = builder.max_memory(max_mib);
    }

    if let Some(workdir) = opts.get("workdir").and_then(Value::as_str) {
        builder = builder.workdir(workdir);
    }

    let plan = builder.apply().await.map_err(NativeBridgeError::from)?;

    let (effective_cpus, effective_mem) = match ctx
        .sandbox_ops()
        .get(ctx.clone(), sandbox.name())
        .await
        .ok()
        .and_then(|record| extract_sandbox_config(&record))
    {
        Some(cfg) => (
            requested_cpus.map(|_| cfg.spec.resources.cpus),
            requested_mem.map(|_| cfg.spec.resources.memory_mib),
        ),
        None => (requested_cpus, requested_mem),
    };

    Ok(json!({
        "cpus": effective_cpus,
        "memoryMib": effective_mem,
        "applied": plan.applied,
        "status": plan.status,
    })
    .to_string())
}

/// Fallback when compiled without `local` or `cloud` features (mobile builds).
#[cfg(not(any(feature = "local", feature = "cloud")))]
pub(crate) async fn sandbox_modify_json(
    _ctx: &Arc<dyn Context>,
    _sandbox: &Sandbox,
    _options_json: &str,
) -> Result<String, NativeBridgeError> {
    Err(NativeBridgeError::Unsupported {
        detail: "native sandbox modify requires a desktop or cloud build".to_owned(),
    })
}

struct ParsedSnapshotCaptureOptions {
    name: Option<String>,
    full: Option<bool>,
    record_integrity: Option<bool>,
    guest_flush: Option<GuestFlush>,
    labels: Vec<(String, String)>,
}

fn parse_snapshot_capture_options(
    options_json: Option<&str>,
) -> Result<ParsedSnapshotCaptureOptions, NativeBridgeError> {
    let opts_val = match options_json.filter(|s| !s.trim().is_empty()) {
        Some(raw) => parse_json(raw)?,
        None => json!({}),
    };
    let obj = opts_val
        .as_object()
        .ok_or_else(|| NativeBridgeError::InvalidConfig {
            detail: "snapshot capture options must be a JSON object".to_owned(),
        })?;

    let mut parsed = ParsedSnapshotCaptureOptions {
        name: None,
        full: None,
        record_integrity: None,
        guest_flush: None,
        labels: Vec::new(),
    };

    for (key, value) in obj {
        match key.as_str() {
            "name" => match value {
                Value::String(s) => {
                    let trimmed = s.trim();
                    if trimmed.is_empty() {
                        return Err(NativeBridgeError::InvalidConfig {
                            detail: "snapshot option 'name' must not be empty".to_owned(),
                        });
                    }
                    parsed.name = Some(trimmed.to_owned());
                }
                _ => {
                    return Err(NativeBridgeError::InvalidConfig {
                        detail: "snapshot option 'name' must be a string".to_owned(),
                    });
                }
            },
            "full" => match value {
                Value::Bool(b) => parsed.full = Some(*b),
                _ => {
                    return Err(NativeBridgeError::InvalidConfig {
                        detail: "snapshot option 'full' must be a boolean".to_owned(),
                    });
                }
            },
            "recordIntegrity" => match value {
                Value::Bool(b) => parsed.record_integrity = Some(*b),
                _ => {
                    return Err(NativeBridgeError::InvalidConfig {
                        detail: "snapshot option 'recordIntegrity' must be a boolean".to_owned(),
                    });
                }
            },
            "guestFlush" => match value {
                Value::String(s) => {
                    let policy = match s.as_str() {
                        "auto" => GuestFlush::Auto,
                        "required" => GuestFlush::Required,
                        "skip" => GuestFlush::Skip,
                        other => {
                            return Err(NativeBridgeError::InvalidConfig {
                                detail: format!(
                                    "snapshot option 'guestFlush' has invalid value '{other}' (expected 'auto', 'required', or 'skip')"
                                ),
                            });
                        }
                    };
                    parsed.guest_flush = Some(policy);
                }
                _ => {
                    return Err(NativeBridgeError::InvalidConfig {
                        detail: "snapshot option 'guestFlush' must be a string".to_owned(),
                    });
                }
            },
            "labels" => match value {
                Value::Object(map) => {
                    for (k, v) in map {
                        let Some(val) = v.as_str() else {
                            return Err(NativeBridgeError::InvalidConfig {
                                detail: format!("snapshot option 'labels.{k}' must be a string"),
                            });
                        };
                        parsed.labels.push((k.clone(), val.to_owned()));
                    }
                }
                _ => {
                    return Err(NativeBridgeError::InvalidConfig {
                        detail: "snapshot option 'labels' must be a JSON object of string values"
                            .to_owned(),
                    });
                }
            },
            other => {
                return Err(NativeBridgeError::InvalidConfig {
                    detail: format!("unknown snapshot capture option '{other}'"),
                });
            }
        }
    }

    Ok(parsed)
}

/// Capture a named snapshot for a sandbox and return JSON `SnapshotMetadata`.
pub(crate) async fn sandbox_snapshot_json(
    ctx: &Arc<dyn Context>,
    sandbox: &Sandbox,
    group: &str,
    options_json: Option<&str>,
) -> Result<String, NativeBridgeError> {
    let opts = parse_snapshot_capture_options(options_json)?;

    if ctx.kind() == ContextKind::Remote {
        let snap_name = opts.name.as_deref().unwrap_or(group);
        let mut builder = ctx
            .checkpoints()
            .builder(snap_name)
            .from_sandbox(sandbox.name());
        if opts.full == Some(true) {
            builder = builder.full();
        }
        if opts.record_integrity == Some(true) {
            builder = builder.record_integrity();
        }
        if let Some(policy) = opts.guest_flush {
            builder = builder.guest_flush(policy);
        }
        for (k, v) in opts.labels {
            builder = builder.label(k, v);
        }
        let config = builder.build().map_err(NativeBridgeError::from)?;
        let checkpoint = ctx
            .snapshot_ops()
            .create_from(ctx.clone(), config, &sandbox.id())
            .await
            .map_err(NativeBridgeError::from)?;
        let display_name = checkpoint.name().unwrap_or(snap_name);
        let meta =
            serialize_checkpoint_metadata(ctx, display_name, Some(sandbox.name()), &checkpoint)
                .await;
        return Ok(meta.to_string());
    }

    let created = sandbox
        .snapshot_with(group, |mut capture| {
            if let Some(name) = opts.name.as_deref() {
                capture = capture.name(name);
            }
            if opts.full == Some(true) {
                capture = capture.full();
            }
            if opts.record_integrity == Some(true) {
                capture = capture.record_integrity();
            }
            if let Some(policy) = opts.guest_flush {
                capture = capture.guest_flush(policy);
            }
            for (k, v) in opts.labels {
                capture = capture.label(k, v);
            }
            capture
        })
        .await
        .map_err(NativeBridgeError::from)?;

    let meta = serialize_checkpoint_metadata(
        ctx,
        created.snapshot.name(),
        Some(sandbox.name()),
        &created.checkpoint,
    )
    .await;
    Ok(meta.to_string())
}

/// Fork a sandbox into a new independent sibling sandbox.
pub(crate) async fn sandbox_fork_json(
    sandbox: &Sandbox,
    new_name: &str,
) -> Result<(Sandbox, String), NativeBridgeError> {
    let forked = sandbox
        .fork(new_name)
        .fork()
        .await
        .map_err(NativeBridgeError::from)?;
    let name = forked.name().to_owned();
    let payload = json!({
        "sandboxId": name,
        "name": name,
    })
    .to_string();
    Ok((forked, payload))
}

/// Capture a full snapshot and stop the sandbox (suspend semantics across desktop/cloud).
pub(crate) async fn sandbox_suspend_json(
    sandbox: &Sandbox,
    snapshot_id: Option<&str>,
) -> Result<String, NativeBridgeError> {
    let group = snapshot_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(sandbox.name());

    let created = sandbox
        .snapshot_with(group, |capture| capture.full())
        .await
        .map_err(NativeBridgeError::from)?;
    let bytes = checkpoint_stored_bytes(&created.checkpoint);
    sandbox.stop().await.map_err(NativeBridgeError::from)?;

    Ok(json!({
        "snapshotId": group,
        "bytes": bytes,
    })
    .to_string())
}

/// List snapshot histories (or Cloud disk snapshots) and return `{ "items": [SnapshotMetadata, ...] }`.
pub(crate) async fn list_snapshots_json(
    ctx: &Arc<dyn Context>,
) -> Result<String, NativeBridgeError> {
    if ctx.kind() == ContextKind::Remote {
        let checkpoints = ctx
            .checkpoints()
            .list()
            .await
            .map_err(NativeBridgeError::from)?;
        let mut items = Vec::with_capacity(checkpoints.len());
        for cp in checkpoints {
            let group = cp.name().unwrap_or(cp.id()).to_owned();
            items.push(serialize_checkpoint_metadata(ctx, &group, None, &cp).await);
        }
        return Ok(json!({ "items": items }).to_string());
    }

    let groups = ctx
        .snapshots()
        .list()
        .await
        .map_err(NativeBridgeError::from)?;
    let mut items = Vec::with_capacity(groups.len());
    for group in groups {
        items.push(serialize_snapshot_group(ctx, &group).await?);
    }
    Ok(json!({ "items": items }).to_string())
}

/// Inspect a named snapshot history (or Cloud disk snapshot by name or ID) and return `SnapshotMetadata` JSON.
pub(crate) async fn get_snapshot_json(
    ctx: &Arc<dyn Context>,
    name: &str,
) -> Result<String, NativeBridgeError> {
    if ctx.kind() == ContextKind::Remote {
        let cp = ctx
            .checkpoints()
            .get(name)
            .await
            .map_err(|err| map_snapshot_lookup_error(name, err))?;
        let group = cp.name().unwrap_or(cp.id()).to_owned();
        let meta = serialize_checkpoint_metadata(ctx, &group, None, &cp).await;
        return Ok(meta.to_string());
    }

    let group = ctx
        .snapshots()
        .get(name)
        .await
        .map_err(|err| map_snapshot_lookup_error(name, err))?;
    let meta = serialize_snapshot_group(ctx, &group).await?;
    Ok(meta.to_string())
}

/// Remove a named snapshot history (or managed Cloud disk snapshot by name or ID).
pub(crate) async fn remove_snapshot(
    ctx: &Arc<dyn Context>,
    name: &str,
) -> Result<(), NativeBridgeError> {
    if ctx.kind() == ContextKind::Remote {
        let trimmed = name.trim();
        if trimmed.is_empty()
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed == "."
            || trimmed == ".."
        {
            return Err(NativeBridgeError::InvalidConfig {
                detail: "cloud snapshot removal requires a managed snapshot name or ID, not a volume path"
                    .to_owned(),
            });
        }
        let cp = ctx
            .checkpoints()
            .get(trimmed)
            .await
            .map_err(|err| map_snapshot_lookup_error(trimmed, err))?;
        cp.destroy(false)
            .await
            .map_err(|err| map_snapshot_lookup_error(trimmed, err))?;
        return Ok(());
    }

    let group = ctx
        .snapshots()
        .get(name)
        .await
        .map_err(|err| map_snapshot_lookup_error(name, err))?;
    group
        .remove()
        .await
        .map_err(|err| map_snapshot_lookup_error(name, err))?;
    Ok(())
}

/// Remove a snapshot strictly by its backend identity (ID-only on Cloud, never falling back to name lookup).
pub(crate) async fn remove_snapshot_by_id(
    ctx: &Arc<dyn Context>,
    id: &str,
) -> Result<(), NativeBridgeError> {
    if ctx.kind() == ContextKind::Remote {
        let trimmed = id.trim();
        if trimmed.is_empty()
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed == "."
            || trimmed == ".."
        {
            return Err(NativeBridgeError::InvalidConfig {
                detail: "cloud snapshot removal requires a managed snapshot ID, not a volume path"
                    .to_owned(),
            });
        }
        ctx.snapshot_ops()
            .remove(
                ctx.clone(),
                SnapshotReference::Id(trimmed.to_owned()),
                false,
            )
            .await
            .map_err(|err| map_snapshot_lookup_error(trimmed, err))?;
        return Ok(());
    }

    remove_snapshot(ctx, id).await
}

//--------------------------------------------------------------------------------------------------
// Functions: Cloud Services
//--------------------------------------------------------------------------------------------------

/// Create a Cloud Service targeting `sandbox:port` and return JSON `ServiceInfo`.
pub(crate) async fn create_service_json(
    ctx: &Arc<dyn Context>,
    slug: &str,
    sandbox: &str,
    port: u16,
) -> Result<String, NativeBridgeError> {
    if port == 0 {
        return Err(NativeBridgeError::InvalidConfig {
            detail: "service target port must be between 1 and 65535".to_owned(),
        });
    }
    let request = CloudCreateServiceRequest {
        slug: slug.to_owned(),
        target: ServiceTarget {
            sandbox: sandbox.to_owned(),
            port,
        },
    };
    let service = ctx
        .service_ops()
        .create(ctx.clone(), request)
        .await
        .map_err(NativeBridgeError::from)?;
    Ok(serialize_service(&service).to_string())
}

/// Fetch a Cloud Service by slug and return JSON `ServiceInfo`.
pub(crate) async fn get_service_json(
    ctx: &Arc<dyn Context>,
    slug: &str,
) -> Result<String, NativeBridgeError> {
    let service = ctx
        .service_ops()
        .get(ctx.clone(), slug)
        .await
        .map_err(NativeBridgeError::from)?;
    Ok(serialize_service(&service).to_string())
}

/// List one page of Cloud Services and return `{ "services": [ServiceInfo, ...], "nextCursor": string | null }`.
pub(crate) async fn list_services_json(
    ctx: &Arc<dyn Context>,
    options_json: Option<&str>,
) -> Result<String, NativeBridgeError> {
    let opts_val = match options_json.filter(|s| !s.trim().is_empty()) {
        Some(raw) => parse_json(raw)?,
        None => json!({}),
    };

    let mut query = ServiceListBuilder::default();
    if let Some(sandbox) = parse_opt_str(&opts_val, "sandbox")? {
        query = query.sandbox(sandbox);
    }
    if let Some(cursor) = parse_opt_str(&opts_val, "cursor")? {
        query = query.cursor(cursor);
    }
    if let Some(raw_limit) = opts_val.get("limit").filter(|v| !v.is_null()) {
        let limit = raw_limit
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| (1..=100).contains(n))
            .ok_or_else(|| NativeBridgeError::InvalidConfig {
                detail: "service list limit must be an integer between 1 and 100".to_owned(),
            })?;
        query = query.limit(limit);
    }

    let page = ctx
        .service_ops()
        .list(ctx.clone(), query)
        .await
        .map_err(NativeBridgeError::from)?;
    let services: Vec<Value> = page.services.iter().map(serialize_service).collect();
    Ok(json!({
        "services": services,
        "nextCursor": page.next_cursor,
    })
    .to_string())
}

/// Update a Cloud Service's target to `sandbox:port` and return JSON `ServiceInfo`.
pub(crate) async fn update_service_json(
    ctx: &Arc<dyn Context>,
    slug: &str,
    sandbox: &str,
    port: u16,
) -> Result<String, NativeBridgeError> {
    if port == 0 {
        return Err(NativeBridgeError::InvalidConfig {
            detail: "service target port must be between 1 and 65535".to_owned(),
        });
    }
    let request = CloudUpdateServiceRequest {
        target: Some(ServiceTarget {
            sandbox: sandbox.to_owned(),
            port,
        }),
    };
    let service = ctx
        .service_ops()
        .update(ctx.clone(), slug, request)
        .await
        .map_err(NativeBridgeError::from)?;
    Ok(serialize_service(&service).to_string())
}

/// Enable a disabled Cloud Service and return JSON `ServiceInfo`.
pub(crate) async fn enable_service_json(
    ctx: &Arc<dyn Context>,
    slug: &str,
) -> Result<String, NativeBridgeError> {
    let service = ctx
        .service_ops()
        .enable(ctx.clone(), slug)
        .await
        .map_err(NativeBridgeError::from)?;
    Ok(serialize_service(&service).to_string())
}

/// Disable a Cloud Service while retaining its target and return JSON `ServiceInfo`.
pub(crate) async fn disable_service_json(
    ctx: &Arc<dyn Context>,
    slug: &str,
) -> Result<String, NativeBridgeError> {
    let service = ctx
        .service_ops()
        .disable(ctx.clone(), slug)
        .await
        .map_err(NativeBridgeError::from)?;
    Ok(serialize_service(&service).to_string())
}

/// Remove a Cloud Service and release its slug.
pub(crate) async fn remove_service(
    ctx: &Arc<dyn Context>,
    slug: &str,
) -> Result<(), NativeBridgeError> {
    ctx.service_ops()
        .remove(ctx.clone(), slug)
        .await
        .map_err(NativeBridgeError::from)
}

fn serialize_service(service: &Service) -> Value {
    let status = match service.status() {
        ServiceStatus::Enabled => "enabled",
        ServiceStatus::Disabled => "disabled",
        ServiceStatus::Detached => "detached",
        _ => "unknown",
    };
    let target = service.target().map(|t| {
        json!({
            "sandbox": t.sandbox,
            "port": t.port,
        })
    });
    json!({
        "slug": service.slug(),
        "url": service.url(),
        "status": status,
        "target": target,
        "createdAt": service.created_at().to_rfc3339(),
        "updatedAt": service.updated_at().to_rfc3339(),
    })
}

/// Restore a sandbox from a snapshot name, ID, or path with optional JSON overrides.
pub(crate) async fn restore_snapshot_json(
    ctx: &Arc<dyn Context>,
    snapshot: &str,
    overrides_json: Option<&str>,
) -> Result<(Sandbox, String), NativeBridgeError> {
    let opts_val = match overrides_json.filter(|s| !s.trim().is_empty()) {
        Some(raw) => parse_json(raw)?,
        None => json!({}),
    };

    let mut builder = ctx.sandboxes().restore(snapshot);

    if let Some(name) = parse_opt_str(&opts_val, "name")? {
        builder = builder.name(name);
    }
    if let Some(hostname) = parse_opt_str(&opts_val, "hostname")? {
        builder = builder.hostname(hostname);
    }
    if let Some(workdir) = parse_opt_str(&opts_val, "workdir")? {
        builder = builder.workdir(workdir);
    }
    if let Some(shell) = parse_opt_str(&opts_val, "shell")? {
        builder = builder.shell(shell);
    }
    if let Some(raw_entrypoint) = opts_val.get("entrypoint").filter(|v| !v.is_null()) {
        let entrypoint =
            raw_entrypoint
                .as_array()
                .ok_or_else(|| NativeBridgeError::InvalidConfig {
                    detail: "entrypoint must be an array of strings".to_owned(),
                })?;
        let mut argv = Vec::with_capacity(entrypoint.len());
        for item in entrypoint {
            let s = item
                .as_str()
                .ok_or_else(|| NativeBridgeError::InvalidConfig {
                    detail: "entrypoint items must be strings".to_owned(),
                })?;
            argv.push(s.to_owned());
        }
        builder = builder.entrypoint(argv);
    }
    if let Some(raw_cmd) = opts_val.get("cmd").filter(|v| !v.is_null()) {
        let cmd = raw_cmd
            .as_array()
            .ok_or_else(|| NativeBridgeError::InvalidConfig {
                detail: "cmd must be an array of strings".to_owned(),
            })?;
        let mut argv = Vec::with_capacity(cmd.len());
        for item in cmd {
            let s = item
                .as_str()
                .ok_or_else(|| NativeBridgeError::InvalidConfig {
                    detail: "cmd items must be strings".to_owned(),
                })?;
            argv.push(s.to_owned());
        }
        builder = builder.cmd(argv);
    }
    if let Some(raw_env) = opts_val.get("env").filter(|v| !v.is_null()) {
        let env_obj = raw_env
            .as_object()
            .ok_or_else(|| NativeBridgeError::InvalidConfig {
                detail: "env must be a JSON object of string values".to_owned(),
            })?;
        for (k, v) in env_obj {
            let val = v.as_str().ok_or_else(|| NativeBridgeError::InvalidConfig {
                detail: format!("env.{k} must be a string"),
            })?;
            builder = builder.env(k.clone(), val.to_owned());
        }
    }
    if let Some(raw_labels) = opts_val.get("labels").filter(|v| !v.is_null()) {
        let labels = raw_labels
            .as_object()
            .ok_or_else(|| NativeBridgeError::InvalidConfig {
                detail: "labels must be a JSON object of string values".to_owned(),
            })?;
        for (k, v) in labels {
            let val = v.as_str().ok_or_else(|| NativeBridgeError::InvalidConfig {
                detail: format!("labels.{k} must be a string"),
            })?;
            builder = builder.label(k.clone(), val.to_owned());
        }
    }
    if let Some(cpus) = parse_opt_u8_positive(&opts_val, "cpus")? {
        builder = builder.cpus(cpus);
    }
    if let Some(mib) = parse_opt_u32_positive(&opts_val, "memoryMib")? {
        builder = builder.memory(mib);
    }
    if let Some(max_cpus) = parse_opt_u8_positive(&opts_val, "maxCpus")? {
        builder = builder.max_cpus(max_cpus);
    }
    if let Some(max_mib) = parse_opt_u32_positive(&opts_val, "maxMemoryMib")? {
        builder = builder.max_memory(max_mib);
    }
    if let Some(secs) = parse_opt_u64_positive(&opts_val, "maxDurationSeconds")? {
        builder = builder.max_duration(Duration::from_secs(secs));
    }
    if let Some(secs) = parse_opt_u64_positive(&opts_val, "idleTimeoutSeconds")? {
        builder = builder.idle_timeout(Duration::from_secs(secs));
    }
    if parse_opt_bool(&opts_val, "disableNetwork")? == Some(true) {
        #[cfg(feature = "net")]
        {
            builder = builder.disable_network();
        }
        #[cfg(not(feature = "net"))]
        {
            return Err(NativeBridgeError::Unsupported {
                detail: "disableNetwork restore override requires a build with the `net` feature"
                    .to_owned(),
            });
        }
    }
    if let Some(raw_policy) = opts_val.get("networkPolicy").filter(|v| !v.is_null()) {
        if !raw_policy.is_object() {
            return Err(NativeBridgeError::InvalidConfig {
                detail: "networkPolicy must be a JSON object".to_owned(),
            });
        }
        #[cfg(feature = "net")]
        {
            let policy = microsandbox::parse_portable_network_policy(raw_policy)
                .map_err(NativeBridgeError::from)?;
            builder = builder.network_policy(policy);
        }
        #[cfg(not(feature = "net"))]
        {
            return Err(NativeBridgeError::Unsupported {
                detail: "networkPolicy restore override requires a build with the `net` feature"
                    .to_owned(),
            });
        }
    }
    if let Some(raw_proxy) = opts_val.get("proxy").filter(|v| !v.is_null()) {
        if !raw_proxy.is_object() {
            return Err(NativeBridgeError::InvalidConfig {
                detail: "proxy must be a JSON object".to_owned(),
            });
        }
        #[cfg(feature = "net")]
        {
            let proxy = microsandbox::parse_portable_outbound_proxy(raw_proxy)
                .map_err(NativeBridgeError::from)?;
            builder = builder.proxy(|_| proxy);
        }
        #[cfg(not(feature = "net"))]
        {
            return Err(NativeBridgeError::Unsupported {
                detail: "proxy restore override requires a build with the `net` feature".to_owned(),
            });
        }
    }
    if let Some(sec) = parse_opt_str(&opts_val, "security")? {
        let profile = match sec {
            "default" => SecurityProfile::Default,
            "restricted" => SecurityProfile::Restricted,
            other => {
                return Err(NativeBridgeError::InvalidConfig {
                    detail: format!("unsupported security profile `{other}`"),
                });
            }
        };
        builder = builder.security(profile);
    }
    if parse_opt_bool(&opts_val, "diskOnly")? == Some(true) {
        builder = builder.disk_only();
    }

    let restored = builder.restore().await.map_err(NativeBridgeError::from)?;
    let name = restored.name().to_owned();
    let payload = json!({
        "sandboxId": name,
        "name": name,
    })
    .to_string();
    Ok((restored, payload))
}

/// Start a detached background job inside a sandbox and return JSON `JobInfo`.
pub(crate) async fn job_start_json(
    sandbox: &Sandbox,
    cmd: &str,
    options_json: Option<&str>,
) -> Result<String, NativeBridgeError> {
    let opts_val = match options_json.filter(|s| !s.trim().is_empty()) {
        Some(raw) => parse_json(raw)?,
        None => json!({}),
    };

    let job = sandbox
        .exec_detached_with(cmd, move |mut b| {
            if let Some(args) = opts_val.get("args").and_then(Value::as_array) {
                let strs: Vec<String> = args
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect();
                b = b.args(strs);
            }
            if let Some(cwd) = opts_val.get("cwd").and_then(Value::as_str) {
                b = b.cwd(cwd);
            }
            if let Some(user) = opts_val.get("user").and_then(Value::as_str) {
                b = b.user(user);
            }
            if let Some(env_obj) = opts_val.get("env").and_then(Value::as_object) {
                for (k, v) in env_obj {
                    if let Some(val) = v.as_str() {
                        b = b.env(k.clone(), val.to_owned());
                    }
                }
            }
            if let Some(timeout_ms) = opts_val.get("timeoutMs").and_then(Value::as_u64) {
                b = b.timeout(Duration::from_millis(timeout_ms));
            }
            if let Some(stdin_b64) = opts_val.get("stdinBase64").and_then(Value::as_str)
                && let Ok(bytes) = BASE64_STANDARD.decode(stdin_b64)
            {
                b = b.stdin_bytes(bytes);
            }
            if opts_val.get("tty").and_then(Value::as_bool) == Some(true) {
                b = b.tty(true);
            }
            b
        })
        .await
        .map_err(map_job_error)?;

    let info = job.inspect().await.map_err(map_job_error)?;
    Ok(serialize_job_info(&info).to_string())
}

/// List detached jobs in a sandbox and return JSON `{ "items": [...], "nextCursor": ... }`.
pub(crate) async fn job_list_json(
    sandbox: &Sandbox,
    include_all: bool,
    limit: u32,
    cursor: Option<&str>,
) -> Result<String, NativeBridgeError> {
    let parsed_cursor = match cursor.filter(|s| !s.trim().is_empty()) {
        Some(raw) => Some(
            JobId::parse(raw).map_err(|msg| NativeBridgeError::InvalidConfig { detail: msg })?,
        ),
        None => None,
    };

    let page = sandbox
        .list_jobs_with(|mut b| {
            b = b.all(include_all).limit(limit.clamp(1, 100) as usize);
            if let Some(c) = parsed_cursor {
                b = b.cursor(c);
            }
            b
        })
        .await
        .map_err(map_job_error)?;

    let items: Vec<Value> = page.items.iter().map(serialize_job_info).collect();
    Ok(json!({
        "items": items,
        "nextCursor": page.next_cursor.map(|c| c.to_string()),
    })
    .to_string())
}

/// Inspect a detached job and return JSON `JobInfo`.
pub(crate) async fn job_inspect_json(
    sandbox: &Sandbox,
    job_id: &str,
) -> Result<String, NativeBridgeError> {
    let job = sandbox.get_job(job_id).await.map_err(map_job_error)?;
    let info = job.inspect().await.map_err(map_job_error)?;
    Ok(serialize_job_info(&info).to_string())
}

/// Wait for a detached job to complete and return JSON `{ "code", "success", "timedOut" }`.
pub(crate) async fn job_wait_json(
    sandbox: &Sandbox,
    job_id: &str,
) -> Result<String, NativeBridgeError> {
    let job = sandbox.get_job(job_id).await.map_err(map_job_error)?;
    let exit = job.wait().await.map_err(map_job_error)?;
    Ok(json!({
        "code": exit.code,
        "success": exit.success,
        "timedOut": exit.timed_out,
    })
    .to_string())
}

/// Deliver a POSIX signal to a detached job.
pub(crate) async fn job_signal(
    sandbox: &Sandbox,
    job_id: &str,
    signal: i32,
) -> Result<(), NativeBridgeError> {
    let job = sandbox.get_job(job_id).await.map_err(map_job_error)?;
    job.signal(signal).await.map_err(map_job_error)
}

/// Send SIGKILL to a detached job.
pub(crate) async fn job_kill(sandbox: &Sandbox, job_id: &str) -> Result<(), NativeBridgeError> {
    let job = sandbox.get_job(job_id).await.map_err(map_job_error)?;
    job.kill().await.map_err(map_job_error)
}

/// Read retained output logs for a detached job and return a JSON array of entries.
pub(crate) async fn job_logs_json(
    sandbox: &Sandbox,
    job_id: &str,
    options_json: Option<&str>,
) -> Result<String, NativeBridgeError> {
    let opts_val = match options_json.filter(|s| !s.trim().is_empty()) {
        Some(raw) => parse_json(raw)?,
        None => json!({}),
    };

    let mut opts = JobLogOptions::default();
    if let Some(tail) = opts_val.get("tail").and_then(Value::as_u64) {
        opts.tail = Some(tail as usize);
    }
    if let Some(since) = opts_val.get("since").and_then(Value::as_i64) {
        opts.since = Some(since);
    }
    if let Some(until) = opts_val.get("until").and_then(Value::as_i64) {
        opts.until = Some(until);
    }
    if let Some(cursor) = opts_val.get("fromCursor").and_then(Value::as_str) {
        opts.from_cursor = Some(cursor.to_owned());
    }
    if let Some(sources) = opts_val.get("sources").and_then(Value::as_array) {
        for raw in sources.iter().filter_map(Value::as_str) {
            let parsed = match raw {
                "stdout" => Some(JobOutputSource::Stdout),
                "stderr" => Some(JobOutputSource::Stderr),
                "output" => Some(JobOutputSource::Output),
                "stdin_error" => Some(JobOutputSource::StdinError),
                _ => None,
            };
            if let Some(src) = parsed {
                opts.sources.push(src);
            }
        }
    }

    let job = sandbox.get_job(job_id).await.map_err(map_job_error)?;
    let entries = job.logs(&opts).await.map_err(map_job_error)?;
    let out: Vec<Value> = entries
        .into_iter()
        .map(|entry| {
            json!({
                "timestamp": entry.timestamp,
                "source": job_source_wire(entry.source),
                "dataBase64": BASE64_STANDARD.encode(&entry.data),
                "cursor": entry.cursor,
            })
        })
        .collect();
    Ok(Value::Array(out).to_string())
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

fn parse_opt_str<'a>(obj: &'a Value, key: &str) -> Result<Option<&'a str>, NativeBridgeError> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    val.as_str()
        .map(Some)
        .ok_or_else(|| NativeBridgeError::InvalidConfig {
            detail: format!("{key} must be a string"),
        })
}

fn parse_opt_bool(obj: &Value, key: &str) -> Result<Option<bool>, NativeBridgeError> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    val.as_bool()
        .map(Some)
        .ok_or_else(|| NativeBridgeError::InvalidConfig {
            detail: format!("{key} must be a boolean"),
        })
}

fn parse_opt_u8_positive(obj: &Value, key: &str) -> Result<Option<u8>, NativeBridgeError> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(n) = val.as_u64() else {
        return Err(NativeBridgeError::InvalidConfig {
            detail: format!("{key} must be a positive integer between 1 and {}", u8::MAX),
        });
    };
    if n == 0 || n > u64::from(u8::MAX) {
        return Err(NativeBridgeError::InvalidConfig {
            detail: format!("{key} must be between 1 and {} (got {n})", u8::MAX),
        });
    }
    Ok(Some(n as u8))
}

fn parse_opt_u32_positive(obj: &Value, key: &str) -> Result<Option<u32>, NativeBridgeError> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(n) = val.as_u64() else {
        return Err(NativeBridgeError::InvalidConfig {
            detail: format!(
                "{key} must be a positive integer between 1 and {}",
                u32::MAX
            ),
        });
    };
    if n == 0 || n > u64::from(u32::MAX) {
        return Err(NativeBridgeError::InvalidConfig {
            detail: format!("{key} must be between 1 and {} (got {n})", u32::MAX),
        });
    }
    Ok(Some(n as u32))
}

fn parse_opt_u64_positive(obj: &Value, key: &str) -> Result<Option<u64>, NativeBridgeError> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(n) = val.as_u64() else {
        return Err(NativeBridgeError::InvalidConfig {
            detail: format!("{key} must be a positive integer"),
        });
    };
    if n == 0 {
        return Err(NativeBridgeError::InvalidConfig {
            detail: format!("{key} must be greater than 0"),
        });
    }
    Ok(Some(n))
}

fn sandbox_status_wire(status: SandboxStatus) -> &'static str {
    match status {
        SandboxStatus::Running => "running",
        SandboxStatus::Paused => "suspended",
        SandboxStatus::Created
        | SandboxStatus::Starting
        | SandboxStatus::Draining
        | SandboxStatus::Stopped
        | SandboxStatus::Crashed => "stopped",
    }
}

fn extract_sandbox_config(record: &SandboxRecord) -> Option<SandboxConfig> {
    record
        .active_config()
        .ok()
        .flatten()
        .or_else(|| record.config().ok())
}

fn default_runtime_for_context(kind: ContextKind) -> &'static str {
    match kind {
        ContextKind::Remote => "cloud",
        ContextKind::Local => "vm",
    }
}

fn rootfs_source_image_string(image: &RootfsSource) -> String {
    match image {
        RootfsSource::Oci(oci) => oci.reference.clone(),
        RootfsSource::Bind { path, .. } | RootfsSource::DiskImage { path, .. } => {
            path.to_string_lossy().into_owned()
        }
    }
}

pub(crate) fn serialize_sandbox_record_info(record: &SandboxRecord, kind: ContextKind) -> Value {
    let name = record.name();
    let status = sandbox_status_wire(record.status_snapshot());
    let created_at = record
        .created_at()
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string());

    if let Some(cfg) = extract_sandbox_config(record) {
        let runtime = cfg
            .vm_backend
            .as_deref()
            .unwrap_or_else(|| default_runtime_for_context(kind));
        let hostname = cfg.spec.runtime.hostname.as_deref().unwrap_or(name);
        return json!({
            "id": name,
            "name": name,
            "status": status,
            "runtime": runtime,
            "inWorker": false,
            "cpus": cfg.spec.resources.cpus,
            "memoryMib": cfg.spec.resources.memory_mib,
            "hostname": hostname,
            "labels": cfg.spec.labels,
            "createdAt": created_at,
        });
    }

    let raw = serde_json::from_str::<Value>(record.config_json()).ok();
    let runtime = raw
        .as_ref()
        .and_then(|v| v.get("runtime").and_then(Value::as_str))
        .unwrap_or_else(|| default_runtime_for_context(kind));
    let cpus = raw
        .as_ref()
        .and_then(|v| {
            v.get("cpus")
                .and_then(Value::as_u64)
                .or_else(|| v.pointer("/resources/vcpus").and_then(Value::as_u64))
                .or_else(|| v.pointer("/resources/cpus").and_then(Value::as_u64))
        })
        .unwrap_or(1);
    let memory_mib = raw
        .as_ref()
        .and_then(|v| {
            v.get("memoryMib")
                .and_then(Value::as_u64)
                .or_else(|| v.pointer("/resources/memory_mib").and_then(Value::as_u64))
        })
        .unwrap_or(256);
    let hostname = raw
        .as_ref()
        .and_then(|v| {
            v.get("hostname")
                .and_then(Value::as_str)
                .or_else(|| v.pointer("/runtime/hostname").and_then(Value::as_str))
        })
        .unwrap_or(name);
    let labels = raw
        .as_ref()
        .and_then(|v| v.get("labels"))
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));

    json!({
        "id": name,
        "name": name,
        "status": status,
        "runtime": runtime,
        "inWorker": false,
        "cpus": cpus,
        "memoryMib": memory_mib,
        "hostname": hostname,
        "labels": labels,
        "createdAt": created_at,
    })
}

fn explicit_quiet_logs(record: &SandboxRecord, cfg: &SandboxConfig) -> bool {
    if cfg.spec.runtime.log_level.is_some() {
        return false;
    }
    let Some(raw) = record
        .local_state()
        .and_then(|s| s.caller_config_overrides_json.as_deref())
    else {
        return false;
    };
    let Ok(parsed) = serde_json::from_str::<Value>(raw) else {
        return false;
    };
    parsed
        .pointer("/caller_config_overrides/spec/runtime/log_level")
        .or_else(|| parsed.pointer("/caller_config_overrides/runtime/log_level"))
        .is_some_and(Value::is_null)
}

fn serialize_sandbox_record_config(record: &SandboxRecord, kind: ContextKind) -> Value {
    if let Some(cfg) = extract_sandbox_config(record) {
        let quiet_logs = explicit_quiet_logs(record, &cfg);
        return serialize_sandbox_config_portable(&cfg, kind, quiet_logs);
    }

    if let Ok(Value::Object(mut map)) = serde_json::from_str::<Value>(record.config_json()) {
        map.entry("name".to_owned())
            .or_insert_with(|| Value::String(record.name().to_owned()));
        return Value::Object(map);
    }

    json!({
        "name": record.name(),
        "runtime": default_runtime_for_context(kind),
    })
}

fn serialize_policy_action(action: Action) -> &'static str {
    match action {
        Action::Allow => "allow",
        Action::Deny => "deny",
    }
}

fn serialize_network_policy_portable(policy: &NetworkPolicy) -> Value {
    let rules: Vec<Value> = policy
        .rules
        .iter()
        .map(|rule| {
            let direction = match rule.direction {
                Direction::Egress => "egress",
                Direction::Ingress => "ingress",
                Direction::Any => "any",
            };
            let destination = match &rule.destination {
                Destination::Any => json!({ "kind": "any" }),
                Destination::Cidr(net) => json!({ "kind": "cidr", "cidr": net.to_string() }),
                Destination::Domain(domain) => json!({ "kind": "domain", "domain": domain }),
                Destination::DomainSuffix(suffix) => {
                    json!({ "kind": "domainSuffix", "suffix": suffix })
                }
                Destination::Group(group) => {
                    let group_name = match group {
                        DestinationGroup::Public => "public",
                        DestinationGroup::Loopback => "loopback",
                        DestinationGroup::Private => "private",
                        DestinationGroup::LinkLocal => "link-local",
                        DestinationGroup::Metadata => "metadata",
                        DestinationGroup::Multicast => "multicast",
                        DestinationGroup::Host => "host",
                    };
                    json!({ "kind": "group", "group": group_name })
                }
            };
            let protocols: Vec<&'static str> = rule
                .protocols
                .iter()
                .map(|proto| match proto {
                    Protocol::Tcp => "tcp",
                    Protocol::Udp => "udp",
                    Protocol::Icmpv4 => "icmpv4",
                    Protocol::Icmpv6 => "icmpv6",
                })
                .collect();
            let ports: Vec<Value> = rule
                .ports
                .iter()
                .map(|range| json!({ "start": range.start, "end": range.end }))
                .collect();
            json!({
                "direction": direction,
                "destination": destination,
                "protocols": protocols,
                "ports": ports,
                "action": serialize_policy_action(rule.action),
            })
        })
        .collect();

    json!({
        "defaultEgress": serialize_policy_action(policy.default_egress),
        "defaultIngress": serialize_policy_action(policy.default_ingress),
        "rules": rules,
    })
}

fn secret_source_env_var(source: &SecretSource) -> Option<&str> {
    match source {
        SecretSource::Env { var } => Some(var.as_str()),
        _ => None,
    }
}

fn serialize_outbound_proxy_portable(proxy: &OutboundProxy) -> Value {
    match proxy {
        OutboundProxy::HttpConnect {
            address,
            credentials,
        } => {
            let mut map = Map::new();
            map.insert("kind".to_owned(), Value::String("httpConnect".to_owned()));
            map.insert("address".to_owned(), Value::String(address.clone()));
            if let Some(creds) = credentials {
                map.insert("username".to_owned(), Value::String(creds.username.clone()));
                if let Some(var) = secret_source_env_var(&creds.password) {
                    map.insert("passwordEnvVar".to_owned(), Value::String(var.to_owned()));
                }
            }
            Value::Object(map)
        }
        OutboundProxy::Socks4 { address, user_id } => {
            let mut map = Map::new();
            map.insert("kind".to_owned(), Value::String("socks4".to_owned()));
            map.insert("address".to_owned(), Value::String(address.clone()));
            if let Some(uid) = user_id {
                map.insert("userId".to_owned(), Value::String(uid.clone()));
            }
            Value::Object(map)
        }
        OutboundProxy::Socks5 {
            address,
            credentials,
        } => {
            let mut map = Map::new();
            map.insert("kind".to_owned(), Value::String("socks5".to_owned()));
            map.insert("address".to_owned(), Value::String(address.clone()));
            if let Some(creds) = credentials {
                map.insert("username".to_owned(), Value::String(creds.username.clone()));
                if let Some(var) = secret_source_env_var(&creds.password) {
                    map.insert("passwordEnvVar".to_owned(), Value::String(var.to_owned()));
                }
            }
            Value::Object(map)
        }
        _ => Value::Null,
    }
}

fn serialize_log_level(level: Option<SandboxLogLevel>) -> Option<&'static str> {
    level.map(|lvl| match lvl {
        SandboxLogLevel::Error => "error",
        SandboxLogLevel::Warn => "warn",
        SandboxLogLevel::Info => "info",
        SandboxLogLevel::Debug => "debug",
        SandboxLogLevel::Trace => "trace",
    })
}

fn serialize_sandbox_config_portable(
    cfg: &SandboxConfig,
    kind: ContextKind,
    quiet_logs: bool,
) -> Value {
    let runtime = cfg
        .vm_backend
        .as_deref()
        .unwrap_or_else(|| default_runtime_for_context(kind));
    let mut env_map = Map::new();
    for entry in &cfg.spec.env {
        env_map.insert(entry.key.clone(), Value::String(entry.value.clone()));
    }
    let security = match cfg.spec.security_profile {
        SecurityProfile::Restricted => "restricted",
        _ => "default",
    };

    let mut net_map = Map::new();
    net_map.insert("enabled".to_owned(), Value::Bool(cfg.spec.network.enabled));
    net_map.insert("strict".to_owned(), Value::Bool(cfg.spec.network.strict));
    net_map.insert(
        "trustHostCAs".to_owned(),
        Value::Bool(cfg.spec.network.trust_host_cas),
    );
    if let Some(policy) = &cfg.spec.network.policy {
        net_map.insert(
            "policy".to_owned(),
            serialize_network_policy_portable(policy),
        );
    }
    if let Some(proxy) = &cfg.spec.network.outbound_proxy {
        let serialized = serialize_outbound_proxy_portable(proxy);
        if !serialized.is_null() {
            net_map.insert("proxy".to_owned(), serialized);
        }
    }
    if let Some(max_tcp) = cfg.spec.network.max_tcp_connections {
        net_map.insert("maxTcpConnections".to_owned(), json!(max_tcp));
    }
    if let Some(max_udp) = cfg.spec.network.max_udp_connections {
        net_map.insert("maxUdpConnections".to_owned(), json!(max_udp));
    }
    if let Some(dns) = &cfg.spec.network.dns {
        net_map.insert(
            "dns".to_owned(),
            json!({
                "rebindProtection": dns.rebind_protection,
                "nameservers": dns.nameservers,
                "queryTimeoutMs": dns.query_timeout_ms,
            }),
        );
    }
    if let Some(tls) = &cfg.spec.network.tls {
        let upstream_ca_paths: Vec<String> = tls
            .upstream_ca_cert
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let mut tls_map = Map::new();
        tls_map.insert("enabled".to_owned(), Value::Bool(tls.enabled));
        tls_map.insert("intercept".to_owned(), Value::Bool(tls.enabled));
        tls_map.insert("bypass".to_owned(), json!(tls.bypass));
        tls_map.insert(
            "verifyUpstream".to_owned(),
            Value::Bool(tls.verify_upstream),
        );
        tls_map.insert("interceptedPorts".to_owned(), json!(tls.intercepted_ports));
        tls_map.insert(
            "blockQuic".to_owned(),
            Value::Bool(tls.block_quic_on_intercept),
        );
        if !upstream_ca_paths.is_empty() {
            tls_map.insert("upstreamCaCertPaths".to_owned(), json!(upstream_ca_paths));
        }
        if let Some(path) = &tls.intercept_ca.cert_path {
            tls_map.insert(
                "interceptCaCertPath".to_owned(),
                Value::String(path.to_string_lossy().into_owned()),
            );
        }
        if let Some(path) = &tls.intercept_ca.key_path {
            tls_map.insert(
                "interceptCaKeyPath".to_owned(),
                Value::String(path.to_string_lossy().into_owned()),
            );
        }
        net_map.insert("tls".to_owned(), Value::Object(tls_map));
    }
    net_map.insert("secrets".to_owned(), json!([]));

    json!({
        "name": cfg.spec.name,
        "image": rootfs_source_image_string(&cfg.spec.image),
        "runtime": runtime,
        "cpus": cfg.spec.resources.cpus,
        "maxCpus": cfg.spec.resources.max_cpus,
        "memoryMib": cfg.spec.resources.memory_mib,
        "maxMemoryMib": cfg.spec.resources.max_memory_mib,
        "hostname": cfg.spec.runtime.hostname.as_deref().unwrap_or(&cfg.spec.name),
        "workdir": cfg.spec.runtime.workdir,
        "shell": cfg.spec.runtime.shell.as_deref().unwrap_or("/bin/sh"),
        "user": cfg.spec.runtime.user,
        "env": Value::Object(env_map),
        "labels": cfg.spec.labels,
        "rlimits": [],
        "entrypoint": cfg.spec.runtime.entrypoint,
        "cmd": cfg.spec.runtime.cmd,
        "scripts": cfg.spec.runtime.scripts,
        "patches": [],
        "volumes": [],
        "network": Value::Object(net_map),
        "security": security,
        "logLevel": serialize_log_level(cfg.spec.runtime.log_level),
        "quietLogs": quiet_logs,
        "ephemeral": cfg.spec.lifecycle.ephemeral,
        "metricsSampleIntervalMs": cfg.spec.runtime.metrics_sample_interval_ms,
        "metricsSampleDisabled": cfg.spec.runtime.disable_metrics_sample,
        "replace": false,
        "maxDurationSeconds": cfg.spec.lifecycle.max_duration_secs,
        "idleTimeoutSeconds": cfg.spec.lifecycle.idle_timeout_secs,
    })
}

async fn serialize_snapshot_group(
    ctx: &Arc<dyn Context>,
    group: &Snapshot,
) -> Result<Value, NativeBridgeError> {
    let info = group.inspect().await.map_err(NativeBridgeError::from)?;
    let source = info
        .source
        .as_ref()
        .map(|s| s.current_name.as_deref().unwrap_or(&s.recorded_name));

    if let Some(head) = group.head().await.map_err(NativeBridgeError::from)? {
        return Ok(serialize_checkpoint_metadata(ctx, &info.name, source, &head).await);
    }

    Ok(json!({
        "id": info.name,
        "group": info.name,
        "name": info.name,
        "sourceSandbox": source.unwrap_or(""),
        "sizeBytes": 0,
        "scope": "disk",
        "labels": {},
        "createdAt": "",
        "config": {
            "name": source.unwrap_or(&info.name),
            "image": "",
            "runtime": default_runtime_for_context(ctx.kind()),
        },
    }))
}

async fn serialize_checkpoint_metadata(
    ctx: &Arc<dyn Context>,
    group: &str,
    source_sandbox: Option<&str>,
    checkpoint: &Checkpoint,
) -> Value {
    let checkpoint_id = checkpoint.id().to_string();
    let name = checkpoint.name().unwrap_or(&checkpoint_id).to_owned();
    let scope = match checkpoint.scope() {
        SnapshotScope::Full => "full",
        SnapshotScope::Disk => "disk",
    };
    let created_at = checkpoint
        .created_at()
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let labels = checkpoint.labels().await.unwrap_or_default();
    let manifest = checkpoint.manifest().await.ok();
    let source = source_sandbox
        .filter(|s| !s.is_empty())
        .or_else(|| {
            manifest
                .as_ref()
                .and_then(|m| m.capture.source_lineage.as_deref())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("");

    // Derive checkpoint config strictly from the immutable checkpoint manifest
    // so deleting/recreating a sandbox with the same name never alters existing
    // checkpoint metadata.
    let mut cfg_map = Map::new();
    cfg_map.insert(
        "name".to_owned(),
        Value::String(if source.is_empty() { group } else { source }.to_owned()),
    );
    cfg_map.insert(
        "image".to_owned(),
        Value::String(checkpoint.image_ref().to_owned()),
    );
    cfg_map.insert(
        "runtime".to_owned(),
        Value::String(default_runtime_for_context(ctx.kind()).to_owned()),
    );

    if let Some(manifest) = &manifest {
        if let SnapshotState::Checkpoint(cp) = &manifest.state {
            if let Some(vcpus) = cp.requirements_summary.get("vcpus").and_then(Value::as_u64) {
                cfg_map.insert("cpus".to_owned(), json!(vcpus));
            }
            if let Some(max_vcpus) = cp
                .requirements_summary
                .get("max_vcpus")
                .and_then(Value::as_u64)
            {
                cfg_map.insert("maxCpus".to_owned(), json!(max_vcpus));
            }
            if let Some(mem) = cp
                .requirements_summary
                .get("memory_mib")
                .and_then(Value::as_u64)
            {
                cfg_map.insert("memoryMib".to_owned(), json!(mem));
            }
            if let Some(max_mem) = cp
                .requirements_summary
                .get("max_memory_mib")
                .and_then(Value::as_u64)
            {
                cfg_map.insert("maxMemoryMib".to_owned(), json!(max_mem));
            }
        }

        if let Some(raw_saved) = manifest.extensions.get(SAVED_CONFIG_EXTENSION)
            && let Ok(saved) = serde_json::from_value::<SavedSandboxConfig>(raw_saved.clone())
        {
            if let Some(&cpus) = saved.active.resources.cpus.as_ref().and_then(|v| v.value()) {
                cfg_map.insert("cpus".to_owned(), json!(cpus));
            }
            if let Some(&max_cpus) = saved
                .active
                .resources
                .max_cpus
                .as_ref()
                .and_then(|v| v.value())
            {
                cfg_map.insert("maxCpus".to_owned(), json!(max_cpus));
            }
            if let Some(&mem) = saved
                .active
                .resources
                .memory_mib
                .as_ref()
                .and_then(|v| v.value())
            {
                cfg_map.insert("memoryMib".to_owned(), json!(mem));
            }
            if let Some(&max_mem) = saved
                .active
                .resources
                .max_memory_mib
                .as_ref()
                .and_then(|v| v.value())
            {
                cfg_map.insert("maxMemoryMib".to_owned(), json!(max_mem));
            }
            let mut net_map = Map::new();
            if let Some(&enabled) = saved
                .active
                .network
                .enabled
                .as_ref()
                .and_then(|v| v.value())
            {
                net_map.insert("enabled".to_owned(), Value::Bool(enabled));
            }
            if let Some(&strict) = saved.active.network.strict.as_ref().and_then(|v| v.value()) {
                net_map.insert("strict".to_owned(), Value::Bool(strict));
            }
            if !net_map.is_empty() {
                cfg_map.insert("network".to_owned(), Value::Object(net_map));
            }
        }
    }

    let reference_value = checkpoint.reference().value().to_owned();
    let id = if ctx.kind() == ContextKind::Remote {
        reference_value.as_str()
    } else {
        group
    };

    json!({
        "id": id,
        "checkpointId": checkpoint_id,
        "reference": reference_value,
        "imageRef": checkpoint.image_ref(),
        "group": group,
        "name": name,
        "sourceSandbox": source,
        "sizeBytes": checkpoint_stored_bytes(checkpoint),
        "scope": scope,
        "labels": labels,
        "createdAt": created_at,
        "config": Value::Object(cfg_map),
    })
}

fn serialize_job_info(info: &JobInfo) -> Value {
    let state = match info.state {
        JobState::Starting => "starting",
        JobState::Running => "running",
        JobState::Exited => "exited",
        JobState::Failed => "failed",
        JobState::Lost => "lost",
        _ => "running",
    };
    json!({
        "id": info.id.to_string(),
        "runtimeBootId": info.runtime_boot_id,
        "command": info.command,
        "state": state,
        "tty": info.tty,
        "stdinClosed": info.stdin_closed,
        "pid": info.pid,
        "createdAt": info.created_at,
        "startedAt": info.started_at,
        "finishedAt": info.finished_at,
        "exitCode": info.exit_code,
        "timedOut": info.timed_out,
        "error": info.error.as_deref().or_else(|| info.failure.as_ref().map(|f| f.message.as_str())),
    })
}

fn job_source_wire(source: JobOutputSource) -> &'static str {
    match source {
        JobOutputSource::Stdout => "stdout",
        JobOutputSource::Stderr => "stderr",
        JobOutputSource::Output => "output",
        JobOutputSource::StdinError => "stdin_error",
    }
}

fn map_snapshot_lookup_error(name: &str, error: MicrosandboxError) -> NativeBridgeError {
    match error {
        MicrosandboxError::Io(ref io_err) if io_err.kind() == io::ErrorKind::NotFound => {
            NativeBridgeError::SnapshotNotFound {
                detail: format!("snapshot '{name}' not found"),
            }
        }
        other => NativeBridgeError::from(other),
    }
}

fn map_job_error(error: JobError) -> NativeBridgeError {
    match error {
        JobError::Sandbox(err) => NativeBridgeError::from(err),
        JobError::Operation { code, message } if code == "unsupported_feature" => {
            NativeBridgeError::Unsupported { detail: message }
        }
        JobError::Operation { code, message }
            if code == "invalid_options" || code == "invalid_id" =>
        {
            NativeBridgeError::InvalidConfig { detail: message }
        }
        other => NativeBridgeError::Transport {
            detail: other.to_string(),
        },
    }
}

fn checkpoint_stored_bytes(checkpoint: &Checkpoint) -> u64 {
    if let Ok(path) = checkpoint.path() {
        let allocated = path_size_bytes(path);
        if allocated > 0 {
            return allocated;
        }
    }
    checkpoint.size_bytes().unwrap_or(0)
}

fn path_size_bytes(path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_file() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            return meta.blocks().saturating_mul(512);
        }
        #[cfg(not(unix))]
        {
            return meta.len();
        }
    }
    if !meta.is_dir() {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| path_size_bytes(&entry.path()))
        .sum()
}

fn fs_kind_wire(kind: FsEntryKind) -> &'static str {
    match kind {
        FsEntryKind::File => "file",
        FsEntryKind::Directory => "directory",
        FsEntryKind::Symlink => "symlink",
        FsEntryKind::Other => "other",
    }
}
