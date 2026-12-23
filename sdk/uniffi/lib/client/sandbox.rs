//! Sandbox lifecycle, handle retention, inspection, metrics, logs, modification, and volume ops.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use chrono::DateTime;
use microsandbox::logs::LogOptions;
use microsandbox::sandbox::SandboxRecord;
use microsandbox::{
    MicrosandboxError, Sandbox, SandboxListBuilder, build_portable_sandbox_config,
    build_portable_volume_config,
};
use serde_json::{Value, json};

use crate::error::NativeBridgeError;
use crate::validation::parse_json;

use super::NativeBridgeClient;
#[cfg(any(feature = "local", feature = "cloud"))]
use super::parse::{parse_opt_u8_positive, parse_opt_u32_positive};
#[cfg(any(feature = "local", feature = "cloud"))]
use super::serialize::extract_sandbox_config;
use super::serialize::{
    checkpoint_stored_bytes, sandbox_status_wire, serialize_sandbox_record_config,
    serialize_sandbox_record_info,
};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Prefix for opaque per-handle keys retained in `NativeBridgeClient.sandboxes`.
pub(super) const SANDBOX_HANDLE_PREFIX: &str = "__msb_handle:";

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl NativeBridgeClient {
    /// Retain a [`Sandbox`] instance under both a unique per-handle token and its sandbox name.
    pub(super) fn retain_handle(&self, sandbox: Sandbox) -> String {
        let id = self.next_handle_id.fetch_add(1, Ordering::Relaxed) + 1;
        let handle_id = format!("{SANDBOX_HANDLE_PREFIX}{id}");
        let name = sandbox.name().to_owned();
        if let Ok(mut guard) = self.sandboxes.lock() {
            guard.insert(handle_id.clone(), sandbox.clone());
            guard.insert(name, sandbox);
        }
        handle_id
    }

    /// Resolve a live retained [`Sandbox`] handle or look it up through `self.context`.
    pub(super) async fn resolve_sandbox(&self, name: &str) -> Result<Sandbox, NativeBridgeError> {
        if let Ok(guard) = self.sandboxes.lock()
            && let Some(sb) = guard.get(name)
        {
            return Ok(sb.clone());
        }

        if is_sandbox_handle_key(name) {
            return Err(NativeBridgeError::SandboxNotFound {
                detail: format!("sandbox handle '{name}' is no longer active"),
            });
        }

        let sb = self
            .context
            .sandboxes()
            .get(name)
            .await
            .map_err(NativeBridgeError::from)?;

        if let Ok(mut guard) = self.sandboxes.lock() {
            guard.insert(name.to_owned(), sb.clone());
        }

        Ok(sb)
    }

    /// Resolve a [`SandboxRecord`], verifying handle identity when queried by handle token.
    async fn resolve_sandbox_record(&self, name: &str) -> Result<SandboxRecord, NativeBridgeError> {
        if is_sandbox_handle_key(name) {
            let sb = self.resolve_sandbox(name).await?;
            let record = self
                .context
                .sandbox_ops()
                .get(Arc::clone(&self.context), sb.name())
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

        self.context
            .sandbox_ops()
            .get(Arc::clone(&self.context), name)
            .await
            .map_err(NativeBridgeError::from)
    }

    pub(super) fn create_sandbox_inner(
        &self,
        spec_json: &str,
    ) -> Result<String, NativeBridgeError> {
        let (name, config_json, sandbox) = self.runtime.block_on(async {
            let spec = parse_json(spec_json)?;
            let config = build_portable_sandbox_config(Arc::clone(&self.context), &spec)
                .await
                .map_err(NativeBridgeError::from)?;
            let config_json =
                serde_json::to_value(&config).map_err(|e| NativeBridgeError::InvalidConfig {
                    detail: e.to_string(),
                })?;
            let sandbox = self
                .context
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

    pub(super) fn get_sandbox_inner(&self, name: &str) -> Result<String, NativeBridgeError> {
        let (sandbox, info) = self.runtime.block_on(async {
            let record = self
                .context
                .sandbox_ops()
                .get(Arc::clone(&self.context), name)
                .await
                .map_err(NativeBridgeError::from)?;
            let info = serialize_sandbox_record_info(&record, self.context.kind());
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

    pub(super) async fn list_sandboxes_inner(&self) -> Result<String, NativeBridgeError> {
        let page = self
            .context
            .sandbox_ops()
            .list(Arc::clone(&self.context), SandboxListBuilder::default())
            .await
            .map_err(NativeBridgeError::from)?;
        let kind = self.context.kind();
        let items: Vec<Value> = page
            .sandboxes
            .iter()
            .map(|record| serialize_sandbox_record_info(record, kind))
            .collect();

        Ok(json!({
            "items": items,
            "nextCursor": page.next_cursor,
        })
        .to_string())
    }

    pub(super) async fn sandbox_info_inner(&self, name: &str) -> Result<String, NativeBridgeError> {
        let record = self.resolve_sandbox_record(name).await?;
        Ok(serialize_sandbox_record_info(&record, self.context.kind()).to_string())
    }

    pub(super) async fn sandbox_config_inner(
        &self,
        name: &str,
    ) -> Result<String, NativeBridgeError> {
        let record = self.resolve_sandbox_record(name).await?;
        Ok(serialize_sandbox_record_config(&record, self.context.kind()).to_string())
    }

    pub(super) fn start_sandbox_inner(&self, name: &str) -> Result<String, NativeBridgeError> {
        let sandbox = self.runtime.block_on(async {
            self.context
                .sandboxes()
                .start(name)
                .await
                .map_err(NativeBridgeError::from)
        })?;
        let resolved_name = sandbox.name().to_owned();
        let handle_id = self.retain_handle(sandbox);
        Ok(json!({ "sandboxId": handle_id, "name": resolved_name }).to_string())
    }

    pub(super) fn restart_sandbox_inner(&self, name: &str) -> Result<String, NativeBridgeError> {
        let restarted = self.runtime.block_on(async {
            let sb = self.resolve_sandbox(name).await?;
            sb.restart().await.map_err(NativeBridgeError::from)
        })?;
        let resolved_name = restarted.name().to_owned();
        let handle_id = self.retain_handle(restarted);
        Ok(json!({ "sandboxId": handle_id, "name": resolved_name }).to_string())
    }

    pub(super) fn release_sandbox_handle_inner(&self, handle_id: &str) {
        if !is_sandbox_handle_key(handle_id) {
            return;
        }
        if let Ok(mut guard) = self.sandboxes.lock() {
            guard.remove(handle_id);
        }
    }

    pub(super) async fn stop_sandbox_inner(&self, name: &str) -> Result<(), NativeBridgeError> {
        let sb = self.resolve_sandbox(name).await?;
        sb.stop().await.map_err(NativeBridgeError::from)
    }

    pub(super) async fn kill_sandbox_inner(&self, name: &str) -> Result<(), NativeBridgeError> {
        let sb = self.resolve_sandbox(name).await?;
        sb.kill().await.map_err(NativeBridgeError::from)
    }

    pub(super) async fn destroy_sandbox_inner(&self, name: &str) -> Result<(), NativeBridgeError> {
        let retained = self
            .sandboxes
            .lock()
            .ok()
            .and_then(|g| g.get(name).cloned());

        if let Some(sb) = retained {
            let sb_id = sb.id();
            let sb_name = sb.name().to_owned();
            sb.destroy().await.map_err(NativeBridgeError::from)?;
            if let Ok(mut g) = self.sandboxes.lock() {
                g.remove(name);
                if g.get(&sb_name).is_some_and(|cached| cached.id() == sb_id) {
                    g.remove(&sb_name);
                }
            }
            return Ok(());
        }

        if is_sandbox_handle_key(name) {
            return Err(NativeBridgeError::SandboxNotFound {
                detail: format!("sandbox handle '{name}' is no longer active"),
            });
        }

        let sb = self
            .context
            .sandboxes()
            .get(name)
            .await
            .map_err(NativeBridgeError::from)?;
        sb.destroy().await.map_err(NativeBridgeError::from)
    }

    pub(super) async fn remove_sandbox_inner(&self, name: &str) -> Result<(), NativeBridgeError> {
        if let Ok(mut g) = self.sandboxes.lock() {
            g.remove(name);
        }
        self.context
            .sandboxes()
            .remove(name)
            .await
            .map_err(NativeBridgeError::from)
    }

    pub(super) async fn sandbox_status_inner(
        &self,
        name: &str,
    ) -> Result<String, NativeBridgeError> {
        let sb = self.resolve_sandbox(name).await?;
        let status = sb.status().await.map_err(NativeBridgeError::from)?;
        Ok(sandbox_status_wire(status).to_owned())
    }

    pub(super) async fn sandbox_ping_inner(&self, name: &str) -> Result<String, NativeBridgeError> {
        let sb = self.resolve_sandbox(name).await?;
        let res = sb.ping().await.map_err(NativeBridgeError::from)?;
        Ok(json!({ "latencyMs": res.latency.as_secs_f64() * 1000.0 }).to_string())
    }

    pub(super) async fn sandbox_touch_inner(&self, name: &str) -> Result<(), NativeBridgeError> {
        let sb = self.resolve_sandbox(name).await?;
        let _ = sb.touch().await.map_err(NativeBridgeError::from)?;
        Ok(())
    }

    pub(super) async fn sandbox_metrics_inner(
        &self,
        name: &str,
    ) -> Result<String, NativeBridgeError> {
        let sandbox = self.resolve_sandbox(name).await?;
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
    }

    pub(super) async fn sandbox_logs_inner(
        &self,
        name: &str,
        tail: Option<u32>,
        since_ms: Option<i64>,
    ) -> Result<String, NativeBridgeError> {
        let opts = LogOptions {
            tail: tail.map(|n| n as usize),
            since: since_ms.and_then(DateTime::from_timestamp_millis),
            until: None,
            sources: Vec::new(),
        };
        let entries = if is_sandbox_handle_key(name) {
            let sb = self.resolve_sandbox(name).await?;
            sb.logs(&opts).await.map_err(NativeBridgeError::from)?
        } else {
            self.context
                .sandbox_ops()
                .logs(Arc::clone(&self.context), name, &opts)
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
    }

    #[cfg(any(feature = "local", feature = "cloud"))]
    pub(super) async fn sandbox_modify_inner(
        &self,
        name: &str,
        options_json: &str,
    ) -> Result<String, NativeBridgeError> {
        let sandbox = self.resolve_sandbox(name).await?;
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

        let (effective_cpus, effective_mem) = match self
            .context
            .sandbox_ops()
            .get(Arc::clone(&self.context), sandbox.name())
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

    #[cfg(not(any(feature = "local", feature = "cloud")))]
    pub(super) async fn sandbox_modify_inner(
        &self,
        name: &str,
        _options_json: &str,
    ) -> Result<String, NativeBridgeError> {
        let _ = self.resolve_sandbox(name).await?;
        Err(NativeBridgeError::Unsupported {
            detail: "native sandbox modify requires a desktop or cloud build".to_owned(),
        })
    }

    pub(super) fn sandbox_fork_inner(
        &self,
        name: &str,
        new_name: &str,
    ) -> Result<String, NativeBridgeError> {
        let forked = self.runtime.block_on(async {
            let sb = self.resolve_sandbox(name).await?;
            sb.fork(new_name)
                .fork()
                .await
                .map_err(NativeBridgeError::from)
        })?;
        let forked_name = forked.name().to_owned();
        let handle_id = self.retain_handle(forked);

        Ok(json!({
            "sandboxId": handle_id,
            "name": forked_name,
        })
        .to_string())
    }

    pub(super) fn sandbox_suspend_inner(
        &self,
        name: &str,
        snapshot_id: Option<&str>,
    ) -> Result<String, NativeBridgeError> {
        let res = self.runtime.block_on(async {
            let sb = self.resolve_sandbox(name).await?;
            let group = snapshot_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(sb.name());
            let created = sb
                .snapshot_with(group, |capture| capture.full())
                .await
                .map_err(NativeBridgeError::from)?;
            let bytes = checkpoint_stored_bytes(&created.checkpoint);
            sb.stop().await.map_err(NativeBridgeError::from)?;

            Ok::<_, NativeBridgeError>(
                json!({
                    "snapshotId": group,
                    "bytes": bytes,
                })
                .to_string(),
            )
        })?;

        if let Ok(mut guard) = self.sandboxes.lock() {
            guard.remove(name);
        }

        Ok(res)
    }

    pub(super) async fn create_volume_inner(
        &self,
        spec_json: &str,
    ) -> Result<String, NativeBridgeError> {
        let spec = parse_json(spec_json)?;
        let config = build_portable_volume_config(&spec).map_err(NativeBridgeError::from)?;
        let vol = self
            .context
            .volumes()
            .create(config)
            .await
            .map_err(NativeBridgeError::from)?;
        Ok(json!({ "name": vol.name() }).to_string())
    }

    pub(super) async fn get_volume_inner(&self, name: &str) -> Result<String, NativeBridgeError> {
        let vol = self
            .context
            .volumes()
            .get(name)
            .await
            .map_err(NativeBridgeError::from)?;
        Ok(json!({ "name": vol.name() }).to_string())
    }

    pub(super) async fn list_volumes_inner(&self) -> Result<String, NativeBridgeError> {
        let vols = self
            .context
            .volumes()
            .list()
            .await
            .map_err(NativeBridgeError::from)?;
        let items: Vec<Value> = vols.iter().map(|v| json!({ "name": v.name() })).collect();
        Ok(json!({ "items": items }).to_string())
    }

    pub(super) async fn remove_volume_inner(&self, name: &str) -> Result<(), NativeBridgeError> {
        self.context
            .volumes()
            .remove(name)
            .await
            .map_err(NativeBridgeError::from)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Return `true` if `key` is an opaque per-handle token rather than a sandbox name.
fn is_sandbox_handle_key(key: &str) -> bool {
    key.starts_with(SANDBOX_HANDLE_PREFIX)
}
