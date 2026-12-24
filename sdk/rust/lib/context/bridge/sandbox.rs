//! [`SandboxOps`] implementation for [`BridgeContext`].

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures::future::BoxFuture;
use futures::stream;
use serde_json::{Value, json};

use super::context::{
    BridgeContext, RPC_SANDBOX_CREATE, RPC_SANDBOX_INFO, RPC_SANDBOX_LIST, RPC_SANDBOX_LOGS,
    RPC_SANDBOX_METRICS, RPC_SANDBOX_REMOVE, RPC_SANDBOX_START, RPC_SANDBOX_STOP, parse_timestamp,
};
use super::portable::sandbox_config_to_portable_json;
use crate::context::sandbox::{LogStream, MetricsStream, SandboxRecordPage};
use crate::context::{Context, SandboxOps};
use crate::logs::{BootError, LogEntry, LogOptions, LogSource, LogStreamOptions};
use crate::sandbox::metrics::SandboxMetrics;
use crate::sandbox::{Sandbox, SandboxConfig, SandboxListBuilder, SandboxRecord};
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl SandboxOps for BridgeContext {
    fn create<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        config: SandboxConfig,
        start: bool,
    ) -> BoxFuture<'a, MicrosandboxResult<Sandbox>> {
        let transport = Arc::clone(self.transport());
        let ctx = self.clone();
        Box::pin(async move {
            let config_json = sandbox_config_to_portable_json(&config)?;
            let config_str = serde_json::to_string(&config)?;
            let reply = transport
                .call(
                    RPC_SANDBOX_CREATE,
                    json!({ "config": config_json, "start": start }),
                )
                .await?;
            let id = reply
                .get("sandboxId")
                .or_else(|| reply.get("id"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| {
                    MicrosandboxError::Custom(format!(
                        "bridge `{RPC_SANDBOX_CREATE}` reply missing non-empty `sandboxId`"
                    ))
                })?;

            let db_id = ctx.register_sandbox(&config.spec.name, config_str);
            let created_at = parse_timestamp(reply.get("createdAt")).unwrap_or_else(Utc::now);
            Ok(Sandbox::from_bridge(backend, db_id, id, config, created_at))
        })
    }

    fn create_detached<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        config: SandboxConfig,
    ) -> BoxFuture<'a, MicrosandboxResult<Sandbox>> {
        SandboxOps::create(self, backend, config, true)
    }

    fn start<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        name: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Sandbox>> {
        let transport = Arc::clone(self.transport());
        let ctx = self.clone();
        let name = name.to_owned();
        Box::pin(async move {
            let reply = transport
                .call(RPC_SANDBOX_START, json!({ "name": name }))
                .await?;
            let id = reply
                .get("sandboxId")
                .or_else(|| reply.get("id"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| {
                    MicrosandboxError::Custom(format!(
                        "bridge `{RPC_SANDBOX_START}` reply missing non-empty `sandboxId`"
                    ))
                })?;

            let config = ctx
                .parse_sandbox_config(Arc::clone(&backend), &name, &reply)
                .await?;
            let db_id = ctx.register_sandbox(&name, serde_json::to_string(&config)?);
            let created_at = parse_timestamp(reply.get("createdAt")).unwrap_or_else(Utc::now);
            Ok(Sandbox::from_bridge(backend, db_id, id, config, created_at))
        })
    }

    fn start_detached<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        name: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Sandbox>> {
        self.start(backend, name)
    }

    fn get<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        name: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<SandboxRecord>> {
        let transport = Arc::clone(self.transport());
        let ctx = self.clone();
        let name = name.to_owned();
        Box::pin(async move {
            let reply = transport
                .call(RPC_SANDBOX_INFO, json!({ "name": name }))
                .await?;
            ctx.record_from_json(backend, &name, &reply).await
        })
    }

    fn list<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        _query: SandboxListBuilder,
    ) -> BoxFuture<'a, MicrosandboxResult<SandboxRecordPage>> {
        let transport = Arc::clone(self.transport());
        let ctx = self.clone();
        Box::pin(async move {
            let reply = transport.call(RPC_SANDBOX_LIST, json!({})).await?;
            let items = reply
                .get("items")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();

            let mut sandboxes = Vec::with_capacity(items.len());
            for item in &items {
                let name = item
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        MicrosandboxError::Custom(format!(
                            "bridge `{RPC_SANDBOX_LIST}` item missing `name`"
                        ))
                    })?;
                sandboxes.push(
                    ctx.record_from_json(Arc::clone(&backend), name, item)
                        .await?,
                );
            }

            let next_cursor = reply
                .get("nextCursor")
                .and_then(Value::as_str)
                .map(str::to_owned);
            Ok(SandboxRecordPage {
                sandboxes,
                next_cursor,
            })
        })
    }

    fn remove<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        name: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        let transport = Arc::clone(self.transport());
        let ctx = self.clone();
        let name = name.to_owned();
        Box::pin(async move {
            let _ = transport
                .call(RPC_SANDBOX_REMOVE, json!({ "name": name }))
                .await?;
            ctx.unregister_sandbox(&name);
            Ok(())
        })
    }

    fn stop<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        name: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        let transport = Arc::clone(self.transport());
        let name = name.to_owned();
        Box::pin(async move {
            let _ = transport
                .call(RPC_SANDBOX_STOP, json!({ "name": name }))
                .await?;
            Ok(())
        })
    }

    fn kill<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        name: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        let transport = Arc::clone(self.transport());
        let name = name.to_owned();
        Box::pin(async move {
            let _ = transport
                .call(RPC_SANDBOX_STOP, json!({ "name": name, "timeoutMs": 0 }))
                .await?;
            Ok(())
        })
    }

    fn drain<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        name: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        self.stop(backend, name)
    }

    fn boot_error<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _name: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Option<BootError>>> {
        Box::pin(async { Ok(None) })
    }

    fn logs<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        name: &'a str,
        opts: &'a LogOptions,
    ) -> BoxFuture<'a, MicrosandboxResult<Vec<LogEntry>>> {
        let transport = Arc::clone(self.transport());
        let name = name.to_owned();
        let tail = opts.tail;
        let since = opts.since.map(|ts| ts.timestamp_millis());
        Box::pin(async move {
            let reply = transport
                .call(
                    RPC_SANDBOX_LOGS,
                    json!({ "name": name, "tail": tail, "since": since }),
                )
                .await?;
            let entries = reply
                .get("entries")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();

            let mut out = Vec::with_capacity(entries.len());
            for raw in entries {
                let timestamp = raw
                    .get("timestamp")
                    .and_then(Value::as_i64)
                    .and_then(DateTime::from_timestamp_millis)
                    .unwrap_or_else(Utc::now);
                let source = match raw.get("source").and_then(Value::as_str) {
                    Some("stdout") => LogSource::Stdout,
                    Some("stderr") => LogSource::Stderr,
                    Some("system") => LogSource::System,
                    _ => LogSource::Output,
                };
                let line = raw
                    .get("line")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                out.push(LogEntry {
                    timestamp,
                    source,
                    session_id: None,
                    data: Bytes::from(line),
                    cursor: Default::default(),
                });
            }

            Ok(out)
        })
    }

    fn log_stream<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        name: &'a str,
        opts: &'a LogStreamOptions,
    ) -> BoxFuture<'a, MicrosandboxResult<LogStream>> {
        let read_opts = LogOptions {
            tail: None,
            since: None,
            until: opts.until,
            sources: opts.sources.clone(),
        };
        let name = name.to_owned();
        Box::pin(async move {
            let entries = backend
                .sandbox_ops()
                .logs(backend.clone(), &name, &read_opts)
                .await?;
            Ok(Box::pin(stream::iter(entries.into_iter().map(Ok))) as LogStream)
        })
    }

    fn follow_logs<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        name: &'a str,
        opts: &'a LogOptions,
    ) -> BoxFuture<'a, MicrosandboxResult<LogStream>> {
        let opts = opts.clone();
        let name = name.to_owned();
        Box::pin(async move {
            let entries = backend
                .sandbox_ops()
                .logs(backend.clone(), &name, &opts)
                .await?;
            Ok(Box::pin(stream::iter(entries.into_iter().map(Ok))) as LogStream)
        })
    }

    fn metrics<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        name: &'a str,
        _config: &'a SandboxConfig,
    ) -> BoxFuture<'a, MicrosandboxResult<SandboxMetrics>> {
        let transport = Arc::clone(self.transport());
        let name = name.to_owned();
        Box::pin(async move {
            let reply = transport
                .call(RPC_SANDBOX_METRICS, json!({ "name": name }))
                .await?;
            Ok(metrics_from_json(&reply))
        })
    }

    fn metrics_stream(
        &self,
        backend: Arc<dyn Context>,
        name: String,
        config: SandboxConfig,
        _interval: Duration,
    ) -> MetricsStream {
        Box::pin(stream::once(async move {
            backend
                .sandbox_ops()
                .metrics(backend.clone(), &name, &config)
                .await
        }))
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn metrics_from_json(value: &Value) -> SandboxMetrics {
    let timestamp = value
        .get("timestampMs")
        .and_then(Value::as_i64)
        .and_then(DateTime::from_timestamp_millis)
        .unwrap_or_else(Utc::now);

    SandboxMetrics {
        cpu_percent: value
            .get("cpuPercent")
            .and_then(Value::as_f64)
            .unwrap_or(0.0) as f32,
        vcpu_time_ns: value.get("vcpuTimeNs").and_then(Value::as_u64).unwrap_or(0),
        memory_bytes: value
            .get("memoryBytes")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        memory_available_bytes: None,
        memory_host_resident_bytes: None,
        memory_limit_bytes: value
            .get("memoryLimitBytes")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        disk_read_bytes: value
            .get("diskReadBytes")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        disk_write_bytes: value
            .get("diskWriteBytes")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        net_rx_bytes: value.get("netRxBytes").and_then(Value::as_u64).unwrap_or(0),
        net_tx_bytes: value.get("netTxBytes").and_then(Value::as_u64).unwrap_or(0),
        upper_used_bytes: None,
        upper_free_bytes: None,
        upper_host_allocated_bytes: None,
        uptime: Duration::from_millis(value.get("uptimeMs").and_then(Value::as_u64).unwrap_or(0)),
        timestamp,
    }
}
