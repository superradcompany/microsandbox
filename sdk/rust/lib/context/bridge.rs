//! Portable bridge-backed [`Context`] for `/web` (`wasm-bindgen`), iOS (`Swift`),
//! Android (`Kotlin`), and `Flutter` (`Dart`) SDK wrappers.
//!
//! Routes all lifecycle, volume, snapshot, and agent-stream operations through an
//! injected [`BridgeTransport`] so the real `sdk/rust` builders, defaults,
//! `NetworkPolicy`, validation, and `AgentClient` protocol remain the single
//! source of truth across every platform.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures::future::BoxFuture;
use futures::stream;
use microsandbox_types::{CloudCreateServiceRequest, CloudUpdateServiceRequest};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};

use super::sandbox::{LogStream, MetricsStream, SandboxRecordPage};
use super::{
    Context, ContextKind, SandboxOps, ServiceOps, SnapshotOps, VolumeLocalState, VolumeOps,
};
use crate::agent::AgentClient;
use crate::error::{Operation, UnsupportedReason};
use crate::logs::{BootError, LogEntry, LogOptions, LogSource, LogStreamOptions};
use crate::sandbox::fs::{FsEntry, FsMetadata};
use crate::sandbox::metrics::SandboxMetrics;
use crate::sandbox::{Sandbox, SandboxConfig, SandboxListBuilder, SandboxRecord, SandboxStatus};
use crate::service::{Service, ServiceListBuilder, ServicePage};
use crate::snapshot::{
    Checkpoint as Snapshot, HeadUpdate, Manifest, SaveOpts, SnapshotConfig, SnapshotId,
    SnapshotReference, SnapshotVerifyReport,
};
use crate::volume::{Volume, VolumeConfig, VolumeFsReadStream, VolumeFsWriteSink, VolumeKind};
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Bidirectional async byte stream connecting [`AgentClient`] to an in-VM
/// `agentd` instance over a portable host bridge (e.g. Wasm vsock, WebView
/// stream, or future `wakrun` runtime).
pub trait BridgeByteStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T> BridgeByteStream for T where T: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

/// Host-supplied RPC and byte-stream transport backing [`BridgeContext`].
///
/// Implemented once per host environment:
/// - Browser `/web` (`wasm-bindgen` driving `@microsandbox/wasm`)
/// - iOS / macOS (`WKWebViewEngine` via UniFFI)
/// - Android (`AndroidWebViewEngine` via UniFFI)
/// - Future native `wakrun` runtime
pub trait BridgeTransport: Send + Sync + 'static {
    /// Invoke a host runtime RPC method (e.g. `"msb.sandbox.create"`).
    fn call<'a>(
        &'a self,
        method: &'a str,
        params: Value,
    ) -> BoxFuture<'a, MicrosandboxResult<Value>>;

    /// Open a raw byte stream to the named sandbox's `agentd` vsock endpoint so
    /// `sdk/rust` can drive `exec`, `exec_stream`, `fs`, `jobs`, `ping`, and
    /// `touch` directly over [`AgentClient`].
    fn open_agent_stream<'a>(
        &'a self,
        _name: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Box<dyn BridgeByteStream>>> {
        Box::pin(async {
            Err(MicrosandboxError::Unsupported {
                op: Operation::SandboxClient,
                reason: UnsupportedReason::LocalOnly,
            })
        })
    }
}

struct BridgeRegistryEntry {
    db_id: i32,
    config_json: String,
}

/// Portable [`Context`] backed by a host-supplied [`BridgeTransport`].
#[derive(Clone)]
pub struct BridgeContext {
    transport: Arc<dyn BridgeTransport>,
    next_id: Arc<AtomicI32>,
    records: Arc<Mutex<HashMap<String, BridgeRegistryEntry>>>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl BridgeContext {
    /// Wrap a host [`BridgeTransport`] in a shared [`BridgeContext`].
    pub fn new(transport: Arc<dyn BridgeTransport>) -> Arc<Self> {
        Arc::new(Self {
            transport,
            next_id: Arc::new(AtomicI32::new(1)),
            records: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Access the underlying [`BridgeTransport`].
    pub fn transport(&self) -> &Arc<dyn BridgeTransport> {
        &self.transport
    }

    fn register_sandbox(&self, name: &str, config_json: String) -> i32 {
        let db_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut map) = self.records.lock() {
            map.insert(name.to_owned(), BridgeRegistryEntry { db_id, config_json });
        }
        db_id
    }

    fn unregister_sandbox(&self, name: &str) {
        if let Ok(mut map) = self.records.lock() {
            map.remove(name);
        }
    }

    fn lookup_sandbox(&self, name: &str) -> (i32, Option<String>) {
        if let Ok(map) = self.records.lock()
            && let Some(entry) = map.get(name)
        {
            return (entry.db_id, Some(entry.config_json.clone()));
        }
        (0, None)
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations: Context
//--------------------------------------------------------------------------------------------------

impl Context for BridgeContext {
    fn clone_shared(&self) -> Arc<dyn Context> {
        Arc::new(self.clone())
    }

    fn kind(&self) -> ContextKind {
        ContextKind::Local
    }

    fn sandbox_ops(&self) -> &dyn SandboxOps {
        self
    }

    fn volume_ops(&self) -> &dyn VolumeOps {
        self
    }

    fn snapshot_ops(&self) -> &dyn SnapshotOps {
        self
    }

    fn service_ops(&self) -> &dyn ServiceOps {
        self
    }

    fn dial_agent<'a>(
        &'a self,
        name: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, MicrosandboxResult<AgentClient>> {
        let transport = Arc::clone(&self.transport);
        let name = name.to_owned();
        Box::pin(async move {
            let stream = transport.open_agent_stream(&name).await?;
            AgentClient::connect_stream_with_timeout(stream, timeout)
                .await
                .map_err(|error| MicrosandboxError::Custom(format!("agent dial failed: {error}")))
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations: SandboxOps
//--------------------------------------------------------------------------------------------------

impl SandboxOps for BridgeContext {
    fn create<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        config: SandboxConfig,
        start: bool,
    ) -> BoxFuture<'a, MicrosandboxResult<Sandbox>> {
        let transport = Arc::clone(&self.transport);
        let ctx = self.clone();
        Box::pin(async move {
            let config_json = serde_json::to_value(&config)?;
            let config_str = serde_json::to_string(&config)?;
            let reply = transport
                .call(
                    "msb.sandbox.create",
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
                    MicrosandboxError::Custom(
                        "bridge `msb.sandbox.create` reply missing non-empty `sandboxId`"
                            .to_owned(),
                    )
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
        let transport = Arc::clone(&self.transport);
        let ctx = self.clone();
        let name = name.to_owned();
        Box::pin(async move {
            let reply = transport
                .call("msb.sandbox.start", json!({ "name": name }))
                .await?;
            let id = reply
                .get("sandboxId")
                .or_else(|| reply.get("id"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| {
                    MicrosandboxError::Custom(
                        "bridge `msb.sandbox.start` reply missing non-empty `sandboxId`".to_owned(),
                    )
                })?;
            let config =
                parse_bridge_sandbox_config(&ctx, Arc::clone(&backend), &name, &reply).await?;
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
        let transport = Arc::clone(&self.transport);
        let ctx = self.clone();
        let name = name.to_owned();
        Box::pin(async move {
            let reply = transport
                .call("msb.sandbox.info", json!({ "name": name }))
                .await?;
            record_from_json(&ctx, backend, &name, &reply).await
        })
    }

    fn list<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        _query: SandboxListBuilder,
    ) -> BoxFuture<'a, MicrosandboxResult<SandboxRecordPage>> {
        let transport = Arc::clone(&self.transport);
        let ctx = self.clone();
        Box::pin(async move {
            let reply = transport.call("msb.sandbox.list", json!({})).await?;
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
                        MicrosandboxError::Custom(
                            "bridge `msb.sandbox.list` item missing `name`".to_owned(),
                        )
                    })?;
                sandboxes.push(record_from_json(&ctx, Arc::clone(&backend), name, item).await?);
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
        let transport = Arc::clone(&self.transport);
        let ctx = self.clone();
        let name = name.to_owned();
        Box::pin(async move {
            let _ = transport
                .call("msb.sandbox.remove", json!({ "name": name }))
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
        let transport = Arc::clone(&self.transport);
        let name = name.to_owned();
        Box::pin(async move {
            let _ = transport
                .call("msb.sandbox.stop", json!({ "name": name }))
                .await?;
            Ok(())
        })
    }

    fn kill<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        name: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        let transport = Arc::clone(&self.transport);
        let name = name.to_owned();
        Box::pin(async move {
            let _ = transport
                .call("msb.sandbox.stop", json!({ "name": name, "timeoutMs": 0 }))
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
        let transport = Arc::clone(&self.transport);
        let name = name.to_owned();
        let tail = opts.tail;
        let since = opts.since.map(|ts| ts.timestamp_millis());
        Box::pin(async move {
            let reply = transport
                .call(
                    "msb.sandbox.logs",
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
        let transport = Arc::clone(&self.transport);
        let name = name.to_owned();
        Box::pin(async move {
            let reply = transport
                .call("msb.sandbox.metrics", json!({ "name": name }))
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
// Trait Implementations: VolumeOps
//--------------------------------------------------------------------------------------------------

impl VolumeOps for BridgeContext {
    fn create<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        config: VolumeConfig,
    ) -> BoxFuture<'a, MicrosandboxResult<Volume>> {
        let transport = Arc::clone(&self.transport);
        Box::pin(async move {
            let labels: BTreeMap<String, String> = config.labels.into_iter().collect();
            let reply = transport
                .call(
                    "msb.volume.create",
                    json!({
                        "name": config.name,
                        "kind": match config.kind {
                            VolumeKind::Directory => "dir",
                            VolumeKind::Disk => "disk",
                        },
                        "quotaMib": config.quota_mib,
                        "labels": labels,
                    }),
                )
                .await?;
            Ok(volume_from_json(backend, &config.name, &reply))
        })
    }

    fn get<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        name: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Volume>> {
        let transport = Arc::clone(&self.transport);
        let name = name.to_owned();
        Box::pin(async move {
            let reply = transport
                .call("msb.volume.get", json!({ "name": name }))
                .await?;
            Ok(volume_from_json(backend, &name, &reply))
        })
    }

    fn get_default(&self, _backend: Arc<dyn Context>) -> BoxFuture<'_, MicrosandboxResult<Volume>> {
        Box::pin(async {
            Err(MicrosandboxError::Unsupported {
                op: Operation::VolumeGet,
                reason: UnsupportedReason::CloudOnly,
            })
        })
    }

    fn list<'a>(
        &'a self,
        backend: Arc<dyn Context>,
    ) -> BoxFuture<'a, MicrosandboxResult<Vec<Volume>>> {
        let transport = Arc::clone(&self.transport);
        Box::pin(async move {
            let reply = transport.call("msb.volume.list", json!({})).await?;
            let items = reply
                .get("items")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            Ok(items
                .iter()
                .map(|item| {
                    let name = item.get("name").and_then(Value::as_str).unwrap_or("volume");
                    volume_from_json(Arc::clone(&backend), name, item)
                })
                .collect())
        })
    }

    fn remove<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        name: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        let transport = Arc::clone(&self.transport);
        let name = name.to_owned();
        Box::pin(async move {
            let _ = transport
                .call("msb.volume.remove", json!({ "name": name }))
                .await?;
            Ok(())
        })
    }

    fn destroy<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        target: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        let name = target.rsplit(':').next().unwrap_or(target);
        VolumeOps::remove(self, backend, name)
    }

    fn fs_read<'a>(
        &'a self,
        _name: &'a str,
        _path: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Bytes>> {
        unsupported_volume_fs()
    }

    fn fs_read_to_string<'a>(
        &'a self,
        _name: &'a str,
        _path: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<String>> {
        unsupported_volume_fs()
    }

    fn fs_write<'a>(
        &'a self,
        _name: &'a str,
        _path: &'a str,
        _data: Vec<u8>,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        unsupported_volume_fs()
    }

    fn fs_list<'a>(
        &'a self,
        _name: &'a str,
        _path: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Vec<FsEntry>>> {
        unsupported_volume_fs()
    }

    fn fs_stat<'a>(
        &'a self,
        _name: &'a str,
        _path: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<FsMetadata>> {
        unsupported_volume_fs()
    }

    fn fs_mkdir<'a>(
        &'a self,
        _name: &'a str,
        _path: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        unsupported_volume_fs()
    }

    fn fs_remove<'a>(
        &'a self,
        _name: &'a str,
        _path: &'a str,
        _recursive: bool,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        unsupported_volume_fs()
    }

    fn fs_copy<'a>(
        &'a self,
        _name: &'a str,
        _from: &'a str,
        _to: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        unsupported_volume_fs()
    }

    fn fs_rename<'a>(
        &'a self,
        _name: &'a str,
        _from: &'a str,
        _to: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        unsupported_volume_fs()
    }

    fn fs_exists<'a>(
        &'a self,
        _name: &'a str,
        _path: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<bool>> {
        unsupported_volume_fs()
    }

    fn fs_read_stream<'a>(
        &'a self,
        _name: &'a str,
        _path: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<VolumeFsReadStream>> {
        unsupported_volume_fs()
    }

    fn fs_write_stream<'a>(
        &'a self,
        _name: &'a str,
        _path: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<VolumeFsWriteSink>> {
        unsupported_volume_fs()
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations: SnapshotOps & ServiceOps
//--------------------------------------------------------------------------------------------------

impl SnapshotOps for BridgeContext {
    fn group_head<'a>(
        &'a self,
        _group: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Option<SnapshotId>>> {
        unsupported_snapshot()
    }

    fn set_group_head<'a>(
        &'a self,
        _group: &'a str,
        _id: &'a SnapshotId,
    ) -> BoxFuture<'a, MicrosandboxResult<HeadUpdate>> {
        unsupported_snapshot()
    }

    fn create<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _config: SnapshotConfig,
    ) -> BoxFuture<'a, MicrosandboxResult<Snapshot>> {
        unsupported_snapshot()
    }

    fn open<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _reference: SnapshotReference,
    ) -> BoxFuture<'a, MicrosandboxResult<Snapshot>> {
        unsupported_snapshot()
    }

    fn get<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _identifier: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Snapshot>> {
        unsupported_snapshot()
    }

    fn list(&self, _backend: Arc<dyn Context>) -> BoxFuture<'_, MicrosandboxResult<Vec<Snapshot>>> {
        unsupported_snapshot()
    }

    fn remove<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        reference: SnapshotReference,
        _force: bool,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        let transport = Arc::clone(&self.transport);
        let name = format!("{reference:?}");
        Box::pin(async move {
            let _ = transport
                .call("msb.snapshot.remove", json!({ "name": name }))
                .await?;
            Ok(())
        })
    }

    fn destroy<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        reference: SnapshotReference,
        _expected_digest: &'a str,
        force: bool,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        SnapshotOps::remove(self, backend, reference, force)
    }

    fn prepare_restore<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _config: &'a mut SandboxConfig,
        _reference: SnapshotReference,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        Box::pin(async { Ok(()) })
    }

    fn path<'a>(&self, _reference: &'a SnapshotReference) -> MicrosandboxResult<&'a Path> {
        Err(MicrosandboxError::local_only(Operation::SnapshotOps))
    }

    fn verify<'a>(
        &'a self,
        _snapshot: &'a Snapshot,
    ) -> BoxFuture<'a, MicrosandboxResult<SnapshotVerifyReport>> {
        unsupported_snapshot()
    }

    fn copy<'a>(
        &'a self,
        _snapshot: &'a Snapshot,
        _output_archive_path: &'a Path,
        _labels: BTreeMap<String, String>,
        _record_integrity: bool,
    ) -> BoxFuture<'a, MicrosandboxResult<Manifest>> {
        unsupported_snapshot()
    }

    fn list_dir(
        &self,
        _backend: Arc<dyn Context>,
        _dir: PathBuf,
    ) -> BoxFuture<'_, MicrosandboxResult<Vec<Snapshot>>> {
        unsupported_snapshot()
    }

    fn reindex(&self, _dir: Option<PathBuf>) -> BoxFuture<'_, MicrosandboxResult<usize>> {
        unsupported_snapshot()
    }

    fn save<'a>(
        &'a self,
        _reference: SnapshotReference,
        _out: &'a Path,
        _opts: SaveOpts,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        unsupported_snapshot()
    }

    fn load<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _archive: &'a Path,
        _dest: Option<&'a Path>,
    ) -> BoxFuture<'a, MicrosandboxResult<Snapshot>> {
        unsupported_snapshot()
    }
}

impl ServiceOps for BridgeContext {
    fn create<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _request: CloudCreateServiceRequest,
    ) -> BoxFuture<'a, MicrosandboxResult<Service>> {
        unsupported_service()
    }

    fn get<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _slug: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Service>> {
        unsupported_service()
    }

    fn list<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _query: ServiceListBuilder,
    ) -> BoxFuture<'a, MicrosandboxResult<ServicePage>> {
        unsupported_service()
    }

    fn update<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _slug: &'a str,
        _request: CloudUpdateServiceRequest,
    ) -> BoxFuture<'a, MicrosandboxResult<Service>> {
        unsupported_service()
    }

    fn enable<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _slug: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Service>> {
        unsupported_service()
    }

    fn disable<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _slug: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Service>> {
        unsupported_service()
    }

    fn remove<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        _slug: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        unsupported_service()
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

fn parse_timestamp(value: Option<&Value>) -> Option<DateTime<Utc>> {
    value
        .and_then(Value::as_str)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
}

fn parse_status(value: Option<&Value>) -> MicrosandboxResult<SandboxStatus> {
    match value.and_then(Value::as_str) {
        Some("running") => Ok(SandboxStatus::Running),
        Some("stopped") => Ok(SandboxStatus::Stopped),
        Some("paused") | Some("suspended") => Ok(SandboxStatus::Paused),
        Some("draining") => Ok(SandboxStatus::Draining),
        Some(other) => Err(MicrosandboxError::Custom(format!(
            "bridge returned unknown sandbox status `{other}`"
        ))),
        None => Err(MicrosandboxError::Custom(
            "bridge sandbox reply missing `status`".to_owned(),
        )),
    }
}

async fn parse_bridge_sandbox_config(
    ctx: &BridgeContext,
    backend: Arc<dyn Context>,
    name: &str,
    value: &Value,
) -> MicrosandboxResult<SandboxConfig> {
    if let Some(raw_cfg) = value.get("config").filter(|v| !v.is_null()) {
        if let Ok(canonical) = serde_json::from_value::<SandboxConfig>(raw_cfg.clone()) {
            return Ok(canonical);
        }
        let mut portable = raw_cfg.clone();
        if let Some(obj) = portable.as_object_mut() {
            obj.entry("name".to_owned())
                .or_insert_with(|| Value::String(name.to_owned()));
            obj.entry("image".to_owned())
                .or_insert_with(|| Value::String("alpine".to_owned()));
        }
        if let Ok(built) =
            super::bridge_spec::build_portable_sandbox_config(Arc::clone(&backend), &portable).await
        {
            return Ok(built);
        }
    }

    if let Some(cached) = ctx.lookup_sandbox(name).1
        && let Ok(parsed) = serde_json::from_str::<SandboxConfig>(&cached)
    {
        return Ok(parsed);
    }

    let mut fallback_spec = serde_json::Map::new();
    fallback_spec.insert("name".to_owned(), Value::String(name.to_owned()));
    fallback_spec.insert(
        "image".to_owned(),
        value
            .get("image")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|s| Value::String(s.to_owned()))
            .unwrap_or_else(|| Value::String("alpine".to_owned())),
    );
    for key in [
        "cpus",
        "maxCpus",
        "memoryMib",
        "maxMemoryMib",
        "hostname",
        "labels",
    ] {
        if let Some(v) = value.get(key)
            && !v.is_null()
        {
            fallback_spec.insert(key.to_owned(), v.clone());
        }
    }
    super::bridge_spec::build_portable_sandbox_config(backend, &Value::Object(fallback_spec)).await
}

async fn record_from_json(
    ctx: &BridgeContext,
    backend: Arc<dyn Context>,
    default_name: &str,
    value: &Value,
) -> MicrosandboxResult<SandboxRecord> {
    let name = value
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(default_name)
        .to_owned();
    let (db_id, _) = ctx.lookup_sandbox(&name);
    let status = parse_status(value.get("status"))?;
    let config = parse_bridge_sandbox_config(ctx, Arc::clone(&backend), &name, value).await?;
    let config_json = serde_json::to_string(&config)?;
    let created_at = parse_timestamp(value.get("createdAt"));
    Ok(SandboxRecord::from_bridge(
        backend,
        db_id,
        name,
        status,
        config_json,
        created_at,
    ))
}

fn volume_from_json(backend: Arc<dyn Context>, default_name: &str, value: &Value) -> Volume {
    let name = value
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(default_name)
        .to_owned();
    let id = value
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or(&name)
        .to_owned();
    let kind = match value.get("kind").and_then(Value::as_str) {
        Some("disk") => VolumeKind::Disk,
        _ => VolumeKind::Directory,
    };
    let quota_mib = value
        .get("quotaMib")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok());
    let used_bytes = value.get("usedBytes").and_then(Value::as_u64);
    let capacity_bytes = value.get("capacityBytes").and_then(Value::as_u64);
    let mut labels = Vec::new();
    if let Some(obj) = value.get("labels").and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(val) = v.as_str() {
                labels.push((k.clone(), val.to_owned()));
            }
        }
    } else if let Some(arr) = value.get("labels").and_then(Value::as_array) {
        for pair in arr {
            if let Some(items) = pair.as_array()
                && items.len() == 2
                && let (Some(k), Some(v)) = (items[0].as_str(), items[1].as_str())
            {
                labels.push((k.to_owned(), v.to_owned()));
            }
        }
    }
    let created_at = parse_timestamp(value.get("createdAt"));
    let local = VolumeLocalState {
        db_id: 0,
        path: PathBuf::new(),
        quota_mib,
        kind,
        used_bytes,
        capacity_bytes,
        disk_format: None,
        disk_fstype: None,
        labels,
        created_at,
    };
    Volume::from_bridge(backend, id, name, local)
}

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

fn unsupported_volume_fs<T: Send + 'static>() -> BoxFuture<'static, MicrosandboxResult<T>> {
    Box::pin(async {
        Err(MicrosandboxError::Unsupported {
            op: Operation::VolumeGet,
            reason: UnsupportedReason::LocalOnly,
        })
    })
}

fn unsupported_snapshot<T: Send + 'static>() -> BoxFuture<'static, MicrosandboxResult<T>> {
    Box::pin(async { Err(MicrosandboxError::local_only(Operation::SnapshotOps)) })
}

fn unsupported_service<T: Send + 'static>() -> BoxFuture<'static, MicrosandboxResult<T>> {
    Box::pin(async {
        Err(MicrosandboxError::Unsupported {
            op: Operation::ServiceGet,
            reason: UnsupportedReason::CloudOnly,
        })
    })
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::size::SizeExt;

    struct RecordingBridge {
        calls: Mutex<Vec<(String, Value)>>,
    }

    impl RecordingBridge {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::new(Vec::new()),
            })
        }
    }

    impl BridgeTransport for RecordingBridge {
        fn call<'a>(
            &'a self,
            method: &'a str,
            params: Value,
        ) -> BoxFuture<'a, MicrosandboxResult<Value>> {
            self.calls
                .lock()
                .unwrap()
                .push((method.to_owned(), params.clone()));
            let method = method.to_owned();
            Box::pin(async move {
                match method.as_str() {
                    "msb.sandbox.create" => Ok(json!({
                        "sandboxId": "sbx-1",
                        "name": "demo",
                        "createdAt": "2026-12-10T20:00:00Z"
                    })),
                    "msb.sandbox.info" => Ok(json!({
                        "id": "sbx-1",
                        "name": "demo",
                        "status": "running",
                        "createdAt": "2026-12-10T20:00:00Z"
                    })),
                    "msb.sandbox.list" => Ok(json!({
                        "items": [{
                            "id": "sbx-1",
                            "name": "demo",
                            "status": "running",
                            "createdAt": "2026-12-10T20:00:00Z"
                        }],
                        "nextCursor": null
                    })),
                    "msb.volume.create" => Ok(json!({
                        "id": "vol-1",
                        "name": "data",
                        "kind": "dir",
                        "quotaMib": 64,
                        "labels": { "env": "mobile" }
                    })),
                    "msb.sandbox.metrics" => Ok(json!({
                        "cpuPercent": 12.5,
                        "memoryBytes": 16_000_000,
                        "memoryLimitBytes": 134_217_728,
                        "uptimeMs": 500
                    })),
                    _ => Ok(json!({})),
                }
            })
        }
    }

    #[tokio::test]
    async fn bridge_context_drives_real_rust_sandbox_and_volume_builders() {
        let transport = RecordingBridge::new();
        let ctx = BridgeContext::new(transport.clone());

        let sb = ctx
            .sandboxes()
            .builder("demo")
            .image("alpine")
            .cpus(1)
            .memory(128.mib())
            .create()
            .await
            .expect("create sandbox via BridgeContext");
        assert_eq!(sb.name(), "demo");

        let vol = ctx
            .volumes()
            .builder("data")
            .quota(64.mib())
            .label("env", "mobile")
            .create()
            .await
            .expect("create volume via BridgeContext");
        assert_eq!(vol.name(), "data");

        let page = ctx
            .sandboxes()
            .list()
            .await
            .expect("list sandboxes via BridgeContext");
        assert_eq!(page.sandboxes.len(), 1);
        assert_eq!(page.sandboxes[0].name(), "demo");

        let metrics = sb.metrics().await.expect("metrics via BridgeContext");
        assert_eq!(metrics.memory_limit_bytes, 134_217_728);
        assert_eq!(metrics.uptime, Duration::from_millis(500));

        {
            let recorded = transport.calls.lock().unwrap();
            assert_eq!(recorded[0].0, "msb.sandbox.create");
            assert_eq!(recorded[1].0, "msb.volume.create");
            assert_eq!(recorded[2].0, "msb.sandbox.list");
            assert!(recorded.iter().any(|(m, _)| m == "msb.sandbox.info"));
            assert!(recorded.iter().any(|(m, _)| m == "msb.sandbox.metrics"));
        }

        // Removal clears cached local config state.
        assert!(ctx.lookup_sandbox("demo").1.is_some());
        ctx.sandboxes()
            .remove("demo")
            .await
            .expect("remove sandbox via BridgeContext");
        assert!(ctx.lookup_sandbox("demo").1.is_none());
    }

    #[tokio::test]
    async fn bridge_context_rejects_malformed_host_replies() {
        struct MalformedBridge;
        impl BridgeTransport for MalformedBridge {
            fn call<'a>(
                &'a self,
                method: &'a str,
                _params: Value,
            ) -> BoxFuture<'a, MicrosandboxResult<Value>> {
                let method = method.to_owned();
                Box::pin(async move {
                    match method.as_str() {
                        "msb.sandbox.create" => Ok(json!({ "name": "bad" })), // missing sandboxId
                        "msb.sandbox.info" => Ok(json!({ "name": "bad", "status": "bogus" })),
                        _ => Ok(json!({})),
                    }
                })
            }
        }

        let ctx = BridgeContext::new(Arc::new(MalformedBridge));
        assert!(
            ctx.sandboxes()
                .builder("bad")
                .image("alpine")
                .create()
                .await
                .is_err()
        );
        assert!(ctx.sandboxes().get("bad").await.is_err());
    }
}
