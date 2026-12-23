//! Core [`BridgeContext`] state, RPC method constants, and [`Context`] dispatch.

use std::collections::HashMap;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use futures::future::BoxFuture;
use serde_json::{Map, Value};

use super::spec::build_portable_sandbox_config;
use super::transport::BridgeTransport;
use crate::agent::AgentClient;
use crate::context::{Context, ContextKind, SandboxOps, ServiceOps, SnapshotOps, VolumeOps};
use crate::sandbox::{SandboxConfig, SandboxRecord, SandboxStatus};
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

pub(super) const RPC_SANDBOX_CREATE: &str = "msb.sandbox.create";
pub(super) const RPC_SANDBOX_START: &str = "msb.sandbox.start";
pub(super) const RPC_SANDBOX_INFO: &str = "msb.sandbox.info";
pub(super) const RPC_SANDBOX_LIST: &str = "msb.sandbox.list";
pub(super) const RPC_SANDBOX_REMOVE: &str = "msb.sandbox.remove";
pub(super) const RPC_SANDBOX_STOP: &str = "msb.sandbox.stop";
pub(super) const RPC_SANDBOX_LOGS: &str = "msb.sandbox.logs";
pub(super) const RPC_SANDBOX_METRICS: &str = "msb.sandbox.metrics";

pub(super) const RPC_VOLUME_CREATE: &str = "msb.volume.create";
pub(super) const RPC_VOLUME_GET: &str = "msb.volume.get";
pub(super) const RPC_VOLUME_LIST: &str = "msb.volume.list";
pub(super) const RPC_VOLUME_REMOVE: &str = "msb.volume.remove";

pub(super) const RPC_SNAPSHOT_REMOVE: &str = "msb.snapshot.remove";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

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

    pub(super) fn register_sandbox(&self, name: &str, config_json: String) -> i32 {
        let db_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut map) = self.records.lock() {
            map.insert(name.to_owned(), BridgeRegistryEntry { db_id, config_json });
        }
        db_id
    }

    pub(super) fn unregister_sandbox(&self, name: &str) {
        if let Ok(mut map) = self.records.lock() {
            map.remove(name);
        }
    }

    pub(super) fn lookup_sandbox(&self, name: &str) -> (i32, Option<String>) {
        if let Ok(map) = self.records.lock()
            && let Some(entry) = map.get(name)
        {
            return (entry.db_id, Some(entry.config_json.clone()));
        }
        (0, None)
    }

    pub(super) async fn parse_sandbox_config(
        &self,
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
            if let Ok(built) = build_portable_sandbox_config(Arc::clone(&backend), &portable).await
            {
                return Ok(built);
            }
        }

        if let Some(cached) = self.lookup_sandbox(name).1
            && let Ok(parsed) = serde_json::from_str::<SandboxConfig>(&cached)
        {
            return Ok(parsed);
        }

        let mut fallback_spec = Map::new();
        fallback_spec.insert("name".to_owned(), Value::String(name.to_owned()));
        let image = value
            .get("image")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("alpine");
        fallback_spec.insert("image".to_owned(), Value::String(image.to_owned()));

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

        build_portable_sandbox_config(backend, &Value::Object(fallback_spec)).await
    }

    pub(super) async fn record_from_json(
        &self,
        backend: Arc<dyn Context>,
        default_name: &str,
        value: &Value,
    ) -> MicrosandboxResult<SandboxRecord> {
        let name = value
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(default_name)
            .to_owned();
        let (db_id, _) = self.lookup_sandbox(&name);
        let status = parse_status(value.get("status"))?;
        let config = self
            .parse_sandbox_config(Arc::clone(&backend), &name, value)
            .await?;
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
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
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
// Functions
//--------------------------------------------------------------------------------------------------

pub(super) fn parse_timestamp(value: Option<&Value>) -> Option<DateTime<Utc>> {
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
