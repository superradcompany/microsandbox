//! Unit tests for [`BridgeContext`] and portable spec translation.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::future::BoxFuture;
use serde_json::{Value, json};

use super::context::{
    BridgeContext, RPC_SANDBOX_CREATE, RPC_SANDBOX_INFO, RPC_SANDBOX_LIST, RPC_SANDBOX_METRICS,
    RPC_SNAPSHOT_REMOVE, RPC_VOLUME_CREATE,
};
use super::transport::BridgeTransport;
use crate::MicrosandboxResult;
use crate::context::{Context, SnapshotOps};
use crate::size::SizeExt;
use crate::snapshot::SnapshotReference;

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
                RPC_SANDBOX_CREATE => Ok(json!({
                    "sandboxId": "sbx-1",
                    "name": "demo",
                    "createdAt": "2026-12-10T20:00:00Z"
                })),
                RPC_SANDBOX_INFO => Ok(json!({
                    "id": "sbx-1",
                    "name": "demo",
                    "status": "running",
                    "createdAt": "2026-12-10T20:00:00Z"
                })),
                RPC_SANDBOX_LIST => Ok(json!({
                    "items": [{
                        "id": "sbx-1",
                        "name": "demo",
                        "status": "running",
                        "createdAt": "2026-12-10T20:00:00Z"
                    }],
                    "nextCursor": null
                })),
                RPC_VOLUME_CREATE => Ok(json!({
                    "id": "vol-1",
                    "name": "data",
                    "kind": "dir",
                    "quotaMib": 64,
                    "labels": { "env": "mobile" }
                })),
                RPC_SANDBOX_METRICS => Ok(json!({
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
        assert_eq!(recorded[0].0, RPC_SANDBOX_CREATE);
        assert_eq!(recorded[1].0, RPC_VOLUME_CREATE);
        assert_eq!(recorded[2].0, RPC_SANDBOX_LIST);
        assert!(recorded.iter().any(|(m, _)| m == RPC_SANDBOX_INFO));
        assert!(recorded.iter().any(|(m, _)| m == RPC_SANDBOX_METRICS));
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
async fn bridge_context_snapshot_remove_sends_reference_value() {
    let transport = RecordingBridge::new();
    let ctx = BridgeContext::new(transport.clone());
    let backend: Arc<dyn Context> = ctx.clone();

    ctx.remove(backend, SnapshotReference::auto("snap-123"), false)
        .await
        .expect("remove snapshot via BridgeContext");

    let recorded = transport.calls.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].0, RPC_SNAPSHOT_REMOVE);
    assert_eq!(recorded[0].1, json!({ "name": "snap-123" }));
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
                    RPC_SANDBOX_CREATE => Ok(json!({ "name": "bad" })), // missing sandboxId
                    RPC_SANDBOX_INFO => Ok(json!({ "name": "bad", "status": "bogus" })),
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
