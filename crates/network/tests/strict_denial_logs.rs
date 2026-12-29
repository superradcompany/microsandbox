//! Regression coverage for strict hostname diagnostics in the runtime log.

#![cfg(feature = "engine")]

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use microsandbox_network::conn::ProxyConnectState;
use microsandbox_network::policy::NetworkPolicy;
use microsandbox_network::secrets::config::SecretsConfig;
use microsandbox_network::shared::{ResolvedHostnameFamily, SharedState};
use microsandbox_network::tcp::proxy::spawn_tcp_proxy;
use microsandbox_types::network_event::{NetworkEventRecord, TARGET};
use tokio::sync::mpsc;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Clone, Default)]
struct CapturedLogs(Arc<Mutex<Vec<CapturedEvent>>>);

#[derive(Clone, Debug)]
struct CapturedEvent {
    level: Level,
    target: String,
    fields: BTreeMap<String, String>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl CapturedLogs {
    fn warnings(&self) -> Vec<CapturedEvent> {
        let events = self.0.lock().unwrap();
        events
            .iter()
            .filter(|event| event.level == Level::WARN)
            .cloned()
            .collect()
    }

    fn policy_reasons(&self) -> Vec<Option<String>> {
        let events = self.0.lock().unwrap();
        events
            .iter()
            .filter(|event| event.target == TARGET)
            .map(|event| {
                serde_json::from_str::<NetworkEventRecord>(&event.fields["message"])
                    .unwrap()
                    .reason
            })
            .collect()
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Visit for CapturedEvent {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.fields
            .insert(field.name().into(), format!("{value:?}"));
    }
}

impl Subscriber for CapturedLogs {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut captured = CapturedEvent {
            level: *event.metadata().level(),
            target: event.metadata().target().to_string(),
            fields: BTreeMap::new(),
        };
        event.record(&mut captured);
        self.0.lock().unwrap().push(captured);
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Send one first flight through the proxy and wait until it is refused.
async fn refuse(shared: &Arc<SharedState>, dst: SocketAddr, first_flight: &'static [u8]) {
    let policy = NetworkPolicy::none()
        .allow_domain("allowed.example")
        .unwrap();
    let (from_tx, from_rx) = mpsc::channel::<Bytes>(1);
    let (to_tx, mut to_rx) = mpsc::channel::<Bytes>(1);
    from_tx
        .send(Bytes::from_static(first_flight))
        .await
        .unwrap();
    drop(from_tx);

    spawn_tcp_proxy(
        &tokio::runtime::Handle::current(),
        dst,
        dst,
        from_rx,
        to_tx,
        shared.clone(),
        Arc::new(policy),
        Arc::new(SecretsConfig::default()),
        None,
        true,
        Arc::new(ProxyConnectState::new()),
        None,
    );

    assert!(to_rx.recv().await.is_none(), "a refusal sends no bytes");
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[test]
fn strict_denials_warn_once_per_destination_and_keep_every_policy_event() {
    // Keep tracing capture in its own integration-test process so concurrent
    // unit tests cannot change callsite interest while these events are emitted.
    let logs = CapturedLogs::default();
    let _subscriber = tracing::subscriber::set_default(logs.clone());
    let shared = Arc::new(SharedState::new(4));
    shared.cache_resolved_hostname(
        "allowed.example",
        ResolvedHostnameFamily::Ipv4,
        ["127.0.0.1".parse().unwrap()],
        Duration::from_secs(60),
    );
    let https: SocketAddr = "127.0.0.1:443".parse().unwrap();
    let ssh: SocketAddr = "127.0.0.1:22".parse().unwrap();

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(10), async {
                for _ in 0..3 {
                    refuse(&shared, https, &[0x16, 0x03, 0x01]).await;
                }
                refuse(&shared, ssh, b"SSH-2.0-OpenSSH_9.0\r\n").await;
            })
            .await
            .expect("strict denial checks timed out");
        });

    let warnings = logs.warnings();
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    for (warning, dst) in warnings.iter().zip([https, ssh]) {
        assert_eq!(
            warning.fields["message"],
            "connection blocked by strict hostname mode"
        );
        assert_eq!(warning.fields["dst"], dst.to_string());
        assert_eq!(warning.fields["reason"], "\"strict_hostname_policy\"");
    }
    assert!(warnings[0].fields["hint"].contains("enable TLS interception"));
    assert!(!warnings[1].fields["hint"].contains("TLS"));

    let reasons = logs.policy_reasons();
    assert_eq!(reasons.len(), 4);
    assert!(
        reasons
            .iter()
            .all(|reason| reason.as_deref() == Some("strict_hostname_policy"))
    );
}
