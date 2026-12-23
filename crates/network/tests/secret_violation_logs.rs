//! Regression coverage for secret policy diagnostics at the request boundary.

#![cfg(feature = "engine")]

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use microsandbox_network::config::builder::SecretBuilder;
use microsandbox_network::conn::ProxyConnectState;
use microsandbox_network::policy::NetworkPolicy;
use microsandbox_network::secrets::config::{SecretViolationAction, SecretsConfig};
use microsandbox_network::secrets::handle::SecretsHandle;
use microsandbox_network::secrets::handler::SecretsHandler;
use microsandbox_network::shared::{ResolvedHostnameFamily, SharedState};
use microsandbox_network::tcp::proxy::spawn_tcp_proxy;
use microsandbox_network::tls::state::TlsState;
use microsandbox_types::network_event::{NetworkEventOutcome, NetworkEventRecord, TARGET};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Clone, Default)]
struct CapturedLogs(Arc<Mutex<Vec<CapturedEvent>>>);

#[derive(Clone)]
struct CapturedEvent {
    level: Level,
    target: String,
    fields: BTreeMap<String, String>,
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

/// A capture subscriber that drops events above `max`, so the level gate is
/// observable. `CapturedLogs` alone always enables (`enabled` returns true).
#[derive(Clone)]
struct MaxLevelCapturedLogs {
    inner: CapturedLogs,
    max: Level,
}

impl Subscriber for MaxLevelCapturedLogs {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() <= self.max
    }

    fn new_span(&self, attributes: &Attributes<'_>) -> Id {
        self.inner.new_span(attributes)
    }

    fn record(&self, id: &Id, record: &Record<'_>) {
        self.inner.record(id, record);
    }

    fn record_follows_from(&self, id: &Id, follows: &Id) {
        self.inner.record_follows_from(id, follows);
    }

    fn event(&self, event: &Event<'_>) {
        self.inner.event(event);
    }

    fn enter(&self, id: &Id) {
        self.inner.enter(id);
    }

    fn exit(&self, id: &Id) {
        self.inner.exit(id);
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Decode the actual structured payload consumed by SDK listeners.
fn substitution_records(logs: &CapturedLogs) -> Vec<CapturedEvent> {
    logs.0
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event.target == TARGET)
        .filter_map(|event| {
            let payload = &event.fields["message"];
            let record: NetworkEventRecord = serde_json::from_str(payload).unwrap();
            if record.outcome != NetworkEventOutcome::Substituted {
                return None;
            }
            let fields = serde_json::from_str::<BTreeMap<String, serde_json::Value>>(payload)
                .unwrap()
                .into_iter()
                .map(|(key, value)| {
                    let text = value
                        .as_str()
                        .map_or_else(|| value.to_string(), str::to_owned);
                    (key, text)
                })
                .collect();
            Some(CapturedEvent {
                fields,
                ..event.clone()
            })
        })
        .collect()
}

fn single_secret_config(build: impl FnOnce(SecretBuilder) -> SecretBuilder) -> SecretsConfig {
    let secret = build(
        SecretBuilder::new()
            .env("API_KEY")
            .value("real-secret")
            .placeholder("$KEY")
            .allow("api.example.com"),
    )
    .build()
    .unwrap();
    SecretsConfig {
        secrets: vec![secret],
        ..Default::default()
    }
}

/// A secret whose value equals its placeholder: any substitution rewrites bytes
/// to themselves, so no success record may be emitted.
fn noop_secret_config(build: impl FnOnce(SecretBuilder) -> SecretBuilder) -> SecretsConfig {
    let secret = build(
        SecretBuilder::new()
            .env("API_KEY")
            .value("$KEY")
            .placeholder("$KEY")
            .allow("api.example.com"),
    )
    .build()
    .unwrap();
    SecretsConfig {
        secrets: vec![secret],
        ..Default::default()
    }
}

async fn assert_proxy_violation_logs(logs: &CapturedLogs) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    for action in [
        SecretViolationAction::Block,
        SecretViolationAction::BlockAndLog,
        SecretViolationAction::BlockAndTerminate,
    ] {
        for path in ["first flight", "body relay", "CONNECT"] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let config = SecretsConfig {
                secrets: vec![
                    SecretBuilder::new()
                        .env("API_KEY")
                        .value("real-secret")
                        .placeholder("$KEY")
                        .allow("api.example.com")
                        .build()
                        .unwrap(),
                ],
                violation_action: action.clone(),
                ..Default::default()
            };
            let tls_state = (path == "CONNECT").then(|| {
                Arc::new(
                    TlsState::new(Default::default(), SecretsHandle::new(config.clone())).unwrap(),
                )
            });
            let shared = Arc::new(SharedState::new(4));
            shared.cache_resolved_hostname(
                "api.example.com",
                ResolvedHostnameFamily::Ipv4,
                [addr.ip()],
                Duration::from_secs(60),
            );
            let terminated = Arc::new(AtomicBool::new(false));
            let termination_flag = terminated.clone();
            shared.set_termination_hook(Arc::new(move || {
                termination_flag.store(true, Ordering::SeqCst);
            }));
            let (from_tx, from_rx) = mpsc::channel(8);
            let (to_tx, mut to_rx) = mpsc::channel(8);
            let request = match path {
                "first flight" => {
                    "GET / HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer $KEY\r\n\r\n"
                }
                "body relay" => {
                    "POST / HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 4\r\n\r\n"
                }
                "CONNECT" => {
                    "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\nProxy-Authorization: Bearer $KEY\r\n\r\n"
                }
                _ => unreachable!(),
            };
            from_tx
                .send(Bytes::from_static(request.as_bytes()))
                .await
                .unwrap();
            logs.0.lock().unwrap().clear();
            spawn_tcp_proxy(
                &tokio::runtime::Handle::current(),
                addr,
                addr,
                from_rx,
                to_tx,
                shared,
                Arc::new(NetworkPolicy::default()),
                Arc::new(config),
                tls_state,
                false,
                Arc::new(ProxyConnectState::new()),
                None,
            );
            let (mut server, _) = listener.accept().await.unwrap();
            if path == "body relay" {
                // Observing the headers upstream proves the placeholder arrives
                // in the relay loop, after first-flight inspection has finished.
                let mut headers = vec![0; request.len()];
                server.read_exact(&mut headers).await.unwrap();
                assert_eq!(headers, request.as_bytes());
                from_tx.send(Bytes::from_static(b"$KEY")).await.unwrap();
            }
            drop(from_tx);
            let mut blocked_bytes = Vec::new();
            server.read_to_end(&mut blocked_bytes).await.unwrap();
            assert!(
                blocked_bytes.is_empty(),
                "{path}: blocked data reached upstream"
            );
            assert!(to_rx.recv().await.is_none(), "{path}: proxy must close");
            assert_eq!(
                terminated.load(Ordering::SeqCst),
                action == SecretViolationAction::BlockAndTerminate
            );

            let events = logs.0.lock().unwrap();
            let violations: Vec<_> = events
                .iter()
                .filter(|event| {
                    event
                        .fields
                        .get("message")
                        .is_some_and(|message| message.contains("secret violation"))
                })
                .collect();
            if action == SecretViolationAction::Block {
                assert!(
                    violations.is_empty(),
                    "{path}: silent blocking logged a violation"
                );
            } else {
                assert_eq!(violations.len(), 1, "{path}: log each violation once");
                assert_eq!(
                    violations[0].level,
                    if action == SecretViolationAction::BlockAndLog {
                        Level::WARN
                    } else {
                        Level::ERROR
                    }
                );
            }
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[test]
fn secret_violation_logs_distinguish_blocking_from_allowed_placeholders() {
    // Keep tracing capture in its own integration-test process so concurrent
    // unit tests cannot change callsite interest while these events are emitted.
    let logs = CapturedLogs::default();
    let _subscriber = tracing::subscriber::set_default(logs.clone());

    for action in [
        SecretViolationAction::Block,
        SecretViolationAction::BlockAndLog,
        SecretViolationAction::BlockAndTerminate,
    ] {
        for tls_intercepted in [false, true] {
            for (location, request) in [
                (
                    "header",
                    "GET / HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer $KEY\r\n\r\n",
                ),
                (
                    "body",
                    "POST / HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 4\r\n\r\n$KEY",
                ),
            ] {
                logs.0.lock().unwrap().clear();
                let config = SecretsConfig {
                    secrets: vec![
                        SecretBuilder::new()
                            .env("API_KEY")
                            .value("real-secret")
                            .placeholder("$KEY")
                            .allow("api.example.com")
                            .build()
                            .unwrap(),
                    ],
                    violation_action: action.clone(),
                    ..Default::default()
                };
                let mut handler = SecretsHandler::new(&config, "api.example.com", tls_intercepted);
                let result = handler.substitute(request.as_bytes());
                let events = logs.0.lock().unwrap();

                if tls_intercepted {
                    let expected = if location == "header" {
                        request.replace("$KEY", "real-secret")
                    } else {
                        request.to_string()
                    };
                    assert_eq!(result.unwrap().as_ref(), expected.as_bytes());
                    // Permitted requests now also emit an off-by-default
                    // successful-substitution record; they must still log no
                    // violation.
                    assert!(
                        events.iter().all(|event| event
                            .fields
                            .get("message")
                            .is_none_or(|message| !message.contains("secret violation"))),
                        "permitted requests must not log violations"
                    );
                    continue;
                }

                assert_eq!(result.unwrap_err(), action);
                if action == SecretViolationAction::Block {
                    assert!(events.is_empty(), "silent blocking must not log violations");
                    continue;
                }

                assert_eq!(events.len(), 2);
                let record = events.iter().find(|event| event.target == TARGET).unwrap();
                let record: NetworkEventRecord =
                    serde_json::from_str(&record.fields["message"]).unwrap();
                assert_eq!(record.secret.unwrap().secret_env_var, "API_KEY");
                let event = events.iter().find(|event| event.target != TARGET).unwrap();
                let (outcome, level, action_name, message) = match action {
                    SecretViolationAction::BlockAndLog => (
                        NetworkEventOutcome::BlockedAndLogged,
                        Level::WARN,
                        "block-and-log",
                        "secret violation: placeholder detected where substitution or passthrough is not permitted",
                    ),
                    SecretViolationAction::BlockAndTerminate => (
                        NetworkEventOutcome::BlockedAndTerminated,
                        Level::ERROR,
                        "block-and-terminate",
                        "secret violation: placeholder detected where substitution or passthrough is not permitted - terminating",
                    ),
                    SecretViolationAction::Block => unreachable!(),
                };
                assert_eq!(record.outcome, outcome);
                assert_eq!(event.fields["message"], message);
                assert_eq!(event.level, level);
                assert_eq!(event.fields["action"], action_name);
                assert_eq!(event.fields["sni"], "api.example.com");
                assert_eq!(event.fields["location"], location);
                assert!(
                    event
                        .fields
                        .values()
                        .all(|value| !value.contains("real-secret"))
                );
            }
        }
    }

    // Use the same isolated process and subscriber to cover the real proxy's
    // logging and termination, not just the handler's returned action.
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(10), assert_proxy_violation_logs(&logs))
                .await
                .expect("proxy violation checks timed out");
        });
}

#[test]
fn successful_header_substitution_logs_debug_record() {
    let logs = CapturedLogs::default();
    let _subscriber = tracing::subscriber::set_default(logs.clone());
    let config = single_secret_config(|builder| builder);
    let mut handler = SecretsHandler::new(&config, "api.example.com", true);

    handler
        .substitute(
            b"GET / HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer $KEY\r\n\r\n",
        )
        .unwrap();

    let records = substitution_records(&logs);
    assert_eq!(records.len(), 1, "one record for one substitution");
    let event = &records[0];
    assert_eq!(event.level, Level::DEBUG);
    assert_eq!(event.fields["secret_env_var"], "API_KEY");
    assert_eq!(event.fields["location"], "header");
    assert_eq!(event.fields["field"], "authorization");
    assert_eq!(event.fields["destination"], "api.example.com");
    assert_eq!(event.fields["method"], "GET");
    assert_eq!(event.fields["path"], "/");
    assert!(
        event
            .fields
            .values()
            .all(|value| !value.contains("real-secret")),
        "record must never contain the secret value"
    );
}

#[test]
fn header_substitution_is_silent_at_info() {
    let logs = CapturedLogs::default();
    let _subscriber = tracing::subscriber::set_default(MaxLevelCapturedLogs {
        inner: logs.clone(),
        max: Level::INFO,
    });
    let config = single_secret_config(|builder| builder);
    let mut handler = SecretsHandler::new(&config, "api.example.com", true);

    let result = handler
        .substitute(
            b"GET / HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer $KEY\r\n\r\n",
        )
        .unwrap();
    assert!(
        std::str::from_utf8(result.as_ref())
            .unwrap()
            .contains("Bearer real-secret"),
        "the substitution must have happened for this test to mean anything"
    );

    assert!(substitution_records(&logs).is_empty());
}

#[test]
fn query_placeholder_in_parameter_name_uses_sentinel() {
    let logs = CapturedLogs::default();
    let _subscriber = tracing::subscriber::set_default(logs.clone());
    let config = single_secret_config(|builder| builder.substitute_in_query(true));
    let mut handler = SecretsHandler::new(&config, "api.example.com", true);

    handler
        .substitute(b"GET /?$KEY=1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
        .unwrap();

    let records = substitution_records(&logs);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].fields["location"], "query");
    assert_eq!(records[0].fields["field"], "query");
}

#[test]
fn shared_placeholder_records_only_the_effective_secret() {
    let logs = CapturedLogs::default();
    let _subscriber = tracing::subscriber::set_default(logs.clone());
    let config = SecretsConfig {
        secrets: vec![
            SecretBuilder::new()
                .env("FIRST")
                .value("first-value")
                .placeholder("$KEY")
                .allow("api.example.com")
                .build()
                .unwrap(),
            SecretBuilder::new()
                .env("SECOND")
                .value("second-value")
                .placeholder("$KEY")
                .allow("api.example.com")
                .build()
                .unwrap(),
        ],
        ..Default::default()
    };
    let mut handler = SecretsHandler::new(&config, "api.example.com", true);

    handler
        .substitute(
            b"GET / HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer $KEY\r\n\r\n",
        )
        .unwrap();

    let records = substitution_records(&logs);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].fields["secret_env_var"], "FIRST");
}

#[test]
fn header_substitution_outside_allowlist_logs_nothing() {
    let logs = CapturedLogs::default();
    let _subscriber = tracing::subscriber::set_default(logs.clone());
    let config = single_secret_config(|builder| builder.substitute_in_header_fields(["x-api-key"]));
    let mut handler = SecretsHandler::new(&config, "api.example.com", true);

    handler
        .substitute(
            b"GET / HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer $KEY\r\n\r\n",
        )
        .unwrap();

    assert!(substitution_records(&logs).is_empty());
}

#[test]
fn query_substitution_reports_parameter_name() {
    let logs = CapturedLogs::default();
    let _subscriber = tracing::subscriber::set_default(logs.clone());
    let config = single_secret_config(|builder| builder.substitute_in_query(true));
    let mut handler = SecretsHandler::new(&config, "api.example.com", true);

    let result = handler
        .substitute(b"GET /path?api_key=$KEY&x=1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
        .unwrap();
    assert!(
        std::str::from_utf8(result.as_ref())
            .unwrap()
            .contains("api_key=real-secret")
    );

    let records = substitution_records(&logs);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].fields["location"], "query");
    assert_eq!(records[0].fields["field"], "api_key");
    assert_eq!(records[0].fields["method"], "GET");
    assert_eq!(records[0].fields["path"], "/path");
}

#[test]
fn query_substitution_multiple_parameters_uses_sentinel() {
    let logs = CapturedLogs::default();
    let _subscriber = tracing::subscriber::set_default(logs.clone());
    let config = single_secret_config(|builder| builder.substitute_in_query(true));
    let mut handler = SecretsHandler::new(&config, "api.example.com", true);

    handler
        .substitute(b"GET /?a=$KEY&b=$KEY HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
        .unwrap();

    let records = substitution_records(&logs);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].fields["location"], "query");
    assert_eq!(records[0].fields["field"], "query");
}

#[test]
fn fixed_length_body_substitution_reports_body() {
    let logs = CapturedLogs::default();
    let _subscriber = tracing::subscriber::set_default(logs.clone());
    let config = single_secret_config(|builder| builder.substitute_in_body(true));
    let mut handler = SecretsHandler::new(&config, "api.example.com", true);

    handler
        .substitute(b"POST / HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 4\r\n\r\n$KEY")
        .unwrap();

    let records = substitution_records(&logs);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].fields["location"], "body");
    assert_eq!(records[0].fields["field"], "body");
    assert!(
        records[0]
            .fields
            .values()
            .all(|value| !value.contains("real-secret")),
        "body record must never contain the resolved value"
    );
}

#[test]
fn chunked_body_substitution_reports_body() {
    let logs = CapturedLogs::default();
    let _subscriber = tracing::subscriber::set_default(logs.clone());
    let config = single_secret_config(|builder| builder.substitute_in_body(true));
    let mut handler = SecretsHandler::new(&config, "api.example.com", true);

    handler
        .substitute(
            b"POST / HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n$KEY\r\n0\r\n\r\n",
        )
        .unwrap();

    let records = substitution_records(&logs);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].fields["location"], "body");
    assert_eq!(records[0].fields["field"], "body");
}

#[test]
fn aborted_call_emits_no_success_record() {
    let logs = CapturedLogs::default();
    let _subscriber = tracing::subscriber::set_default(logs.clone());
    // FIRST is eligible and body-substitutable on this host; SECOND is scoped to
    // another host, so its placeholder is a violation on api.example.com.
    let config = SecretsConfig {
        secrets: vec![
            SecretBuilder::new()
                .env("FIRST")
                .value("first-value")
                .placeholder("$KEY")
                .allow("api.example.com")
                .substitute_in_body(true)
                .build()
                .unwrap(),
            SecretBuilder::new()
                .env("SECOND")
                .value("second-value")
                .placeholder("$DENY")
                .allow("other.example.com")
                .build()
                .unwrap(),
        ],
        ..Default::default()
    };
    let mut handler = SecretsHandler::new(&config, "api.example.com", true);

    // One call: an early chunk substitutes successfully, a later chunk carries a
    // violating placeholder, aborting the call.
    let result = handler.substitute(
        b"POST / HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n$KEY\r\n5\r\n$DENY\r\n0\r\n\r\n",
    );

    assert!(
        result.is_err(),
        "the violating placeholder must abort the call"
    );
    assert!(
        substitution_records(&logs).is_empty(),
        "an aborted call must not emit success records"
    );
}

#[test]
fn basic_auth_substitution_reports_authorization() {
    let logs = CapturedLogs::default();
    let _subscriber = tracing::subscriber::set_default(logs.clone());
    let config = single_secret_config(|builder| builder);
    let mut handler = SecretsHandler::new(&config, "api.example.com", true);

    // "user:$KEY" base64-encoded.
    handler
        .substitute(
            b"GET / HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Basic dXNlcjokS0VZ\r\n\r\n",
        )
        .unwrap();

    let records = substitution_records(&logs);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].fields["location"], "authorization_basic");
    assert_eq!(records[0].fields["field"], "authorization");
}

#[test]
fn plain_http_substitutions_report_each_request_authority() {
    let logs = CapturedLogs::default();
    let _subscriber = tracing::subscriber::set_default(logs.clone());
    let config = SecretsConfig {
        secrets: vec![
            SecretBuilder::new()
                .env("API_KEY")
                .value("real-secret")
                .placeholder("$KEY")
                .allow_any_host_dangerous(true)
                .require_tls_identity(false)
                .build()
                .unwrap(),
        ],
        ..Default::default()
    };
    let mut handler = SecretsHandler::new(&config, "first.example", false)
        .with_guest_dst("192.0.2.1:80".parse().unwrap());

    for host in ["first.example", "second.example"] {
        let request =
            format!("GET / HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer $KEY\r\n\r\n");
        handler.substitute(request.as_bytes()).unwrap();
    }

    let records = substitution_records(&logs);
    let destinations: Vec<_> = records
        .iter()
        .map(|record| record.fields["destination"].as_str())
        .collect();
    assert_eq!(destinations, ["first.example", "second.example"]);
}

#[test]
fn successful_substitution_logs_through_proxy() {
    let logs = CapturedLogs::default();
    let _subscriber = tracing::subscriber::set_default(logs.clone());
    let _ = rustls::crypto::ring::default_provider().install_default();

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let config = SecretsConfig {
                secrets: vec![
                    SecretBuilder::new()
                        .env("API_KEY")
                        .value("real-secret")
                        .placeholder("$KEY")
                        .allow("api.example.com")
                        .require_tls_identity(false)
                        .build()
                        .unwrap(),
                ],
                ..Default::default()
            };
            let shared = Arc::new(SharedState::new(4));
            shared.cache_resolved_hostname(
                "api.example.com",
                ResolvedHostnameFamily::Ipv4,
                [addr.ip()],
                Duration::from_secs(60),
            );
            let (from_tx, from_rx) = mpsc::channel(8);
            let (to_tx, _to_rx) = mpsc::channel(8);
            let request =
                "GET / HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer $KEY\r\n\r\n";
            from_tx
                .send(Bytes::from_static(request.as_bytes()))
                .await
                .unwrap();
            spawn_tcp_proxy(
                &tokio::runtime::Handle::current(),
                addr,
                addr,
                from_rx,
                to_tx,
                shared,
                Arc::new(NetworkPolicy::default()),
                Arc::new(config),
                None,
                false,
                Arc::new(ProxyConnectState::new()),
                None,
            );
            let (mut server, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 256];
            let n = tokio::time::timeout(Duration::from_secs(5), server.read(&mut buf))
                .await
                .expect("proxy forwarded request in time")
                .unwrap();
            let forwarded = String::from_utf8_lossy(&buf[..n]);
            assert!(
                forwarded.contains("Bearer real-secret"),
                "secret must be substituted upstream: {forwarded}"
            );

            let records = substitution_records(&logs);
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].fields["secret_env_var"], "API_KEY");
            assert_eq!(records[0].fields["location"], "header");
            assert_eq!(records[0].fields["field"], "authorization");
        });
}

#[test]
fn query_field_name_never_contains_a_resolved_value() {
    let logs = CapturedLogs::default();
    let _subscriber = tracing::subscriber::set_default(logs.clone());
    let config = SecretsConfig {
        secrets: vec![
            SecretBuilder::new()
                .env("FIRST")
                .value("first-value")
                .placeholder("$A")
                .allow("api.example.com")
                .substitute_in_query(true)
                .build()
                .unwrap(),
            SecretBuilder::new()
                .env("SECOND")
                .value("second-value")
                .placeholder("$B")
                .allow("api.example.com")
                .substitute_in_query(true)
                .build()
                .unwrap(),
        ],
        ..Default::default()
    };
    let mut handler = SecretsHandler::new(&config, "api.example.com", true);

    // Replacing `$A` rewrites the query parameter name the next secret reads.
    // The SECOND record's field must come from the original request, so it can
    // never carry the value substituted for FIRST.
    handler
        .substitute(b"GET /?$A=$B HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
        .unwrap();

    let records = substitution_records(&logs);
    assert!(
        !records.is_empty(),
        "the substitutions must still be reported"
    );
    for record in &records {
        let field = &record.fields["field"];
        assert!(
            !field.contains("first-value") && !field.contains("second-value"),
            "field must not contain a resolved secret value: {field}"
        );
    }
}

#[test]
fn http1_noop_query_records_nothing() {
    let logs = CapturedLogs::default();
    let _subscriber = tracing::subscriber::set_default(logs.clone());
    let config = noop_secret_config(|builder| builder.substitute_in_query(true));
    let mut handler = SecretsHandler::new(&config, "api.example.com", true);

    let result = handler
        .substitute(b"GET /?a=$KEY HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
        .unwrap();

    assert!(
        std::str::from_utf8(result.as_ref())
            .unwrap()
            .contains("a=$KEY"),
        "the query substitution must have run for this test to mean anything"
    );
    assert!(substitution_records(&logs).is_empty());
}

#[test]
fn http1_noop_header_records_nothing() {
    let logs = CapturedLogs::default();
    let _subscriber = tracing::subscriber::set_default(logs.clone());
    let config = noop_secret_config(|builder| builder.substitute_in_headers(true));
    let mut handler = SecretsHandler::new(&config, "api.example.com", true);

    let result = handler
        .substitute(b"GET / HTTP/1.1\r\nHost: api.example.com\r\nX-Key: $KEY\r\n\r\n")
        .unwrap();

    assert!(
        std::str::from_utf8(result.as_ref())
            .unwrap()
            .contains("X-Key: $KEY"),
        "the header substitution must have run for this test to mean anything"
    );
    assert!(substitution_records(&logs).is_empty());
}

#[test]
fn http1_noop_basic_auth_records_nothing() {
    let logs = CapturedLogs::default();
    let _subscriber = tracing::subscriber::set_default(logs.clone());
    let config = noop_secret_config(|builder| builder);
    let mut handler = SecretsHandler::new(&config, "api.example.com", true);

    // "user:$KEY" base64-encoded; replacement is identical.
    handler
        .substitute(
            b"GET / HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Basic dXNlcjokS0VZ\r\n\r\n",
        )
        .unwrap();

    assert!(substitution_records(&logs).is_empty());
}

#[test]
fn http1_noop_fixed_body_records_nothing() {
    let logs = CapturedLogs::default();
    let _subscriber = tracing::subscriber::set_default(logs.clone());
    let config = noop_secret_config(|builder| builder.substitute_in_body(true));
    let mut handler = SecretsHandler::new(&config, "api.example.com", true);

    handler
        .substitute(b"POST / HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 4\r\n\r\n$KEY")
        .unwrap();

    assert!(substitution_records(&logs).is_empty());
}

#[test]
fn http1_noop_chunked_body_records_nothing() {
    let logs = CapturedLogs::default();
    let _subscriber = tracing::subscriber::set_default(logs.clone());
    let config = noop_secret_config(|builder| builder.substitute_in_body(true));
    let mut handler = SecretsHandler::new(&config, "api.example.com", true);

    handler
        .substitute(
            b"POST / HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n$KEY\r\n0\r\n\r\n",
        )
        .unwrap();

    assert!(substitution_records(&logs).is_empty());
}

#[test]
fn chunked_body_repeated_placeholder_records_once() {
    let logs = CapturedLogs::default();
    let _subscriber = tracing::subscriber::set_default(logs.clone());
    let config = single_secret_config(|builder| builder.substitute_in_body(true));
    let mut handler = SecretsHandler::new(&config, "api.example.com", true);

    // 0xc bytes: "$KEY$KEY$KEY" carries three occurrences in one chunk.
    handler
        .substitute(
            b"POST / HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\n\r\nc\r\n$KEY$KEY$KEY\r\n0\r\n\r\n",
        )
        .unwrap();

    let records = substitution_records(&logs);
    let body_records: Vec<_> = records
        .iter()
        .filter(|record| record.fields["location"] == "body")
        .collect();
    assert_eq!(
        body_records.len(),
        1,
        "repeated placeholder occurrences in one body record once"
    );
}

#[test]
fn pipelined_chunked_bodies_record_once_per_request() {
    let logs = CapturedLogs::default();
    let _subscriber = tracing::subscriber::set_default(logs.clone());
    let config = single_secret_config(|builder| builder.substitute_in_body(true));
    let mut handler = SecretsHandler::new(&config, "api.example.com", true);

    // Each pipelined request gets its own record even when the paths match.
    handler
        .substitute(
            b"POST /a HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n$KEY\r\n0\r\n\r\n\
              POST /a HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n$KEY\r\n0\r\n\r\n\
              POST /b HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n$KEY\r\n0\r\n\r\n",
        )
        .unwrap();

    let records = substitution_records(&logs);
    let paths: Vec<&str> = records
        .iter()
        .filter(|record| record.fields["location"] == "body")
        .map(|record| record.fields["path"].as_str())
        .collect();
    assert_eq!(paths, ["/a", "/a", "/b"]);
}
