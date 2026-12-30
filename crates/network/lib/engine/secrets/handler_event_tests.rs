//! Secret policy decision coverage at the publisher boundary.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use microsandbox_types::network_event::{
    NetworkEventFilter, NetworkEventOutcome, NetworkEventRecord,
};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use crate::config::builder::SecretBuilder;
use crate::conn::ProxyConnectState;
use crate::policy::NetworkPolicy;
use crate::shared::{ResolvedHostnameFamily, SharedState};
use crate::tcp::proxy::spawn_tcp_proxy;

use super::{PolicyEventPublisher, SecretViolationAction, SecretsConfig, SecretsHandler};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Default)]
struct CapturedEvents(Arc<Mutex<Vec<NetworkEventRecord>>>);

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl CapturedEvents {
    fn publisher(&self, filter: NetworkEventFilter) -> PolicyEventPublisher {
        let records = Arc::clone(&self.0);
        PolicyEventPublisher::new(1, vec![filter], move |record| {
            records.lock().unwrap().push(record.clone());
        })
    }

    fn handler(
        &self,
        config: &SecretsConfig,
        host: &str,
        tls_intercepted: bool,
        filter: NetworkEventFilter,
    ) -> SecretsHandler {
        SecretsHandler::new_inner(
            config,
            host,
            tls_intercepted,
            None,
            None,
            false,
            self.publisher(filter),
        )
    }

    fn records(&self) -> Vec<NetworkEventRecord> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn substitution_filter() -> NetworkEventFilter {
    let mut filter = NetworkEventFilter::default();
    filter.outcomes = Some(vec![NetworkEventOutcome::Substituted]);
    filter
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

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[test]
fn secret_violations_publish_the_configured_outcome() {
    for (action, outcome) in [
        (SecretViolationAction::Block, NetworkEventOutcome::Blocked),
        (
            SecretViolationAction::BlockAndLog,
            NetworkEventOutcome::BlockedAndLogged,
        ),
        (
            SecretViolationAction::BlockAndTerminate,
            NetworkEventOutcome::BlockedAndTerminated,
        ),
    ] {
        let events = CapturedEvents::default();
        let mut config = single_secret_config(|builder| builder);
        config.violation_action = action.clone();
        let mut filter = NetworkEventFilter::default();
        filter.outcomes = Some(vec![outcome]);
        let shared = Arc::new(SharedState::new(16));
        let termination_requested = Arc::new(AtomicBool::new(false));
        let requested = Arc::clone(&termination_requested);
        let queued_records = Arc::clone(&events.0);
        shared.set_termination_hook(Arc::new(move || {
            let records = queued_records.lock().unwrap();
            assert_eq!(records.len(), 1);
            assert_eq!(
                records[0].outcome,
                NetworkEventOutcome::BlockedAndTerminated
            );
            assert!(!requested.swap(true, Ordering::Relaxed));
        }));
        let mut handler = events
            .handler(&config, "api.example.com", false, filter)
            .with_termination(shared);

        let result = handler.substitute(
            b"GET / HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer $KEY\r\n\r\n",
        );

        assert_eq!(result.unwrap_err(), action);
        assert_eq!(
            termination_requested.load(Ordering::Relaxed),
            action == SecretViolationAction::BlockAndTerminate
        );
        let records = events.records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].outcome, outcome);
        let secret = records[0].secret.as_ref().unwrap();
        assert_eq!(secret.secret_env_var, "API_KEY");
        assert_eq!(secret.location, "header");
    }
}

#[test]
fn successful_header_substitution_publishes_record() {
    let events = CapturedEvents::default();
    let config = single_secret_config(|builder| builder);
    let mut handler = events.handler(&config, "api.example.com", true, substitution_filter());

    handler
        .substitute(
            b"GET / HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer $KEY\r\n\r\n",
        )
        .unwrap();

    let records = events.records();
    assert_eq!(records.len(), 1, "one record for one substitution");
    let event = &records[0];
    assert_eq!(event.run_id, Some(1));
    assert_eq!(event.outcome, NetworkEventOutcome::Substituted);
    assert_eq!(event.secret.as_ref().unwrap().secret_env_var, "API_KEY");
    assert_eq!(event.secret.as_ref().unwrap().location, "header");
    assert_eq!(
        event.secret.as_ref().unwrap().field.as_deref().unwrap(),
        "authorization"
    );
    assert_eq!(event.destination, "api.example.com");
    assert_eq!(
        event.secret.as_ref().unwrap().method.as_deref().unwrap(),
        "GET"
    );
    assert_eq!(event.secret.as_ref().unwrap().path.as_deref().unwrap(), "/");
    assert!(
        !serde_json::to_string(event)
            .unwrap()
            .contains("real-secret"),
        "record must never contain the secret value"
    );
}

#[test]
fn default_recording_excludes_successful_substitution() {
    let events = CapturedEvents::default();
    let config = single_secret_config(|builder| builder);
    let mut handler = events.handler(
        &config,
        "api.example.com",
        true,
        NetworkEventFilter::default(),
    );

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

    assert!(events.records().is_empty());
}

#[test]
fn query_placeholder_in_parameter_name_uses_sentinel() {
    let events = CapturedEvents::default();
    let config = single_secret_config(|builder| builder.substitute_in_query(true));
    let mut handler = events.handler(&config, "api.example.com", true, substitution_filter());

    handler
        .substitute(b"GET /?$KEY=1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
        .unwrap();

    let records = events.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].secret.as_ref().unwrap().location, "query");
    assert_eq!(
        records[0]
            .secret
            .as_ref()
            .unwrap()
            .field
            .as_deref()
            .unwrap(),
        "query"
    );
}

#[test]
fn shared_placeholder_records_only_the_effective_secret() {
    let events = CapturedEvents::default();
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
    let mut handler = events.handler(&config, "api.example.com", true, substitution_filter());

    handler
        .substitute(
            b"GET / HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer $KEY\r\n\r\n",
        )
        .unwrap();

    let records = events.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].secret.as_ref().unwrap().secret_env_var, "FIRST");
}

#[test]
fn header_substitution_outside_allowlist_records_nothing() {
    let events = CapturedEvents::default();
    let config = single_secret_config(|builder| builder.substitute_in_header_fields(["x-api-key"]));
    let mut handler = events.handler(&config, "api.example.com", true, substitution_filter());

    handler
        .substitute(
            b"GET / HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer $KEY\r\n\r\n",
        )
        .unwrap();

    assert!(events.records().is_empty());
}

#[test]
fn query_substitution_reports_parameter_name() {
    let events = CapturedEvents::default();
    let config = single_secret_config(|builder| builder.substitute_in_query(true));
    let mut handler = events.handler(&config, "api.example.com", true, substitution_filter());

    let result = handler
        .substitute(b"GET /path?api_key=$KEY&x=1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
        .unwrap();
    assert!(
        std::str::from_utf8(result.as_ref())
            .unwrap()
            .contains("api_key=real-secret")
    );

    let records = events.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].secret.as_ref().unwrap().location, "query");
    assert_eq!(
        records[0]
            .secret
            .as_ref()
            .unwrap()
            .field
            .as_deref()
            .unwrap(),
        "api_key"
    );
    assert_eq!(
        records[0]
            .secret
            .as_ref()
            .unwrap()
            .method
            .as_deref()
            .unwrap(),
        "GET"
    );
    assert_eq!(
        records[0].secret.as_ref().unwrap().path.as_deref().unwrap(),
        "/path"
    );
}

#[test]
fn query_substitution_multiple_parameters_uses_sentinel() {
    let events = CapturedEvents::default();
    let config = single_secret_config(|builder| builder.substitute_in_query(true));
    let mut handler = events.handler(&config, "api.example.com", true, substitution_filter());

    handler
        .substitute(b"GET /?a=$KEY&b=$KEY HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
        .unwrap();

    let records = events.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].secret.as_ref().unwrap().location, "query");
    assert_eq!(
        records[0]
            .secret
            .as_ref()
            .unwrap()
            .field
            .as_deref()
            .unwrap(),
        "query"
    );
}

#[test]
fn fixed_length_body_substitution_reports_body() {
    let events = CapturedEvents::default();
    let config = single_secret_config(|builder| builder.substitute_in_body(true));
    let mut handler = events.handler(&config, "api.example.com", true, substitution_filter());

    handler
        .substitute(b"POST / HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 4\r\n\r\n$KEY")
        .unwrap();

    let records = events.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].secret.as_ref().unwrap().location, "body");
    assert_eq!(
        records[0]
            .secret
            .as_ref()
            .unwrap()
            .field
            .as_deref()
            .unwrap(),
        "body"
    );
    assert!(
        !serde_json::to_string(&records[0])
            .unwrap()
            .contains("real-secret"),
        "body record must never contain the resolved value"
    );
}

#[test]
fn chunked_body_substitution_reports_body() {
    let events = CapturedEvents::default();
    let config = single_secret_config(|builder| builder.substitute_in_body(true));
    let mut handler = events.handler(&config, "api.example.com", true, substitution_filter());

    handler
        .substitute(
            b"POST / HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n$KEY\r\n0\r\n\r\n",
        )
        .unwrap();

    let records = events.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].secret.as_ref().unwrap().location, "body");
    assert_eq!(
        records[0]
            .secret
            .as_ref()
            .unwrap()
            .field
            .as_deref()
            .unwrap(),
        "body"
    );
}

#[test]
fn aborted_call_emits_no_success_record() {
    let events = CapturedEvents::default();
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
    let mut handler = events.handler(&config, "api.example.com", true, substitution_filter());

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
        events.records().is_empty(),
        "an aborted call must not emit success records"
    );
}

#[test]
fn basic_auth_substitution_reports_authorization() {
    let events = CapturedEvents::default();
    let config = single_secret_config(|builder| builder);
    let mut handler = events.handler(&config, "api.example.com", true, substitution_filter());

    // "user:$KEY" base64-encoded.
    handler
        .substitute(
            b"GET / HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Basic dXNlcjokS0VZ\r\n\r\n",
        )
        .unwrap();

    let records = events.records();
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0].secret.as_ref().unwrap().location,
        "authorization_basic"
    );
    assert_eq!(
        records[0]
            .secret
            .as_ref()
            .unwrap()
            .field
            .as_deref()
            .unwrap(),
        "authorization"
    );
}

#[test]
fn plain_http_substitutions_report_each_request_authority() {
    let events = CapturedEvents::default();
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
    let mut handler = events
        .handler(&config, "first.example", false, substitution_filter())
        .with_guest_dst("192.0.2.1:80".parse().unwrap());

    for host in ["first.example", "second.example"] {
        let request =
            format!("GET / HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer $KEY\r\n\r\n");
        handler.substitute(request.as_bytes()).unwrap();
    }

    let records = events.records();
    let destinations: Vec<_> = records
        .iter()
        .map(|record| record.destination.as_str())
        .collect();
    assert_eq!(destinations, ["first.example", "second.example"]);
}

#[test]
fn successful_substitution_publishes_through_proxy() {
    let events = CapturedEvents::default();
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
            let shared = Arc::new(
                SharedState::builder(4)
                    .policy_events(events.publisher(substitution_filter()))
                    .build(),
            );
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

            let records = events.records();
            assert_eq!(records.len(), 1);
            assert_eq!(
                records[0].secret.as_ref().unwrap().secret_env_var,
                "API_KEY"
            );
            assert_eq!(records[0].secret.as_ref().unwrap().location, "header");
            assert_eq!(
                records[0]
                    .secret
                    .as_ref()
                    .unwrap()
                    .field
                    .as_deref()
                    .unwrap(),
                "authorization"
            );
        });
}

#[test]
fn query_field_name_never_contains_a_resolved_value() {
    let events = CapturedEvents::default();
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
    let mut handler = events.handler(&config, "api.example.com", true, substitution_filter());

    // Replacing `$A` rewrites the query parameter name the next secret reads.
    // The SECOND record's field must come from the original request, so it can
    // never carry the value substituted for FIRST.
    handler
        .substitute(b"GET /?$A=$B HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
        .unwrap();

    let records = events.records();
    assert!(
        !records.is_empty(),
        "the substitutions must still be reported"
    );
    for record in &records {
        let field = record.secret.as_ref().unwrap().field.as_deref().unwrap();
        assert!(
            !field.contains("first-value") && !field.contains("second-value"),
            "field must not contain a resolved secret value: {field}"
        );
    }
}

#[test]
fn http1_noop_query_records_nothing() {
    let events = CapturedEvents::default();
    let config = noop_secret_config(|builder| builder.substitute_in_query(true));
    let mut handler = events.handler(&config, "api.example.com", true, substitution_filter());

    let result = handler
        .substitute(b"GET /?a=$KEY HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
        .unwrap();

    assert!(
        std::str::from_utf8(result.as_ref())
            .unwrap()
            .contains("a=$KEY"),
        "the query substitution must have run for this test to mean anything"
    );
    assert!(events.records().is_empty());
}

#[test]
fn http1_noop_header_records_nothing() {
    let events = CapturedEvents::default();
    let config = noop_secret_config(|builder| builder.substitute_in_headers(true));
    let mut handler = events.handler(&config, "api.example.com", true, substitution_filter());

    let result = handler
        .substitute(b"GET / HTTP/1.1\r\nHost: api.example.com\r\nX-Key: $KEY\r\n\r\n")
        .unwrap();

    assert!(
        std::str::from_utf8(result.as_ref())
            .unwrap()
            .contains("X-Key: $KEY"),
        "the header substitution must have run for this test to mean anything"
    );
    assert!(events.records().is_empty());
}

#[test]
fn http1_noop_basic_auth_records_nothing() {
    let events = CapturedEvents::default();
    let config = noop_secret_config(|builder| builder);
    let mut handler = events.handler(&config, "api.example.com", true, substitution_filter());

    // "user:$KEY" base64-encoded; replacement is identical.
    handler
        .substitute(
            b"GET / HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Basic dXNlcjokS0VZ\r\n\r\n",
        )
        .unwrap();

    assert!(events.records().is_empty());
}

#[test]
fn http1_noop_fixed_body_records_nothing() {
    let events = CapturedEvents::default();
    let config = noop_secret_config(|builder| builder.substitute_in_body(true));
    let mut handler = events.handler(&config, "api.example.com", true, substitution_filter());

    handler
        .substitute(b"POST / HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 4\r\n\r\n$KEY")
        .unwrap();

    assert!(events.records().is_empty());
}

#[test]
fn http1_noop_chunked_body_records_nothing() {
    let events = CapturedEvents::default();
    let config = noop_secret_config(|builder| builder.substitute_in_body(true));
    let mut handler = events.handler(&config, "api.example.com", true, substitution_filter());

    handler
        .substitute(
            b"POST / HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n$KEY\r\n0\r\n\r\n",
        )
        .unwrap();

    assert!(events.records().is_empty());
}

#[test]
fn chunked_body_repeated_placeholder_records_once() {
    let events = CapturedEvents::default();
    let config = single_secret_config(|builder| builder.substitute_in_body(true));
    let mut handler = events.handler(&config, "api.example.com", true, substitution_filter());

    // 0xc bytes: "$KEY$KEY$KEY" carries three occurrences in one chunk.
    handler
        .substitute(
            b"POST / HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\n\r\nc\r\n$KEY$KEY$KEY\r\n0\r\n\r\n",
        )
        .unwrap();

    let records = events.records();
    let body_records: Vec<_> = records
        .iter()
        .filter(|record| record.secret.as_ref().unwrap().location == "body")
        .collect();
    assert_eq!(
        body_records.len(),
        1,
        "repeated placeholder occurrences in one body record once"
    );
}

#[test]
fn pipelined_chunked_bodies_record_once_per_request() {
    let events = CapturedEvents::default();
    let config = single_secret_config(|builder| builder.substitute_in_body(true));
    let mut handler = events.handler(&config, "api.example.com", true, substitution_filter());

    // Each pipelined request gets its own record even when the paths match.
    handler
        .substitute(
            b"POST /a HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n$KEY\r\n0\r\n\r\n\
              POST /a HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n$KEY\r\n0\r\n\r\n\
              POST /b HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n$KEY\r\n0\r\n\r\n",
        )
        .unwrap();

    let records = events.records();
    let paths: Vec<&str> = records
        .iter()
        .filter(|record| record.secret.as_ref().unwrap().location == "body")
        .map(|record| record.secret.as_ref().unwrap().path.as_deref().unwrap())
        .collect();
    assert_eq!(paths, ["/a", "/a", "/b"]);
}
