//! TTL-zero refresh behaviour of a binding and of a kept-alive connection.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use super::super::*;
use super::fixture::*;
use crate::engine::tcp::connection::ProxyConnectState;
use crate::engine::tcp::proxy::TcpProxy;
use crate::engine::tcp::upstream::UpstreamTcpTarget;
use crate::policy::{EgressEvaluation, HostnameSource};
use crate::secrets::config::{
    HostPattern, SecretEntry, SecretSubstitution, SecretViolationAction, SecretsConfig,
};

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[tokio::test]
async fn http_authority_ttl_zero_first_request_refreshes_same_answer() {
    let fixture = TtlZeroFixture::new().await;
    let mut handler = fixture.handler(&SecretsConfig::default());
    fixture.expire().await;

    assert_eq!(handler.substitute(REQUEST).await.unwrap().as_ref(), REQUEST);
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn http_authority_ttl_zero_keep_alive_second_request_refreshes() {
    let fixture = TtlZeroFixture::new().await;
    let mut handler = fixture.handler(&SecretsConfig::default());
    assert_eq!(handler.substitute(REQUEST).await.unwrap().as_ref(), REQUEST);
    fixture.expire().await;

    assert_eq!(handler.substitute(REQUEST).await.unwrap().as_ref(), REQUEST);
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn http_authority_ttl_zero_tcp_relay_keeps_connection_after_expiry() {
    let fixture = TtlZeroFixture::new().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        // Both requests must reach the same accepted TCP stream.
        let (mut stream, _) = listener.accept().await.unwrap();
        for _ in 0..2 {
            let mut request = vec![0; REQUEST.len()];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(request, REQUEST);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        }
    });
    let (from_guest, guest_rx) = mpsc::channel(8);
    let (guest_tx, mut to_guest) = mpsc::channel(8);
    from_guest.send(Bytes::from_static(REQUEST)).await.unwrap();
    let relay = tokio::spawn(
        TcpProxy::new(
            None,
            SocketAddr::new(PUBLIC.into(), 80),
            UpstreamTcpTarget::direct(target),
            guest_rx,
            guest_tx,
            fixture.forwarder.shared.clone(),
            fixture.forwarder.network_policy.clone(),
            Arc::new(SecretsConfig::default()),
            None,
            true,
            Arc::new(ProxyConnectState::new()),
            None,
            watch::channel(Some(fixture.forwarder.clone())).1,
        )
        .run(),
    );
    let exercise = async {
        for index in 0..2 {
            let expected = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
            let mut response = Vec::new();
            while response.len() < expected.len() {
                response.extend_from_slice(&to_guest.recv().await.unwrap());
            }
            assert_eq!(response, expected);
            if index == 0 {
                fixture.expire().await;
                from_guest.send(Bytes::from_static(REQUEST)).await.unwrap();
            }
        }
        drop(from_guest);
        server.await.unwrap();
        relay.await.unwrap();
    };
    tokio::time::timeout(Duration::from_secs(5), exercise)
        .await
        .unwrap();
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn http_authority_ttl_zero_private_fresh_answer_denies() {
    let fixture = TtlZeroFixture::new().await;
    let mut handler = fixture.handler(&SecretsConfig::default());
    fixture
        .answer
        .store(u32::from(Ipv4Addr::new(10, 0, 0, 9)), Ordering::SeqCst);
    fixture.expire().await;

    assert_eq!(
        handler.substitute(REQUEST).await.unwrap_err(),
        SecretViolationAction::Block
    );
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 2);
    assert!(
        !fixture
            .forwarder
            .shared
            .any_resolved_hostname("10.0.0.9".parse().unwrap(), |_| true)
    );
}

#[tokio::test]
async fn http_authority_ttl_zero_refresh_keeps_secret_host_bound() {
    let fixture = TtlZeroFixture::new().await;
    let secrets = SecretsConfig {
        passthrough_hosts: None,
        violation_action: SecretViolationAction::Block,
        secrets: vec![SecretEntry {
            env_var: "TEST_KEY".into(),
            value: Zeroizing::new("synthetic-authority-secret".into()),
            source: None,
            placeholder: "$KEY".into(),
            allowed_hosts: vec![HostPattern::Exact("example.com".into())],
            substitution: SecretSubstitution::default(),
            passthrough_hosts: Vec::new(),
            violation_action: None,
            require_tls_identity: false,
        }],
    };
    let mut handler = fixture.handler(&secrets);
    fixture.expire().await;

    let output = handler
        .substitute(b"GET / HTTP/1.1\r\nHost: example.com\r\nAuth: $KEY\r\n\r\n")
        .await
        .unwrap();
    assert!(
        output
            .windows(b"synthetic-authority-secret".len())
            .any(|bytes| bytes == b"synthetic-authority-secret")
    );
    fixture.forwarder.shared.cache_resolved_hostname(
        "other.example",
        ResolvedHostnameFamily::Ipv4,
        [PUBLIC.into()],
        Duration::from_secs(60),
    );
    assert_eq!(
        fixture
            .forwarder
            .network_policy
            .evaluate_egress_with_source(
                SocketAddr::new(PUBLIC.into(), 80),
                Protocol::Tcp,
                &fixture.forwarder.shared,
                HostnameSource::Sni("other.example")
            ),
        EgressEvaluation::Allow
    );
    assert_eq!(
        handler
            .substitute(b"GET / HTTP/1.1\r\nHost: other.example\r\nAuth: $KEY\r\n\r\n")
            .await
            .unwrap_err(),
        SecretViolationAction::Block
    );
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn http_authority_ttl_zero_http2_refreshes_authority() {
    let fixture = TtlZeroFixture::new().await;
    let mut handler = fixture.handler(&SecretsConfig::default());
    let request = h2_request(&[
        (b":method", b"GET"),
        (b":scheme", b"http"),
        (b":authority", b"example.com"),
        (b":path", b"/"),
    ]);
    fixture.expire().await;

    assert!(!handler.substitute(&request).await.unwrap().is_empty());
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 2);
}
