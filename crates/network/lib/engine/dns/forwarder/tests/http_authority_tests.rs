//! Synthetic TTL-zero DNS replies exercise the real forwarder and HTTP parser.

use std::sync::atomic::AtomicU32;

use httlib_hpack::Encoder;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use super::*;
use crate::engine::tcp::connection::ProxyConnectState;
use crate::engine::tcp::proxy::TcpProxy;
use crate::engine::tcp::upstream::UpstreamTcpTarget;
use crate::policy::{EgressEvaluation, HostnameSource};
use crate::secrets::config::{
    HostPattern, SecretEntry, SecretSubstitution, SecretViolationAction, SecretsConfig,
};
use crate::secrets::handler::SecretsHandler;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

// A public address in synthetic replies; no connection is made to it.
const PUBLIC: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

struct TtlZeroFixture {
    forwarder: Arc<DnsForwarder>,
    answer: Arc<AtomicU32>,
    hits: Arc<AtomicUsize>,
    server: JoinHandle<()>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl TtlZeroFixture {
    async fn new() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = socket.local_addr().unwrap();
        let answer = Arc::new(AtomicU32::new(u32::from(PUBLIC)));
        let hits = Arc::new(AtomicUsize::new(0));
        let server_answer = answer.clone();
        let server_hits = hits.clone();
        let server = tokio::spawn(async move {
            let mut buffer = [0; 4096];
            loop {
                let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
                let query = Message::from_bytes(&buffer[..len]).unwrap();
                let mut response = make_response(&query);
                response.add_answer(Record::from_rdata(
                    query.queries[0].name().clone(),
                    0,
                    RData::A(A::from(Ipv4Addr::from(
                        server_answer.load(Ordering::SeqCst),
                    ))),
                ));
                server_hits.fetch_add(1, Ordering::SeqCst);
                socket
                    .send_to(&response.to_bytes().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        let mut forwarder = forwarder_over(&[upstream]).await;
        let inner = Arc::get_mut(&mut forwarder).unwrap();
        inner.network_policy = Arc::new(
            NetworkPolicy::none()
                .allow_domain("example.com")
                .unwrap()
                .allow_domain("other.example")
                .unwrap(),
        );
        inner.config = Arc::new(NormalizedDnsConfig {
            rebind_protection: true,
            nameservers: Vec::new(),
            query_timeout: Duration::from_secs(1),
        });
        assert_eq!(resolve_via_gateway(&forwarder).await, Some(PUBLIC));
        Self {
            forwarder,
            answer,
            hits,
            server,
        }
    }

    fn handler(&self, secrets: &SecretsConfig) -> SecretsHandler {
        SecretsHandler::new_plain_http_policy(
            secrets,
            "example.com",
            SocketAddr::new(PUBLIC.into(), 80),
            self.forwarder.network_policy.clone(),
            self.forwarder.shared.clone(),
        )
        .with_dns_forwarder(watch::channel(Some(self.forwarder.clone())).1)
    }

    async fn expire(&self) {
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(
            !self
                .forwarder
                .shared
                .any_resolved_hostname(PUBLIC.into(), |name| name == "example.com")
        );
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for TtlZeroFixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// One HTTP/2 preface plus a HEADERS frame (END_STREAM | END_HEADERS) on stream 1.
fn h2_request(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut encoder = Encoder::default();
    let mut headers = Vec::new();
    for (name, value) in fields {
        encoder
            .encode(
                (name.to_vec(), value.to_vec(), Encoder::NEVER_INDEXED),
                &mut headers,
            )
            .unwrap();
    }
    let len = headers.len();
    let mut request = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    request.extend_from_slice(&[
        (len >> 16) as u8,
        (len >> 8) as u8,
        len as u8,
        1,
        5,
        0,
        0,
        0,
        1,
    ]);
    request.extend_from_slice(&headers);
    request
}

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
