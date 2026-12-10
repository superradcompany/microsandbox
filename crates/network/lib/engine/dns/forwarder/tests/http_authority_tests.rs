//! Synthetic TTL-zero DNS replies exercise the real forwarder and HTTP parser.

use std::sync::atomic::{AtomicU32, AtomicU64};

use httlib_hpack::Encoder;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, oneshot};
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
const WS_REQUEST: &[u8] = b"GET /chat HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
const WS_ACCEPT: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

struct TtlZeroFixture {
    forwarder: Arc<DnsForwarder>,
    answer: Arc<AtomicU32>,
    hits: Arc<AtomicUsize>,
    // Answers the server has started sending.
    answers: Arc<AtomicUsize>,
    // Milliseconds the DNS server waits before answering.
    delay: Arc<AtomicU64>,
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
        let answers = Arc::new(AtomicUsize::new(0));
        let server_answers = answers.clone();
        let delay = Arc::new(AtomicU64::new(0));
        let server_delay = delay.clone();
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
                tokio::time::sleep(Duration::from_millis(server_delay.load(Ordering::SeqCst)))
                    .await;
                server_answers.fetch_add(1, Ordering::SeqCst);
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
            answers,
            delay,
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
            watch::channel(Some(self.forwarder.clone())).1,
        )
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

fn proxy(
    fixture: &TtlZeroFixture,
    target: SocketAddr,
    from_guest: mpsc::Receiver<Bytes>,
    to_guest: mpsc::Sender<Bytes>,
) -> JoinHandle<()> {
    tokio::spawn(
        TcpProxy::new(
            None,
            SocketAddr::new(PUBLIC.into(), 80),
            UpstreamTcpTarget::direct(target),
            from_guest,
            to_guest,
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
    )
}

/// Open a new connection and send `chunks` as the first flight, closing the
/// guest side afterwards if `close`. Returns what an upstream listener received
/// (`None` if never dialed) and what the guest received. Expire the binding
/// first with [`TtlZeroFixture::expire`].
async fn connect(
    fixture: &TtlZeroFixture,
    chunks: &[&[u8]],
    close: bool,
) -> (Option<Vec<u8>>, Vec<u8>) {
    fixture
        .forwarder
        .shared
        .set_http_config(microsandbox_types::HttpConfig {
            deny_response: true,
            ..Default::default()
        });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let total = chunks.iter().map(|chunk| chunk.len()).sum();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut received = Vec::new();
        let mut buffer = [0; 4096];
        while received.len() < total {
            match stream.read(&mut buffer).await.unwrap() {
                0 => return received,
                n => received.extend_from_slice(&buffer[..n]),
            }
        }
        stream.write_all(RESPONSE).await.unwrap();
        received
    });
    let (from_guest, guest_rx) = mpsc::channel(chunks.len());
    let (guest_tx, mut to_guest) = mpsc::channel(8);
    let relay = proxy(fixture, target, guest_rx, guest_tx);
    for chunk in chunks {
        from_guest
            .send(Bytes::copy_from_slice(chunk))
            .await
            .unwrap();
    }
    if close {
        drop(from_guest);
    }
    let mut response = Vec::new();
    // Longer than the proxy's 5 s first-flight budget, which the paused-clock
    // test runs out.
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(bytes) = to_guest.recv().await {
            response.extend_from_slice(&bytes);
        }
    })
    .await
    .unwrap();
    relay.await.unwrap();
    let upstream = tokio::time::timeout(Duration::from_millis(200), server)
        .await
        .ok()
        .map(|received| received.unwrap());
    (upstream, response)
}

async fn assert_denied_after_expiry(chunks: &[&[u8]], close: bool) -> TtlZeroFixture {
    let fixture = TtlZeroFixture::new().await;
    fixture.expire().await;

    let (upstream, response) = connect(&fixture, chunks, close).await;

    assert_eq!(upstream, None);
    assert!(response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
    fixture
}

/// A `body_len` reply to request 1 followed by the 101 for a pipelined upgrade
/// request that waits on DNS. Every byte must reach the guest and the upgrade
/// must be recognised afterwards. `before_dns`: the whole reply is relayed
/// before DNS answers; larger replies are paused at the observation limit.
async fn large_reply_then_upgrade_during_pending_dns(body_len: usize, before_dns: bool) {
    let fixture = TtlZeroFixture::new().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let (request_seen, seen) = oneshot::channel();
    let (send_reply, reply_gate) = oneshot::channel();
    let mut big = format!("HTTP/1.1 200 OK\r\nContent-Length: {body_len}\r\n\r\n").into_bytes();
    big.extend(std::iter::repeat_n(b'x', body_len));
    big.extend_from_slice(WS_ACCEPT);
    let reply_len = big.len();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0; REQUEST.len()];
        stream.read_exact(&mut request).await.unwrap();
        request_seen.send(()).unwrap();
        reply_gate.await.unwrap();
        // The upgrade request is held back by DNS, so this reply precedes it.
        stream.write_all(&big).await.unwrap();
        let mut upgrade = vec![0; WS_REQUEST.len()];
        stream.read_exact(&mut upgrade).await.unwrap();
        let mut frame = vec![0; 8];
        stream.read_exact(&mut frame).await.unwrap();
        frame
    });
    let (from_guest, guest_rx) = mpsc::channel(8);
    let (guest_tx, mut to_guest) = mpsc::channel(8);
    from_guest.send(Bytes::from_static(REQUEST)).await.unwrap();
    let relay = proxy(&fixture, target, guest_rx, guest_tx);
    seen.await.unwrap();

    fixture.expire().await;
    // Well under the upstream client's 300 ms timeout, which fails the check.
    fixture.delay.store(100, Ordering::SeqCst);
    from_guest
        .send(Bytes::from_static(WS_REQUEST))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while fixture.hits.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    send_reply.send(()).unwrap();
    let mut received = 0;
    // Bytes that reached the guest before the DNS answer was sent.
    let mut before_answer = None;
    tokio::time::timeout(Duration::from_secs(5), async {
        while received < reply_len {
            let len = to_guest.recv().await.unwrap().len();
            if before_answer.is_none() && fixture.answers.load(Ordering::SeqCst) > 1 {
                before_answer = Some(received);
            }
            received += len;
        }
    })
    .await
    .unwrap();
    if before_dns {
        // The setup query is the only answer sent: the 101 was relayed while the
        // upgrade request was still waiting on DNS.
        assert_eq!(fixture.answers.load(Ordering::SeqCst), 1);
    } else {
        // While DNS is held the proxy reads at most `PENDING_OBSERVE_LIMIT`
        // (1 MiB) plus one 16 KiB read buffer from the server.
        assert!(before_answer.unwrap_or(received) <= 1024 * 1024 + 16 * 1024);
    }

    // Once the upgrade was recognised the flow is opaque, so non-HTTP bytes pass.
    from_guest
        .send(Bytes::from_static(b"\x82\x86binary"))
        .await
        .unwrap();
    let frame = tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(frame, b"\x82\x86binary");
    relay.abort();
}

/// A reply of two server reads reaches a guest that is not reading (its channel
/// holds one chunk) while its next request waits on DNS, and the relay then
/// ends: `deny` makes the DNS answer private so the request is blocked, else the
/// upstream resets the connection so forwarding the request fails. The guest
/// starts reading only after that, and must still get the whole reply.
async fn reply_survives_relay_end_during_pending_dns(deny: bool) {
    // Small enough that each write is one segment and so one proxy read.
    const FIRST: usize = 1000;
    const SECOND: usize = 1000;
    let fixture = TtlZeroFixture::new().await;
    if deny {
        fixture
            .answer
            .store(u32::from(Ipv4Addr::new(10, 0, 0, 9)), Ordering::SeqCst);
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let (request_seen, seen) = oneshot::channel();
    let (send_reply, reply_gate) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0; REQUEST.len()];
        stream.read_exact(&mut request).await.unwrap();
        request_seen.send(()).unwrap();
        reply_gate.await.unwrap();
        let mut first = b"HTTP/1.1 200 OK\r\nContent-Length: 1950\r\n\r\n".to_vec();
        first.resize(FIRST, b'x');
        stream.write_all(&first).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        stream.write_all(&[b'y'; SECOND]).await.unwrap();
        if deny {
            // Keep the connection open; the proxy ends it.
            let _ = stream.read_u8().await;
        } else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            // Closing then sends a reset, so the proxy's next write fails.
            #[allow(deprecated)]
            stream.set_linger(Some(Duration::ZERO)).unwrap();
        }
    });
    let (from_guest, guest_rx) = mpsc::channel(8);
    let (guest_tx, mut to_guest) = mpsc::channel(1);
    from_guest.send(Bytes::from_static(REQUEST)).await.unwrap();
    let relay = proxy(&fixture, target, guest_rx, guest_tx);
    seen.await.unwrap();

    fixture.expire().await;
    fixture.delay.store(200, Ordering::SeqCst);
    from_guest.send(Bytes::from_static(REQUEST)).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while fixture.hits.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    send_reply.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while fixture.answers.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    // Let the relay act on the answer before the guest reads anything.
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut received = 0;
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(chunk) = to_guest.recv().await {
            received += chunk.len();
        }
    })
    .await
    .unwrap();
    assert_eq!(received, FIRST + SECOND);
    relay.await.unwrap();
    server.abort();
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

#[tokio::test]
async fn http_authority_new_connection_after_expiry_revalidates_fragmented_host() {
    let fixture = TtlZeroFixture::new().await;

    fixture.expire().await;
    let (upstream, response) = connect(
        &fixture,
        &[b"GE", b"T / HTTP/1.1\r\nHo", b"st: example.com\r\n\r\n"],
        false,
    )
    .await;

    assert_eq!(upstream.as_deref(), Some(REQUEST));
    assert_eq!(response, RESPONSE);
}

#[tokio::test]
async fn http_authority_new_connection_after_expiry_buffers_headers_past_peek_size() {
    let fixture = TtlZeroFixture::new().await;
    let mut request = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: ".to_vec();
    request.extend(std::iter::repeat_n(b'a', 20_000));
    request.extend_from_slice(b"\r\n\r\n");
    let chunks: Vec<&[u8]> = request.chunks(4096).collect();

    fixture.expire().await;
    let (upstream, response) = connect(&fixture, &chunks, false).await;

    assert_eq!(upstream, Some(request));
    assert_eq!(response, RESPONSE);
}

#[tokio::test]
async fn http_authority_new_connection_after_expiry_denies_disallowed_host_without_dns() {
    let fixture = TtlZeroFixture::new().await;
    fixture.expire().await;

    let (upstream, response) = connect(
        &fixture,
        &[b"GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n"],
        false,
    )
    .await;

    assert_eq!(upstream, None);
    assert!(response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn http_authority_new_connection_after_expiry_denies_duplicate_host() {
    let fixture = TtlZeroFixture::new().await;
    fixture.expire().await;

    let (upstream, response) = connect(
        &fixture,
        &[b"GET / HTTP/1.1\r\nHost: example.com\r\nHost: example.com\r\n\r\n"],
        false,
    )
    .await;

    assert_eq!(upstream, None);
    assert!(response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn http_authority_pending_dns_does_not_stall_earlier_reply() {
    let fixture = TtlZeroFixture::new().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let (request_seen, seen) = oneshot::channel();
    let (send_reply, reply_gate) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0; REQUEST.len()];
        stream.read_exact(&mut request).await.unwrap();
        request_seen.send(()).unwrap();
        reply_gate.await.unwrap();
        stream.write_all(RESPONSE).await.unwrap();
        stream.read_exact(&mut request).await.unwrap();
    });
    let (from_guest, guest_rx) = mpsc::channel(8);
    let (guest_tx, mut to_guest) = mpsc::channel(8);
    from_guest.send(Bytes::from_static(REQUEST)).await.unwrap();
    let relay = proxy(&fixture, target, guest_rx, guest_tx);
    seen.await.unwrap();

    // Request 2 arrives with an expired binding while its DNS answer is slow;
    // only then does the server answer request 1.
    fixture.expire().await;
    fixture.delay.store(200, Ordering::SeqCst);
    from_guest.send(Bytes::from_static(REQUEST)).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while fixture.hits.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    send_reply.send(()).unwrap();

    let reply = tokio::time::timeout(Duration::from_secs(2), to_guest.recv())
        .await
        .unwrap();
    assert_eq!(reply.unwrap().as_ref(), RESPONSE);
    // The setup query is the only answer sent: the reply did not wait for DNS.
    assert_eq!(fixture.answers.load(Ordering::SeqCst), 1);

    drop(from_guest);
    server.abort();
    relay.abort();
}

#[tokio::test]
async fn http_authority_pending_dns_observes_large_reply_and_later_upgrade() {
    large_reply_then_upgrade_during_pending_dns(100_000, true).await;
}

#[tokio::test]
async fn http_authority_pending_dns_observes_reply_beyond_the_observation_limit() {
    large_reply_then_upgrade_during_pending_dns(3 * 1024 * 1024, false).await;
}

#[tokio::test]
async fn http_authority_new_connection_after_expiry_denies_ip_missing_from_fresh_answer() {
    let fixture = TtlZeroFixture::new().await;
    fixture
        .answer
        .store(u32::from(Ipv4Addr::new(93, 184, 216, 35)), Ordering::SeqCst);
    fixture.expire().await;

    let (upstream, response) = connect(&fixture, &[REQUEST], false).await;

    assert_eq!(upstream, None);
    assert!(response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn http_authority_new_connection_after_expiry_denies_missing_host() {
    let fixture = assert_denied_after_expiry(&[b"GET / HTTP/1.1\r\n\r\n"], false).await;

    assert_eq!(fixture.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn http_authority_new_connection_after_expiry_denies_incomplete_headers() {
    let fixture =
        assert_denied_after_expiry(&[b"GET / HTTP/1.1\r\nHost: example.com\r\n"], true).await;

    assert_eq!(fixture.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn http_authority_new_connection_after_expiry_denies_headers_past_limit() {
    let mut request = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: ".to_vec();
    request.extend(std::iter::repeat_n(b'a', 70_000));
    request.extend_from_slice(b"\r\n\r\n");

    // One chunk with the terminator past the limit, and a stream that never
    // reaches it.
    let fixture = assert_denied_after_expiry(&[&request], false).await;
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 1);
    let chunks: Vec<&[u8]> = request[..request.len() - 4].chunks(4096).collect();
    let fixture = assert_denied_after_expiry(&chunks, false).await;
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn http_authority_new_connection_after_expiry_denies_when_peek_budget_runs_out() {
    let fixture = TtlZeroFixture::new().await;
    fixture.expire().await;
    // Only the proxy's own timers need to move; the binding already expired.
    tokio::time::pause();

    let (upstream, response) = connect(
        &fixture,
        &[b"GET / HTTP/1.1\r\nHost: example.com\r\n"],
        false,
    )
    .await;

    assert_eq!(upstream, None);
    assert!(response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
    assert_eq!(fixture.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn http_authority_absolute_form_target_passes_admission_but_is_blocked_after_connect() {
    let fixture = TtlZeroFixture::new().await;
    fixture.expire().await;

    let (upstream, response) = connect(
        &fixture,
        &[b"GET http://evil.test/ HTTP/1.1\r\nHost: example.com\r\n\r\n"],
        false,
    )
    .await;

    // Admission looks at `Host` only, so the upstream is dialed; the handler's
    // authority check then rejects the mismatched target before any byte is sent.
    assert_eq!(upstream, Some(Vec::new()));
    assert!(response.is_empty());
}

#[tokio::test]
async fn http_authority_pending_dns_completes_while_guest_leaves_reply_unread() {
    let fixture = TtlZeroFixture::new().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let (request_seen, seen) = oneshot::channel();
    let (send_reply, reply_gate) = oneshot::channel();
    let (upload_seen, uploaded) = oneshot::channel();
    let mut big = b"HTTP/1.1 200 OK\r\nContent-Length: 400000\r\n\r\n".to_vec();
    big.extend(std::iter::repeat_n(b'x', 400_000));
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0; REQUEST.len()];
        stream.read_exact(&mut request).await.unwrap();
        request_seen.send(()).unwrap();
        reply_gate.await.unwrap();
        // Written from its own task so the reply never waits for the upload.
        let (mut reader, mut writer) = stream.into_split();
        let writing = tokio::spawn(async move { writer.write_all(&big).await.unwrap() });
        reader.read_exact(&mut request).await.unwrap();
        upload_seen.send(()).unwrap();
        writing.await.unwrap();
    });
    let (from_guest, guest_rx) = mpsc::channel(8);
    // A tiny reply channel fills as soon as the guest stops reading.
    let (guest_tx, mut to_guest) = mpsc::channel(1);
    from_guest.send(Bytes::from_static(REQUEST)).await.unwrap();
    let relay = proxy(&fixture, target, guest_rx, guest_tx);
    seen.await.unwrap();

    fixture.expire().await;
    fixture.delay.store(200, Ordering::SeqCst);
    from_guest.send(Bytes::from_static(REQUEST)).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while fixture.hits.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    send_reply.send(()).unwrap();

    // The guest reads nothing until its second request has reached the server.
    tokio::time::timeout(Duration::from_secs(3), uploaded)
        .await
        .expect("the pending request was not forwarded after DNS answered")
        .unwrap();
    let mut received = 0;
    tokio::time::timeout(Duration::from_secs(5), async {
        while received < 400_000 {
            received += to_guest.recv().await.unwrap().len();
        }
    })
    .await
    .unwrap();
    server.await.unwrap();
    relay.abort();
}

#[tokio::test]
async fn http_authority_pending_dns_denial_still_delivers_the_earlier_reply() {
    reply_survives_relay_end_during_pending_dns(true).await;
}

#[tokio::test]
async fn http_authority_pending_dns_upstream_write_failure_still_delivers_the_earlier_reply() {
    reply_survives_relay_end_during_pending_dns(false).await;
}
