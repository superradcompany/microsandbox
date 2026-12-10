//! Shared constants, the TTL-zero DNS fixture and connection helpers.

use std::sync::atomic::{AtomicU32, AtomicU64};

use httlib_hpack::Encoder;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::super::*;
use crate::engine::tcp::connection::ProxyConnectState;
use crate::engine::tcp::proxy::TcpProxy;
use crate::engine::tcp::upstream::UpstreamTcpTarget;
use crate::secrets::config::SecretsConfig;
use crate::secrets::handler::SecretsHandler;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

// A public address in synthetic replies; no connection is made to it.
pub(super) const PUBLIC: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
pub(super) const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
pub(super) const WS_REQUEST: &[u8] = b"GET /chat HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
pub(super) const WS_ACCEPT: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
pub(super) const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(super) struct TtlZeroFixture {
    pub(super) forwarder: Arc<DnsForwarder>,
    pub(super) answer: Arc<AtomicU32>,
    pub(super) hits: Arc<AtomicUsize>,
    // Answers the server has started sending.
    pub(super) answers: Arc<AtomicUsize>,
    // Milliseconds the DNS server waits before answering.
    pub(super) delay: Arc<AtomicU64>,
    pub(super) server: JoinHandle<()>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl TtlZeroFixture {
    pub(super) async fn new() -> Self {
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

    pub(super) fn handler(&self, secrets: &SecretsConfig) -> SecretsHandler {
        SecretsHandler::new_plain_http_policy(
            secrets,
            "example.com",
            SocketAddr::new(PUBLIC.into(), 80),
            self.forwarder.network_policy.clone(),
            self.forwarder.shared.clone(),
            watch::channel(Some(self.forwarder.clone())).1,
        )
    }

    pub(super) async fn expire(&self) {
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
pub(super) fn h2_request(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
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

pub(super) fn proxy(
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
pub(super) async fn connect(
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

pub(super) async fn assert_denied_after_expiry(chunks: &[&[u8]], close: bool) -> TtlZeroFixture {
    let fixture = TtlZeroFixture::new().await;
    fixture.expire().await;

    let (upstream, response) = connect(&fixture, chunks, close).await;

    assert_eq!(upstream, None);
    assert!(response.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
    fixture
}
