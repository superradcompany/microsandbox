//! Integration tests for TLS interception.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use microsandbox::{NetworkPolicy, Sandbox};
use microsandbox_network::config::InterfaceOverrides;
use rcgen::CertificateParams;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use test_utils::msb_test;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const LARGE_POST_BODY_LEN: usize = 135_000; // 135 kb, above the old ~128 kib failure threshold.
const LARGE_SECRET_PAD_LEN: usize = 1024 * 1024; // 1 MiB on each side of the placeholder.
const CURL_IMAGE: &str = "ghcr.io/superradcompany/ci/curl";
const REAL_SECRET: &[u8] = b"real-secret";
const IPV6_GUEST: &str = "fd42:6d73:62:ffff::2";
const IPV6_GATEWAY: &str = "fd42:6d73:62:ffff::1";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Minimal HTTPS server bound to `127.0.0.1` and `::1` on the same port.
///
/// Accepts multiple connections across a shared sandbox session and forwards
/// each connection outcome to `requests`.
struct HostHttps {
    port: u16,
    requests: mpsc::UnboundedReceiver<io::Result<ReceivedRequest>>,
    handle: Option<JoinHandle<()>>,
    workers: Arc<std::sync::Mutex<Vec<JoinHandle<()>>>>,
}

/// Local DNS fixture supplies real cache evidence for the policy matrix.
struct HostDns {
    address: SocketAddr,
    task: Option<JoinHandle<io::Result<()>>>,
}

struct ReceivedRequest {
    peer: SocketAddr,
    headers: Vec<u8>,
    body: Vec<u8>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl HostDns {
    async fn start() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buf = [0; 512];
            loop {
                let (length, peer) = socket.recv_from(&mut buf).await?;
                let query = &buf[..length];
                if query.len() < 12 || query[4..6] != [0, 1] {
                    continue;
                }
                let mut end = 12;
                loop {
                    match query.get(end).copied() {
                        Some(0) => {
                            end += 1;
                            break;
                        }
                        Some(length @ 1..=63) if end + 1 + length as usize <= query.len() => {
                            end += 1 + length as usize;
                        }
                        _ => {
                            end = query.len();
                            break;
                        }
                    }
                }
                let Some(question_type) = query.get(end..end + 4) else {
                    continue;
                };
                end += 4;
                let address = match question_type {
                    [0, 1, 0, 1] => vec![172, 30, 255, 1],
                    [0, 28, 0, 1] => IPV6_GATEWAY.parse::<Ipv6Addr>().unwrap().octets().to_vec(),
                    _ => Vec::new(),
                };
                let answer = !address.is_empty();
                let mut reply = vec![
                    query[0],
                    query[1],
                    0x81,
                    0x80,
                    0,
                    1,
                    0,
                    u8::from(answer),
                    0,
                    0,
                    0,
                    0,
                ];
                reply.extend_from_slice(&query[12..end]);
                if answer {
                    reply.extend_from_slice(&[0xc0, 0x0c]);
                    reply.extend_from_slice(question_type);
                    reply.extend_from_slice(&[0, 0, 0, 60]);
                    reply.extend_from_slice(&(address.len() as u16).to_be_bytes());
                    reply.extend_from_slice(&address);
                }
                socket.send_to(&reply, peer).await?;
            }
        });
        Self {
            address,
            task: Some(task),
        }
    }

    async fn assert_running(&mut self) {
        if self.task.as_ref().unwrap().is_finished() {
            self.task
                .take()
                .unwrap()
                .await
                .expect("DNS fixture task panicked")
                .expect("DNS fixture I/O failed");
            panic!("DNS fixture stopped unexpectedly");
        }
    }
}

impl HostHttps {
    async fn start() -> io::Result<Self> {
        Self::start_with_config(async { test_server_config() }).await
    }

    async fn start_with_config(
        config: impl std::future::Future<Output = Arc<rustls::ServerConfig>> + Send + 'static,
    ) -> io::Result<Self> {
        let _ = rustls::crypto::ring::default_provider().install_default();

        let v4_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
        let port = v4_listener.local_addr()?.port();
        let v6_listener = TcpListener::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, port))).await?;

        let (tx, requests) = mpsc::unbounded_channel();
        let workers: Arc<std::sync::Mutex<Vec<JoinHandle<()>>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let accept_workers = Arc::clone(&workers);
        let handle = tokio::spawn(async move {
            let acceptor = TlsAcceptor::from(config.await);
            loop {
                let accepted = tokio::select! {
                    accept = v4_listener.accept() => accept,
                    accept = v6_listener.accept() => accept,
                };
                let Ok((stream, _)) = accepted else {
                    break;
                };
                let acceptor = acceptor.clone();
                let tx = tx.clone();
                let worker = tokio::spawn(async move {
                    let result = match acceptor.accept(stream).await {
                        Ok(tls) => handle_https_request(tls).await,
                        Err(error) => Err(error),
                    };
                    let _ = tx.send(result);
                });
                accept_workers.lock().unwrap().push(worker);
            }
        });

        Ok(Self {
            port,
            requests,
            handle: Some(handle),
            workers,
        })
    }

    fn port(&self) -> u16 {
        self.port
    }

    async fn received_request(&mut self) -> io::Result<ReceivedRequest> {
        self.requests
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "https fixture closed"))?
    }

    async fn received_body(&mut self) -> io::Result<Vec<u8>> {
        self.received_request().await.map(|request| request.body)
    }

    /// Assert that no valid HTTP request reached the upstream fixture.
    ///
    /// Call after guest teardown so every accepted connection has already
    /// observed peer EOF and its handler task finishes cleanly before we drain
    /// all queued results.
    async fn assert_no_valid_request(&mut self, context: &str) {
        tokio::task::yield_now().await;
        loop {
            let pending = std::mem::take(&mut *self.workers.lock().unwrap());
            if pending.is_empty() {
                break;
            }
            for worker in pending {
                tokio::time::timeout(Duration::from_secs(5), worker)
                    .await
                    .unwrap_or_else(|_| panic!("{context}: upstream connection worker timed out"))
                    .unwrap_or_else(|error| {
                        panic!("{context}: upstream connection worker panicked: {error}")
                    });
            }
            tokio::task::yield_now().await;
        }
        while let Ok(item) = self.requests.try_recv() {
            if let Ok(request) = item {
                assert!(
                    request.headers.is_empty(),
                    "{context}: denied request reached upstream"
                );
            }
        }
    }
}

impl Drop for HostDns {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl Drop for HostHttps {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
        for worker in std::mem::take(&mut *self.workers.lock().unwrap()) {
            worker.abort();
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Boot a curl sandbox with TLS interception enabled on the fixture port.
async fn spawn_curl_sandbox(name: &str, port: u16) -> Sandbox {
    Sandbox::builder(name)
        .image(CURL_IMAGE)
        .cpus(1)
        .memory(256)
        .user("0")
        .replace()
        .network(|n| {
            n.policy(NetworkPolicy::allow_all())
                .tls(|t| t.intercepted_ports(vec![port]).verify_upstream(false))
        })
        .create()
        .await
        .expect("create sandbox")
}

/// Boot a curl sandbox with one body-injected secret and TLS interception on the fixture port.
async fn spawn_secret_curl_sandbox(
    name: &str,
    port: u16,
    allowed_host: &str,
    deny_response: bool,
) -> Sandbox {
    let allowed_host = allowed_host.to_string();
    Sandbox::builder(name)
        .image(CURL_IMAGE)
        .cpus(1)
        .memory(256)
        .user("0")
        .replace()
        .secret(|s| {
            s.env("API_KEY")
                .value("real-secret")
                .allow(allowed_host)
                .substitute_in_body(true)
        })
        .network(|n| {
            n.policy(NetworkPolicy::allow_all())
                .http(|h| {
                    let h = if deny_response {
                        h
                    } else {
                        h.deny_response(false)
                    };
                    h.network_deny_message("network-only")
                        .secret_deny_message("Check secret access for {host}.")
                })
                .tls(|t| t.intercepted_ports(vec![port]).verify_upstream(false))
        })
        .create()
        .await
        .expect("create sandbox")
}

/// Stop the sandbox and remove it.
async fn teardown(sb: Sandbox, name: &str) {
    // Keep the owner alive until explicit shutdown finishes.
    sb.stop().await.expect("stop");
    drop(sb);
    let _ = Sandbox::remove(name).await;
}

async fn handle_https_request(
    mut stream: tokio_rustls::server::TlsStream<TcpStream>,
) -> io::Result<ReceivedRequest> {
    let peer = stream.get_ref().0.peer_addr()?;
    let mut request = Vec::new();
    let header_end = loop {
        let mut buf = [0; 8192];
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed before headers",
            ));
        }
        request.extend_from_slice(&buf[..n]);
        if let Some(pos) = find_header_end(&request) {
            break pos;
        }
    };

    let body_start = header_end + 4;
    let headers = request[..header_end].to_vec();
    let body = if is_transfer_chunked(&headers)? {
        read_chunked_body(&mut stream, request[body_start..].to_vec()).await?
    } else {
        let content_length = parse_content_length(&headers)?;
        read_content_length_body(&mut stream, request[body_start..].to_vec(), content_length)
            .await?
    };

    stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        .await?;
    stream.shutdown().await?;

    Ok(ReceivedRequest {
        peer,
        headers,
        body,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n")
}

fn parse_content_length(headers: &[u8]) -> io::Result<usize> {
    let headers =
        std::str::from_utf8(headers).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>())
        })
        .transpose()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing content-length"))
}

fn is_transfer_chunked(headers: &[u8]) -> io::Result<bool> {
    let headers =
        std::str::from_utf8(headers).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(headers.lines().any(|line| {
        let Some((name, value)) = line.split_once(':') else {
            return false;
        };
        name.eq_ignore_ascii_case("transfer-encoding")
            && value
                .split(',')
                .next_back()
                .is_some_and(|encoding| encoding.trim().eq_ignore_ascii_case("chunked"))
    }))
}

async fn read_content_length_body(
    stream: &mut tokio_rustls::server::TlsStream<TcpStream>,
    mut body: Vec<u8>,
    content_length: usize,
) -> io::Result<Vec<u8>> {
    while body.len() < content_length {
        read_more(stream, &mut body, "connection closed before body").await?;
    }
    body.truncate(content_length);
    Ok(body)
}

async fn read_chunked_body(
    stream: &mut tokio_rustls::server::TlsStream<TcpStream>,
    mut raw: Vec<u8>,
) -> io::Result<Vec<u8>> {
    let mut cursor = 0;
    let mut decoded = Vec::new();

    loop {
        let line_end = read_until_crlf(stream, &mut raw, cursor, "chunk size line").await?;
        let size = parse_chunk_size(&raw[cursor..line_end])?;
        cursor = line_end + 2;

        if size == 0 {
            loop {
                let trailer_end =
                    read_until_crlf(stream, &mut raw, cursor, "chunk trailer").await?;
                let empty = trailer_end == cursor;
                cursor = trailer_end + 2;
                if empty {
                    return Ok(decoded);
                }
            }
        }

        while raw.len() < cursor + size + 2 {
            read_more(stream, &mut raw, "connection closed before chunk data").await?;
        }
        decoded.extend_from_slice(&raw[cursor..cursor + size]);
        cursor += size;
        if raw.get(cursor..cursor + 2) != Some(b"\r\n") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk data missing CRLF",
            ));
        }
        cursor += 2;
    }
}

async fn read_until_crlf(
    stream: &mut tokio_rustls::server::TlsStream<TcpStream>,
    raw: &mut Vec<u8>,
    start: usize,
    context: &str,
) -> io::Result<usize> {
    loop {
        if let Some(pos) = raw[start..].windows(2).position(|window| window == b"\r\n") {
            return Ok(start + pos);
        }
        read_more(stream, raw, context).await?;
    }
}

async fn read_more(
    stream: &mut tokio_rustls::server::TlsStream<TcpStream>,
    buf: &mut Vec<u8>,
    context: &str,
) -> io::Result<()> {
    let mut chunk = [0; 8192];
    let n = stream.read(&mut chunk).await?;
    if n == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, context));
    }
    buf.extend_from_slice(&chunk[..n]);
    Ok(())
}

fn parse_chunk_size(line: &[u8]) -> io::Result<usize> {
    let size = line
        .split(|byte| *byte == b';')
        .next()
        .unwrap_or_default()
        .trim_ascii();
    let size =
        std::str::from_utf8(size).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    usize::from_str_radix(size, 16).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn assert_large_secret_body(body: &[u8]) {
    assert_eq!(body.len(), LARGE_SECRET_PAD_LEN * 2 + REAL_SECRET.len());
    assert!(body[..LARGE_SECRET_PAD_LEN].iter().all(|b| *b == b'a'));
    assert_eq!(
        &body[LARGE_SECRET_PAD_LEN..LARGE_SECRET_PAD_LEN + REAL_SECRET.len()],
        REAL_SECRET,
    );
    assert!(
        body[LARGE_SECRET_PAD_LEN + REAL_SECRET.len()..]
            .iter()
            .all(|b| *b == b'b')
    );
}

fn test_server_config() -> Arc<rustls::ServerConfig> {
    test_server_config_and_certificate().0
}

fn test_server_config_and_certificate() -> (Arc<rustls::ServerConfig>, Vec<u8>) {
    let key_pair = rcgen::KeyPair::generate().expect("generate test key");
    let params = CertificateParams::new(vec!["host.microsandbox.internal".to_string()])
        .expect("test certificate params");
    let cert = params.self_signed(&key_pair).expect("self-sign test cert");
    let chain = vec![CertificateDer::from(cert.der().to_vec())];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));

    let config = Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .expect("test server config"),
    );
    (config, cert.der().to_vec())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[msb_test]
async fn tls_intercept_large_post_to_host_https_server() {
    let mut server = HostHttps::start().await.expect("https fixture");
    let port = server.port();
    let name = "tls-intercept-large-post";
    let sb = spawn_curl_sandbox(name, port).await;

    let out = sb
        .shell(format!(
            r#"set -eu
body=/tmp/large-post-body
head -c {LARGE_POST_BODY_LEN} /dev/zero | tr '\000' a > "$body"
curl -k --http1.1 -m 30 -sS -o /tmp/response \
  -w 'code=%{{http_code}} upload=%{{size_upload}} download=%{{size_download}}' \
  -H 'content-type: text/plain' \
  --data-binary @"$body" \
  https://host.microsandbox.internal:{port}/post
"#
        ))
        .await
        .expect("curl host https fixture");

    let stdout = out.stdout().expect("utf8 stdout");
    assert!(
        stdout.contains("code=200"),
        "expected curl to receive 200, stdout: {stdout}, stderr: {}",
        out.stderr().unwrap_or_default()
    );
    assert!(
        stdout.contains(&format!("upload={LARGE_POST_BODY_LEN}")),
        "expected curl to upload full body, stdout: {stdout}, stderr: {}",
        out.stderr().unwrap_or_default()
    );

    let received = server.received_body().await.expect("read fixture body");
    assert_eq!(received.len(), LARGE_POST_BODY_LEN);
    assert!(received.iter().all(|b| *b == b'a'));

    teardown(sb, name).await;
}

#[msb_test]
async fn tls_intercept_rejects_http_host_sni_mismatch() {
    let mut server = HostHttps::start().await.expect("https fixture");
    let port = server.port();
    let name = "tls-intercept-host-sni-mismatch";
    let sb = spawn_curl_sandbox(name, port).await;

    let out = sb
        .shell(format!(
            r#"set +e
curl -k --http1.1 -m 10 -sS -o /tmp/response \
  -w 'code=%{{http_code}}' \
  -H 'Host: target.example.test' \
  https://host.microsandbox.internal:{port}/fronted
status=$?
echo "status=$status"
"#
        ))
        .await
        .expect("curl host mismatch fixture");

    let stdout = out.stdout().expect("utf8 stdout");
    assert!(
        !stdout.contains("status=0"),
        "expected curl to fail, stdout: {stdout}, stderr: {}",
        out.stderr().unwrap_or_default()
    );

    teardown(sb, name).await;
    server.assert_no_valid_request("host/SNI mismatch").await;
}

/// An independent writer can change TERM without changing the sandbox's env list.
#[msb_test]
async fn live_term_secret_takes_precedence_over_tty_defaults() {
    let name = "tls-live-term";
    let sandbox = Sandbox::builder(name)
        .image("ghcr.io/superradcompany/ci/alpine")
        .cpus(1)
        .memory(256)
        .replace()
        .create()
        .await
        .expect("create sandbox");
    let writer = Sandbox::get(name).await.unwrap();
    let read_term = || sandbox.shell_with(r#"printf %s "$TERM""#, |exec| exec.tty(true));
    let before = read_term().await.unwrap();
    assert!(!before.stdout().unwrap().is_empty());
    #[cfg(feature = "ssh")]
    let ssh = sandbox.ssh().open_client().await.unwrap();

    writer
        .modify()
        .secret(|secret| {
            secret
                .env("TERM")
                .value("fixture-value")
                .placeholder("term-placeholder")
                .allow("api.example.com")
        })
        .apply()
        .await
        .expect("add TERM without restarting");

    let tty = read_term().await.unwrap();
    assert_eq!(tty.stdout().unwrap(), "term-placeholder");
    let explicit = sandbox
        .shell_with(r#"printf %s "$TERM""#, |exec| {
            exec.tty(true).env("TERM", "vt100")
        })
        .await
        .unwrap();
    assert_eq!(explicit.stdout().unwrap(), "vt100");
    #[cfg(feature = "ssh")]
    {
        let output = ssh
            .exec_with(r#"printf %s "$TERM""#, |exec| exec.tty(true))
            .await
            .unwrap();
        assert_eq!(output.stdout.as_ref(), b"term-placeholder");
        ssh.close().await.unwrap();
    }

    writer.modify().remove_secret("TERM").apply().await.unwrap();
    let after = read_term().await.unwrap();
    teardown(sandbox, name).await;
    assert_eq!(after.stdout().unwrap(), before.stdout().unwrap());
}

/// Exercise the empty proxy and first managed trust update on the original VM.
#[msb_test]
async fn first_live_secret_on_ephemeral_sandbox() {
    let mut server = HostHttps::start().await.expect("https fixture");
    let port = server.port();
    let name = "tls-first-live-secret";
    let sb = Sandbox::builder(name)
        .image(CURL_IMAGE)
        .cpus(1)
        .memory(256)
        .user("0")
        .ephemeral(true)
        .network(|n| n.policy(NetworkPolicy::allow_all()))
        .create()
        .await
        .expect("create sandbox");
    let boot = sb
        .shell("cat /proc/sys/kernel/random/boot_id")
        .await
        .unwrap();

    sb.modify()
        .secret(|s| {
            s.env("API_KEY")
                .value("real-secret")
                .allow("host.microsandbox.internal")
        })
        .apply()
        .await
        .expect("add first secret without restarting");
    // The fixture has a self-signed upstream certificate on a dynamic port.
    // The curl image pins CURL_CA_BUNDLE to its own bundle. Verify against the
    // guest system bundle updated by the first secret installation.
    sb.modify()
        .network(|n| n.tls(|t| t.intercepted_ports(vec![port]).verify_upstream(false)))
        .apply()
        .await
        .expect("select fixture port");

    let out = sb
        .shell(format!(
            r#"set -eu
cat /proc/sys/kernel/random/boot_id
echo "$API_KEY"
curl --cacert "$SSL_CERT_FILE" --http1.1 -m 15 -fsS -o /dev/null -w '%{{http_code}}' \
  -H "Authorization: Bearer $API_KEY" --data probe https://host.microsandbox.internal:{port}/secret
"#
        ))
        .await
        .unwrap();
    teardown(sb, name).await;

    assert_eq!(
        out.stdout().unwrap(),
        format!("{}$MSB_API_KEY\n200", boot.stdout().unwrap()),
        "curl failed: {}",
        out.stderr().unwrap_or_default()
    );
    let request = tokio::time::timeout(Duration::from_secs(5), server.received_request())
        .await
        .expect("upstream timeout")
        .expect("upstream request");
    assert_eq!(request.body, b"probe");
    let headers = String::from_utf8(request.headers).unwrap();
    assert!(headers.lines().any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.eq_ignore_ascii_case("authorization") && value.trim() == "Bearer real-secret"
        })
    }));
}

#[msb_test]
async fn tls_intercept_substitutes_secret_for_host_alias() {
    let mut server = HostHttps::start().await.expect("https fixture");
    let port = server.port();
    let name = "tls-intercept-secret-host-alias";
    let sb = spawn_secret_curl_sandbox(name, port, "host.microsandbox.internal", false).await;

    let out = sb
        .shell(format!(
            r#"set -eu
body=/tmp/secret-body
printf 'token=%s' "$API_KEY" > "$body"
curl -k --http1.1 -m 30 -sS -o /tmp/response \
  -w 'code=%{{http_code}} upload=%{{size_upload}}' \
  -H 'content-type: text/plain' \
  --data-binary @"$body" \
  https://host.microsandbox.internal:{port}/secret
"#
        ))
        .await
        .expect("curl secret host alias fixture");

    let stdout = out.stdout().expect("utf8 stdout");
    assert!(
        stdout.contains("code=200"),
        "expected curl to receive 200, stdout: {stdout}, stderr: {}",
        out.stderr().unwrap_or_default()
    );

    let received = server.received_body().await.expect("read fixture body");
    assert_eq!(received, b"token=real-secret");

    teardown(sb, name).await;
}

/// The upstream must receive the real header credential and an unchanged body,
/// regardless of body characters or how curl/TLS split the request into reads.
#[msb_test]
async fn tls_intercept_header_secret_preserves_every_byte_and_unicode_character() {
    let mut server = HostHttps::start().await.expect("https fixture");
    let port = server.port();
    let name = "tls-intercept-secret-alphabet";
    let sb = Sandbox::builder(name)
        .image(CURL_IMAGE)
        .cpus(1)
        .memory(256)
        .user("0")
        .replace()
        .secret(|s| {
            s.env("API_KEY")
                .value("real-secret")
                .allow("host.microsandbox.internal")
        })
        .network(|n| {
            n.policy(NetworkPolicy::allow_all())
                .tls(|t| t.intercepted_ports(vec![port]).verify_upstream(false))
        })
        .create()
        .await
        .expect("create sandbox");

    // Include encoding markers near the start to exercise a body coalesced
    // with the Authorization header, then every byte and every Unicode scalar.
    let mut body = br#"100% %20 \u0041 \\user"#.to_vec();
    body.extend(0..=u8::MAX);
    let alphabet: String = (0..=0x10ffff).filter_map(char::from_u32).collect();
    body.extend_from_slice(alphabet.as_bytes());
    sb.fs()
        .write("/tmp/alphabet-body", &body)
        .await
        .expect("write body");

    let out = sb
        .shell(format!(
            r#"set -eu
curl -k --http1.1 -m 30 -sS -o /tmp/response -w 'code=%{{http_code}}' \
  -H "Authorization: Bearer $API_KEY" -H 'Expect:' \
  -H 'Content-Type: application/octet-stream' \
  --data-binary @/tmp/alphabet-body \
  https://host.microsandbox.internal:{port}/alphabet
"#
        ))
        .await
        .expect("curl alphabet fixture");
    let received = tokio::time::timeout(Duration::from_secs(5), server.received_request()).await;
    // Clean up even when a regression causes the assertions below to fail.
    teardown(sb, name).await;

    assert!(
        out.stdout().unwrap_or_default().contains("code=200"),
        "request failed: {}",
        out.stderr().unwrap_or_default()
    );
    let received = received
        .expect("upstream timeout")
        .expect("upstream request");
    let headers = String::from_utf8(received.headers).expect("UTF-8 headers");
    let authorization = headers.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("authorization")
            .then(|| value.trim())
    });
    assert_eq!(authorization, Some("Bearer real-secret"));
    assert_eq!(received.body.len(), body.len());
    assert!(received.body == body, "upstream body bytes changed");
}

#[msb_test]
async fn tls_intercept_substitutes_secret_in_chunked_body() {
    let mut server = HostHttps::start().await.expect("https fixture");
    let port = server.port();
    let name = "tls-intercept-secret-chunked-body";
    let sb = spawn_secret_curl_sandbox(name, port, "host.microsandbox.internal", false).await;

    let out = sb
        .shell(format!(
            r#"set -eu
body=/tmp/chunked-secret-body
printf 'prefix-%s-suffix' "$API_KEY" > "$body"
curl -k --http1.1 -m 30 -sS -o /tmp/response \
  -w 'code=%{{http_code}} upload=%{{size_upload}}' \
  -H 'content-type: text/plain' \
  -H 'Transfer-Encoding: chunked' \
  --data-binary @"$body" \
  https://host.microsandbox.internal:{port}/chunked-secret
"#
        ))
        .await
        .expect("curl chunked secret fixture");

    let stdout = out.stdout().expect("utf8 stdout");
    assert!(
        stdout.contains("code=200"),
        "expected curl to receive 200, stdout: {stdout}, stderr: {}",
        out.stderr().unwrap_or_default()
    );

    let received = server.received_request().await.expect("read fixture body");
    assert!(
        is_transfer_chunked(&received.headers).expect("headers are utf8"),
        "expected upstream fixture to receive a chunked request, headers: {}",
        String::from_utf8_lossy(&received.headers)
    );
    assert_eq!(received.body, b"prefix-real-secret-suffix");

    teardown(sb, name).await;
}

#[msb_test]
async fn tls_intercept_substitutes_secret_in_large_content_length_body() {
    let mut server = HostHttps::start().await.expect("https fixture");
    let port = server.port();
    let name = "tls-intercept-large-secret-cl";
    let sb = spawn_secret_curl_sandbox(name, port, "host.microsandbox.internal", false).await;

    let out = sb
        .shell(format!(
            r#"set -eu
body=/tmp/large-secret-cl-body
head -c {LARGE_SECRET_PAD_LEN} /dev/zero | tr '\000' a > "$body"
printf '%s' "$API_KEY" >> "$body"
head -c {LARGE_SECRET_PAD_LEN} /dev/zero | tr '\000' b >> "$body"
curl -k --http1.1 -m 60 -sS -o /tmp/response \
  -w 'code=%{{http_code}} upload=%{{size_upload}}' \
  -H 'content-type: text/plain' \
  --data-binary @"$body" \
  https://host.microsandbox.internal:{port}/large-secret-cl
"#
        ))
        .await
        .expect("curl large content-length secret fixture");

    let stdout = out.stdout().expect("utf8 stdout");
    assert!(
        stdout.contains("code=200"),
        "expected curl to receive 200, stdout: {stdout}, stderr: {}",
        out.stderr().unwrap_or_default()
    );

    let received = server.received_request().await.expect("read fixture body");
    assert!(
        !is_transfer_chunked(&received.headers).expect("headers are utf8"),
        "expected upstream fixture to receive a fixed-length request, headers: {}",
        String::from_utf8_lossy(&received.headers)
    );
    assert_large_secret_body(&received.body);

    teardown(sb, name).await;
}

#[msb_test]
async fn tls_intercept_substitutes_secret_in_large_chunked_body() {
    let mut server = HostHttps::start().await.expect("https fixture");
    let port = server.port();
    let name = "tls-intercept-large-secret-chunked";
    let sb = spawn_secret_curl_sandbox(name, port, "host.microsandbox.internal", false).await;

    let out = sb
        .shell(format!(
            r#"set -eu
body=/tmp/large-secret-chunked-body
head -c {LARGE_SECRET_PAD_LEN} /dev/zero | tr '\000' a > "$body"
printf '%s' "$API_KEY" >> "$body"
head -c {LARGE_SECRET_PAD_LEN} /dev/zero | tr '\000' b >> "$body"
curl -k --http1.1 -m 60 -sS -o /tmp/response \
  -w 'code=%{{http_code}} upload=%{{size_upload}}' \
  -H 'content-type: text/plain' \
  -H 'Transfer-Encoding: chunked' \
  --data-binary @"$body" \
  https://host.microsandbox.internal:{port}/large-secret-chunked
"#
        ))
        .await
        .expect("curl large chunked secret fixture");

    let stdout = out.stdout().expect("utf8 stdout");
    if !stdout.contains("code=200") {
        let server_status =
            tokio::time::timeout(Duration::from_secs(5), server.received_request()).await;
        let server_status = match server_status {
            Ok(Ok(request)) => format!(
                "server received headers={} body={}",
                request.headers.len(),
                request.body.len()
            ),
            Ok(Err(e)) => format!("server error: {e}"),
            Err(_) => "server timed out".to_string(),
        };
        panic!(
            "expected curl to receive 200, stdout: {stdout}, stderr: {}, {server_status}",
            out.stderr().unwrap_or_default()
        );
    }

    let received = server.received_request().await.expect("read fixture body");
    assert!(
        is_transfer_chunked(&received.headers).expect("headers are utf8"),
        "expected upstream fixture to receive a chunked request, headers: {}",
        String::from_utf8_lossy(&received.headers)
    );
    assert_large_secret_body(&received.body);

    teardown(sb, name).await;
}

#[msb_test]
async fn tls_intercept_denies_secret_without_dns_pin() {
    let mut server = HostHttps::start().await.expect("https fixture");
    let port = server.port();
    let name = "tls-intercept-secret-dns-pin";
    let sb = spawn_secret_curl_sandbox(name, port, "api.allowed.test", false).await;

    let out = sb
        .shell(format!(
            r#"set +e
host_ip="$(getent ahostsv4 host.microsandbox.internal | awk '{{print $1; exit}}')"
body=/tmp/secret-body
printf 'token=%s' "$API_KEY" > "$body"
curl -k --http1.1 -m 10 -sS -o /tmp/response \
  -w 'code=%{{http_code}}' \
  --resolve "api.allowed.test:{port}:$host_ip" \
  -H 'content-type: text/plain' \
  --data-binary @"$body" \
  https://api.allowed.test:{port}/secret
status=$?
echo "status=$status"
"#
        ))
        .await
        .expect("curl secret dns pin fixture");

    let stdout = out.stdout().expect("utf8 stdout");
    assert!(
        !stdout.contains("status=0"),
        "expected curl to fail without DNS pin, stdout: {stdout}, stderr: {}",
        out.stderr().unwrap_or_default()
    );

    teardown(sb, name).await;
    server
        .assert_no_valid_request("secret without DNS pin")
        .await;
}

// A real guest client must receive the complete JSON before the TLS proxy closes.
#[msb_test]
async fn tls_secret_denial_delivers_json_to_guest() {
    let mut server = HostHttps::start().await.expect("https fixture");
    let port = server.port();
    let name = "tls-secret-deny-json";
    let sb = spawn_secret_curl_sandbox(name, port, "api.allowed.test", true).await;

    for version in ["1.0", "1.1"] {
        let out = sb
            .shell(format!(
                r#"curl -k --http{version} -m 10 -sS -o /tmp/denial -w '%{{http_code}}\n' \
  -H "Authorization: Bearer $API_KEY" \
  https://host.microsandbox.internal:{port}/ && cat /tmp/denial"#
            ))
            .await
            .expect("curl denied secret");

        let stdout = out.stdout().expect("utf8 stdout");
        let (code, body) = stdout.split_once('\n').expect("HTTP status and body");
        assert_eq!(
            code,
            "403",
            "http/{version} stdout: {stdout}, stderr: {}",
            out.stderr().unwrap_or_default()
        );
        let error: serde_json::Value = serde_json::from_str(body).expect("complete JSON body");
        assert_eq!(
            error,
            serde_json::json!({
                "code": "secret_policy_denied",
                "message": "Check secret access for {host}.",
                "domain": "host.microsandbox.internal"
            })
        );
        let received = tokio::time::timeout(Duration::from_secs(5), server.received_request())
            .await
            .expect("upstream connection closes");
        assert!(received.is_err(), "rejected request reached upstream");
    }

    teardown(sb, name).await;
}

fn probe_interface(ipv6: bool) -> InterfaceOverrides {
    InterfaceOverrides {
        ipv4_address: Some("172.30.255.2".parse().unwrap()),
        ipv6_address: ipv6.then(|| IPV6_GUEST.parse().unwrap()),
        ..Default::default()
    }
}

/// Exact-IP substitution uses the destination IP and upstream certificate.
#[msb_test]
async fn tls_intercept_ip_destination_without_sni() {
    run_tls_intercept_ip_destination_without_sni(false).await;
}

#[msb_test]
async fn tls_intercept_ip_destination_without_sni_ipv6() {
    run_tls_intercept_ip_destination_without_sni(true).await;
}

async fn run_tls_intercept_ip_destination_without_sni(ipv6: bool) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let ca = ca_params.clone().self_signed(&ca_key).unwrap();
    let ca_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(ca_file.path(), ca.pem()).unwrap();

    let ip = if ipv6 { IPV6_GATEWAY } else { "172.30.255.1" };
    let authority = if ipv6 {
        format!("[{ip}]")
    } else {
        ip.to_string()
    };
    let family = if ipv6 { 6 } else { 4 };
    let mismatch_identity = if ipv6 { "2001:db8::1" } else { "192.0.2.1" };

    let make_server_config = |identity: &str| {
        let key = rcgen::KeyPair::generate().unwrap();
        let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let cert = CertificateParams::new(vec![identity.to_string()])
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap();
        Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone(), ca.der().clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
                )
                .unwrap(),
        )
    };

    let matching_config = make_server_config(ip);
    let mismatch_config = make_server_config(mismatch_identity);
    let mut matching_server = HostHttps::start_with_config(async move { matching_config })
        .await
        .expect("matching https fixture");
    let mut mismatch_server = HostHttps::start_with_config(async move { mismatch_config })
        .await
        .expect("mismatch https fixture");
    let matching_port = matching_server.port();
    let mismatch_port = mismatch_server.port();

    let name = if ipv6 {
        "tls-intercept-ip-destination-v6"
    } else {
        "tls-intercept-ip-destination"
    };

    // Share one VM for the cases that trust the fixture CA.
    let sb = Sandbox::builder(name)
        .image(CURL_IMAGE)
        .cpus(1)
        .memory(256)
        .user("0")
        .replace()
        .secret(|s| {
            s.env("API_KEY")
                .value("real-secret")
                .allow("api.allowed.test")
        })
        .secret(|s| s.env("IP_API_KEY").value("ip-secret").allow(ip))
        .network(|n| {
            n.interface(probe_interface(ipv6))
                .policy(NetworkPolicy::allow_all())
                .tls(|t| {
                    t.intercepted_ports(vec![matching_port, mismatch_port])
                        .verify_upstream(true)
                        .upstream_ca_cert(ca_file.path())
                })
        })
        .create()
        .await
        .expect("create trusted CA sandbox");

    // 1. Trusted CA + matching IP + no secret -> 200 and reaches upstream.
    let out = sb
        .shell(format!(
            r#"curl --noproxy '*' -{family} -k --http1.1 -m 15 -sS -o /tmp/response -w '%{{http_code}}\n' --data 'probe' https://{authority}:{matching_port}/"#
        ))
        .await
        .expect("curl IP destination");
    assert!(out.status().success, "{}", out.stderr().unwrap_or_default());
    assert_eq!(out.stdout().unwrap_or_default().trim(), "200");
    let received = tokio::time::timeout(Duration::from_secs(5), matching_server.received_request())
        .await
        .expect("upstream request")
        .expect("valid HTTP request");
    assert_eq!(received.peer.is_ipv6(), ipv6, "upstream address family");
    assert_eq!(received.body, b"probe");

    // 2. A verified IP destination receives the exact-IP secret without DNS.
    let out = sb
        .shell(format!(
            r#"curl --noproxy '*' -{family} -k --http1.1 -m 15 -sS -o /tmp/response -w '%{{http_code}}\n' --data 'probe' -H "Authorization: Bearer $IP_API_KEY" https://{authority}:{matching_port}/"#
        ))
        .await
        .expect("curl IP destination with exact-IP secret");
    if out.stdout().unwrap_or_default().trim() != "200" {
        teardown(sb, name).await;
        panic!(
            "exact-IP secret request failed: status {}, stderr {}",
            out.stdout().unwrap_or_default().trim(),
            out.stderr().unwrap_or_default()
        );
    }
    let received = tokio::time::timeout(Duration::from_secs(5), matching_server.received_request())
        .await
        .expect("upstream request with exact-IP secret")
        .expect("valid HTTP request");
    let headers = String::from_utf8(received.headers).expect("UTF-8 headers");
    let authorization = headers.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("authorization")
            .then(|| value.trim())
    });
    assert_eq!(authorization, Some("Bearer ip-secret"));

    // 3. The same IP cannot receive a secret scoped to a different hostname.
    let out = sb
        .shell(format!(
            r#"curl --noproxy '*' -{family} -k --http1.1 -m 15 -sS -o /tmp/response -w '%{{http_code}}\n' --data 'probe' -H "Authorization: Bearer $API_KEY" https://{authority}:{matching_port}/"#
        ))
        .await
        .expect("curl IP destination with secret");
    assert!(out.status().success, "{}", out.stderr().unwrap_or_default());
    assert_eq!(out.stdout().unwrap_or_default().trim(), "403");

    // 4. A trusted certificate for a different IP still blocks the exact-IP secret.
    let out = sb
        .shell(format!(
            r#"curl --noproxy '*' -{family} -k --http1.1 -m 15 -sS -o /tmp/response -w '%{{http_code}}\n' --data 'probe' -H "Authorization: Bearer $IP_API_KEY" https://{authority}:{mismatch_port}/"#
        ))
        .await
        .expect("curl mismatched IP destination");
    assert!(
        !out.status().success,
        "mismatched upstream must be rejected"
    );
    assert_eq!(out.stdout().unwrap_or_default().trim(), "000");

    teardown(sb, name).await;
    matching_server
        .assert_no_valid_request("secret denied on IP destination")
        .await;
    mismatch_server
        .assert_no_valid_request("mismatched IP SAN")
        .await;

    // 5. A matching IP still needs a trusted CA.
    let sb = Sandbox::builder(name)
        .image(CURL_IMAGE)
        .cpus(1)
        .memory(256)
        .user("0")
        .replace()
        .secret(|s| {
            s.env("API_KEY")
                .value("real-secret")
                .allow("api.allowed.test")
        })
        .network(|n| {
            n.interface(probe_interface(ipv6))
                .policy(NetworkPolicy::allow_all())
                .tls(|t| {
                    t.intercepted_ports(vec![matching_port])
                        .verify_upstream(true)
                })
        })
        .create()
        .await
        .expect("create untrusted CA sandbox");
    let out = sb
        .shell(format!(
            r#"curl --noproxy '*' -{family} -k --http1.1 -m 15 -sS -o /tmp/response -w '%{{http_code}}\n' --data 'probe' https://{authority}:{matching_port}/"#
        ))
        .await
        .expect("curl untrusted IP destination");
    teardown(sb, name).await;
    assert!(!out.status().success, "untrusted upstream must be rejected");
    assert_eq!(out.stdout().unwrap_or_default().trim(), "000");
    matching_server
        .assert_no_valid_request("untrusted CA on IP destination")
        .await;
}

// Each policy runs its eight (version, sni, fragmented) probes in one VM per
// address family. Give each group its own nextest test and distinct sandbox name.

#[msb_test]
async fn tls_versions_fragmentation_and_policy_matrix_ipv4_intercept() {
    run_tls_versions_fragmentation_and_policy_matrix(false, "intercept").await;
}

#[msb_test]
async fn tls_versions_fragmentation_and_policy_matrix_ipv4_bypass() {
    run_tls_versions_fragmentation_and_policy_matrix(false, "bypass").await;
}

#[msb_test]
async fn tls_versions_fragmentation_and_policy_matrix_ipv4_domain_allow() {
    run_tls_versions_fragmentation_and_policy_matrix(false, "domain-allow").await;
}

#[msb_test]
async fn tls_versions_fragmentation_and_policy_matrix_ipv4_strict_bypass() {
    run_tls_versions_fragmentation_and_policy_matrix(false, "strict-bypass").await;
}

#[msb_test]
async fn tls_versions_fragmentation_and_policy_matrix_ipv6_intercept() {
    run_tls_versions_fragmentation_and_policy_matrix(true, "intercept").await;
}

#[msb_test]
async fn tls_versions_fragmentation_and_policy_matrix_ipv6_bypass() {
    run_tls_versions_fragmentation_and_policy_matrix(true, "bypass").await;
}

#[msb_test]
async fn tls_versions_fragmentation_and_policy_matrix_ipv6_domain_allow() {
    run_tls_versions_fragmentation_and_policy_matrix(true, "domain-allow").await;
}

#[msb_test]
async fn tls_versions_fragmentation_and_policy_matrix_ipv6_strict_bypass() {
    run_tls_versions_fragmentation_and_policy_matrix(true, "strict-bypass").await;
}

async fn run_tls_versions_fragmentation_and_policy_matrix(ipv6: bool, mode: &str) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut dns = HostDns::start().await;
    let family = if ipv6 { "v6" } else { "v4" };
    let name = format!("tls-matrix-{family}-{mode}");
    let (config, certificate) = test_server_config_and_certificate();
    let mut server = HostHttps::start_with_config(async move { config })
        .await
        .unwrap();
    let port = server.port();
    let domain_policy = matches!(mode, "domain-allow" | "strict-bypass");
    let bypass = matches!(mode, "bypass" | "strict-bypass");
    let blocked = mode == "strict-bypass";
    let policy = if domain_policy {
        NetworkPolicy::none().allow_domain("probe.example").unwrap()
    } else {
        NetworkPolicy::allow_all()
    };
    let sb = Sandbox::builder(&name)
        .image("ghcr.io/superradcompany/ci/python:3.12-alpine")
        .cpus(1)
        .memory(256)
        .replace()
        .network(|n| {
            n.dns(|d| d.nameservers([dns.address]).rebind_protection(false))
                .policy(policy)
                .strict(true)
                .interface(probe_interface(ipv6))
                .tls(|t| {
                    let t = t.intercepted_ports(vec![port]).verify_upstream(false);
                    if bypass {
                        t.bypass("probe.example").bypass(if ipv6 {
                            IPV6_GATEWAY
                        } else {
                            "172.30.255.1"
                        })
                    } else {
                        t
                    }
                })
        })
        .create()
        .await
        .expect("create matrix sandbox");
    sb.fs()
        .write(
            "/tmp/tls_probe.py",
            include_str!("../fixtures/tls_probe.py"),
        )
        .await
        .unwrap();
    sb.fs()
        .write("/tmp/upstream.der", certificate)
        .await
        .unwrap();

    for version in [12, 13] {
        for named in [false, true] {
            for fragmented in [false, true] {
                let label = format!("{mode}/tls{version}/sni={named}/fragmented={fragmented}");
                let out = sb
                    .shell(format!(
                        "python3 /tmp/tls_probe.py {port} {version} {} {} {} {} {}",
                        u8::from(named),
                        u8::from(fragmented),
                        u8::from(blocked),
                        u8::from(bypass),
                        u8::from(ipv6)
                    ))
                    .await
                    .unwrap();
                dns.assert_running().await;
                assert!(
                    out.status().success,
                    "{label}: {} {}",
                    out.stdout().unwrap_or_default(),
                    out.stderr().unwrap_or_default()
                );
                if blocked {
                    assert!(out.stdout().unwrap().starts_with("blocked"), "{label}");
                } else {
                    let received =
                        tokio::time::timeout(Duration::from_secs(5), server.received_request())
                            .await
                            .expect("fixture response deadline")
                            .expect("upstream HTTP request");
                    assert_eq!(
                        received.peer.is_ipv6(),
                        ipv6,
                        "{label}: upstream address family"
                    );
                    assert_eq!(received.body, b"probe", "{label}");
                }
            }
        }
    }

    teardown(sb, &name).await;
    if blocked {
        server
            .assert_no_valid_request(&format!("{family}/{mode}"))
            .await;
    }
}

/// Raw guests must retain legacy bypass while malformed modern hellos never
/// deliver bytes to an upstream, even when the selected host is bypassed.
#[msb_test]
async fn tls_legacy_bypass_and_malformed_hello_matrix() {
    run_tls_legacy_bypass_and_malformed_hello_matrix(false).await;
}

#[msb_test]
async fn tls_legacy_bypass_and_malformed_hello_matrix_ipv6() {
    run_tls_legacy_bypass_and_malformed_hello_matrix(true).await;
}

async fn run_tls_legacy_bypass_and_malformed_hello_matrix(ipv6: bool) {
    let listener = TcpListener::bind(if ipv6 { "[::1]:0" } else { "127.0.0.1:0" })
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let workers: Arc<std::sync::Mutex<Vec<JoinHandle<()>>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let accept_workers = Arc::clone(&workers);
    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let tx = tx.clone();
            let worker = tokio::spawn(async move {
                let mut received = Vec::new();
                let read = async {
                    let mut buf = [0; 16384];
                    loop {
                        let length = match stream.read(&mut buf).await {
                            Ok(0) => break,
                            Ok(length) => length,
                            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => break,
                            Err(error) => panic!("fixture read: {error}"),
                        };
                        received.extend_from_slice(&buf[..length]);
                        if stream.write_all(&buf[..length]).await.is_err() {
                            break;
                        }
                    }
                };
                let _ = tokio::time::timeout(Duration::from_secs(8), read).await;
                let _ = tx.send(received);
            });
            accept_workers.lock().unwrap().push(worker);
        }
    });
    let name = if ipv6 {
        "tls-raw-hello-matrix-v6"
    } else {
        "tls-raw-hello-matrix"
    };
    let sb = Sandbox::builder(name)
        .image("ghcr.io/superradcompany/ci/python:3.12-alpine")
        .cpus(1)
        .memory(256)
        .replace()
        .network(|n| {
            n.policy(NetworkPolicy::allow_all())
                .interface(probe_interface(ipv6))
                .tls(|t| {
                    t.intercepted_ports(vec![port])
                        .bypass("host.microsandbox.internal")
                        .bypass(if ipv6 { IPV6_GATEWAY } else { "172.30.255.1" })
                })
        })
        .create()
        .await
        .expect("raw probe sandbox");
    sb.fs()
        .write(
            "/tmp/tls_raw_probe.py",
            include_str!("../fixtures/tls_raw_probe.py"),
        )
        .await
        .unwrap();

    // Run legacy cases first (each drains its echoed request), then malformed cases.
    for (kind, named) in [
        ("legacy", false),
        ("legacy", true),
        ("duplicate-extension", true),
        ("duplicate-name", true),
        ("truncated-name", true),
    ] {
        for fragmented in [false, true] {
            let label = format!("{kind}/sni={named}/fragmented={fragmented}");
            let out = sb
                .shell(format!(
                    "python3 /tmp/tls_raw_probe.py {port} {} {} {kind} {}",
                    u8::from(named),
                    u8::from(fragmented),
                    u8::from(ipv6)
                ))
                .await
                .unwrap();
            assert!(
                out.status().success,
                "{label}: {} {}",
                out.stdout().unwrap_or_default(),
                out.stderr().unwrap_or_default()
            );
            if kind == "legacy" {
                let received = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                    .await
                    .expect("legacy upstream deadline")
                    .expect("raw fixture closed");
                assert!(!received.is_empty(), "{label}: no upstream bytes");
                assert_eq!(
                    out.stdout().unwrap().trim(),
                    format!("forwarded {}", received.len()),
                    "{label}"
                );
            } else {
                assert_eq!(out.stdout().unwrap().trim(), "blocked", "{label}");
            }
        }
    }

    teardown(sb, name).await;
    server.abort();
    let _ = server.await;
    let pending = std::mem::take(&mut *workers.lock().unwrap());
    for worker in pending {
        tokio::time::timeout(Duration::from_secs(5), worker)
            .await
            .expect("raw upstream worker timed out")
            .expect("raw upstream worker panicked");
    }
    while let Ok(received) = rx.try_recv() {
        assert!(
            received.is_empty(),
            "malformed TLS reached upstream ({} bytes)",
            received.len()
        );
    }
}
