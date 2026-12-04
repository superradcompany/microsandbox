//! Drive complete TLS handshakes over Unix sockets with the guest trusting its original CA.
#![cfg(all(unix, feature = "jailed-tls-responder"))]

use std::{io, net::SocketAddr, sync::Arc};

use microsandbox_network::{
    host_resources::{PreparedInterceptCa, PreparedNetworkResources, denial::TlsDenyResponder},
    identity::generate_dedicated_ca,
};
use microsandbox_types::{HttpConfig, HttpDenyResponseFormat, TlsConfig};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio_rustls::TlsConnector;

fn pair(http: HttpConfig, bypass: &[&str]) -> (TlsDenyResponder, TlsConnector) {
    let (cert, key) = generate_dedicated_ca().unwrap();
    let host = PreparedNetworkResources {
        routes: Default::default(),
        nameservers: Vec::new(),
        native_roots: Vec::new(),
        extra_roots: Default::default(),
        intercept_ca: Some(PreparedInterceptCa {
            certificate: cert.as_bytes().to_owned(),
            key: key.as_bytes().to_owned(),
        }),
    };
    let (_, signer) = host.split_for_jail([9; 16]).unwrap();
    let tls = TlsConfig {
        enabled: true,
        bypass: bypass.iter().map(|s| s.to_string()).collect(),
        ..Default::default()
    };
    let responder = TlsDenyResponder::new(signer.unwrap(), &tls, http).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(cert.as_bytes()).unwrap())
        .unwrap();
    let client = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (responder, TlsConnector::from(Arc::new(client)))
}

async fn exchange(
    responder: TlsDenyResponder,
    connector: TlsConnector,
    dst: SocketAddr,
    name: &'static str,
    request: &[u8],
) -> io::Result<Vec<u8>> {
    let (server, guest) = UnixStream::pair()?;
    let (served, observed) = tokio::join!(responder.serve(dst, server), async {
        let mut tls = connector
            .connect(ServerName::try_from(name).unwrap(), guest)
            .await?;
        // Split the first line so the server cannot treat one TLS record as one request.
        let cut = request.len() / 2;
        tls.write_all(&request[..cut]).await?;
        tls.flush().await?;
        tls.write_all(&request[cut..]).await?;
        tls.flush().await?;
        let mut reply = Vec::new();
        match tls.read_to_end(&mut reply).await {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && reply.is_empty() => {}
            Err(e) => return Err(e),
            Ok(_) => {}
        }
        Ok(reply)
    });
    served?;
    observed
}

#[tokio::test]
async fn verified_https_denial_matches_direct_wire_bytes() {
    let dst = "192.0.2.1:443".parse().unwrap();
    for (format, name) in [
        (HttpDenyResponseFormat::Json, "blocked.test"),
        (HttpDenyResponseFormat::Text, "192.0.2.1"),
    ] {
        let http = HttpConfig {
            deny_response_format: format,
            deny_message: Some("blocked {host}".into()),
            network_deny_message: Some("denied by operator".into()),
            ..Default::default()
        };
        let (h, c) = pair(http, &[]);
        let output = exchange(
            h,
            c,
            dst,
            name,
            b"GET / HTTP/1.1\r\nHost: injected.test\r\n\r\n",
        )
        .await
        .unwrap();
        let expected = match format {
            HttpDenyResponseFormat::Json => {
                microsandbox_network::http_deny::json_http_forbidden_response(
                    "denied by operator",
                    name,
                )
            }
            HttpDenyResponseFormat::Text => {
                microsandbox_network::http_deny::http_forbidden_response(&format!("blocked {name}"))
            }
        };
        assert_eq!(output, expected);
    }
}

#[tokio::test]
async fn bypass_disabled_response_and_unintercepted_ports_do_not_terminate_tls() {
    for (enabled, port, name) in [
        (true, 443, "bypass.test"),
        (true, 443, "sub.bypass.test"),
        (false, 443, "blocked.test"),
        (true, 8443, "blocked.test"),
    ] {
        let (h, c) = pair(
            HttpConfig {
                deny_response: enabled,
                ..Default::default()
            },
            &["*.BYPASS.TEST."],
        );
        let dst = SocketAddr::from(([192, 0, 2, 1], port));
        assert!(
            exchange(h, c, dst, name, b"GET / HTTP/1.1\r\n\r\n")
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn non_http_and_broken_tls_do_not_return_a_policy_page() {
    let (h, c) = pair(Default::default(), &[]);
    let dst = "192.0.2.1:443".parse().unwrap();
    assert!(
        exchange(h, c, dst, "blocked.test", b"EHLO server\r\n")
            .await
            .unwrap()
            .is_empty()
    );
    let (h, _) = pair(Default::default(), &[]);
    let (server, mut guest) = UnixStream::pair().unwrap();
    guest.write_all(b"not a TLS handshake").await.unwrap();
    guest.shutdown().await.unwrap();
    assert!(h.serve(dst, server).await.is_err());
    let mut bytes = Vec::new();
    let _ = guest.read_to_end(&mut bytes).await;
    assert!(!bytes.windows(3).any(|w| w == b"403"));
}

#[tokio::test]
async fn saturated_responder_closes_only_the_excess_stream_and_recovers() {
    use std::{
        future::{Future, poll_fn},
        task::Poll,
    };

    let (responder, client) = pair(Default::default(), &[]);
    let dst = "192.0.2.1:443".parse().unwrap();
    let mut stalled = Vec::new();
    for _ in 0..32 {
        let (server, guest) = UnixStream::pair().unwrap();
        let mut pending = Box::pin(responder.serve(dst, server));
        // Poll until the slot has actually been claimed; do not rely on sleeps or task order.
        poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        stalled.push((pending, guest));
    }
    let (server, mut excess) = UnixStream::pair().unwrap();
    assert_eq!(
        responder.serve(dst, server).await.unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(excess.read(&mut [0u8; 1]).await.unwrap(), 0);
    drop(stalled);
    let reply = exchange(
        responder,
        client,
        dst,
        "blocked.test",
        b"GET / HTTP/1.1\r\n\r\n",
    )
    .await
    .unwrap();
    assert!(reply.starts_with(b"HTTP/1.1 403"));
}
