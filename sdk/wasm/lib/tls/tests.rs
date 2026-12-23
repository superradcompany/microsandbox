//! Unit tests for the pure-Rust sans-I/O TLS MITM engine and secret enforcement.

use std::io::{Cursor, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use microsandbox_network::config::HttpConfig;
use microsandbox_network::secrets::config::{
    HostPattern, SecretEntry, SecretSubstitution, SecretsConfig,
};
use microsandbox_network::shared::{ResolvedHostnameFamily, SharedState};
use microsandbox_types::{SecretViolationAction, TlsConfig};
use rcgen::CertificateParams;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use zeroize::Zeroizing;

use super::ca::{P256KeyPair, offset_from_unix, random_serial_number};
use super::engine::TlsEngine;
use super::stream::{TlsMitmAction, WasmTlsMitmStream, drain_tls, read_plaintext};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn test_upstream_server(domain: &str) -> (ServerConnection, String) {
    let mut params = CertificateParams::new(vec![domain.to_owned()]).unwrap();
    params.serial_number = Some(random_serial_number());
    let now = Utc::now().timestamp();
    params.not_before = offset_from_unix(now - 60).unwrap();
    params.not_after = offset_from_unix(now + 3600).unwrap();
    let key = P256KeyPair::generate();
    let cert = params.self_signed(&key).unwrap();
    let pem = cert.pem();
    let server_cfg = ServerConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            key.to_rustls_private_key().unwrap(),
        )
        .unwrap();
    (ServerConnection::new(Arc::new(server_cfg)).unwrap(), pem)
}

fn test_guest_client(ca_pem: &str, domain: &str) -> ClientConnection {
    let mut roots = RootCertStore::empty();
    let mut cursor = Cursor::new(ca_pem.as_bytes());
    for cert in CertificateDer::pem_reader_iter(&mut cursor) {
        roots.add(cert.unwrap()).unwrap();
    }
    let client_cfg = ClientConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    ClientConnection::new(
        Arc::new(client_cfg),
        ServerName::try_from(domain.to_owned()).unwrap(),
    )
    .unwrap()
}

fn pump_mitm_round(
    guest: &mut ClientConnection,
    mitm: &mut WasmTlsMitmStream,
    upstream: &mut ServerConnection,
    upstream_received: &mut Vec<u8>,
    guest_received: &mut Vec<u8>,
) -> TlsMitmAction {
    let mut last_action = TlsMitmAction::Allow;

    for _ in 0..8 {
        let mut progressed = false;

        // Guest -> MITM
        let mut g_out = Vec::new();
        drain_tls(guest, "guest", &mut g_out).unwrap();
        if !g_out.is_empty() {
            progressed = true;
            let step = mitm.feed_guest_tls_inner(&g_out).unwrap();
            last_action = step.action;
            if !step.to_guest.is_empty() {
                let mut c = Cursor::new(&step.to_guest);
                while (c.position() as usize) < step.to_guest.len() {
                    if guest.read_tls(&mut c).unwrap() == 0 {
                        break;
                    }
                    guest.process_new_packets().unwrap();
                    read_plaintext(guest.reader(), guest_received).unwrap();
                }
            }
            if !step.to_upstream.is_empty() {
                let mut c = Cursor::new(&step.to_upstream);
                while (c.position() as usize) < step.to_upstream.len() {
                    if upstream.read_tls(&mut c).unwrap() == 0 {
                        break;
                    }
                    upstream.process_new_packets().unwrap();
                    read_plaintext(upstream.reader(), upstream_received).unwrap();
                }
            }
        }

        // Upstream -> MITM
        let mut u_out = Vec::new();
        drain_tls(upstream, "upstream", &mut u_out).unwrap();
        if !u_out.is_empty() {
            progressed = true;
            let step = mitm.feed_upstream_tls_inner(&u_out).unwrap();
            if !step.to_upstream.is_empty() {
                let mut c = Cursor::new(&step.to_upstream);
                upstream.read_tls(&mut c).unwrap();
                upstream.process_new_packets().unwrap();
                read_plaintext(upstream.reader(), upstream_received).unwrap();
            }
            if !step.to_guest.is_empty() {
                let mut c = Cursor::new(&step.to_guest);
                guest.read_tls(&mut c).unwrap();
                guest.process_new_packets().unwrap();
                read_plaintext(guest.reader(), guest_received).unwrap();
            }
        }

        if !progressed {
            break;
        }
    }

    last_action
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[test]
fn tls_mitm_substitutes_secret_for_allowed_host_and_blocks_unauthorized_host() {
    let (mut allowed_upstream, allowed_pem) = test_upstream_server("api.allowed.test");
    let (mut evil_upstream, evil_pem) = test_upstream_server("evil.test");

    let tls_cfg = TlsConfig {
        enabled: true,
        verify_upstream: true,
        ..TlsConfig::default()
    };
    let engine = TlsEngine::new(tls_cfg, &[allowed_pem, evil_pem]).unwrap();
    assert!(engine.should_intercept(Some("api.allowed.test"), 443));
    assert!(!engine.should_intercept(Some("api.allowed.test"), 80));

    let shared = Arc::new(SharedState::new(1));
    shared.set_gateway_ips(Some(Ipv4Addr::new(10, 0, 2, 2)), None);
    shared.set_http_config(HttpConfig::default());
    let allowed_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let evil_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35));
    shared.cache_resolved_hostname(
        "api.allowed.test",
        ResolvedHostnameFamily::Ipv4,
        [allowed_ip],
        Duration::from_secs(60),
    );
    shared.cache_resolved_hostname(
        "evil.test",
        ResolvedHostnameFamily::Ipv4,
        [evil_ip],
        Duration::from_secs(60),
    );

    let secrets_cfg = SecretsConfig {
        passthrough_hosts: None,
        secrets: vec![SecretEntry {
            env_var: "API_KEY".to_owned(),
            placeholder: "$MSB_SECRET_API_KEY".to_owned(),
            value: Zeroizing::new("sk-live-real-secret-999".to_owned()),
            source: None,
            allowed_hosts: vec![HostPattern::Exact("api.allowed.test".to_owned())],
            substitution: SecretSubstitution::default(),
            passthrough_hosts: Vec::new(),
            violation_action: None,
            require_tls_identity: true,
        }],
        violation_action: SecretViolationAction::Block,
    };

    // 1. Allowed host receives substituted secret over verified TLS.
    let mut mitm = engine
        .open_stream(
            "api.allowed.test",
            allowed_ip,
            &secrets_cfg,
            Arc::clone(&shared),
        )
        .unwrap();
    let init_up = mitm.take_initial_upstream_bytes();
    let mut c = Cursor::new(&init_up);
    allowed_upstream.read_tls(&mut c).unwrap();
    allowed_upstream.process_new_packets().unwrap();

    let mut guest = test_guest_client(engine.ca_cert_pem(), "api.allowed.test");
    guest
        .writer()
        .write_all(
            b"GET /v1/models HTTP/1.1\r\nHost: api.allowed.test\r\nAuthorization: Bearer $MSB_SECRET_API_KEY\r\n\r\n",
        )
        .unwrap();

    let mut up_rx = Vec::new();
    let mut g_rx = Vec::new();
    let action = pump_mitm_round(
        &mut guest,
        &mut mitm,
        &mut allowed_upstream,
        &mut up_rx,
        &mut g_rx,
    );
    assert_eq!(action, TlsMitmAction::Allow);
    assert_eq!(action.as_str(), "allow");
    let up_text = String::from_utf8(up_rx).unwrap();
    assert!(
        up_text.contains("Bearer sk-live-real-secret-999"),
        "got: {up_text}"
    );
    assert!(!up_text.contains("$MSB_SECRET_API_KEY"));

    // Upstream replies over TLS and guest receives it decrypted cleanly.
    allowed_upstream
        .writer()
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
        .unwrap();
    let mut up_rx2 = Vec::new();
    pump_mitm_round(
        &mut guest,
        &mut mitm,
        &mut allowed_upstream,
        &mut up_rx2,
        &mut g_rx,
    );
    assert!(String::from_utf8(g_rx).unwrap().ends_with("OK"));

    // 2. Unauthorized host is blocked inside TLS with 403 and never receives secret.
    let mut evil_mitm = engine
        .open_stream("evil.test", evil_ip, &secrets_cfg, Arc::clone(&shared))
        .unwrap();
    let init_evil = evil_mitm.take_initial_upstream_bytes();
    let mut c2 = Cursor::new(&init_evil);
    evil_upstream.read_tls(&mut c2).unwrap();
    evil_upstream.process_new_packets().unwrap();

    let mut evil_guest = test_guest_client(engine.ca_cert_pem(), "evil.test");
    evil_guest
        .writer()
        .write_all(
            b"GET /steal HTTP/1.1\r\nHost: evil.test\r\nAuthorization: Bearer $MSB_SECRET_API_KEY\r\n\r\n",
        )
        .unwrap();

    let mut evil_up_rx = Vec::new();
    let mut evil_g_rx = Vec::new();
    let evil_action = pump_mitm_round(
        &mut evil_guest,
        &mut evil_mitm,
        &mut evil_upstream,
        &mut evil_up_rx,
        &mut evil_g_rx,
    );
    assert_eq!(
        evil_action,
        TlsMitmAction::Violation(SecretViolationAction::Block)
    );
    assert_eq!(evil_action.as_str(), "block");
    assert!(
        evil_up_rx.is_empty(),
        "secret must never reach unauthorized upstream"
    );
    let deny_text = String::from_utf8(evil_g_rx).unwrap();
    assert!(
        deny_text.starts_with("HTTP/1.1 403"),
        "expected 403 deny, got: {deny_text}"
    );
}
