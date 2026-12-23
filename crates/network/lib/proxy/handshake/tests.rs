//! Unit tests for sans-I/O proxy handshakes.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str;

use super::{
    ProxyHandshake, ProxyHandshakeOutcome, ProxyHandshakeTarget, decode_socks5_udp_datagram,
    encode_socks5_udp_datagram,
};
use crate::proxy::http_connect::ResolvedHttpConnectCredentials;
use crate::proxy::socks::ResolvedSocks5Credentials;
use crate::proxy::types::ResolvedOutboundProxy;

#[test]
fn http_connect_handshake_handles_auth_1xx_and_trailing_bytes() {
    let proxy = ResolvedOutboundProxy::HttpConnect {
        address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
        credentials: Some(ResolvedHttpConnectCredentials::new("alice", "s3cr3t")),
    };

    let target = ProxyHandshakeTarget::from_host_port("api.github.com", 443);
    let (mut hs, initial) = ProxyHandshake::new(&proxy, target).unwrap();
    let req_str = str::from_utf8(&initial).unwrap();
    assert!(req_str.starts_with("CONNECT api.github.com:443 HTTP/1.1\r\n"));
    assert!(req_str.contains("Proxy-Authorization: Basic "));

    assert_eq!(
        hs.feed(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 ")
            .unwrap(),
        ProxyHandshakeOutcome::NeedMore
    );
    assert_eq!(
        hs.feed(b"Connection Established\r\n\r\nHELLO").unwrap(),
        ProxyHandshakeOutcome::Connected {
            trailing: b"HELLO".to_vec(),
            bound: None,
        }
    );
}

#[test]
fn http_connect_407_maps_to_permission_denied() {
    let proxy = ResolvedOutboundProxy::HttpConnect {
        address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
        credentials: None,
    };
    let (mut hs, _) = ProxyHandshake::new(
        &proxy,
        ProxyHandshakeTarget::from_host_port("example.com", 80),
    )
    .unwrap();
    let err = hs
        .feed(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
}

#[test]
fn socks4a_handshake_sends_domain_and_accepts_grant() {
    let proxy = ResolvedOutboundProxy::Socks4 {
        address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1080),
        user_id: Some("msb".to_owned()),
    };
    let (mut hs, initial) = ProxyHandshake::new(
        &proxy,
        ProxyHandshakeTarget::from_host_port("example.com", 443),
    )
    .unwrap();
    assert_eq!(&initial[..8], &[0x04, 0x01, 0x01, 0xbb, 0, 0, 0, 1]);
    assert!(initial.ends_with(b"msb\0example.com\0"));

    assert_eq!(
        hs.feed(&[0x00, 0x5a, 0, 0]).unwrap(),
        ProxyHandshakeOutcome::NeedMore
    );
    assert_eq!(
        hs.feed(&[0, 0, 0, 0, 0xde, 0xad]).unwrap(),
        ProxyHandshakeOutcome::Connected {
            trailing: vec![0xde, 0xad],
            bound: None,
        }
    );
}

#[test]
fn socks5_handshake_authenticates_and_connects_domain() {
    let proxy = ResolvedOutboundProxy::Socks5 {
        address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1080),
        credentials: Some(ResolvedSocks5Credentials::new("user", "pass")),
    };
    let (mut hs, greeting) = ProxyHandshake::new(
        &proxy,
        ProxyHandshakeTarget::from_host_port("api.openai.com", 443),
    )
    .unwrap();
    assert_eq!(greeting, vec![0x05, 0x02, 0x00, 0x02]);

    let ProxyHandshakeOutcome::Send(auth) = hs.feed(&[0x05, 0x02]).unwrap() else {
        panic!("expected username/password auth frame");
    };
    assert_eq!(auth, b"\x01\x04user\x04pass");

    let ProxyHandshakeOutcome::Send(cmd) = hs.feed(&[0x01, 0x00]).unwrap() else {
        panic!("expected SOCKS5 CONNECT command");
    };
    assert_eq!(&cmd[..5], &[0x05, 0x01, 0x00, 0x03, 14]);

    let reply = [0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90, b'O', b'K'];
    assert_eq!(
        hs.feed(&reply).unwrap(),
        ProxyHandshakeOutcome::Connected {
            trailing: b"OK".to_vec(),
            bound: Some(ProxyHandshakeTarget::Socket(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                8080,
            ))),
        }
    );
}

#[test]
fn socks5_udp_associate_negotiates_auth_and_returns_relay_address() {
    let proxy = ResolvedOutboundProxy::Socks5 {
        address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1080),
        credentials: Some(ResolvedSocks5Credentials::new("alice", "pw")),
    };
    let (mut hs, greeting) = ProxyHandshake::new_socks5_udp_associate(&proxy).unwrap();
    assert_eq!(greeting, vec![0x05, 0x02, 0x00, 0x02]);

    let ProxyHandshakeOutcome::Send(auth) = hs.feed(&[0x05, 0x02]).unwrap() else {
        panic!("expected username/password auth frame");
    };
    assert_eq!(auth, b"\x01\x05alice\x02pw");

    let ProxyHandshakeOutcome::Send(cmd) = hs.feed(&[0x01, 0x00]).unwrap() else {
        panic!("expected UDP ASSOCIATE command");
    };
    assert_eq!(cmd, vec![0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);

    let reply = [0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x27, 0x10];
    assert_eq!(
        hs.feed(&reply).unwrap(),
        ProxyHandshakeOutcome::Connected {
            trailing: Vec::new(),
            bound: Some(ProxyHandshakeTarget::Socket(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                10000,
            ))),
        }
    );
}

#[test]
fn socks5_udp_datagram_round_trips_ipv4_ipv6_and_domain() {
    let targets = [
        ProxyHandshakeTarget::Socket(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            53,
        )),
        ProxyHandshakeTarget::Socket(SocketAddr::new(
            IpAddr::V6("2001:4860:4860::8888".parse().unwrap()),
            53,
        )),
        ProxyHandshakeTarget::Domain {
            host: "dns.example.com".to_owned(),
            port: 5353,
        },
    ];

    for target in targets {
        let encoded = encode_socks5_udp_datagram(&target, b"ping").unwrap();
        let (decoded_target, payload) = decode_socks5_udp_datagram(&encoded).unwrap();
        assert_eq!(decoded_target, target);
        assert_eq!(payload, b"ping");
    }

    let mut fragmented =
        encode_socks5_udp_datagram(&ProxyHandshakeTarget::from_host_port("1.1.1.1", 53), b"x")
            .unwrap();
    fragmented[2] = 0x01;
    assert!(decode_socks5_udp_datagram(&fragmented).is_err());
}
