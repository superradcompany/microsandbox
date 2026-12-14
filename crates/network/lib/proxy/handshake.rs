//! Sans-I/O client handshake state machine for HTTP CONNECT, SOCKS4, and SOCKS5 proxies.
//!
//! Covers TCP `CONNECT` across HTTP CONNECT, SOCKS4/4a, and SOCKS5 as well as RFC 1928
//! SOCKS5 `UDP ASSOCIATE` and UDP datagram framing over any byte stream (including browser
//! Wisp WebSocket tunnels on `wasm32`).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::http_connect::{
    CONNECT_RESPONSE_HEADER_LIMIT, HttpConnectProtocol, ResolvedHttpConnectCredentials,
};
use super::socks::{ResolvedSocks5Credentials, Socks5Protocol, Socks5ReplyAddress};
use super::types::ResolvedOutboundProxy;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Target endpoint requested through an outbound proxy tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyHandshakeTarget {
    /// Direct IPv4 or IPv6 socket address.
    Socket(SocketAddr),

    /// Hostname and port (used when DNS resolution happens at or behind the proxy).
    Domain {
        /// Target hostname.
        host: String,
        /// Target port.
        port: u16,
    },
}

/// Outcome produced after feeding bytes received from the proxy into [`ProxyHandshake`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyHandshakeOutcome {
    /// More response bytes are needed from the proxy before advancing.
    NeedMore,

    /// Handshake advanced; send these bytes to the proxy and continue feeding replies.
    Send(Vec<u8>),

    /// Tunnel or UDP association established.
    Connected {
        /// Extra bytes already read from the proxy connection past the handshake frame.
        trailing: Vec<u8>,
        /// Bound relay endpoint returned by SOCKS5 (`UDP ASSOCIATE` / `CONNECT`).
        ///
        /// For `UDP ASSOCIATE`, when the IP is unspecified (`0.0.0.0` or `::`), callers
        /// should substitute the proxy's control-plane host address.
        bound: Option<ProxyHandshakeTarget>,
    },
}

/// Stateful sans-I/O client handshake for HTTP CONNECT, SOCKS4/4a, and SOCKS5 (TCP + UDP).
pub struct ProxyHandshake {
    state: HandshakeState,
    buffer: Vec<u8>,
}

enum Socks5Command {
    Connect(ProxyHandshakeTarget),
    UdpAssociate { bind_ipv6: bool },
}

enum HandshakeState {
    HttpConnect {
        has_credentials: bool,
        total_header_bytes: usize,
    },
    Socks4,
    Socks5Method {
        credentials: Option<ResolvedSocks5Credentials>,
        command: Socks5Command,
    },
    Socks5Auth {
        command: Socks5Command,
    },
    Socks5CommandReply,
    Done(Option<ProxyHandshakeTarget>),
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl ProxyHandshakeTarget {
    /// Parse a target host (IP literal or domain name) and port.
    pub fn from_host_port(host: impl Into<String>, port: u16) -> Self {
        let host = host.into();
        if let Ok(ip) = host.parse::<IpAddr>() {
            Self::Socket(SocketAddr::new(ip, port))
        } else {
            Self::Domain { host, port }
        }
    }

    fn authority(&self) -> String {
        match self {
            Self::Socket(addr) => addr.to_string(),
            Self::Domain { host, port } => format!("{host}:{port}"),
        }
    }
}

impl ProxyHandshake {
    /// Start a TCP proxy handshake and return the state machine plus initial client bytes.
    pub fn new(
        proxy: &ResolvedOutboundProxy,
        target: ProxyHandshakeTarget,
    ) -> io::Result<(Self, Vec<u8>)> {
        match proxy {
            ResolvedOutboundProxy::HttpConnect { credentials, .. } => {
                Self::start_http_connect(credentials.as_ref(), &target)
            }
            ResolvedOutboundProxy::Socks4 { user_id, .. } => {
                Self::start_socks4(user_id.as_deref(), &target)
            }
            ResolvedOutboundProxy::Socks5 { credentials, .. } => {
                Self::start_socks5(credentials.as_ref(), Socks5Command::Connect(target))
            }
        }
    }

    /// Start a SOCKS5 `UDP ASSOCIATE` (`CMD=0x03`) handshake and return the state machine
    /// plus initial client greeting bytes.
    pub fn new_socks5_udp_associate(proxy: &ResolvedOutboundProxy) -> io::Result<(Self, Vec<u8>)> {
        let ResolvedOutboundProxy::Socks5 {
            address,
            credentials,
        } = proxy
        else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "outbound proxy does not support SOCKS5 UDP relay",
            ));
        };

        Self::start_socks5(
            credentials.as_ref(),
            Socks5Command::UdpAssociate {
                bind_ipv6: address.is_ipv6(),
            },
        )
    }

    /// Feed bytes received from the proxy connection and return the next handshake action.
    pub fn feed(&mut self, bytes: &[u8]) -> io::Result<ProxyHandshakeOutcome> {
        self.buffer.extend_from_slice(bytes);

        match &mut self.state {
            HandshakeState::HttpConnect {
                has_credentials,
                total_header_bytes,
            } => {
                let has_creds = *has_credentials;
                let mut total = *total_header_bytes;
                let outcome = advance_http_connect(&mut self.buffer, &mut total, has_creds)?;
                *total_header_bytes = total;
                if matches!(outcome, ProxyHandshakeOutcome::Connected { .. }) {
                    self.state = HandshakeState::Done(None);
                }
                Ok(outcome)
            }
            HandshakeState::Socks4 => {
                let outcome = advance_socks4(&mut self.buffer)?;
                if matches!(outcome, ProxyHandshakeOutcome::Connected { .. }) {
                    self.state = HandshakeState::Done(None);
                }
                Ok(outcome)
            }
            HandshakeState::Socks5Method { .. } => self.advance_socks5_method(),
            HandshakeState::Socks5Auth { .. } => self.advance_socks5_auth(),
            HandshakeState::Socks5CommandReply => {
                let Some(bound) = parse_socks5_command_reply(&mut self.buffer)? else {
                    return Ok(ProxyHandshakeOutcome::NeedMore);
                };
                let target = reply_address_to_target(bound);
                self.state = HandshakeState::Done(Some(target.clone()));
                Ok(ProxyHandshakeOutcome::Connected {
                    trailing: std::mem::take(&mut self.buffer),
                    bound: Some(target),
                })
            }
            HandshakeState::Done(bound) => Ok(ProxyHandshakeOutcome::Connected {
                trailing: std::mem::take(&mut self.buffer),
                bound: bound.clone(),
            }),
        }
    }

    fn start_http_connect(
        credentials: Option<&ResolvedHttpConnectCredentials>,
        target: &ProxyHandshakeTarget,
    ) -> io::Result<(Self, Vec<u8>)> {
        let authority = target.authority();
        let request = HttpConnectProtocol::build_connect_request(&authority, credentials);

        Ok((
            Self {
                state: HandshakeState::HttpConnect {
                    has_credentials: credentials.is_some(),
                    total_header_bytes: 0,
                },
                buffer: Vec::new(),
            },
            request.as_bytes().to_vec(),
        ))
    }

    fn start_socks4(
        user_id: Option<&str>,
        target: &ProxyHandshakeTarget,
    ) -> io::Result<(Self, Vec<u8>)> {
        let mut request = Vec::with_capacity(64);
        request.push(0x04); // VN = 4
        request.push(0x01); // CD = CONNECT

        match target {
            ProxyHandshakeTarget::Socket(SocketAddr::V4(v4)) => {
                request.extend_from_slice(&v4.port().to_be_bytes());
                request.extend_from_slice(&v4.ip().octets());
                if let Some(uid) = user_id {
                    request.extend_from_slice(uid.as_bytes());
                }
                request.push(0x00);
            }
            ProxyHandshakeTarget::Socket(SocketAddr::V6(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "SOCKS4 proxies do not support IPv6 targets",
                ));
            }
            ProxyHandshakeTarget::Domain { host, port } => {
                if host.is_empty() || host.contains('\0') {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid SOCKS4a target hostname",
                    ));
                }
                request.extend_from_slice(&port.to_be_bytes());
                request.extend_from_slice(&[0, 0, 0, 1]);
                if let Some(uid) = user_id {
                    request.extend_from_slice(uid.as_bytes());
                }
                request.push(0x00);
                request.extend_from_slice(host.as_bytes());
                request.push(0x00);
            }
        }

        Ok((
            Self {
                state: HandshakeState::Socks4,
                buffer: Vec::new(),
            },
            request,
        ))
    }

    fn start_socks5(
        credentials: Option<&ResolvedSocks5Credentials>,
        command: Socks5Command,
    ) -> io::Result<(Self, Vec<u8>)> {
        if let Some(creds) = credentials {
            creds.validate().map_err(io::Error::other)?;
        }

        let initial = match credentials {
            Some(_) => vec![0x05, 0x02, 0x00, 0x02],
            None => vec![0x05, 0x01, 0x00],
        };

        Ok((
            Self {
                state: HandshakeState::Socks5Method {
                    credentials: credentials.cloned(),
                    command,
                },
                buffer: Vec::new(),
            },
            initial,
        ))
    }

    fn advance_socks5_method(&mut self) -> io::Result<ProxyHandshakeOutcome> {
        if self.buffer.len() < 2 {
            return Ok(ProxyHandshakeOutcome::NeedMore);
        }

        let version = self.buffer[0];
        let method = self.buffer[1];
        self.buffer.drain(..2);

        if version != 0x05 {
            return Err(Socks5Protocol::invalid_response(
                "invalid method-selection version",
            ));
        }

        let state = std::mem::replace(&mut self.state, HandshakeState::Done(None));
        let HandshakeState::Socks5Method {
            credentials,
            command,
        } = state
        else {
            unreachable!();
        };

        match method {
            0x00 => {
                let bytes = encode_socks5_command(&command)?;
                self.state = HandshakeState::Socks5CommandReply;
                Ok(ProxyHandshakeOutcome::Send(bytes))
            }
            0x02 => {
                let Some(creds) = credentials else {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "SOCKS5 proxy requires username/password authentication",
                    ));
                };
                let req = encode_socks5_auth(&creds);
                self.state = HandshakeState::Socks5Auth { command };
                Ok(ProxyHandshakeOutcome::Send(req))
            }
            0xff => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 proxy rejected all offered authentication methods",
            )),
            other => Err(Socks5Protocol::invalid_response(format!(
                "SOCKS5 proxy selected unsupported authentication method {other:#04x}"
            ))),
        }
    }

    fn advance_socks5_auth(&mut self) -> io::Result<ProxyHandshakeOutcome> {
        if self.buffer.len() < 2 {
            return Ok(ProxyHandshakeOutcome::NeedMore);
        }

        let version = self.buffer[0];
        let status = self.buffer[1];
        self.buffer.drain(..2);

        if version != 0x01 {
            return Err(Socks5Protocol::invalid_response(
                "invalid username/password response version",
            ));
        }
        if status != 0x00 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 username/password authentication failed",
            ));
        }

        let state = std::mem::replace(&mut self.state, HandshakeState::Done(None));
        let HandshakeState::Socks5Auth { command } = state else {
            unreachable!();
        };

        let bytes = encode_socks5_command(&command)?;
        self.state = HandshakeState::Socks5CommandReply;
        Ok(ProxyHandshakeOutcome::Send(bytes))
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Encode a guest UDP payload with an RFC 1928 SOCKS5 UDP relay header.
pub fn encode_socks5_udp_datagram(
    target: &ProxyHandshakeTarget,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let address = match target {
        ProxyHandshakeTarget::Socket(addr) => Socks5ReplyAddress::Socket(*addr),
        ProxyHandshakeTarget::Domain { host, port } => Socks5ReplyAddress::Domain {
            name: host.clone(),
            port: *port,
        },
    };
    Socks5Protocol::encode_udp_datagram(&address, payload)
}

/// Decode an RFC 1928 SOCKS5 UDP datagram into its source endpoint and inner payload slice.
pub fn decode_socks5_udp_datagram(datagram: &[u8]) -> io::Result<(ProxyHandshakeTarget, &[u8])> {
    let (offset, address) = Socks5Protocol::decode_udp_header(datagram)?;
    Ok((reply_address_to_target(address), &datagram[offset..]))
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

fn advance_http_connect(
    buffer: &mut Vec<u8>,
    total_header_bytes: &mut usize,
    has_credentials: bool,
) -> io::Result<ProxyHandshakeOutcome> {
    loop {
        let Some(end_pos) = buffer.windows(4).position(|w| w == b"\r\n\r\n") else {
            if *total_header_bytes + buffer.len() >= CONNECT_RESPONSE_HEADER_LIMIT {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP CONNECT proxy response headers exceeded 8192 bytes",
                ));
            }
            return Ok(ProxyHandshakeOutcome::NeedMore);
        };

        let header_len = end_pos + 4;
        *total_header_bytes += header_len;
        if *total_header_bytes > CONNECT_RESPONSE_HEADER_LIMIT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP CONNECT proxy response headers exceeded 8192 bytes",
            ));
        }

        let status_end = buffer[..header_len]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP CONNECT proxy returned an invalid status line",
                )
            })?;
        let status = HttpConnectProtocol::parse_status_line(&buffer[..status_end])?;
        buffer.drain(..header_len);

        if (100..200).contains(&status) && status != 101 {
            continue;
        }

        if (200..300).contains(&status) {
            return Ok(ProxyHandshakeOutcome::Connected {
                trailing: std::mem::take(buffer),
                bound: None,
            });
        }

        if status == 407 {
            let message = if has_credentials {
                "HTTP CONNECT proxy rejected the supplied credentials (status 407)"
            } else {
                "HTTP CONNECT proxy requires authentication (status 407)"
            };
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, message));
        }

        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("HTTP CONNECT proxy rejected the tunnel with status {status}"),
        ));
    }
}

fn advance_socks4(buffer: &mut Vec<u8>) -> io::Result<ProxyHandshakeOutcome> {
    if buffer.len() < 8 {
        return Ok(ProxyHandshakeOutcome::NeedMore);
    }

    let version = buffer[0];
    let code = buffer[1];
    buffer.drain(..8);

    if version != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SOCKS4 reply version",
        ));
    }

    match code {
        0x5a => Ok(ProxyHandshakeOutcome::Connected {
            trailing: std::mem::take(buffer),
            bound: None,
        }),
        0x5b => Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "SOCKS4 request rejected or failed",
        )),
        0x5c => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SOCKS4 request failed because client is not running identd",
        )),
        0x5d => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SOCKS4 request failed because client user ID could not be confirmed",
        )),
        other => Err(io::Error::other(format!(
            "SOCKS4 proxy returned unknown status {other:#04x}"
        ))),
    }
}

fn encode_socks5_auth(creds: &ResolvedSocks5Credentials) -> Vec<u8> {
    let user = creds.username().as_bytes();
    let pass = creds.password().as_bytes();
    let mut req = Vec::with_capacity(3 + user.len() + pass.len());
    req.push(0x01);
    req.push(user.len() as u8);
    req.extend_from_slice(user);
    req.push(pass.len() as u8);
    req.extend_from_slice(pass);
    req
}

fn encode_socks5_command(command: &Socks5Command) -> io::Result<Vec<u8>> {
    let (cmd_byte, target_owned);
    let target = match command {
        Socks5Command::Connect(target) => {
            cmd_byte = 0x01;
            target
        }
        Socks5Command::UdpAssociate { bind_ipv6 } => {
            cmd_byte = 0x03;
            let unspecified = if *bind_ipv6 {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            };
            target_owned = ProxyHandshakeTarget::Socket(unspecified);
            &target_owned
        }
    };

    let mut request = Vec::with_capacity(32);
    request.extend_from_slice(&[0x05, cmd_byte, 0x00]); // VER=5, CMD, RSV=0

    match target {
        ProxyHandshakeTarget::Socket(addr) => {
            Socks5Protocol::encode_address(&mut request, *addr);
        }
        ProxyHandshakeTarget::Domain { host, port } => {
            let bytes = host.as_bytes();
            if bytes.is_empty() || bytes.len() > u8::MAX as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SOCKS5 domain name must be 1..=255 bytes",
                ));
            }
            request.push(0x03);
            request.push(bytes.len() as u8);
            request.extend_from_slice(bytes);
            request.extend_from_slice(&port.to_be_bytes());
        }
    }

    Ok(request)
}

fn parse_socks5_command_reply(buffer: &mut Vec<u8>) -> io::Result<Option<Socks5ReplyAddress>> {
    if buffer.len() < 4 {
        return Ok(None);
    }

    if buffer[0] != 0x05 || buffer[2] != 0x00 {
        return Err(Socks5Protocol::invalid_response(
            "invalid SOCKS5 command reply",
        ));
    }

    let reply_code = buffer[1];
    let atyp = buffer[3];

    let total_len = match atyp {
        0x01 => 4 + 4 + 2,
        0x04 => 4 + 16 + 2,
        0x03 => {
            if buffer.len() < 5 {
                return Ok(None);
            }
            let domain_len = buffer[4] as usize;
            4 + 1 + domain_len + 2
        }
        _ => {
            return Err(Socks5Protocol::invalid_response(
                "unsupported SOCKS5 address type",
            ));
        }
    };

    if buffer.len() < total_len {
        return Ok(None);
    }

    let frame: Vec<u8> = buffer.drain(..total_len).collect();

    if reply_code != 0x00 {
        return Err(io::Error::other(format!(
            "SOCKS5 proxy command failed: {}",
            Socks5Protocol::reply_message(reply_code)
        )));
    }

    let bound = match atyp {
        0x01 => Socks5ReplyAddress::Socket(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(frame[4], frame[5], frame[6], frame[7])),
            u16::from_be_bytes([frame[8], frame[9]]),
        )),
        0x04 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&frame[4..20]);
            Socks5ReplyAddress::Socket(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(octets)),
                u16::from_be_bytes([frame[20], frame[21]]),
            ))
        }
        0x03 => {
            let len = frame[4] as usize;
            let name = String::from_utf8(frame[5..5 + len].to_vec()).map_err(|_| {
                Socks5Protocol::invalid_response("SOCKS5 reply contains a non-UTF-8 domain")
            })?;
            let port = u16::from_be_bytes([frame[5 + len], frame[6 + len]]);
            Socks5ReplyAddress::Domain { name, port }
        }
        _ => unreachable!(),
    };

    Ok(Some(bound))
}

fn reply_address_to_target(address: Socks5ReplyAddress) -> ProxyHandshakeTarget {
    match address {
        Socks5ReplyAddress::Socket(addr) => ProxyHandshakeTarget::Socket(addr),
        Socks5ReplyAddress::Domain { name, port } => {
            ProxyHandshakeTarget::Domain { host: name, port }
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_connect_handshake_handles_auth_1xx_and_trailing_bytes() {
        let proxy = ResolvedOutboundProxy::HttpConnect {
            address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
            credentials: Some(ResolvedHttpConnectCredentials::new("alice", "s3cr3t")),
        };

        let target = ProxyHandshakeTarget::from_host_port("api.github.com", 443);
        let (mut hs, initial) = ProxyHandshake::new(&proxy, target).unwrap();
        let req_str = std::str::from_utf8(&initial).unwrap();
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
}
