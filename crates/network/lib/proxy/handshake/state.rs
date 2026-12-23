//! Shared sans-I/O proxy handshake types and protocol dispatch.

use std::io;
use std::mem;
use std::net::{IpAddr, SocketAddr};

use super::http_connect::HttpConnectHandshake;
use super::socks4::Socks4Handshake;
use super::socks5::{Socks5Command, Socks5Handshake};
use crate::proxy::socks::Socks5ReplyAddress;
use crate::proxy::types::ResolvedOutboundProxy;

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

enum HandshakeState {
    HttpConnect(HttpConnectHandshake),
    Socks4(Socks4Handshake),
    Socks5(Socks5Handshake),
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

    pub(super) fn authority(&self) -> String {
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
        let (state, initial) = match proxy {
            ResolvedOutboundProxy::HttpConnect { credentials, .. } => {
                let (hs, bytes) = HttpConnectHandshake::start(credentials.as_ref(), &target);
                (HandshakeState::HttpConnect(hs), bytes)
            }
            ResolvedOutboundProxy::Socks4 { user_id, .. } => {
                let (hs, bytes) = Socks4Handshake::start(user_id.as_deref(), &target)?;
                (HandshakeState::Socks4(hs), bytes)
            }
            ResolvedOutboundProxy::Socks5 { credentials, .. } => {
                let (hs, bytes) =
                    Socks5Handshake::start(credentials.as_ref(), Socks5Command::Connect(target))?;
                (HandshakeState::Socks5(hs), bytes)
            }
        };

        Ok((
            Self {
                state,
                buffer: Vec::new(),
            },
            initial,
        ))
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

        let (hs, initial) = Socks5Handshake::start(
            credentials.as_ref(),
            Socks5Command::UdpAssociate {
                bind_ipv6: address.is_ipv6(),
            },
        )?;

        Ok((
            Self {
                state: HandshakeState::Socks5(hs),
                buffer: Vec::new(),
            },
            initial,
        ))
    }

    /// Feed bytes received from the proxy connection and return the next handshake action.
    pub fn feed(&mut self, bytes: &[u8]) -> io::Result<ProxyHandshakeOutcome> {
        self.buffer.extend_from_slice(bytes);

        let outcome = match &mut self.state {
            HandshakeState::HttpConnect(hs) => hs.advance(&mut self.buffer)?,
            HandshakeState::Socks4(hs) => hs.advance(&mut self.buffer)?,
            HandshakeState::Socks5(hs) => hs.advance(&mut self.buffer)?,
            HandshakeState::Done(bound) => {
                return Ok(ProxyHandshakeOutcome::Connected {
                    trailing: mem::take(&mut self.buffer),
                    bound: bound.clone(),
                });
            }
        };

        if let ProxyHandshakeOutcome::Connected { bound, .. } = &outcome {
            self.state = HandshakeState::Done(bound.clone());
        }

        Ok(outcome)
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl From<Socks5ReplyAddress> for ProxyHandshakeTarget {
    fn from(address: Socks5ReplyAddress) -> Self {
        match address {
            Socks5ReplyAddress::Socket(addr) => Self::Socket(addr),
            Socks5ReplyAddress::Domain { name, port } => Self::Domain { host: name, port },
        }
    }
}

impl From<&ProxyHandshakeTarget> for Socks5ReplyAddress {
    fn from(target: &ProxyHandshakeTarget) -> Self {
        match target {
            ProxyHandshakeTarget::Socket(addr) => Self::Socket(*addr),
            ProxyHandshakeTarget::Domain { host, port } => Self::Domain {
                name: host.clone(),
                port: *port,
            },
        }
    }
}
