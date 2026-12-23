//! Sans-I/O SOCKS4/4a client handshake.

use std::io;
use std::mem;
use std::net::SocketAddr;

use super::state::{ProxyHandshakeOutcome, ProxyHandshakeTarget};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const SOCKS4_VERSION: u8 = 0x04;
const SOCKS4_CMD_CONNECT: u8 = 0x01;
const SOCKS4_REPLY_VERSION: u8 = 0x00;
const SOCKS4_REPLY_LEN: usize = 8;
const SOCKS4_REPLY_GRANTED: u8 = 0x5a;
const SOCKS4_REPLY_REJECTED: u8 = 0x5b;
const SOCKS4_REPLY_NO_IDENTD: u8 = 0x5c;
const SOCKS4_REPLY_IDENT_MISMATCH: u8 = 0x5d;
const SOCKS4A_PLACEHOLDER_IP: [u8; 4] = [0, 0, 0, 1];

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(super) struct Socks4Handshake;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Socks4Handshake {
    pub(super) fn start(
        user_id: Option<&str>,
        target: &ProxyHandshakeTarget,
    ) -> io::Result<(Self, Vec<u8>)> {
        let mut request = Vec::with_capacity(64);
        request.push(SOCKS4_VERSION);
        request.push(SOCKS4_CMD_CONNECT);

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
                request.extend_from_slice(&SOCKS4A_PLACEHOLDER_IP);
                if let Some(uid) = user_id {
                    request.extend_from_slice(uid.as_bytes());
                }
                request.push(0x00);
                request.extend_from_slice(host.as_bytes());
                request.push(0x00);
            }
        }

        Ok((Self, request))
    }

    pub(super) fn advance(&mut self, buffer: &mut Vec<u8>) -> io::Result<ProxyHandshakeOutcome> {
        if buffer.len() < SOCKS4_REPLY_LEN {
            return Ok(ProxyHandshakeOutcome::NeedMore);
        }

        let version = buffer[0];
        let code = buffer[1];
        buffer.drain(..SOCKS4_REPLY_LEN);

        if version != SOCKS4_REPLY_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SOCKS4 reply version",
            ));
        }

        match code {
            SOCKS4_REPLY_GRANTED => Ok(ProxyHandshakeOutcome::Connected {
                trailing: mem::take(buffer),
                bound: None,
            }),
            SOCKS4_REPLY_REJECTED => Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "SOCKS4 request rejected or failed",
            )),
            SOCKS4_REPLY_NO_IDENTD => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS4 request failed because client is not running identd",
            )),
            SOCKS4_REPLY_IDENT_MISMATCH => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS4 request failed because client user ID could not be confirmed",
            )),
            other => Err(io::Error::other(format!(
                "SOCKS4 proxy returned unknown status {other:#04x}"
            ))),
        }
    }
}
