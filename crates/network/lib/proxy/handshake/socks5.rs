//! Sans-I/O SOCKS5 TCP CONNECT, UDP ASSOCIATE, and UDP datagram framing.

use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::state::{ProxyHandshakeOutcome, ProxyHandshakeTarget};
use crate::proxy::socks::{ResolvedSocks5Credentials, Socks5Protocol, Socks5ReplyAddress};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const SOCKS5_VERSION: u8 = 0x05;
const SOCKS5_RESERVED: u8 = 0x00;
const SOCKS5_AUTH_NONE: u8 = 0x00;
const SOCKS5_AUTH_USERPASS: u8 = 0x02;
const SOCKS5_AUTH_NO_ACCEPTABLE: u8 = 0xff;
const SOCKS5_USERPASS_VERSION: u8 = 0x01;
const SOCKS5_STATUS_OK: u8 = 0x00;
const SOCKS5_CMD_CONNECT: u8 = 0x01;
const SOCKS5_CMD_UDP_ASSOCIATE: u8 = 0x03;
const SOCKS5_ATYP_IPV4: u8 = 0x01;
const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
const SOCKS5_ATYP_IPV6: u8 = 0x04;
const SOCKS5_REPLY_HEADER_LEN: usize = 4;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(super) enum Socks5Command {
    Connect(ProxyHandshakeTarget),
    UdpAssociate { bind_ipv6: bool },
}

pub(super) enum Socks5Handshake {
    Method {
        credentials: Option<ResolvedSocks5Credentials>,
        command: Socks5Command,
    },
    Auth {
        command: Socks5Command,
    },
    CommandReply,
    Done,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Socks5Command {
    fn encode(&self) -> io::Result<Vec<u8>> {
        let (cmd_byte, target_owned);
        let target = match self {
            Self::Connect(target) => {
                cmd_byte = SOCKS5_CMD_CONNECT;
                target
            }
            Self::UdpAssociate { bind_ipv6 } => {
                cmd_byte = SOCKS5_CMD_UDP_ASSOCIATE;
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
        request.extend_from_slice(&[SOCKS5_VERSION, cmd_byte, SOCKS5_RESERVED]);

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
                request.push(SOCKS5_ATYP_DOMAIN);
                request.push(bytes.len() as u8);
                request.extend_from_slice(bytes);
                request.extend_from_slice(&port.to_be_bytes());
            }
        }

        Ok(request)
    }
}

impl Socks5Handshake {
    pub(super) fn start(
        credentials: Option<&ResolvedSocks5Credentials>,
        command: Socks5Command,
    ) -> io::Result<(Self, Vec<u8>)> {
        if let Some(creds) = credentials {
            creds.validate().map_err(io::Error::other)?;
        }

        let initial = match credentials {
            Some(_) => vec![SOCKS5_VERSION, 0x02, SOCKS5_AUTH_NONE, SOCKS5_AUTH_USERPASS],
            None => vec![SOCKS5_VERSION, 0x01, SOCKS5_AUTH_NONE],
        };

        Ok((
            Self::Method {
                credentials: credentials.cloned(),
                command,
            },
            initial,
        ))
    }

    pub(super) fn advance(&mut self, buffer: &mut Vec<u8>) -> io::Result<ProxyHandshakeOutcome> {
        match self {
            Self::Method { .. } => self.advance_method(buffer),
            Self::Auth { .. } => self.advance_auth(buffer),
            Self::CommandReply => {
                let Some(bound) = parse_command_reply(buffer)? else {
                    return Ok(ProxyHandshakeOutcome::NeedMore);
                };
                let target = ProxyHandshakeTarget::from(bound);
                *self = Self::Done;
                Ok(ProxyHandshakeOutcome::Connected {
                    trailing: mem::take(buffer),
                    bound: Some(target),
                })
            }
            Self::Done => Ok(ProxyHandshakeOutcome::Connected {
                trailing: mem::take(buffer),
                bound: None,
            }),
        }
    }

    fn advance_method(&mut self, buffer: &mut Vec<u8>) -> io::Result<ProxyHandshakeOutcome> {
        if buffer.len() < 2 {
            return Ok(ProxyHandshakeOutcome::NeedMore);
        }

        let version = buffer[0];
        let method = buffer[1];
        buffer.drain(..2);

        if version != SOCKS5_VERSION {
            return Err(Socks5Protocol::invalid_response(
                "invalid method-selection version",
            ));
        }

        let state = mem::replace(self, Self::Done);
        let Self::Method {
            credentials,
            command,
        } = state
        else {
            unreachable!();
        };

        match method {
            SOCKS5_AUTH_NONE => {
                let bytes = command.encode()?;
                *self = Self::CommandReply;
                Ok(ProxyHandshakeOutcome::Send(bytes))
            }
            SOCKS5_AUTH_USERPASS => {
                let Some(creds) = credentials else {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "SOCKS5 proxy requires username/password authentication",
                    ));
                };
                let req = encode_auth(&creds);
                *self = Self::Auth { command };
                Ok(ProxyHandshakeOutcome::Send(req))
            }
            SOCKS5_AUTH_NO_ACCEPTABLE => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 proxy rejected all offered authentication methods",
            )),
            other => Err(Socks5Protocol::invalid_response(format!(
                "SOCKS5 proxy selected unsupported authentication method {other:#04x}"
            ))),
        }
    }

    fn advance_auth(&mut self, buffer: &mut Vec<u8>) -> io::Result<ProxyHandshakeOutcome> {
        if buffer.len() < 2 {
            return Ok(ProxyHandshakeOutcome::NeedMore);
        }

        let version = buffer[0];
        let status = buffer[1];
        buffer.drain(..2);

        if version != SOCKS5_USERPASS_VERSION {
            return Err(Socks5Protocol::invalid_response(
                "invalid username/password response version",
            ));
        }
        if status != SOCKS5_STATUS_OK {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 username/password authentication failed",
            ));
        }

        let state = mem::replace(self, Self::Done);
        let Self::Auth { command } = state else {
            unreachable!();
        };

        let bytes = command.encode()?;
        *self = Self::CommandReply;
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
    let address = Socks5ReplyAddress::from(target);
    Socks5Protocol::encode_udp_datagram(&address, payload)
}

/// Decode an RFC 1928 SOCKS5 UDP datagram into its source endpoint and inner payload slice.
pub fn decode_socks5_udp_datagram(datagram: &[u8]) -> io::Result<(ProxyHandshakeTarget, &[u8])> {
    let (offset, address) = Socks5Protocol::decode_udp_header(datagram)?;
    Ok((ProxyHandshakeTarget::from(address), &datagram[offset..]))
}

fn encode_auth(creds: &ResolvedSocks5Credentials) -> Vec<u8> {
    let user = creds.username().as_bytes();
    let pass = creds.password().as_bytes();
    let mut req = Vec::with_capacity(3 + user.len() + pass.len());
    req.push(SOCKS5_USERPASS_VERSION);
    req.push(user.len() as u8);
    req.extend_from_slice(user);
    req.push(pass.len() as u8);
    req.extend_from_slice(pass);
    req
}

fn parse_command_reply(buffer: &mut Vec<u8>) -> io::Result<Option<Socks5ReplyAddress>> {
    if buffer.len() < SOCKS5_REPLY_HEADER_LEN {
        return Ok(None);
    }

    if buffer[0] != SOCKS5_VERSION || buffer[2] != SOCKS5_RESERVED {
        return Err(Socks5Protocol::invalid_response(
            "invalid SOCKS5 command reply",
        ));
    }

    let reply_code = buffer[1];
    let atyp = buffer[3];

    let total_len = match atyp {
        SOCKS5_ATYP_IPV4 => SOCKS5_REPLY_HEADER_LEN + 4 + 2,
        SOCKS5_ATYP_IPV6 => SOCKS5_REPLY_HEADER_LEN + 16 + 2,
        SOCKS5_ATYP_DOMAIN => {
            if buffer.len() < SOCKS5_REPLY_HEADER_LEN + 1 {
                return Ok(None);
            }
            let domain_len = buffer[4] as usize;
            SOCKS5_REPLY_HEADER_LEN + 1 + domain_len + 2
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

    if reply_code != SOCKS5_STATUS_OK {
        return Err(io::Error::other(format!(
            "SOCKS5 proxy command failed: {}",
            Socks5Protocol::reply_message(reply_code)
        )));
    }

    let bound = match atyp {
        SOCKS5_ATYP_IPV4 => Socks5ReplyAddress::Socket(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(frame[4], frame[5], frame[6], frame[7])),
            u16::from_be_bytes([frame[8], frame[9]]),
        )),
        SOCKS5_ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&frame[4..20]);
            Socks5ReplyAddress::Socket(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(octets)),
                u16::from_be_bytes([frame[20], frame[21]]),
            ))
        }
        SOCKS5_ATYP_DOMAIN => {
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
