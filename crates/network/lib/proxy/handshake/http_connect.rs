//! Sans-I/O HTTP CONNECT tunnel handshake.

use std::io;
use std::mem;

use super::state::{ProxyHandshakeOutcome, ProxyHandshakeTarget};
use crate::proxy::http_connect::{
    CONNECT_RESPONSE_HEADER_LIMIT, HttpConnectProtocol, ResolvedHttpConnectCredentials,
};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const HTTP_HEADER_TERMINATOR: &[u8; 4] = b"\r\n\r\n";
const HTTP_LINE_TERMINATOR: &[u8; 2] = b"\r\n";
const HTTP_STATUS_SWITCHING_PROTOCOLS: u16 = 101;
const HTTP_STATUS_PROXY_AUTH_REQUIRED: u16 = 407;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(super) struct HttpConnectHandshake {
    has_credentials: bool,
    total_header_bytes: usize,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl HttpConnectHandshake {
    pub(super) fn start(
        credentials: Option<&ResolvedHttpConnectCredentials>,
        target: &ProxyHandshakeTarget,
    ) -> (Self, Vec<u8>) {
        let authority = target.authority();
        let request = HttpConnectProtocol::build_connect_request(&authority, credentials);

        (
            Self {
                has_credentials: credentials.is_some(),
                total_header_bytes: 0,
            },
            request.as_bytes().to_vec(),
        )
    }

    pub(super) fn advance(&mut self, buffer: &mut Vec<u8>) -> io::Result<ProxyHandshakeOutcome> {
        loop {
            let Some(end_pos) = buffer.windows(4).position(|w| w == HTTP_HEADER_TERMINATOR) else {
                if self.total_header_bytes + buffer.len() >= CONNECT_RESPONSE_HEADER_LIMIT {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "HTTP CONNECT proxy response headers exceeded {CONNECT_RESPONSE_HEADER_LIMIT} bytes"
                        ),
                    ));
                }
                return Ok(ProxyHandshakeOutcome::NeedMore);
            };

            let header_len = end_pos + HTTP_HEADER_TERMINATOR.len();
            self.total_header_bytes += header_len;
            if self.total_header_bytes > CONNECT_RESPONSE_HEADER_LIMIT {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "HTTP CONNECT proxy response headers exceeded {CONNECT_RESPONSE_HEADER_LIMIT} bytes"
                    ),
                ));
            }

            let status_end = buffer[..header_len]
                .windows(2)
                .position(|w| w == HTTP_LINE_TERMINATOR)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "HTTP CONNECT proxy returned an invalid status line",
                    )
                })?;

            let status = HttpConnectProtocol::parse_status_line(&buffer[..status_end])?;
            buffer.drain(..header_len);

            if (100..200).contains(&status) && status != HTTP_STATUS_SWITCHING_PROTOCOLS {
                continue;
            }

            if (200..300).contains(&status) {
                return Ok(ProxyHandshakeOutcome::Connected {
                    trailing: mem::take(buffer),
                    bound: None,
                });
            }

            if status == HTTP_STATUS_PROXY_AUTH_REQUIRED {
                let message = if self.has_credentials {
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
}
