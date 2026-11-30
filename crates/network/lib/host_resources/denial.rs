//! Guest-facing TLS endpoint for a denied flow. This role has no upstream
//! connector, DNS resolver, writable HTTP response API, or fd-transfer protocol.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use microsandbox_types::{HttpConfig, TlsConfig};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::LazyConfigAcceptor;

use super::HostHeldInterceptCa;
use crate::domain_pattern::{DomainPattern, normalize_domain};
use crate::http_deny::{classify_http_request, network_response};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const HANDSHAKE_LIMIT: Duration = Duration::from_secs(10);
const REQUEST_LIMIT: Duration = Duration::from_secs(2);
const WRITE_LIMIT: Duration = Duration::from_secs(2);
const MAX_FIRST_LINE: usize = 16 * 1024;
const MAX_ACTIVE: usize = 32;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// One boot's immutable denial policy. Construct only from the supervisor-owned
/// configuration; a VMM can supply TLS records, not policy or application output.
pub struct TlsDenyResponder {
    signer: HostHeldInterceptCa,
    bypass: Vec<DomainPattern>,
    ports: Vec<u16>,
    http: HttpConfig,
    sessions: Semaphore,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl TlsDenyResponder {
    pub fn new(signer: HostHeldInterceptCa, tls: &TlsConfig, http: HttpConfig) -> io::Result<Self> {
        if !tls.enabled {
            return Err(io::Error::other("TLS interception disabled"));
        }
        // Standalone helpers do not run the VMM's process-global TLS initialization.
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
        Ok(Self {
            signer,
            bypass: tls.bypass.iter().map(|p| DomainPattern::new(p)).collect(),
            ports: tls.intercepted_ports.clone(),
            http,
            sessions: Semaphore::new(MAX_ACTIVE),
        })
    }

    /// Consumes one guest byte stream. The sole application write on this stream is a
    /// locally constructed network-policy denial. A transport error never becomes a 403.
    pub async fn serve<S>(&self, guest_dst: SocketAddr, stream: S) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if !self.http.deny_response || !self.ports.contains(&guest_dst.port()) {
            return Ok(());
        }
        let _slot = self
            .sessions
            .try_acquire()
            .map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))?;
        let established = timeout(HANDSHAKE_LIMIT, async {
            let opening =
                LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream).await?;
            let name = opening
                .client_hello()
                .server_name()
                .map(normalize_domain)
                .unwrap_or_else(|| guest_dst.ip().to_string());
            if self.bypass.iter().any(|p| p.matches_normalized(&name)) {
                return Ok(None);
            }
            let config = self.signer.denial_tls_config(&name)?;
            Ok::<_, io::Error>(Some((opening.into_stream(config).await?, name)))
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        let Some((mut tls, name)) = established else {
            return Ok(());
        };

        let is_http = timeout(REQUEST_LIMIT, async {
            let mut line = Vec::new();
            let mut chunk = [0u8; 2048];
            loop {
                let n = tls.read(&mut chunk).await?;
                if n == 0 {
                    return Ok::<_, io::Error>(false);
                }
                line.extend_from_slice(&chunk[..n.min(MAX_FIRST_LINE - line.len())]);
                if let Some(http) = classify_http_request(&line) {
                    return Ok(http);
                }
                if line.len() == MAX_FIRST_LINE {
                    return Ok(false);
                }
            }
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?;
        if !is_http? {
            return Ok(());
        }
        timeout(WRITE_LIMIT, async {
            tls.write_all(&network_response(Some(&self.http), &name))
                .await?;
            tls.shutdown().await
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
    }
}
