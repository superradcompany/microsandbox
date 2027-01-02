//! Host-owned network inputs captured before a capability-only runtime is activated.
//!
//! This private handoff is separate from saved network configuration. Certificate keys must
//! travel through the sealed launch capability, never through the catalog or diagnostics.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use rustls_pki_types::{CertificateDer, pem::PemObject};
use serde::{Deserialize, Serialize};

use crate::certificate_authority::CertAuthority;
use crate::config::{MultiTenantConfig, NetworkConfig};

#[cfg(feature = "jailed-tls-responder")]
pub mod denial;
pub mod routes;
mod signer;
pub use signer::{HostHeldInterceptCa, JailedInterceptCa};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Bound on one configured certificate/key source, before reading it into memory.
const MAX_SOURCE_BYTES: u64 = 1024 * 1024;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Immutable, launch-scoped DNS and trust inputs. Debug deliberately excludes all bytes.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedNetworkResources<I = PreparedInterceptCa> {
    /// Trusted host observation; the jailed VMM never opens a route-netlink socket.
    pub routes: routes::HostRoutes,
    /// Already-resolved upstream addresses; an empty set means DNS initialization fails.
    pub nameservers: Vec<SocketAddr>,
    /// Native host roots, captured once for TLS, DoT and guest trust installation.
    pub native_roots: Vec<CertificateBytes>,
    /// Exact configured path identities mapped to their captured roots, including empty files.
    pub extra_roots: BTreeMap<PathBuf, Vec<CertificateBytes>>,
    /// Interception identity, present exactly when interception is enabled.
    pub intercept_ca: Option<I>,
}

/// DER certificate transported as a CBOR byte string, not an integer array.
#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CertificateBytes(#[serde(with = "serde_bytes")] pub Vec<u8>);

/// A CA identity used only inside the host runtime, never installed as a key in the guest.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedInterceptCa {
    /// Public PEM certificate.
    #[serde(with = "serde_bytes")]
    pub certificate: Vec<u8>,
    /// Secret PEM signing key. Kept out of Debug and persistent configuration.
    #[serde(with = "serde_bytes")]
    pub key: Vec<u8>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl PreparedNetworkResources {
    /// Consume the host capture, separating the CA key from the serializable jailed payload.
    /// Unconfined prepared launches keep their existing format and do not need a broker.
    pub fn split_for_jail(
        self,
        boot: [u8; 16],
    ) -> io::Result<(
        PreparedNetworkResources<JailedInterceptCa>,
        Option<HostHeldInterceptCa>,
    )> {
        if boot == [0; 16] {
            return Err(io::Error::other("missing TLS signer boot identity"));
        }
        let (public, signer) = match self.intercept_ca {
            Some(identity) => {
                let (public, signer) = HostHeldInterceptCa::capture(boot, identity)?;
                (Some(public), Some(signer))
            }
            None => (None, None),
        };
        Ok((
            PreparedNetworkResources {
                routes: self.routes,
                nameservers: self.nameservers,
                native_roots: self.native_roots,
                extra_roots: self.extra_roots,
                intercept_ca: public,
            },
            signer,
        ))
    }

    /// Capture all ambient network inputs in the trusted host. Failed DNS/extra-root reads keep
    /// their existing empty-result semantics; runtime consumption never retries their paths.
    pub async fn prepare(config: &NetworkConfig, home: &Path) -> io::Result<Self> {
        Self::prepare_with_operator_dns(config, home, None).await
    }

    /// Resolve from host configuration before any user-provided DNS name can trigger a lookup.
    pub async fn prepare_with_operator_dns(
        config: &NetworkConfig,
        home: &Path,
        operator: Option<&MultiTenantConfig>,
    ) -> io::Result<Self> {
        let mut resources = Self::prepare_with_operator_dns_without_ca(config, operator).await?;
        if config.tls.enabled {
            resources.intercept_ca = Some(prepare_ca(&config.tls, home)?);
        }
        resources.validate_for(config)?;
        Ok(resources)
    }

    /// Resolve host DNS and upstream trust inputs without opening any host interception CA paths
    /// or touching `$MSB_HOME/tls`. Callers attach a verified per-sandbox interception CA before
    /// sealing and validating the final capability.
    pub async fn prepare_with_operator_dns_without_ca(
        config: &NetworkConfig,
        operator: Option<&MultiTenantConfig>,
    ) -> io::Result<Self> {
        let nameservers = if let Some(operator) = operator {
            Ok(operator
                .operator_nameservers()
                .ok_or_else(|| io::Error::other("empty operator DNS settings"))?)
        } else if !config.dns.nameservers.is_empty() {
            crate::host_nameservers::resolve_nameservers(&config.dns.nameservers).await
        } else {
            #[cfg(not(windows))]
            {
                crate::host_nameservers::read_host_dns_servers().await
            }
            #[cfg(windows)]
            {
                Err(io::Error::other(
                    "prepared network resources require explicit Windows DNS",
                ))
            }
        }
        .unwrap_or_else(|error| {
            tracing::warn!(%error, "host preparation could not resolve DNS upstreams");
            Vec::new()
        });
        let native = rustls_native_certs::load_native_certs();
        if !native.errors.is_empty() {
            tracing::warn!(
                count = native.errors.len(),
                "errors capturing native trust roots"
            );
        }
        let native_roots = native
            .certs
            .into_iter()
            .map(|cert| CertificateBytes(cert.to_vec()))
            .collect();
        let mut extra_roots = BTreeMap::new();
        for path in config.tls.upstream_ca_cert.iter().chain(
            config
                .tls
                .scoped_upstream_ca_cert
                .iter()
                .map(|entry| &entry.path),
        ) {
            if extra_roots.contains_key(path) {
                continue;
            }
            let roots = match read_bounded(path) {
                Ok(bytes) => CertificateDer::pem_slice_iter(&bytes)
                    .flatten()
                    .map(|cert| CertificateBytes(cert.to_vec()))
                    .collect(),
                Err(error) => {
                    if error.kind() == io::ErrorKind::FileTooLarge {
                        return Err(error);
                    }
                    tracing::error!(path = %path.display(), %error, "failed to capture upstream CA file");
                    Vec::new()
                }
            };
            extra_roots.insert(path.clone(), roots);
        }
        let resources = Self {
            routes: routes::HostRoutes::detect(),
            nameservers,
            native_roots,
            extra_roots,
            intercept_ca: None,
        };
        resources.validate_trust_sources(config)?;
        Ok(resources)
    }

    fn validate_trust_sources(&self, config: &NetworkConfig) -> io::Result<()> {
        for path in config.tls.upstream_ca_cert.iter().chain(
            config
                .tls
                .scoped_upstream_ca_cert
                .iter()
                .map(|entry| &entry.path),
        ) {
            if !self.extra_roots.contains_key(path) {
                return Err(io::Error::other(
                    "configured trust source is absent from prepared network inputs",
                ));
            }
        }
        Ok(())
    }

    /// Require the exact configuration's resources. Missing entries are never read from disk.
    pub fn validate_for(&self, config: &NetworkConfig) -> io::Result<()> {
        if self.intercept_ca.is_some() != config.tls.enabled {
            return Err(io::Error::other(
                "prepared interception identity disagrees with configuration",
            ));
        }
        self.validate_trust_sources(config)?;
        if let Some(ca) = &self.intercept_ca {
            CertAuthority::load(&ca.certificate, &ca.key).map_err(io::Error::other)?;
        }
        Ok(())
    }

    /// Public roots only: no interception key can enter the guest trust bundle.
    pub fn guest_roots_pem(&self) -> Option<Vec<u8>> {
        let mut seen = std::collections::HashSet::new();
        let roots: Vec<_> = self
            .native_roots
            .iter()
            .filter(|root| seen.insert(&root.0))
            .map(|root| pem::Pem::new("CERTIFICATE", root.0.clone()))
            .collect();
        if roots.is_empty() {
            return None;
        }
        Some(
            pem::encode_many_config(
                &roots,
                pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF),
            )
            .into_bytes(),
        )
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl<I> std::fmt::Debug for PreparedNetworkResources<I> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedNetworkResources")
            .field("nameserver_count", &self.nameservers.len())
            .field("native_root_count", &self.native_roots.len())
            .field("extra_source_count", &self.extra_roots.len())
            .field("interception_enabled", &self.intercept_ca.is_some())
            .finish()
    }
}

impl Drop for PreparedInterceptCa {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.key);
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn read_bounded(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_SOURCE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SOURCE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::FileTooLarge,
            "network input exceeds size limit",
        ));
    }
    Ok(bytes)
}

fn prepare_ca(
    config: &microsandbox_types::TlsConfig,
    home: &Path,
) -> io::Result<PreparedInterceptCa> {
    let ca = match (
        &config.intercept_ca.cert_path,
        &config.intercept_ca.key_path,
    ) {
        (Some(cert), Some(key)) => CertAuthority::load(&read_bounded(cert)?, &read_bounded(key)?)
            .map_err(io::Error::other)?,
        (None, None) => {
            // Use the selected backend home, not this process's ambient MSB_HOME. The host
            // owns persistence; the runtime only receives the resulting immutable identity.
            let dir = home.join(microsandbox_utils::TLS_SUBDIR);
            let cert = dir.join("ca.crt");
            let key = dir.join("ca.key");
            match read_bounded(&cert).and_then(|cert| {
                CertAuthority::load(&cert, &read_bounded(&key)?).map_err(io::Error::other)
            }) {
                Ok(ca) => ca,
                Err(_) => {
                    let ca = CertAuthority::generate();
                    let persisted = (|| -> io::Result<()> {
                        std::fs::create_dir_all(&dir)?;
                        std::fs::write(&cert, ca.cert_pem())?;
                        let mut options = std::fs::OpenOptions::new();
                        options.write(true).create(true).truncate(true);
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::OpenOptionsExt;
                            options.mode(0o600);
                        }
                        options.open(&key)?.write_all(&ca.key_pem())
                    })();
                    if let Err(error) = persisted {
                        tracing::warn!(%error, "interception CA will not persist");
                    }
                    ca
                }
            }
        }
        _ => {
            return Err(io::Error::other(
                "interception requires both certificate and key",
            ));
        }
    };
    Ok(PreparedInterceptCa {
        certificate: ca.cert_pem(),
        key: ca.key_pem(),
    })
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn captured_trust_survives_removed_source_paths_without_reopening_them() {
        let root = tempfile::tempdir().unwrap();
        let ca = CertAuthority::generate();
        let cert = root.path().join("cert.pem");
        let key = root.path().join("key.pem");
        std::fs::write(&cert, ca.cert_pem()).unwrap();
        std::fs::write(&key, ca.key_pem()).unwrap();
        let mut config = NetworkConfig::default();
        config.dns.nameservers = vec!["127.0.0.1:5353".parse().unwrap()];
        config.tls.enabled = true;
        config.tls.intercept_ca.cert_path = Some(cert.clone());
        config.tls.intercept_ca.key_path = Some(key.clone());
        config.tls.upstream_ca_cert = vec![cert.clone()];
        let prepared = PreparedNetworkResources::prepare(&config, root.path())
            .await
            .unwrap();
        assert_eq!(
            prepared.nameservers,
            ["127.0.0.1:5353".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(prepared.extra_roots[&cert].len(), 1);
        std::fs::remove_file(&cert).unwrap();
        std::fs::remove_file(&key).unwrap();
        prepared.validate_for(&config).unwrap();
        #[cfg(feature = "engine")]
        {
            let _ = rustls::crypto::ring::default_provider().install_default();
            let network = crate::network::SmoltcpNetwork::new_prepared(
                crate::ResolvedNetworkConfig::new(config.clone(), None),
                0,
                microsandbox_types::DeploymentProfile::SingleTenant,
                &Default::default(),
                std::sync::Arc::new(prepared.clone()),
            )
            .unwrap();
            assert_eq!(network.ca_cert_pem(), Some(ca.cert_pem()));
        }
        config
            .tls
            .upstream_ca_cert
            .push(root.path().join("not-captured.pem"));
        assert!(prepared.validate_for(&config).is_err());
        assert!(!format!("{prepared:?}").contains("PRIVATE KEY"));
    }

    #[test]
    fn guest_bundle_contains_only_deduplicated_public_roots() {
        let ca = CertAuthority::generate();
        let prepared = PreparedNetworkResources {
            routes: Default::default(),
            nameservers: Vec::new(),
            native_roots: vec![
                CertificateBytes(ca.cert_der.to_vec()),
                CertificateBytes(ca.cert_der.to_vec()),
            ],
            extra_roots: BTreeMap::new(),
            intercept_ca: Some(PreparedInterceptCa {
                certificate: ca.cert_pem(),
                key: ca.key_pem(),
            }),
        };
        let bundle = prepared.guest_roots_pem().unwrap();
        let parsed = pem::parse_many(&bundle).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].tag(), "CERTIFICATE");
        assert!(!String::from_utf8(bundle).unwrap().contains("PRIVATE KEY"));
    }

    #[tokio::test]
    async fn prepare_without_ca_skips_host_ca_paths_and_accepts_attached_managed_ca() {
        let ca = CertAuthority::generate();
        let managed = PreparedInterceptCa {
            certificate: ca.cert_pem(),
            key: ca.key_pem(),
        };
        let mut config = NetworkConfig::default();
        config.dns.nameservers = vec!["127.0.0.1:5353".parse().unwrap()];
        config.tls.enabled = true;
        // Point intercept_ca at a nonexistent path to prove it is never opened by this helper.
        config.tls.intercept_ca.cert_path = Some(std::path::PathBuf::from("/nonexistent/ca.crt"));
        config.tls.intercept_ca.key_path = Some(std::path::PathBuf::from("/nonexistent/ca.key"));

        let mut prepared =
            PreparedNetworkResources::prepare_with_operator_dns_without_ca(&config, None)
                .await
                .unwrap();
        assert!(prepared.intercept_ca.is_none());
        // Missing CA must fail validate_for until a verified managed CA is attached.
        assert!(prepared.validate_for(&config).is_err());

        prepared.intercept_ca = Some(managed);
        prepared.validate_for(&config).unwrap();

        #[cfg(feature = "engine")]
        {
            let _ = rustls::crypto::ring::default_provider().install_default();
            let network = crate::network::SmoltcpNetwork::new_prepared(
                crate::ResolvedNetworkConfig::new(config.clone(), None),
                0,
                microsandbox_types::DeploymentProfile::SingleTenant,
                &Default::default(),
                std::sync::Arc::new(prepared),
            )
            .unwrap();
            assert_eq!(network.ca_cert_pem(), Some(ca.cert_pem()));
        }
    }
}
