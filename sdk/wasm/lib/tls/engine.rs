//! Per-session TLS MITM engine managing domain certificate caching and bypass/verification scoping.

use std::cmp::Reverse;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use lru::LruCache;
use microsandbox_network::secrets::config::SecretsConfig;
use microsandbox_network::secrets::handler::SecretsHandler;
use microsandbox_network::shared::SharedState;
use microsandbox_types::TlsConfig;
use rcgen::CertificateParams;
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection};
use rustls_pki_types::{CertificateDer, ServerName};

use crate::network::normalize_domain;

use super::ca::{P256KeyPair, build_client_config, generate_ca, generate_leaf_cert};
use super::stream::{WasmTlsMitmStream, drain_tls};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Default capacity of the per-domain leaf certificate cache.
const DEFAULT_CERT_CACHE_CAPACITY: usize = 256;

/// Refresh cached domain certificates 5 minutes before expiry.
const CERT_REFRESH_WINDOW_SECS: i64 = 5 * 60;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Cached per-domain TLS server configuration and its expiry timestamp.
struct CachedServerConfig {
    config: Arc<ServerConfig>,
    expires_at_unix: i64,
}

/// Pre-lowercased domain pattern matching `crates/network`'s TLS bypass and scope rules.
enum DomainPattern {
    Exact(String),
    Wildcard { suffix: String, dotted: String },
}

/// Shared pure-Rust TLS interception state for a browser networking session.
pub(crate) struct TlsEngine {
    provider: Arc<CryptoProvider>,
    ca_cert_pem: String,
    ca_cert_der: CertificateDer<'static>,
    ca_params: CertificateParams,
    ca_key: P256KeyPair,
    cert_cache: Mutex<LruCache<String, CachedServerConfig>>,
    default_client_config: Arc<ClientConfig>,
    scoped_client_configs: Vec<(DomainPattern, Arc<ClientConfig>)>,
    bypass_patterns: Vec<DomainPattern>,
    config: TlsConfig,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl DomainPattern {
    fn new(pattern: &str) -> Self {
        let lower = normalize_domain(pattern);
        if let Some(suffix) = lower.strip_prefix("*.") {
            Self::Wildcard {
                suffix: suffix.to_owned(),
                dotted: format!(".{suffix}"),
            }
        } else {
            Self::Exact(lower)
        }
    }

    fn matches(&self, normalized_sni: &str) -> bool {
        match self {
            Self::Exact(exact) => normalized_sni == exact,
            Self::Wildcard { suffix, dotted } => {
                normalized_sni == suffix || normalized_sni.ends_with(dotted.as_str())
            }
        }
    }

    fn specificity(&self) -> usize {
        match self {
            Self::Exact(exact) => exact.len() + 1,
            Self::Wildcard { suffix, .. } => suffix.len(),
        }
    }
}

impl TlsEngine {
    /// Initialize a pure-Rust TLS interception engine with an ephemeral P-256 CA.
    pub fn new(config: TlsConfig, extra_upstream_ca_pems: &[String]) -> Result<Self, String> {
        let provider = Arc::new(rustls_rustcrypto::provider());
        let (ca_params, ca_key, ca_cert) = generate_ca()?;
        let ca_cert_pem = ca_cert.pem();
        let ca_cert_der = ca_cert.der().clone();

        let default_client_config = build_client_config(
            Arc::clone(&provider),
            config.verify_upstream,
            extra_upstream_ca_pems,
        )?;

        let mut scoped_client_configs = Vec::with_capacity(config.scoped_verify_upstream.len());
        for scoped in &config.scoped_verify_upstream {
            let pattern = DomainPattern::new(&scoped.pattern);
            let client =
                build_client_config(Arc::clone(&provider), scoped.verify, extra_upstream_ca_pems)?;
            scoped_client_configs.push((pattern, client));
        }

        // Sort most-specific patterns first so the first match wins cleanly.
        scoped_client_configs.sort_by_key(|entry| Reverse(entry.0.specificity()));

        let bypass_patterns = config
            .bypass
            .iter()
            .map(|p| DomainPattern::new(p))
            .collect();

        let capacity = NonZeroUsize::new(config.cache.capacity.min(DEFAULT_CERT_CACHE_CAPACITY))
            .unwrap_or(NonZeroUsize::new(DEFAULT_CERT_CACHE_CAPACITY).unwrap());

        Ok(Self {
            provider,
            ca_cert_pem,
            ca_cert_der,
            ca_params,
            ca_key,
            cert_cache: Mutex::new(LruCache::new(capacity)),
            default_client_config,
            scoped_client_configs,
            bypass_patterns,
            config,
        })
    }

    /// Return the ephemeral MITM CA certificate in PEM format for installation in the guest.
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    /// Return `true` if TLS interception is configured and `port` is an intercepted port.
    pub fn is_intercepted_port(&self, port: u16) -> bool {
        self.config.enabled && self.config.intercepted_ports.contains(&port)
    }

    /// Return `true` if a connection to `(sni, port)` should undergo inline TLS MITM.
    pub fn should_intercept(&self, sni: Option<&str>, port: u16) -> bool {
        if !self.is_intercepted_port(port) {
            return false;
        }

        let Some(raw_sni) = sni else {
            return false;
        };

        let normalized = normalize_domain(raw_sni);
        if normalized.is_empty() {
            return false;
        }

        !self.bypass_patterns.iter().any(|p| p.matches(&normalized))
    }

    /// Open a sans-I/O [`WasmTlsMitmStream`] for a guest TLS connection to `(sni, guest_ip)`.
    pub fn open_stream(
        &self,
        sni: &str,
        guest_ip: IpAddr,
        secrets_config: &SecretsConfig,
        shared: Arc<SharedState>,
    ) -> Result<WasmTlsMitmStream, String> {
        let server_config = self.server_config_for(sni)?;
        let client_config = self.client_config_for(sni);

        let server_name = ServerName::try_from(sni.to_owned())
            .map_err(|err| format!("invalid TLS server name `{sni}`: {err}"))?;

        let guest_tls = ServerConnection::new(server_config)
            .map_err(|err| format!("failed to create guest TLS server connection: {err}"))?;
        let mut upstream_tls = ClientConnection::new(client_config, server_name)
            .map_err(|err| format!("failed to create upstream TLS client connection: {err}"))?;

        let mut initial_upstream = Vec::new();
        drain_tls(&mut upstream_tls, "upstream", &mut initial_upstream)?;

        let secrets = SecretsHandler::new_tls_intercepted(secrets_config, sni, guest_ip, &shared);

        Ok(WasmTlsMitmStream::new(
            guest_tls,
            upstream_tls,
            secrets,
            shared,
            initial_upstream,
        ))
    }

    /// Look up or mint and cache the guest-facing `ServerConfig` for `sni`.
    fn server_config_for(&self, sni: &str) -> Result<Arc<ServerConfig>, String> {
        let normalized = normalize_domain(sni);
        let now_unix = Utc::now().timestamp();

        if let Ok(mut cache) = self.cert_cache.lock()
            && let Some(cached) = cache.get(&normalized)
            && cached.expires_at_unix > now_unix + CERT_REFRESH_WINDOW_SECS
        {
            return Ok(Arc::clone(&cached.config));
        }

        let (leaf_der, leaf_key, expires_at_unix) =
            generate_leaf_cert(&self.ca_params, &self.ca_key, &normalized, now_unix)?;
        let private_key = leaf_key.to_rustls_private_key()?;

        let mut server_config = ServerConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_safe_default_protocol_versions()
            .map_err(|err| format!("failed to configure TLS protocol versions: {err}"))?
            .with_no_client_auth()
            .with_single_cert(vec![leaf_der, self.ca_cert_der.clone()], private_key)
            .map_err(|err| format!("failed to build guest TLS server config: {err}"))?;

        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let server_config = Arc::new(server_config);

        if let Ok(mut cache) = self.cert_cache.lock() {
            cache.put(
                normalized,
                CachedServerConfig {
                    config: Arc::clone(&server_config),
                    expires_at_unix,
                },
            );
        }

        Ok(server_config)
    }

    fn client_config_for(&self, sni: &str) -> Arc<ClientConfig> {
        let normalized = normalize_domain(sni);
        for (pattern, cfg) in &self.scoped_client_configs {
            if pattern.matches(&normalized) {
                return Arc::clone(cfg);
            }
        }
        Arc::clone(&self.default_client_config)
    }
}
