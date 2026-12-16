//! Pure-Rust sans-I/O TLS MITM engine for browser and Wasm sandboxes.
//!
//! Uses `rustls` + `rustls-rustcrypto` + `rcgen` + `p256` + `webpki-roots` so browsers
//! get inline TLS interception, per-domain leaf certificates signed by an ephemeral P-256
//! CA, Mozilla root trust validation for upstream servers, and HTTPS secret placeholder
//! substitution through `crates/network`'s [`SecretsHandler`] with zero C/asm dependencies.

use std::cmp::Reverse;
use std::io::{Cursor, ErrorKind, Read, Write};
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::Utc;
use lru::LruCache;
use microsandbox_network::secrets::config::SecretsConfig;
use microsandbox_network::secrets::handler::SecretsHandler;
use microsandbox_network::shared::SharedState;
use microsandbox_types::{SecretViolationAction, TlsConfig};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey as P256SigningKey};
use p256::elliptic_curve::Generate;
use p256::pkcs8::EncodePrivateKey;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyUsagePurpose, PublicKeyData, SanType, SerialNumber, SignatureAlgorithm,
    SigningKey as RcgenSigningKey,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, ServerConfig,
    ServerConnection,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use serde_json::json;
use time::OffsetDateTime;
use wasm_bindgen::prelude::*;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Default capacity of the per-domain leaf certificate cache.
const DEFAULT_CERT_CACHE_CAPACITY: usize = 256;

/// Ephemeral CA validity window in seconds (10 years).
const CA_VALIDITY_SECS: i64 = 10 * 365 * 24 * 60 * 60;

/// Generated per-domain leaf certificate validity window in seconds (24 hours).
const LEAF_VALIDITY_SECS: i64 = 24 * 60 * 60;

/// Backdate certificate `not_before` by 5 minutes to tolerate minor clock skew.
const NOT_BEFORE_SKEW_SECS: i64 = 5 * 60;

/// Refresh cached domain certificates 5 minutes before expiry.
const CERT_REFRESH_WINDOW_SECS: i64 = 5 * 60;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Pure-Rust ECDSA P-256 key pair compatible with both `rcgen` and `rustls`.
struct P256KeyPair {
    signing_key: P256SigningKey,
    public_sec1: Vec<u8>,
}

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

/// Upstream certificate verifier that accepts any server certificate (`verify_upstream = false`).
#[derive(Debug)]
struct NoCertVerifier {
    provider: Arc<CryptoProvider>,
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

/// Sans-I/O per-connection TLS MITM bridge coupling guest TLS, `SecretsHandler`, and upstream TLS.
#[wasm_bindgen]
pub struct WasmTlsMitmStream {
    guest_tls: ServerConnection,
    upstream_tls: ClientConnection,
    secrets: SecretsHandler,
    shared: Arc<SharedState>,
    initial_upstream: Option<Vec<u8>>,
    guest_eof_pending: bool,
    closed: bool,
}

/// Result of feeding encrypted bytes into one side of [`WasmTlsMitmStream`].
#[derive(Debug)]
pub(crate) struct TlsMitmStep {
    pub(crate) to_guest: Vec<u8>,
    pub(crate) to_upstream: Vec<u8>,
    pub(crate) action: &'static str,
    pub(crate) peer_closed: bool,
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl PublicKeyData for P256KeyPair {
    fn der_bytes(&self) -> &[u8] {
        &self.public_sec1
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

impl RcgenSigningKey for P256KeyPair {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let signature: DerSignature = self.signing_key.sign(msg);
        Ok(signature.as_bytes().to_vec())
    }
}

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl P256KeyPair {
    fn generate() -> Self {
        let signing_key = P256SigningKey::generate();
        let public_sec1 = signing_key
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();

        Self {
            signing_key,
            public_sec1,
        }
    }

    fn to_rustls_private_key(&self) -> Result<PrivateKeyDer<'static>, String> {
        let pkcs8 = self
            .signing_key
            .to_pkcs8_der()
            .map_err(|err| format!("failed to encode P-256 key as PKCS#8: {err}"))?;
        Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            pkcs8.as_bytes().to_vec(),
        )))
    }
}

impl DomainPattern {
    fn new(pattern: &str) -> Self {
        let lower = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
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

        let normalized = raw_sni.trim().trim_end_matches('.').to_ascii_lowercase();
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
        drain_client_tls(&mut upstream_tls, &mut initial_upstream)?;

        let secrets = SecretsHandler::new_tls_intercepted(secrets_config, sni, guest_ip, &shared);

        Ok(WasmTlsMitmStream {
            guest_tls,
            upstream_tls,
            secrets,
            shared,
            initial_upstream: Some(initial_upstream),
            guest_eof_pending: false,
            closed: false,
        })
    }

    fn server_config_for(&self, sni: &str) -> Result<Arc<ServerConfig>, String> {
        let normalized = sni.trim().trim_end_matches('.').to_ascii_lowercase();
        let now_unix = Utc::now().timestamp();

        if let Ok(mut cache) = self.cert_cache.lock()
            && let Some(cached) = cache.get(&normalized)
            && cached.expires_at_unix > now_unix + CERT_REFRESH_WINDOW_SECS
        {
            return Ok(Arc::clone(&cached.config));
        }

        let (leaf_der, leaf_key, expires_at_unix) =
            self.generate_leaf_cert(&normalized, now_unix)?;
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
        let normalized = sni.trim().trim_end_matches('.').to_ascii_lowercase();
        for (pattern, cfg) in &self.scoped_client_configs {
            if pattern.matches(&normalized) {
                return Arc::clone(cfg);
            }
        }
        Arc::clone(&self.default_client_config)
    }

    fn generate_leaf_cert(
        &self,
        domain: &str,
        now_unix: i64,
    ) -> Result<(CertificateDer<'static>, P256KeyPair, i64), String> {
        let mut params = CertificateParams::default();
        params.serial_number = Some(random_serial_number());
        params.distinguished_name.push(DnType::CommonName, domain);
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let san = if let Ok(ip) = domain.parse::<IpAddr>() {
            SanType::IpAddress(ip)
        } else {
            SanType::DnsName(
                domain
                    .try_into()
                    .map_err(|err| format!("invalid SAN domain `{domain}`: {err}"))?,
            )
        };
        params.subject_alt_names = vec![san];

        let not_before = offset_from_unix(now_unix - NOT_BEFORE_SKEW_SECS)?;
        let expires_at_unix = now_unix + LEAF_VALIDITY_SECS;
        let not_after = offset_from_unix(expires_at_unix)?;
        params.not_before = not_before;
        params.not_after = not_after;

        let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
        let leaf_key = P256KeyPair::generate();
        let leaf_cert = params
            .signed_by(&leaf_key, &issuer)
            .map_err(|err| format!("failed to sign leaf cert for `{domain}`: {err}"))?;

        Ok((leaf_cert.der().clone(), leaf_key, expires_at_unix))
    }
}

#[wasm_bindgen]
impl WasmTlsMitmStream {
    /// Drain the initial upstream TLS `ClientHello` bytes that must be sent to the remote server.
    #[wasm_bindgen(js_name = takeInitialUpstreamBytes)]
    pub fn take_initial_upstream_bytes(&mut self) -> Vec<u8> {
        self.initial_upstream.take().unwrap_or_default()
    }

    /// Feed encrypted TLS bytes received from the guest, run secret placeholder substitution on
    /// decrypted plaintext, and return JSON `{ toGuestBase64, toUpstreamBase64, action, peerClosed }`.
    #[wasm_bindgen(js_name = feedGuestTls)]
    pub fn feed_guest_tls(&mut self, bytes: &[u8]) -> Result<String, JsValue> {
        let step = self
            .feed_guest_tls_inner(bytes)
            .map_err(|err| JsValue::from_str(&err))?;

        Ok(json!({
            "toGuestBase64": BASE64.encode(step.to_guest),
            "toUpstreamBase64": BASE64.encode(step.to_upstream),
            "action": step.action,
            "peerClosed": step.peer_closed,
        })
        .to_string())
    }

    /// Feed encrypted TLS bytes received from the upstream server, observe decrypted response bytes,
    /// re-encrypt them for the guest, and return JSON `{ toGuestBase64, toUpstreamBase64, peerClosed }`.
    #[wasm_bindgen(js_name = feedUpstreamTls)]
    pub fn feed_upstream_tls(&mut self, bytes: &[u8]) -> Result<String, JsValue> {
        let step = self
            .feed_upstream_tls_inner(bytes)
            .map_err(|err| JsValue::from_str(&err))?;

        Ok(json!({
            "toGuestBase64": BASE64.encode(step.to_guest),
            "toUpstreamBase64": BASE64.encode(step.to_upstream),
            "peerClosed": step.peer_closed,
        })
        .to_string())
    }

    /// Notify the upstream TLS peer of EOF and return any encrypted `close_notify` alert bytes.
    #[wasm_bindgen(js_name = closeGuest)]
    pub fn close_guest(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.upstream_tls.is_handshaking() {
            self.guest_eof_pending = true;
            return out;
        }
        self.upstream_tls.send_close_notify();
        let _ = drain_client_tls(&mut self.upstream_tls, &mut out);
        out
    }

    /// Notify the guest TLS peer of EOF and return any encrypted `close_notify` alert bytes.
    #[wasm_bindgen(js_name = closeUpstream)]
    pub fn close_upstream(&mut self) -> Vec<u8> {
        self.guest_tls.send_close_notify();
        let mut out = Vec::new();
        let _ = drain_server_tls(&mut self.guest_tls, &mut out);
        out
    }
}

impl WasmTlsMitmStream {
    pub(crate) fn feed_guest_tls_inner(&mut self, bytes: &[u8]) -> Result<TlsMitmStep, String> {
        let mut to_guest = Vec::new();
        let mut to_upstream = Vec::new();

        if self.closed {
            return Ok(TlsMitmStep {
                to_guest,
                to_upstream,
                action: "block",
                peer_closed: true,
            });
        }

        let mut cursor = Cursor::new(bytes);
        let mut peer_closed = false;

        while (cursor.position() as usize) < bytes.len() {
            let read_n = self
                .guest_tls
                .read_tls(&mut cursor)
                .map_err(|err| format!("guest TLS read failed: {err}"))?;
            if read_n == 0 {
                break;
            }

            let io_state = match self.guest_tls.process_new_packets() {
                Ok(state) => state,
                Err(err) => {
                    let _ = drain_server_tls(&mut self.guest_tls, &mut to_guest);
                    return Err(format!("guest TLS protocol error: {err}"));
                }
            };

            if io_state.peer_has_closed() {
                peer_closed = true;
            }

            let mut plaintext = Vec::new();
            read_plaintext(self.guest_tls.reader(), &mut plaintext)?;

            if !plaintext.is_empty() {
                match self.secrets.substitute(&plaintext) {
                    Ok(substituted) => {
                        write_client_plaintext(
                            &mut self.upstream_tls,
                            substituted.as_ref(),
                            &mut to_upstream,
                        )?;
                    }
                    Err(action) => {
                        self.closed = true;
                        let label = violation_action_label(&action);

                        if action != SecretViolationAction::BlockAndTerminate
                            && self.shared.secret_deny_response_enabled()
                            && let Some(deny) = self
                                .secrets
                                .http1_violation_response(self.shared.secret_deny_message())
                        {
                            let _ =
                                write_server_plaintext(&mut self.guest_tls, &deny, &mut to_guest);
                            self.guest_tls.send_close_notify();
                        }

                        drain_server_tls(&mut self.guest_tls, &mut to_guest)?;

                        return Ok(TlsMitmStep {
                            to_guest,
                            to_upstream,
                            action: label,
                            peer_closed: true,
                        });
                    }
                }
            }
            drain_server_tls(&mut self.guest_tls, &mut to_guest)?;
            drain_client_tls(&mut self.upstream_tls, &mut to_upstream)?;
        }

        drain_server_tls(&mut self.guest_tls, &mut to_guest)?;
        drain_client_tls(&mut self.upstream_tls, &mut to_upstream)?;

        Ok(TlsMitmStep {
            to_guest,
            to_upstream,
            action: "allow",
            peer_closed,
        })
    }

    pub(crate) fn feed_upstream_tls_inner(&mut self, bytes: &[u8]) -> Result<TlsMitmStep, String> {
        let mut to_guest = Vec::new();
        let mut to_upstream = Vec::new();
        let mut cursor = Cursor::new(bytes);
        let mut peer_closed = false;

        while (cursor.position() as usize) < bytes.len() {
            let read_n = self
                .upstream_tls
                .read_tls(&mut cursor)
                .map_err(|err| format!("upstream TLS read failed: {err}"))?;
            if read_n == 0 {
                break;
            }

            let io_state = match self.upstream_tls.process_new_packets() {
                Ok(state) => state,
                Err(err) => {
                    let _ = drain_client_tls(&mut self.upstream_tls, &mut to_upstream);
                    return Err(format!("upstream TLS protocol error: {err}"));
                }
            };

            if io_state.peer_has_closed() {
                peer_closed = true;
            }

            let mut plaintext = Vec::new();
            read_plaintext(self.upstream_tls.reader(), &mut plaintext)?;

            if !plaintext.is_empty() {
                self.secrets.observe_upstream(&plaintext);
                write_server_plaintext(&mut self.guest_tls, &plaintext, &mut to_guest)?;
            }
            if self.guest_eof_pending && !self.upstream_tls.is_handshaking() {
                self.guest_eof_pending = false;
                self.upstream_tls.send_close_notify();
            }
            drain_client_tls(&mut self.upstream_tls, &mut to_upstream)?;
            drain_server_tls(&mut self.guest_tls, &mut to_guest)?;
        }

        drain_client_tls(&mut self.upstream_tls, &mut to_upstream)?;
        drain_server_tls(&mut self.guest_tls, &mut to_guest)?;

        Ok(TlsMitmStep {
            to_guest,
            to_upstream,
            action: "allow",
            peer_closed,
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

fn generate_ca() -> Result<(CertificateParams, P256KeyPair, Certificate), String> {
    let mut params = CertificateParams::default();
    params.serial_number = Some(random_serial_number());
    params
        .distinguished_name
        .push(DnType::CommonName, "microsandbox CA");
    params
        .distinguished_name
        .push(DnType::OrganizationName, "microsandbox");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

    let now_unix = Utc::now().timestamp();
    params.not_before = offset_from_unix(now_unix - NOT_BEFORE_SKEW_SECS)?;
    params.not_after = offset_from_unix(now_unix + CA_VALIDITY_SECS)?;

    let key = P256KeyPair::generate();
    let cert = params
        .self_signed(&key)
        .map_err(|err| format!("failed to self-sign ephemeral TLS CA: {err}"))?;

    Ok((params, key, cert))
}

fn build_client_config(
    provider: Arc<CryptoProvider>,
    verify_upstream: bool,
    extra_ca_pems: &[String],
) -> Result<Arc<ClientConfig>, String> {
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|err| format!("failed to configure upstream TLS versions: {err}"))?;

    let mut config = if verify_upstream {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        for pem in extra_ca_pems {
            let mut cursor = Cursor::new(pem.as_bytes());
            for cert in CertificateDer::pem_reader_iter(&mut cursor) {
                let cert = cert.map_err(|err| format!("invalid upstream CA PEM: {err}"))?;
                roots
                    .add(cert)
                    .map_err(|err| format!("failed to add upstream CA cert: {err}"))?;
            }
        }

        builder.with_root_certificates(roots).with_no_client_auth()
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerifier { provider }))
            .with_no_client_auth()
    };

    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

fn random_serial_number() -> SerialNumber {
    let key_bytes = P256SigningKey::generate().to_bytes();
    let mut serial = [0u8; 16];
    serial.copy_from_slice(&key_bytes[..16]);
    // RFC 5280 requires a positive non-zero serial number (clear MSB, ensure non-zero).
    serial[0] &= 0x7f;
    serial[15] |= 0x01;
    SerialNumber::from_slice(&serial)
}

fn offset_from_unix(secs: i64) -> Result<OffsetDateTime, String> {
    OffsetDateTime::from_unix_timestamp(secs)
        .map_err(|err| format!("invalid certificate timestamp {secs}: {err}"))
}

fn read_plaintext(mut reader: impl Read, out: &mut Vec<u8>) -> Result<(), String> {
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            Err(err) if err.kind() == ErrorKind::WouldBlock => break,
            Err(err) if err.kind() == ErrorKind::UnexpectedEof => break,
            Err(err) => return Err(format!("TLS plaintext read failed: {err}")),
        }
    }
    Ok(())
}

fn write_server_plaintext(
    conn: &mut ServerConnection,
    mut data: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), String> {
    while !data.is_empty() {
        let written = conn
            .writer()
            .write(data)
            .map_err(|err| format!("guest TLS write failed: {err}"))?;
        if written == 0 {
            drain_server_tls(conn, out)?;
            let retry = conn
                .writer()
                .write(data)
                .map_err(|err| format!("guest TLS write failed: {err}"))?;
            if retry == 0 {
                return Err("guest TLS write made no progress".to_owned());
            }
            data = &data[retry..];
        } else {
            data = &data[written..];
        }
        drain_server_tls(conn, out)?;
    }
    Ok(())
}

fn write_client_plaintext(
    conn: &mut ClientConnection,
    mut data: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), String> {
    while !data.is_empty() {
        let written = conn
            .writer()
            .write(data)
            .map_err(|err| format!("upstream TLS write failed: {err}"))?;
        if written == 0 {
            drain_client_tls(conn, out)?;
            let retry = conn
                .writer()
                .write(data)
                .map_err(|err| format!("upstream TLS write failed: {err}"))?;
            if retry == 0 {
                return Err("upstream TLS write made no progress".to_owned());
            }
            data = &data[retry..];
        } else {
            data = &data[written..];
        }
        drain_client_tls(conn, out)?;
    }
    Ok(())
}

fn drain_server_tls(conn: &mut ServerConnection, out: &mut Vec<u8>) -> Result<(), String> {
    while conn.wants_write() {
        conn.write_tls(out)
            .map_err(|err| format!("guest TLS write_tls failed: {err}"))?;
    }
    Ok(())
}

fn drain_client_tls(conn: &mut ClientConnection, out: &mut Vec<u8>) -> Result<(), String> {
    while conn.wants_write() {
        conn.write_tls(out)
            .map_err(|err| format!("upstream TLS write_tls failed: {err}"))?;
    }
    Ok(())
}

fn violation_action_label(action: &SecretViolationAction) -> &'static str {
    match action {
        SecretViolationAction::Block => "block",
        SecretViolationAction::BlockAndLog => "block_and_log",
        SecretViolationAction::BlockAndTerminate => "block_and_terminate",
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use microsandbox_network::config::HttpConfig;
    use microsandbox_network::secrets::config::{HostPattern, SecretEntry, SecretSubstitution};
    use microsandbox_network::shared::ResolvedHostnameFamily;
    use zeroize::Zeroizing;

    use super::*;

    fn test_upstream_server(domain: &str) -> (ServerConnection, String) {
        let mut params = CertificateParams::new(vec![domain.to_owned()]).unwrap();
        params.serial_number = Some(random_serial_number());
        let now = Utc::now().timestamp();
        params.not_before = offset_from_unix(now - 60).unwrap();
        params.not_after = offset_from_unix(now + 3600).unwrap();
        let key = P256KeyPair::generate();
        let cert = params.self_signed(&key).unwrap();
        let pem = cert.pem();
        let server_cfg =
            ServerConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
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
        let client_cfg =
            ClientConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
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
    ) -> &'static str {
        let mut last_action = "allow";

        for _ in 0..8 {
            let mut progressed = false;

            // Guest -> MITM
            let mut g_out = Vec::new();
            drain_client_tls(guest, &mut g_out).unwrap();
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
            drain_server_tls(upstream, &mut u_out).unwrap();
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
        assert_eq!(action, "allow");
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
        assert_eq!(evil_action, "block");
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
}
