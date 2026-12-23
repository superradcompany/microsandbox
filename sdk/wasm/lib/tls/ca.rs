//! Ephemeral P-256 CA, per-domain leaf certificate minting, and upstream TLS client configs.

use std::io::Cursor;
use std::net::IpAddr;
use std::sync::Arc;

use chrono::Utc;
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
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use time::OffsetDateTime;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Ephemeral CA validity window in seconds (10 years).
const CA_VALIDITY_SECS: i64 = 10 * 365 * 24 * 60 * 60;

/// Generated per-domain leaf certificate validity window in seconds (24 hours).
const LEAF_VALIDITY_SECS: i64 = 24 * 60 * 60;

/// Backdate certificate `not_before` by 5 minutes to tolerate minor clock skew.
const NOT_BEFORE_SKEW_SECS: i64 = 5 * 60;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Pure-Rust ECDSA P-256 key pair compatible with both `rcgen` and `rustls`.
pub(super) struct P256KeyPair {
    signing_key: P256SigningKey,
    public_sec1: Vec<u8>,
}

/// Upstream certificate verifier that accepts any server certificate (`verify_upstream = false`).
#[derive(Debug)]
struct NoCertVerifier {
    provider: Arc<CryptoProvider>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl P256KeyPair {
    /// Generate a fresh ECDSA P-256 key pair and cache its uncompressed SEC1 public key bytes.
    pub(super) fn generate() -> Self {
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

    /// Encode this key pair as a PKCS#8 DER private key suitable for `rustls`.
    pub(super) fn to_rustls_private_key(&self) -> Result<PrivateKeyDer<'static>, String> {
        let pkcs8 = self
            .signing_key
            .to_pkcs8_der()
            .map_err(|err| format!("failed to encode P-256 key as PKCS#8: {err}"))?;
        Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            pkcs8.as_bytes().to_vec(),
        )))
    }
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

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Mint an ephemeral self-signed P-256 root CA certificate for guest TLS interception.
pub(super) fn generate_ca() -> Result<(CertificateParams, P256KeyPair, Certificate), String> {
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

/// Sign a short-lived server leaf certificate for `domain` (or IP literal) under the ephemeral CA.
pub(super) fn generate_leaf_cert(
    ca_params: &CertificateParams,
    ca_key: &P256KeyPair,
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

    let issuer = Issuer::from_params(ca_params, ca_key);
    let leaf_key = P256KeyPair::generate();
    let leaf_cert = params
        .signed_by(&leaf_key, &issuer)
        .map_err(|err| format!("failed to sign leaf cert for `{domain}`: {err}"))?;

    Ok((leaf_cert.der().clone(), leaf_key, expires_at_unix))
}

/// Build an upstream `rustls` client config using Mozilla roots plus any caller-provided CA PEMs.
pub(super) fn build_client_config(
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

/// Generate a random positive non-zero 16-byte X.509 serial number per RFC 5280.
pub(super) fn random_serial_number() -> SerialNumber {
    let key_bytes = P256SigningKey::generate().to_bytes();
    let mut serial = [0u8; 16];
    serial.copy_from_slice(&key_bytes[..16]);
    // RFC 5280 requires a positive non-zero serial number (clear MSB, ensure non-zero).
    serial[0] &= 0x7f;
    serial[15] |= 0x01;
    SerialNumber::from_slice(&serial)
}

/// Convert a Unix epoch timestamp in seconds into an `OffsetDateTime` for certificate validity fields.
pub(super) fn offset_from_unix(secs: i64) -> Result<OffsetDateTime, String> {
    OffsetDateTime::from_unix_timestamp(secs)
        .map_err(|err| format!("invalid certificate timestamp {secs}: {err}"))
}
