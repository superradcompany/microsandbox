//! Role-specific TLS material for a single jailed runtime boot.

use std::io;

use rustls_pki_types::{CertificateDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{CertificateBytes, PreparedInterceptCa};
use crate::certificate_authority::CertAuthority;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Public chain and run identity. No private key, host path, or reusable signing token.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JailedInterceptCa {
    boot: [u8; 16],
    chain: Vec<CertificateBytes>,
}

/// Host-only owner. Deliberately neither serializable, cloneable nor printable.
pub struct HostHeldInterceptCa {
    boot: [u8; 16],
    ca: CertAuthority,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl HostHeldInterceptCa {
    /// The TLS worker keeps the generated leaf key and all session traffic keys. Neither
    /// the peer nor the wire protocol gets a signing primitive or exportable leaf key.
    #[cfg(feature = "jailed-tls-responder")]
    pub(super) fn denial_tls_config(
        &self,
        host: &str,
    ) -> io::Result<std::sync::Arc<rustls::ServerConfig>> {
        crate::domain_certificate::generate_domain_cert(host, &self.ca, 1)
            .map(|leaf| leaf.server_config)
            .map_err(|_| io::Error::other("could not initialize denial TLS"))
    }
    /// Non-secret receipt that launch can bind to the boot and the captured snapshot.
    pub fn fingerprint(&self) -> [u8; 32] {
        Sha256::digest(self.ca.cert_der.as_ref()).into()
    }

    pub(super) fn capture(
        boot: [u8; 16],
        identity: PreparedInterceptCa,
    ) -> io::Result<(JailedInterceptCa, Self)> {
        let ca = CertAuthority::load(&identity.certificate, &identity.key)
            .map_err(|_| io::Error::other("invalid TLS interception identity"))?;
        ca.verify_signing_key()
            .map_err(|_| io::Error::other("TLS interception key does not match its certificate"))?;
        // A configured PEM bundle can legally also contain the key. Rebuild the
        // guest-visible chain from certificate blocks, never relay the source blob.
        let chain = CertificateDer::pem_slice_iter(&ca.cert_pem())
            .map(|cert| cert.map(|cert| CertificateBytes(cert.to_vec())))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| io::Error::other("invalid TLS interception chain"))?;
        let public = JailedInterceptCa { boot, chain };
        let signer = Self { boot, ca };
        signer.verify_binding(&public)?;
        Ok((public, signer))
    }

    /// Reject a signer for a different boot, even when a fork deliberately shares the CA.
    pub fn verify_binding(&self, public: &JailedInterceptCa) -> io::Result<()> {
        public.verify(self.boot, self.fingerprint())?;
        let pem = self.ca.cert_pem();
        let expected =
            CertificateDer::pem_slice_iter(&pem).map(|cert| cert.map(|cert| cert.to_vec()));
        if !expected
            .map(|cert| cert.ok())
            .eq(public.chain.iter().map(|cert| Some(cert.0.clone())))
        {
            return Err(io::Error::other(
                "TLS interception certificate chain mismatch",
            ));
        }
        Ok(())
    }
}

impl JailedInterceptCa {
    /// Bind the signing certificate to independently trusted boot and CA identities.
    pub fn verify(&self, boot: [u8; 16], fingerprint: [u8; 32]) -> io::Result<()> {
        if boot == [0; 16]
            || self.boot != boot
            || !self
                .chain
                .first()
                .is_some_and(|cert| <[u8; 32]>::from(Sha256::digest(&cert.0)) == fingerprint)
        {
            return Err(io::Error::other(
                "TLS interception signer identity mismatch",
            ));
        }
        // Even a PEM item labelled CERTIFICATE can contain trailing bytes. Only
        // complete X.509 objects belong in the runtime handoff.
        for certificate in &self.chain {
            if !matches!(
                x509_parser::parse_x509_certificate(&certificate.0),
                Ok(([], _))
            ) {
                return Err(io::Error::other(
                    "invalid public TLS interception certificate",
                ));
            }
        }
        Ok(())
    }
}
