use std::collections::HashMap;

use oci_client::{
    Client,
    client::{Certificate, CertificateEncoding, ClientConfig, ClientProtocol},
};
use rustls_pki_types::{CertificateDer, pem::PemObject};
use url::Url;

use microsandbox_types::RegistryAuth;

use crate::{
    cache::GlobalCache,
    error::{ImageError, ImageResult},
    platform::Platform,
};

use super::client::{Registry, resolve_platform_digest};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Builder for constructing a [`Registry`] client with optional auth and TLS settings.
pub struct RegistryBuilder {
    pub(super) platform: Platform,
    pub(super) cache: GlobalCache,
    pub(super) auth: oci_client::secrets::RegistryAuth,
    pub(super) insecure_registries: Vec<String>,
    pub(super) extra_ca_certs: Vec<Vec<u8>>,
    trusted_token_origins: Option<TrustedTokenOrigins>,
}

struct TrustedTokenOrigins {
    registry: String,
    origins: Vec<String>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl RegistryBuilder {
    /// Create a registry builder with anonymous authentication and default TLS settings.
    pub(crate) fn new(platform: Platform, cache: GlobalCache) -> Self {
        Self {
            platform,
            cache,
            auth: oci_client::secrets::RegistryAuth::Anonymous,
            insecure_registries: Vec::new(),
            extra_ca_certs: Vec::new(),
            trusted_token_origins: None,
        }
    }

    /// Set authentication credentials for the registry.
    pub fn auth(mut self, auth: RegistryAuth) -> Self {
        self.auth = match auth {
            RegistryAuth::Anonymous => oci_client::secrets::RegistryAuth::Anonymous,
            RegistryAuth::Basic { username, password } => {
                oci_client::secrets::RegistryAuth::Basic(username, password)
            }
        };
        self
    }

    /// Add registries that should be accessed over plain HTTP instead of HTTPS.
    pub fn add_insecure_registries(mut self, registries: Vec<String>) -> Self {
        self.insecure_registries.extend(registries);
        self
    }

    /// Add PEM-encoded CA root certificates to trust.
    pub fn extra_ca_certs(mut self, certs: Vec<Vec<u8>>) -> Self {
        self.extra_ca_certs = certs;
        self
    }

    /// Set the additional HTTPS origins allowed to receive credentials for a registry.
    ///
    /// This replaces the builder's token-origin approval. Use the registry key
    /// returned by `Reference::resolve_registry()`.
    pub fn trusted_token_origins(mut self, registry: &str, origins: Vec<String>) -> Self {
        self.trusted_token_origins = (!origins.is_empty()).then(|| TrustedTokenOrigins {
            registry: registry.to_owned(),
            origins,
        });
        self
    }

    /// Build the registry client.
    ///
    /// Returns [`ImageError::InvalidCertificate`] if any PEM data in
    /// `extra_ca_certs` cannot be parsed as valid certificates.
    /// Returns [`ImageError::InvalidTokenOrigin`] for invalid token origins.
    pub fn build(self) -> ImageResult<Registry> {
        let protocol = if self.insecure_registries.is_empty() {
            ClientProtocol::Https
        } else {
            ClientProtocol::HttpsExcept(self.insecure_registries)
        };

        let mut extra_root_certificates = Vec::new();
        for (i, pem_data) in self.extra_ca_certs.into_iter().enumerate() {
            let certs: Vec<_> = CertificateDer::pem_slice_iter(&pem_data)
                .collect::<Result<_, _>>()
                .map_err(|e| {
                    ImageError::InvalidCertificate(format!("entry {i}: failed to parse: {e}"))
                })?;

            if certs.is_empty() {
                return Err(ImageError::InvalidCertificate(format!(
                    "entry {i}: no certificates found in PEM data"
                )));
            }

            for cert in certs {
                extra_root_certificates.push(Certificate {
                    encoding: CertificateEncoding::Der,
                    data: cert.to_vec(),
                });
            }
        }

        let trusted_token_origins =
            if let Some(TrustedTokenOrigins { registry, origins }) = self.trusted_token_origins {
                let urls = origins
                    .iter()
                    .enumerate()
                    .map(|(index, origin)| {
                        parse_token_origin(origin).ok_or_else(|| ImageError::InvalidTokenOrigin {
                            registry: registry.clone(),
                            index,
                        })
                    })
                    .collect::<ImageResult<_>>()?;
                HashMap::from([(registry, urls)])
            } else {
                HashMap::new()
            };

        let platform = self.platform.clone();
        let client = Client::try_from(ClientConfig {
            protocol,
            extra_root_certificates,
            trusted_token_origins,
            platform_resolver: Some(Box::new(move |manifests| {
                resolve_platform_digest(manifests, &platform)
            })),
            ..Default::default()
        })?;

        Ok(Registry {
            client,
            auth: self.auth,
            platform: self.platform,
            cache: self.cache,
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn parse_token_origin(value: &str) -> Option<Url> {
    let (scheme, authority) = value.split_once("://")?;
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if !scheme.eq_ignore_ascii_case("https")
        || authority.is_empty()
        || authority.contains(['/', '?', '#', '@', '\\', '*', '%'])
        || authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    Url::parse(value).ok()
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_origins_require_https_authorities() {
        for origin in [
            "https://gitlab.com",
            "https://auth.example:8443/",
            "https://[::1]:8443",
        ] {
            assert!(parse_token_origin(origin).is_some(), "{origin}");
        }

        for invalid in [
            "gitlab.com",
            "http://gitlab.com",
            "https:///gitlab.com",
            "https://*.gitlab.com",
            "https://%2a.gitlab.com",
            "https://user:secret@gitlab.com",
            "https://gitlab.com/token/..",
            "https://gitlab.com?scope=repository",
            "https://gitlab.com#token",
            "https://gitlab.com:invalid",
        ] {
            assert!(parse_token_origin(invalid).is_none(), "{invalid}");
        }
    }
}
