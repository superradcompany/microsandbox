//! Error types for image operations.

use std::path::PathBuf;

use oci_client::errors::{OciDistributionError, OciErrorCode};

use crate::platform::{Arch, Os};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Errors that can occur during image operations.
#[derive(Debug, thiserror::Error)]
pub enum ImageError {
    /// Network or registry communication error.
    #[error("registry error: {0}")]
    Registry(#[from] oci_client::errors::OciDistributionError),

    /// No manifest found matching the requested platform.
    #[error("no manifest for platform {os}/{arch} in {reference}")]
    PlatformNotFound {
        /// The image reference.
        reference: String,
        /// Requested OS.
        os: Os,
        /// Requested architecture.
        arch: Arch,
    },

    /// OCI manifest or index parsing failed.
    #[error("manifest parse error: {0}")]
    ManifestParse(String),

    /// Snapshot descriptor parsing, validation, or serialization failed.
    #[error(transparent)]
    SnapshotManifest(#[from] microsandbox_types::SnapshotManifestError),

    /// OCI image config parsing failed.
    #[error("config parse error: {0}")]
    ConfigParse(String),

    /// Layer download hash mismatch (possible corruption or tampering).
    #[error("digest mismatch for layer {digest}: expected {expected}, got {actual}")]
    DigestMismatch {
        /// The layer digest.
        digest: String,
        /// Expected hash.
        expected: String,
        /// Actual computed hash.
        actual: String,
    },

    /// Layer materialization failed.
    #[error("materialization failed for layer {digest}: {message}")]
    Materialize {
        /// The layer digest.
        digest: String,
        /// Error detail.
        message: String,
        /// The underlying error.
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },

    /// Cache I/O error.
    #[error("cache error at {}: {source}", path.display())]
    Cache {
        /// The path that caused the error.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Image not found in local cache (PullPolicy::Never).
    #[error("image not cached: {reference}")]
    NotCached {
        /// The image reference.
        reference: String,
    },

    /// Invalid PEM certificate data.
    #[error("invalid PEM certificate: {0}")]
    InvalidCertificate(String),

    /// General I/O error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl ImageError {
    /// Returns `true` when the registry definitively reported the requested manifest,
    /// repository, or blob as absent (rather than an auth, config, platform-mismatch,
    /// or transport failure).
    pub fn is_registry_artifact_missing(&self) -> bool {
        match self {
            Self::Registry(OciDistributionError::ServerError { code: 404, .. }) => true,
            Self::Registry(OciDistributionError::RegistryError { envelope, .. }) => {
                envelope.errors.iter().any(|e| {
                    matches!(
                        e.code,
                        OciErrorCode::ManifestUnknown
                            | OciErrorCode::ManifestBlobUnknown
                            | OciErrorCode::BlobUnknown
                            | OciErrorCode::NameUnknown
                            | OciErrorCode::NotFound
                    )
                })
            }
            _ => false,
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Type Aliases
//--------------------------------------------------------------------------------------------------

/// Result type for image operations.
pub type ImageResult<T> = Result<T, ImageError>;

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use oci_client::errors::{OciDistributionError, OciEnvelope, OciError, OciErrorCode};

    use super::ImageError;

    #[test]
    fn registry_artifact_missing_classifies_only_definitive_absence() {
        let missing_404 = ImageError::Registry(OciDistributionError::ServerError {
            code: 404,
            url: "https://registry.example/v2/repo/manifests/sha256:abc".into(),
            message: "not found".into(),
        });
        assert!(missing_404.is_registry_artifact_missing());

        let manifest_unknown = ImageError::Registry(OciDistributionError::RegistryError {
            url: "https://registry.example/v2/repo/manifests/sha256:abc".into(),
            envelope: OciEnvelope {
                errors: vec![OciError {
                    code: OciErrorCode::ManifestUnknown,
                    message: "manifest unknown".into(),
                    detail: serde_json::Value::Null,
                }],
            },
        });
        assert!(manifest_unknown.is_registry_artifact_missing());

        // Platform mismatch in an OCI index is NOT upstream artifact absence/GC.
        let platform_mismatch =
            ImageError::Registry(OciDistributionError::ImageManifestNotFoundError(
                "no entry found in image index manifest matching client's default platform".into(),
            ));
        assert!(!platform_mismatch.is_registry_artifact_missing());

        let unauthorized = ImageError::Registry(OciDistributionError::UnauthorizedError {
            url: "https://registry.example/v2/repo/manifests/sha256:abc".into(),
        });
        assert!(!unauthorized.is_registry_artifact_missing());

        let server_500 = ImageError::Registry(OciDistributionError::ServerError {
            code: 500,
            url: "https://registry.example/v2/repo/manifests/sha256:abc".into(),
            message: "internal".into(),
        });
        assert!(!server_500.is_registry_artifact_missing());
    }
}
