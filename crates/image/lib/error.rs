//! Error types for image operations.

use std::path::PathBuf;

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

    /// A cached image cannot be marked as a local archive because its backing
    /// artifacts are missing or invalid for the requested materialization.
    #[error(
        "cached image {reference} is incomplete; re-load it from its archive before marking it local"
    )]
    LocalArchiveIncomplete {
        /// The image reference.
        reference: String,
    },

    /// A cached image cannot be marked as a local archive because its recorded
    /// provenance is not compatible with an offline local-archive mark.
    #[error(
        "refusing to mark {reference} as local_archive: it was cached with {provenance:?} provenance"
    )]
    ProvenanceNotMarkable {
        /// The image reference.
        reference: String,
        /// The provenance recorded on the cache entry.
        provenance: crate::CacheAuthProvenance,
    },

    /// A cached image with unverified (`unknown`) provenance could not be
    /// revalidated against its registry, so its reuse remains unconfirmed.
    ///
    /// The remedy depends on whether the entry's backing artifacts were complete:
    /// a complete entry can also be re-attributed by marking it as loaded from a
    /// local archive, while an incomplete entry must be re-loaded from its archive
    /// before it can be reused offline.
    #[error(
        "cached image {reference} has unverified provenance and could not be revalidated against the registry: {source}; {}",
        cache_provenance_remedy(*complete)
    )]
    CacheProvenanceUnverified {
        /// The image reference.
        reference: String,
        /// Whether the cached entry's backing artifacts were complete.
        complete: bool,
        /// The registry or revalidation error that prevented confirmation.
        #[source]
        source: Box<ImageError>,
    },

    /// Invalid PEM certificate data.
    #[error("invalid PEM certificate: {0}")]
    InvalidCertificate(String),

    /// General I/O error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Remedy text for a cached entry whose unverified provenance could not be
/// revalidated against its registry.
///
/// Complete entries can alternatively be re-attributed offline by marking them
/// as loaded from a local archive; incomplete entries must be re-loaded from
/// their archive first.
fn cache_provenance_remedy(complete: bool) -> &'static str {
    if complete {
        "if it was loaded from a local archive it can be marked as locally loaded for offline reuse, otherwise supply registry credentials"
    } else {
        "re-load it from its archive"
    }
}

//--------------------------------------------------------------------------------------------------
// Type Aliases
//--------------------------------------------------------------------------------------------------

/// Result type for image operations.
pub type ImageResult<T> = Result<T, ImageError>;
