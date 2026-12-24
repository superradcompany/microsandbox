//! Release checksum manifest parsing and SHA-256 verification.

use std::fmt;

use sha2::{Digest as _, Sha256};

use crate::{GITHUB_ORG, MICROSANDBOX_REPO};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Filename of the checksum manifest published with every GitHub release.
pub const RELEASE_CHECKSUMS_FILENAME: &str = "checksums.sha256";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Failure to parse or verify a published release checksum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseChecksumError {
    /// A manifest line did not contain a digest and filename separated by whitespace.
    MalformedLine {
        /// One-based manifest line number.
        line: usize,
    },
    /// A manifest line carried a digest that was not 64 hexadecimal characters.
    InvalidManifestDigest {
        /// One-based manifest line number.
        line: usize,
    },
    /// The manifest has no entry for the requested asset.
    MissingAsset {
        /// Release asset filename that was requested.
        asset: String,
    },
    /// The manifest contains more than one entry for the requested asset.
    DuplicateAsset {
        /// Release asset filename that was duplicated.
        asset: String,
    },
    /// An expected digest is not a valid SHA-256 value.
    InvalidDigest {
        /// The rejected digest text.
        digest: String,
    },
    /// The downloaded bytes do not match the expected digest.
    Mismatch {
        /// Normalized digest from the manifest or caller.
        expected: String,
        /// Digest calculated from the downloaded bytes.
        actual: String,
    },
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl fmt::Display for ReleaseChecksumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReleaseChecksumError::MalformedLine { line } => {
                write!(f, "malformed checksum manifest line {line}")
            }
            ReleaseChecksumError::InvalidManifestDigest { line } => {
                write!(f, "invalid SHA-256 digest on checksum manifest line {line}")
            }
            ReleaseChecksumError::MissingAsset { asset } => {
                write!(f, "checksum manifest has no entry for {asset}")
            }
            ReleaseChecksumError::DuplicateAsset { asset } => {
                write!(f, "checksum manifest has duplicate entries for {asset}")
            }
            ReleaseChecksumError::InvalidDigest { digest } => {
                write!(f, "invalid expected SHA-256 digest: {digest}")
            }
            ReleaseChecksumError::Mismatch { expected, actual } => {
                write!(f, "SHA-256 mismatch: expected {expected}, got {actual}")
            }
        }
    }
}

impl std::error::Error for ReleaseChecksumError {}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Return the GitHub download URL for a release's checksum manifest.
pub fn release_checksums_url(version: &str) -> String {
    format!(
        "https://github.com/{GITHUB_ORG}/{MICROSANDBOX_REPO}/releases/download/v{version}/{RELEASE_CHECKSUMS_FILENAME}"
    )
}

/// Extract the expected SHA-256 digest for one release asset from `checksums.sha256`.
pub fn parse_release_checksum(manifest: &str, asset: &str) -> Result<String, ReleaseChecksumError> {
    let mut expected = None;

    for (index, raw_line) in manifest.lines().enumerate() {
        let line_number = index + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        let split = line
            .find(|character: char| character.is_ascii_whitespace())
            .ok_or(ReleaseChecksumError::MalformedLine { line: line_number })?;
        let digest = &line[..split];
        if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(ReleaseChecksumError::InvalidManifestDigest { line: line_number });
        }

        let name = line[split..].trim_start();
        let name = name.strip_prefix('*').unwrap_or(name);
        if name != asset {
            continue;
        }
        if expected.is_some() {
            return Err(ReleaseChecksumError::DuplicateAsset {
                asset: asset.to_owned(),
            });
        }
        expected = Some(digest.to_ascii_lowercase());
    }

    expected.ok_or_else(|| ReleaseChecksumError::MissingAsset {
        asset: asset.to_owned(),
    })
}

/// Verify downloaded bytes against an expected SHA-256 digest.
pub fn verify_release_asset(bytes: &[u8], expected: &str) -> Result<(), ReleaseChecksumError> {
    let expected = expected.strip_prefix("sha256:").unwrap_or(expected);
    if expected.len() != 64 || !expected.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ReleaseChecksumError::InvalidDigest {
            digest: expected.to_owned(),
        });
    }

    let actual = sha256_hex(bytes);
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(ReleaseChecksumError::Mismatch {
            expected: expected.to_ascii_lowercase(),
            actual,
        });
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn parses_text_and_binary_manifest_entries() {
        let manifest = format!(
            "{EMPTY_SHA256}  microsandbox-darwin-aarch64.tar.gz\n\
             {ABC_SHA256} *agentd-aarch64\n"
        );

        assert_eq!(
            parse_release_checksum(&manifest, "microsandbox-darwin-aarch64.tar.gz").unwrap(),
            EMPTY_SHA256
        );
        assert_eq!(
            parse_release_checksum(&manifest, "agentd-aarch64").unwrap(),
            ABC_SHA256
        );
    }

    #[test]
    fn rejects_missing_duplicate_and_malformed_entries() {
        let manifest = format!("{EMPTY_SHA256}  agentd-aarch64\n");
        assert_eq!(
            parse_release_checksum(&manifest, "msb-linux-x86_64").unwrap_err(),
            ReleaseChecksumError::MissingAsset {
                asset: "msb-linux-x86_64".into()
            }
        );

        let duplicate = format!("{manifest}{ABC_SHA256}  agentd-aarch64\n");
        assert_eq!(
            parse_release_checksum(&duplicate, "agentd-aarch64").unwrap_err(),
            ReleaseChecksumError::DuplicateAsset {
                asset: "agentd-aarch64".into()
            }
        );

        assert_eq!(
            parse_release_checksum("not-a-digest\n", "agentd-aarch64").unwrap_err(),
            ReleaseChecksumError::MalformedLine { line: 1 }
        );
        assert_eq!(
            parse_release_checksum("1234  agentd-aarch64\n", "agentd-aarch64").unwrap_err(),
            ReleaseChecksumError::InvalidManifestDigest { line: 1 }
        );
    }

    #[test]
    fn verifies_sha256_digests_and_reports_mismatches() {
        verify_release_asset(b"", EMPTY_SHA256).unwrap();
        verify_release_asset(b"abc", ABC_SHA256).unwrap();

        let error = verify_release_asset(b"abc", EMPTY_SHA256).unwrap_err();
        assert_eq!(
            error,
            ReleaseChecksumError::Mismatch {
                expected: EMPTY_SHA256.into(),
                actual: ABC_SHA256.into(),
            }
        );
        assert!(matches!(
            verify_release_asset(b"abc", "sha256:xyz").unwrap_err(),
            ReleaseChecksumError::InvalidDigest { .. }
        ));
    }

    #[test]
    fn checksums_url_is_versioned() {
        assert_eq!(
            release_checksums_url("0.8.7"),
            "https://github.com/superradcompany/microsandbox/releases/download/v0.8.7/checksums.sha256"
        );
    }
}
