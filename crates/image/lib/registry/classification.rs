//! Retry classification for `oci-client` failures.

use std::{
    error::Error,
    io::{self, ErrorKind},
};

use oci_client::errors::{OciDistributionError, OciErrorCode};

use crate::retry::Retryable;

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Retryable for OciDistributionError {
    /// Whether a registry error can reasonably succeed when retried.
    ///
    /// Invalid credentials, missing content, and protocol errors are permanent.
    fn is_transient(&self) -> bool {
        match self {
            OciDistributionError::ServerError { code, .. }
            | OciDistributionError::AuthenticationFailure { status: code, .. } => {
                is_transient_status(*code)
            }
            OciDistributionError::RegistryError { code, envelope, .. } => {
                is_transient_status(*code)
                    || envelope
                        .errors
                        .iter()
                        .any(|error| error.code == OciErrorCode::Toomanyrequests)
            }
            OciDistributionError::RequestError(source) => {
                source.is_timeout() || source.is_connect() || has_transient_io_source(source)
            }
            OciDistributionError::IoError(source) => is_transient_io_kind(source.kind()),
            _ => false,
        }
    }

    /// Log-safe description of a registry failure.
    ///
    /// Registry errors embed request URLs and response bodies. Blob downloads
    /// are commonly redirected to signed object-storage URLs, so logging the
    /// full error would write a bearer-equivalent token into logs on every
    /// retry. OCI envelope codes can also be registry-defined (`Other`), so
    /// they are not echoed.
    fn reason(&self) -> String {
        match self {
            OciDistributionError::ServerError { code, .. } => format!("HTTP {code}"),
            OciDistributionError::AuthenticationFailure { status, .. } => {
                format!("token endpoint HTTP {status}")
            }
            OciDistributionError::RegistryError { code, envelope, .. } => {
                if envelope
                    .errors
                    .iter()
                    .any(|error| error.code == OciErrorCode::Toomanyrequests)
                {
                    "OCI TOOMANYREQUESTS".to_string()
                } else if is_transient_status(*code) {
                    format!("HTTP {code}")
                } else {
                    "OCI registry error".to_string()
                }
            }
            OciDistributionError::RequestError(source) if source.is_timeout() => {
                "request timeout".to_string()
            }
            OciDistributionError::RequestError(source) if source.is_connect() => {
                "connection failure".to_string()
            }
            OciDistributionError::RequestError(_) => "request transport failure".to_string(),
            OciDistributionError::IoError(source) => format!("io {:?}", source.kind()),
            _ => "registry error".to_string(),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Whether an HTTP status represents a temporary server or throttling failure.
///
/// `501 Not Implemented` and `505 HTTP Version Not Supported` describe a
/// permanent mismatch, so retrying them only delays the error.
fn is_transient_status(code: u16) -> bool {
    matches!(code, 408 | 429) || ((500..=599).contains(&code) && !matches!(code, 501 | 505))
}

/// Find transport failures wrapped by the HTTP client, such as an incomplete
/// response body.
fn has_transient_io_source(error: &dyn Error) -> bool {
    let mut source = error.source();
    while let Some(error) = source {
        if let Some(io_error) = error.downcast_ref::<io::Error>()
            && is_transient_io_kind(io_error.kind())
        {
            return true;
        }
        source = error.source();
    }
    false
}

/// Whether an I/O failure is a transient connection problem.
fn is_transient_io_kind(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::TimedOut
            | ErrorKind::UnexpectedEof
    )
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use oci_client::errors::{OciEnvelope, OciError};

    use super::*;

    fn server_error(code: u16) -> OciDistributionError {
        OciDistributionError::ServerError {
            code,
            url: "https://mirror.example/v2/image/blobs/sha256:00".into(),
            message: String::new(),
        }
    }

    fn envelope_error(code: OciErrorCode) -> OciDistributionError {
        OciDistributionError::RegistryError {
            code: 400,
            envelope: OciEnvelope {
                errors: vec![OciError {
                    code,
                    message: String::new(),
                    detail: serde_json::Value::Null,
                }],
            },
            url: "https://mirror.example/v2/image/manifests/latest".into(),
        }
    }

    #[test]
    fn transient_status_codes_are_retried() {
        for code in [408, 429, 500, 502, 503, 504, 507, 509, 520, 599] {
            assert!(
                server_error(code).is_transient(),
                "status {code} must be transient"
            );
        }
    }

    #[test]
    fn permanent_status_codes_are_not_retried() {
        for code in [400, 401, 403, 404, 409, 501, 505] {
            assert!(
                !server_error(code).is_transient(),
                "status {code} must not be transient"
            );
        }
    }

    #[test]
    fn throttling_envelope_is_retried() {
        assert!(envelope_error(OciErrorCode::Toomanyrequests).is_transient());
    }

    #[test]
    fn retryable_http_status_is_honored_with_an_oci_envelope() {
        for code in [408, 429] {
            let error = OciDistributionError::RegistryError {
                code,
                envelope: OciEnvelope { errors: Vec::new() },
                url: "https://registry.example/v2/image/manifests/latest".into(),
            };
            assert!(error.is_transient());
        }
    }

    #[test]
    fn permanent_envelope_is_not_retried() {
        for code in [
            OciErrorCode::Unauthorized,
            OciErrorCode::Denied,
            OciErrorCode::ManifestUnknown,
        ] {
            let label = format!("{code:?}");
            assert!(!envelope_error(code).is_transient(), "{label}");
        }
    }

    #[test]
    fn unauthorized_is_not_retried() {
        let error = OciDistributionError::UnauthorizedError {
            url: "https://mirror.example/v2/image/manifests/latest".into(),
        };

        assert!(!error.is_transient());
    }

    #[test]
    fn retry_reason_omits_urls_and_response_bodies() {
        let signed = OciDistributionError::ServerError {
            code: 503,
            url: "https://storage.example/blob?sig=secret-token".into(),
            message: "secret response body".into(),
        };
        let reason = signed.reason();
        assert_eq!(reason, "HTTP 503");
        assert!(!reason.contains("secret"), "reason leaked: {reason}");

        let token = OciDistributionError::AuthenticationFailure {
            status: 503,
            reason: "secret token response".into(),
        };
        assert_eq!(token.reason(), "token endpoint HTTP 503");

        let envelope = OciDistributionError::RegistryError {
            code: 429,
            envelope: OciEnvelope {
                errors: vec![OciError {
                    code: OciErrorCode::Toomanyrequests,
                    message: "secret response body".into(),
                    detail: serde_json::Value::Null,
                }],
            },
            url: "https://mirror.example/v2/image?token=secret-token".into(),
        };
        let reason = envelope.reason();
        assert_eq!(reason, "OCI TOOMANYREQUESTS");
        assert!(!reason.contains("secret"), "reason leaked: {reason}");

        // Registry-defined codes are untrusted and can themselves carry a URL.
        let unknown = OciDistributionError::RegistryError {
            code: 400,
            envelope: OciEnvelope {
                errors: vec![OciError {
                    code: OciErrorCode::Other(
                        "https://storage.example/blob?sig=secret-token".to_string(),
                    ),
                    message: "secret response body".to_string(),
                    detail: serde_json::Value::Null,
                }],
            },
            url: "https://mirror.example/v2/image?token=secret-token".into(),
        };
        let reason = unknown.reason();
        assert_eq!(reason, "OCI registry error");
        assert!(!reason.contains("secret"), "reason leaked: {reason}");
    }
}
