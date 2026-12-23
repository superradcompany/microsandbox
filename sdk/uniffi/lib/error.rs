//! Structured FFI error types and conversions between `sdk/rust` errors and UniFFI/C-ABI codes.

use std::io;

use microsandbox::{
    ChangeState, JobError, MicrosandboxError, ServiceError as RustServiceError, bridge_error_code,
};
use serde_json::json;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Wire error code for invalid configuration, arguments, or FFI pointers.
pub(crate) const CODE_INVALID_CONFIG: &str = "INVALID_CONFIG";

/// Wire error code for network policy validation failures.
pub(crate) const CODE_NETWORK_BUILDER: &str = "NETWORK_BUILDER";

/// Wire error code when a sandbox cannot be found.
pub(crate) const CODE_SANDBOX_NOT_FOUND: &str = "SANDBOX_NOT_FOUND";

/// Wire error code when a sandbox already exists.
pub(crate) const CODE_SANDBOX_ALREADY_EXISTS: &str = "SANDBOX_ALREADY_EXISTS";

/// Wire error code when a sandbox is not running.
pub(crate) const CODE_SANDBOX_NOT_RUNNING: &str = "SANDBOX_NOT_RUNNING";

/// Wire error code when a volume cannot be found.
pub(crate) const CODE_VOLUME_NOT_FOUND: &str = "VOLUME_NOT_FOUND";

/// Wire error code when a volume already exists.
pub(crate) const CODE_VOLUME_ALREADY_EXISTS: &str = "VOLUME_ALREADY_EXISTS";

/// Wire error code when a snapshot cannot be found.
pub(crate) const CODE_SNAPSHOT_NOT_FOUND: &str = "SNAPSHOT_NOT_FOUND";

/// Wire error code when a snapshot already exists.
pub(crate) const CODE_SNAPSHOT_ALREADY_EXISTS: &str = "SNAPSHOT_ALREADY_EXISTS";

/// Wire error code when a Cloud Service cannot be found.
pub(crate) const CODE_SERVICE_NOT_FOUND: &str = "SERVICE_NOT_FOUND";

/// Wire error code when a Cloud Service already exists.
pub(crate) const CODE_SERVICE_ALREADY_EXISTS: &str = "SERVICE_ALREADY_EXISTS";

/// Wire error code for structured Cloud Service mutation/control failures.
pub(crate) const CODE_SERVICE_ERROR: &str = "SERVICE_ERROR";

/// Wire error code when a feature is unavailable on the current backend or platform.
pub(crate) const CODE_UNSUPPORTED: &str = "UNSUPPORTED";

/// Wire error code when no connection to the backend could be established.
pub(crate) const CODE_CONNECT_FAILED: &str = "CONNECT_FAILED";

/// Wire error code for underlying host bridge or runtime transport failures.
pub(crate) const CODE_TRANSPORT_ERROR: &str = "TRANSPORT_ERROR";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Structured errors surfaced across Swift, Kotlin, and Dart FFI boundaries.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum NativeBridgeError {
    /// Configuration, name, hostname, or argument validation failed.
    #[error("{detail}")]
    InvalidConfig {
        /// Detailed error message.
        detail: String,
    },
    /// Network policy or DNS/CIDR/port rule validation failed.
    #[error("{detail}")]
    NetworkBuilder {
        /// Detailed error message.
        detail: String,
    },
    /// Sandbox was not found.
    #[error("{detail}")]
    SandboxNotFound {
        /// Detailed error message.
        detail: String,
    },
    /// Sandbox already exists.
    #[error("{detail}")]
    SandboxAlreadyExists {
        /// Detailed error message.
        detail: String,
    },
    /// Sandbox is not running.
    #[error("{detail}")]
    SandboxNotRunning {
        /// Detailed error message.
        detail: String,
    },
    /// Named volume was not found.
    #[error("{detail}")]
    VolumeNotFound {
        /// Detailed error message.
        detail: String,
    },
    /// Named volume already exists.
    #[error("{detail}")]
    VolumeAlreadyExists {
        /// Detailed error message.
        detail: String,
    },
    /// Snapshot was not found.
    #[error("{detail}")]
    SnapshotNotFound {
        /// Detailed error message.
        detail: String,
    },
    /// Snapshot already exists.
    #[error("{detail}")]
    SnapshotAlreadyExists {
        /// Detailed error message.
        detail: String,
    },
    /// Cloud Service was not found.
    #[error("{detail}")]
    ServiceNotFound {
        /// Detailed error message.
        detail: String,
    },
    /// Cloud Service already exists with a different target or state.
    #[error("{detail}")]
    ServiceAlreadyExists {
        /// Detailed error message.
        detail: String,
    },
    /// Cloud Service change was refused or its outcome is unknown.
    #[error("{detail}")]
    ServiceError {
        /// JSON object with structured Service error metadata:
        /// `{ "slug", "reason", "changeState", "retryAfterMs"?, "rawCode"?, "httpStatus"? }`.
        metadata_json: String,
        /// Detailed human-readable error message.
        detail: String,
    },
    /// Operation is unsupported on this backend/platform.
    #[error("{detail}")]
    Unsupported {
        /// Detailed error message.
        detail: String,
    },
    /// Connection to the backend could not be established (no request was sent; nothing changed).
    #[error("{detail}")]
    ConnectFailed {
        /// Detailed error message.
        detail: String,
    },
    /// Underlying host bridge transport error.
    #[error("{detail}")]
    Transport {
        /// Detailed error message.
        detail: String,
    },
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl NativeBridgeError {
    /// Return the stable cross-SDK error code string.
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig { .. } => CODE_INVALID_CONFIG,
            Self::NetworkBuilder { .. } => CODE_NETWORK_BUILDER,
            Self::SandboxNotFound { .. } => CODE_SANDBOX_NOT_FOUND,
            Self::SandboxAlreadyExists { .. } => CODE_SANDBOX_ALREADY_EXISTS,
            Self::SandboxNotRunning { .. } => CODE_SANDBOX_NOT_RUNNING,
            Self::VolumeNotFound { .. } => CODE_VOLUME_NOT_FOUND,
            Self::VolumeAlreadyExists { .. } => CODE_VOLUME_ALREADY_EXISTS,
            Self::SnapshotNotFound { .. } => CODE_SNAPSHOT_NOT_FOUND,
            Self::SnapshotAlreadyExists { .. } => CODE_SNAPSHOT_ALREADY_EXISTS,
            Self::ServiceNotFound { .. } => CODE_SERVICE_NOT_FOUND,
            Self::ServiceAlreadyExists { .. } => CODE_SERVICE_ALREADY_EXISTS,
            Self::ServiceError { .. } => CODE_SERVICE_ERROR,
            Self::Unsupported { .. } => CODE_UNSUPPORTED,
            Self::ConnectFailed { .. } => CODE_CONNECT_FAILED,
            Self::Transport { .. } => CODE_TRANSPORT_ERROR,
        }
    }

    /// Parse a cross-SDK wire error code (SCREAMING_SNAKE_CASE or camelCase) into a [`NativeBridgeError`].
    pub(crate) fn from_wire_code(code: &str, detail: String) -> Self {
        match code {
            CODE_INVALID_CONFIG | "invalidConfig" => Self::InvalidConfig { detail },
            CODE_NETWORK_BUILDER | "networkBuilder" => Self::NetworkBuilder { detail },
            CODE_SANDBOX_NOT_FOUND | "sandboxNotFound" => Self::SandboxNotFound { detail },
            CODE_SANDBOX_ALREADY_EXISTS | "sandboxAlreadyExists" => {
                Self::SandboxAlreadyExists { detail }
            }
            CODE_SANDBOX_NOT_RUNNING | "sandboxNotRunning" => Self::SandboxNotRunning { detail },
            CODE_VOLUME_NOT_FOUND | "volumeNotFound" => Self::VolumeNotFound { detail },
            CODE_VOLUME_ALREADY_EXISTS | "volumeAlreadyExists" => {
                Self::VolumeAlreadyExists { detail }
            }
            CODE_SNAPSHOT_NOT_FOUND | "snapshotNotFound" => Self::SnapshotNotFound { detail },
            CODE_SNAPSHOT_ALREADY_EXISTS | "snapshotAlreadyExists" => {
                Self::SnapshotAlreadyExists { detail }
            }
            CODE_UNSUPPORTED | "unsupported" => Self::Unsupported { detail },
            CODE_CONNECT_FAILED | "connectFailed" => Self::ConnectFailed { detail },
            _ => Self::Transport { detail },
        }
    }

    /// Map a snapshot lookup failure, translating OS `NotFound` errors into [`Self::SnapshotNotFound`].
    pub(crate) fn from_snapshot_lookup(name: &str, error: MicrosandboxError) -> Self {
        match error {
            MicrosandboxError::Io(ref io_err) if io_err.kind() == io::ErrorKind::NotFound => {
                Self::SnapshotNotFound {
                    detail: format!("snapshot '{name}' not found"),
                }
            }
            other => Self::from(other),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl From<MicrosandboxError> for NativeBridgeError {
    fn from(error: MicrosandboxError) -> Self {
        let detail = error.to_string();
        match error {
            MicrosandboxError::ServiceNotFound(_) => Self::ServiceNotFound { detail },
            MicrosandboxError::ServiceAlreadyExists(_) => Self::ServiceAlreadyExists { detail },
            MicrosandboxError::Service { slug, error } => {
                let change_state = match error.changed() {
                    ChangeState::Unchanged => "unchanged",
                    ChangeState::Unknown => "unknown",
                };
                let (reason, retry_after_ms, raw_code, http_status) = match error {
                    RustServiceError::QuotaExceeded => ("service_quota_exceeded", None, None, None),
                    RustServiceError::SandboxLimitExceeded => {
                        ("sandbox_service_limit_exceeded", None, None, None)
                    }
                    RustServiceError::Conflict => ("service_conflict", None, None, None),
                    RustServiceError::Detached => ("service_detached", None, None, None),
                    RustServiceError::TargetUnreachable { retry_after } => (
                        "target_unreachable",
                        retry_after.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
                        None,
                        None,
                    ),
                    RustServiceError::ChangesPaused { retry_after } => (
                        "service_changes_paused",
                        retry_after.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
                        None,
                        None,
                    ),
                    RustServiceError::TargetNotRunning => ("sandbox_not_running", None, None, None),
                    RustServiceError::OutcomeUnknown => ("outcome_unknown", None, None, None),
                    RustServiceError::Other { code, status, .. } => {
                        ("other", None, Some(code), Some(status))
                    }
                    _ => ("other", None, None, None),
                };
                let metadata_json = json!({
                    "slug": slug,
                    "reason": reason,
                    "changeState": change_state,
                    "retryAfterMs": retry_after_ms,
                    "rawCode": raw_code,
                    "httpStatus": http_status,
                })
                .to_string();
                Self::ServiceError {
                    metadata_json,
                    detail,
                }
            }
            #[cfg(any(feature = "cloud", feature = "local"))]
            MicrosandboxError::Http(ref http_err) if http_err.is_connect() => {
                Self::ConnectFailed { detail }
            }
            other => Self::from_wire_code(bridge_error_code(&other), detail),
        }
    }
}

impl From<NativeBridgeError> for MicrosandboxError {
    fn from(error: NativeBridgeError) -> Self {
        match error {
            NativeBridgeError::InvalidConfig { detail } => Self::InvalidConfig(detail),
            NativeBridgeError::SandboxNotFound { detail } => Self::SandboxNotFound(detail),
            NativeBridgeError::SandboxAlreadyExists { detail } => {
                Self::SandboxAlreadyExists(detail)
            }
            NativeBridgeError::SandboxNotRunning { detail } => Self::SandboxNotRunning(detail),
            NativeBridgeError::VolumeNotFound { detail } => Self::VolumeNotFound(detail),
            NativeBridgeError::VolumeAlreadyExists { detail } => Self::VolumeAlreadyExists(detail),
            NativeBridgeError::SnapshotNotFound { detail } => Self::SnapshotNotFound(detail),
            NativeBridgeError::SnapshotAlreadyExists { detail } => {
                Self::SnapshotAlreadyExists(detail)
            }
            other => Self::Custom(other.to_string()),
        }
    }
}

impl From<JobError> for NativeBridgeError {
    fn from(error: JobError) -> Self {
        match error {
            JobError::Sandbox(err) => Self::from(err),
            JobError::Operation { code, message } if code == "unsupported_feature" => {
                Self::Unsupported { detail: message }
            }
            JobError::Operation { code, message }
                if code == "invalid_options" || code == "invalid_id" =>
            {
                Self::InvalidConfig { detail: message }
            }
            other => Self::Transport {
                detail: other.to_string(),
            },
        }
    }
}
