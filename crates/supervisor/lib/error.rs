//! Typed supervisor service failures.

use microsandbox_protocol::{
    supervisor::{RetryClass, RevisionCompactedDetails, SafeAction, SupervisorError},
    wire,
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Failure while opening, serving, persisting, or reconciling supervised work.
#[derive(Debug, thiserror::Error)]
pub enum SupervisorServiceError {
    /// Catalog access or transaction failed.
    #[error("supervisor catalog operation failed: {0}")]
    Database(#[from] sea_orm::DbErr),
    /// Protocol input failed bounded decoding or semantic validation.
    #[error("invalid supervisor request: {0}")]
    InvalidRequest(String),
    /// The caller's sparse jail limits do not fit the host policy.
    #[error("invalid jail limits: {0}")]
    InvalidJailLimits(String),
    /// Requested confinement cannot be enforced by this supervisor's executor.
    #[error("unsupported supervisor isolation profile: {0}")]
    UnsupportedIsolation(String),
    /// A semantic request conflicts with durable state.
    #[error("supervisor request conflicts with durable state: {0}")]
    Conflict(String),
    /// A bounded supervisor resource cannot accept more work right now.
    #[error("supervisor capacity is exhausted: {0}")]
    Capacity(String),
    /// A watch cursor predates the retained event window.
    #[error("supervisor catalog history was compacted before the requested revision")]
    RevisionCompacted(RevisionCompactedDetails),
    /// A requested sandbox does not exist.
    #[error("supervised sandbox was not found")]
    SandboxNotFound,
    /// A retained request identity does not exist.
    #[error("supervisor request was not found")]
    RequestNotFound,
    /// A durable operation does not exist.
    #[error("supervisor operation was not found")]
    OperationNotFound,
    /// Exact public rejection retained for idempotent request replay.
    #[error("retained supervisor request rejection: {0:?}")]
    RetainedRejection(SupervisorError),
    /// An I/O operation failed.
    #[error("supervisor I/O failed: {0}")]
    Io(#[from] std::io::Error),
    /// Local backend initialization failed before the endpoint was published.
    #[error("supervisor backend initialization failed: {0}")]
    Backend(String),
}

/// Result returned by supervisor service components.
pub type SupervisorServiceResult<T> = Result<T, SupervisorServiceError>;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SupervisorServiceError {
    /// Convert an internal failure into a bounded public protocol error.
    pub fn public_error(&self) -> SupervisorError {
        match self {
            Self::UnsupportedIsolation(message) => SupervisorError {
                code: "unsupported_isolation_profile".into(),
                retry_class: RetryClass::Never,
                safe_action: SafeAction::None,
                message: message.clone(),
                details: Vec::new(),
            },
            Self::InvalidJailLimits(message) => SupervisorError {
                code: "invalid_jail_limits".into(),
                retry_class: RetryClass::Never,
                safe_action: SafeAction::None,
                message: message.clone(),
                details: Vec::new(),
            },
            Self::InvalidRequest(message) => SupervisorError {
                code: "invalid_payload".into(),
                retry_class: RetryClass::Never,
                safe_action: SafeAction::None,
                message: message.clone(),
                details: Vec::new(),
            },
            Self::Conflict(message) => SupervisorError {
                code: "operation_conflict".into(),
                retry_class: RetryClass::AfterInspect,
                safe_action: SafeAction::Inspect,
                message: message.clone(),
                details: Vec::new(),
            },
            Self::Capacity(message) => SupervisorError {
                code: "capacity".into(),
                retry_class: RetryClass::SameRequest,
                safe_action: SafeAction::RetrySameRequest,
                message: message.clone(),
                details: Vec::new(),
            },
            Self::RevisionCompacted(details) => SupervisorError {
                code: "revision_compacted".into(),
                retry_class: RetryClass::AfterRevision,
                safe_action: SafeAction::WaitForRevision,
                message: "the requested catalog history was compacted; load the current snapshot before resuming".into(),
                details: wire::encode(details).unwrap_or_default(),
            },
            Self::SandboxNotFound => SupervisorError {
                code: "sandbox_not_found".into(),
                retry_class: RetryClass::AfterInspect,
                safe_action: SafeAction::Inspect,
                message: "sandbox was not found".into(),
                details: Vec::new(),
            },
            Self::RequestNotFound => SupervisorError {
                code: "request_not_found".into(),
                retry_class: RetryClass::Never,
                safe_action: SafeAction::None,
                message: "the retained supervisor request was not found".into(),
                details: Vec::new(),
            },
            Self::OperationNotFound => SupervisorError {
                code: "operation_not_found".into(),
                retry_class: RetryClass::Never,
                safe_action: SafeAction::None,
                message: "the supervisor operation was not found".into(),
                details: Vec::new(),
            },
            Self::RetainedRejection(error) => error.clone(),
            Self::Database(_) | Self::Io(_) | Self::Backend(_) => SupervisorError {
                code: "internal".into(),
                retry_class: RetryClass::AfterOperatorAction,
                safe_action: SafeAction::OperatorAction,
                message: "the supervisor could not complete the catalog operation".into(),
                details: Vec::new(),
            },
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl microsandbox_db::retry::IsSqliteBusy for SupervisorServiceError {
    fn is_sqlite_busy(&self) -> bool {
        matches!(self, Self::Database(error) if microsandbox_db::retry::is_sqlite_busy(error))
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_is_retryable_without_becoming_a_conflict() {
        let error = SupervisorServiceError::Capacity("transient input slots are full".into())
            .public_error();
        assert_eq!(error.code, "capacity");
        assert_eq!(error.retry_class, RetryClass::SameRequest);
        assert_eq!(error.safe_action, SafeAction::RetrySameRequest);
    }

    #[test]
    fn compacted_revision_exposes_a_typed_snapshot_cursor() {
        let details = RevisionCompactedDetails {
            oldest_available_revision: 7,
            current_catalog_revision: 12,
            compact_snapshot_token: vec![1, 2, 3],
        };
        let error = SupervisorServiceError::RevisionCompacted(details.clone()).public_error();
        assert_eq!(error.code, "revision_compacted");
        assert_eq!(error.retry_class, RetryClass::AfterRevision);
        assert_eq!(error.safe_action, SafeAction::WaitForRevision);
        assert_eq!(
            wire::decode_record::<RevisionCompactedDetails>(&error.details).unwrap(),
            details
        );
    }
}
