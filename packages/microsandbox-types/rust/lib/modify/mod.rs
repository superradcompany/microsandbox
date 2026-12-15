//! Sandbox modification contracts shared by the SDKs and CLI.

pub mod network;
mod types;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use network::{
    CertCacheModification, DnsModification, HttpModification, InterceptCaModification,
    NetworkInterfaceModification, NetworkModification, NetworkRateLimitModification,
    RateLimitModification, TlsModification,
};
pub use types::{
    ChangeKind, ConfigPlannedChange, ModificationConflict, ModificationDisposition,
    ModificationPlanError, ModificationPolicy, ModificationWarning, PlannedChange,
    PublishedPortKey, ResourceConvergenceState, ResourceKind, ResourceResizeStatus,
    SandboxModificationPatch, SandboxModificationPlan, SecretChangeKind, SecretModificationError,
    SecretModificationPatch, SecretPlannedChange, SecretSource,
};
