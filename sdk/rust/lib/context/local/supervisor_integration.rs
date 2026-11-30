//! Internal supervisor-facing observation and host-policy hooks for [`LocalContext`].

use std::path::PathBuf;

use super::LocalContext;
use crate::MicrosandboxResult;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Exact identity and control state observed from one verified local runtime.
///
/// This is an internal integration surface for the home supervisor. It is public only because
/// the supervisor is deliberately kept in a separate crate from the SDK.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalRuntimeObservation {
    /// Database identity of the active run row.
    pub run_id: i32,
    /// Host process identity verified while opening the control connection.
    pub pid: i32,
    /// Runtime-generated boot identity returned by framed control generation three.
    pub runtime_boot_id: String,
    /// Monotonic successful-mutation revision within the runtime boot.
    pub runtime_revision: u64,
    /// Framed runtime lifecycle name.
    pub lifecycle: &'static str,
    /// Canonical agent endpoint for the verified runtime.
    pub agent_endpoint: PathBuf,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LocalContext {
    /// Compare context-specific operator policy at the home supervisor boundary.
    #[doc(hidden)]
    pub fn supervisor_host_policy(
        &self,
    ) -> MicrosandboxResult<microsandbox_protocol::supervisor::SupervisorHostPolicy> {
        self.inner.config.supervisor_host_policy()
    }
}
