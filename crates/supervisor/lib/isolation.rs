//! Confinement support is an executor guarantee, not a caller-supplied label.

use crate::{SupervisorServiceError, SupervisorServiceResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// No additional host-process jailing. Guest VM isolation is independent of this profile.
pub(crate) const NONE: &str = "none";
/// Reserved concrete profile; plan validation alone does not implement its confinement.
pub(crate) const LINUX_JAIL_V1: &str = "linux-jail-v1";
/// Keep discovery and admission tied to the executor actually wired into this supervisor.
pub(crate) const SUPPORTED_PROFILES: &[&str] = &[NONE];

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(crate) fn validate_profile(profile: &str) -> SupervisorServiceResult<()> {
    match profile {
        NONE => Ok(()),
        LINUX_JAIL_V1 => Err(SupervisorServiceError::UnsupportedIsolation(
            "linux-jail-v1 requires an integrated enforcing jailer; this supervisor supports only none"
                .into(),
        )),
        // Do not normalize names or fall back to none, even on Linux. Kernel prerequisites
        // and a structurally valid JailPlan are not evidence that launch is confined.
        _ => Err(SupervisorServiceError::UnsupportedIsolation(
            "unknown or unsupported isolation profile; this supervisor supports only none".into(),
        )),
    }
}
