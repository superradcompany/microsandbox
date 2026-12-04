//! Confinement support is an executor guarantee, not a caller-supplied label.

use microsandbox_protocol::supervisor::HostIsolationProfile;

use crate::{SupervisorServiceError, SupervisorServiceResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// No additional host-process jailing. Guest VM isolation is independent of this profile.
pub(crate) const NONE: &str = HostIsolationProfile::None.as_str();
/// Reserved concrete profile; plan validation alone does not implement its confinement.
pub(crate) const LINUX_JAIL_V1: &str = HostIsolationProfile::LinuxJailV1.as_str();
//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Support belongs to one validated backend, never to the process globally or a request flag.
#[derive(Clone, Default)]
pub(crate) struct IsolationSupport {
    jailer: Option<tokio::sync::watch::Receiver<Option<JailProof>>>,
}

pub(crate) type JailProof = std::sync::Arc<microsandbox::runtime::SupervisorJailerReadiness>;

pub(crate) struct DiskPolicy {
    pub(crate) jail: JailProof,
    pub(crate) request: microsandbox_protocol::supervisor::JailLimitRequest,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl IsolationSupport {
    pub(crate) fn from_readiness(
        readiness: microsandbox::runtime::SupervisorJailerReadiness,
    ) -> Self {
        Self {
            jailer: Some(tokio::sync::watch::channel(Some(std::sync::Arc::new(readiness))).1),
        }
    }

    pub(crate) fn checking(proof: tokio::sync::watch::Receiver<Option<JailProof>>) -> Self {
        Self {
            jailer: Some(proof),
        }
    }

    /// Closing the publisher without proof (including panic) wakes waiters and fails closed.
    pub(crate) async fn wait_for_probe(&self) {
        if let Some(mut proof) = self.jailer.clone() {
            let _ = proof.wait_for(Option::is_some).await;
        }
    }

    pub(crate) fn validate(&self, profile: &str) -> SupervisorServiceResult<()> {
        match HostIsolationProfile::from_wire(profile) {
            Some(HostIsolationProfile::None) => Ok(()),
            Some(HostIsolationProfile::LinuxJailV1) => self.jailer.as_ref().and_then(|proof| proof.borrow().clone()).ok_or_else(|| {
                SupervisorServiceError::UnsupportedIsolation(
                    "linux-jail-v1 requires an integrated, validated enforcing jailer for this supervisor".into(),
                )
            })?.revalidate().map_err(|error| SupervisorServiceError::UnsupportedIsolation(error.to_string())),
            // No normalization, guessed future policy or fallback to none.
            None => Err(SupervisorServiceError::UnsupportedIsolation(
                "unknown or unsupported isolation profile".into(),
            )),
        }
    }

    pub(crate) fn disk_proof(
        &self,
        profile: &str,
        req: microsandbox_protocol::supervisor::JailLimitRequest,
    ) -> SupervisorServiceResult<Option<DiskPolicy>> {
        if profile != LINUX_JAIL_V1 {
            return Ok(None);
        }
        let proof = self
            .jailer
            .as_ref()
            .and_then(|p| p.borrow().clone())
            .ok_or_else(|| {
                SupervisorServiceError::UnsupportedIsolation("jailer readiness unavailable".into())
            })?;
        let required = proof
            .needs_disk_proof(req)
            .map_err(|e| SupervisorServiceError::InvalidJailLimits(e.to_string()))?;
        Ok(required.then_some(DiskPolicy {
            jail: proof,
            request: req,
        }))
    }

    pub(crate) fn profiles(&self) -> Vec<String> {
        let mut profiles = vec![NONE.into()];
        if self.validate(LINUX_JAIL_V1).is_ok() {
            profiles.push(LINUX_JAIL_V1.into());
        }
        profiles
    }

    pub(crate) fn validate_request(
        &self,
        profile: &str,
        request: microsandbox_protocol::supervisor::JailLimitRequest,
    ) -> SupervisorServiceResult<()> {
        self.validate(profile)?;
        if request.is_empty() {
            return Ok(());
        }
        if profile != LINUX_JAIL_V1 {
            return Err(SupervisorServiceError::InvalidRequest(
                "jail limits require linux-jail-v1".into(),
            ));
        }
        self.jailer
            .as_ref()
            .and_then(|proof| proof.borrow().clone())
            .ok_or_else(|| {
                SupervisorServiceError::UnsupportedIsolation("jailer readiness unavailable".into())
            })?
            .validate_request(request)
            .map_err(|e| SupervisorServiceError::InvalidJailLimits(e.to_string()))
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_pending_probe_is_not_advertised_and_failure_wakes_waiters() {
        let (publisher, receiver) = tokio::sync::watch::channel(None);
        let support = IsolationSupport::checking(receiver);
        assert_eq!(support.profiles(), vec!["none"]);
        let wait = support.wait_for_probe();
        tokio::pin!(wait);
        assert!(futures::poll!(&mut wait).is_pending());
        drop(publisher);
        wait.await;
        assert!(support.validate(LINUX_JAIL_V1).is_err());
    }

    #[test]
    fn unconfigured_support_is_none_only_and_never_normalizes_unknown_names() {
        let support = IsolationSupport::default();
        assert_eq!(support.profiles(), vec!["none"]);
        assert!(support.validate("none").is_ok());
        for profile in ["linux-jail-v1", "linux-jail-v2", "None", "none ", ""] {
            assert!(support.validate(profile).is_err(), "{profile}");
        }
        assert_eq!(support.clone().profiles(), support.profiles());
    }
}
