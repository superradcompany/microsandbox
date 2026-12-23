//! Host/guest payloads used on the private full-restore transport.
use serde::{Deserialize, Serialize};

use crate::core::Ready;
use crate::init_observation::{InitObservation, ObservedReady};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// First guest generation supporting frozen 9P reference evidence.
pub const P9_RESUME_GENERATION: u8 = 14;

/// Version of the active host-share observation contract.
pub const P9_RESUME_VERSION: u8 = 1;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// The relay retains these guest capabilities in the checkpoint and exposes
/// just the public readiness payload to ordinary clients.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GuestReady {
    #[serde(flatten)]
    pub public: Ready,
    /// Guest execution profile used by the agent. Older guests leave this unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_security_profile: Option<crate::bootstrap::BootstrapSecurityProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_tcp_reset_version: Option<u8>,
    /// Private freeze requests may ask for a capacity observation at the acknowledged cut.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freeze_resources_version: Option<u8>,
    /// Present only on wasm agents that negotiated `microsandbox.p9_resume=1`
    /// and report active 9P references during `WorkloadFreeze`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p9_resume_version: Option<u8>,
    /// Supports uncharged private validation and publication of exec defaults.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private_exec_defaults: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub init_observation: Option<InitObservation>,
}

/// Private extension to the existing freeze envelope. Only a capable guest receives the query.
#[derive(Serialize, Deserialize)]
pub struct GuestFreeze {
    /// Original lifecycle request, including its attempt identity and flush policy.
    #[serde(flatten)]
    pub freeze: crate::core::WorkloadFreeze,
    /// Optional correlated CPU and memory query, sampled while the workload is frozen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observe_resources: Option<crate::resources::ObserveResources>,
}

/// Active workload references to 9P host shares observed while frozen.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveHostShareRefs {
    /// True when a `p9_resume=1` agent attempted observation and failed or timed out.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub observation_failed: bool,
    /// True when any frozen workload process references the `/.msb` runtime share.
    #[serde(default)]
    pub runtime_share_referenced: bool,
    /// Share tags whose mount root (directory mount) or bind-mounted file
    /// (single-file mount) is actively referenced by a frozen workload process.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_mount_roots: Vec<String>,
}

/// An independent decoder lets a missing or unreadable optional observation leave the
/// ordinary freeze acknowledgement and its transport/flush guarantees intact.
#[derive(Default, Deserialize)]
pub struct FreezeResourceEvidence {
    /// Absent when capacity could not be observed at this freeze. The freeze itself remains valid.
    pub frozen_resources: Option<crate::resources::ObservedResources>,
    /// Active 9P host-share references reported by `p9_resume=1` guests while frozen.
    #[serde(default)]
    pub active_host_shares: Option<ActiveHostShareRefs>,
}

/// Guest acknowledgement with optional observations from the same freeze.
#[derive(Serialize)]
pub struct GuestFrozen {
    /// Original acknowledgement, including transport credits and the output boundary.
    #[serde(flatten)]
    pub frozen: crate::core::WorkloadFrozen,
    /// Present only when the guest answered the negotiated capacity query.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frozen_resources: Option<crate::resources::ObservedResources>,
    /// Present only when a `p9_resume=1` guest observed active 9P host-share references.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_host_shares: Option<ActiveHostShareRefs>,
}

/// The distinct mode makes an unsupported guest reject a misdirected request
/// instead of acknowledging a legacy thaw without doing the reset.
#[derive(Debug, Serialize, Deserialize)]
pub struct GuestThaw {
    pub attempt_id: String,
    pub mode: GuestThawMode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestThawMode {
    Continue,
    Restore,
    RestoreResetTcp,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl GuestReady {
    /// Both the guest generation and the negotiated backend must support observation.
    pub fn supports_p9_resume(&self, generation: u8) -> bool {
        generation >= P9_RESUME_GENERATION && self.p9_resume_version == Some(P9_RESUME_VERSION)
    }

    /// Forward init evidence to clients while keeping guest-only reset capability in the relay.
    pub fn client_ready(&self) -> ObservedReady {
        ObservedReady {
            ready: self.public.clone(),
            init_observation: self.init_observation.clone(),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl From<Ready> for GuestReady {
    fn from(public: Ready) -> Self {
        Self {
            public,
            applied_security_profile: None,
            restore_tcp_reset_version: None,
            freeze_resources_version: None,
            p9_resume_version: None,
            private_exec_defaults: false,
            init_observation: None,
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{WorkloadThaw, WorkloadThawMode};

    #[test]
    fn private_ready_capability_is_optional_for_both_peers() {
        let legacy = Ready {
            boot_time_ns: 27,
            ..Default::default()
        };
        let mut wire = Vec::new();
        ciborium::into_writer(&legacy, &mut wire).unwrap();
        let decoded: GuestReady = ciborium::from_reader(wire.as_slice()).unwrap();
        assert_eq!(decoded.restore_tcp_reset_version, None);
        assert!(!decoded.private_exec_defaults);
        assert!(!decoded.supports_p9_resume(14));
        let evidence: FreezeResourceEvidence = serde_json::from_str("{}").unwrap();
        assert!(evidence.active_host_shares.is_none());
        assert_eq!(decoded.applied_security_profile, None);
        let capable = GuestReady {
            applied_security_profile: Some(crate::bootstrap::BootstrapSecurityProfile::Restricted),
            public: legacy,
            restore_tcp_reset_version: Some(1),
            freeze_resources_version: Some(1),
            p9_resume_version: Some(1),
            private_exec_defaults: true,
            init_observation: Some(InitObservation::Builtin),
        };
        wire.clear();
        ciborium::into_writer(&capable, &mut wire).unwrap();
        let decoded: Ready = ciborium::from_reader(wire.as_slice()).unwrap();
        assert_eq!(decoded.boot_time_ns, 27);
        let observed: GuestReady = ciborium::from_reader(wire.as_slice()).unwrap();
        assert!(!observed.supports_p9_resume(13));
        assert!(observed.supports_p9_resume(14));
        let evidence: FreezeResourceEvidence =
            serde_json::from_str(r#"{"active_host_shares":{}}"#).unwrap();
        assert_eq!(
            evidence.active_host_shares,
            Some(ActiveHostShareRefs::default())
        );
        assert_eq!(
            observed.applied_security_profile,
            capable.applied_security_profile
        );
    }

    #[test]
    fn legacy_thaw_modes_round_trip_and_old_guests_reject_a_reset() {
        for mode in [WorkloadThawMode::Continue, WorkloadThawMode::Restore] {
            let legacy = WorkloadThaw {
                attempt_id: "cut".into(),
                mode,
            };
            let mut wire = Vec::new();
            ciborium::into_writer(&legacy, &mut wire).unwrap();
            let decoded: GuestThaw = ciborium::from_reader(wire.as_slice()).unwrap();
            wire.clear();
            ciborium::into_writer(&decoded, &mut wire).unwrap();
            assert_eq!(
                ciborium::from_reader::<WorkloadThaw, _>(wire.as_slice()).unwrap(),
                legacy
            );
        }
        let mut wire = Vec::new();
        ciborium::into_writer(
            &GuestThaw {
                attempt_id: "cut".into(),
                mode: GuestThawMode::RestoreResetTcp,
            },
            &mut wire,
        )
        .unwrap();
        assert!(ciborium::from_reader::<WorkloadThaw, _>(wire.as_slice()).is_err());
    }
}
