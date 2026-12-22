//! Host/guest payloads used on the private full-restore transport.
use serde::{Deserialize, Serialize};

use crate::core::Ready;
use crate::init_observation::{InitObservation, ObservedReady};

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
    /// Supports uncharged private validation and publication of exec defaults.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private_exec_defaults: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub init_observation: Option<InitObservation>,
    /// A restore thaw may carry a replacement hostname only for a guest advertising this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_hostname_version: Option<u8>,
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

/// An independent decoder lets a missing or unreadable optional observation leave the
/// ordinary freeze acknowledgement and its transport/flush guarantees intact.
#[derive(Default, Deserialize)]
pub struct FreezeResourceEvidence {
    /// Absent when capacity could not be observed at this freeze. The freeze itself remains valid.
    pub frozen_resources: Option<crate::resources::ObservedResources>,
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
}

/// The distinct mode makes an unsupported guest reject a misdirected request
/// instead of acknowledging a legacy thaw without doing the reset.
#[derive(Debug, Serialize, Deserialize)]
pub struct GuestThaw {
    pub attempt_id: String,
    pub mode: GuestThawMode,
    /// Hostname applied before a restored workload runs. Sent only to a capable guest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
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
            private_exec_defaults: false,
            init_observation: None,
            restore_hostname_version: None,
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
        assert_eq!(decoded.applied_security_profile, None);
        assert_eq!(decoded.restore_hostname_version, None);
        let capable = GuestReady {
            applied_security_profile: Some(crate::bootstrap::BootstrapSecurityProfile::Restricted),
            public: legacy,
            restore_tcp_reset_version: Some(1),
            freeze_resources_version: Some(1),
            private_exec_defaults: true,
            init_observation: Some(InitObservation::Builtin),
            restore_hostname_version: Some(1),
        };
        wire.clear();
        ciborium::into_writer(&capable, &mut wire).unwrap();
        let decoded: Ready = ciborium::from_reader(wire.as_slice()).unwrap();
        assert_eq!(decoded.boot_time_ns, 27);
        let observed: GuestReady = ciborium::from_reader(wire.as_slice()).unwrap();
        assert_eq!(
            observed.applied_security_profile,
            capable.applied_security_profile
        );
        assert_eq!(observed.restore_hostname_version, Some(1));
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
            assert_eq!(decoded.hostname, None);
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
                hostname: None,
            },
            &mut wire,
        )
        .unwrap();
        assert!(ciborium::from_reader::<WorkloadThaw, _>(wire.as_slice()).is_err());
    }

    #[test]
    fn restore_hostname_round_trips_and_is_absent_from_the_legacy_wire() {
        let renamed = GuestThaw {
            attempt_id: "cut".into(),
            mode: GuestThawMode::Restore,
            hostname: Some("tenant-a".into()),
        };
        let mut wire = Vec::new();
        ciborium::into_writer(&renamed, &mut wire).unwrap();
        let decoded: GuestThaw = ciborium::from_reader(wire.as_slice()).unwrap();
        assert_eq!(decoded.attempt_id, "cut");
        assert_eq!(decoded.mode, GuestThawMode::Restore);
        assert_eq!(decoded.hostname.as_deref(), Some("tenant-a"));

        let unnamed = GuestThaw {
            hostname: None,
            ..renamed
        };
        let mut unnamed_wire = Vec::new();
        ciborium::into_writer(&unnamed, &mut unnamed_wire).unwrap();
        let mut legacy_wire = Vec::new();
        ciborium::into_writer(
            &WorkloadThaw {
                attempt_id: "cut".into(),
                mode: WorkloadThawMode::Restore,
            },
            &mut legacy_wire,
        )
        .unwrap();
        assert_eq!(unnamed_wire, legacy_wire);
    }
}
