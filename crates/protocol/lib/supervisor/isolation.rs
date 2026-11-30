//! Known confinement contracts. Wire requests keep the original string so an
//! unknown profile can receive a structured rejection instead of a decode error.

use serde::{Deserialize, Serialize};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Exact host isolation semantics, independent of wire generation and runtime version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostIsolationProfile {
    /// No additional host-process jail.
    None,
    /// The first Linux jail contract. This is not an alias for the latest profile.
    LinuxJailV1,
}

/// Only explicit per-run requests cross the boundary. There are no host defaults,
/// filesystem paths or host policy overrides in this record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JailLimitRequest {
    /// Capacity of the jailed runtime's private temporary mount (MiB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_scratch_mib: Option<u32>,
    /// Task ceiling (threads included) for the run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tasks: Option<u32>,
    /// Descriptor ceiling per host process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_open_files: Option<u32>,
    /// Fair-class CPU bandwidth in thousandths of a host CPU.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_quota_millicores: Option<u32>,
    /// Relative scheduling weight among competing cgroups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_weight: Option<u32>,
    /// Maximum disk read bandwidth in bytes per second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_read_bytes_per_sec: Option<u64>,
    /// Maximum disk read operations per second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_read_iops: Option<u64>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl HostIsolationProfile {
    /// Stable name used by the capabilities response, mutation, and catalog.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::LinuxJailV1 => "linux-jail-v1",
        }
    }

    /// Recognizing a name does not establish that this host can enforce it.
    pub fn from_wire(name: &str) -> Option<Self> {
        [Self::None, Self::LinuxJailV1]
            .into_iter()
            .find(|p| p.as_str() == name)
    }
}

impl JailLimitRequest {
    /// An empty request is exactly the existing profile-only launch.
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_names_are_pinned_and_unknown_versions_are_not_aliases() {
        for (wire, profile) in [
            ("none", HostIsolationProfile::None),
            ("linux-jail-v1", HostIsolationProfile::LinuxJailV1),
        ] {
            assert_eq!(profile.as_str(), wire);
            assert_eq!(HostIsolationProfile::from_wire(wire), Some(profile));
        }
        for wire in ["linux-jail", "linux-jail-v2", "linux-jail-v1 ", "NONE", ""] {
            assert_eq!(HostIsolationProfile::from_wire(wire), None);
        }
    }
}
