//! Operator-owned settings for the Linux jail. No sandbox request can set host paths.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Operator configuration for Linux confinement. These values are captured by the backend and
/// forwarded to its supervisor, not read from a sandbox's environment or mutation payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JailerConfig {
    /// Already delegated cgroup-v2 parent. The launcher never enables ancestor controllers.
    pub cgroup_parent: PathBuf,
    /// Shared fs-verity-capable bundle storage; omitted means `<MSB_HOME>/bundles/jailer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_directory: Option<PathBuf>,
    /// Version-matched static stage-one executable; omitted means the selected msb's sibling.
    /// Install the dedicated Linux `msb-jail-runtime` in the same directory as this executable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<PathBuf>,
    /// Additional finite memory.max allowance above maximum guest RAM, in MiB.
    pub memory_overhead_mib: u32,
    /// Operator rules for settings that a sandbox may request, distinct from host prerequisites.
    pub limits: JailerLimits,
}

/// A missing CPU rule means the operator has not enabled that knob, not an unlimited grant.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JailerLimits {
    /// Private writable runtime /tmp in MiB.
    pub runtime_scratch_mib: JailLimitRange,
    /// Processes and threads in this run's cgroup.
    pub max_tasks: JailLimitRange,
    /// Per-process file descriptor limit.
    pub max_open_files: JailLimitRange,
    /// Aggregate host CPU time for this run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_quota_millicores: Option<JailLimitRange>,
    /// Relative scheduling weight for this run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_weight: Option<JailLimitRange>,
    /// Maximum disk read bandwidth in bytes per second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_read_bytes_per_sec: Option<JailIoRange>,
    /// Maximum disk read operations per second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_read_iops: Option<JailIoRange>,
}

/// Inclusive range for a disk rate, in bytes or operations per second.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JailIoRange {
    /// Operator floor; an omitted floor is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<u64>,
    /// Optional rate inherited by runs without an override; omitted means no default cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<u64>,
    /// Maximum finite grant.
    pub max: u64,
}

/// Inclusive bounds. Absence of min uses the implementation floor.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JailLimitRange {
    /// Optional operator minimum.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<u32>,
    /// Value selected when a sandbox omits the setting.
    pub default: u32,
    /// Largest value the host allows.
    pub max: u32,
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_policy_roundtrips_and_omitted_cpu_is_not_a_default_quota() {
        let value = json!({"cgroup_parent":"/delegated","memory_overhead_mib":768,"limits":{
            "runtime_scratch_mib":{"default":96,"max":256},
            "max_tasks":{"min":128,"default":256,"max":512},
            "max_open_files":{"min":1024,"default":4096,"max":8192}}});
        let policy: JailerConfig = serde_json::from_value(value.clone()).unwrap();
        assert!(policy.limits.cpu_quota_millicores.is_none());
        assert_eq!(serde_json::to_value(policy).unwrap(), value);
    }

    #[test]
    fn unknown_and_obsolete_config_cannot_silently_weaken_policy() {
        let value = json!({"cgroup_parent":"/delegated","memory_overhead_mib":768,"limits":{
            "runtime_scratch_mib":{"default":96,"max":256}, "max_tasks":{"default":128,"max":256},
            "max_open_files":{"default":1024,"max":2048}}});
        for (path, name) in [
            ("", "temporary_mib"),
            ("/limits", "cpu_quota"),
            ("/limits/max_tasks", "maximum"),
        ] {
            let mut changed = value.clone();
            changed.pointer_mut(path).unwrap()[name] = json!(16);
            assert!(serde_json::from_value::<JailerConfig>(changed).is_err());
        }
    }
}
