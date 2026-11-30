//! Private separation of host launch authority from VM execution inputs.
//!
//! This does not change the released flat LaunchConfig contract. The host side is intentionally
//! not serializable: catalog and allocator locations must never enter a prepared runtime payload.
//! Resource paths in the execution inputs still require descriptor-backed projection admission.

use std::num::NonZero;
use std::path::PathBuf;

#[cfg(feature = "net")]
use microsandbox_network::ResolvedNetworkConfig;
use microsandbox_protocol::bootstrap::GuestBootstrap;
#[cfg(feature = "net")]
use microsandbox_types::DeploymentProfile;
use microsandbox_types::{
    CpuPlacement, GuestClockPolicy, PlacementProfile, TransparentHugePagePolicy, VsockRouteSpec,
};
use serde::{Deserialize, Serialize};

use super::launch::{
    CheckpointRestoreConfig, ExecutionIntent, FileMountConfig, LaunchConfig, Lifecycle,
    MetricsConfig, RootfsConfig, RuntimeSupervisionConfig, StartupCommand,
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Host-only part of a direct launch, never encoded into a prepared runtime handoff.
#[derive(Debug)]
pub struct HostLaunch {
    /// May contain host paths and caller configuration. Retention is owned by
    /// the catalog owner and is never serialized into the jailed VMM handoff.
    pub retention_source: Option<crate::retention::RetentionSource>,
    /// Path to the sandbox database file.
    pub db_path: PathBuf,

    /// Timeout when acquiring a sandbox database connection from the pool.
    pub db_connect_timeout_secs: u64,

    /// Root directory holding every sandbox's persisted state.
    pub sandboxes_dir: PathBuf,

    /// Root directory holding ephemeral host-runtime artifacts.
    pub run_dir: PathBuf,

    /// Internal directory containing process-held CPU allocation leases.
    pub cpu_lease_dir: PathBuf,

    /// Internal directory containing process-held writeback pressure leases.
    pub writeback_lease_dir: PathBuf,

    /// Host-global dirty-credit pool shared fairly by live writable disks.
    pub block_writeback_pool_bytes: Option<u64>,

    /// Metrics sampling configuration and the host-reserved slot.
    pub metrics: MetricsConfig,
}

/// Shared execution intent, excluding catalog, allocator roots and the global metrics registry.
/// This is not itself an authorization: the launcher must pin and project every referenced resource.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionLaunch {
    /// The launcher has admitted the protected storage layout before preparing disks.
    #[serde(default)]
    pub protected_guest_state: bool,
    /// Required execution intent. Restore intent must never be inferred from optional hints.
    pub execution: ExecutionIntent,

    /// Direct launches omit this field and retain their existing daemonless behavior.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_supervision: Option<RuntimeSupervisionConfig>,
    /// Opt into the private fixed-descriptor log transport. Omitted for direct launches.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub supervised_logs: bool,
    /// Private Linux recovery identity, omitted from every direct launch.
    #[cfg(target_os = "linux")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_log_recovery: Option<super::handle_recovery::RecoveryIdentity>,

    /// Directory for log files.
    pub log_dir: PathBuf,

    /// Runtime directory (scripts, heartbeat).
    pub runtime_dir: PathBuf,

    /// Requested host CPU placement policy.
    pub cpu_placement: CpuPlacement,

    /// Host-defined profile name retained for diagnostics and missing-profile validation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement_profile_name: Option<String>,

    /// Host-resolved profile definition; sandbox clients submit only the name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement_profile: Option<PlacementProfile>,

    /// Path to the Unix domain socket for the agent relay.
    pub agent_sock: PathBuf,

    /// Path to the libkrunfw shared library.
    pub libkrunfw_path: PathBuf,

    /// Guest transparent huge-page policy selected at boot.
    #[serde(default)]
    pub thp: TransparentHugePagePolicy,

    /// Nested virtualization policy; omitted by older launchers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nested_virt: Option<bool>,

    /// Guest wall-clock policy, preserving the direct launch default.
    #[serde(default, skip_serializing_if = "GuestClockPolicy::is_sync")]
    pub guest_clock: GuestClockPolicy,

    /// Backend-resolved protected cache for explicit memory captures and restores.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_cache_dir: Option<PathBuf>,

    /// Optional virtio-fs backend snapshot-state budget, in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fs_state_limit_bytes: Option<u64>,

    /// Per-writable-raw-disk hard budget for buffered host dirty data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_writeback_limit_bytes: Option<u64>,

    /// User workload to start after boot, if any.
    pub startup: Option<StartupCommand>,

    /// Lifetime bounds for the sandbox.
    pub lifecycle: Lifecycle,

    /// Root filesystem source.
    pub rootfs: RootfsConfig,

    /// Additional virtio-fs mounts as `tag:host_path[:opts]`.
    pub mounts: Vec<String>,

    /// Per-sandbox owned volumes, distinct from capture-eligible shared named disks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owned_volumes: Vec<microsandbox_types::VolumeMount>,

    /// Isolated host-file mounts handled by the single-file backend.
    #[serde(default)]
    pub file_mounts: Vec<FileMountConfig>,

    /// Disk-image volume mounts as `id:host_path:format[:ro]`.
    pub disks: Vec<String>,

    /// Path to the init binary in the guest.
    pub init_path: Option<PathBuf>,

    /// Typed one-shot configuration delivered to agentd over its console.
    pub bootstrap: GuestBootstrap,

    /// Path to the executable to run in the guest.
    pub exec_path: Option<PathBuf>,

    /// Arguments to pass to the executable.
    pub exec_args: Vec<String>,

    /// Network launch configuration. Present only when the `net` feature is on.
    #[cfg(feature = "net")]
    pub network: Option<ResolvedNetworkConfig>,

    /// Host-runtime isolation profile enforced by backend implementations.
    #[cfg(feature = "net")]
    #[serde(default)]
    pub deployment_profile: DeploymentProfile,
    /// Preserve operator policy when splitting host and VMM launch authority.
    #[cfg(feature = "net")]
    #[serde(default)]
    pub multi_tenant: microsandbox_network::config::MultiTenantConfig,

    /// Sandbox slot for deterministic network address derivation.
    #[cfg(feature = "net")]
    pub sandbox_slot: u16,

    /// Host Unix sockets exposed through virtio-vsock.
    #[serde(default)]
    pub vsock: Vec<VsockRouteSpec>,

    /// Construction-only checkpoint restore source, if this launch is a clone/rollback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_restore: Option<CheckpointRestoreConfig>,
    /// Sampling policy only. Named registry coordinates stay with the host.
    pub metrics_sample_interval_ms: Option<NonZero<u64>>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LaunchConfig {
    /// Separate authority without a serialization round trip or constructing placeholder paths.
    /// Exhaustive destructuring makes every future launch field require an ownership decision.
    pub fn into_execution(self) -> (ExecutionLaunch, HostLaunch) {
        let Self {
            retention_source,
            protected_guest_state,
            execution,
            runtime_supervision,
            supervised_logs,
            #[cfg(target_os = "linux")]
            sealed_log_recovery,
            db_path,
            db_connect_timeout_secs,
            log_dir,
            runtime_dir,
            sandboxes_dir,
            run_dir,
            cpu_lease_dir,
            writeback_lease_dir,
            cpu_placement,
            placement_profile_name,
            placement_profile,
            agent_sock,
            libkrunfw_path,
            thp,
            nested_virt,
            guest_clock,
            memory_cache_dir,
            fs_state_limit_bytes,
            block_writeback_limit_bytes,
            block_writeback_pool_bytes,
            startup,
            lifecycle,
            metrics,
            rootfs,
            mounts,
            owned_volumes,
            file_mounts,
            disks,
            init_path,
            bootstrap,
            exec_path,
            exec_args,
            #[cfg(feature = "net")]
            network,
            #[cfg(feature = "net")]
            deployment_profile,
            #[cfg(feature = "net")]
            multi_tenant,
            #[cfg(feature = "net")]
            sandbox_slot,
            vsock,
            checkpoint_restore,
        } = self;
        let metrics_sample_interval_ms = if metrics.disabled {
            None
        } else {
            NonZero::new(metrics.sample_interval_ms)
        };
        (
            ExecutionLaunch {
                protected_guest_state,
                execution,
                runtime_supervision,
                supervised_logs,
                #[cfg(target_os = "linux")]
                sealed_log_recovery,
                log_dir,
                runtime_dir,
                cpu_placement,
                placement_profile_name,
                placement_profile,
                agent_sock,
                libkrunfw_path,
                thp,
                nested_virt,
                guest_clock,
                memory_cache_dir,
                fs_state_limit_bytes,
                block_writeback_limit_bytes,
                startup,
                lifecycle,
                rootfs,
                mounts,
                owned_volumes,
                file_mounts,
                disks,
                init_path,
                bootstrap,
                exec_path,
                exec_args,
                #[cfg(feature = "net")]
                network,
                #[cfg(feature = "net")]
                deployment_profile,
                #[cfg(feature = "net")]
                multi_tenant,
                #[cfg(feature = "net")]
                sandbox_slot,
                vsock,
                checkpoint_restore,
                metrics_sample_interval_ms,
            },
            HostLaunch {
                retention_source,
                db_path,
                db_connect_timeout_secs,
                sandboxes_dir,
                run_dir,
                cpu_lease_dir,
                writeback_lease_dir,
                block_writeback_pool_bytes,
                metrics,
            },
        )
    }
}

impl ExecutionLaunch {
    /// Apply the same execution-intent validation as the released direct launch reader.
    pub fn validate(&self) -> Result<(), String> {
        super::launch::validate_execution(
            self.fs_state_limit_bytes,
            self.runtime_supervision,
            #[cfg(feature = "net")]
            self.network.as_ref(),
            self.execution,
            self.checkpoint_restore.as_ref(),
            self.startup.is_some(),
        )
    }

    /// Effective nested-virtualization policy remains explicit opt-in.
    pub fn resolve_nested_virt(&self) -> bool {
        self.nested_virt.unwrap_or(false)
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_never_serializes_host_catalog_allocator_or_global_metrics_authority() {
        let launch = LaunchConfig {
            db_path: "/forbidden-catalog".into(),
            db_connect_timeout_secs: 37,
            sandboxes_dir: "/forbidden-sandboxes".into(),
            run_dir: "/forbidden-run-root".into(),
            cpu_lease_dir: "/forbidden-cpu-leases".into(),
            writeback_lease_dir: "/forbidden-writeback-leases".into(),
            block_writeback_pool_bytes: Some(1234),
            metrics: MetricsConfig {
                disabled: false,
                sample_interval_ms: 29,
                slot: Some(super::super::launch::MetricsSlotHandoff {
                    shm_name: "/forbidden-global-metrics".into(),
                    slot: 7,
                    generation: 17,
                }),
            },
            ..Default::default()
        };
        let (execution, host) = launch.into_execution();
        let bytes = serde_json::to_vec(&execution).unwrap();
        assert!(
            !String::from_utf8(bytes.clone())
                .unwrap()
                .contains("forbidden")
        );
        let decoded: ExecutionLaunch = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(decoded.metrics_sample_interval_ms, NonZero::new(29));
        assert_eq!(host.db_path, PathBuf::from("/forbidden-catalog"));
        assert_eq!(host.db_connect_timeout_secs, 37);
        assert_eq!(host.block_writeback_pool_bytes, Some(1234));
        assert_eq!(host.metrics.slot.unwrap().generation, 17);
    }

    #[test]
    fn execution_payload_rejects_injected_host_fields() {
        let (execution, _) = LaunchConfig::default().into_execution();
        for field in [
            "db_path",
            "sandboxes_dir",
            "run_dir",
            "cpu_lease_dir",
            "writeback_lease_dir",
            "metrics",
        ] {
            let mut value = serde_json::to_value(&execution).unwrap();
            value
                .as_object_mut()
                .unwrap()
                .insert(field.into(), serde_json::json!("forbidden"));
            assert!(
                serde_json::from_value::<ExecutionLaunch>(value).is_err(),
                "{field}"
            );
        }
    }
}
