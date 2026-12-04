//! Separate host preparation authority from the inputs consumed by one VM engine.
//!
//! The released direct entry point still accepts vm::Config. Splitting it is ownership-only:
//! no wire fields, storage paths, timeouts or direct-mode lifecycle behavior change here.

use std::num::NonZero;
#[cfg(unix)]
use std::os::fd::OwnedFd;
use std::path::PathBuf;

use crate::ipc::SandboxLifecycleGuard;
use crate::launch::{MetricsSlotHandoff, RuntimeSupervisionConfig, StartupCommand};

use super::vm::{AgentTransportProfile, Config, RuntimeStateFiles, VmConfig};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Execution inputs with catalog, allocator and global metrics authority split out.
///
/// This is still the legacy path-bearing VM configuration, not an admitted capability plan:
/// memory-cache and checkpoint resource paths must be resolved by the host before a confined
/// entry point can consume it. Splitting these fields alone does not establish confinement.
pub struct ExecutionConfig {
    /// Guest agent transport selection.
    pub agent_transport: AgentTransportProfile,
    /// Diagnostic sandbox name; not authority to resolve another sandbox.
    pub sandbox_name: String,
    /// Host-assigned catalog identity used as read-only diagnostic metadata.
    pub sandbox_id: i32,
    /// Run-local diagnostic destination; never a global log root.
    pub log_dir: PathBuf,
    /// Admitted run-local storage namespace.
    pub runtime_dir: PathBuf,
    /// Exact supervisor lineage and boot; mandatory for prepared entry.
    pub runtime_supervision: Option<RuntimeSupervisionConfig>,
    /// Host-prepared bounded receipt mappings; mandatory for prepared entry.
    pub runtime_state_files: Option<RuntimeStateFiles>,
    #[cfg(target_os = "linux")]
    /// Validated per-run recovery listener; start only after bootstrap restriction setup.
    pub handle_recovery: Option<crate::handle_recovery::RecoveryServer>,
    /// Jailed runtime receives grants on one connected socket. It never serves host recovery.
    #[cfg(target_os = "linux")]
    pub broker_grants: Option<(
        std::sync::Arc<crate::branch_grant::BranchGrantStore>,
        std::os::fd::OwnedFd,
        [u8; 16],
    )>,
    #[cfg(target_os = "linux")]
    /// Exact host-materialized restore backing; direct launches never use this handoff.
    pub prepared_restore_memory: Option<crate::checkpoint::PreparedRestoreMemory>,
    #[cfg(target_os = "linux")]
    /// Exact local-branch RAM pin; no runtime lookup of a host cache or lease is permitted.
    pub prepared_branch_memory: Option<crate::checkpoint::PreparedBranchMemory>,
    #[cfg(feature = "net")]
    /// Immutable host-prepared DNS and trust material; absent only in direct/disabled networking.
    pub prepared_network:
        Option<std::sync::Arc<microsandbox_network::host_resources::PreparedNetworkResources>>,
    /// Advertised endpoint metadata; prepared listeners are inherited separately.
    pub agent_sock_path: PathBuf,
    /// Workload to start after guest readiness.
    pub startup_command: Option<StartupCommand>,
    #[cfg(unix)]
    /// Owned startup telemetry pipe.
    pub startup_fd: Option<OwnedFd>,
    #[cfg(windows)]
    /// Direct Windows startup telemetry pipe name.
    pub startup_pipe: Option<String>,
    #[cfg(unix)]
    /// Optional direct-mode attached-parent watchdog.
    pub parent_watchdog: Option<OwnedFd>,
    /// Whether the direct logger mirrors output to its original descriptor.
    pub forward_output: bool,
    /// Guest idle timeout, preserving the direct policy.
    pub idle_timeout_secs: Option<u64>,
    /// Maximum runtime lifetime.
    pub max_duration_secs: Option<u64>,
    /// Sampling interval without global registry coordinates.
    pub metrics_sample_interval_ms: Option<NonZero<u64>>,
    #[cfg(unix)]
    /// Admitted per-sandbox bootstrap location, not a global sandbox root.
    pub trampoline_sandbox_dir: PathBuf,
    /// VM execution recipe; every host resource must be admitted before confinement.
    pub vm: VmConfig,
}

/// Legacy host authority. This remains available for direct mode, never as optional fields
/// inside the capability-only configuration. The lifecycle guard remains alive through enter.
pub(super) struct HostConfig {
    pub retention_source: Option<crate::retention::RetentionSource>,
    pub sandbox_db_path: PathBuf,
    pub sandbox_db_connect_timeout_secs: u64,
    pub sandboxes_dir: PathBuf,
    pub run_dir: PathBuf,
    pub _lifecycle_guard: SandboxLifecycleGuard,
    pub cpu_lease_dir: PathBuf,
    pub writeback_lease_dir: PathBuf,
    pub block_writeback_pool_bytes: Option<u64>,
    pub metrics_slot: Option<MetricsSlotHandoff>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Config {
    pub(super) fn split(self) -> (ExecutionConfig, HostConfig) {
        // Exhaustive destructuring makes adding a future bootstrap field require an explicit
        // authority decision here rather than silently forwarding it into confined execution.
        let Self {
            retention_source,
            agent_transport,
            sandbox_name,
            sandbox_id,
            log_level: _,
            sandbox_db_path,
            sandbox_db_connect_timeout_secs,
            log_dir,
            runtime_dir,
            runtime_supervision,
            runtime_state_files,
            sandboxes_dir,
            run_dir,
            lifecycle_guard,
            cpu_lease_dir,
            writeback_lease_dir,
            block_writeback_pool_bytes,
            agent_sock_path,
            startup_command,
            #[cfg(unix)]
            startup_fd,
            #[cfg(windows)]
            startup_pipe,
            #[cfg(unix)]
            parent_watchdog,
            forward_output,
            idle_timeout_secs,
            max_duration_secs,
            metrics_sample_interval_ms,
            metrics_slot,
            vm,
        } = self;
        #[cfg(unix)]
        let trampoline_sandbox_dir = sandboxes_dir.join(&sandbox_name);
        (
            ExecutionConfig {
                agent_transport,
                sandbox_name,
                sandbox_id,
                log_dir,
                runtime_dir,
                runtime_supervision,
                runtime_state_files,
                #[cfg(target_os = "linux")]
                handle_recovery: None,
                #[cfg(target_os = "linux")]
                broker_grants: None,
                #[cfg(target_os = "linux")]
                prepared_restore_memory: None,
                #[cfg(target_os = "linux")]
                prepared_branch_memory: None,
                #[cfg(feature = "net")]
                prepared_network: None,
                agent_sock_path,
                startup_command,
                #[cfg(unix)]
                startup_fd,
                #[cfg(windows)]
                startup_pipe,
                #[cfg(unix)]
                parent_watchdog,
                forward_output,
                idle_timeout_secs,
                max_duration_secs,
                metrics_sample_interval_ms,
                #[cfg(unix)]
                trampoline_sandbox_dir,
                vm,
            },
            HostConfig {
                retention_source,
                sandbox_db_path,
                sandbox_db_connect_timeout_secs,
                sandboxes_dir,
                run_dir,
                _lifecycle_guard: lifecycle_guard,
                cpu_lease_dir,
                writeback_lease_dir,
                block_writeback_pool_bytes,
                metrics_slot,
            },
        )
    }
}
