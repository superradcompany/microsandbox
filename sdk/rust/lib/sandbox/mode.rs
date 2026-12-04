//! Local sandbox lifecycle ownership selection.

use crate::size::Mebibytes;
use microsandbox_protocol::supervisor::{HostIsolationProfile, JailLimitRequest};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Policy used when a supervised operation cannot immediately connect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupervisorStartPolicy {
    /// Race-safely start the home supervisor, or connect to the concurrent winner.
    Autostart,
    /// Fail unless the matching home supervisor is already reachable.
    RequireRunning,
}

/// Explicit local lifecycle owner selected for a sandbox operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SandboxMode {
    /// The calling SDK process performs lifecycle work directly and remains daemonless.
    #[default]
    Direct,
    /// The home supervisor durably owns lifecycle convergence.
    Supervised(SupervisedMode),
}

/// Valid configuration nested beneath supervised mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupervisedMode {
    pub(crate) start_policy: SupervisorStartPolicy,
    pub(crate) isolation: HostIsolationProfile,
    pub(crate) jail_limits: JailLimitRequest,
}

/// Sparse host-limit requests for a single jailed sandbox; not its guest resource sizing.
#[derive(Debug, Clone, Copy, Default)]
pub struct LinuxJailV1Builder(JailLimitRequest);

/// Entry point supplied to [`SandboxBuilder::mode`](super::SandboxBuilder::mode).
#[derive(Debug, Clone, Copy, Default)]
pub struct SandboxModeBuilder;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SandboxModeBuilder {
    /// Select explicit daemonless lifecycle ownership.
    pub fn direct(self) -> SandboxMode {
        SandboxMode::Direct
    }

    /// Select supervised ownership with race-safe autostart.
    pub fn supervised(self) -> SupervisedMode {
        SupervisedMode {
            start_policy: SupervisorStartPolicy::Autostart,
            isolation: HostIsolationProfile::None,
            jail_limits: JailLimitRequest::default(),
        }
    }
}

impl SupervisedMode {
    /// Pin the v1 Linux host-process confinement contract for a new or restored local VM.
    /// An unsupported backend or supervisor must refuse the operation, never run it unjailed.
    pub fn linux_jail_v1(mut self) -> Self {
        self.isolation = HostIsolationProfile::LinuxJailV1;
        self
    }

    /// Require v1 and configure its limits. Repeated calls retain earlier explicit choices.
    pub fn linux_jail_v1_with(
        self,
        configure: impl FnOnce(LinuxJailV1Builder) -> LinuxJailV1Builder,
    ) -> Self {
        let mut mode = self.linux_jail_v1();
        mode.jail_limits = configure(LinuxJailV1Builder(mode.jail_limits)).0;
        mode
    }

    #[cfg(feature = "local")]
    pub(crate) fn creation_profile(self) -> &'static str {
        self.isolation.as_str()
    }

    pub(crate) fn requires_jail(self) -> bool {
        self.isolation != HostIsolationProfile::None
    }

    /// Select an explicit supervisor startup policy.
    pub fn start_policy(mut self, policy: SupervisorStartPolicy) -> Self {
        self.start_policy = policy;
        self
    }

    /// Require an already-running matching supervisor.
    pub fn require_running(self) -> Self {
        self.start_policy(SupervisorStartPolicy::RequireRunning)
    }
}

impl LinuxJailV1Builder {
    /// Capacity of the private host runtime's /tmp, not the guest filesystem.
    pub fn scratch(mut self, size: impl Into<Mebibytes>) -> Self {
        self.0.runtime_scratch_mib = Some(size.into().as_u32());
        self
    }
    /// Maximum number of tasks, including threads, in the run cgroup.
    pub fn max_tasks(mut self, count: u32) -> Self {
        self.0.max_tasks = Some(count);
        self
    }
    /// Per-process host file descriptor ceiling.
    pub fn max_open_files(mut self, count: u32) -> Self {
        self.0.max_open_files = Some(count);
        self
    }
    /// Host CPU time quota; 1000 corresponds to one CPU, independent of guest vCPU count.
    pub fn cpu_quota_millicores(mut self, quota: u32) -> Self {
        self.0.cpu_quota_millicores = Some(quota);
        self
    }
    /// Maximum disk read bandwidth in bytes per second.
    pub fn disk_read_bytes_per_sec(mut self, rate: u64) -> Self {
        self.0.disk_read_bytes_per_sec = Some(rate);
        self
    }
    /// Maximum disk read operations per second.
    pub fn disk_read_iops(mut self, rate: u64) -> Self {
        self.0.disk_read_iops = Some(rate);
        self
    }
    /// Relative CPU weight under contention, not guaranteed CPU time.
    pub fn cpu_weight(mut self, weight: u32) -> Self {
        self.0.cpu_weight = Some(weight);
        self
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl From<SupervisedMode> for SandboxMode {
    fn from(value: SupervisedMode) -> Self {
        Self::Supervised(value)
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, feature = "local"))]
mod tests {
    use super::*;

    #[test]
    fn confinement_is_explicit_and_independent_of_start_policy() {
        let ordinary = SandboxModeBuilder.supervised();
        assert_eq!(SandboxMode::default(), SandboxMode::Direct);
        assert_eq!(ordinary.creation_profile(), "none");
        let jail = ordinary.linux_jail_v1();
        assert_eq!(jail.creation_profile(), "linux-jail-v1");
        assert_eq!(
            jail.require_running(),
            ordinary.require_running().linux_jail_v1()
        );
        assert_eq!(jail.require_running().creation_profile(), "linux-jail-v1");
    }

    #[test]
    fn configured_profile_preserves_sparse_requests_and_start_policy() {
        use crate::size::SizeExt;
        let base = SandboxModeBuilder.supervised().require_running();
        assert!(base.linux_jail_v1().jail_limits.is_empty());
        let selected = base
            .linux_jail_v1_with(|j| j.scratch(32.mib()).max_open_files(8192))
            .linux_jail_v1_with(|j| j.cpu_quota_millicores(500));
        assert!(selected.requires_jail());
        assert_eq!(selected.start_policy, SupervisorStartPolicy::RequireRunning);
        assert_eq!(
            selected.jail_limits,
            JailLimitRequest {
                runtime_scratch_mib: Some(32),
                max_open_files: Some(8192),
                cpu_quota_millicores: Some(500),
                ..Default::default()
            }
        );
    }
}
