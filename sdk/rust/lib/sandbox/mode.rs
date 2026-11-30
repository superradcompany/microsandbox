//! Local sandbox lifecycle ownership selection.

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
}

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
        }
    }
}

impl SupervisedMode {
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

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl From<SupervisedMode> for SandboxMode {
    fn from(value: SupervisedMode) -> Self {
        Self::Supervised(value)
    }
}
