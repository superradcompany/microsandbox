//! Sandbox display data shared by live sessions and the explicit design preview.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Observed sandbox lifecycle state.
pub(crate) enum Status {
    /// Accept console commands and reserve configured memory.
    Running,
    /// Suspend guest commands while retaining the memory reservation.
    Paused,
    /// Retain workspace files without a memory reservation.
    Stopped,
    /// VM startup is in progress.
    Starting,
    /// VM shutdown is in progress.
    Stopping,
    /// Runtime exited unexpectedly.
    Crashed,
}
impl Status {
    /// Return the lifecycle label shown beside the sandbox name.
    pub(crate) fn title(self) -> &'static str {
        match self {
            Self::Running => "Running",
            Self::Paused => "Paused",
            Self::Stopped => "Stopped",
            Self::Starting => "Starting",
            Self::Stopping => "Stopping",
            Self::Crashed => "Crashed",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Status selection used to filter the sandbox list.
pub(crate) enum StatusFilter {
    /// Include every lifecycle state.
    All,
    /// Include only running sandboxes.
    Running,
    /// Include only paused sandboxes.
    Paused,
    /// Include only stopped sandboxes.
    Stopped,
}
impl std::fmt::Display for StatusFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::All => "All statuses",
            Self::Running => "Running",
            Self::Paused => "Paused",
            Self::Stopped => "Stopped",
        })
    }
}
impl StatusFilter {
    /// Report whether a status is included by this filter.
    pub(crate) fn matches(self, status: Status) -> bool {
        self == Self::All
            || matches!(
                (self, status),
                (Self::Running, Status::Running)
                    | (Self::Paused, Status::Paused)
                    | (Self::Stopped, Status::Stopped)
            )
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Displayed outbound network policy.
pub(crate) enum Network {
    /// Public-internet access with private networks blocked.
    Public,
    /// Display access limited to the configured hostname list.
    Selected,
    /// Display internet access as disabled.
    None,
    /// A policy configured outside the desktop presets.
    Custom,
}
impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Public => "Public internet",
            Self::Selected => "Selected websites",
            Self::None => "No internet",
            Self::Custom => "Custom policy",
        })
    }
}

#[derive(Clone, Debug)]
/// A named checkpoint and its stable runtime identity.
pub(crate) struct Checkpoint {
    /// Stable runtime snapshot reference, independent of its display name.
    pub reference: String,
    /// User-visible checkpoint name.
    pub name: String,
    /// Display label for the save time; not a parsed timestamp.
    pub time: String,
    /// Design-preview file copies; empty for real runtime checkpoints.
    pub files: Vec<(String, String)>,
}
#[derive(Clone, Debug)]
/// Sandbox read model; runtime handles stay inside the service.
pub(crate) struct Sandbox {
    /// Sandbox name in the connected catalog.
    pub name: String,
    /// Display image reference, such as `python:3.12`.
    pub image: String,
    /// Last observed lifecycle state.
    pub status: Status,
    /// Configured virtual CPU count.
    pub cpus: u32,
    /// Configured memory reservation in MiB.
    pub memory: u32,
    /// Observed outbound network mode.
    pub network: Network,
    /// Allowed hostnames displayed when network mode is Selected.
    pub domains: Vec<String>,
    /// Whether mounts are configured.
    pub shared: bool,
    /// Whether credential configuration exists; no secret values are stored here.
    pub secret: bool,
    /// Port mapping summaries; preview entries contain only decimal ports.
    pub ports: Vec<String>,
    /// Workspace filenames; content is populated only in the design preview.
    pub files: Vec<(String, String)>,
    /// Checkpoints available for restoring a new sandbox.
    pub checkpoints: Vec<Checkpoint>,
    /// Console transcript entries in display order; entries may contain newlines.
    pub output: Vec<String>,
    /// Session activity descriptions, newest first.
    pub events: Vec<String>,
}
