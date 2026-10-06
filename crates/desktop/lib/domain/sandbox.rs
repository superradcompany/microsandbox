//! Sandbox data and policies used by the in-memory preview.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Lifecycle state simulated by the preview.
pub(crate) enum Status {
    /// Accept sample console commands and reserve configured memory.
    Running,
    /// Suspend sample commands while retaining the memory reservation.
    Paused,
    /// Retain workspace files without a memory reservation.
    Stopped,
}
impl Status {
    /// Return the lifecycle label shown beside the sandbox name.
    pub(crate) fn title(self) -> &'static str {
        match self {
            Self::Running => "Running",
            Self::Paused => "Paused",
            Self::Stopped => "Stopped",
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
/// Illustrative outbound network policy; the preview does not enforce networking.
pub(crate) enum Network {
    /// Display public-internet access.
    Public,
    /// Display access limited to the configured hostname list.
    Selected,
    /// Display internet access as disabled.
    None,
}
impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Public => "Public internet",
            Self::Selected => "Selected websites",
            Self::None => "No internet",
        })
    }
}

#[derive(Clone)]
/// A named copy of workspace files, stored only for the current session.
pub(crate) struct Checkpoint {
    /// User-visible checkpoint name.
    pub name: String,
    /// Display label for the save time; not a parsed timestamp.
    pub time: String,
    /// Copied workspace entries as filename and UTF-8 content pairs.
    pub files: Vec<(String, String)>,
}
#[derive(Clone)]
/// In-memory sandbox state used by the desktop preview; not a runtime handle.
pub(crate) struct Sandbox {
    /// Unique session sandbox name.
    pub name: String,
    /// Display image reference, such as `python:3.12`.
    pub image: String,
    /// Current simulated lifecycle state.
    pub status: Status,
    /// Configured virtual CPU count.
    pub cpus: u32,
    /// Configured memory reservation in MiB.
    pub memory: u32,
    /// Illustrative outbound network mode.
    pub network: Network,
    /// Allowed hostnames displayed when network mode is Selected.
    pub domains: Vec<String>,
    /// Whether the predefined sample host-folder mount is enabled.
    pub shared: bool,
    /// Whether the sample GitHub credential connection is enabled; no secret value is stored.
    pub secret: bool,
    /// Decimal port strings displayed as localhost-to-sandbox mappings.
    pub ports: Vec<String>,
    /// Workspace entries as filename and UTF-8 content pairs.
    pub files: Vec<(String, String)>,
    /// Saved file copies available for restoring a new sample sandbox.
    pub checkpoints: Vec<Checkpoint>,
    /// Console transcript entries in display order; entries may contain newlines.
    pub output: Vec<String>,
    /// Activity descriptions, newest first; timestamps are illustrative.
    pub events: Vec<String>,
}
