//! Pages and dialogs presented by the application.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Destination shown in the main content area.
pub(crate) enum Page {
    /// Searchable list of session sandboxes.
    Sandboxes,
    /// Device capacity and runtime setup summary.
    Device,
    /// Selected sandbox's resources, access, and recent activity.
    Overview,
    /// Selected sandbox's simulated command console.
    Terminal,
    /// Selected sandbox's workspace file list.
    Files,
    /// Saved workspace copies and the live-fork action.
    Checkpoints,
    /// Selected sandbox's illustrative permissions and published ports.
    Access,
    /// Selected sandbox's sample event and console history.
    Logs,
    /// Session image library.
    Images,
    /// Reusable local storage.
    Volumes,
    /// Appearance, close preference, and connection details.
    Settings,
}
impl Page {
    /// Sandbox-detail destinations in their displayed tab order.
    pub(crate) const TABS: [Self; 6] = [
        Self::Overview,
        Self::Terminal,
        Self::Files,
        Self::Checkpoints,
        Self::Access,
        Self::Logs,
    ];
    /// Return the label used in page navigation.
    pub(crate) fn title(self) -> &'static str {
        match self {
            Self::Sandboxes => "Sandboxes",
            Self::Device => "This device",
            Self::Overview => "Overview",
            Self::Terminal => "Terminal",
            Self::Files => "Files",
            Self::Checkpoints => "Checkpoints",
            Self::Access => "Access",
            Self::Logs => "Logs",
            Self::Images => "Images",
            Self::Volumes => "Volumes",
            Self::Settings => "Settings",
        }
    }
    /// Report whether this page is global rather than scoped to the selected sandbox.
    pub(crate) fn library(self) -> bool {
        matches!(
            self,
            Self::Sandboxes | Self::Device | Self::Images | Self::Volumes | Self::Settings
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Modal route; indexed variants refer to entries in the selected sandbox.
pub(crate) enum Dialog {
    /// Choose a starting image for sandbox creation.
    Recipe,
    /// Edit the draft sandbox configuration.
    Configure,
    /// Search sandboxes and available application actions.
    Search,
    /// Search only for a sandbox to open.
    Switcher,
    /// Inspect selected sandbox CPU and memory allocation.
    Resources,
    /// Name a new workspace checkpoint.
    Save,
    /// Name an independent copy of the selected sandbox.
    Fork,
    /// Name a new sandbox restored from a selected-sandbox checkpoint index.
    Restore(usize),
    /// Edit the selected sandbox's sample network and host-access settings.
    EditAccess,
    /// Edit the workspace file at this selected-sandbox file index.
    File(usize),
    /// Name a new empty workspace file.
    NewFile,
    /// Enter a sample localhost port mapping.
    Port,
    /// Enter a new session image reference.
    Image,
    /// Confirm removal of the image reference captured in the name draft.
    RemoveImage,
    /// Name a new reusable directory volume.
    NewVolume,
    /// Inspect the sample device/runtime setup.
    Setup,
    /// Show usage guidance and keyboard shortcuts.
    Help,
    /// Show a sample CLI command and editor/agent connection status.
    Connect,
}
