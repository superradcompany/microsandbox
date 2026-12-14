//! Events handled by the application update loop.

use iced::{keyboard, widget::text_editor};

use super::{Appearance, Dialog, Page};
use crate::domain::{Network, StatusFilter};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
/// UI and system events consumed by [`super::App::update`].
pub(crate) enum Message {
    /// Check whether another launch asked to reveal the current window.
    ActivateIfRequested,
    /// Latest measured stage from the active operation.
    Progress(crate::runtime::OperationProgress),
    /// Advance an indeterminate operation indicator.
    ProgressTick,
    /// Result of local runtime discovery.
    Connected(Result<crate::runtime::Runtime, String>),
    /// Result of the single pending runtime request.
    Completed(Box<Result<crate::runtime::Outcome, String>>),
    /// Request a non-blocking background catalog read.
    Poll,
    /// Background state tagged with the generation in which the read started.
    Polled(u64, Box<Result<crate::runtime::Outcome, String>>),
    /// Refresh the persistent local catalog.
    Refresh,

    /// Select a sandbox by its index in `App::boxes` and open its Overview.
    Select(usize),
    /// Navigate to a page and dismiss any active dialog.
    Page(Page),
    /// Switch between the expanded sidebar and icon rail.
    ToggleSidebar,
    /// Set the session appearance preference.
    Appearance(Appearance),
    /// Record the latest appearance reported by the operating system.
    SystemTheme(iced::theme::Mode),
    /// Open a dialog and initialize its draft fields.
    Show(Dialog),
    /// Dismiss the dialog and clear its validation error.
    Close,
    /// Select a starting-image recipe by its chooser index.
    Recipe(usize),
    /// Replace the active dialog's name, filename, image-reference, or port input.
    Name(String),
    /// Replace the sandbox configuration's draft image reference.
    Image(String),
    /// Replace the comma-separated draft hostname list.
    Domains(String),
    /// Set the draft outbound network mode.
    Network(Network),
    /// Set the draft virtual CPU count.
    Cpus(u32),
    /// Set draft memory allocation in MiB.
    Memory(u32),
    /// Replace the illustrative startup-command draft; the preview never executes it.
    Startup(String),
    /// Toggle visibility of advanced creation fields.
    Advanced,
    /// Set whether the sample host-folder connection is enabled in the draft.
    Share(bool),
    /// Set whether the sample credential connection is enabled in the draft.
    Secret(bool),
    /// Validate and apply the active dialog's changes.
    Apply,
    /// Pause the selected sample sandbox without releasing its memory reservation.
    Pause,
    /// Start or resume the selected sample sandbox, checking capacity when stopped.
    Start,
    /// Stop the selected sample sandbox while retaining its in-memory files.
    Stop,
    /// Replace the inline console command draft.
    Command(String),
    /// Focus the running sandbox's prompt and scroll its transcript to the end.
    FocusTerminal,
    /// Submit a non-empty sample command while the selected sandbox is running.
    Run,
    /// Replace the command palette or sandbox-switcher query.
    Search(String),
    /// Open the first matching sandbox, then try palette actions if in Search.
    SearchResult,
    /// Replace the sandbox list's name/image query.
    ListSearch(String),
    /// Set the sandbox list's lifecycle filter.
    Filter(StatusFilter),
    /// Open the first sandbox matching the list query and status filter.
    OpenFirst,
    /// Apply an Iced editor action to the file draft.
    Edit(text_editor::Action),
    /// Confirm deletion of an explicitly named cached image.
    DeleteImage(String),
    /// Open the root folder of a volume from the current catalog.
    OpenVolume(String),
    /// Download captured files to the device Downloads directory.
    Download(crate::domain::DownloadSource, Vec<String>),
    /// Completed-file count for the active download batch.
    DownloadProgress(usize, usize),
    /// Completion or failure of a download batch, including any partial successes.
    Downloaded(Result<String, String>),
    /// Browse a folder or preview a file within the selected volume.
    BrowseVolume(crate::domain::VolumeTarget),
    /// Select or scroll read-only source content; editing actions are discarded.
    PreviewAction(text_editor::Action),
    /// Toggle a Markdown document between its rendered and source views.
    PreviewSource(bool),
    /// Open a user-clicked web link using the operating system browser.
    OpenPreviewLink(String),
    /// Completion of a requested external web link.
    PreviewLinkOpened(Result<(), String>),
    /// Independently loaded filesystem content, identified by request generation.
    VolumeLoaded(u64, Result<crate::domain::VolumeContents, String>),
    /// Observe external user and administrator configuration changes.
    ObserveSettings,
    /// Policy observation tagged to discard results predating foreground operations.
    SettingsObserved(u64, Result<Option<crate::runtime::Runtime>, String>),
    /// Edit an additional user-owned global setting.
    Setting(crate::runtime::Setting, String),
    /// Expand or collapse resolved storage paths.
    ToggleStorageFolders,
    /// Reveal a captured storage directory in the system file manager.
    OpenStorageFolder(usize),
    /// Completion of opening a storage directory.
    StorageFolderOpened(Result<(), String>),
    /// Expand or collapse advanced configuration.
    ToggleSettingsAdvanced,
    /// Select the default runtime log level.
    SettingsLogging(crate::runtime::Logging),
    /// Persist the configuration draft.
    SaveSettings,
    /// Discard the draft and read current configuration from disk.
    ReloadSettings,
    /// Result of saving or reloading global configuration; bool identifies a save.
    SettingsLoaded(bool, Result<crate::runtime::Runtime, String>),
    /// Route a captured keyboard key with its modifiers.
    Key(keyboard::Key, keyboard::Modifiers),
}
