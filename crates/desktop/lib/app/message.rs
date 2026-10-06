//! Events handled by the application update loop.

use iced::{keyboard, widget::text_editor};

use super::{Appearance, ClosePref, Dialog, Page};
use crate::domain::{Network, StatusFilter};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
/// UI and system events consumed by [`super::App::update`].
pub(crate) enum Message {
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
    /// Prefill sandbox creation from an index in the session image list.
    UseImage(usize),
    /// Record the illustrative close preference for this session.
    ClosePref(ClosePref),
    /// Route a captured keyboard key with its modifiers.
    Key(keyboard::Key, keyboard::Modifiers),
}
