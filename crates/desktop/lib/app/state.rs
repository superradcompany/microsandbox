//! Application state and initial session defaults.

use iced::{Task, Theme, widget::text_editor};

use super::{Appearance, ClosePref, Dialog, Message, Page};
use crate::domain::{Network, Sandbox, Status, StatusFilter};
use crate::{preview, theme};

/// Session state shared by the update loop and read-only views.
pub(crate) struct App {
    // Preview data and selection.
    /// Non-empty collection of session sandboxes.
    pub(crate) boxes: Vec<Sandbox>,
    /// Index of the sandbox shown by detail pages; must index `boxes`.
    pub(crate) selected: usize,

    // Navigation and session preferences.
    /// Current main-content destination.
    pub(crate) page: Page,
    /// Whether global navigation is shown as an icon rail.
    pub(crate) sidebar_collapsed: bool,
    /// Selected appearance preference for this session.
    pub(crate) appearance: Appearance,
    /// Whether the most recent system theme report was dark.
    pub(crate) system_dark: bool,
    /// Active modal route, or `None` when no modal is open.
    pub(crate) dialog: Option<Dialog>,

    // Draft values for the active dialog.
    /// Index of the selected starting-image recipe.
    pub(crate) recipe: usize,
    /// Shared single-value draft used for names, filenames, image additions, and ports.
    pub(crate) name: String,
    /// Image-reference draft for sandbox creation.
    pub(crate) image: String,
    /// Comma-separated hostname draft for creation or access editing.
    pub(crate) domains: String,
    /// Outbound network-mode draft.
    pub(crate) network: Network,
    /// Sandbox creation's memory draft in MiB.
    pub(crate) memory: u32,
    /// Sandbox creation's virtual CPU draft.
    pub(crate) cpus: u32,
    /// Illustrative startup-command draft; never executed or applied to a runtime.
    pub(crate) startup: String,
    /// Whether advanced creation controls are visible.
    pub(crate) advanced: bool,
    /// Draft toggle for the predefined sample host-folder mount.
    pub(crate) shared: bool,
    /// Draft toggle for the sample credential connection; contains no secret value.
    pub(crate) secret: bool,

    // Feedback, search, and editor state.
    /// Validation message displayed in the active dialog, empty when clear.
    pub(crate) error: String,
    /// Non-modal status or capacity message displayed below a sandbox page.
    pub(crate) notice: String,
    /// Query shared by global Search and the sandbox switcher.
    pub(crate) search: String,
    /// Name/image query retained by the sandbox list.
    pub(crate) list_search: String,
    /// Lifecycle filter retained by the sandbox list.
    pub(crate) status_filter: StatusFilter,
    /// Unsubmitted inline console input.
    pub(crate) command: String,
    /// Editable draft of the file opened in the current file dialog.
    pub(crate) editor: text_editor::Content,
    /// Session library entries as image reference, description, and display-size tuples.
    pub(crate) images: Vec<(String, String, String)>,
    /// Illustrative close preference; the preview does not enforce it.
    pub(crate) close_pref: ClosePref,
}

impl App {
    /// Create a fresh sample session and request the operating system's current theme.
    pub(crate) fn new() -> (Self, Task<Message>) {
        let boxes = preview::sandboxes();
        (
            Self {
                boxes,
                selected: 0,
                page: Page::Sandboxes,
                sidebar_collapsed: false,
                appearance: Appearance::System,
                system_dark: false,
                dialog: None,
                recipe: 0,
                name: String::new(),
                image: "python:3.12".into(),
                domains: String::new(),
                network: Network::Public,
                memory: 2048,
                cpus: 2,
                startup: String::new(),
                advanced: false,
                shared: false,
                secret: false,
                error: String::new(),
                notice: String::new(),
                search: String::new(),
                list_search: String::new(),
                status_filter: StatusFilter::All,
                command: String::new(),
                editor: text_editor::Content::new(),
                images: preview::images(),
                close_pref: ClosePref::Keep,
            },
            iced::system::theme().map(Message::SystemTheme),
        )
    }

    /// Resolve the appearance preference, using the last system theme in System mode.
    pub(crate) fn dark(&self) -> bool {
        match self.appearance {
            Appearance::Dark => true,
            Appearance::Light => false,
            Appearance::System => self.system_dark,
        }
    }

    /// Return the cached Iced theme for the resolved appearance.
    pub(crate) fn theme(&self) -> Theme {
        theme::theme(self.dark())
    }

    /// Return the selected sandbox.
    ///
    /// `selected` must remain a valid index into the non-empty `boxes` collection.
    pub(crate) fn sandbox(&self) -> &Sandbox {
        &self.boxes[self.selected]
    }

    /// Sum reserved memory in MiB; paused sandboxes still count, stopped ones do not.
    pub(crate) fn allocated(&self) -> u32 {
        self.boxes
            .iter()
            .filter(|b| b.status != Status::Stopped)
            .map(|b| b.memory)
            .sum()
    }
}
