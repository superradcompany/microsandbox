//! Application state and initial session defaults.

use iced::{Task, Theme, widget::text_editor};

use super::{Appearance, Dialog, Message, Page};
use crate::domain::{Network, Sandbox, Status, StatusFilter, VolumeStorage, VolumeSummary};
use crate::runtime::Runtime;
use crate::{preview, theme};

/// Session state shared by the update loop and read-only views.
pub(crate) struct App {
    /// Shared process ownership, absent in model-only test sessions.
    pub(crate) instance: Option<std::sync::Arc<crate::instance::Instance>>,
    /// Explicit design-only mode, never an automatic runtime fallback.
    pub(crate) preview: bool,
    /// Example administrator-owned controls, available only in the design preview.
    pub(crate) preview_managed: bool,
    /// Connected local service, unavailable until discovery completes.
    pub(crate) runtime: Option<Runtime>,
    /// Whether an operation owns the current UI action slot.
    pub(crate) busy: bool,
    /// Completed and total files in an independent download batch.
    pub(crate) downloading: Option<(usize, usize)>,
    /// Latest operation stage reported by the runtime.
    pub(crate) progress: Option<crate::runtime::OperationProgress>,
    /// Animation position for operations without measurable totals.
    pub(crate) progress_tick: u16,
    /// Whether a background catalog read is in flight.
    pub(crate) polling: bool,
    /// Generation used to discard reads started before a foreground operation.
    pub(crate) catalog_generation: u64,
    /// Latest catalog read failure; stale state must not enable guest controls.
    pub(crate) catalog_error: Option<String>,
    /// Current connection status or discovery error.
    pub(crate) connection: String,

    // Preview data and selection.
    /// Sandbox catalog; empty before connection or when no sandboxes exist.
    pub(crate) boxes: Vec<Sandbox>,
    /// Selected catalog index; detail views require a nonempty catalog.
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
    /// Persistent volume metadata.
    pub(crate) volumes: Vec<VolumeSummary>,
    /// Independently loaded volume browser, absent on the catalog page.
    pub(crate) volume_browser: Option<super::volumes::VolumeBrowser>,
    /// Monotonic request token used to discard late filesystem responses.
    pub(crate) volume_generation: u64,
    /// Cached image references, platform descriptions, and sizes.
    pub(crate) images: Vec<(String, String, String)>,
    /// Global configuration draft, independent of the active sandbox.
    pub(crate) settings: super::SettingsDraft,
    /// Whether advanced configuration controls are expanded.
    pub(crate) settings_advanced: bool,
    /// Whether storage paths are expanded in Settings.
    pub(crate) settings_folders: bool,
    /// Whether a configuration/policy observation is pending.
    pub(crate) settings_observing: bool,
    /// Fail-closed settings state when current policy cannot be verified.
    pub(crate) settings_policy_error: Option<String>,
}

impl App {
    /// Start a live session, or an explicitly requested design preview.
    pub(crate) fn new() -> (Self, Task<Message>) {
        let managed = std::env::args().any(|arg| arg == "--preview-managed");
        let preview = managed || std::env::args().any(|arg| arg == "--preview");
        let (mut app, task) = Self::session(preview);
        if managed {
            app.preview_managed = true;
            app.page = Page::Settings;
            app.settings = super::SettingsDraft::new(preview::managed_settings());
            app.connection = "Design preview · Example administrator settings".into();
        }
        (app, task)
    }

    /// Initialize either an explicit design preview or a real local session.
    pub(crate) fn session(preview: bool) -> (Self, Task<Message>) {
        let boxes = if preview {
            preview::sandboxes()
        } else {
            vec![]
        };
        (
            Self {
                instance: None,
                preview,
                preview_managed: false,
                runtime: None,
                busy: !preview,
                downloading: None,
                polling: false,
                progress: None,
                progress_tick: 0,
                catalog_generation: 0,
                catalog_error: None,
                connection: if preview {
                    "Design preview · Sample data"
                } else {
                    "Connecting to local runtime…"
                }
                .into(),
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
                volumes: if preview {
                    vec![VolumeSummary {
                        name: "package-cache".into(),
                        used_bytes: 248 * 1024 * 1024,
                        storage: VolumeStorage::Directory,
                        capacity_bytes: None,
                    }]
                } else {
                    vec![]
                },
                volume_browser: None,
                volume_generation: 0,
                images: if preview { preview::images() } else { vec![] },
                settings: super::SettingsDraft::new(Default::default()),
                settings_advanced: false,
                settings_folders: false,
                settings_observing: false,
                settings_policy_error: None,
            },
            Task::batch([
                iced::system::theme().map(Message::SystemTheme),
                if preview {
                    Task::none()
                } else {
                    Task::perform(
                        async { Runtime::connect().await.map_err(|e| format!("{e:#}")) },
                        Message::Connected,
                    )
                },
            ]),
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

    /// Whether the selected guest can currently accept commands and file operations.
    pub(crate) fn guest_available(&self) -> bool {
        self.catalog_error.is_none()
            && self
                .boxes
                .get(self.selected)
                .is_some_and(|b| b.status == Status::Running)
    }

    /// Sum reserved memory in MiB; paused sandboxes still count, stopped ones do not.
    pub(crate) fn allocated(&self) -> u32 {
        self.boxes
            .iter()
            .filter(|b| {
                matches!(
                    b.status,
                    Status::Running | Status::Paused | Status::Starting | Status::Stopping
                )
            })
            .map(|b| b.memory)
            .sum()
    }
}
