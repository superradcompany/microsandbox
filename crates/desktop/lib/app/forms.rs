//! Dialog prefill and form validation.

use iced::{Task, widget::text_editor};

use super::{App, Dialog, Message};
use crate::domain::Network;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Open a dialog, prefill its draft values, and return any required input-focus task.
    pub(crate) fn show_dialog(&mut self, dialog: Dialog) -> Task<Message> {
        self.dialog = Some(dialog);
        self.error.clear();
        self.notice.clear();
        match dialog {
            Dialog::Recipe => {
                self.recipe = 0;
                self.image = "python:3.12".into();
                self.name = "python-experiment".into();
                let defaults = self.settings.saved_values();
                self.memory = defaults.memory;
                self.cpus = u32::from(defaults.cpus);
                self.network = Network::Public;
                self.domains.clear();
                self.startup.clear();
                self.advanced = false;
            }
            Dialog::Search | Dialog::Switcher => {
                self.search.clear();
                return iced::widget::operation::focus("search");
            }
            Dialog::Save => {
                self.name = if self.preview {
                    "New checkpoint"
                } else {
                    "checkpoint"
                }
                .into()
            }
            Dialog::Fork => self.name = format!("{}-experiment", self.sandbox().name),
            Dialog::Restore(_) => self.name = format!("{}-restored", self.sandbox().name),
            Dialog::EditAccess => {
                let b = self.sandbox();
                let (network, domains, shared, secret) =
                    (b.network, b.domains.join(", "), b.shared, b.secret);
                self.network = network;
                self.domains = domains;
                self.shared = shared;
                self.secret = secret;
            }
            Dialog::File(i) => {
                self.editor = text_editor::Content::with_text(&self.sandbox().files[i].1)
            }
            Dialog::NewFile => {
                self.name = "notes.md".into();
                return iced::widget::operation::focus("dialog-name");
            }
            Dialog::Port => self.name = "3000".into(),
            Dialog::Image | Dialog::NewVolume => {
                if dialog == Dialog::NewVolume {
                    self.page = super::Page::Volumes;
                    self.volume_generation += 1;
                    self.volume_browser = None;
                }
                self.name.clear();
                return iced::widget::operation::focus("dialog-name");
            }
            _ => {}
        }
        Task::none()
    }

    /// Validate a volume name before preview or runtime creation; the SDK also checks it.
    pub(crate) fn validate_volume_name(&self, name: &str) -> Result<(), String> {
        if !name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err("Start with a letter or number. Use letters, numbers, dots, hyphens, or underscores.".into());
        }
        if self.volumes.iter().any(|v| v.name == name) {
            return Err("A volume with this name already exists.".into());
        }
        Ok(())
    }

    /// Check that a sandbox name is unique, 1–80 ASCII bytes, and starts alphanumerically.
    ///
    /// Subsequent characters may also include hyphens and underscores.
    pub(crate) fn valid_name(&self, name: &str) -> bool {
        !name.is_empty()
            && name.len() <= 80
            && name.as_bytes()[0].is_ascii_alphanumeric()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && !self.boxes.iter().any(|b| b.name == name)
    }

    /// Split and trim the comma-separated draft hostnames, dropping empty entries.
    ///
    /// For Selected mode, return `None` if the list is empty or a hostname fails the
    /// preview's dotted ASCII-label validation. Other modes skip hostname validation.
    pub(crate) fn parsed_domains(&self) -> Option<Vec<String>> {
        let domains: Vec<String> = self
            .domains
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        if self.network == Network::Selected
            && (domains.is_empty()
                || domains.iter().any(|d| {
                    !d.contains('.')
                        || d.split('.').any(|p| {
                            p.is_empty()
                                || p.starts_with('-')
                                || p.ends_with('-')
                                || !p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        })
                }))
        {
            None
        } else {
            Some(domains)
        }
    }
}
