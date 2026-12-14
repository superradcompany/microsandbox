//! Global configuration controls with explicit managed ownership.

use iced::widget::{column, container, pick_list, row};
use iced::{Fill, alignment};

use crate::app::{App, Message};
use crate::components::{
    ButtonKind, View, btn, field, gap, hint, icon_button, input_style, line, locked_value, muted,
    push, section, strong, txt,
};
use crate::runtime::{Logging, Setting, SettingOrigin};
use crate::theme::Colors;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Render common defaults, with advanced fields and storage folders on demand.
    pub(crate) fn settings_view(&self, c: Colors) -> View<'_> {
        let heading = row![
            strong("Settings", 22),
            push(),
            icon_button(
                "Reload settings and discard edits",
                "rotate-ccw",
                (!self.busy && self.runtime.is_some()).then_some(Message::ReloadSettings),
                ButtonKind::Quiet,
                c
            ),
            btn(
                "Save",
                "",
                (!self.busy
                    && (self.preview || self.runtime.is_some())
                    && self.settings.dirty()
                    && self.settings_policy_error.is_none())
                .then_some(Message::SaveSettings),
                ButtonKind::Primary,
                c
            ),
        ]
        .spacing(8)
        .align_y(alignment::Vertical::Center);
        if !self.preview && self.runtime.is_none() {
            return column![
                heading,
                gap(16.0),
                muted("Connect to the local runtime to edit its settings.", 12, c)
            ]
            .into();
        }
        let mut storage = column![
            self.setting_row(Setting::DiskMode, c),
            line(c),
            self.setting_row(Setting::DiskSize, c)
        ]
        .spacing(8);
        storage = storage.push(muted(
            if self.settings.extra(Setting::DiskMode) == "Memory-backed" {
                "Memory-backed files reset when the sandbox restarts."
            } else {
                "Leave capacity blank for automatic sizing."
            },
            11,
            c,
        ));
        if let Some(runtime) = &self.runtime {
            storage = storage.push(btn(
                if self.settings_folders {
                    "Folders ▾"
                } else {
                    "Folders ›"
                },
                "",
                Some(Message::ToggleStorageFolders),
                ButtonKind::Quiet,
                c,
            ));
            if self.settings_folders {
                for (index, folder) in runtime.settings.folders.iter().enumerate() {
                    let mut label = column![txt(folder.label, 12)].spacing(3);
                    if folder.managed {
                        label = label.push(muted("Set by administrator", 11, c));
                    }
                    label = label.push(
                        muted(folder.path.display().to_string(), 11, c)
                            .wrapping(iced::widget::text::Wrapping::Glyph),
                    );
                    storage = storage.push(line(c)).push(
                        row![
                            label.width(Fill),
                            icon_button(
                                "Open folder",
                                "folder-open",
                                Some(Message::OpenStorageFolder(index)),
                                ButtonKind::Quiet,
                                c,
                            ),
                        ]
                        .spacing(16)
                        .align_y(alignment::Vertical::Center),
                    );
                }
            }
        }
        let mut body = column![
            heading,
            muted(
                if self.preview_managed {
                    "Preview · Example administrator settings. Changes stay in this window."
                } else {
                    "Defaults for new sandboxes in this app."
                },
                12,
                c,
            ),
            self.settings_group("New sandboxes", &[Setting::Cpus, Setting::Memory], c),
            section("Storage", None, storage, c),
            section(
                "Diagnostics",
                None,
                column![
                    self.setting_row(Setting::Logging, c),
                    line(c),
                    self.setting_row(Setting::Metrics, c),
                    muted("Set the interval to 0 to turn metrics off.", 11, c)
                ]
                .spacing(8),
                c
            ),
            btn(
                if self.settings_advanced {
                    "Advanced settings ▾"
                } else {
                    "Advanced settings ›"
                },
                "",
                Some(Message::ToggleSettingsAdvanced),
                ButtonKind::Quiet,
                c
            ),
        ]
        .spacing(12);
        if self.settings_advanced {
            body = body
                .push(self.settings_group(
                    "Performance",
                    &[Setting::CpuPlacement, Setting::HugePages],
                    c,
                ))
                .push(self.settings_group("Shell & SSH", &[Setting::Shell, Setting::SshTimeout], c))
                .push(self.settings_group(
                    "Database",
                    &[
                        Setting::Connections,
                        Setting::AcquireTimeout,
                        Setting::BusyTimeout,
                    ],
                    c,
                ));
        }
        if let Some(error) = &self.settings_policy_error {
            body = body.push(txt(format!("Settings unavailable: {error}"), 12).color(c.muted));
        }
        if !self.settings.feedback.is_empty() {
            body = body.push(txt(&self.settings.feedback, 12).color(c.muted));
        }
        if let Some(runtime) = &self.runtime {
            body = body.push(muted(
                runtime.home.join("config.json").display().to_string(),
                11,
                c,
            ));
        }
        container(body).width(Fill).into()
    }

    /// Group controls using the same restrained outline and row separators as other pages.
    fn settings_group<'a>(&'a self, title: &str, fields: &[Setting], c: Colors) -> View<'a> {
        let mut rows = column![].spacing(8);
        for (i, key) in fields.iter().enumerate() {
            if i > 0 {
                rows = rows.push(line(c));
            }
            rows = rows.push(self.setting_row(*key, c));
        }
        section(title, None, rows, c)
    }

    /// Show the effective value; managed controls have neither input nor selection handlers.
    fn setting_row(&self, key: Setting, c: Colors) -> View<'_> {
        let origin = self.setting_origin(key);
        let locked = self.setting_locked(key);
        let value = match key {
            Setting::Cpus => self.settings.cpus.clone(),
            Setting::Memory => self.settings.memory.clone(),
            Setting::Metrics => self.settings.metrics_ms.clone(),
            Setting::Logging => self.settings.logging.to_string(),
            _ => self.settings.extra(key).to_owned(),
        };
        let options: Option<Vec<String>> = match key {
            Setting::CpuPlacement => Some(vec!["System", "Automatic", "Spread", "Compact"]),
            Setting::HugePages => Some(vec!["When requested", "Always", "Never"]),
            Setting::DiskMode => Some(vec!["Default", "Layered", "Flat", "Memory-backed"]),
            _ => None,
        }
        .map(|options| options.into_iter().map(str::to_owned).collect());
        let control: View<'_> = if locked {
            container(locked_value(
                if value.is_empty() {
                    "Automatic"
                } else {
                    &value
                },
                origin == SettingOrigin::Managed,
                c,
            ))
            .width(180)
            .into()
        } else if key == Setting::Logging {
            pick_list(
                [
                    Logging::Off,
                    Logging::Error,
                    Logging::Warn,
                    Logging::Info,
                    Logging::Debug,
                    Logging::Trace,
                ],
                Some(self.settings.logging),
                Message::SettingsLogging,
            )
            .width(180)
            .padding(8)
            .text_size(crate::theme::text_size(13))
            .style(move |theme, status| select_style(c, theme, status))
            .into()
        } else if let Some(options) = options {
            pick_list(options, Some(value), move |value| {
                Message::Setting(key, value)
            })
            .width(180)
            .padding(8)
            .text_size(crate::theme::text_size(13))
            .style(move |theme, status| select_style(c, theme, status))
            .into()
        } else {
            field(
                c,
                if key == Setting::DiskSize {
                    "Automatic"
                } else {
                    ""
                },
                &value,
            )
            .width(180)
            .on_input(move |value| Message::Setting(key, value))
            .into()
        };
        let label = txt(key.label(), 12);
        let source = match origin {
            SettingOrigin::Default => "SDK default",
            SettingOrigin::User => "Saved in your config.json",
            SettingOrigin::Managed => {
                "Your administrator sets this value in managed.json. It cannot be changed here."
            }
        };
        row![
            container(hint(label, source, c)).width(Fill),
            if locked {
                control
            } else {
                hint(control, source, c)
            }
        ]
        .spacing(16)
        .align_y(alignment::Vertical::Center)
        .into()
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Match dropdown surfaces to text inputs in both palettes.
fn select_style(c: Colors, theme: &iced::Theme, status: pick_list::Status) -> pick_list::Style {
    let mut style = pick_list::default(theme, status);
    let input = input_style(c, iced::widget::text_input::Status::Active);
    style.background = input.background;
    style.border = input.border;
    style.text_color = c.ink;
    style.handle_color = c.muted;
    style
}
