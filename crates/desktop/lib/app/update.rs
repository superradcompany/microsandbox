//! Message dispatch and session state transitions.

use iced::Task;

use super::{App, Dialog, Message, Page};
use crate::domain::Status;
use crate::preview;
use crate::runtime::Setting;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Apply one UI or system event and return the focus, scroll, or follow-up task it needs.
    pub(crate) fn update(&mut self, message: Message) -> Task<Message> {
        match &message {
            Message::Download(source, paths) => {
                return self.download(source.clone(), paths.clone());
            }
            Message::DownloadProgress(done, total) => {
                self.downloading = Some((*done, *total));
                return Task::none();
            }
            Message::Downloaded(result) => {
                self.downloading = None;
                self.notice = result.clone().unwrap_or_else(|error| error);
                return Task::none();
            }
            _ => {}
        }
        if !self.preview {
            if let Some(task) = self.update_live(&message) {
                return task;
            }
            if self.busy
                && !matches!(
                    message,
                    Message::SystemTheme(_)
                        | Message::Appearance(_)
                        | Message::ToggleSidebar
                        | Message::ActivateIfRequested
                )
            {
                return Task::none();
            }
        }
        match message {
            Message::ActivateIfRequested => {
                if let Some(instance) = &self.instance {
                    match instance.take_activation() {
                        Ok(true) => {
                            return iced::window::oldest().then(|window| {
                                window.map_or_else(Task::none, |id| {
                                    iced::window::minimize(id, false)
                                        .chain(iced::window::gain_focus(id))
                                })
                            });
                        }
                        Ok(false) => {}
                        Err(error) => {
                            self.notice = format!("Cannot receive window activation: {error}")
                        }
                    }
                }
            }
            Message::Progress(_)
            | Message::ProgressTick
            | Message::Connected(_)
            | Message::Completed(_)
            | Message::Refresh
            | Message::Poll
            | Message::Polled(..) => {}
            Message::Select(i) => {
                if i >= self.boxes.len() {
                    return Task::none();
                }
                self.selected = i;
                self.page = Page::Overview;
                self.dialog = None;
                self.notice.clear();
                self.command.clear();
                return iced::widget::operation::snap_to(
                    "main",
                    iced::widget::scrollable::RelativeOffset::START,
                );
            }
            Message::Page(page) => {
                if !page.library() && self.boxes.is_empty() {
                    return Task::none();
                }
                self.volume_generation += 1;
                self.volume_browser = None;
                self.page = page;
                self.dialog = None;
                self.notice.clear();
                let reset = iced::widget::operation::snap_to(
                    if page == Page::Files { "files" } else { "main" },
                    iced::widget::scrollable::RelativeOffset::START,
                );
                if page == Page::Terminal && self.sandbox().status == Status::Running {
                    return Task::batch([reset, self.update(Message::FocusTerminal)]);
                }
                return reset;
            }
            Message::ToggleSidebar => self.sidebar_collapsed = !self.sidebar_collapsed,
            Message::Appearance(a) => self.appearance = a,
            Message::SystemTheme(mode) => self.system_dark = mode == iced::theme::Mode::Dark,
            Message::Close => {
                self.dialog = None;
                self.error.clear();
            }
            Message::Show(dialog) => return self.show_dialog(dialog),
            Message::Recipe(i) => {
                self.recipe = i;
                self.image = ["python:3.12", "node:22", "ubuntu:24.04", ""][i].into();
                self.name = [
                    "python-experiment",
                    "web-experiment",
                    "linux-workspace",
                    "my-sandbox",
                ][i]
                    .into();
            }
            Message::Name(v) => {
                self.name = v;
                self.error.clear();
            }
            Message::Image(v) => self.image = v,
            Message::Domains(v) => self.domains = v,
            Message::Network(v) => self.network = v,
            Message::Cpus(v) => {
                if !self.setting_locked(Setting::Cpus) {
                    self.cpus = v;
                }
            }
            Message::Memory(v) => {
                if !self.setting_locked(Setting::Memory) {
                    self.memory = v;
                }
            }
            Message::Startup(v) => self.startup = v,
            Message::Advanced => self.advanced = !self.advanced,
            Message::Share(v) => self.shared = v,
            Message::Secret(v) => self.secret = v,
            Message::Search(v) => self.search = v,
            Message::ListSearch(v) => self.list_search = v,
            Message::Filter(v) => self.status_filter = v,
            Message::OpenFirst => {
                if let Some(i) = self.boxes.iter().position(|b| self.matches_list(b)) {
                    return self.update(Message::Select(i));
                }
            }
            Message::SearchResult => {
                let query = self.search.trim().to_lowercase();
                if let Some(i) = self
                    .boxes
                    .iter()
                    .position(|b| b.name.to_lowercase().contains(&query))
                {
                    return self.update(Message::Select(i));
                }
                if self.dialog == Some(Dialog::Search)
                    && let Some((_, action, _)) = self
                        .search_actions()
                        .into_iter()
                        .find(|(name, _, _)| name.to_lowercase().contains(&query))
                {
                    return self.update(action);
                }
            }
            Message::SettingsLogging(value) => {
                if !self.setting_locked(Setting::Logging) {
                    self.settings.logging = value;
                    self.settings.feedback.clear();
                }
            }
            Message::Setting(field, value) => self.edit_setting(field, value),
            Message::ToggleStorageFolders => self.settings_folders = !self.settings_folders,
            Message::OpenStorageFolder(index) => return self.open_storage_folder(index),
            Message::StorageFolderOpened(result) => {
                self.settings.feedback = result.err().unwrap_or_default();
            }
            Message::ToggleSettingsAdvanced => self.settings_advanced = !self.settings_advanced,
            Message::SaveSettings => return self.change_settings(true),
            Message::ReloadSettings => return self.change_settings(false),
            Message::SettingsLoaded(..)
            | Message::ObserveSettings
            | Message::SettingsObserved(..) => {}
            Message::Edit(action) => self.editor.perform(action),
            Message::Download(..) | Message::DownloadProgress(..) | Message::Downloaded(..) => {
                unreachable!()
            }
            Message::OpenVolume(name) => return self.open_volume(name),
            Message::BrowseVolume(target) => return self.browse_volume(target),
            Message::PreviewAction(action) => {
                if let Some(preview) = self
                    .volume_browser
                    .as_mut()
                    .and_then(|browser| browser.preview.as_mut())
                {
                    preview.interact(action);
                }
            }
            Message::PreviewSource(source) => {
                if let Some(preview) = self
                    .volume_browser
                    .as_mut()
                    .and_then(|browser| browser.preview.as_mut())
                {
                    preview.show_source(source);
                }
            }
            Message::OpenPreviewLink(url) => return self.open_preview_link(url),
            Message::PreviewLinkOpened(result) => {
                if let Err(error) = result {
                    self.notice = error;
                }
            }
            Message::VolumeLoaded(generation, result) => self.volume_loaded(generation, result),
            Message::DeleteImage(reference) => {
                self.name = reference;
                self.dialog = Some(Dialog::RemoveImage);
                self.error.clear();
            }
            Message::Pause => {
                let b = &mut self.boxes[self.selected];
                if b.status == Status::Running {
                    b.status = Status::Paused;
                    b.events.insert(0, "Sandbox paused".into());
                }
            }
            Message::Start => {
                if self.sandbox().status == Status::Stopped
                    && self.allocated() + self.sandbox().memory > 6144
                {
                    self.notice = "Not enough memory. Stop another sandbox first.".into();
                } else {
                    let b = &mut self.boxes[self.selected];
                    b.status = Status::Running;
                    b.events.insert(0, "Sandbox started".into());
                }
            }
            Message::Stop => {
                let b = &mut self.boxes[self.selected];
                b.status = Status::Stopped;
                b.events.insert(0, "Sandbox stopped. Files kept.".into());
            }
            Message::FocusTerminal => {
                if self.page == Page::Terminal
                    && self.sandbox().status == Status::Running
                    && self.dialog.is_none()
                {
                    return Task::batch([
                        iced::widget::operation::focus("terminal-input"),
                        iced::widget::operation::snap_to_end("terminal-output"),
                    ]);
                }
            }
            Message::Command(v) => {
                self.command = v;
                return iced::widget::operation::snap_to_end("terminal-output");
            }
            Message::Run => {
                let cmd = self.command.trim();
                let b = &mut self.boxes[self.selected];
                if b.status == Status::Running && !cmd.is_empty() {
                    preview::run_command(b, cmd);
                    self.command.clear();
                    return iced::widget::operation::snap_to_end("terminal-output");
                }
            }
            Message::Apply => self.apply(),
            Message::Key(key, modifiers) => return self.handle_key(key, modifiers),
        }
        Task::none()
    }
}
