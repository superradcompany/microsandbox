//! Message dispatch and session state transitions.

use iced::Task;

use super::{App, Dialog, Message, Page};
use crate::domain::{Network, Status};
use crate::preview;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Apply one UI or system event and return the focus, scroll, or follow-up task it needs.
    pub(crate) fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Select(i) => {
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
            Message::Cpus(v) => self.cpus = v,
            Message::Memory(v) => self.memory = v,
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
            Message::ClosePref(v) => self.close_pref = v,
            Message::Edit(action) => self.editor.perform(action),
            Message::UseImage(i) => {
                self.image = self.images[i].0.clone();
                self.name = "my-sandbox".into();
                self.memory = 2048;
                self.cpus = 2;
                self.network = Network::Public;
                self.dialog = Some(Dialog::Configure);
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
