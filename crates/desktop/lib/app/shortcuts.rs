//! Keyboard subscriptions and shortcut routing.

use iced::{Subscription, Task, keyboard};

use super::{App, Appearance, Dialog, Message, Page};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Subscribe to application shortcuts, focus-navigation keys, and system theme changes.
    pub(crate) fn subscription(&self) -> Subscription<Message> {
        Subscription::batch([
            if self.instance.is_some() {
                iced::time::every(std::time::Duration::from_millis(250))
                    .map(|_| Message::ActivateIfRequested)
            } else {
                Subscription::none()
            },
            iced::event::listen_raw(|event, _, _| match event {
                iced::Event::Keyboard(keyboard::Event::KeyPressed { key, modifiers, .. }) => {
                    match &key {
                        keyboard::Key::Named(
                            keyboard::key::Named::Tab
                            | keyboard::key::Named::Escape
                            | keyboard::key::Named::Enter,
                        ) => Some(Message::Key(key, modifiers)),
                        _ if reserved_shortcut(&key, modifiers) => {
                            Some(Message::Key(key, modifiers))
                        }
                        _ => None,
                    }
                }
                _ => None,
            }),
            iced::system::theme_changes().map(Message::SystemTheme),
            if self.busy
                && self
                    .progress
                    .as_ref()
                    .is_none_or(|progress| progress.fraction.is_none())
            {
                iced::time::every(std::time::Duration::from_millis(50))
                    .map(|_| Message::ProgressTick)
            } else {
                Subscription::none()
            },
            if !self.preview
                && self.runtime.is_some()
                && (self.page == Page::Settings
                    || matches!(self.dialog, Some(Dialog::Recipe | Dialog::Configure)))
            {
                iced::time::every(std::time::Duration::from_secs(2))
                    .map(|_| Message::ObserveSettings)
            } else {
                Subscription::none()
            },
            if !self.preview && self.runtime.is_some() {
                iced::time::every(std::time::Duration::from_secs(1)).map(|_| Message::Poll)
            } else {
                Subscription::none()
            },
        ])
    }

    /// Route keyboard shortcuts and modal navigation while respecting the active dialog.
    pub(crate) fn handle_key(
        &mut self,
        key: keyboard::Key,
        modifiers: keyboard::Modifiers,
    ) -> Task<Message> {
        match (key, modifiers) {
            (keyboard::Key::Named(keyboard::key::Named::Enter), _)
                if self.dialog == Some(Dialog::Recipe) =>
            {
                return self.update(Message::Show(Dialog::Configure));
            }
            (keyboard::Key::Named(keyboard::key::Named::Escape), _) => {
                self.dialog = None;
                self.error.clear();
            }
            (keyboard::Key::Named(keyboard::key::Named::Tab), m) => {
                return if m.shift() {
                    iced::widget::operation::focus_previous()
                } else {
                    iced::widget::operation::focus_next()
                };
            }
            (keyboard::Key::Character(k), m) if m.command() => {
                let key = k.to_lowercase();
                if key == "\\" {
                    return self.update(Message::ToggleSidebar);
                }
                if m.shift() && key == "b" {
                    return self.update(Message::Show(Dialog::Switcher));
                }
                if m.shift() {
                    let appearance = match key.as_str() {
                        "l" => Some(Appearance::Light),
                        "d" => Some(Appearance::Dark),
                        "s" => Some(Appearance::System),
                        _ => None,
                    };
                    if let Some(appearance) = appearance {
                        return self.update(Message::Appearance(appearance));
                    }
                }
                let page = match key.as_str() {
                    "0" => Some(Page::Sandboxes),
                    "1" => Some(Page::Overview),
                    "2" => Some(Page::Terminal),
                    "3" => Some(Page::Files),
                    "4" => Some(Page::Checkpoints),
                    "5" => Some(Page::Access),
                    "6" => Some(Page::Logs),
                    "7" => Some(Page::Images),
                    "8" => Some(Page::Volumes),
                    "9" => Some(Page::Settings),
                    _ => None,
                };
                if self.dialog.is_none()
                    && let Some(page) = page
                {
                    return self.update(Message::Page(page));
                }
                match key.as_str() {
                    "k" => return self.update(Message::Show(Dialog::Search)),
                    "n" => return self.update(Message::Show(Dialog::Recipe)),
                    _ => {}
                }
            }
            _ => {}
        }
        Task::none()
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Identify app commands without reserving copy, paste, text selection, or ordinary typing.
pub(crate) fn reserved_shortcut(key: &keyboard::Key, modifiers: keyboard::Modifiers) -> bool {
    let keyboard::Key::Character(value) = key else {
        return false;
    };
    modifiers.command()
        && (matches!(
            value.to_lowercase().as_str(),
            "n" | "k" | "\\" | "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9"
        ) || modifiers.shift()
            && matches!(value.to_lowercase().as_str(), "l" | "d" | "s" | "b"))
}
