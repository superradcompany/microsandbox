//! Sandbox filtering and command palette actions.

use super::{App, Dialog, Message, Page};
use crate::domain::Sandbox;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Match the active status filter and a case-insensitive name or image substring.
    pub(crate) fn matches_list(&self, b: &Sandbox) -> bool {
        let query = self.list_search.trim().to_lowercase();
        self.status_filter.matches(b.status)
            && (b.name.to_lowercase().contains(&query) || b.image.to_lowercase().contains(&query))
    }

    /// List palette actions as label, message, and icon-name tuples.
    ///
    /// Sandbox-specific actions are included only while a sandbox detail page is open.
    pub(crate) fn search_actions(&self) -> Vec<(&'static str, Message, &'static str)> {
        let mut actions = vec![
            ("New sandbox", Message::Show(Dialog::Recipe), "plus"),
            ("Sandboxes", Message::Page(Page::Sandboxes), "box"),
            ("Switch sandbox", Message::Show(Dialog::Switcher), "box"),
            ("Images", Message::Page(Page::Images), "layers"),
            ("Volumes", Message::Page(Page::Volumes), "hard-drive"),
            ("Create volume", Message::Show(Dialog::NewVolume), "plus"),
            ("This device", Message::Page(Page::Device), "laptop"),
            ("Settings", Message::Page(Page::Settings), "settings"),
            ("Help", Message::Show(Dialog::Help), "circle-help"),
            (
                if self.sidebar_collapsed {
                    "Expand sidebar"
                } else {
                    "Collapse sidebar"
                },
                Message::ToggleSidebar,
                "menu",
            ),
        ];
        if !self.page.library() {
            actions.push((
                "Resource details",
                Message::Show(Dialog::Resources),
                "arrow-right",
            ));
            actions.push(("Save checkpoint", Message::Show(Dialog::Save), "plus"));
            actions.push(("Open terminal", Message::Page(Page::Terminal), "terminal"));
            actions.push(("New file", Message::Show(Dialog::NewFile), "plus"));
        }
        actions
    }
}
