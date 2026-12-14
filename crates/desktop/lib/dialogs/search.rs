//! Search dialog content.

use iced::widget::column;

use crate::app::{App, Dialog, Message};
use crate::components::{ButtonKind, View, btn, field, gap, muted};
use crate::theme::Colors;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Build the shared sandbox search or command palette and its dismissal footer.
    ///
    /// Accepts Search or Switcher; only Search includes application actions.
    pub(crate) fn search_dialog(&self, dialog: Dialog, c: Colors) -> (View<'_>, View<'_>) {
        let mut results = column![
            field(
                c,
                if dialog == Dialog::Switcher {
                    "Find a sandbox…"
                } else {
                    "Search sandboxes or actions…"
                },
                &self.search
            )
            .id("search")
            .on_input(Message::Search)
            .on_submit(Message::SearchResult)
            .size(crate::theme::text_size(13))
            .padding(8),
            gap(10.0)
        ]
        .spacing(3);
        for (i, b) in self.boxes.iter().enumerate() {
            if b.name
                .to_lowercase()
                .contains(&self.search.trim().to_lowercase())
            {
                results = results.push(btn(
                    &b.name,
                    "box",
                    Some(Message::Select(i)),
                    ButtonKind::Quiet,
                    c,
                ));
            }
        }
        if dialog == Dialog::Search {
            for (name, message, symbol) in self.search_actions() {
                if name
                    .to_lowercase()
                    .contains(&self.search.trim().to_lowercase())
                {
                    results = results.push(btn(name, symbol, Some(message), ButtonKind::Quiet, c));
                }
            }
        }
        let query = self.search.trim().to_lowercase();
        if !self
            .boxes
            .iter()
            .any(|b| b.name.to_lowercase().contains(&query))
            && (dialog == Dialog::Switcher
                || !self
                    .search_actions()
                    .iter()
                    .any(|(name, _, _)| name.to_lowercase().contains(&query)))
        {
            results = results.push(muted("No results. Try another name.", 12, c));
        }
        (
            results.into(),
            btn("Close", "", Some(Message::Close), ButtonKind::Secondary, c),
        )
    }
}
