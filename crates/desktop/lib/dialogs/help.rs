//! Help dialog content.

use iced::Fill;
use iced::widget::{column, row};

use crate::app::{App, Dialog, Message};
use crate::components::{ButtonKind, View, btn, gap, muted, push, strong, txt};
use crate::theme::Colors;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Build usage guidance, keyboard shortcuts, and preview limitations with footer actions.
    pub(crate) fn help_dialog(&self, c: Colors) -> (View<'_>, View<'_>) {
        (
            column![
                strong("Get started", 13),
                muted(
                    "Create a sandbox, then open Terminal or Files to explore it.",
                    12,
                    c
                ),
                gap(8.0),
                strong("Keyboard shortcuts", 13),
                row![txt("Search", 12).width(Fill), muted("⌘K", 12, c)],
                row![txt("Toggle sidebar", 12).width(Fill), muted("⌘\\", 12, c)],
                row![txt("New sandbox", 12).width(Fill), muted("⌘N", 12, c)],
                row![txt("Switch sandbox", 12).width(Fill), muted("⌘⇧B", 12, c)],
                row![txt("All sandboxes", 12).width(Fill), muted("⌘0", 12, c)],
                gap(8.0),
                muted(
                    "This preview uses sample data. No VMs are connected.",
                    12,
                    c
                )
            ]
            .spacing(10)
            .into(),
            row![
                btn("Close", "", Some(Message::Close), ButtonKind::Secondary, c),
                push(),
                btn(
                    "New sandbox",
                    "",
                    Some(Message::Show(Dialog::Recipe)),
                    ButtonKind::Primary,
                    c
                )
            ]
            .into(),
        )
    }
}
