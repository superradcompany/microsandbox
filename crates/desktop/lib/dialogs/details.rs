//! Details dialog content.

use iced::widget::{column, row};

use crate::app::{App, Dialog, Message};
use crate::components::{ButtonKind, View, btn, card, gap, info, muted, push, strong, txt};
use crate::theme::{Colors, MONO_FONT};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Build the selected sandbox's allocation summary and dismissal footer.
    pub(crate) fn resources_dialog(&self, c: Colors) -> (View<'_>, View<'_>) {
        let b = self.sandbox();
        (
            column![
                row![
                    card(
                        column![
                            strong("CPU", 13),
                            muted(format!("{} allocated", b.cpus), 12, c)
                        ]
                        .spacing(10),
                        c,
                        false
                    ),
                    card(
                        column![
                            strong("Memory", 13),
                            muted(format!("{} GB allocated", b.memory / 1024), 12, c)
                        ]
                        .spacing(10),
                        c,
                        false
                    )
                ]
                .spacing(10),
                gap(12.0),
                muted("Allocated memory stays reserved while paused.", 12, c)
            ]
            .into(),
            btn("Done", "", Some(Message::Close), ButtonKind::Secondary, c),
        )
    }

    /// Build illustrative storage details and a dismissal footer.
    pub(crate) fn volume_dialog(&self, c: Colors) -> (View<'_>, View<'_>) {
        (
            column![
                muted("Reusable storage.", 13, c),
                card(
                    column![
                        row![txt("Size", 13), push(), strong("248 MB", 13)],
                        row![txt("Attached sandboxes", 13), push(), strong("None", 13)]
                    ]
                    .spacing(10),
                    c,
                    false
                ),
                muted("This volume remains when a sandbox is removed.", 12, c)
            ]
            .spacing(10)
            .into(),
            btn("Done", "", Some(Message::Close), ButtonKind::Secondary, c),
        )
    }

    /// Build the preview device/runtime summary and a shortcut to sandbox creation.
    pub(crate) fn setup_dialog(&self, c: Colors) -> (View<'_>, View<'_>) {
        (
            column![
                info("laptop", "This device", "Apple Silicon", c),
                info("box", "Runtime", "Preview · No runtime connected", c),
                muted("Sandbox actions use sample data in this spike.", 12, c)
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

    /// Build the sample CLI command and editor/agent connection status with a dismissal footer.
    pub(crate) fn connect_dialog(&self, c: Colors) -> (View<'_>, View<'_>) {
        (
            column![
                card(
                    column![
                        strong("CLI shell", 13),
                        txt(format!("msb shell {}", self.sandbox().name), 12).font(MONO_FONT)
                    ]
                    .spacing(10),
                    c,
                    false
                ),
                card(
                    column![strong("SSH & editor", 13), muted("Not connected.", 12, c)].spacing(10),
                    c,
                    false
                ),
                card(
                    column![strong("MCP & agents", 13), muted("Not connected.", 12, c)].spacing(10),
                    c,
                    false
                )
            ]
            .spacing(10)
            .into(),
            btn("Done", "", Some(Message::Close), ButtonKind::Secondary, c),
        )
    }
}
