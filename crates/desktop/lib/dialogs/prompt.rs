//! Prompt dialog content.

use iced::widget::{column, row};

use crate::app::{App, Dialog, Message};
use crate::components::{
    ButtonKind, View, btn, card, field, gap, input_style, muted, push, strong,
};
use crate::theme::{Colors, MONO_FONT};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Build the shared single-value form and submission footer.
    ///
    /// The frame routes Save, Fork, Restore, NewFile, NewVolume, Port, and Image here; `NewFile`
    /// uses the compact workspace layout.
    pub(crate) fn prompt_dialog(&self, dialog: Dialog, c: Colors) -> (View<'_>, View<'_>) {
        let (note, label, action) = match dialog {
            Dialog::Save => (
                "Save the current files to reuse this setup.",
                "Checkpoint name",
                "Save checkpoint",
            ),
            Dialog::Fork => (
                "Start an independent running copy. The original keeps running.",
                "New sandbox name",
                "Create fork",
            ),
            Dialog::Restore(_) => (
                "Create a new sandbox from this checkpoint. The original stays unchanged.",
                "New sandbox name",
                "Restore sandbox",
            ),
            Dialog::NewVolume => (
                "Reusable storage for sandbox files.",
                "Name",
                "Create volume",
            ),
            Dialog::NewFile => ("Create a file in /workspace.", "Filename", "Create file"),
            Dialog::Port => ("Only this device can connect.", "Sandbox port", "Add port"),
            _ => (
                "Enter a registry image, such as alpine:3.22.",
                "Image reference",
                "Pull image",
            ),
        };
        let input = field(
            c,
            if dialog == Dialog::NewFile {
                "notes.md"
            } else if dialog == Dialog::NewVolume {
                "package-cache"
            } else {
                ""
            },
            &self.name,
        )
        .id("dialog-name")
        .on_input(Message::Name)
        .on_submit(Message::Apply)
        .padding([10, 12])
        .size(crate::theme::text_size(13))
        .style(move |_, state| input_style(c, state));
        let mut body = if dialog == Dialog::NewFile {
            column![
                row![
                    strong(label, 12),
                    push(),
                    muted("/workspace", 11, c).font(MONO_FONT)
                ],
                input
            ]
            .spacing(8)
        } else {
            column![
                muted(note, 13, c),
                gap(12.0),
                strong(label, 12),
                gap(7.0),
                input
            ]
        };
        if matches!(dialog, Dialog::Fork | Dialog::Restore(_)) {
            body = body.push(gap(12.0)).push(card(
                column![
                    strong("Review connections", 13),
                    muted(
                        "Host folders, credentials, and ports stay disconnected.",
                        12,
                        c
                    )
                ]
                .spacing(10),
                c,
                false,
            ));
        }
        if dialog == Dialog::Port {
            body = body.push(gap(12.0)).push(muted(
                format!("127.0.0.1:{} → sandbox:{}", self.name, self.name),
                12,
                c,
            ));
        }
        (
            body.into(),
            row![
                push(),
                btn("Cancel", "", Some(Message::Close), ButtonKind::Quiet, c),
                btn(
                    action,
                    "",
                    (!self.busy
                        && (!matches!(dialog, Dialog::NewFile | Dialog::Save | Dialog::Fork)
                            || self.guest_available()))
                    .then_some(Message::Apply),
                    ButtonKind::Primary,
                    c
                )
            ]
            .spacing(8)
            .into(),
        )
    }
}

impl App {
    /// Confirm the immutable image reference before removing its local cache entry.
    pub(crate) fn remove_image_dialog(&self, c: Colors) -> (View<'_>, View<'_>) {
        (
            column![
                strong(&self.name, 13),
                muted(
                    "Remove this cached image from this device. Images in use cannot be deleted.",
                    12,
                    c
                )
            ]
            .spacing(8)
            .into(),
            row![
                push(),
                btn("Cancel", "", Some(Message::Close), ButtonKind::Quiet, c),
                btn(
                    "Delete image",
                    "",
                    (!self.busy).then_some(Message::Apply),
                    ButtonKind::Secondary,
                    c
                )
            ]
            .spacing(8)
            .into(),
        )
    }
}
