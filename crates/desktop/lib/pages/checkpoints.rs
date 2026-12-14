//! Checkpoint catalog and independent live-fork action.

use iced::widget::{Space, column, row, text};
use iced::{Fill, alignment};

use crate::app::{App, Dialog, Message};
use crate::components::{
    ButtonKind, View, icon_button, muted, push, section, strong, table_body, table_frame,
    table_header, table_row, txt,
};
use crate::domain::Status;
use crate::theme::Colors;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Render saved checkpoints with restore actions and a separate live-fork section.
    pub(crate) fn checkpoints(&self, c: Colors) -> View<'_> {
        let b = self.sandbox();
        let mut heading = row![
            strong("Checkpoints", 13),
            muted(format!("({})", b.checkpoints.len()), 12, c),
            push()
        ]
        .spacing(10)
        .align_y(alignment::Vertical::Center)
        .height(32);
        if self.guest_available() {
            heading = heading.push(icon_button(
                "Save checkpoint",
                "plus",
                (!self.busy && (self.preview || b.status == Status::Running))
                    .then_some(Message::Show(Dialog::Save)),
                ButtonKind::Primary,
                c,
            ));
        }
        let header = table_header([
            muted("Name", 11, c).width(Fill).into(),
            muted("Saved", 11, c).width(180).into(),
            Space::new().width(32).into(),
        ]);
        let rows = b
            .checkpoints
            .iter()
            .enumerate()
            .map(|(i, checkpoint)| {
                table_row(
                    [
                        txt(&checkpoint.name, 13)
                            .wrapping(text::Wrapping::WordOrGlyph)
                            .width(Fill)
                            .into(),
                        muted(&checkpoint.time, 12, c).width(180).into(),
                        icon_button(
                            "Restore into a new sandbox",
                            "rotate-ccw",
                            (!self.busy).then_some(Message::Show(Dialog::Restore(i))),
                            ButtonKind::Normal,
                            c,
                        ),
                    ],
                    None,
                    c,
                )
            })
            .collect();
        let mut content = column![
            heading,
            table_frame(
                header,
                table_body(rows, "No checkpoints yet. Save one to reuse this setup.", c),
                c
            )
        ];
        if self.guest_available() {
            content = content.push(section(
                "Live fork",
                Some(icon_button(
                    "Fork sandbox",
                    "git-branch",
                    (!self.busy && b.status == Status::Running)
                        .then_some(Message::Show(Dialog::Fork)),
                    ButtonKind::Normal,
                    c,
                )),
                muted("Start a running copy without saving a checkpoint.", 12, c),
                c,
            ));
        }
        content.spacing(20).into()
    }
}
