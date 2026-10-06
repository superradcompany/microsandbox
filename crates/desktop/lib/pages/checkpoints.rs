//! Checkpoints page.

use iced::widget::{column, container, row};
use iced::{Fill, alignment};

use crate::app::{App, Dialog, Message};
use crate::components::{ButtonKind, View, gap, icon_button, line, muted, section, strong};
use crate::domain::Status;
use crate::theme::Colors;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Render saved file checkpoints and the independent live-fork action.
    pub(crate) fn checkpoints(&self, c: Colors) -> View<'_> {
        let b = self.sandbox();
        let mut list = column![muted("Restore into a new sandbox.", 11, c), gap(8.0)];
        if b.checkpoints.is_empty() {
            list = list.push(
                container(
                    column![
                        strong("No checkpoints yet", 13),
                        muted("Save a checkpoint to reuse this setup.", 12, c)
                    ]
                    .spacing(6),
                )
                .padding([12, 0]),
            );
        }
        for (i, checkpoint) in b.checkpoints.iter().enumerate() {
            if i > 0 {
                list = list.push(line(c));
            }
            list = list.push(
                container(
                    row![
                        column![strong(&checkpoint.name, 13), muted(&checkpoint.time, 11, c)]
                            .spacing(4)
                            .width(Fill),
                        icon_button(
                            "Restore checkpoint",
                            "rotate-ccw",
                            Some(Message::Show(Dialog::Restore(i))),
                            ButtonKind::Normal,
                            c
                        )
                    ]
                    .spacing(12)
                    .align_y(alignment::Vertical::Center),
                )
                .padding([12, 0]),
            );
        }
        column![
            section(
                "Checkpoints",
                Some(icon_button(
                    "Save checkpoint",
                    "plus",
                    Some(Message::Show(Dialog::Save)),
                    ButtonKind::Primary,
                    c
                )),
                list,
                c
            ),
            section(
                "Live fork",
                Some(icon_button(
                    if b.status == Status::Running {
                        "Fork sandbox"
                    } else {
                        "Start the sandbox to fork it"
                    },
                    "git-branch",
                    (b.status == Status::Running).then_some(Message::Show(Dialog::Fork)),
                    ButtonKind::Normal,
                    c
                )),
                muted("Start a running copy without saving a checkpoint.", 12, c),
                c
            )
        ]
        .spacing(16)
        .into()
    }
}
