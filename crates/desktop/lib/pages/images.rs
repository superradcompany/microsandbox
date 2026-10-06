//! Images page.

use iced::widget::{column, container, row};
use iced::{Fill, alignment};

use crate::app::{App, Dialog, Message};
use crate::components::{ButtonKind, View, gap, icon_button, line, muted, strong};
use crate::theme::Colors;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// List session image entries with actions to add an image or create a sandbox from one.
    pub(crate) fn images_view(&self, c: Colors) -> View<'_> {
        let mut list = column![
            row![
                column![
                    strong("Images", 22),
                    muted("Images stored on this device.", 12, c)
                ]
                .spacing(6)
                .width(Fill),
                icon_button(
                    "Add image",
                    "plus",
                    Some(Message::Show(Dialog::Image)),
                    ButtonKind::Primary,
                    c
                )
            ]
            .align_y(alignment::Vertical::Top),
            gap(12.0)
        ];
        for (i, (name, description, size)) in self.images.iter().enumerate() {
            if i > 0 {
                list = list.push(line(c));
            }
            list = list.push(
                container(
                    row![
                        column![
                            strong(name, 13),
                            muted(format!("{description} · {size}"), 11, c)
                        ]
                        .spacing(4)
                        .width(Fill),
                        icon_button(
                            &format!("Create sandbox from {name}"),
                            "plus",
                            Some(Message::UseImage(i)),
                            ButtonKind::Normal,
                            c
                        )
                    ]
                    .spacing(14)
                    .align_y(alignment::Vertical::Center),
                )
                .padding([12, 0]),
            );
        }
        list.into()
    }
}
