//! Volumes page.

use iced::widget::{column, container, row};
use iced::{Fill, alignment};

use crate::app::{App, Dialog, Message};
use crate::components::{ButtonKind, View, gap, icon_button, muted, strong};
use crate::theme::Colors;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Render the illustrative reusable volume and its details action.
    pub(crate) fn volumes_view(&self, c: Colors) -> View<'_> {
        column![
            strong("Volumes", 22),
            gap(6.0),
            muted("Storage you can reuse across sandboxes.", 12, c),
            gap(12.0),
            container(
                row![
                    column![
                        strong("package-cache", 13),
                        muted("Named volume · 248 MB · not attached", 12, c)
                    ]
                    .spacing(5)
                    .width(Fill),
                    icon_button(
                        "View volume details",
                        "chevron-right",
                        Some(Message::Show(Dialog::Volume)),
                        ButtonKind::Normal,
                        c
                    )
                ]
                .spacing(10)
                .align_y(alignment::Vertical::Center)
            )
            .padding([12, 0])
        ]
        .into()
    }
}
