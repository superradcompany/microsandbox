//! Cached image catalog.

use iced::widget::{Space, column, row, text};
use iced::{Fill, alignment};

use crate::app::{App, Dialog, Message};
use crate::components::{
    ButtonKind, View, icon_button, muted, push, strong, table_body, table_frame, table_header,
    table_row, txt,
};
use crate::theme::Colors;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// List cached images with explicit pull and deletion actions.
    pub(crate) fn images_view(&self, c: Colors) -> View<'_> {
        let heading = row![
            strong("Images", 22),
            muted(format!("({})", self.images.len()), 12, c),
            push(),
            icon_button(
                "Pull image",
                "download",
                (!self.busy && (self.preview || self.runtime.is_some()))
                    .then_some(Message::Show(Dialog::Image)),
                ButtonKind::Primary,
                c
            )
        ]
        .spacing(10)
        .align_y(alignment::Vertical::Center);
        let header = table_header([
            muted("Image", 11, c).width(Fill).into(),
            muted("Details", 11, c).width(Fill).into(),
            muted("Size", 11, c).width(100).into(),
            Space::new().width(32).into(),
        ]);
        let rows = self
            .images
            .iter()
            .map(|(name, description, size)| {
                table_row(
                    [
                        txt(name, 13)
                            .wrapping(text::Wrapping::WordOrGlyph)
                            .width(Fill)
                            .into(),
                        muted(description, 12, c)
                            .wrapping(text::Wrapping::WordOrGlyph)
                            .width(Fill)
                            .into(),
                        txt(size, 12).width(100).into(),
                        icon_button(
                            &format!("Delete {name}"),
                            "trash-2",
                            (!self.busy).then(|| Message::DeleteImage(name.clone())),
                            ButtonKind::Normal,
                            c,
                        ),
                    ],
                    None,
                    c,
                )
            })
            .collect();
        column![
            heading,
            table_frame(
                header,
                table_body(rows, "No cached images. Pull an image to get started.", c),
                c
            )
        ]
        .spacing(20)
        .into()
    }
}
