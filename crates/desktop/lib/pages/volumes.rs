//! Reusable storage catalog and creation entry point.

use iced::widget::{Space, column, row, text};
use iced::{Fill, alignment};

use crate::app::{App, Dialog, Message};
use crate::components::{
    ButtonKind, View, icon, icon_button, muted, push, strong, table_body, table_frame,
    table_header, table_row, txt,
};
use crate::domain::storage_size;
use crate::theme::Colors;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Render the same bounded catalog in live and preview sessions, including an empty state.
    pub(crate) fn volumes_view(&self, c: Colors) -> View<'_> {
        if self.volume_browser.is_some() {
            return self.volume_files(c);
        }
        let heading = row![
            strong("Volumes", 22),
            muted(format!("({})", self.volumes.len()), 12, c),
            push(),
            icon_button(
                "Create volume",
                "plus",
                (!self.busy && (self.preview || self.runtime.is_some()))
                    .then_some(Message::Show(Dialog::NewVolume)),
                ButtonKind::Primary,
                c
            )
        ]
        .spacing(10)
        .align_y(alignment::Vertical::Center);
        let header = table_header([
            muted("Name", 11, c).width(Fill).into(),
            muted("Storage", 11, c).width(100).into(),
            muted("Used", 11, c).width(160).into(),
            Space::new().width(32).into(),
        ]);
        let rows = self
            .volumes
            .iter()
            .map(|volume| {
                table_row(
                    [
                        row![
                            icon("hard-drive", c.muted, 16),
                            txt(&volume.name, 13).wrapping(text::Wrapping::WordOrGlyph)
                        ]
                        .spacing(10)
                        .align_y(alignment::Vertical::Center)
                        .width(Fill)
                        .into(),
                        muted(volume.storage.title(), 12, c).width(100).into(),
                        txt(
                            if let Some(capacity) = volume.capacity_bytes {
                                format!(
                                    "{} / {}",
                                    storage_size(volume.used_bytes),
                                    storage_size(capacity)
                                )
                            } else {
                                storage_size(volume.used_bytes)
                            },
                            12,
                        )
                        .width(160)
                        .into(),
                        iced::widget::container(icon("chevron-right", c.muted, 16))
                            .center_x(32)
                            .into(),
                    ],
                    Some(Message::OpenVolume(volume.name.clone())),
                    c,
                )
            })
            .collect();
        column![
            heading,
            table_frame(
                header,
                table_body(rows, "No volumes yet. Use + to create one.", c),
                c
            )
        ]
        .spacing(20)
        .into()
    }
}
