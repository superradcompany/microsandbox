//! File dialog content.

use iced::widget::{row, text_editor};

use crate::app::{App, Message};
use crate::components::{ButtonKind, View, btn, icon_button, push};
use crate::theme::{Colors, MONO_FONT};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Build the active file editor and Save/Cancel footer from the draft editor content.
    pub(crate) fn file_dialog(&self, c: Colors) -> (View<'_>, View<'_>) {
        (
            text_editor(&self.editor)
                .on_action(Message::Edit)
                .font(MONO_FONT)
                .size(crate::theme::text_size(12))
                .height(280)
                .padding(12)
                .into(),
            row![
                btn("Cancel", "", Some(Message::Close), ButtonKind::Secondary, c),
                icon_button(
                    "Download saved file",
                    "download",
                    (self.guest_available() && self.downloading.is_none()).then(|| {
                        let crate::app::Dialog::File(index) = self.dialog.expect("file dialog")
                        else {
                            unreachable!()
                        };
                        Message::Download(
                            crate::domain::DownloadSource::Sandbox(self.sandbox().name.clone()),
                            vec![format!("/workspace/{}", self.sandbox().files[index].0)],
                        )
                    }),
                    ButtonKind::Quiet,
                    c
                ),
                push(),
                btn(
                    "Save file",
                    "",
                    (self.guest_available() && !self.busy).then_some(Message::Apply),
                    ButtonKind::Primary,
                    c
                )
            ]
            .into(),
        )
    }
}
