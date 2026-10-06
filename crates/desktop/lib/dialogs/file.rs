//! File dialog content.

use iced::widget::{row, text_editor};

use crate::app::{App, Message};
use crate::components::{ButtonKind, View, btn, push};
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
                .size(12)
                .height(280)
                .padding(12)
                .into(),
            row![
                btn("Cancel", "", Some(Message::Close), ButtonKind::Secondary, c),
                push(),
                btn(
                    "Save file",
                    "",
                    Some(Message::Apply),
                    ButtonKind::Primary,
                    c
                )
            ]
            .into(),
        )
    }
}
