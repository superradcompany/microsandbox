//! Workspace file catalog with a fixed toolbar and table header.

use iced::widget::{Space, button, column, row, scrollable, text};
use iced::{Fill, alignment};

use crate::app::{App, Dialog, Message};
use crate::components::{
    ButtonKind, View, icon, icon_button, muted, push, strong, table_body, table_frame,
    table_header, table_row, txt,
};
use crate::domain::DownloadSource;
use crate::theme::{Colors, MONO_FONT};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Render fixed column headings above independently scrollable workspace rows.
    pub(crate) fn files(&self, c: Colors) -> View<'_> {
        let b = self.sandbox();
        if !self.guest_available() {
            return self.guest_unavailable(c, "browse files");
        }
        let header = table_header([
            muted("Name", 11, c).width(Fill).into(),
            muted("Kind", 11, c).width(140).into(),
            Space::new().width(32).into(),
        ]);
        let rows = b
            .files
            .iter()
            .enumerate()
            .map(|(i, (name, _))| {
                let folder = name.ends_with('/');
                let kind = if folder {
                    "Folder"
                } else if name.ends_with(".py") {
                    "Python"
                } else if name.ends_with(".md") {
                    "Markdown"
                } else {
                    "Text"
                };
                let action: View<'_> = if folder {
                    Space::new().width(32).into()
                } else {
                    icon_button(
                        "Download file",
                        "download",
                        self.downloading.is_none().then(|| {
                            Message::Download(
                                DownloadSource::Sandbox(b.name.clone()),
                                vec![format!("/workspace/{name}")],
                            )
                        }),
                        ButtonKind::Quiet,
                        c,
                    )
                };
                table_row(
                    [
                        button(
                            row![
                                icon(if folder { "folder" } else { "file-text" }, c.muted, 16),
                                txt(name, 13).wrapping(text::Wrapping::WordOrGlyph)
                            ]
                            .spacing(10)
                            .align_y(alignment::Vertical::Center)
                            .width(Fill),
                        )
                        .padding(0)
                        .width(Fill)
                        .on_press_maybe(
                            (!folder && !self.busy).then_some(Message::Show(Dialog::File(i))),
                        )
                        .style(move |_, state| {
                            crate::components::button_style(c, ButtonKind::Link, state)
                        })
                        .into(),
                        muted(kind, 12, c).width(140).into(),
                        action,
                    ],
                    None,
                    c,
                )
            })
            .collect();
        let body = scrollable(table_body(rows, "No files in /workspace.", c))
            .id("files")
            .width(Fill)
            .height(Fill)
            .direction(scrollable::Direction::Vertical(
                scrollable::Scrollbar::new()
                    .width(6)
                    .scroller_width(6)
                    .margin(3),
            ))
            .style(move |theme, status| {
                let mut style = scrollable::default(theme, status);
                style.vertical_rail.background = None;
                style.vertical_rail.scroller.border.radius = 3.0.into();
                style
            });
        column![
            row![
                strong("/workspace", 13).font(MONO_FONT),
                push(),
                icon_button(
                    "Download all files in this folder",
                    "download",
                    (self.downloading.is_none()
                        && b.files.iter().any(|(name, _)| !name.ends_with('/')))
                    .then(|| Message::Download(
                        DownloadSource::Sandbox(b.name.clone()),
                        b.files
                            .iter()
                            .filter(|(name, _)| !name.ends_with('/'))
                            .map(|(name, _)| format!("/workspace/{name}"))
                            .collect()
                    )),
                    ButtonKind::Quiet,
                    c
                ),
                icon_button(
                    "New file",
                    "plus",
                    (!self.busy).then_some(Message::Show(Dialog::NewFile)),
                    ButtonKind::Primary,
                    c
                )
            ]
            .spacing(10)
            .align_y(alignment::Vertical::Center),
            table_frame(header, body.into(), c)
        ]
        .spacing(20)
        .height(Fill)
        .into()
    }
}
