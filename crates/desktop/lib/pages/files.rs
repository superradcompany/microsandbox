//! Files page.

use iced::widget::{column, container, row, scrollable};
use iced::{Fill, alignment};

use crate::app::{App, Dialog, Message};
use crate::components::{ButtonKind, View, btn, gap, icon_button, line, muted, push, strong, txt};
use crate::theme::{Colors, MONO_FONT};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Render a fixed workspace toolbar and column header above the scrollable file rows.
    pub(crate) fn files(&self, c: Colors) -> View<'_> {
        let b = self.sandbox();
        let heading = container(row![
            muted("Name", 11, c).width(Fill),
            muted("Kind", 11, c).width(160)
        ])
        .padding([8, 0]);
        let mut table = column![];
        for (i, (name, _)) in b.files.iter().enumerate() {
            if i > 0 {
                table = table.push(line(c));
            }
            let kind = if name.ends_with(".py") {
                "Python"
            } else if name.ends_with(".md") {
                "Markdown"
            } else {
                "Text"
            };
            table = table.push(
                container(
                    row![
                        container(btn(
                            name,
                            "file-text",
                            Some(Message::Show(Dialog::File(i))),
                            ButtonKind::Link,
                            c
                        ))
                        .width(Fill),
                        txt(kind, 12).width(160)
                    ]
                    .align_y(alignment::Vertical::Center),
                )
                .padding([8, 0]),
            );
        }
        column![
            row![
                strong("/workspace", 13).font(MONO_FONT),
                push(),
                icon_button(
                    "New file",
                    "plus",
                    Some(Message::Show(Dialog::NewFile)),
                    ButtonKind::Normal,
                    c
                )
            ]
            .spacing(9)
            .align_y(alignment::Vertical::Center),
            gap(12.0),
            heading,
            line(c),
            scrollable(table)
                .id("files")
                .width(Fill)
                .height(Fill)
                .direction(scrollable::Direction::Vertical(
                    scrollable::Scrollbar::new()
                        .width(6)
                        .scroller_width(6)
                        .margin(3)
                ))
                .style(move |theme, status| {
                    let mut style = scrollable::default(theme, status);
                    style.vertical_rail.background = None;
                    style.vertical_rail.scroller.border.radius = 3.0.into();
                    style
                })
        ]
        .height(Fill)
        .into()
    }
}
