//! Overview page.

use iced::widget::{column, container, row, text};
use iced::{Fill, alignment};

use crate::app::{App, Message, Page};
use crate::components::{ButtonKind, View, btn, icon_button, line, muted, section, strong, txt};
use crate::theme::Colors;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Render sample resource usage, access settings, and the three most recent events.
    pub(crate) fn overview(&self, c: Colors) -> View<'_> {
        let b = self.sandbox();
        let stat = |label: &str, value: &str| -> View<'_> {
            column![
                muted(label, 11, c),
                strong(value, 13).wrapping(text::Wrapping::Glyph)
            ]
            .spacing(4)
            .width(Fill)
            .into()
        };
        let resources = row![
            stat("Image", &b.image),
            stat("CPU limit", &b.cpus.to_string()),
            stat("Memory limit", &format!("{} MiB", b.memory)),
        ]
        .spacing(20);
        let access_row = |label: &str, value: String| -> View<'_> {
            row![muted(label, 11, c).width(120), txt(value, 12).width(Fill)]
                .spacing(20)
                .align_y(alignment::Vertical::Center)
                .into()
        };
        let access = column![
            access_row("Internet", b.network.to_string()),
            access_row(
                "Host folders",
                if b.shared { "Configured" } else { "None" }.into()
            ),
            access_row(
                "Credentials",
                if b.secret { "Configured" } else { "None" }.into()
            )
        ]
        .spacing(12);
        let mut events = column![];
        for (i, event) in b.events.iter().take(3).enumerate() {
            events = events.push(
                container(
                    row![txt(event, 12).width(Fill), muted("", 11, c)]
                        .spacing(12)
                        .align_y(alignment::Vertical::Center),
                )
                .padding([6, 0]),
            );
            if i + 1 < b.events.len().min(3) {
                events = events.push(line(c));
            }
        }
        if b.events.is_empty() {
            events = events.push(muted("No activity in this session.", 12, c));
        }
        column![
            section("Resources", None, resources, c),
            section(
                "Access",
                Some(icon_button(
                    "View access",
                    "arrow-right",
                    Some(Message::Page(Page::Access)),
                    ButtonKind::Quiet,
                    c
                )),
                access,
                c
            ),
            section(
                "Recent activity",
                Some(btn(
                    "View logs →",
                    "",
                    Some(Message::Page(Page::Logs)),
                    ButtonKind::Link,
                    c
                )),
                events,
                c
            )
        ]
        .spacing(16)
        .into()
    }
}
