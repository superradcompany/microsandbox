//! Shared catalog tables with aligned cells, bounded rows, and explicit empty states.

use iced::widget::{Space, button, column, container, row};
use iced::{Border, Fill, alignment};

use super::{ButtonKind, View, button_style, line, muted};
use crate::app::Message;
use crate::theme::Colors;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Lay out column headings with the same horizontal inset and cell gap as data rows.
pub(crate) fn table_header<'a>(cells: impl IntoIterator<Item = View<'a>>) -> View<'a> {
    container(row(cells).spacing(16).align_y(alignment::Vertical::Center))
        .padding([10, 14])
        .width(Fill)
        .into()
}

/// Render aligned cells, optionally making the whole row a navigation target.
///
/// Rows with their own action buttons should pass `None` to avoid nested buttons.
pub(crate) fn table_row<'a>(
    cells: impl IntoIterator<Item = View<'a>>,
    open: Option<Message>,
    c: Colors,
) -> View<'a> {
    let content = row![
        row(cells)
            .spacing(16)
            .align_y(alignment::Vertical::Center)
            .width(Fill),
        Space::new().width(1).height(32)
    ]
    .align_y(alignment::Vertical::Center);
    if let Some(message) = open {
        button(content)
            .width(Fill)
            .padding([10, 14])
            .on_press(message)
            .style(move |_, state| {
                let mut style = button_style(c, ButtonKind::Quiet, state);
                style.text_color = c.ink;
                style
            })
            .into()
    } else {
        container(content).width(Fill).padding([10, 14]).into()
    }
}

/// Separate data rows consistently or show one inline empty-state message.
pub(crate) fn table_body<'a>(rows: Vec<View<'a>>, empty: &str, c: Colors) -> View<'a> {
    let mut body = column![].width(Fill);
    if rows.is_empty() {
        return container(muted(empty, 12, c))
            .width(Fill)
            .padding([24, 14])
            .into();
    }
    for (index, entry) in rows.into_iter().enumerate() {
        if index > 0 {
            body = body.push(line(c));
        }
        body = body.push(entry);
    }
    body.into()
}

/// Enclose column headings and data in a single outline; the body may scroll independently.
pub(crate) fn table_frame<'a>(header: View<'a>, body: View<'a>, c: Colors) -> View<'a> {
    container(column![header, line(c), body])
        .width(Fill)
        .style(move |_| container::Style {
            text_color: Some(c.ink),
            border: Border {
                color: c.line,
                width: 1.0,
                radius: 8.0.into(),
            },
            ..Default::default()
        })
        .into()
}
