//! Shared spacing, section outlines, and detail rows.

use iced::widget::{Space, column, container, row, rule};
use iced::{Border, Element, Fill, alignment};

use super::{icon, muted, strong, txt};
use crate::app::Message;
use crate::theme::Colors;

/// Iced element that emits application messages and may borrow data for its lifetime.
pub(crate) type View<'a> = Element<'a, Message>;

/// Reserve fixed vertical space in logical pixels.
pub(crate) fn gap(height: f32) -> Space {
    Space::new().height(height)
}

/// Fill remaining horizontal space to push later row content toward the trailing edge.
pub(crate) fn push() -> Space {
    Space::new().width(Fill)
}

/// Draw the one-pixel divider shared by lists and sections.
pub(crate) fn line<'a>(c: Colors) -> View<'a> {
    rule::horizontal(1)
        .style(move |_| rule::Style {
            color: c.line,
            radius: 0.0.into(),
            fill_mode: rule::FillMode::Full,
            snap: true,
        })
        .into()
}

/// Return rounded container styling, optionally with the subtle surface fill.
fn surface(c: Colors, soft: bool) -> container::Style {
    container::Style {
        background: soft.then_some(c.soft.into()),
        border: Border {
            radius: 8.0.into(),
            ..Default::default()
        },
        ..Default::default()
    }
}

/// Wrap content at full width; `soft` adds a surface fill and 12-pixel padding.
pub(crate) fn card<'a>(content: impl Into<View<'a>>, c: Colors, soft: bool) -> View<'a> {
    container(content)
        .padding(if soft { 12 } else { 0 })
        .width(Fill)
        .style(move |_| surface(c, soft))
        .into()
}

/// Enclose a heading, optional trailing action, and body in one unfilled outline.
pub(crate) fn section<'a>(
    title: &str,
    action: Option<View<'a>>,
    content: impl Into<View<'a>>,
    c: Colors,
) -> View<'a> {
    let mut heading = row![strong(title, 13).width(Fill)]
        .height(32)
        .align_y(alignment::Vertical::Center);
    if let Some(action) = action {
        heading = heading.push(action);
    }
    container(column![heading, content.into()].spacing(8).width(Fill))
        .padding(12)
        .width(Fill)
        .style(move |_| container::Style {
            border: Border {
                color: c.line,
                width: 1.0,
                radius: 8.0.into(),
            },
            ..Default::default()
        })
        .into()
}

/// Pair an icon with a title and optional secondary detail text.
pub(crate) fn info<'a>(
    symbol: &str,
    title: impl Into<String>,
    detail: impl Into<String>,
    c: Colors,
) -> View<'a> {
    let detail = detail.into();
    let mut labels = column![txt(title, 12)].spacing(2);
    if !detail.is_empty() {
        labels = labels.push(muted(detail, 11, c));
    }
    row![icon(symbol, c.muted, 14), labels.width(Fill)]
        .spacing(9)
        .into()
}

/// Align a permission label, value, and trailing action using shared row dimensions.
pub(crate) fn access_detail_row<'a>(
    label: &str,
    value: View<'a>,
    action: View<'a>,
    c: Colors,
) -> View<'a> {
    container(
        row![
            container(strong(label, 12).color(c.ink))
                .width(120)
                .padding([4, 0]),
            container(value).width(Fill).padding([4, 0]),
            action
        ]
        .spacing(20)
        .align_y(alignment::Vertical::Top),
    )
    .padding([16, 0])
    .width(Fill)
    .into()
}
