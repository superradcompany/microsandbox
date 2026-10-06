//! Text styles shared across pages.

use iced::Font;
use iced::widget::text;

use crate::theme::{Colors, FONT};

/// Render regular Geist text at the supplied logical-pixel size.
pub(crate) fn txt<'a>(value: impl Into<String>, size: u32) -> iced::widget::Text<'a> {
    text(value.into()).size(size).line_height(1.5).font(FONT)
}

/// Render semibold Geist text using the shared line height.
pub(crate) fn strong<'a>(value: impl Into<String>, size: u32) -> iced::widget::Text<'a> {
    txt(value, size).font(Font {
        weight: iced::font::Weight::Semibold,
        ..FONT
    })
}

/// Render secondary text using the palette's muted color.
pub(crate) fn muted<'a>(value: impl Into<String>, size: u32, c: Colors) -> iced::widget::Text<'a> {
    txt(value, size).color(c.muted)
}
