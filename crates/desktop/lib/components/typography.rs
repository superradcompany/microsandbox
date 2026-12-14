//! Text styles shared across pages.

use iced::Font;
use iced::widget::text;

use crate::theme::{Colors, FONT, text_size};

/// Render medium-weight interface text using the shared typography scale.
pub(crate) fn txt<'a>(value: impl Into<String>, size: u32) -> iced::widget::Text<'a> {
    text(value.into())
        .size(text_size(size))
        .line_height(1.5)
        .font(FONT)
}

/// Render semibold interface text using the shared line height.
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
