//! Buttons, hover styles, and icon-only tooltips.

use iced::widget::{button, container, row, tooltip};
use iced::{Border, Color, Fill, alignment};

use super::{View, icon, txt};
use crate::app::Message;
use crate::theme::{Colors, rgb};

#[derive(Clone, Copy)]
/// Visual role shared by labeled and icon-only buttons.
pub(crate) enum ButtonKind {
    /// Standard action with emphasis on hover.
    Normal,
    /// Outlined secondary action.
    Secondary,
    /// Accent-filled primary action.
    Primary,
    /// Muted action with a subtle hover surface.
    Quiet,
    /// Tinted action representing the current selection.
    Selected,
    /// Text-like action without a persistent surface.
    Link,
}

/// Resolve colors and borders for a button's role and interaction state.
pub(crate) fn button_style(c: Colors, kind: ButtonKind, status: button::Status) -> button::Style {
    let hover = matches!(status, button::Status::Hovered | button::Status::Pressed);
    let (bg, ink, border) = match kind {
        ButtonKind::Primary => (
            Some(c.accent),
            if c.bg.r < 0.2 {
                rgb(0x21142f)
            } else {
                Color::WHITE
            },
            c.accent,
        ),
        ButtonKind::Selected => (Some(c.tint), c.accent, Color::TRANSPARENT),
        ButtonKind::Quiet => (
            if hover { Some(c.soft) } else { None },
            c.muted,
            Color::TRANSPARENT,
        ),
        ButtonKind::Link => (None, c.ink, Color::TRANSPARENT),
        ButtonKind::Secondary => (if hover { Some(c.soft) } else { None }, c.ink, c.line),
        ButtonKind::Normal => (
            if hover { Some(c.soft) } else { None },
            c.ink,
            if hover { c.line } else { Color::TRANSPARENT },
        ),
    };
    let mut style = button::Style {
        background: bg.map(Into::into),
        text_color: ink,
        border: Border {
            color: border,
            width: 1.0,
            radius: 8.0.into(),
        },
        ..Default::default()
    };
    if status == button::Status::Disabled {
        style.text_color = ink.scale_alpha(0.4);
    }
    style
}

/// Build a labeled button with an optional leading icon.
///
/// An empty `symbol` omits the icon; `None` for `message` disables the action.
pub(crate) fn btn<'a>(
    label: &str,
    symbol: &str,
    message: Option<Message>,
    kind: ButtonKind,
    c: Colors,
) -> View<'a> {
    let color = match kind {
        ButtonKind::Primary => {
            if c.bg.r < 0.2 {
                rgb(0x21142f)
            } else {
                Color::WHITE
            }
        }
        ButtonKind::Selected => c.accent,
        ButtonKind::Quiet => c.muted,
        _ => c.ink,
    };
    let mut content = row![].spacing(7).align_y(alignment::Vertical::Center);
    if !symbol.is_empty() {
        content = content.push(icon(symbol, color, 16));
    }
    content = content.push(txt(label, 12));
    button(content)
        .on_press_maybe(message)
        .padding(if matches!(kind, ButtonKind::Link) {
            iced::Padding::ZERO
        } else {
            iced::Padding::from([6, 10])
        })
        .style(move |_, s| button_style(c, kind, s))
        .into()
}

/// Build a 32-pixel icon button with `label` as its hover tooltip.
///
/// `None` for `message` disables and dims the action without removing its explanation.
pub(crate) fn icon_button<'a>(
    label: &str,
    symbol: &str,
    message: Option<Message>,
    kind: ButtonKind,
    c: Colors,
) -> View<'a> {
    let mut color = match kind {
        ButtonKind::Primary => {
            if c.bg.r < 0.2 {
                rgb(0x21142f)
            } else {
                Color::WHITE
            }
        }
        ButtonKind::Selected => c.accent,
        ButtonKind::Quiet => c.muted,
        ButtonKind::Normal | ButtonKind::Secondary | ButtonKind::Link => c.ink,
    };
    if message.is_none() {
        color = color.scale_alpha(0.35);
    }
    let control = button(
        container(icon(symbol, color, 16))
            .center_x(Fill)
            .center_y(Fill),
    )
    .width(32)
    .height(32)
    .padding(0)
    .on_press_maybe(message)
    .style(move |_, status| button_style(c, kind, status));
    tooltip(
        control,
        container(txt(label, 12))
            .padding([6, 9])
            .style(move |_| container::Style {
                background: Some(c.bg.into()),
                text_color: Some(c.ink),
                border: Border {
                    color: c.line,
                    width: 1.0,
                    radius: 8.0.into(),
                },
                ..Default::default()
            }),
        tooltip::Position::Top,
    )
    .gap(6)
    .delay(std::time::Duration::from_millis(300))
    .snap_within_viewport(true)
    .into()
}

/// Attach a delayed, viewport-contained tooltip to the right of a control.
pub(crate) fn hint<'a>(content: impl Into<View<'a>>, label: &str, c: Colors) -> View<'a> {
    tooltip(
        content,
        container(txt(label, 12))
            .padding([6, 9])
            .style(move |_| container::Style {
                background: Some(c.soft.into()),
                text_color: Some(c.ink),
                border: Border {
                    color: c.line,
                    width: 1.0,
                    radius: 6.0.into(),
                },
                ..Default::default()
            }),
        tooltip::Position::Right,
    )
    .gap(8)
    .delay(std::time::Duration::from_millis(300))
    .snap_within_viewport(true)
    .into()
}
