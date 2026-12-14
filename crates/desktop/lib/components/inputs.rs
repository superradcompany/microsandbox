//! Consistent form field styling.

use iced::widget::{container, row};
use iced::{Border, Fill, alignment};

use super::{View, hint, icon, muted};

use crate::app::Message;
use crate::theme::{Colors, rgb};

/// Style a form input with a visible resting border and accent-colored focus.
pub(crate) fn input_style(
    c: Colors,
    state: iced::widget::text_input::Status,
) -> iced::widget::text_input::Style {
    iced::widget::text_input::Style {
        background: if c.bg.r < 0.2 {
            rgb(0x08080b)
        } else {
            rgb(0xf3f1f7)
        }
        .into(),
        border: Border {
            color: match state {
                iced::widget::text_input::Status::Focused { .. } => c.accent,
                iced::widget::text_input::Status::Hovered => c.muted,
                _ => {
                    if c.bg.r < 0.2 {
                        rgb(0x45434d)
                    } else {
                        rgb(0xaaa4b4)
                    }
                }
            },
            width: 1.0,
            radius: 6.0.into(),
        },
        icon: c.muted,
        placeholder: c.muted,
        value: c.ink,
        selection: c.tint,
    }
}

/// Build a consistently styled text field; callers attach input and submit messages.
pub(crate) fn field<'a>(
    c: Colors,
    placeholder: &str,
    value: &str,
) -> iced::widget::TextInput<'a, Message> {
    iced::widget::text_input(placeholder, value)
        .padding(8)
        .size(crate::theme::text_size(13))
        .style(move |_, state| input_style(c, state))
}

/// Present a restricted value as text, with no input border, caret, or focus target.
///
/// A neutral lock identifies administrator ownership. Unavailable settings use a help
/// icon instead, so a policy-read failure is never presented as an administrator choice.
pub(crate) fn locked_value<'a>(value: &str, managed: bool, c: Colors) -> View<'a> {
    hint(
        container(
            row![
                icon(if managed { "lock" } else { "circle-help" }, c.muted, 14),
                muted(value, 13, c),
            ]
            .spacing(8)
            .align_y(alignment::Vertical::Center),
        )
        .width(Fill)
        .padding(8),
        if managed {
            "Set by administrator. This value cannot be changed here."
        } else {
            "Unavailable until administrator settings can be verified."
        },
        c,
    )
}
