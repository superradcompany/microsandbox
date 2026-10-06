//! Consistent form field styling.

use iced::Border;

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
        .size(13)
        .style(move |_, state| input_style(c, state))
}
