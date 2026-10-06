//! Terminal page.

use iced::widget::{column, container, mouse_area, row, scrollable, text_input};
use iced::{Border, Color, Fill, alignment};

use crate::app::{App, Dialog, Message};
use crate::components::{ButtonKind, View, gap, icon_button, muted, push, txt};
use crate::domain::Status;
use crate::theme::{Colors, MONO_FONT};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Render a full-height sample console with an inline prompt while the sandbox is running.
    pub(crate) fn terminal(&self, c: Colors) -> View<'_> {
        let b = self.sandbox();
        let lines = b.output.iter().fold(column![].spacing(5), |col, s| {
            col.push(txt(s, 12).font(MONO_FONT))
        });
        let prompt: View<'_> = if b.status == Status::Running {
            row![
                txt("$", 12).font(MONO_FONT).color(c.muted),
                text_input("", &self.command)
                    .id("terminal-input")
                    .on_input(Message::Command)
                    .on_submit(Message::Run)
                    .font(MONO_FONT)
                    .size(12)
                    .line_height(1.5)
                    .padding(0)
                    .width(Fill)
                    .style(move |_, _| text_input::Style {
                        background: Color::TRANSPARENT.into(),
                        border: Border::default(),
                        icon: c.muted,
                        placeholder: c.muted,
                        value: c.ink,
                        selection: c.tint,
                    })
            ]
            .spacing(7)
            .align_y(alignment::Vertical::Center)
            .into()
        } else {
            muted(
                format!(
                    "{} the sandbox to run commands.",
                    if b.status == Status::Paused {
                        "Resume"
                    } else {
                        "Start"
                    }
                ),
                12,
                c,
            )
            .font(MONO_FONT)
            .into()
        };
        let transcript = column![lines, prompt].spacing(if b.output.is_empty() { 0 } else { 5 });
        let terminal = mouse_area(
            container(
                scrollable(transcript)
                    .id("terminal-output")
                    .width(Fill)
                    .height(Fill),
            )
            .padding(16)
            .width(Fill)
            .height(Fill)
            .style(move |_| container::Style {
                background: Some(c.soft.into()),
                border: Border {
                    color: c.line,
                    width: if c.bg.r < 0.2 { 0.0 } else { 1.0 },
                    radius: 8.0.into(),
                },
                ..Default::default()
            }),
        )
        .on_press(Message::FocusTerminal);
        column![
            row![
                muted("/workspace", 12, c).font(MONO_FONT),
                push(),
                icon_button(
                    "View connections",
                    "arrow-right",
                    Some(Message::Show(Dialog::Connect)),
                    ButtonKind::Normal,
                    c
                )
            ]
            .spacing(7)
            .align_y(alignment::Vertical::Center),
            gap(12.0),
            terminal
        ]
        .height(Fill)
        .into()
    }
}
