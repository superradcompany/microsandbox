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
    /// Replace live guest controls with a concise lifecycle-aware empty state.
    pub(crate) fn guest_unavailable(&self, c: Colors, purpose: &str) -> View<'_> {
        let status = self.sandbox().status;
        let detail = if self.catalog_error.is_some() {
            "Waiting for the local runtime.".to_owned()
        } else {
            match status {
                Status::Paused => format!("Resume to {purpose}."),
                Status::Stopped | Status::Crashed => format!("Start to {purpose}."),
                Status::Starting => "Starting…".into(),
                Status::Stopping => "Stopping…".into(),
                Status::Running => unreachable!(),
            }
        };
        container(muted(detail, 12, c))
            .center_x(Fill)
            .center_y(Fill)
            .into()
    }

    /// Render a full-height guest console with an inline prompt while the sandbox is running.
    pub(crate) fn terminal(&self, c: Colors) -> View<'_> {
        if !self.guest_available() {
            return self.guest_unavailable(c, "run commands");
        }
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
                    .size(crate::theme::text_size(12))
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
                scrollable(container(transcript).padding(16).width(Fill))
                    .id("terminal-output")
                    .direction(scrollable::Direction::Vertical(
                        scrollable::Scrollbar::new()
                            .width(6)
                            .scroller_width(6)
                            .margin(3),
                    ))
                    .width(Fill)
                    .height(Fill),
            )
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
