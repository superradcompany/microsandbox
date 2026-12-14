//! Device capacity and setup status.

use iced::widget::{column, progress_bar, row};
use iced::{Border, Fill, alignment};

use crate::app::{App, Dialog, Message};
use crate::components::{ButtonKind, View, gap, icon_button, line, muted, section, strong, txt};
use crate::domain::Status;
use crate::theme::Colors;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Render live runtime information, or illustrative capacity in preview mode.
    pub(crate) fn device_view(&self, c: Colors) -> View<'_> {
        if !self.preview {
            let mut body = column![strong("This device", 22)];
            if self.runtime.is_none() {
                body = body.push(muted(&self.connection, 12, c));
            }
            return body
                .push(
                    column![
                        section(
                            "Memory allocated",
                            None,
                            txt(format!("{} MiB", self.allocated()), 13),
                            c
                        ),
                        section(
                            "Runtime",
                            None,
                            column![
                                row![
                                    muted("Version", 12, c).width(Fill),
                                    txt(
                                        if self.runtime.is_some() {
                                            env!("CARGO_PKG_VERSION")
                                        } else {
                                            "Not connected"
                                        },
                                        12,
                                    ),
                                ],
                                line(c),
                                row![
                                    muted("Installation", 12, c).width(Fill),
                                    txt("Included with the app", 12),
                                ],
                            ]
                            .spacing(8),
                            c,
                        )
                    ]
                    .spacing(16),
                )
                .spacing(16)
                .into();
        }
        let active = self
            .boxes
            .iter()
            .filter(|b| b.status != Status::Stopped)
            .count();
        let cpus: u32 = self
            .boxes
            .iter()
            .filter(|b| b.status != Status::Stopped)
            .map(|b| b.cpus)
            .sum();
        column![
            row![
                column![
                    strong("This device", 22),
                    muted("Preview · No runtime connected", 11, c)
                ]
                .spacing(6)
                .width(Fill),
                icon_button(
                    "View device details",
                    "arrow-right",
                    Some(Message::Show(Dialog::Setup)),
                    ButtonKind::Normal,
                    c
                )
            ]
            .align_y(alignment::Vertical::Center),
            gap(20.0),
            section(
                "Memory allocation",
                Some(txt(format!("{} / 6 GB", self.allocated() / 1024), 12).into()),
                column![
                    progress_bar(0.0..=6144.0, self.allocated() as f32)
                        .girth(6)
                        .style(move |_| progress_bar::Style {
                            background: c.line.into(),
                            bar: c.green.into(),
                            border: Border {
                                radius: 3.0.into(),
                                ..Default::default()
                            }
                        }),
                    muted("Memory stays reserved while a sandbox is paused.", 11, c)
                ]
                .spacing(12),
                c
            ),
            gap(16.0),
            section(
                "Capacity",
                None,
                row![
                    column![
                        muted("CPU allocation", 11, c),
                        strong(format!("{cpus} virtual CPUs"), 13)
                    ]
                    .spacing(4)
                    .width(Fill),
                    column![
                        muted("Active sandboxes", 11, c),
                        strong(active.to_string(), 13)
                    ]
                    .spacing(4)
                    .width(Fill)
                ]
                .spacing(20),
                c
            )
        ]
        .width(Fill)
        .into()
    }
}
