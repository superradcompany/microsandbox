//! Sandbox list, search, and status filters.

use iced::widget::{button, column, container, pick_list, row, text_input};
use iced::{Fill, alignment};

use crate::app::{App, Dialog, Message};
use crate::components::{ButtonKind, View, btn, button_style, gap, icon, line, muted, strong, txt};
use crate::domain::{Status, StatusFilter};
use crate::theme::Colors;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Render the filtered sandbox list with search, status selection, and creation actions.
    pub(crate) fn sandboxes_view(&self, c: Colors) -> View<'_> {
        let running = self
            .boxes
            .iter()
            .filter(|b| b.status == Status::Running)
            .count();
        let visible = self.boxes.iter().filter(|b| self.matches_list(b)).count();
        let summary =
            if self.list_search.trim().is_empty() && self.status_filter == StatusFilter::All {
                format!("{} total · {running} running", self.boxes.len())
            } else {
                format!(
                    "{visible} {} · {} total",
                    if visible == 1 { "result" } else { "results" },
                    self.boxes.len()
                )
            };
        let header = row![
            column![strong("Sandboxes", 22), muted(summary, 11, c)]
                .spacing(6)
                .width(Fill),
            btn(
                "New sandbox",
                "",
                Some(Message::Show(Dialog::Recipe)),
                ButtonKind::Primary,
                c
            )
        ]
        .spacing(12)
        .align_y(alignment::Vertical::Center);
        let filters = row![
            text_input("Search by name or image…", &self.list_search)
                .id("sandbox-list-search")
                .on_input(Message::ListSearch)
                .on_submit(Message::OpenFirst)
                .size(13)
                .padding(8)
                .width(Fill)
                .style(move |theme, status| {
                    let mut style = text_input::default(theme, status);
                    style.background = c.bg.into();
                    style.border.radius = 8.0.into();
                    style.border.color = if matches!(status, text_input::Status::Focused { .. }) {
                        c.accent
                    } else {
                        c.line
                    };
                    style
                }),
            pick_list(
                [
                    StatusFilter::All,
                    StatusFilter::Running,
                    StatusFilter::Paused,
                    StatusFilter::Stopped
                ],
                Some(self.status_filter),
                Message::Filter
            )
            .text_size(13)
            .padding(8)
            .width(145)
            .style(move |theme, status| {
                let mut style = pick_list::default(theme, status);
                style.background = c.bg.into();
                style.border.color = c.line;
                style.border.radius = 8.0.into();
                style
            })
        ]
        .spacing(12);
        let mut list = column![
            container(
                row![
                    muted("Sandbox", 11, c).width(Fill),
                    muted("Status", 11, c).width(110),
                    muted("Resources", 11, c).width(140),
                    gap(1.0).width(18)
                ]
                .spacing(12)
            )
            .padding([8, 0]),
            line(c)
        ];
        let mut count = 0;
        for (i, b) in self
            .boxes
            .iter()
            .enumerate()
            .filter(|(_, b)| self.matches_list(b))
        {
            if count > 0 {
                list = list.push(line(c));
            }
            count += 1;
            let status_color = match b.status {
                Status::Running => c.green,
                Status::Paused => c.warning,
                Status::Stopped => c.muted,
            };
            let entry = row![
                row![
                    column![strong(&b.name, 13), muted(&b.image, 11, c)]
                        .spacing(4)
                        .width(Fill)
                ]
                .spacing(12)
                .width(Fill)
                .align_y(alignment::Vertical::Center),
                row![
                    txt("●", 7).color(status_color),
                    txt(b.status.title(), 12).color(status_color)
                ]
                .spacing(7)
                .width(110)
                .align_y(alignment::Vertical::Center),
                txt(
                    format!(
                        "{} {} · {} GB",
                        b.cpus,
                        if b.cpus == 1 { "CPU" } else { "CPUs" },
                        b.memory / 1024
                    ),
                    12
                )
                .width(140),
                icon("chevron-right", c.muted.scale_alpha(0.4), 18)
            ]
            .spacing(12)
            .align_y(alignment::Vertical::Center);
            list = list.push(
                button(entry)
                    .padding([12, 0])
                    .width(Fill)
                    .on_press(Message::Select(i))
                    .style(move |_, state| {
                        let mut style = button_style(c, ButtonKind::Quiet, state);
                        style.text_color = c.ink;
                        style
                    }),
            );
        }
        if count == 0 {
            list = list.push(
                container(
                    column![
                        strong("No sandboxes found", 13),
                        muted("Try another name or status.", 12, c)
                    ]
                    .spacing(7),
                )
                .padding([28, 12])
                .center_x(Fill),
            );
        }
        column![header, gap(14.0), filters, gap(14.0), list]
            .width(Fill)
            .into()
    }
}
