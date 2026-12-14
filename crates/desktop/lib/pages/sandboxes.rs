//! Sandbox list, search, and status filters.

use iced::widget::{Space, column, container, pick_list, row, text, text_input};
use iced::{Fill, alignment};

use crate::app::{App, Dialog, Message};
use crate::components::{
    ButtonKind, View, gap, icon, icon_button, muted, strong, table_body, table_frame, table_header,
    table_row, txt,
};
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
        let summary = if self.catalog_error.is_some() {
            format!("{} total · status unavailable", self.boxes.len())
        } else if self.list_search.trim().is_empty() && self.status_filter == StatusFilter::All {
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
            icon_button(
                "Refresh sandboxes",
                "rotate-ccw",
                (!self.busy && !self.preview).then_some(Message::Refresh),
                ButtonKind::Quiet,
                c
            ),
            icon_button(
                "New sandbox",
                "plus",
                (!self.busy && (self.preview || self.runtime.is_some()))
                    .then_some(Message::Show(Dialog::Recipe)),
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
                .size(crate::theme::text_size(13))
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
            .text_size(crate::theme::text_size(13))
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
        let table_heading = table_header([
            muted("Sandbox", 11, c).width(Fill).into(),
            muted("Status", 11, c).width(110).into(),
            muted("Resources", 11, c).width(140).into(),
            Space::new().width(32).into(),
        ]);
        let rows = self
            .boxes
            .iter()
            .enumerate()
            .filter(|(_, sandbox)| self.matches_list(sandbox))
            .map(|(i, sandbox)| {
                let status_color = if self.catalog_error.is_some() {
                    c.muted
                } else {
                    match sandbox.status {
                        Status::Running => c.green,
                        Status::Paused => c.warning,
                        Status::Stopped | Status::Starting | Status::Stopping | Status::Crashed => {
                            c.muted
                        }
                    }
                };
                table_row(
                    [
                        column![
                            txt(&sandbox.name, 13).wrapping(text::Wrapping::WordOrGlyph),
                            muted(&sandbox.image, 11, c).wrapping(text::Wrapping::WordOrGlyph)
                        ]
                        .spacing(4)
                        .width(Fill)
                        .into(),
                        row![
                            txt("●", 7).color(status_color),
                            txt(
                                if self.catalog_error.is_some() {
                                    "Unknown"
                                } else {
                                    sandbox.status.title()
                                },
                                12
                            )
                            .color(status_color)
                        ]
                        .spacing(7)
                        .width(110)
                        .align_y(alignment::Vertical::Center)
                        .into(),
                        txt(
                            format!(
                                "{} {} · {} GB",
                                sandbox.cpus,
                                if sandbox.cpus == 1 { "CPU" } else { "CPUs" },
                                sandbox.memory / 1024
                            ),
                            12,
                        )
                        .width(140)
                        .into(),
                        container(icon("chevron-right", c.muted, 16))
                            .center_x(32)
                            .into(),
                    ],
                    Some(Message::Select(i)),
                    c,
                )
            })
            .collect();
        let empty = if self.boxes.is_empty() {
            "No sandboxes yet. Create one to get started."
        } else {
            "No matching sandboxes. Try another name or status."
        };
        column![
            header,
            gap(14.0),
            filters,
            gap(14.0),
            table_frame(table_heading, table_body(rows, empty, c), c)
        ]
        .width(Fill)
        .into()
    }
}
