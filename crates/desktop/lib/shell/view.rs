//! Window shell, sandbox navigation, and page routing.

use iced::widget::{button, column, container, mouse_area, opaque, row, scrollable, stack, text};
use iced::{Border, Color, Fill, Padding, alignment};

use crate::app::{App, Message, Page};
use crate::components::{ButtonKind, View, btn, gap, icon_button, line, strong, txt};
use crate::domain::Status;
use crate::theme::{Colors, colors};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Compose the sidebar, routed page, and optional modal overlay.
    ///
    /// Pages fill the available width. Files, Terminal, and Logs own their scroll areas;
    /// other pages scroll in the shell without stretching their content vertically.
    pub(crate) fn view(&self) -> View<'_> {
        let c = colors(self.dark());
        let main = if self.page.library() || self.boxes.is_empty() {
            if self.boxes.is_empty() && !self.page.library() {
                self.sandboxes_view(c)
            } else {
                self.library_view(c)
            }
        } else {
            self.sandbox_view(c)
        };
        let main: View<'_> = if matches!(self.page, Page::Files | Page::Terminal | Page::Logs)
            || (self.page == Page::Volumes && self.volume_browser.is_some())
        {
            container(main)
                .width(Fill)
                .height(Fill)
                .padding([24, 28])
                .into()
        } else {
            scrollable(container(main).width(Fill).padding([24, 28]))
                .id("main")
                .width(Fill)
                .height(Fill)
                .direction(scrollable::Direction::Vertical(
                    scrollable::Scrollbar::new()
                        .width(6)
                        .scroller_width(6)
                        .margin(3),
                ))
                .style(move |theme, status| {
                    let mut style = scrollable::default(theme, status);
                    style.vertical_rail.background = None;
                    style.vertical_rail.scroller.border.radius = 3.0.into();
                    style
                })
                .into()
        };
        let status = if self.dialog.is_some() {
            ""
        } else if let Some(error) = &self.catalog_error {
            error.as_str()
        } else if self.busy && self.notice.is_empty() {
            "Working…"
        } else if !self.notice.is_empty() {
            &self.notice
        } else {
            ""
        };
        let feedback: View<'_> = if let Some((done, total)) = self.downloading {
            container(
                column![
                    txt(format!("Downloading files · {done}/{total}"), 11).color(c.muted),
                    iced::widget::progress_bar(0.0..=total as f32, done as f32).girth(3)
                ]
                .spacing(4),
            )
            .max_width(300)
            .width(Fill)
            .into()
        } else if self.busy && self.dialog.is_none() {
            container(self.operation_progress(c))
                .max_width(420)
                .width(Fill)
                .into()
        } else {
            txt(status, 11).color(c.muted).width(Fill).into()
        };
        let body = row![
            self.sidebar(c),
            column![
                main,
                container(
                    row![
                        feedback,
                        iced::widget::Space::new().width(Fill),
                        txt(&self.connection, 11).color(c.muted)
                    ]
                    .spacing(16)
                    .align_y(alignment::Vertical::Center)
                )
                .padding([8, 16])
            ]
            .height(Fill)
        ]
        .height(Fill);
        let base: View<'_> = container(body)
            .width(Fill)
            .height(Fill)
            .style(move |_| container::Style {
                background: Some(c.bg.into()),
                text_color: Some(c.ink),
                ..Default::default()
            })
            .into();
        let content = if self.dialog.is_some() {
            let shade = container(opaque(
                mouse_area(container("").width(Fill).height(Fill)).on_press(Message::Close),
            ))
            .width(Fill)
            .height(Fill)
            .style(|_| container::Style {
                background: Some(Color::from_rgba(0.07, 0.05, 0.10, 0.38).into()),
                ..Default::default()
            });
            let dialog = container(opaque(self.dialog_view(c)))
                .padding(32)
                .center_x(Fill)
                .center_y(Fill);
            stack![base, shade, dialog].into()
        } else {
            base
        };
        crate::components::shortcut_guard(content)
    }

    /// Render the selected sandbox header, lifecycle actions, tabs, and active detail page.
    pub(crate) fn sandbox_view(&self, c: Colors) -> View<'_> {
        let b = self.sandbox();
        let status_color = if self.catalog_error.is_some() {
            c.muted
        } else {
            match b.status {
                Status::Running => c.green,
                Status::Paused => c.warning,
                Status::Stopped | Status::Starting | Status::Stopping | Status::Crashed => c.muted,
            }
        };
        let mut actions = row![
            row![
                txt("●", 7).color(status_color),
                txt(
                    if self.catalog_error.is_some() {
                        "Unknown"
                    } else {
                        b.status.title()
                    },
                    12
                )
                .color(status_color)
            ]
            .spacing(6)
            .align_y(alignment::Vertical::Center)
        ]
        .spacing(12)
        .align_y(alignment::Vertical::Center);
        let mut controls = row![].spacing(2).align_y(alignment::Vertical::Center);
        if self.catalog_error.is_none() && b.status == Status::Running {
            controls = controls.push(icon_button(
                "Pause sandbox",
                "pause",
                (!self.busy).then_some(Message::Pause),
                ButtonKind::Normal,
                c,
            ));
        } else if self.catalog_error.is_none()
            && matches!(b.status, Status::Paused | Status::Stopped | Status::Crashed)
        {
            controls = controls.push(icon_button(
                if b.status == Status::Paused {
                    "Resume"
                } else {
                    "Start"
                },
                "play",
                (!self.busy).then_some(Message::Start),
                ButtonKind::Primary,
                c,
            ));
        }
        if self.catalog_error.is_none() && matches!(b.status, Status::Running | Status::Paused) {
            controls = controls.push(icon_button(
                "Stop sandbox",
                "square",
                (!self.busy).then_some(Message::Stop),
                ButtonKind::Normal,
                c,
            ));
        }
        if self.catalog_error.is_none()
            && matches!(
                b.status,
                Status::Running | Status::Paused | Status::Stopped | Status::Crashed
            )
        {
            actions =
                actions.push(
                    container(controls)
                        .padding(2)
                        .style(move |_| container::Style {
                            border: Border {
                                color: c.line,
                                width: 1.0,
                                radius: 10.0.into(),
                            },
                            ..Default::default()
                        }),
                );
        }
        let title = row![
            strong(&b.name, 22)
                .wrapping(text::Wrapping::Glyph)
                .width(Fill),
            actions
        ]
        .spacing(14)
        .align_y(alignment::Vertical::Center);
        let mut tabs = row![].spacing(18);
        for page in Page::TABS {
            let selected = self.page == page;
            let ink = if selected { c.ink } else { c.muted };
            let label = if selected {
                strong(page.title(), 12)
            } else {
                txt(page.title(), 12)
            };
            let tab = stack![
                container(label.color(ink)).padding(Padding {
                    bottom: 12.0,
                    ..Padding::ZERO
                }),
                container(container("").width(Fill).height(2).style(move |_| {
                    container::Style {
                        background: Some(
                            if selected {
                                c.accent
                            } else {
                                Color::TRANSPARENT
                            }
                            .into(),
                        ),
                        ..Default::default()
                    }
                }))
                .width(Fill)
                .height(Fill)
                .align_y(alignment::Vertical::Bottom)
            ];
            tabs = tabs.push(
                button(tab)
                    .padding(0)
                    .style(move |_, _| button::Style {
                        background: None,
                        text_color: ink,
                        ..Default::default()
                    })
                    .on_press(Message::Page(page)),
            );
        }
        let content = match self.page {
            Page::Overview => self.overview(c),
            Page::Terminal => self.terminal(c),
            Page::Files => self.files(c),
            Page::Checkpoints => self.checkpoints(c),
            Page::Access => self.access(c),
            Page::Logs => self.logs(c),
            _ => unreachable!(),
        };
        let mut body = column![
            btn(
                "Sandboxes",
                "arrow-left",
                Some(Message::Page(Page::Sandboxes)),
                ButtonKind::Link,
                c
            ),
            gap(12.0),
            title,
            gap(12.0),
            tabs,
            line(c),
            gap(12.0),
            content
        ]
        .width(Fill);
        if matches!(self.page, Page::Files | Page::Terminal | Page::Logs) {
            body = body.height(Fill);
        }
        body.into()
    }

    /// Dispatch a global page to its view.
    ///
    /// Call only when [`Page::library`] is true; sandbox-detail routes are not accepted.
    pub(crate) fn library_view(&self, c: Colors) -> View<'_> {
        match self.page {
            Page::Sandboxes => self.sandboxes_view(c),
            Page::Device => self.device_view(c),
            Page::Images => self.images_view(c),
            Page::Volumes => self.volumes_view(c),
            Page::Settings => self.settings_view(c),
            _ => unreachable!(),
        }
    }
}
