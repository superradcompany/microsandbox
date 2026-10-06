//! Window shell, sandbox navigation, and page routing.

use iced::widget::{button, column, container, mouse_area, opaque, row, scrollable, stack, text};
use iced::{Color, Fill, Padding, alignment};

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
    /// Files, Terminal, and Logs own their scroll areas; other pages scroll in the shell.
    pub(crate) fn view(&self) -> View<'_> {
        let c = colors(self.dark());
        let main = if self.page.library() {
            self.library_view(c)
        } else {
            self.sandbox_view(c)
        };
        let main: View<'_> = if matches!(self.page, Page::Files | Page::Terminal | Page::Logs) {
            container(container(main).max_width(860).height(Fill))
                .width(Fill)
                .height(Fill)
                .padding([24, 28])
                .into()
        } else {
            scrollable(
                container(container(main).max_width(860))
                    .width(Fill)
                    .padding([24, 28]),
            )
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
        let body = row![self.sidebar(c), main].height(Fill);
        let base: View<'_> = container(body)
            .width(Fill)
            .height(Fill)
            .style(move |_| container::Style {
                background: Some(c.bg.into()),
                text_color: Some(c.ink),
                ..Default::default()
            })
            .into();
        if self.dialog.is_some() {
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
        }
    }

    /// Render the selected sandbox header, lifecycle actions, tabs, and active detail page.
    pub(crate) fn sandbox_view(&self, c: Colors) -> View<'_> {
        let b = self.sandbox();
        let status_color = match b.status {
            Status::Running => c.green,
            Status::Paused => c.warning,
            Status::Stopped => c.muted,
        };
        let mut actions = row![
            row![
                txt("●", 7).color(status_color),
                txt(b.status.title(), 12).color(status_color)
            ]
            .spacing(6)
            .align_y(alignment::Vertical::Center),
            iced::widget::Space::new().width(6)
        ]
        .spacing(8)
        .align_y(alignment::Vertical::Center);
        if b.status == Status::Running {
            actions = actions.push(icon_button(
                "Pause",
                "pause",
                Some(Message::Pause),
                ButtonKind::Normal,
                c,
            ));
        } else {
            actions = actions.push(icon_button(
                if b.status == Status::Paused {
                    "Resume"
                } else {
                    "Start"
                },
                "play",
                Some(Message::Start),
                ButtonKind::Primary,
                c,
            ));
        }
        if b.status != Status::Stopped {
            actions = actions.push(icon_button(
                "Stop",
                "square",
                Some(Message::Stop),
                ButtonKind::Normal,
                c,
            ));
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
                ButtonKind::Quiet,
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
        if !self.notice.is_empty() {
            body = body
                .push(gap(12.0))
                .push(txt(&self.notice, 12).color(c.warning));
        }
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
