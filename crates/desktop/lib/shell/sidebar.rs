//! Global navigation and collapsible utility controls.

use iced::widget::{button, column, container, row};
use iced::{Fill, Padding, alignment};

use crate::app::Appearance;
use crate::app::{App, Dialog, Message, Page};
use crate::components::{
    ButtonKind, View, brand_mark, button_style, gap, hint, icon, icon_button, muted, push, strong,
    txt,
};
use crate::theme::Colors;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Render branding, search, navigation, and utilities in the expanded or collapsed sidebar.
    pub(crate) fn sidebar(&self, c: Colors) -> View<'_> {
        let collapsed = self.sidebar_collapsed;
        let toggle = icon_button(
            if collapsed {
                "Expand sidebar (⌘\\)"
            } else {
                "Collapse sidebar (⌘\\)"
            },
            "menu",
            Some(Message::ToggleSidebar),
            ButtonKind::Quiet,
            c,
        );
        let mut brand = row![brand_mark(c)]
            .spacing(6)
            .align_y(alignment::Vertical::Center);
        if !collapsed {
            brand = brand.push(strong("microsandbox", 15).size(15));
        }
        let brand = button(brand)
            .padding(0)
            .on_press(Message::Page(Page::Sandboxes))
            .style(move |_, state| {
                let mut style = button_style(c, ButtonKind::Quiet, state);
                style.text_color = c.ink;
                style
            });
        let header: View<'_> = if collapsed {
            column![hint(brand, "All sandboxes", c), toggle]
                .spacing(4)
                .align_x(alignment::Horizontal::Center)
                .width(Fill)
                .into()
        } else {
            container(row![brand, push(), toggle].align_y(alignment::Vertical::Center))
                .padding([0, 10])
                .into()
        };
        let mut search_label = row![icon("search", c.muted, 16)]
            .spacing(8)
            .align_y(alignment::Vertical::Center);
        if !collapsed {
            search_label = search_label
                .push(txt("Search", 12).color(c.ink))
                .push(push())
                .push(muted("⌘K", 10, c));
        }
        let search = button(search_label)
            .padding([8, if collapsed { 8 } else { 10 }])
            .width(Fill)
            .on_press(Message::Show(Dialog::Search))
            .style(move |_, state| {
                let mut style = button_style(c, ButtonKind::Secondary, state);
                style.background = Some(if c.bg.r < 0.2 { c.soft } else { c.bg }.into());
                if matches!(state, button::Status::Hovered | button::Status::Pressed) {
                    style.border.color = c.muted;
                }
                style
            });
        let search: View<'_> = if collapsed {
            hint(search, "Search (⌘K)", c)
        } else {
            search.into()
        };
        let mut nav = column![].spacing(4);
        for (page, symbol) in [
            (Page::Sandboxes, "box"),
            (Page::Images, "layers"),
            (Page::Volumes, "hard-drive"),
        ] {
            nav = nav.push(self.nav_item(page, symbol, c));
        }
        let device = icon_button(
            "This device",
            "laptop",
            Some(Message::Page(Page::Device)),
            ButtonKind::Quiet,
            Colors {
                muted: if self.page == Page::Device {
                    c.accent
                } else {
                    c.muted
                },
                ..c
            },
        );
        let appearance = icon_button(
            if self.dark() {
                "Switch to light mode"
            } else {
                "Switch to dark mode"
            },
            if self.dark() { "sun" } else { "moon" },
            Some(Message::Appearance(if self.dark() {
                Appearance::Light
            } else {
                Appearance::Dark
            })),
            ButtonKind::Quiet,
            c,
        );
        let settings = icon_button(
            "Settings",
            "settings",
            Some(Message::Page(Page::Settings)),
            ButtonKind::Quiet,
            Colors {
                muted: if self.page == Page::Settings {
                    c.accent
                } else {
                    c.muted
                },
                ..c
            },
        );
        let help = icon_button(
            "Help",
            "circle-help",
            Some(Message::Show(Dialog::Help)),
            ButtonKind::Quiet,
            c,
        );
        let footer: View<'_> = if collapsed {
            column![device, appearance, settings, help]
                .spacing(4)
                .align_x(alignment::Horizontal::Center)
                .width(Fill)
                .into()
        } else {
            container(
                row![device, appearance, settings, help]
                    .spacing(12)
                    .align_y(alignment::Vertical::Center),
            )
            .center_x(Fill)
            .into()
        };
        let content = container(
            column![
                header,
                gap(12.0),
                container(search).padding([0, 12]),
                gap(12.0),
                nav,
                iced::widget::Space::new().height(Fill),
                footer
            ]
            .spacing(4),
        )
        .padding([14, 0])
        .width(if collapsed { 56 } else { 216 })
        .height(Fill)
        .style(move |_| container::Style {
            background: Some(c.side.into()),
            ..Default::default()
        });
        row![
            content,
            container("")
                .width(1)
                .height(Fill)
                .style(move |_| container::Style {
                    background: Some(c.line.into()),
                    ..Default::default()
                })
        ]
        .into()
    }

    /// Build a navigation row with selection state and a tooltip when its label is hidden.
    fn nav_item(&self, page: Page, symbol: &str, c: Colors) -> View<'_> {
        let selected = self.page == page || (page == Page::Sandboxes && !self.page.library());
        let ink = if selected { c.ink } else { c.muted };
        let collapsed = self.sidebar_collapsed;
        let label: View<'_> = if collapsed {
            container(icon(symbol, ink, 17)).center_x(Fill).into()
        } else {
            row![icon(symbol, ink, 17), txt(page.title(), 13)]
                .spacing(11)
                .align_y(alignment::Vertical::Center)
                .into()
        };
        let marker = container("")
            .width(3)
            .height(20)
            .style(move |_| container::Style {
                background: selected.then_some(c.accent.into()),
                ..Default::default()
            });
        let control = button(
            row![
                marker,
                container(label)
                    .padding(Padding {
                        top: if collapsed { 9.0 } else { 7.0 },
                        right: if collapsed { 3.0 } else { 8.0 },
                        bottom: if collapsed { 9.0 } else { 7.0 },
                        left: if collapsed { 0.0 } else { 19.0 },
                    })
                    .width(Fill)
            ]
            .align_y(alignment::Vertical::Center),
        )
        .padding(0)
        .width(Fill)
        .on_press(Message::Page(page))
        .style(move |_, state| {
            let mut style = button_style(c, ButtonKind::Quiet, state);
            style.text_color = ink;
            style.border.radius = 0.0.into();
            style.background = if selected {
                Some(c.sel.into())
            } else if matches!(state, button::Status::Hovered | button::Status::Pressed) {
                Some(c.sel.scale_alpha(0.5).into())
            } else {
                None
            };
            style
        });
        if collapsed {
            hint(control, page.title(), c)
        } else {
            control.into()
        }
    }
}
