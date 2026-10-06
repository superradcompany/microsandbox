//! Settings page.

use iced::widget::{button, column, container, radio, row};
use iced::{Border, Length, Padding, alignment};

use crate::app::Appearance;
use crate::app::ClosePref;
use crate::app::{App, Dialog, Message};
use crate::components::{
    ButtonKind, View, button_style, gap, icon, icon_button, muted, section, strong, txt,
};
use crate::theme::Colors;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Render session appearance, illustrative close behavior, and connection details.
    pub(crate) fn settings_view(&self, c: Colors) -> View<'_> {
        column![
            strong("Settings", 22),
            gap(20.0),
            column![
                self.appearance_view(c),
                section(
                    "When the app closes",
                    None,
                    column![
                        radio(
                            "Keep sandboxes running",
                            ClosePref::Keep,
                            Some(self.close_pref),
                            Message::ClosePref
                        )
                        .size(15)
                        .spacing(8)
                        .text_size(12),
                        container(muted("Continue work in the background.", 11, c)).padding(
                            Padding {
                                left: 23.0,
                                ..Padding::ZERO
                            }
                        ),
                        gap(4.0),
                        radio(
                            "Ask before closing",
                            ClosePref::Ask,
                            Some(self.close_pref),
                            Message::ClosePref
                        )
                        .size(15)
                        .spacing(8)
                        .text_size(12),
                        container(muted("Review running work first.", 11, c)).padding(Padding {
                            left: 23.0,
                            ..Padding::ZERO
                        })
                    ]
                    .spacing(6),
                    c
                ),
                section(
                    "Connections",
                    Some(icon_button(
                        "View connections",
                        "arrow-right",
                        Some(Message::Show(Dialog::Connect)),
                        ButtonKind::Quiet,
                        c
                    )),
                    muted("CLI, editors, and agents.", 12, c),
                    c
                )
            ]
            .spacing(16)
        ]
        .into()
    }

    /// Render the System, Light, and Dark choices using the selected appearance preference.
    pub(crate) fn appearance_view(&self, c: Colors) -> View<'_> {
        let mut options = row![].spacing(3);
        for (mode, label, symbol) in [
            (Appearance::System, "System", "monitor"),
            (Appearance::Light, "Light", "sun"),
            (Appearance::Dark, "Dark", "moon"),
        ] {
            let selected = self.appearance == mode;
            options = options.push(
                button(
                    row![
                        icon(symbol, if selected { c.accent } else { c.muted }, 14),
                        txt(label, 12)
                    ]
                    .spacing(8)
                    .align_y(alignment::Vertical::Center),
                )
                .padding([10, 12])
                .width(Length::FillPortion(1))
                .on_press(Message::Appearance(mode))
                .style(move |_, state| {
                    let mut style = button_style(c, ButtonKind::Normal, state);
                    style.text_color = c.ink;
                    if selected {
                        style.background = Some(c.sel.into());
                    }
                    style.border.width = 0.0;
                    style
                }),
            );
        }
        section(
            "Appearance",
            None,
            container(options)
                .width(340)
                .padding(3)
                .style(move |_| container::Style {
                    border: Border {
                        color: c.line,
                        width: 1.0,
                        radius: 8.0.into(),
                    },
                    ..Default::default()
                }),
            c,
        )
    }
}
