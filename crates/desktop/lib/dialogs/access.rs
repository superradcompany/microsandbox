//! Access dialog content.

use iced::Fill;
use iced::widget::{checkbox, column, container, pick_list, row};

use crate::app::{App, Message};
use crate::components::{ButtonKind, View, btn, field, muted, push, strong};
use crate::domain::Network;
use crate::theme::Colors;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Build draft network, folder, and credential controls with a Save/Cancel footer.
    pub(crate) fn edit_access_dialog(&self, c: Colors) -> (View<'_>, View<'_>) {
        (
            column![
                strong("Internet access", 12),
                pick_list(
                    [Network::Public, Network::Selected, Network::None],
                    Some(self.network),
                    Message::Network
                )
                .width(Fill)
                .padding(8)
                .text_size(crate::theme::text_size(13))
                .style(move |theme, status| {
                    let mut style = pick_list::default(theme, status);
                    style.background = c.bg.into();
                    style.border.color = c.line;
                    style.border.radius = 8.0.into();
                    style
                }),
                muted(
                    match self.network {
                        Network::Public => "Private networks and metadata endpoints are blocked.",
                        Network::Selected => "Only the listed websites are allowed.",
                        Network::None => "Internet access is blocked.",
                        Network::Custom => "Configured outside this app.",
                    },
                    11,
                    c
                ),
                strong("Allowed websites", 12),
                field(c, "api.github.com, pypi.org", &self.domains)
                    .on_input(Message::Domains)
                    .padding(8)
                    .size(crate::theme::text_size(13)),
                muted("Separate hostnames with commas.", 11, c),
                checkbox(self.shared)
                    .label("Share project folder")
                    .on_toggle(Message::Share)
                    .size(16)
                    .text_size(crate::theme::text_size(13)),
                container(muted("~/Projects/demo → /shared · Read-only", 11, c)).padding(
                    iced::Padding {
                        left: 26.0,
                        ..iced::Padding::ZERO
                    }
                ),
                checkbox(self.secret)
                    .label("Connect GitHub credential")
                    .on_toggle(Message::Secret)
                    .size(16)
                    .text_size(crate::theme::text_size(13)),
                container(muted(
                    "api.github.com only · Values stay outside the VM",
                    11,
                    c
                ))
                .padding(iced::Padding {
                    left: 26.0,
                    ..iced::Padding::ZERO
                })
            ]
            .spacing(10)
            .into(),
            row![
                btn("Cancel", "", Some(Message::Close), ButtonKind::Secondary, c),
                push(),
                btn(
                    "Save changes",
                    "",
                    Some(Message::Apply),
                    ButtonKind::Primary,
                    c
                )
            ]
            .into(),
        )
    }
}
