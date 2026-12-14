//! Access page.

use iced::widget::column;

use crate::app::{App, Dialog, Message};
use crate::components::{
    ButtonKind, View, access_detail_row, icon_button, line, muted, section, txt,
};
use crate::domain::Network;
use crate::theme::Colors;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Render the four permission summaries and their edit or add actions in one group.
    pub(crate) fn access(&self, c: Colors) -> View<'_> {
        let b = self.sandbox();
        let mut internet = column![txt(b.network.to_string(), 12)].spacing(7);
        if b.network == Network::Selected {
            internet = internet.push(muted(b.domains.join(", "), 11, c));
        }
        let folders: View<'_> = if b.shared && !self.preview {
            muted("Configured outside this app", 12, c).into()
        } else if b.shared {
            column![
                txt("~/Projects/demo", 12),
                muted("→ /shared · Read-only", 11, c)
            ]
            .spacing(5)
            .into()
        } else {
            muted("None shared", 12, c).into()
        };
        let credentials: View<'_> = if b.secret && !self.preview {
            muted("Configured outside this app", 12, c).into()
        } else if b.secret {
            column![txt("GITHUB_TOKEN", 12), muted("→ api.github.com", 11, c)]
                .spacing(5)
                .into()
        } else {
            muted("None connected", 12, c).into()
        };
        let ports: View<'_> = if b.ports.is_empty() {
            muted("None published", 12, c).into()
        } else {
            b.ports
                .iter()
                .fold(column![].spacing(5), |col, port| {
                    col.push(txt(
                        if self.preview {
                            format!("127.0.0.1:{port} → sandbox:{port}")
                        } else {
                            port.clone()
                        },
                        12,
                    ))
                })
                .into()
        };
        let edit = |label| {
            icon_button(
                label,
                "pencil",
                Some(Message::Show(Dialog::EditAccess)),
                ButtonKind::Quiet,
                c,
            )
        };
        let rows = column![
            access_detail_row("Internet", internet.into(), edit("Edit internet access"), c),
            line(c),
            access_detail_row("Host folders", folders, edit("Edit shared folders"), c),
            line(c),
            access_detail_row("Credentials", credentials, edit("Edit credentials"), c),
            line(c),
            access_detail_row(
                "Published ports",
                ports,
                icon_button(
                    "Add port",
                    "plus",
                    Some(Message::Show(Dialog::Port)),
                    ButtonKind::Quiet,
                    c
                ),
                c
            )
        ];
        section("Permissions", None, rows, c)
    }
}
