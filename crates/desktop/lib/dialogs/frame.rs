//! Shared modal frame, title, errors, and dialog dispatch.

use iced::widget::{column, container, row, scrollable};
use iced::{Border, Fill, alignment};

use crate::app::{App, Dialog, Message};
use crate::components::{ButtonKind, View, gap, icon_button, line, strong, txt};
use crate::theme::{Colors, rgb};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Route the active dialog and wrap it with its title, error message, and footer.
    ///
    /// Requires an open dialog and valid file or checkpoint indices for indexed routes.
    pub(crate) fn dialog_view(&self, c: Colors) -> View<'_> {
        let dialog = self.dialog.expect("dialog is open");
        let title = match dialog {
            Dialog::Recipe => "New sandbox",
            Dialog::Configure => "Configure sandbox",
            Dialog::Search => "Search",
            Dialog::Switcher => "Switch sandbox",
            Dialog::Resources => "Resources",
            Dialog::Save => "Save checkpoint",
            Dialog::Fork => "Fork sandbox",
            Dialog::Restore(_) => "Restore checkpoint",
            Dialog::EditAccess => "Edit access",
            Dialog::File(i) => &self.sandbox().files[i].0,
            Dialog::NewFile => "New file",
            Dialog::Port => "Publish a port",
            Dialog::Image => "Pull image",
            Dialog::RemoveImage => "Delete image?",
            Dialog::NewVolume => "New volume",
            Dialog::Setup => "Device setup",
            Dialog::Help => "Help",
            Dialog::Connect => "Connect",
        };
        let (content, footer) = match dialog {
            Dialog::Recipe => self.recipe_dialog(c),
            Dialog::Configure => self.configure_dialog(c),
            Dialog::Search | Dialog::Switcher => self.search_dialog(dialog, c),
            Dialog::Resources => self.resources_dialog(c),
            Dialog::Save
            | Dialog::Fork
            | Dialog::Restore(_)
            | Dialog::NewFile
            | Dialog::Port
            | Dialog::NewVolume
            | Dialog::Image => self.prompt_dialog(dialog, c),
            Dialog::EditAccess => self.edit_access_dialog(c),
            Dialog::File(_) => self.file_dialog(c),
            Dialog::RemoveImage => self.remove_image_dialog(c),
            Dialog::Help => self.help_dialog(c),
            Dialog::Setup => self.setup_dialog(c),
            Dialog::Connect => self.connect_dialog(c),
        };
        let mut body = column![
            row![
                strong(title, 15).width(Fill),
                icon_button("Close", "x", Some(Message::Close), ButtonKind::Quiet, c)
            ]
            .spacing(10)
            .align_y(alignment::Vertical::Center),
            gap(12.0),
            content
        ]
        .width(Fill);
        if matches!(
            dialog,
            Dialog::File(_) | Dialog::NewFile | Dialog::Save | Dialog::Fork
        ) && !self.guest_available()
        {
            body = body.push(gap(12.0)).push(
                txt(
                    "Sandbox unavailable. Your draft is kept; resume or start it to save.",
                    12,
                )
                .color(c.muted),
            );
        }
        if self.busy {
            body = body.push(gap(12.0)).push(self.operation_progress(c));
        }
        if !self.error.is_empty() {
            body = body
                .push(gap(12.0))
                .push(txt(&self.error, 12).color(rgb(0xc84558)));
        }
        body = if dialog == Dialog::NewFile {
            body.push(gap(20.0)).push(footer)
        } else {
            body.push(gap(12.0))
                .push(line(c))
                .push(gap(12.0))
                .push(footer)
        };
        container(
            scrollable(container(body).padding(18).width(Fill))
                .width(Fill)
                .direction(scrollable::Direction::Vertical(
                    scrollable::Scrollbar::new()
                        .width(5)
                        .scroller_width(5)
                        .margin(3),
                )),
        )
        .width(if dialog == Dialog::NewFile { 400 } else { 560 })
        .max_height(720)
        .style(move |_| container::Style {
            background: Some(if c.bg.r < 0.2 { c.soft } else { c.bg }.into()),
            text_color: Some(c.ink),
            border: Border {
                color: c.line,
                width: 1.0,
                radius: 12.0.into(),
            },
            shadow: iced::Shadow {
                color: iced::Color::BLACK.scale_alpha(0.18),
                offset: iced::Vector::new(0.0, 12.0),
                blur_radius: 32.0,
            },
            ..Default::default()
        })
        .into()
    }
}
