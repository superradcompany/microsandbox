//! Create dialog content.

use iced::Fill;
use iced::widget::{button, column, pick_list, row};

use crate::app::{App, Dialog, Message};
use crate::components::{
    ButtonKind, View, btn, button_style, card, field, gap, icon, locked_value, muted, push, strong,
    txt,
};
use crate::domain::Network;
use crate::runtime::Setting;
use crate::theme::Colors;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl App {
    /// Build the starting-image chooser and its Continue footer.
    pub(crate) fn recipe_dialog(&self, c: Colors) -> (View<'_>, View<'_>) {
        let recipes = [
            ("Python", "terminal", "Scripts and agents"),
            ("Node.js", "code-2", "Web apps"),
            ("Ubuntu", "square-terminal", "Linux workspace"),
            ("Custom image", "package", "From a registry"),
        ];
        let mut tiles = Vec::new();
        for (i, (title, icon_name, description)) in recipes.iter().enumerate() {
            let selected = i == self.recipe;
            tiles.push(
                button(
                    column![
                        icon(icon_name, if selected { c.accent } else { c.muted }, 22),
                        strong(*title, 13),
                        muted(*description, 11, c)
                    ]
                    .spacing(9),
                )
                .padding(12)
                .height(100)
                .width(Fill)
                .on_press(Message::Recipe(i))
                .style(move |_, s| {
                    let mut v = button_style(
                        c,
                        if selected {
                            ButtonKind::Selected
                        } else {
                            ButtonKind::Secondary
                        },
                        s,
                    );
                    v.border.color = iced::Color::TRANSPARENT;
                    v.border.radius = 8.0.into();
                    v
                }),
            );
        }
        let mut it = tiles.into_iter();
        let grid = column![
            row![it.next().unwrap(), it.next().unwrap()].spacing(10),
            row![it.next().unwrap(), it.next().unwrap()].spacing(10)
        ]
        .spacing(10);
        (
            column![muted("Choose a starting image.", 13, c), gap(12.0), grid].into(),
            row![
                push(),
                btn(
                    "Continue",
                    "",
                    Some(Message::Show(Dialog::Configure)),
                    ButtonKind::Primary,
                    c
                )
            ]
            .into(),
        )
    }

    /// Build the sandbox configuration form and its Back/Create footer.
    pub(crate) fn configure_dialog(&self, c: Colors) -> (View<'_>, View<'_>) {
        let mut body = column![
            row![
                column![
                    strong("Sandbox name", 12),
                    field(c, "my-sandbox", &self.name)
                        .on_input(Message::Name)
                        .size(crate::theme::text_size(13))
                        .padding(8)
                ]
                .spacing(7),
                column![
                    strong("Image", 12),
                    field(c, "ghcr.io/team/image:tag", &self.image)
                        .on_input(Message::Image)
                        .size(crate::theme::text_size(13))
                        .padding(8)
                ]
                .spacing(7)
            ]
            .spacing(10),
            gap(12.0),
            strong("Internet access", 12),
            gap(7.0),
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
            gap(5.0),
            muted("Private networks are blocked.", 11, c)
        ];
        if self.network == Network::Selected {
            body = body
                .push(gap(12.0))
                .push(strong("Allowed websites", 12))
                .push(gap(7.0))
                .push(
                    field(c, "pypi.org, files.pythonhosted.org", &self.domains)
                        .on_input(Message::Domains)
                        .padding(8)
                        .size(crate::theme::text_size(13)),
                );
        }
        body = body
            .push(gap(12.0))
            .push(card(
                row![
                    icon("shield-check", c.muted, 16),
                    txt("No host folders, credentials, or ports shared.", 12)
                ]
                .spacing(8),
                c,
                true,
            ))
            .push(gap(14.0))
            .push(btn(
                if self.advanced {
                    if self.preview {
                        "Resources & startup  ▾"
                    } else {
                        "Resources  ▾"
                    }
                } else {
                    if self.preview {
                        "Resources & startup  ›"
                    } else {
                        "Resources  ›"
                    }
                },
                "",
                Some(Message::Advanced),
                ButtonKind::Quiet,
                c,
            ));
        if self.advanced {
            body = body.push(gap(10.0)).push(
                row![
                    column![
                        strong("CPUs", 12),
                        resource_picker(
                            self.setting_locked(Setting::Cpus),
                            self.setting_origin(Setting::Cpus)
                                == crate::runtime::SettingOrigin::Managed,
                            &[1, 2, 4, 8],
                            self.cpus,
                            Message::Cpus,
                            c
                        )
                    ]
                    .spacing(7),
                    column![
                        strong("Memory (MiB)", 12),
                        resource_picker(
                            self.setting_locked(Setting::Memory),
                            self.setting_origin(Setting::Memory)
                                == crate::runtime::SettingOrigin::Managed,
                            &[256, 512, 1024, 2048, 4096, 8192],
                            self.memory,
                            Message::Memory,
                            c
                        )
                    ]
                    .spacing(7)
                ]
                .spacing(10),
            );
            if self.preview {
                body = body
                    .push(gap(12.0))
                    .push(strong("Startup command", 12))
                    .push(gap(7.0))
                    .push(
                        field(c, "Optional", &self.startup)
                            .on_input(Message::Startup)
                            .padding(8)
                            .size(crate::theme::text_size(13)),
                    );
            }
        }
        (
            body.into(),
            row![
                btn(
                    "Back",
                    "",
                    Some(Message::Show(Dialog::Recipe)),
                    ButtonKind::Secondary,
                    c
                ),
                push(),
                btn(
                    "Create sandbox",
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

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Keep custom global defaults selectable alongside common resource allocations.
fn resource_options(common: &[u32], selected: u32) -> Vec<u32> {
    let mut values = common.to_vec();
    values.push(selected);
    values.sort_unstable();
    values.dedup();
    values
}

/// Managed resource values are visible without an editable selection control.
fn resource_picker<'a>(
    locked: bool,
    managed: bool,
    common: &[u32],
    selected: u32,
    message: fn(u32) -> Message,
    c: Colors,
) -> View<'a> {
    if locked {
        locked_value(&selected.to_string(), managed, c)
    } else {
        pick_list(resource_options(common, selected), Some(selected), message)
            .width(Fill)
            .padding(9)
            .text_size(crate::theme::text_size(13))
            .into()
    }
}
