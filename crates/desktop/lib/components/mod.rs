//! Reusable presentation components and their public surface.

mod buttons;
mod file_preview;
mod icons;
mod inputs;
mod layout;
mod progress;
mod shortcut_guard;
mod table;
mod typography;

pub(crate) use buttons::{ButtonKind, btn, button_style, hint, icon_button};
pub(crate) use icons::{brand_mark, icon};
pub(crate) use inputs::{field, input_style, locked_value};
pub(crate) use layout::{View, access_detail_row, card, gap, info, line, push, section};
pub(crate) use shortcut_guard::shortcut_guard;
pub(crate) use typography::{muted, strong, txt};

pub(crate) use table::{table_body, table_frame, table_header, table_row};

pub(crate) use file_preview::FilePreview;
