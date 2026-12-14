//! Explicitly simulated data and command behavior.

mod data;
mod settings;
mod terminal;
mod volumes;

pub(crate) use data::{images, sample_files, sandboxes};
pub(crate) use settings::{managed_field, managed_settings};
pub(crate) use terminal::run as run_command;

pub(crate) use volumes::volume_contents;
