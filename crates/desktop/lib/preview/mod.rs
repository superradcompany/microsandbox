//! Explicitly simulated data and command behavior.

mod data;
mod terminal;

pub(crate) use data::{images, sample_files, sandboxes};
pub(crate) use terminal::run as run_command;
