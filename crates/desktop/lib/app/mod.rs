//! Application coordination; leaf modules own state and behavior.

mod actions;
mod forms;
mod message;
mod preferences;
mod routes;
mod search;
mod shortcuts;
mod state;
mod update;

pub(crate) use message::Message;
pub(crate) use preferences::{Appearance, ClosePref};
pub(crate) use routes::{Dialog, Page};
pub(crate) use state::App;
