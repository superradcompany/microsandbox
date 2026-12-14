//! Application coordination; leaf modules own state and behavior.

mod actions;
mod downloads;
mod folders;
mod forms;
mod live;
mod message;
mod observe;
mod preferences;
mod preview_links;
mod routes;
mod search;
mod settings;
mod settings_fields;
mod shortcuts;
mod state;
mod update;
mod volumes;

pub(crate) use message::Message;
pub(crate) use preferences::Appearance;
pub(crate) use routes::{Dialog, Page};
pub(crate) use shortcuts::reserved_shortcut;
pub(crate) use state::App;

pub(crate) use settings::SettingsDraft;
