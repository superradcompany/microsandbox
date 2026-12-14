//! Effective settings, sparse ownership, and storage locations.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::Result;
use microsandbox::LocalBackend;
use serde_json::{Value, json};

use super::{Setting, SettingOrigin, SettingsValues};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Values and source bytes captured together, for detecting external edits before saving.
#[derive(Clone)]
pub(crate) struct SettingsSnapshot {
    /// Effective values shown in the editor and used to prefill creation.
    pub values: SettingsValues,
    /// Exact persisted source; never displayed because other keys may contain credentials.
    pub(super) source: Option<Vec<u8>>,
    /// Winning configuration layer for every editable control.
    pub origins: BTreeMap<Setting, SettingOrigin>,
    /// Captured policy used to detect changes before persistence; never rendered wholesale.
    pub(super) managed: Value,
    /// Effective storage folders available to reveal in the system file manager.
    pub folders: Vec<StorageFolder>,
}

/// A resolved storage location, with ownership separate from its display label.
#[derive(Clone)]
pub(crate) struct StorageFolder {
    /// Purpose of the directory.
    pub label: &'static str,
    /// Effective absolute host path; never interpreted as a shell command.
    pub path: PathBuf,
    /// Whether administrator policy explicitly owns this path.
    pub managed: bool,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SettingsSnapshot {
    /// Whether both persisted layers are identical to a previous capture.
    pub fn same_sources(&self, previous: &Self) -> bool {
        self.source == previous.source && self.managed == previous.managed
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Capture effective settings and their source without exposing credential values.
pub(super) fn snapshot(local: &LocalBackend, source: Option<Vec<u8>>) -> Result<SettingsSnapshot> {
    let user = match &source {
        Some(bytes) => serde_json::from_slice(bytes)?,
        None => json!({}),
    };
    let managed = serde_json::to_value(local.managed_config())?;
    let config = local.config();
    let folders = [
        ("Data directory", "/home", config.home().to_path_buf()),
        ("Image cache", "/paths/cache", config.cache_dir()),
        ("Sandboxes", "/paths/sandboxes", config.sandboxes_dir()),
        ("Volumes", "/paths/volumes", config.volumes_dir()),
        ("Checkpoints", "/paths/snapshots", config.snapshots_dir()),
        ("Logs", "/paths/logs", config.logs_dir()),
    ]
    .into_iter()
    .map(|(label, key, path)| StorageFolder {
        label,
        path,
        managed: managed.pointer(key).is_some(),
    })
    .collect();
    Ok(SettingsSnapshot {
        values: SettingsValues::from_config(config),
        origins: super::settings_fields::origins(&user, &managed),
        source,
        managed,
        folders,
    })
}
