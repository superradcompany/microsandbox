//! Sparse, atomic edits to the desktop's global configuration.

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use microsandbox::LocalBackend;
use microsandbox::config::GlobalConfigPatch;
use serde_json::{Value, json};

use super::settings_snapshot::snapshot;
use super::{Runtime, Setting, SettingOrigin, SettingsSnapshot, SettingsValues};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Runtime {
    /// Reload settings from disk, capturing a new backend without restarting any sandbox.
    pub fn reload_settings(&self) -> Result<Self> {
        let (local, settings) = load_settings(&self.home)?;
        self.with_settings(local, settings)
    }

    /// Save edited keys atomically and use the validated backend for subsequent operations.
    pub fn save_settings(&self, values: SettingsValues) -> Result<Self> {
        let (local, settings, temporary) = prepare_settings(&self.home, &self.settings, values)?;
        let updated = self.with_settings(local, settings)?;
        let path = self.home.join("config.json");
        ensure!(
            read_source(&path)? == self.settings.source,
            "Config changed outside the app. Reload settings before saving."
        );
        temporary.persist(&path).context("Cannot save config")?;
        Ok(updated)
    }

    /// Retain the selected runtime pair when rebuilding the captured SDK configuration.
    fn with_settings(&self, local: LocalBackend, settings: SettingsSnapshot) -> Result<Self> {
        let previous = self.backend.as_local().context("Local runtime required")?;
        ensure!(
            local.config().paths.msb == previous.config().paths.msb
                && local.config().paths.libkrunfw == previous.config().paths.libkrunfw,
            "Runtime paths changed. Restore the bundled runtime paths and reload settings."
        );
        Ok(Self {
            backend: Arc::new(local),
            home: self.home.clone(),
            settings,
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Read source bytes around SDK construction so displayed defaults match the saved document.
pub(super) fn load_settings(home: &Path) -> Result<(LocalBackend, SettingsSnapshot)> {
    let path = home.join("config.json");
    let source = read_source(&path)?;
    let local = LocalBackend::builder()
        .home(home)
        .config_path(&path)
        .build_lazy()?;
    ensure!(
        source == read_source(&path)?,
        "Config changed while loading. Reload settings."
    );
    let settings = snapshot(&local, source)?;
    Ok((local, settings))
}

/// Replace only edited keys; reject stale drafts and managed overrides before persistence.
fn prepare_settings(
    home: &Path,
    baseline: &SettingsSnapshot,
    values: SettingsValues,
) -> Result<(LocalBackend, SettingsSnapshot, tempfile::NamedTempFile)> {
    values.validate()?;
    let path = home.join("config.json");
    ensure!(
        read_source(&path)? == baseline.source,
        "Config changed outside the app. Reload settings before saving."
    );
    let mut document: Value = match &baseline.source {
        Some(bytes) => serde_json::from_slice(bytes).context("Cannot parse config")?,
        None => json!({}),
    };
    ensure!(
        document.is_object()
            && document
                .get("version")
                .is_none_or(|v| v.as_u64() == Some(1)),
        "Unsupported config version."
    );
    let fresh = load_settings(home)?.1;
    ensure!(
        fresh.managed == baseline.managed,
        "Managed configuration changed. Reload settings before saving."
    );
    let previous = baseline.values.document();
    let edited = values.document();
    for field in Setting::ALL {
        if previous.pointer(field.path()) == edited.pointer(field.path()) {
            continue;
        }
        ensure!(
            fresh.origins[&field] != SettingOrigin::Managed,
            "{} is managed by your administrator.",
            field.label()
        );
        set_value(
            &mut document,
            field.path(),
            edited.pointer(field.path()).unwrap().clone(),
        );
    }
    if values.metrics_ms != baseline.values.metrics_ms
        && document.pointer("/sandbox_defaults/disable_metrics_sample") == Some(&Value::Bool(true))
        && fresh
            .managed
            .pointer("/sandbox_defaults/disable_metrics_sample")
            .is_none()
    {
        document["sandbox_defaults"]["disable_metrics_sample"] = false.into();
    }
    if values.root_disk != baseline.values.root_disk
        && document
            .pointer("/sandbox_defaults/oci/upper_size_mib")
            .is_some()
        && fresh
            .managed
            .pointer("/sandbox_defaults/oci/upper_size_mib")
            .is_none()
    {
        document["sandbox_defaults"]["oci"]["upper_size_mib"] = Value::Null;
    }
    document["version"] = 1.into();
    // Validate the sparse SDK schema while retaining unknown keys in the original JSON.
    let _: GlobalConfigPatch = serde_json::from_value(document.clone())?;
    let bytes = format!("{}\n", serde_json::to_string_pretty(&document)?).into_bytes();
    fs::create_dir_all(home)?;
    let mut temporary = tempfile::NamedTempFile::new_in(home)?;
    temporary.write_all(&bytes)?;
    // The same parent preserves relative-path semantics. LocalBackend captures its config once.
    let local = LocalBackend::builder()
        .home(home)
        .config_path(temporary.path())
        .build_lazy()?;
    ensure!(
        SettingsValues::from_config(local.config()) == values,
        "A managed setting overrides this change. Your config has not been saved."
    );
    let settings = snapshot(&local, Some(bytes))?;
    ensure!(
        settings.managed == baseline.managed,
        "Managed configuration changed. Reload settings before saving."
    );
    temporary.as_file().sync_all()?;
    Ok((local, settings, temporary))
}

/// Insert an allowlisted leaf while preserving unrelated nested keys.
fn set_value(document: &mut Value, path: &str, value: Value) {
    let mut target = document;
    let parts: Vec<_> = path.trim_start_matches('/').split('/').collect();
    for part in &parts[..parts.len() - 1] {
        target = target
            .as_object_mut()
            .unwrap()
            .entry(*part)
            .or_insert(json!({}));
    }
    target[parts[parts.len() - 1]] = value;
}

/// Distinguish a missing config from read errors without logging its contents.
fn read_source(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).context("Cannot read desktop config"),
    }
}

#[cfg(test)]
#[path = "settings_tests.rs"]
mod tests;
