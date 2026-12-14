//! Settings drafts and asynchronous persistence, separate from sandbox dialogs.

use std::collections::BTreeMap;

use iced::Task;

use super::{App, Message};
use crate::runtime::{Logging, Setting, SettingOrigin, SettingsValues};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Editable form values retained across navigation and catalog refreshes.
pub(crate) struct SettingsDraft {
    /// CPU count input, including temporarily incomplete edits.
    pub cpus: String,
    /// Memory input in MiB.
    pub memory: String,
    /// Metrics interval input in milliseconds; zero means off.
    pub metrics_ms: String,
    /// Selected runtime log level.
    pub logging: Logging,
    /// Last loaded or successfully saved values.
    pub(super) baseline: SettingsValues,
    /// Additional fields, kept as text until validation succeeds.
    pub(super) extra: BTreeMap<Setting, String>,
    /// Settings-specific error or save acknowledgement.
    pub feedback: String,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SettingsDraft {
    /// Start a clean form from effective SDK settings.
    pub fn new(values: SettingsValues) -> Self {
        Self {
            cpus: values.cpus.to_string(),
            memory: values.memory.to_string(),
            metrics_ms: values.metrics_ms.to_string(),
            logging: values.logging,
            extra: super::settings_fields::extra_fields(&values),
            baseline: values,
            feedback: String::new(),
        }
    }

    /// Whether any field differs from the last loaded values.
    pub fn dirty(&self) -> bool {
        !self.values().is_ok_and(|values| values == self.baseline)
    }

    /// Defaults used by creation, excluding unsaved edits.
    pub fn saved_values(&self) -> &SettingsValues {
        &self.baseline
    }

    /// Refresh clean and managed fields while retaining unrelated unsaved edits.
    pub(crate) fn reconcile(&mut self, snapshot: &crate::runtime::SettingsSnapshot) {
        let previous = Self::new(self.baseline.clone());
        let next = Self::new(snapshot.values.clone());
        for key in Setting::ALL {
            let locked = snapshot.origins[&key] == SettingOrigin::Managed;
            match key {
                Setting::Cpus if locked || self.cpus == previous.cpus => {
                    self.cpus = next.cpus.clone()
                }
                Setting::Memory if locked || self.memory == previous.memory => {
                    self.memory = next.memory.clone()
                }
                Setting::Metrics if locked || self.metrics_ms == previous.metrics_ms => {
                    self.metrics_ms = next.metrics_ms.clone()
                }
                Setting::Logging if locked || self.logging == previous.logging => {
                    self.logging = next.logging
                }
                Setting::Cpus | Setting::Memory | Setting::Metrics | Setting::Logging => {}
                _ if locked || self.extra(key) == previous.extra(key) => {
                    self.extra.insert(key, next.extra(key).into());
                }
                _ => {}
            }
        }
        self.baseline = snapshot.values.clone();
        self.feedback = "Configuration updated. Review any unsaved changes.".into();
    }

    /// Parse user input before attempting to persist it.
    fn values(&self) -> Result<SettingsValues, String> {
        let mut values = SettingsValues {
            cpus: self
                .cpus
                .trim()
                .parse()
                .map_err(|_| "CPU count must be between 1 and 255.")?,
            memory: self
                .memory
                .trim()
                .parse()
                .map_err(|_| "Enter memory as a whole number of MiB.")?,
            metrics_ms: self
                .metrics_ms
                .trim()
                .parse()
                .map_err(|_| "Enter a metrics interval in milliseconds, or 0 to disable it.")?,
            logging: self.logging,
            ..self.baseline.clone()
        };
        self.apply_extra(&mut values)?;
        values.validate().map_err(|e| e.to_string())?;
        Ok(values)
    }
}

impl App {
    /// Return the actual winning layer, as reported by the captured SDK policy.
    pub(crate) fn setting_origin(&self, field: Setting) -> SettingOrigin {
        if self.preview && self.preview_managed && crate::preview::managed_field(field) {
            return SettingOrigin::Managed;
        }
        self.runtime
            .as_ref()
            .and_then(|r| r.settings.origins.get(&field))
            .copied()
            .unwrap_or(SettingOrigin::Default)
    }

    /// Prevent both widget interaction and injected UI messages from editing managed fields.
    pub(crate) fn setting_locked(&self, field: Setting) -> bool {
        self.settings_policy_error.is_some() || self.setting_origin(field) == SettingOrigin::Managed
    }

    /// Update an additional field only when it belongs to the user layer.
    pub(crate) fn edit_setting(&mut self, field: Setting, value: String) {
        if self.setting_locked(field) {
            return;
        }
        match field {
            Setting::Cpus => self.settings.cpus = value,
            Setting::Memory => self.settings.memory = value,
            Setting::Metrics => self.settings.metrics_ms = value,
            Setting::Logging => return,
            _ => {
                self.settings.extra.insert(field, value);
            }
        }
        self.settings.feedback.clear();
    }

    /// Check policy independently of catalog polling without overwriting newer operations.
    pub(crate) fn observe_settings(&mut self) -> Task<Message> {
        if self.busy || self.settings_observing {
            return Task::none();
        }
        let Some(runtime) = self.runtime.clone() else {
            return Task::none();
        };
        self.settings_observing = true;
        let generation = self.catalog_generation;
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || {
                    let updated = runtime.reload_settings()?;
                    Ok::<_, anyhow::Error>(
                        (!updated.settings.same_sources(&runtime.settings)).then_some(updated),
                    )
                })
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| format!("{e:#}"))
            },
            move |result| Message::SettingsObserved(generation, result),
        )
    }

    /// Save edited defaults or explicitly reload external changes and discard the draft.
    pub(crate) fn change_settings(&mut self, save: bool) -> Task<Message> {
        if self.busy {
            return Task::none();
        }
        if save && let Some(error) = &self.settings_policy_error {
            self.settings.feedback = error.clone();
            return Task::none();
        }
        let values = if save {
            match self.settings.values() {
                Ok(values) => Some(values),
                Err(error) => {
                    self.settings.feedback = error;
                    return Task::none();
                }
            }
        } else {
            None
        };
        if self.preview {
            let values = values.unwrap_or_else(|| {
                if self.preview_managed {
                    crate::preview::managed_settings()
                } else {
                    Default::default()
                }
            });
            self.settings = SettingsDraft::new(values);
            self.settings.feedback = "Preview only · not saved to disk".into();
            return Task::none();
        }
        let Some(runtime) = self.runtime.clone() else {
            return Task::none();
        };
        self.busy = true;
        self.catalog_generation += 1;
        self.settings.feedback.clear();
        self.notice.clear();
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || match values {
                    Some(values) => runtime.save_settings(values),
                    None => runtime.reload_settings(),
                })
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| format!("{e:#}"))
            },
            move |result| Message::SettingsLoaded(save, result),
        )
    }
}
