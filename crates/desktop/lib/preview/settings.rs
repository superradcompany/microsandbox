//! In-memory examples for reviewing administrator-controlled settings.

use crate::runtime::{Logging, Setting, SettingsValues};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Sample effective defaults; this fixture never reads or writes administrator policy.
pub(crate) fn managed_settings() -> SettingsValues {
    SettingsValues {
        cpus: 2,
        memory: 2048,
        logging: Logging::Warn,
        ..Default::default()
    }
}

/// Include locked numeric inputs and a locked dropdown alongside editable controls.
pub(crate) fn managed_field(field: Setting) -> bool {
    matches!(field, Setting::Cpus | Setting::Memory | Setting::Logging)
}
