//! Captured host policy for local supervision, independent of per-sandbox mode selection.

use microsandbox_types::ConfigPatch;
use serde::{Deserialize, Serialize};

use crate::{MicrosandboxError, MicrosandboxResult, sandbox::SandboxMode};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Availability of the local supervisor for this backend's lifetime.
#[derive(Debug, Clone, Serialize, Deserialize, ConfigPatch)]
#[serde(default)]
#[config_patch(serde)]
pub struct SupervisorConfig {
    /// Allow supervised ownership and supervisor startup. Defaults to true.
    pub enabled: bool,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SupervisorConfig {
    /// Refuse supervised use before connecting, initializing state, or spawning a process.
    pub fn require_enabled(&self) -> MicrosandboxResult<()> {
        if self.enabled {
            Ok(())
        } else {
            Err(MicrosandboxError::SupervisorDisabled)
        }
    }

    /// Omitted mode defaults to direct; an explicit supervised request requires supervision enabled.
    pub(crate) fn resolve_mode(
        &self,
        requested: Option<SandboxMode>,
    ) -> MicrosandboxResult<SandboxMode> {
        let mode = requested.unwrap_or_default();
        if matches!(mode, SandboxMode::Supervised(_)) {
            self.require_enabled()?;
        }
        Ok(mode)
    }
}

impl SupervisorConfigPatch {
    pub(crate) fn from_env(managed: &Self) -> MicrosandboxResult<Self> {
        // As with runtime paths, an authoritative managed value shadows environment input,
        // including malformed input. Capture once, never reread during a retry or replay.
        if managed.enabled.is_some() {
            return Ok(Self::default());
        }
        match std::env::var("MSB_SUPERVISOR_ENABLED") {
            Ok(value) => Self::parse_environment(&value),
            Err(std::env::VarError::NotPresent) => Ok(Self::default()),
            Err(_) => Err(MicrosandboxError::InvalidConfig(
                "MSB_SUPERVISOR_ENABLED must be true or false".into(),
            )),
        }
    }

    fn parse_environment(value: &str) -> MicrosandboxResult<Self> {
        match value {
            "true" => Ok(Self::new().enabled(true)),
            "false" => Ok(Self::new().enabled(false)),
            _ => Err(MicrosandboxError::InvalidConfig(
                "MSB_SUPERVISOR_ENABLED must be true or false".into(),
            )),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supervisor_optout_layers_in_isolated_process() {
        const CASE: &str = "MSB_TEST_SUPERVISOR_LAYERS";
        let Ok(case) = std::env::var(CASE) else {
            for (case, environment) in [
                ("default", None),
                ("user_off", None),
                ("env_off", Some("false")),
                ("env_on", Some("true")),
                ("managed_off", Some("true")),
                ("managed_on", Some("false")),
                ("managed_shadows_invalid", Some("invalid")),
                ("invalid", Some("invalid")),
            ] {
                let mut child = std::process::Command::new(std::env::current_exe().unwrap());
                child
                    .arg("supervisor_optout_layers_in_isolated_process")
                    .arg("--nocapture")
                    .env(CASE, case)
                    .env_remove("MSB_SUPERVISOR_ENABLED");
                if let Some(value) = environment {
                    child.env("MSB_SUPERVISOR_ENABLED", value);
                }
                let result = child.output().unwrap();
                assert!(
                    result.status.success(),
                    "{case}: {}\n{}",
                    String::from_utf8_lossy(&result.stdout),
                    String::from_utf8_lossy(&result.stderr)
                );
            }
            return;
        };
        let patch = |enabled| {
            super::super::GlobalConfigPatch::new()
                .supervisor(SupervisorConfigPatch::new().enabled(enabled))
        };
        let user = if matches!(case.as_str(), "user_off" | "env_on") {
            patch(false)
        } else {
            Default::default()
        };
        let managed = match case.as_str() {
            "managed_off" => patch(false),
            "managed_on" | "managed_shadows_invalid" => patch(true),
            _ => Default::default(),
        };
        let result = super::super::layers::BackendConfig::new(user, managed)
            .prepare_for_local_backend(Default::default());
        if case == "invalid" {
            assert!(result.is_err());
            return;
        }
        let config = result.unwrap();
        let enabled = !matches!(case.as_str(), "user_off" | "env_off" | "managed_off");
        assert_eq!(
            config.resolved_config().supervisor.enabled,
            enabled,
            "{case}"
        );
        // Global patches retain false rather than treating it as an omitted/default value.
        let serialized = serde_json::to_value(patch(false)).unwrap();
        assert_eq!(serialized["supervisor"]["enabled"], false);
    }

    #[test]
    fn mode_matrix_preserves_explicit_intent() {
        for enabled in [false, true] {
            let config = SupervisorConfig { enabled };
            assert_eq!(config.resolve_mode(None).unwrap(), SandboxMode::Direct);
            assert_eq!(
                config.resolve_mode(Some(SandboxMode::Direct)).unwrap(),
                SandboxMode::Direct
            );
            for request in [
                SandboxMode::from(crate::sandbox::SandboxModeBuilder.supervised()),
                crate::sandbox::SandboxModeBuilder
                    .supervised()
                    .require_running()
                    .into(),
            ] {
                let result = config.resolve_mode(Some(request));
                if enabled {
                    assert_eq!(result.unwrap(), request);
                } else {
                    assert!(matches!(result, Err(MicrosandboxError::SupervisorDisabled)));
                }
            }
        }
    }

    #[test]
    fn omitted_setting_stays_enabled_and_invalid_environment_is_not_a_fallback() {
        assert!(
            serde_json::from_str::<SupervisorConfig>("{}")
                .unwrap()
                .enabled
        );
        assert!(
            !SupervisorConfigPatch::parse_environment("false")
                .unwrap()
                .into_config()
                .enabled
        );
        assert!(
            SupervisorConfigPatch::parse_environment("true")
                .unwrap()
                .into_config()
                .enabled
        );
        for value in ["", "0", "1", "FALSE", "off", "false "] {
            assert!(SupervisorConfigPatch::parse_environment(value).is_err());
        }
    }
}
