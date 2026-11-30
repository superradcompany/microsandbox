//! Captured host policy for local supervision, independent of per-sandbox mode selection.

use super::JailerConfig;
use microsandbox_protocol::supervisor::{PolicyDigest, SupervisorHostPolicy};
use microsandbox_types::ConfigPatch;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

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
    /// Host-owned prerequisites and finite bounds for explicit `linux-jail-v1` launches.
    /// Omission never requests an unconfined fallback for a sandbox requiring that profile.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jailer: Option<JailerConfig>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl super::GlobalConfig {
    /// Summarize the host-owned settings used by the supervisor. Never serialize the
    /// whole configuration: it may contain registry credentials or cloud profiles.
    pub(crate) fn supervisor_host_policy(
        &self,
        managed: &super::GlobalConfigPatch,
    ) -> MicrosandboxResult<SupervisorHostPolicy> {
        let mut policy = SupervisorHostPolicy::new();
        let mut setting = |name: &'static str, bytes: &[u8]| {
            let mut hash = Sha256::new();
            hash.update(b"MSBS host policy v1\0");
            hash.update(name.as_bytes());
            hash.update([0]);
            hash.update(bytes);
            policy.insert(name.to_owned(), PolicyDigest(hash.finalize().into()));
        };
        for (name, path) in [
            ("paths.sandboxes", self.sandboxes_dir()),
            ("paths.snapshots", self.snapshots_dir()),
            ("paths.volumes", self.volumes_dir()),
            ("paths.cache", self.cache_dir()),
            ("paths.logs", self.logs_dir()),
            ("paths.secrets", self.secrets_dir()),
        ] {
            // Do not follow symlinks, open directories, or collapse ".." across a symlink.
            let path = std::path::absolute(path)?;
            #[cfg(unix)]
            setting(
                name,
                std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str()),
            );
            #[cfg(windows)]
            setting(
                name,
                &std::os::windows::ffi::OsStrExt::encode_wide(path.as_os_str())
                    .flat_map(u16::to_le_bytes)
                    .collect::<Vec<_>>(),
            );
        }
        macro_rules! capture {
            ($name:literal, $value:expr) => {{
                let mut value = serde_json::to_value(&$value).map_err(|_| {
                    MicrosandboxError::InvalidConfig(concat!("invalid ", $name).into())
                })?;
                value.sort_all_objects();
                setting($name, value.to_string().as_bytes());
            }};
        }
        capture!("deployment_profile", self.deployment_profile);
        // A managed value and an ordinary default can resolve identically now but behave
        // differently when a restore or per-operation override is supplied. Compare the
        // operator layer separately. These structs hold references, never resolved passwords.
        capture!("managed.sandbox_defaults", managed.sandbox_defaults);
        capture!("managed.deployment_profile", managed.deployment_profile);
        capture!("managed.registries", managed.registries);
        capture!("registries", self.registries);
        capture!("dns.nameservers", self.dns.nameservers);
        capture!("runtime", self.runtime);
        capture!("snapshots", self.snapshots);
        capture!("supervisor.jailer", self.supervisor.jailer);
        capture!("paths.msb", self.paths.msb);
        capture!("paths.libkrunfw", self.paths.libkrunfw);
        capture!("paths.agentd", self.paths.agentd);
        #[cfg(feature = "local")]
        capture!("metrics.capacity", self.metrics_registry_capacity());
        Ok(policy)
    }
}

impl SupervisorConfig {
    /// Refuse supervised use before connecting, initializing state, or spawning a process.
    pub fn require_enabled(&self) -> MicrosandboxResult<()> {
        if self.enabled {
            Ok(())
        } else {
            Err(MicrosandboxError::SupervisorDisabled)
        }
    }

    /// Omitted mode follows global policy; an explicit request cannot override a disable.
    pub(crate) fn resolve_mode(
        &self,
        requested: Option<SandboxMode>,
    ) -> MicrosandboxResult<SandboxMode> {
        let mode = requested.unwrap_or_else(|| {
            if self.enabled {
                SandboxMode::default()
            } else {
                SandboxMode::Direct
            }
        });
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
        Self {
            enabled: true,
            jailer: None,
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_home_compares_resolved_paths_and_host_policy_not_context_labels() {
        let dir = tempfile::tempdir().unwrap();
        let base = crate::config::GlobalConfig {
            home: Some(dir.path().into()),
            ..Default::default()
        };
        let managed = super::super::GlobalConfigPatch::default();
        let expected = base.supervisor_host_policy(&managed).unwrap();
        let mut other = base.clone();
        other.paths.sandboxes = Some(base.sandboxes_dir());
        other.active_profile = Some("another-context-label".into());
        assert_eq!(other.supervisor_host_policy(&managed).unwrap(), expected);
        other.paths.sandboxes = Some(dir.path().join("elsewhere"));
        other.deployment_profile = Some(microsandbox_types::DeploymentProfile::MultiTenant);
        other.dns.nameservers = Some(vec!["192.0.2.53".parse().unwrap()]);
        let actual = other.supervisor_host_policy(&managed).unwrap();
        let changed: Vec<_> = expected
            .iter()
            .filter(|(key, value)| actual.get(*key) != Some(*value))
            .map(|(key, _)| key.as_str())
            .collect();
        assert_eq!(
            changed,
            ["deployment_profile", "dns.nameservers", "paths.sandboxes"]
        );
        assert!(!dir.path().join("elsewhere").exists());
    }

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
            let config = SupervisorConfig {
                enabled,
                ..Default::default()
            };
            assert_eq!(
                config.resolve_mode(None).unwrap(),
                if enabled {
                    SandboxMode::default()
                } else {
                    SandboxMode::Direct
                }
            );
            assert_eq!(
                config.resolve_mode(Some(SandboxMode::Direct)).unwrap(),
                SandboxMode::Direct
            );
            for request in [
                crate::sandbox::SandboxModeBuilder.supervised().into(),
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
