//! Own backend configuration sources and combine typed operation patches.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
};

#[cfg(feature = "local")]
use microsandbox_runtime::launch::LabelRecordingPolicy;
use microsandbox_types::DeploymentProfile;
use microsandbox_types::events::MIN_EVENT_BUDGET_BYTES;
use microsandbox_utils::SECRETS_SUBDIR;
use tokio::sync::Semaphore;

use super::{
    GlobalConfig, GlobalConfigPatch, OciSandboxDefaultsPatch, PatchesConfig, PathsConfigPatch,
    persistence::ManagedConfig, registry::RegistrySettingsPatch,
};
use crate::context::{ContextKind, ContextSelectionSource};
use crate::host_file::HostFilePolicy;
#[cfg(feature = "local")]
use crate::logs::EventRecordingSelector;
use crate::sandbox::restore_resources::RestoreResources;
#[cfg(feature = "ssh")]
use crate::sandbox::ssh::SshTimeoutPatch;
use crate::secret_store::{SecretStoreMode, SecretStoreStatus, backend::SecretStoreLayers};
use crate::{MicrosandboxError, MicrosandboxResult, SandboxConfigPatch};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Own ordinary settings, managed policy, and the cached backend configuration.
#[derive(Clone)]
pub(crate) struct BackendConfig {
    defaults: GlobalConfigPatch,
    managed: GlobalConfigPatch,
    resolved: OnceLock<Arc<GlobalConfig>>,
    defaults_file: Option<PathBuf>,
    managed_file: Option<PathBuf>,
    #[cfg(feature = "local")]
    pub(crate) legacy_metrics_registry: Option<String>,
}

/// Forward to each SDK patch's generated overlay implementation.
pub(crate) trait Overlay {
    fn overlay(self, higher: Self) -> Self;
}

/// Combine base, backend defaults, operation options, and managed policy.
/// Obtain this builder from `BackendConfig` so policy is included automatically.
pub(crate) struct ConfigLayers<P> {
    base: P,
    defaults: P,
    options: P,
    managed: P,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl GlobalConfig {
    /// Validate host runtime settings this platform cannot honor.
    pub(crate) fn validate_runtime(&self) -> MicrosandboxResult<()> {
        if self.events.max_bytes.get() < MIN_EVENT_BUDGET_BYTES {
            return Err(MicrosandboxError::InvalidConfig(format!(
                "events.max_bytes must be at least {MIN_EVENT_BUDGET_BYTES} bytes"
            )));
        }

        if cfg!(not(unix)) && self.runtime.strict_host_files {
            return Err(MicrosandboxError::InvalidConfig(
                "runtime.strict_host_files is supported only on Unix hosts".into(),
            ));
        }

        if cfg!(not(unix)) && self.runtime.patches.stage {
            return Err(MicrosandboxError::InvalidConfig(
                "runtime.patches.stage is supported only on Unix hosts".into(),
            ));
        }

        if cfg!(not(target_os = "linux")) && self.runtime.private_metrics {
            return Err(MicrosandboxError::InvalidConfig(
                "runtime.private_metrics is supported only on Linux hosts".into(),
            ));
        }

        if cfg!(not(target_os = "linux")) && self.runtime.private_writeback_leases {
            return Err(MicrosandboxError::InvalidConfig(
                "runtime.private_writeback_leases is supported only on Linux hosts".into(),
            ));
        }

        if cfg!(not(windows)) && self.runtime.share_elevated_sandboxes {
            return Err(MicrosandboxError::InvalidConfig(
                "runtime.share_elevated_sandboxes is supported only on Windows hosts".into(),
            ));
        }

        if let Some(limit) = self.runtime.patches.max_concurrent_batches
            && limit.get() > Semaphore::MAX_PERMITS
        {
            return Err(MicrosandboxError::InvalidConfig(format!(
                "runtime.patches.max_concurrent_batches must be at most {}",
                Semaphore::MAX_PERMITS
            )));
        }

        Ok(())
    }

    /// Select the operator's deployment profile when one is configured.
    #[cfg(feature = "local")]
    pub(crate) fn effective_deployment_profile(
        &self,
        requested: DeploymentProfile,
    ) -> DeploymentProfile {
        self.deployment_profile.unwrap_or(requested)
    }

    /// Whether SDK host file opens enforce symlink-free traversal.
    ///
    /// Enabled explicitly via `runtime.strict_host_files` or automatically on Unix
    /// when `deployment_profile` is `multi-tenant`.
    pub(crate) fn strict_host_files(&self) -> bool {
        self.runtime.strict_host_files
            || (cfg!(unix) && self.deployment_profile == Some(DeploymentProfile::MultiTenant))
    }

    /// Host file open policy anchored at `self.home()` when strict mode is active.
    pub(crate) fn host_file_policy(&self) -> HostFilePolicy {
        if self.strict_host_files() {
            HostFilePolicy::strict_beneath(self.home())
        } else {
            HostFilePolicy::Standard
        }
    }

    /// Effective patch staging policy, applying the `multi-tenant` floor on Unix.
    pub(crate) fn effective_patches(&self) -> PatchesConfig {
        let mut config = self.runtime.patches.clone();
        if cfg!(unix) && self.deployment_profile == Some(DeploymentProfile::MultiTenant) {
            config.stage = true;
        }
        config
    }

    /// Whether agent connections keep bulk payloads on the byte stream instead of
    /// negotiating shared-memory arenas.
    pub(crate) fn in_band_agent_transport(&self) -> bool {
        self.runtime.in_band_agent_transport
    }
}

impl BackendConfig {
    /// Borrow the settings captured by the sandbox's backend, independent of ambient routing.
    pub(crate) fn for_backend(backend: &dyn crate::context::Context) -> Option<&Self> {
        #[cfg(feature = "local")]
        if let Some(local) = backend.as_local() {
            return Some(local.config_sources());
        }
        #[cfg(feature = "cloud")]
        if let Some(cloud) = backend.as_cloud() {
            return Some(cloud.config_sources());
        }
        let _ = backend;
        None
    }

    /// Capture explicit ordinary and managed sources without reading files.
    pub(crate) fn new(defaults: GlobalConfigPatch, managed: GlobalConfigPatch) -> Self {
        Self {
            defaults,
            managed,
            resolved: OnceLock::new(),
            defaults_file: None,
            managed_file: None,
            #[cfg(feature = "local")]
            legacy_metrics_registry: None,
        }
    }

    /// Read the user config (honoring `MSB_CONFIG_PATH`) and system managed config.
    pub(crate) fn load() -> MicrosandboxResult<Self> {
        Self::load_from(&super::config_path(), None)
    }

    /// Tests can supply a managed path instead of reading the machine's policy.
    pub(crate) fn load_from(path: &Path, managed_path: Option<&Path>) -> MicrosandboxResult<Self> {
        let defaults = GlobalConfigPatch::load_from(path)?;
        let managed = ManagedConfig::load(managed_path)?;
        Self::new(defaults, managed.overrides).with_source_files(path, managed_path)
    }

    /// Retain provenance until local construction; cloud settings need no local path capture.
    pub(crate) fn with_source_files(
        mut self,
        path: &Path,
        managed: Option<&Path>,
    ) -> MicrosandboxResult<Self> {
        self.defaults_file = Some(path.to_path_buf());
        self.managed_file = Some(match managed {
            Some(path) => path.to_path_buf(),
            None => ManagedConfig::path()?,
        });
        Ok(self)
    }

    /// Prepare local settings once, then validate and cache the complete result.
    /// Cloud profile lookup does not prepare local runtime paths or validate local defaults.
    /// Runtime lookup and diagnostics also use this; callers enforce backend permission separately.
    pub(crate) fn prepare_for_local_backend(
        mut self,
        mut builder: GlobalConfigPatch,
    ) -> MicrosandboxResult<Self> {
        let mut builtins = GlobalConfigPatch::from_present_fields(GlobalConfig::default());
        let mut runtime =
            GlobalConfigPatch::new().paths(PathsConfigPatch::from_env_or_sdk(&self.managed.paths)?);
        // Capture the old effective spelling before anchoring individual source layers.
        // Existing runtimes keep writing there; new writers use only the captured home.
        #[cfg(feature = "local")]
        let legacy = Self::compose_defaults(
            builtins.clone(),
            self.defaults.clone(),
            builder.clone(),
            runtime.paths.clone(),
        )
        .overlay(self.managed.clone())
        .into_config();
        #[cfg(feature = "local")]
        {
            self.legacy_metrics_registry = Some(legacy.metrics_registry_shm_name());
        }
        // Resolve only winning values. A shadowed relative input must not require
        // a usable cwd or invalidate an absolute administrator override.
        let mut higher = GlobalConfigPatch::new();
        for (patch, file) in [
            (&mut builtins, None),
            (&mut self.defaults, self.defaults_file.as_deref()),
            (&mut builder, None),
            (&mut runtime, None),
            (&mut self.managed, self.managed_file.as_deref()),
        ]
        .into_iter()
        .rev()
        {
            super::runtime_paths::resolve_patch(patch, file, &higher)?;
            higher = patch.clone().overlay(higher);
        }
        self.defaults = Self::compose_defaults(builtins, self.defaults, builder, runtime.paths);
        let mut resolved = self.global_layers().build().into_config();
        super::runtime_paths::resolve(&mut resolved)?;
        resolved.validate_sandbox_defaults()?;
        resolved.validate_snapshots()?;
        resolved.validate_runtime()?;
        if resolved.database.max_connections == 0 {
            return Err(MicrosandboxError::InvalidConfig(
                "database.max_connections must be at least 1".into(),
            ));
        }

        self.resolved = OnceLock::from(Arc::new(resolved));
        self.validate_backend_policy()?;

        Ok(self)
    }

    /// Apply operation settings to a local backend whose paths have already been captured.
    /// Re-reading environment paths here could inspect a different home from the backend
    /// that owns the operation. Only winning operation paths are anchored against this call.
    #[cfg(feature = "local")]
    pub(crate) fn apply_operation_patch(
        mut self,
        mut options: GlobalConfigPatch,
    ) -> MicrosandboxResult<Self> {
        let captured = self.resolved_config().clone();
        super::runtime_paths::resolve_patch(&mut options, None, &self.managed)?;
        self.defaults =
            GlobalConfigPatch::from_present_fields((*captured).clone()).overlay(options);
        let mut resolved = self.global_layers().build().into_config();
        // Clearing an operation's home restores the backend's captured home, never the
        // current process environment. Optional subordinate paths still derive from it.
        if resolved.home.is_none() {
            resolved.home = Some(captured.home());
        }
        super::runtime_paths::resolve(&mut resolved)?;
        resolved.validate_sandbox_defaults()?;
        resolved.validate_snapshots()?;
        resolved.validate_runtime()?;
        self.resolved = OnceLock::from(Arc::new(resolved));
        self.validate_backend_policy()?;
        Ok(self)
    }

    /// Order the ordinary inputs before operation options and managed policy are applied.
    fn compose_defaults(
        builtins: GlobalConfigPatch,
        user: GlobalConfigPatch,
        builder: GlobalConfigPatch,
        runtime_paths: PathsConfigPatch,
    ) -> GlobalConfigPatch {
        builtins
            .overlay(user)
            .overlay(builder)
            .overlay(GlobalConfigPatch::new().paths(runtime_paths))
    }

    /// Borrow the complete backend settings, reusing the result for this captured set of sources.
    pub(crate) fn resolved_config(&self) -> &Arc<GlobalConfig> {
        self.resolved
            .get_or_init(|| Arc::new(self.global_layers().build().into_config()))
    }

    /// Resolve the effective host secret-store backend and provenance for this configuration.
    ///
    /// Precedence from highest to lowest: `managed.json`, `MSB_SECRET_STORE`, configured
    /// defaults (`config.json` / backend builder), and the built-in `keyring` default.
    pub(crate) fn secret_store_status(&self) -> MicrosandboxResult<SecretStoreStatus> {
        let env_mode = SecretStoreMode::from_env_opt()?;
        let secrets_dir = self.resolved_config().home().join(SECRETS_SUBDIR);

        Ok(SecretStoreStatus::resolve(SecretStoreLayers {
            managed_store: self.managed.secrets.store,
            managed_file: self.managed_file.clone(),
            env_mode,
            defaults_store: self.defaults.secrets.store,
            defaults_file: self.defaults_file.clone(),
            secrets_dir,
        }))
    }

    /// A helper owns a separate home and never inherits user sandbox defaults or credentials.
    /// Keep the captured administrator policy and refuse it if it redirects a private path.
    #[cfg(feature = "local")]
    pub(crate) fn recovery_reader(
        &self,
        home: &Path,
        runtime: &crate::setup::ResolvedRuntime,
    ) -> MicrosandboxResult<Self> {
        let mut config = GlobalConfig {
            home: Some(home.to_owned()),
            ..Default::default()
        };
        config.paths.msb = Some(runtime.msb_path.clone());
        config.paths.libkrunfw = Some(runtime.libkrunfw_path.clone());
        let reader = Self::new(
            GlobalConfigPatch::from_present_fields(config),
            self.managed.clone(),
        );
        let effective = reader.resolved_config();
        reader.require_backend(
            ContextKind::Local,
            Some(ContextSelectionSource::Programmatic),
        )?;
        if effective.home() != home
            || [
                effective.cache_dir(),
                effective.sandboxes_dir(),
                effective.volumes_dir(),
                effective.logs_dir(),
                effective.secrets_dir(),
                effective.snapshots_dir(),
            ]
            .iter()
            .any(|path| {
                !path.starts_with(home)
                    || path
                        .components()
                        .any(|c| c == std::path::Component::ParentDir)
            })
            || effective.paths.msb.as_ref() != Some(&runtime.msb_path)
            || effective.paths.libkrunfw.as_ref() != Some(&runtime.libkrunfw_path)
        {
            return Err(MicrosandboxError::Runtime(
                "managed policy cannot provide a private recovery reader home and matched runtime"
                    .into(),
            ));
        }
        Ok(reader)
    }

    /// Reject malformed effective policy even when no backend is being constructed.
    pub(crate) fn validate_backend_policy(&self) -> MicrosandboxResult<()> {
        if self
            .resolved_config()
            .allowed_backends
            .as_ref()
            .is_some_and(Vec::is_empty)
        {
            return Err(self.backend_policy_error("allowed_backends must not be empty"));
        }

        Ok(())
    }

    /// Check permission independently of backend selection and credential resolution.
    pub(crate) fn require_backend(
        &self,
        kind: ContextKind,
        source: Option<ContextSelectionSource>,
    ) -> MicrosandboxResult<()> {
        self.validate_backend_policy()?;
        if let Some(allowed) = &self.resolved_config().allowed_backends
            && !allowed.contains(&kind)
        {
            let allowed = allowed
                .iter()
                .map(|kind| kind.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            let source = source
                .unwrap_or(ContextSelectionSource::Programmatic)
                .as_str();
            return Err(self.backend_policy_error(&format!(
                "{} backend selected by {source} is disabled; allowed backends: {allowed}",
                kind.as_str(),
            )));
        }
        Ok(())
    }

    fn backend_policy_error(&self, detail: &str) -> MicrosandboxError {
        let (source, path, remedy) = if self.managed.allowed_backends.is_some() {
            (
                "managed config",
                &self.managed_file,
                "contact your administrator",
            )
        } else {
            (
                "user config",
                &self.defaults_file,
                "edit allowed_backends in your user config",
            )
        };
        let path = path
            .as_ref()
            .map(|path| format!(" `{}`", path.display()))
            .unwrap_or_default();
        MicrosandboxError::InvalidConfig(format!("{detail} ({source}{path}); {remedy}"))
    }

    /// Supply the stored settings with administrator overrides already included.
    pub(crate) fn global_layers(&self) -> ConfigLayers<GlobalConfigPatch> {
        ConfigLayers::new(self.defaults.clone(), self.managed.clone())
    }

    /// Supply sandbox defaults and policy; the caller adds image metadata and request options.
    pub(crate) fn sandbox_layers(&self) -> ConfigLayers<SandboxConfigPatch> {
        ConfigLayers::new(
            SandboxConfigPatch::from_defaults(&self.defaults),
            SandboxConfigPatch::from_managed(&self.managed),
        )
    }

    /// Read the launch selection with managed policy applied to a saved sandbox.
    #[cfg(feature = "local")]
    pub(crate) fn event_selectors<'a>(
        &'a self,
        config: &'a crate::SandboxConfig,
    ) -> Option<&'a [EventRecordingSelector]> {
        self.managed_event_selectors()
            .or(config.spec.events.record.as_deref())
    }

    #[cfg(feature = "local")]
    pub(crate) fn managed_event_selectors(&self) -> Option<&[EventRecordingSelector]> {
        self.managed.sandbox_defaults.events.record.as_deref()
    }

    /// Local recording defaults do not apply to remote launches.
    #[cfg(feature = "cloud")]
    pub(crate) fn for_cloud(mut self: Arc<Self>) -> Arc<Self> {
        if self.defaults.sandbox_defaults.events.record.is_some()
            || self.managed.sandbox_defaults.events.record.is_some()
        {
            let config = Arc::make_mut(&mut self);
            config.defaults.sandbox_defaults.events = Default::default();
            config.managed.sandbox_defaults.events = Default::default();
            config.resolved = OnceLock::new();
        }

        self
    }

    /// Only the managed source can configure label recording policy.
    #[cfg(feature = "local")]
    pub(crate) fn label_recording_policy(&self) -> Option<LabelRecordingPolicy> {
        let events = &self.managed.events;
        let exclude_label_prefixes = events.exclude_label_prefixes.clone().flatten();
        let retain_platform_label_keys = events
            .retain_platform_label_keys
            .clone()
            .unwrap_or_default();

        if exclude_label_prefixes.is_none() && retain_platform_label_keys.is_empty() {
            return None;
        }

        Some(LabelRecordingPolicy {
            exclude_label_prefixes,
            retain_platform_label_keys,
        })
    }

    /// Portable settings and caller overrides cannot weaken the administrator's profile.
    pub(crate) fn minimum_snapshot_security(&self) -> microsandbox_types::SecurityProfile {
        SandboxConfigPatch::from_managed(&self.managed)
            .spec
            .security_profile
            .unwrap_or_default()
    }

    /// Managed overrides must be enforceable on the captured guest; the managed
    /// patch is private to this type, so the check lives behind this accessor.
    pub(crate) fn validate_managed_against_snapshot(
        &self,
        restore: &RestoreResources,
    ) -> MicrosandboxResult<()> {
        restore.validate_settings(&SandboxConfigPatch::from_managed(&self.managed))
    }

    /// Supply registry settings and auth policy for the requested host.
    pub(crate) fn registry_layers(&self, hostname: &str) -> ConfigLayers<RegistrySettingsPatch> {
        ConfigLayers::new(
            RegistrySettingsPatch::from_defaults(&self.defaults, hostname),
            RegistrySettingsPatch::from_managed(&self.managed, hostname),
        )
    }

    /// Include the built-in SSH timeout, saved settings, and managed overrides.
    #[cfg(feature = "ssh")]
    pub(crate) fn ssh_layers(&self) -> ConfigLayers<SshTimeoutPatch> {
        ConfigLayers::new(
            SshTimeoutPatch::from_global(&self.defaults),
            SshTimeoutPatch::from_global(&self.managed),
        )
        .base(SshTimeoutPatch::builtin())
    }

    /// Supply managed disk policy; user fallback remains at the existing rootfs stages.
    pub(crate) fn root_disk_layers(&self) -> ConfigLayers<OciSandboxDefaultsPatch> {
        ConfigLayers::new(
            OciSandboxDefaultsPatch::new(),
            OciSandboxDefaultsPatch::from_managed(&self.managed),
        )
    }
}

impl<P: Overlay + Default> ConfigLayers<P> {
    /// Only configuration factories select the ordinary and managed sources.
    fn new(defaults: P, managed: P) -> Self {
        Self {
            base: P::default(),
            defaults,
            options: P::default(),
            managed,
        }
    }

    /// Custom backends without captured device settings supply their own configuration behavior.
    pub(crate) fn unmanaged() -> Self {
        Self::new(P::default(), P::default())
    }

    /// Set the lowest-priority input, such as image metadata or a built-in timeout.
    pub(crate) fn base(mut self, base: P) -> Self {
        self.base = base;
        self
    }

    /// Set request options above backend defaults and below managed policy.
    pub(crate) fn options(mut self, options: P) -> Self {
        self.options = options;
        self
    }

    /// Return the combined patch without filling defaults or validating values.
    pub(crate) fn build(self) -> P {
        self.base
            .overlay(self.defaults)
            .overlay(self.options)
            .overlay(self.managed)
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Overlay for GlobalConfigPatch {
    fn overlay(self, higher: Self) -> Self {
        self.overlay(higher)
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::env;

    use microsandbox_types::{RootDisk, SandboxResourcesPatch, SandboxSpecPatch};

    use super::*;
    use crate::config::{SandboxDefaultsPatch, SandboxEventsPatch};
    use crate::logs::{EventCategory, EventRecordingSelector};
    use crate::secret_store::{SecretStoreMode, SecretStoreSource, backend::SECRET_STORE_ENV_VAR};

    #[test]
    fn backend_policy_replaces_inherits_and_clears_without_rerouting() {
        use serde_json::json;

        for (user, managed, local, cloud) in [
            (json!({}), json!({}), true, true),
            (json!({"allowed_backends": null}), json!({}), true, true),
            (
                json!({"allowed_backends": ["local"]}),
                json!({}),
                true,
                false,
            ),
            (
                json!({"allowed_backends": ["cloud"]}),
                json!({}),
                false,
                true,
            ),
            (
                json!({"allowed_backends": ["local", "cloud"]}),
                json!({}),
                true,
                true,
            ),
            (
                json!({"allowed_backends": ["local"]}),
                json!({"allowed_backends": ["cloud"]}),
                false,
                true,
            ),
            (
                json!({"allowed_backends": []}),
                json!({"allowed_backends": null}),
                true,
                true,
            ),
            (json!({"allowed_backends": []}), json!({}), false, false),
            (json!({}), json!({"allowed_backends": []}), false, false),
        ] {
            let config = BackendConfig::new(
                serde_json::from_value(user.clone()).unwrap(),
                serde_json::from_value(managed.clone()).unwrap(),
            );
            for (kind, allowed) in [(ContextKind::Local, local), (ContextKind::Remote, cloud)] {
                assert_eq!(
                    config.require_backend(kind, None).is_ok(),
                    allowed,
                    "user={user}, managed={managed}, kind={kind:?}"
                );
            }
        }
        assert!(
            serde_json::from_value::<GlobalConfigPatch>(json!({"allowed_backends":["typo"]}))
                .is_err()
        );
    }

    #[test]
    fn policy_errors_explain_source_selection_and_recovery() {
        for managed in [false, true] {
            let patch = GlobalConfigPatch::new().allowed_backends(vec![ContextKind::Remote]);
            let config = if managed {
                BackendConfig::new(Default::default(), patch)
            } else {
                BackendConfig::new(patch, Default::default())
            };
            let error = config
                .require_backend(ContextKind::Local, Some(ContextSelectionSource::MsbBackend))
                .unwrap_err()
                .to_string();
            assert!(error.contains("local backend selected by MSB_BACKEND is disabled"));
            assert!(error.contains("allowed backends: remote"));
            if managed {
                assert!(error.contains("managed config"));
                assert!(error.contains("contact your administrator"));
            } else {
                assert!(error.contains("user config"));
                assert!(error.contains("edit allowed_backends"));
            }
        }
    }

    #[test]
    fn file_path_layers_keep_their_bases_and_managed_precedence() {
        let dir = tempfile::tempdir().unwrap();
        let user_dir = dir.path().join("user");
        let admin_dir = dir.path().join("admin");
        std::fs::create_dir(&user_dir).unwrap();
        std::fs::create_dir(&admin_dir).unwrap();
        let user = user_dir.join("config.json");
        let admin = admin_dir.join("managed.json");
        std::fs::write(
            &user,
            r#"{"home":"./user-state","paths":{"cache":"./cache","logs":"./user-logs"}}"#,
        )
        .unwrap();
        std::fs::write(&admin, r#"{"overrides":{"home":"./admin-state","paths":{"logs":"./logs","secrets":null},"registries":{"ca_certs":"./company.pem"}}}"#).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&admin_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::set_permissions(&admin, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let before = std::fs::read(&user).unwrap();
        let config = BackendConfig::load_from(&user, Some(&admin)).unwrap()
            .prepare_for_local_backend(serde_json::from_str(r#"{"home":"./builder-state","paths":{"volumes":"./builder-volumes","secrets":"./builder-secrets"}}"#).unwrap()).unwrap();
        let resolved = config.resolved_config();
        assert_eq!(resolved.home(), admin_dir.join("admin-state"));
        assert_eq!(resolved.paths.cache, Some(user_dir.join("cache")));
        assert_eq!(resolved.paths.logs, Some(admin_dir.join("logs")));
        assert_eq!(
            resolved.paths.volumes,
            Some(std::path::absolute("./builder-volumes").unwrap())
        );
        assert_eq!(resolved.paths.secrets, None);
        assert_eq!(
            resolved.registries.ca_certs,
            Some(admin_dir.join("company.pem"))
        );
        assert_eq!(config.global_layers().build().paths.secrets, Some(None));
        #[cfg(feature = "local")]
        assert_eq!(
            config.legacy_metrics_registry,
            Some(microsandbox_utils::metrics_registry_shm_name(
                Path::new("./admin-state"),
                microsandbox_metrics::REGISTRY_ABI_VERSION
            ))
        );
        assert_eq!(std::fs::read(&user).unwrap(), before);
    }

    #[test]
    fn local_preparation_validates_after_later_layers_supply_referenced_profiles() {
        let user = serde_json::from_str(r#"{"sandbox_defaults":{"placement_profile":"latency"}}"#)
            .unwrap();
        let layers = BackendConfig::new(user, Default::default());
        assert!(
            layers
                .clone()
                .prepare_for_local_backend(Default::default())
                .is_err()
        );

        let profiles = serde_json::from_str(
            r#"{
                "runtime": {
                    "placement_profiles": {
                        "latency": {
                            "numa": {"mode":"prefer_single"},
                            "memory": {"mode":"follow_cpu"}
                        }
                    }
                }
            }"#,
        )
        .unwrap();
        let layers = layers.prepare_for_local_backend(profiles).unwrap();
        assert!(layers.resolved.get().is_some());
        assert_eq!(
            layers
                .resolved_config()
                .resolve_placement_profile("latency")
                .unwrap()
                .numa,
            microsandbox_types::NumaPlacement::PreferSingle,
        );
    }

    #[test]
    fn local_preparation_validates_the_managed_result_after_explicit_clears() {
        let user = serde_json::from_str(r#"{"sandbox_defaults":{"oci":{"upper_size_mib":1024}}}"#)
            .unwrap();
        let layers = BackendConfig::new(user, serde_json::from_str(
                r#"{"sandbox_defaults":{"oci":{"root_disk":{"kind":"tmpfs"},"upper_size_mib":null}}}"#,
            )
            .unwrap());
        let layers = layers
            .prepare_for_local_backend(Default::default())
            .unwrap();
        assert_eq!(
            layers.resolved_config().sandbox_defaults.oci.upper_size_mib,
            None
        );
        assert!(matches!(
            layers.resolved_config().sandbox_defaults.oci.root_disk,
            Some(RootDisk::Tmpfs { .. }),
        ));
    }

    #[test]
    fn local_preparation_accepts_strict_host_files_only_on_unix() {
        for (user, managed) in [
            (r#"{"runtime":{"strict_host_files":true}}"#, "{}"),
            ("{}", r#"{"runtime":{"strict_host_files":true}}"#),
        ] {
            let layers = BackendConfig::new(
                serde_json::from_str(user).unwrap(),
                serde_json::from_str(managed).unwrap(),
            );
            let result = layers.prepare_for_local_backend(Default::default());

            #[cfg(unix)]
            assert!(result.unwrap().resolved_config().strict_host_files());
            #[cfg(not(unix))]
            assert!(
                result
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("runtime.strict_host_files is supported only on Unix")
            );
        }

        #[cfg(unix)]
        {
            let multi_tenant = BackendConfig::new(
                serde_json::from_str(r#"{"deployment_profile":"multi-tenant"}"#).unwrap(),
                serde_json::from_str("{}").unwrap(),
            );
            assert!(
                multi_tenant
                    .prepare_for_local_backend(Default::default())
                    .unwrap()
                    .resolved_config()
                    .strict_host_files()
            );
        }
    }

    #[test]
    fn local_preparation_enables_in_band_agent_transport_only_when_explicitly_set() {
        for (user, managed) in [
            (r#"{"runtime":{"in_band_agent_transport":true}}"#, "{}"),
            ("{}", r#"{"runtime":{"in_band_agent_transport":true}}"#),
        ] {
            let layers = BackendConfig::new(
                serde_json::from_str(user).unwrap(),
                serde_json::from_str(managed).unwrap(),
            );
            assert!(
                layers
                    .prepare_for_local_backend(Default::default())
                    .unwrap()
                    .resolved_config()
                    .in_band_agent_transport()
            );
        }

        for (user, managed) in [
            ("{}", "{}"),
            (r#"{"deployment_profile":"multi-tenant"}"#, "{}"),
            ("{}", r#"{"deployment_profile":"multi-tenant"}"#),
        ] {
            let layers = BackendConfig::new(
                serde_json::from_str(user).unwrap(),
                serde_json::from_str(managed).unwrap(),
            );
            assert!(
                !layers
                    .prepare_for_local_backend(Default::default())
                    .unwrap()
                    .resolved_config()
                    .in_band_agent_transport()
            );
        }

        #[cfg(feature = "local")]
        {
            let home = tempfile::tempdir().unwrap();
            let via_builder = crate::context::LocalContext::builder()
                .home(home.path())
                .in_band_agent_transport(true)
                .build()
                .unwrap();
            assert!(via_builder.config().in_band_agent_transport());
        }
    }

    #[test]
    fn local_preparation_applies_user_and_managed_tcp_nagle_policy() {
        for (user, managed, expected) in [
            ("{}", "{}", None),
            (r#"{"network":{"tcp":{"nagle":true}}}"#, "{}", Some(true)),
            ("{}", r#"{"network":{"tcp":{"nagle":true}}}"#, Some(true)),
            (
                r#"{"network":{"tcp":{"nagle":true}}}"#,
                r#"{"network":{"tcp":{"nagle":false}}}"#,
                Some(false),
            ),
            (
                r#"{"network":{"tcp":{"nagle":true}}}"#,
                r#"{"network":{"tcp":{"nagle":null}}}"#,
                None,
            ),
            (
                r#"{"network":{"tcp":{"nagle":false}}}"#,
                r#"{"network":{"tcp":{"nagle":true}}}"#,
                Some(true),
            ),
        ] {
            let layers = BackendConfig::new(
                serde_json::from_str(user).unwrap(),
                serde_json::from_str(managed).unwrap(),
            );
            let resolved = layers
                .prepare_for_local_backend(Default::default())
                .unwrap();

            assert_eq!(resolved.resolved_config().network.tcp.nagle, expected);
        }
    }

    #[test]
    fn user_and_managed_event_retention_are_layered_per_field() {
        let home = tempfile::tempdir().unwrap();
        let user = home.path().join("config.json");
        let managed = home.path().join("managed.json");
        std::fs::write(
            &user,
            r#"{"events":{"max_age":"12h","max_bytes":2097152,"retain_platform_label_keys":["user.override"]}}"#,
        )
        .unwrap();
        std::fs::write(
            &managed,
            r#"{"overrides":{"events":{"max_bytes":1048576,"exclude_label_prefixes":["platform."],"retain_platform_label_keys":["platform.owner"]}}}"#,
        )
        .unwrap();

        let backend = BackendConfig::load_from(&user, Some(&managed))
            .unwrap()
            .prepare_for_local_backend(GlobalConfigPatch::new().home(home.path().to_path_buf()))
            .unwrap();
        let retention = &backend.resolved_config().events;
        assert_eq!(retention.max_age.as_secs(), 12 * 60 * 60);
        assert_eq!(retention.max_bytes.get(), 1048576);
    }

    #[cfg(feature = "local")]
    #[test]
    fn label_recording_uses_only_the_managed_patch() {
        let user: GlobalConfigPatch = serde_json::from_str(
            r#"{"events":{"exclude_label_prefixes":[],"retain_platform_label_keys":["user.owner"]}}"#,
        )
        .unwrap();

        for (managed, excludes, keys) in [
            (r#"{}"#, None, vec![]),
            (
                r#"{"events":{"exclude_label_prefixes":null,"retain_platform_label_keys":[]}}"#,
                None,
                vec![],
            ),
            (
                r#"{"events":{"exclude_label_prefixes":[]}}"#,
                Some(vec![]),
                vec![],
            ),
            (
                r#"{"events":{"retain_platform_label_keys":["platform.owner"]}}"#,
                None,
                vec!["platform.owner"],
            ),
        ] {
            let managed = serde_json::from_str(managed).unwrap();
            let backend = BackendConfig::new(user.clone(), managed);
            let policy = backend.label_recording_policy();

            if excludes.is_none() && keys.is_empty() {
                assert!(policy.is_none());
                continue;
            }

            let policy = policy.unwrap();
            assert_eq!(
                policy.exclude_label_prefixes,
                excludes.map(|prefixes: Vec<String>| prefixes.into_iter().collect())
            );
            assert_eq!(
                policy.retain_platform_label_keys,
                keys.into_iter().map(str::to_owned).collect()
            );
        }
    }

    #[test]
    fn sandbox_event_recording_follows_config_precedence() {
        let network = EventRecordingSelector::Category(EventCategory::Network);
        let enabled = GlobalConfigPatch::new().sandbox_defaults(
            SandboxDefaultsPatch::new()
                .events(SandboxEventsPatch::new().record(vec![network.clone()])),
        );
        let disabled = serde_json::from_str::<GlobalConfigPatch>(
            r#"{"sandbox_defaults":{"events":{"record":[]}}}"#,
        )
        .unwrap();

        for (user, options, managed, records) in [
            (enabled.clone(), None, GlobalConfigPatch::new(), true),
            (
                enabled.clone(),
                Some(false),
                GlobalConfigPatch::new(),
                false,
            ),
            (enabled.clone(), Some(true), disabled, false),
            (GlobalConfigPatch::new(), Some(false), enabled, true),
        ] {
            let mut sandbox_options = SandboxConfigPatch::new();
            sandbox_options.spec.events.record =
                options.map(|enabled| enabled.then(|| network.clone()).into_iter().collect());
            let backend = BackendConfig::new(user, managed);
            let config = backend
                .sandbox_layers()
                .options(sandbox_options)
                .build()
                .into_config();

            assert_eq!(config.records_network_policy_events(), records);
        }
    }

    #[test]
    fn backend_secret_store_status_tracks_user_builder_env_and_managed_precedence() {
        let _env_guard = crate::test_support::lock_env();
        let previous = env::var_os(SECRET_STORE_ENV_VAR);
        let _restore = scopeguard::guard(previous, |previous| {
            // SAFETY: the shared environment lock remains held during restoration.
            unsafe {
                match previous {
                    Some(value) => env::set_var(SECRET_STORE_ENV_VAR, value),
                    None => env::remove_var(SECRET_STORE_ENV_VAR),
                }
            }
        });
        // SAFETY: environment-dependent SDK tests hold the shared lock.
        unsafe { env::remove_var(SECRET_STORE_ENV_VAR) };

        let home = tempfile::tempdir().unwrap();
        let cfg_path = home.path().join("config.json");
        let managed_path = home.path().join("managed.json");

        // User config sets file mode.
        let status = BackendConfig::new(
            serde_json::from_str(r#"{"secrets":{"store":"file"}}"#).unwrap(),
            Default::default(),
        )
        .with_source_files(&cfg_path, Some(&managed_path))
        .unwrap()
        .prepare_for_local_backend(GlobalConfigPatch::new().home(home.path().to_path_buf()))
        .unwrap()
        .secret_store_status()
        .unwrap();
        assert_eq!(status.mode, SecretStoreMode::File);
        assert_eq!(status.source, SecretStoreSource::UserConfig);
        assert_eq!(status.source_path.as_deref(), Some(cfg_path.as_path()));
        assert!(!status.is_managed());

        // Programmatic builder overrides user config.
        let mut builder = GlobalConfigPatch::new().home(home.path().to_path_buf());
        builder.secrets.store_mut(SecretStoreMode::Keyring);
        let status = BackendConfig::new(
            serde_json::from_str(r#"{"secrets":{"store":"file"}}"#).unwrap(),
            Default::default(),
        )
        .with_source_files(&cfg_path, Some(&managed_path))
        .unwrap()
        .prepare_for_local_backend(builder.clone())
        .unwrap()
        .secret_store_status()
        .unwrap();
        assert_eq!(status.mode, SecretStoreMode::Keyring);
        assert_eq!(status.source, SecretStoreSource::UserConfig);
        assert!(!status.is_managed());

        // MSB_SECRET_STORE overrides programmatic builder.
        // SAFETY: environment-dependent SDK tests hold the shared lock.
        unsafe { env::set_var(SECRET_STORE_ENV_VAR, "file") };
        let status = BackendConfig::new(Default::default(), Default::default())
            .with_source_files(&cfg_path, Some(&managed_path))
            .unwrap()
            .prepare_for_local_backend(builder.clone())
            .unwrap()
            .secret_store_status()
            .unwrap();
        assert_eq!(status.mode, SecretStoreMode::File);
        assert_eq!(status.source, SecretStoreSource::Env);

        // Managed policy overrides MSB_SECRET_STORE and programmatic builder.
        let status = BackendConfig::new(
            serde_json::from_str(r#"{"secrets":{"store":"file"}}"#).unwrap(),
            serde_json::from_str(r#"{"secrets":{"store":"keyring"}}"#).unwrap(),
        )
        .with_source_files(&cfg_path, Some(&managed_path))
        .unwrap()
        .prepare_for_local_backend(builder)
        .unwrap()
        .secret_store_status()
        .unwrap();
        assert_eq!(status.mode, SecretStoreMode::Keyring);
        assert_eq!(status.source, SecretStoreSource::ManagedConfig);
        assert_eq!(status.source_path.as_deref(), Some(managed_path.as_path()));
        assert!(status.is_managed());
    }

    #[test]
    fn local_preparation_accepts_private_metrics_and_writeback_leases_only_on_linux() {
        for (field, expected_error) in [
            (
                "private_metrics",
                "runtime.private_metrics is supported only on Linux",
            ),
            (
                "private_writeback_leases",
                "runtime.private_writeback_leases is supported only on Linux",
            ),
        ] {
            let json = format!(r#"{{"runtime":{{"{field}":true}}}}"#);
            for (user, managed) in [(json.as_str(), "{}"), ("{}", json.as_str())] {
                let layers = BackendConfig::new(
                    serde_json::from_str(user).unwrap(),
                    serde_json::from_str(managed).unwrap(),
                );
                let result = layers.prepare_for_local_backend(Default::default());

                #[cfg(target_os = "linux")]
                {
                    let _ = expected_error;
                    let resolved = result.unwrap();
                    if field == "private_metrics" {
                        assert!(resolved.resolved_config().runtime.private_metrics);
                    } else {
                        assert!(resolved.resolved_config().runtime.private_writeback_leases);
                    }
                }
                #[cfg(not(target_os = "linux"))]
                assert!(result.err().unwrap().to_string().contains(expected_error));
            }
        }
    }

    #[test]
    fn local_preparation_accepts_elevated_sandbox_sharing_only_on_windows() {
        let json = r#"{"runtime":{"share_elevated_sandboxes":true}}"#;
        for (user, managed) in [(json, "{}"), ("{}", json)] {
            let layers = BackendConfig::new(
                serde_json::from_str(user).unwrap(),
                serde_json::from_str(managed).unwrap(),
            );
            let result = layers.prepare_for_local_backend(Default::default());

            #[cfg(windows)]
            assert!(
                result
                    .unwrap()
                    .resolved_config()
                    .runtime
                    .share_elevated_sandboxes
            );
            #[cfg(not(windows))]
            assert!(
                result
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("runtime.share_elevated_sandboxes is supported only on Windows")
            );
        }
    }

    #[test]
    fn local_preparation_accepts_patch_staging_only_on_unix() {
        #[cfg(unix)]
        use std::num::NonZero;

        #[cfg(unix)]
        use crate::config::{
            DEFAULT_PATCH_MAX_BYTES, DEFAULT_PATCH_MAX_CONCURRENT_BATCHES, DEFAULT_PATCH_MAX_DEPTH,
            DEFAULT_PATCH_MAX_ENTRIES,
        };

        for (user, managed) in [
            (r#"{"runtime":{"patches":{"stage":true}}}"#, "{}"),
            ("{}", r#"{"runtime":{"patches":{"stage":true}}}"#),
        ] {
            let layers = BackendConfig::new(
                serde_json::from_str(user).unwrap(),
                serde_json::from_str(managed).unwrap(),
            );
            let result = layers.prepare_for_local_backend(Default::default());

            #[cfg(unix)]
            {
                let prepared = result.unwrap();
                let patches = &prepared.resolved_config().runtime.patches;
                assert!(patches.stage);
                assert_eq!(
                    patches.max_bytes.map(NonZero::get),
                    Some(DEFAULT_PATCH_MAX_BYTES)
                );
                assert_eq!(
                    patches.max_entries.map(NonZero::get),
                    Some(DEFAULT_PATCH_MAX_ENTRIES)
                );
                assert_eq!(
                    patches.max_depth.map(NonZero::get),
                    Some(DEFAULT_PATCH_MAX_DEPTH)
                );
                assert_eq!(
                    patches.max_concurrent_batches.map(NonZero::get),
                    Some(DEFAULT_PATCH_MAX_CONCURRENT_BATCHES)
                );
            }
            #[cfg(not(unix))]
            assert!(
                result
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("runtime.patches.stage is supported only on Unix")
            );
        }

        #[cfg(unix)]
        {
            let layers = BackendConfig::new(
                serde_json::from_str(
                    r#"{"runtime":{"patches":{"stage":true,"max_bytes":null,"max_entries":1024,"max_concurrent_batches":null}}}"#,
                )
                .unwrap(),
                serde_json::from_str("{}").unwrap(),
            );
            let prepared = layers
                .prepare_for_local_backend(Default::default())
                .unwrap();
            let patches = &prepared.resolved_config().runtime.patches;
            assert!(patches.stage);
            assert_eq!(patches.max_bytes, None);
            assert_eq!(patches.max_entries.map(NonZero::get), Some(1024));
            assert_eq!(
                patches.max_depth.map(NonZero::get),
                Some(DEFAULT_PATCH_MAX_DEPTH)
            );
            assert_eq!(patches.max_concurrent_batches, None);

            // `deployment_profile: "multi-tenant"` enables patch staging automatically
            // on Unix while preserving custom/null limit overrides.
            let multi_tenant = BackendConfig::new(
                serde_json::from_str(
                    r#"{"deployment_profile":"multi-tenant","runtime":{"patches":{"max_bytes":null,"max_concurrent_batches":8}}}"#,
                )
                .unwrap(),
                serde_json::from_str("{}").unwrap(),
            );
            let effective = multi_tenant
                .prepare_for_local_backend(Default::default())
                .unwrap()
                .resolved_config()
                .effective_patches();
            assert!(effective.stage);
            assert_eq!(effective.max_bytes, None);
            assert_eq!(effective.max_concurrent_batches.map(NonZero::get), Some(8));
        }

        // Concurrency limits exceeding tokio's Semaphore::MAX_PERMITS are rejected cleanly.
        let too_many_permits = BackendConfig::new(
            serde_json::from_str(&format!(
                r#"{{"runtime":{{"patches":{{"max_concurrent_batches":{}}}}}}}"#,
                usize::MAX
            ))
            .unwrap(),
            serde_json::from_str("{}").unwrap(),
        );
        let err = too_many_permits
            .prepare_for_local_backend(Default::default())
            .err()
            .unwrap();
        assert!(
            err.to_string()
                .contains("runtime.patches.max_concurrent_batches must be at most"),
            "{err}"
        );
    }

    #[test]
    fn local_preparation_rejects_invalid_final_defaults_before_creating_files() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("not-created");
        let persisted = GlobalConfig {
            home: Some(home.clone()),
            ..Default::default()
        };
        let managed = serde_json::from_str(
            r#"{
            "sandbox_defaults":{"oci":{"root_disk":{"kind":"tmpfs"},"upper_size_mib":1024}}
        }"#,
        )
        .unwrap();
        let layers = BackendConfig::new(persisted.into(), managed);
        let result = layers.prepare_for_local_backend(Default::default());
        assert!(
            result
                .err()
                .unwrap()
                .to_string()
                .contains("mutually exclusive")
        );
        assert!(!home.exists());
    }

    #[test]
    fn local_preparation_validates_database_max_connections() {
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("config.json");
        let managed = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        let zero = r#"{"database":{"max_connections":0}}"#;
        let one = r#"{"database":{"max_connections":1}}"#;
        let managed_zero = r#"{"overrides":{"database":{"max_connections":0}}}"#;
        let managed_one = r#"{"overrides":{"database":{"max_connections":1}}}"#;

        for (user_json, managed_json, valid) in [
            (one, "{}", true),
            (zero, managed_one, true),
            (zero, "{}", false),
            (one, managed_zero, false),
        ] {
            std::fs::write(&user, user_json).unwrap();
            std::fs::write(managed.path(), managed_json).unwrap();

            let result = BackendConfig::load_from(&user, Some(managed.path()))
                .unwrap()
                .prepare_for_local_backend(Default::default());
            if valid {
                assert_eq!(
                    result.unwrap().resolved_config().database.max_connections,
                    1
                );
            } else {
                let error = result
                    .err()
                    .expect("zero max_connections should fail validation");
                assert!(
                    matches!(&error, MicrosandboxError::InvalidConfig(message)
                        if message == "database.max_connections must be at least 1"),
                    "user: {user_json}, managed: {managed_json}, error: {error}"
                );
            }
        }
    }

    #[test]
    fn config_cache_tracks_layer_changes_and_preserves_existing_handles() {
        let user =
            serde_json::from_str(r#"{"sandbox_defaults":{"cpus":2,"memory_mib":256}}"#).unwrap();
        let managed = serde_json::from_str(r#"{"sandbox_defaults":{"cpus":8}}"#).unwrap();
        let mut layers = BackendConfig::new(user, managed);
        let original = layers.resolved_config().clone();
        assert!(Arc::ptr_eq(&original, layers.resolved_config()));
        assert_eq!(original.sandbox_defaults.cpus, 8);

        layers = layers
            .prepare_for_local_backend(
                serde_json::from_str(r#"{"sandbox_defaults":{"cpus":4,"memory_mib":512}}"#)
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(layers.resolved_config().sandbox_defaults.cpus, 8);
        assert_eq!(layers.resolved_config().sandbox_defaults.memory_mib, 512);
        assert_eq!(original.sandbox_defaults.memory_mib, 256);

        let mut replacement = BackendConfig::new(
            layers.defaults.clone(),
            serde_json::from_str(r#"{"sandbox_defaults":{"cpus":16}}"#).unwrap(),
        );
        assert_eq!(replacement.resolved_config().sandbox_defaults.cpus, 16);
        replacement = replacement
            .prepare_for_local_backend(
                serde_json::from_str(r#"{"sandbox_defaults":{"memory_mib":1024}}"#).unwrap(),
            )
            .unwrap();
        assert_eq!(
            replacement.resolved_config().sandbox_defaults.memory_mib,
            1024
        );
        assert_eq!(layers.resolved_config().sandbox_defaults.cpus, 8);
        assert_eq!(layers.resolved_config().sandbox_defaults.memory_mib, 512);
    }

    #[test]
    fn operation_options_preserve_managed_precedence_and_cached_config() {
        let user =
            serde_json::from_str(r#"{"sandbox_defaults":{"cpus":2,"memory_mib":256}}"#).unwrap();
        let managed = serde_json::from_str(r#"{"sandbox_defaults":{"memory_mib":512}}"#).unwrap();
        let layers = BackendConfig::new(user, managed);
        let cached = layers.resolved_config().clone();
        let options = SandboxConfigPatch::new().spec(
            SandboxSpecPatch::new()
                .resources(SandboxResourcesPatch::new().cpus(4).memory_mib(1024)),
        );
        let sandbox = layers
            .sandbox_layers()
            .base(Default::default())
            .options(options)
            .build()
            .into_config();
        assert_eq!(sandbox.spec.resources.cpus, 4);
        assert_eq!(sandbox.spec.resources.memory_mib, 512);
        assert_eq!(layers.resolved_config().sandbox_defaults.cpus, 2);
        assert_eq!(layers.resolved_config().sandbox_defaults.memory_mib, 512);
        assert!(Arc::ptr_eq(&cached, layers.resolved_config()));
    }

    #[cfg(feature = "local")]
    #[test]
    fn runtime_paths_are_captured_once_below_managed_overrides() {
        let _guard = crate::test_support::lock_env();
        let previous = ["MSB_PATH", "MSB_LIBKRUNFW_PATH", "MSB_AGENTD_PATH"]
            .map(|name| (name, std::env::var_os(name)));
        let _restore = scopeguard::guard(previous, |previous| {
            for (name, value) in previous {
                // SAFETY: the shared lock remains held through restoration.
                unsafe {
                    match value {
                        Some(value) => std::env::set_var(name, value),
                        None => std::env::remove_var(name),
                    }
                }
            }
        });
        let directory = tempfile::tempdir().unwrap();
        let environment = directory.path().join("environment");
        let administrator = directory.path().join("administrator");
        for directory in [&environment, &administrator] {
            std::fs::create_dir(directory).unwrap();
            std::fs::write(directory.join("msb"), b"fixture").unwrap();
            std::fs::write(
                directory.join(microsandbox_utils::libkrunfw_filename(std::env::consts::OS)),
                b"fixture",
            )
            .unwrap();
        }
        // SAFETY: environment-mutating tests hold the shared lock.
        unsafe {
            std::env::set_var("MSB_PATH", environment.join("msb"));
            std::env::remove_var("MSB_LIBKRUNFW_PATH");
            std::env::set_var("MSB_AGENTD_PATH", "environment-agentd");
        }
        let ordinary = BackendConfig::new(Default::default(), Default::default())
            .prepare_for_local_backend(Default::default())
            .unwrap();
        let managed = serde_json::from_value(serde_json::json!({"paths": {
            "msb": administrator.join("msb"), "libkrunfw": null, "agentd": null
        }}))
        .unwrap();
        let enforced = BackendConfig::new(Default::default(), managed)
            .prepare_for_local_backend(Default::default())
            .unwrap();
        // Changing ambient paths after construction cannot bypass the captured policy.
        unsafe {
            std::env::set_var("MSB_PATH", "changed-msb");
            std::env::set_var("MSB_AGENTD_PATH", "changed-agentd");
        }
        assert_eq!(
            ordinary.resolved_config().resolve_msb_path().unwrap(),
            environment.join("msb")
        );
        assert_eq!(
            enforced.resolved_config().resolve_msb_path().unwrap(),
            administrator.join("msb")
        );
        assert_eq!(
            enforced
                .resolved_config()
                .resolve_libkrunfw_path()
                .unwrap()
                .canonicalize()
                .unwrap(),
            administrator
                .join(microsandbox_utils::libkrunfw_filename(std::env::consts::OS))
                .canonicalize()
                .unwrap()
        );
        assert_eq!(enforced.resolved_config().paths.libkrunfw, None);
        assert_eq!(
            ordinary.resolved_config().paths.agentd.as_deref(),
            Some(std::path::absolute("environment-agentd").unwrap().as_path())
        );
        assert_eq!(enforced.resolved_config().paths.agentd, None);
    }

    #[cfg(feature = "local")]
    #[test]
    fn captured_operation_options_keep_managed_paths_and_source_provenance() {
        let _guard = crate::test_support::lock_env();
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("user/config.json");
        let admin = dir.path().join("admin/managed.json");
        std::fs::create_dir(user.parent().unwrap()).unwrap();
        std::fs::create_dir(admin.parent().unwrap()).unwrap();
        std::fs::write(
            &user,
            r#"{"home":"./state","paths":{"snapshots":"./snapshots"}}"#,
        )
        .unwrap();
        std::fs::write(
            &admin,
            r#"{"overrides":{"paths":{"logs":"./logs"},"allowed_backends":["local"]}}"#,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Managed config validation checks its directories as well as the file; keep
            // this precedence fixture valid even when the host has a group-writable umask.
            for directory in [dir.path(), user.parent().unwrap(), admin.parent().unwrap()] {
                std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))
                    .unwrap();
            }
            std::fs::set_permissions(&admin, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let captured = BackendConfig::load_from(&user, Some(&admin))
            .unwrap()
            .prepare_for_local_backend(GlobalConfigPatch::new())
            .unwrap();
        let options = serde_json::from_value(serde_json::json!({
            "home": null,
            "paths": {"cache":"./operation-cache", "logs":"./ignored-operation-logs"},
            "allowed_backends": ["cloud"]
        }))
        .unwrap();
        let patched = captured.clone().apply_operation_patch(options).unwrap();
        assert_eq!(
            patched.resolved_config().home(),
            user.parent().unwrap().join("state")
        );
        assert_eq!(
            patched.resolved_config().snapshots_dir(),
            user.parent().unwrap().join("snapshots")
        );
        assert_eq!(
            patched.resolved_config().paths.cache,
            Some(std::path::absolute("operation-cache").unwrap())
        );
        assert_eq!(
            patched.resolved_config().paths.logs,
            Some(admin.parent().unwrap().join("logs"))
        );
        patched.require_backend(ContextKind::Local, None).unwrap();
        let error = patched
            .require_backend(ContextKind::Remote, None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("managed config"));
        assert!(error.contains(admin.to_str().unwrap()));
        assert!(captured.resolved_config().paths.cache.is_none());
        let overridden = captured
            .apply_operation_patch(GlobalConfigPatch::new().home("./operation-home".into()))
            .unwrap();
        assert_eq!(
            overridden.resolved_config().home(),
            std::path::absolute("operation-home").unwrap()
        );
    }

    #[test]
    fn ordinary_inputs_keep_their_precedence_and_omission() {
        let _guard = crate::test_support::lock_env();
        let previous = std::env::var_os("MSB_PATH");
        // SAFETY: environment-mutating tests hold the shared lock.
        unsafe { std::env::remove_var("MSB_PATH") };
        for (user, builder, cpus, path) in [
            (r#"{}"#, r#"{}"#, super::super::DEFAULT_CPUS, None),
            (
                r#"{"sandbox_defaults":{"cpus":2},"paths":{"msb":"user"}}"#,
                r#"{}"#,
                2,
                Some("user"),
            ),
            (
                r#"{"sandbox_defaults":{"cpus":2},"paths":{"msb":"user"}}"#,
                r#"{"sandbox_defaults":{"cpus":4},"paths":{"msb":"builder"}}"#,
                4,
                Some("builder"),
            ),
            (
                r#"{"paths":{"msb":"user"}}"#,
                r#"{"paths":{"msb":null}}"#,
                super::super::DEFAULT_CPUS,
                None,
            ),
        ] {
            let layers =
                BackendConfig::new(serde_json::from_str(user).unwrap(), Default::default());
            let layers = layers
                .prepare_for_local_backend(serde_json::from_str(builder).unwrap())
                .unwrap();
            assert_eq!(layers.resolved_config().sandbox_defaults.cpus, cpus);
            assert_eq!(
                layers.resolved_config().paths.msb.as_deref(),
                path.map(|value| std::path::absolute(value).unwrap())
                    .as_deref()
            );
            // Built-in None must stay omitted so image workdir can be inherited.
            assert_eq!(layers.defaults.sandbox_defaults.workdir, None);
        }
        unsafe {
            match previous {
                Some(value) => std::env::set_var("MSB_PATH", value),
                None => std::env::remove_var("MSB_PATH"),
            }
        }
    }

    #[test]
    fn runtime_paths_prefer_environment_to_sdk_in_an_isolated_process() {
        const CHILD: &str = "MSB_LAYERING_PATH_TEST";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("runtime_paths_prefer_environment_to_sdk_in_an_isolated_process")
                .arg("--nocapture")
                .env(CHILD, "1")
                .env_remove("MSB_PATH")
                .env_remove("MSB_LIBKRUNFW_PATH")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let _guard = crate::test_support::lock_env();
        let dir = tempfile::tempdir().unwrap();
        let firmware = dir.path().join("sdk-firmware");
        std::fs::write(&firmware, b"fixture").unwrap();
        crate::config::set_sdk_msb_path("sdk-msb");
        crate::config::set_sdk_libkrunfw_path(&firmware);
        let user = || {
            serde_json::from_str(r#"{"paths":{"msb":"user-msb","libkrunfw":"user-firmware"}}"#)
                .unwrap()
        };
        let sdk = BackendConfig::new(user(), Default::default())
            .prepare_for_local_backend(Default::default())
            .unwrap();
        assert_eq!(
            sdk.resolved_config().paths.msb.as_deref(),
            Some(std::path::absolute("sdk-msb").unwrap().as_path())
        );
        assert_eq!(
            sdk.resolved_config().paths.libkrunfw.as_deref(),
            Some(firmware.as_path())
        );
        // SAFETY: this isolated test process holds the environment lock.
        unsafe {
            std::env::set_var("MSB_PATH", "env-msb");
            std::env::set_var("MSB_LIBKRUNFW_PATH", "env-firmware");
        }
        let env = BackendConfig::new(user(), Default::default())
            .prepare_for_local_backend(Default::default())
            .unwrap();
        let managed = BackendConfig::new(
            user(),
            serde_json::from_str(r#"{"paths":{"msb":"admin-msb","libkrunfw":null}}"#).unwrap(),
        )
        .prepare_for_local_backend(Default::default())
        .unwrap();
        assert_eq!(
            env.resolved_config().paths.msb.as_deref(),
            Some(std::path::absolute("env-msb").unwrap().as_path())
        );
        assert_eq!(
            env.resolved_config().paths.libkrunfw.as_deref(),
            Some(std::path::absolute("env-firmware").unwrap().as_path())
        );
        assert_eq!(
            managed.resolved_config().paths.msb.as_deref(),
            Some(std::path::absolute("admin-msb").unwrap().as_path())
        );
        assert_eq!(managed.resolved_config().paths.libkrunfw, None);
        assert_eq!(
            sdk.resolved_config().paths.msb.as_deref(),
            Some(std::path::absolute("sdk-msb").unwrap().as_path())
        );
    }

    #[test]
    fn named_slots_keep_precedence_regardless_of_setter_order() {
        let cpus = |value| {
            let mut patch = GlobalConfigPatch::new();
            if let Some(value) = value {
                patch.sandbox_defaults = SandboxDefaultsPatch::new().cpus(value);
            }
            patch
        };
        for (defaults, options, managed, expected) in [
            (None, None, None, 1),
            (Some(2), None, None, 2),
            (Some(2), Some(3), None, 3),
            (Some(2), Some(3), Some(4), 4),
        ] {
            let backend = BackendConfig::new(cpus(defaults), cpus(managed));
            let forward = backend
                .global_layers()
                .base(cpus(Some(1)))
                .options(cpus(options))
                .build();
            let reverse = backend
                .global_layers()
                .options(cpus(options))
                .base(cpus(Some(1)))
                .build();
            assert_eq!(forward.sandbox_defaults.cpus, Some(expected));
            assert_eq!(reverse.sandbox_defaults.cpus, Some(expected));
        }
    }

    #[test]
    fn combined_patch_retains_clears_and_collection_replacement() {
        use crate::config::{GlobalConfig, RegistriesConfigPatch, RegistryEntryPatch};
        use std::collections::HashMap;

        let user = GlobalConfigPatch::new()
            .sandbox_defaults(SandboxDefaultsPatch::new().workdir("/user".into()));
        let managed = GlobalConfigPatch::new()
            .sandbox_defaults(SandboxDefaultsPatch::new().set_workdir(None))
            .registries(RegistriesConfigPatch::new().replace_hosts(HashMap::from([(
                "admin.example".into(),
                RegistryEntryPatch::new().insecure(false),
            )])));
        let backend = BackendConfig::new(user, managed);
        let combined = backend.global_layers().build();
        assert_eq!(combined.sandbox_defaults.workdir, Some(None));

        // Applying the combined patch later must still remove earlier map entries.
        let mut earlier: GlobalConfig = serde_json::from_str(
            r#"{
            "registries":{"hosts":{"old.example":{"insecure":true}}},
            "sandbox_defaults":{"workdir":"/earlier"}
        }"#,
        )
        .unwrap();
        combined.apply_to(&mut earlier);
        assert_eq!(earlier.sandbox_defaults.workdir, None);
        assert_eq!(earlier.registries.hosts.len(), 1);
        assert!(!earlier.registries.hosts["admin.example"].insecure);
    }

    #[test]
    fn snapshot_budget_obeys_layers_and_rejects_invalid_values() {
        let user: GlobalConfigPatch =
            serde_json::from_str(r#"{"snapshots":{"max_filesystem_state_mib":16}}"#).unwrap();
        let managed: GlobalConfigPatch =
            serde_json::from_str(r#"{"snapshots":{"max_filesystem_state_mib":64}}"#).unwrap();
        let builder = GlobalConfigPatch::new()
            .snapshots(crate::config::SnapshotsConfigPatch::new().max_filesystem_state_mib(32));
        let backend = BackendConfig::new(user.clone(), GlobalConfigPatch::new())
            .prepare_for_local_backend(builder.clone())
            .unwrap();
        assert_eq!(
            backend.resolved_config().snapshots.max_filesystem_state_mib,
            32
        );
        let backend = BackendConfig::new(user, managed)
            .prepare_for_local_backend(builder)
            .unwrap();
        assert_eq!(
            backend.resolved_config().snapshots.max_filesystem_state_mib,
            64
        );
        assert_eq!(
            GlobalConfig::default().snapshots.max_filesystem_state_mib,
            4
        );
        for mib in [0, 4096, u32::MAX] {
            let patch = GlobalConfigPatch::new().snapshots(
                crate::config::SnapshotsConfigPatch::new().max_filesystem_state_mib(mib),
            );
            let error = BackendConfig::new(patch, GlobalConfigPatch::new())
                .prepare_for_local_backend(GlobalConfigPatch::new())
                .err()
                .unwrap();
            assert!(
                error
                    .to_string()
                    .contains("snapshots.max_filesystem_state_mib")
            );
        }
    }
}
