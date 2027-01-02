//! Local backend implementation — wraps today's libkrun + agentd path.
//!
//! Holds local-only state (DB pool, paths config, sandbox defaults, registry
//! config) as fields on a single struct, replacing the per-process global
//! config + DB pool statics that lived in `crate::config` / `crate::db`. Two
//! construction paths:
//!
//! - [`LocalContext::lazy`] — resolves and validates configuration synchronously,
//!   deferring its DB pool until first access. Used by the ambient `default_local_context()`
//!   when no explicit backend is installed.
//! - [`LocalContext::builder`] — programmatic config. `.build()`
//!   validates configuration synchronously and opens its database on first use.
//!
//! Per D6.7 Layer 2a in the SDK local-cloud parity plan: this struct absorbs
//! the bulk of the old global config singleton plus the SQLite pool, so multiple
//! backends can hold different configurations for tests / migrations.

mod config_paths;
pub(crate) mod control;
mod control_lookup;
pub(crate) mod creation;
mod database;
mod dispatch;
pub(crate) mod host_paths;
mod metrics_lookup;
mod network_policy;
mod sandbox;
mod secrets;
#[cfg(test)]
mod sharing;
pub(crate) mod snapshot;
pub(crate) mod volume;

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub use snapshot::archive::fuzz_unpack_local_snapshot_archive;
#[doc(hidden)]
pub use snapshot::downgrade as snapshot_downgrade;

pub(crate) use control::ControlSession;
pub(crate) use sandbox::{RETAINED_SANDBOX_PREFIX, SandboxStartOptions};

use std::{
    collections::{HashMap, HashSet},
    fs::File,
    num::NonZero,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use microsandbox_db::pool::DbPools;
use microsandbox_migration::schema_metadata;
use microsandbox_migration::{Migrator, MigratorTrait};
use microsandbox_types::DeploymentProfile;
use microsandbox_utils::process_lock::{lock_exclusive, open_lock_file, unlock};
use sea_orm::{ConnectionTrait, DatabaseBackend, DatabaseConnection, DbErr, Statement};
use tokio::sync::OnceCell;

use self::control::identity::DatabaseIdentity;
use super::{Context, ContextInfo, ContextKind, ContextSelectionSource, SandboxOps, VolumeOps};
use crate::config::{
    DatabaseConfig, GlobalConfig, GlobalConfigPatch, RegistryConfig, RegistryEntry,
    RegistryOptions, RegistrySettingsPatch, layers::BackendConfig,
};
use crate::context::SnapshotOps;
use crate::sandbox::patch_sources::PatchStaging;
use crate::secret_store::{SecretStoreMode, SecretStoreStatus, register_runtime_secret_cleaner};
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Local-runtime backend: spawns microVMs via libkrun on the calling host.
///
/// Owns the captured settings and their resolved [`GlobalConfig`] (paths,
/// sandbox defaults, registry settings, database tuning), plus the SQLite [`DbPools`].
/// Built via either [`LocalContext::lazy`] (no-explicit-setup ambient
/// default, lazily initialised) or [`LocalContext::builder`] (programmatic).
#[derive(Clone)]
pub struct LocalContext {
    inner: Arc<LocalContextInner>,
}

struct LocalContextInner {
    config: BackendConfig,
    host_secret_store_status: Result<SecretStoreStatus, String>,
    db: OnceCell<DbPools>,
    selection_source: ContextSelectionSource,
    profile: Option<String>,
    control_sessions: control::ControlSessions,
    metrics_lookup: metrics_lookup::MetricsLookup,
    pub(crate) metrics_registry_names: Vec<String>,
    patch_staging: PatchStaging,
}

/// Fluent builder for [`LocalContext`]. Construct via [`LocalContext::builder`].
///
/// All fields are optional. [`build`](Self::build) validates configuration
/// synchronously. The database opens and migrates on the first operation that needs it.
///
/// `build` overlays the builder's overrides on top of the persisted
/// `~/.microsandbox/config.json` (honouring `MSB_CONFIG_PATH`). Persisted
/// values fill in everything the builder didn't set. Managed configuration is applied last.
/// Use [`config_path`](Self::config_path) to read a different user config file.
/// [`home`](Self::home) changes the data directory, not the config file location.
#[derive(Default)]
pub struct LocalContextBuilder {
    config: GlobalConfigPatch,
    config_path: Option<PathBuf>,
    managed_config_path: Option<PathBuf>,
}

struct MigrationLock {
    file: File,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LocalContext {
    /// Construct a `LocalContext` whose DB pool initialises on first access.
    ///
    /// The config is read from `~/.microsandbox/config.json` (honouring
    /// `MSB_CONFIG_PATH`) at construction; a missing file resolves to the
    /// hard-coded defaults. Invalid configuration fails construction. The DB pool is
    /// created (and migrations applied) on first call to [`Self::db`].
    ///
    /// Process-wide singleton access goes through
    /// [`default_local_context()`](super::default_local_context) +
    /// [`Context::as_local`]; the process default lazy-initialises a single
    /// `LocalContext` instance, so callers never end up with two backends
    /// racing on the same SQLite file.
    pub fn lazy() -> MicrosandboxResult<Self> {
        Self::builder().build()
    }

    /// Store backend settings finalized by [`BackendConfig::prepare_for_local_backend`].
    pub(crate) fn from_backend_config(
        config: BackendConfig,
        selection_source: ContextSelectionSource,
        profile: Option<String>,
    ) -> Self {
        register_runtime_secret_cleaner();
        let mut metrics_registry_names = vec![config.resolved_config().metrics_registry_shm_name()];
        if let Some(legacy) = &config.legacy_metrics_registry
            && !metrics_registry_names.contains(legacy)
        {
            metrics_registry_names.push(legacy.clone());
        }
        let patch_staging =
            PatchStaging::from_config(&config.resolved_config().effective_patches());
        let host_secret_store_status = config.secret_store_status().map_err(|error| match error {
            MicrosandboxError::InvalidConfig(message) => message,
            error => error.to_string(),
        });
        Self {
            inner: Arc::new(LocalContextInner {
                config,
                host_secret_store_status,
                db: OnceCell::new(),
                selection_source,
                profile,
                control_sessions: control::ControlSessions::default(),
                metrics_lookup: metrics_lookup::MetricsLookup::default(),
                metrics_registry_names,
                patch_staging,
            }),
        }
    }

    pub(crate) fn patch_staging(&self) -> &PatchStaging {
        &self.inner.patch_staging
    }

    /// Eagerly construct a `LocalContext` from `~/.microsandbox/config.json`,
    /// opening (and migrating) the DB pool up front.
    pub async fn new() -> MicrosandboxResult<Self> {
        let backend = Self::lazy()?;
        let _ = backend.db().await?;
        Ok(backend)
    }

    /// Start a builder for programmatic configuration.
    pub fn builder() -> LocalContextBuilder {
        LocalContextBuilder::default()
    }

    /// Access the open DB pool, initialising it (and applying migrations) on
    /// first call.
    pub async fn db(&self) -> MicrosandboxResult<&DbPools> {
        self.inner
            .db
            .get_or_try_init(|| async {
                let db_dir = self.config().home().join(microsandbox_utils::DB_SUBDIR);
                let pools = connect_catalog(
                    &db_dir,
                    &self.config().database,
                    &self.config().snapshots_dir(),
                )
                .await?;
                let identity = Arc::new(
                    DatabaseIdentity::capture(db_dir.join(microsandbox_utils::DB_FILENAME))
                        .await
                        .map_err(|error| MicrosandboxError::ControlClient(Arc::new(error)))?,
                );
                self.inner
                    .control_sessions
                    .bind_database(identity.clone())
                    .map_err(MicrosandboxError::ControlClient)?;
                self.inner.metrics_lookup.bind_database(identity)?;
                Ok(pools)
            })
            .await
    }

    /// Return the resolved backend configuration, including managed overrides.
    pub fn config(&self) -> &GlobalConfig {
        self.inner.config.resolved_config()
    }

    /// Return the managed recording selectors, including an explicit empty selection.
    pub fn managed_event_selectors(&self) -> Option<&[crate::logs::EventRecordingSelector]> {
        self.config_sources().managed_event_selectors()
    }

    /// Borrow the captured settings to obtain operation layers with managed policy included.
    pub(crate) fn config_sources(&self) -> &BackendConfig {
        &self.inner.config
    }

    /// Resolve per-pull options through this backend's complete configuration layers.
    pub async fn registry_config(
        &self,
        hostname: &str,
        options: RegistryOptions,
    ) -> MicrosandboxResult<RegistryConfig> {
        self.inner
            .config
            .registry_layers(hostname)
            .options(RegistrySettingsPatch::from_options(options))
            .build()
            .into_config()
            .resolve(hostname, self.config())
            .await
    }

    /// Clone the backend-owned config handle for APIs that need to return the
    /// ambient local config without borrowing through a temporary backend `Arc`.
    pub(crate) fn config_handle(&self) -> Arc<GlobalConfig> {
        self.inner.config.resolved_config().clone()
    }

    /// Host-side directory rooted at `volumes_dir/<name>` for a named volume.
    ///
    /// Non-trait helper used by [`VolumeFs`](crate::volume::VolumeFs)
    /// streaming methods and FFI shims that need a path before any backend
    /// trait call.
    pub fn volume_path(&self, name: &str) -> PathBuf {
        self.config().volumes_dir().join(name)
    }

    /// Resolved sandboxes directory.
    pub fn sandboxes_dir(&self) -> PathBuf {
        self.config().sandboxes_dir()
    }

    /// Per-sandbox private writeback lease directory (`sandboxes/<name>/runtime-leases/writeback`).
    #[cfg(target_os = "linux")]
    pub(crate) fn private_writeback_lease_dir(&self, name: &str) -> PathBuf {
        microsandbox_runtime::writeback_recovery::private_lease_dir(
            &self.sandboxes_dir().join(name),
        )
    }

    /// Resolved volumes directory.
    pub fn volumes_dir(&self) -> PathBuf {
        self.config().volumes_dir()
    }

    /// Resolved snapshots directory.
    pub fn snapshots_dir(&self) -> PathBuf {
        self.config().snapshots_dir()
    }

    /// Resolved cache directory.
    pub fn cache_dir(&self) -> PathBuf {
        self.config().cache_dir()
    }

    /// Resolved OCI image cache directory, honoring a per-sandbox override when present.
    pub(crate) fn image_cache_dir_for(&self, override_dir: Option<&Path>) -> PathBuf {
        override_dir
            .map(Path::to_path_buf)
            .unwrap_or_else(|| self.cache_dir())
    }

    /// Resolve and validate an OCI image cache directory override.
    ///
    /// When `runtime.strict_host_files` is enabled (including under
    /// `DeploymentProfile::MultiTenant` on Unix), rejects symlinks in any existing
    /// path component of an explicit override so an alias cannot redirect an
    /// isolated org cache to another directory.
    pub(crate) fn resolve_image_cache_dir(
        &self,
        override_dir: Option<&Path>,
    ) -> MicrosandboxResult<PathBuf> {
        let Some(dir) = override_dir else {
            return Ok(self.cache_dir());
        };
        if dir.as_os_str().is_empty() {
            return Err(MicrosandboxError::InvalidConfig(
                "image cache directory must not be empty".into(),
            ));
        }
        // Anchor relative/drive-relative/root-relative paths once via OS-native
        // `std::path::absolute` without following symlinks, so later async steps
        // cannot drift if the process cwd changes.
        let anchored = if dir.is_absolute() {
            dir.to_path_buf()
        } else {
            std::path::absolute(dir)?
        };
        #[cfg(unix)]
        if self.config().strict_host_files() {
            reject_symlinks_in_existing_components(&anchored)?;
        }
        Ok(anchored)
    }

    /// Whether `override_dir` refers to this backend's shared default cache directory.
    ///
    /// Resolves canonical existing ancestors so a symlink or lexical alias pointing
    /// at the shared cache is not misclassified as an isolated cache.
    pub(crate) fn is_default_image_cache_dir(&self, override_dir: Option<&Path>) -> bool {
        let Some(dir) = override_dir else {
            return true;
        };
        let default = self.cache_dir();
        self.same_image_cache_dir(dir, &default)
    }

    /// Whether two OCI image cache directory paths refer to the same host directory.
    pub(crate) fn same_image_cache_dir(&self, a: &Path, b: &Path) -> bool {
        if a == b {
            return true;
        }
        canonical_with_missing_suffix(a) == canonical_with_missing_suffix(b)
    }

    /// Resolved logs directory.
    pub fn logs_dir(&self) -> PathBuf {
        self.config().logs_dir()
    }

    /// Resolved secrets directory.
    pub fn secrets_dir(&self) -> PathBuf {
        self.config().secrets_dir()
    }

    /// Warn about create-time options only a cloud backend can honor.
    /// These are inert locally, so the create proceeds without them.
    pub(super) fn warn_cloud_only(&self, name: &str, slug: Option<&str>) {
        if slug.is_some() {
            tracing::warn!(
                sandbox = %name,
                "SandboxBuilder::slug is only honored by cloud backends; ignoring"
            );
        }
    }

    /// Resolve the operator-selected deployment profile before persistence and launch.
    ///
    /// The optional backend value is authoritative. Keeping this decision on
    /// the backend means an embedding host can enforce its isolation model even
    /// when the incoming sandbox specification requests a weaker profile.
    pub(crate) fn resolve_deployment_profile(
        &self,
        name: &str,
        requested: DeploymentProfile,
    ) -> DeploymentProfile {
        let profile = self.config().effective_deployment_profile(requested);

        if requested != profile {
            if requested == DeploymentProfile::MultiTenant
                && profile == DeploymentProfile::SingleTenant
            {
                tracing::warn!(
                    sandbox = %name,
                    ?requested,
                    enforced = ?profile,
                    "host policy is weakening the requested deployment profile"
                );
            } else {
                // Hosted create requests intentionally omit this field and
                // therefore decode to SingleTenant. Enforcing MultiTenant is
                // the normal managed path, not a tenant override attempt.
                tracing::debug!(
                    sandbox = %name,
                    ?requested,
                    enforced = ?profile,
                    "host policy strengthened the deployment profile"
                );
            }
        }
        profile
    }
}

impl LocalContextBuilder {
    /// Inject a managed-file fixture without exposing a policy bypass to SDK callers.
    #[cfg(test)]
    pub(crate) fn managed_config_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.managed_config_path = Some(path.into());
        self
    }

    /// Read user settings from this file instead of `MSB_CONFIG_PATH` or the default path.
    /// A missing file supplies no user settings. Machine-wide managed policy still applies.
    pub fn config_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.config_path = Some(path.into());
        self
    }

    /// Override the home directory (default: `~/.microsandbox`).
    pub fn home(mut self, path: impl Into<PathBuf>) -> Self {
        self.config.home_mut(path.into());
        self
    }

    /// Override the sandboxes directory.
    pub fn sandboxes_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.config.paths.sandboxes_mut(path.into());
        self
    }

    /// Override the volumes directory.
    pub fn volumes_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.config.paths.volumes_mut(path.into());
        self
    }

    /// Override the snapshots directory.
    pub fn snapshots_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.config.paths.snapshots_mut(path.into());
        self
    }

    /// Override the cache directory.
    pub fn cache_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.config.paths.cache_mut(path.into());
        self
    }

    /// Override the logs directory.
    pub fn logs_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.config.paths.logs_mut(path.into());
        self
    }

    /// Override the secrets directory.
    pub fn secrets_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.config.paths.secrets_mut(path.into());
        self
    }

    /// Override the host secret-store backend (`keyring` or `file`).
    pub fn secret_store(mut self, mode: SecretStoreMode) -> Self {
        self.config.secrets.store_mut(mode);
        self
    }

    /// Override the DB max connections (default: 5).
    pub fn max_connections(mut self, n: u32) -> Self {
        self.config.database.max_connections_mut(n);
        self
    }

    /// Override the DB connect timeout in seconds.
    pub fn connect_timeout_secs(mut self, secs: u64) -> Self {
        self.config.database.connect_timeout_secs_mut(secs);
        self
    }

    /// Override SQLite's `busy_timeout` in seconds.
    pub fn busy_timeout_secs(mut self, secs: u64) -> Self {
        self.config.database.busy_timeout_secs_mut(secs);
        self
    }

    /// Override the default sandbox vCPU count.
    pub fn default_cpus(mut self, cpus: u8) -> Self {
        self.config.sandbox_defaults.cpus_mut(cpus);
        self
    }

    /// Override the default sandbox guest memory (MiB).
    pub fn default_memory_mib(mut self, mib: u32) -> Self {
        self.config.sandbox_defaults.memory_mib_mut(mib);
        self
    }

    /// Override the default shell used for interactive sessions and scripts.
    pub fn shell(mut self, shell: impl Into<String>) -> Self {
        self.config.sandbox_defaults.shell_mut(shell.into());
        self
    }

    /// Override the default working directory inside sandboxes.
    pub fn workdir(mut self, workdir: impl Into<String>) -> Self {
        self.config.sandbox_defaults.workdir_mut(workdir.into());
        self
    }

    /// Override the sandbox metrics sampling interval. Pass `0` to disable
    /// sampling globally.
    pub fn metrics_sample_interval_ms(mut self, ms: u64) -> Self {
        self.config
            .sandbox_defaults
            .set_metrics_sample_interval_ms_mut(NonZero::new(ms));
        self
    }

    /// Force-disable sandbox metrics sampling regardless of the configured
    /// interval.
    pub fn disable_metrics_sample(mut self, disable: bool) -> Self {
        self.config
            .sandbox_defaults
            .disable_metrics_sample_mut(disable);
        self
    }

    /// Override the path to additional CA root certificates trusted by
    /// registry connections. Pass `None` to clear a persisted value.
    pub fn ca_certs(mut self, path: Option<PathBuf>) -> Self {
        self.config.registries.set_ca_certs_mut(path);
        self
    }

    /// Replace the per-registry hosts map. The provided map fully replaces
    /// any persisted `registries.hosts` — additive merging isn't supported
    /// by the builder (use a persisted config file for incremental edits).
    pub fn registry_hosts(mut self, hosts: HashMap<String, RegistryEntry>) -> Self {
        self.config.registries.replace_hosts_mut(
            hosts
                .into_iter()
                .map(|(name, entry)| (name, entry.into()))
                .collect(),
        );
        self
    }

    /// Override the default SSH inactivity timeout in seconds.
    ///
    /// Pass `0` to disable the timeout.
    pub fn ssh_inactivity_timeout_secs(mut self, secs: u64) -> Self {
        self.config.ssh.inactivity_timeout_secs_mut(secs);
        self
    }

    /// Override the runtime log level applied to SDK-spawned sandboxes.
    pub fn log_level(mut self, level: microsandbox_runtime::logging::LogLevel) -> Self {
        self.config.log_level_mut(level);
        self
    }

    /// Force the host-runtime deployment profile for every sandbox launched by this backend.
    ///
    /// This operator setting takes precedence over the profile requested on a
    /// sandbox builder and is applied on both create and restart.
    pub fn deployment_profile(mut self, profile: DeploymentProfile) -> Self {
        self.config.deployment_profile_mut(profile);
        self
    }

    /// Keep bulk agent payloads on the byte stream instead of negotiating
    /// shared-memory arenas.
    #[doc(hidden)]
    pub fn in_band_agent_transport(mut self, enabled: bool) -> Self {
        self.config.runtime.in_band_agent_transport_mut(enabled);
        self
    }

    /// Store each sandbox's live metrics in a private single-slot file under
    /// `run/runtime-metrics/<name>` instead of the shared host `/dev/shm` registry.
    /// Linux only.
    #[doc(hidden)]
    pub fn private_metrics(mut self, enabled: bool) -> Self {
        self.config.runtime.private_metrics_mut(enabled);
        self
    }

    /// Recover per-sandbox writeback lease files under
    /// `sandboxes/<name>/runtime-leases/writeback` before removing a stopped
    /// sandbox. Linux only.
    #[doc(hidden)]
    pub fn private_writeback_leases(mut self, enabled: bool) -> Self {
        self.config.runtime.private_writeback_leases_mut(enabled);
        self
    }

    /// Capture and validate local configuration without opening the catalog.
    ///
    /// Reads [`config_path`](Self::config_path), or `MSB_CONFIG_PATH` / `~/.microsandbox/config.json`,
    /// then applies builder overrides and managed policy. Filesystem setup and database
    /// migrations occur on the first operation that needs the catalog. The resolved
    /// configuration is retained, so deferred work cannot select a different destination.
    pub fn build(self) -> MicrosandboxResult<LocalContext> {
        let path = self.config_path.unwrap_or_else(crate::config::config_path);
        let config = BackendConfig::load_from(&path, self.managed_config_path.as_deref())?
            .prepare_for_local_backend(self.config)?;
        config.require_backend(ContextKind::Local, None)?;

        Ok(LocalContext::from_backend_config(
            config,
            ContextSelectionSource::Programmatic,
            None,
        ))
    }
}

impl MigrationLock {
    fn acquire(path: PathBuf) -> MicrosandboxResult<Self> {
        let file = open_lock_file(&path).map_err(|err| {
            MicrosandboxError::Runtime(format!("open migration lock {}: {err}", path.display()))
        })?;
        // Serialize database opening and artifact reconciliation on Windows too:
        // SQLite's writer lock alone does not cover the installation lease.
        lock_exclusive(&file).map_err(|err| {
            MicrosandboxError::Runtime(format!("lock migration file {}: {err}", path.display()))
        })?;

        Ok(Self { file })
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

#[cfg(unix)]
fn agent_endpoint_may_exist(path: &std::path::Path) -> bool {
    path.exists()
}

#[cfg(windows)]
fn agent_endpoint_may_exist(_path: &std::path::Path) -> bool {
    true
}

impl From<LocalContext> for Arc<dyn Context> {
    fn from(backend: LocalContext) -> Self {
        Arc::new(backend)
    }
}

impl Drop for MigrationLock {
    fn drop(&mut self) {
        let _ = unlock(&self.file);
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

/// Open both pools for `db_dir/msb.db` and run migrations on the writer.
///
/// The write pool connects first so WAL mode (persisted in the database
/// header) is set before the read pool opens.
#[cfg(test)]
async fn connect_and_migrate(
    db_dir: &Path,
    database: &DatabaseConfig,
    snapshots_dir: &Path,
) -> MicrosandboxResult<DbPools> {
    connect_catalog(db_dir, database, snapshots_dir).await
}

async fn connect_catalog(
    db_dir: &Path,
    database: &DatabaseConfig,
    snapshots_dir: &Path,
) -> MicrosandboxResult<DbPools> {
    microsandbox_db::pool::ensure_private_database_directory(db_dir)?;
    let migration_lock = Arc::new(acquire_migration_lock(db_dir).await?);
    refuse_incomplete_self_downgrade(db_dir)?;

    let db_path = db_dir.join(microsandbox_utils::DB_FILENAME);
    let pools = DbPools::open(
        &db_path,
        database.max_connections,
        Duration::from_secs(database.connect_timeout_secs),
        Duration::from_secs(database.busy_timeout_secs),
    )
    .await
    .map_err(|e| MicrosandboxError::Custom(format!("connect to {}: {e}", db_path.display())))?;

    // Durable downgrade recovery takes precedence over dead-owner reclamation.
    // The migration file lock above excludes another catalog opener doing this.
    database::recover_abandoned_lease(&pools).await?;
    microsandbox_runtime::maintenance::refuse_if_install_exclusive_held(pools.write())
        .await
        .map_err(|err| MicrosandboxError::Runtime(err.to_string()))?;
    let initialize = database::requires_initialization(pools.write()).await?;
    if !initialize {
        if !database::is_current(pools.write()).await? {
            database::upgrade(&pools, &migration_lock).await?;
        }
    } else {
        // The SDK/CLI owns the catalog format, independently of the selected
        // VM executable. Historical runtime processes open pools without
        // migrating; their launch protocol is adapted separately.
        Migrator::up(pools.write().inner(), None).await?;
    }

    // Descriptor translation mutates the same installation state as schema
    // migration. Keep both gates held until every discovered artifact is
    // either canonical or durably journaled as blocked.
    let install_lease =
        database::InstallLeaseGuard::acquire(pools.write(), &migration_lock).await?;
    let reconcile_result = snapshot::migration::reconcile_managed(&pools, snapshots_dir).await;
    let clear_result = install_lease.clear().await;
    reconcile_result?;
    clear_result?;

    Ok(pools)
}

/// Refuse normal startup while a durable self-downgrade operation owns local
/// state. This check intentionally runs before opening the database or running
/// schema-ahead/upgrade logic, including after the database has been rolled
/// back to the target schema.
fn refuse_incomplete_self_downgrade(db_dir: &Path) -> MicrosandboxResult<()> {
    let operations_dir = db_dir.join("self-downgrade");
    let entries = match std::fs::read_dir(&operations_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };

    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_dir()
            || entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with('.'))
        {
            continue;
        }
        let journal_path = entry.path().join("journal.json");
        if !journal_path.exists() {
            return Err(MicrosandboxError::Runtime(format!(
                "self_downgrade_recovery_required: operation directory has no journal: {}",
                entry.path().display()
            )));
        }
        let value: serde_json::Value = serde_json::from_slice(&std::fs::read(&journal_path)?)
            .map_err(|error| {
                MicrosandboxError::Runtime(format!(
                    "self_downgrade_recovery_required: invalid journal {}: {error}",
                    journal_path.display()
                ))
            })?;
        if value.get("phase").and_then(serde_json::Value::as_str) != Some("complete") {
            return Err(MicrosandboxError::Runtime(format!(
                "self_downgrade_recovery_required: resume the active downgrade recorded at {}",
                journal_path.display()
            )));
        }
    }
    Ok(())
}

async fn acquire_migration_lock(db_dir: &Path) -> MicrosandboxResult<MigrationLock> {
    let path = db_dir.join(format!(
        "{}.migration.lock",
        microsandbox_utils::DB_FILENAME
    ));
    tokio::task::spawn_blocking(move || MigrationLock::acquire(path))
        .await
        .map_err(|err| MicrosandboxError::Runtime(format!("migration lock task failed: {err}")))?
}

async fn refuse_schema_ahead(conn: &DatabaseConnection) -> MicrosandboxResult<()> {
    let rows = match conn
        .query_all_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "SELECT version FROM seaql_migrations",
        ))
        .await
    {
        Ok(rows) => rows,
        Err(err) if is_missing_migrations_table(&err) => return Ok(()),
        Err(err) => return Err(err.into()),
    };

    let applied: Vec<String> = rows
        .iter()
        .map(|row| row.try_get_by_index::<String>(0))
        .collect::<Result<_, _>>()?;
    if schema_metadata::canonical_applied_prefix(applied.iter().map(String::as_str)).is_none() {
        let expected_prefix: HashSet<_> = schema_metadata::migration_ids()
            .take(applied.len())
            .collect();
        let version = applied
            .iter()
            .find(|version| !expected_prefix.contains(version.as_str()))
            .or_else(|| applied.first())
            .map(String::as_str)
            .unwrap_or("<missing migration>");
        return Err(database::newer_schema_error(&format!(
            "applied migration {version:?} is not recognized by this version"
        )));
    }

    Ok(())
}

fn is_missing_migrations_table(err: &DbErr) -> bool {
    let message = err.to_string();
    message.contains("no such table") && message.contains("seaql_migrations")
}

/// Resolve the longest existing ancestor canonically and append the remaining suffix
/// so symlink/lexical aliases can be compared even before the leaf directory exists.
fn canonical_with_missing_suffix(path: &Path) -> PathBuf {
    let mut existing = path;
    let mut suffix = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            break;
        };
        suffix.push(name.to_os_string());
        let Some(parent) = existing.parent() else {
            break;
        };
        existing = parent;
    }
    let mut resolved = std::fs::canonicalize(existing).unwrap_or_else(|_| existing.to_path_buf());
    for component in suffix.into_iter().rev() {
        resolved.push(component);
    }
    resolved
}

#[cfg(unix)]
fn reject_symlinks_in_existing_components(path: &Path) -> MicrosandboxResult<()> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(MicrosandboxError::InvalidConfig(format!(
                    "runtime.strict_host_files rejects symlink {} in image cache directory {}",
                    current.display(),
                    path.display()
                )));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => {
                return Err(MicrosandboxError::InvalidConfig(format!(
                    "cannot inspect image cache directory {}: {error}",
                    current.display()
                )));
            }
        }
    }
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #[cfg(all(unix, feature = "net"))]
    use microsandbox_runtime::retention::RetentionJournal;
    use microsandbox_types::snapshot::Manifest;
    use microsandbox_types::{
        CpuPlacement, MemoryPlacement, NumaPlacement, PlacementProfile, SandboxResourcesPatch,
    };
    use sea_orm::{ConnectionTrait, Database, DatabaseBackend, Statement};
    use sha2::{Digest as _, Sha256};

    use super::*;

    use crate::volume::VolumeConfig;
    use crate::{SandboxConfig, SandboxConfigPatch};

    fn backend_with_config(config: GlobalConfig) -> LocalContext {
        let backend_config = BackendConfig::new(config.into(), Default::default());
        LocalContext::from_backend_config(
            backend_config
                .prepare_for_local_backend(Default::default())
                .unwrap(),
            ContextSelectionSource::Programmatic,
            None,
        )
    }

    #[tokio::test]
    async fn migration_lock_blocks_contenders_and_releases_on_drop() {
        let tmp = tempfile::tempdir().unwrap();
        let held = acquire_migration_lock(tmp.path()).await.unwrap();
        let path = tmp.path().join(format!(
            "{}.migration.lock",
            microsandbox_utils::DB_FILENAME
        ));
        let probe = open_lock_file(&path).unwrap();
        assert!(!microsandbox_utils::process_lock::try_lock_exclusive(&probe).unwrap());

        // The contender uses the real blocking acquisition, not a test-only
        // retry loop. The async runtime must remain usable while it waits.
        let contender = acquire_migration_lock(tmp.path());
        tokio::pin!(contender);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut contender)
                .await
                .is_err()
        );
        drop(held);
        let acquired = tokio::time::timeout(Duration::from_secs(5), contender)
            .await
            .expect("migration lock must become available after drop")
            .unwrap();
        assert!(!microsandbox_utils::process_lock::try_lock_exclusive(&probe).unwrap());
        drop(acquired);
        assert!(microsandbox_utils::process_lock::try_lock_exclusive(&probe).unwrap());
        unlock(&probe).unwrap();
    }

    #[tokio::test]
    async fn concurrent_local_backends_migrate_the_same_home() {
        let tmp = tempfile::tempdir().unwrap();
        let snapshots = tmp.path().join("snapshots");
        let first = crate::test_support::local_backend_builder(tmp.path())
            .snapshots_dir(&snapshots)
            .build();
        let second = crate::test_support::local_backend_builder(tmp.path())
            .snapshots_dir(&snapshots)
            .build();
        let (first, second) = (first.unwrap(), second.unwrap());
        // Construction is synchronous; contend on the first lazy catalog access.
        let (first_pools, second_pools) = tokio::time::timeout(Duration::from_secs(30), async {
            tokio::join!(first.db(), second.db())
        })
        .await
        .expect("concurrent startup must complete without a lease collision");

        // Both independent pools must observe the complete canonical schema.
        for pools in [first_pools.unwrap(), second_pools.unwrap()] {
            refuse_schema_ahead(pools.write().inner()).await.unwrap();
            let count = pools
                .read()
                .query_one_raw(Statement::from_string(
                    DatabaseBackend::Sqlite,
                    "SELECT COUNT(*) FROM seaql_migrations",
                ))
                .await
                .unwrap()
                .unwrap()
                .try_get_by_index::<i64>(0)
                .unwrap();
            assert_eq!(count as usize, schema_metadata::migration_ids().count());
            microsandbox_runtime::maintenance::refuse_if_install_exclusive_held(pools.write())
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn sandbox_config_patch_overlays_global_config_by_field_presence() {
        let mut config = GlobalConfig {
            sandbox_defaults: crate::config::SandboxDefaults {
                cpus: 4,
                memory_mib: 2048,
                cpu_placement: CpuPlacement::Auto,
                placement_profile: Some("global-locality".into()),
                thp: microsandbox_types::TransparentHugePagePolicy::Always,
                shell: "/bin/bash".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        config.runtime.placement_profiles.insert(
            "global-locality".into(),
            PlacementProfile {
                numa: NumaPlacement::PreferSingle,
                memory: MemoryPlacement::FollowCpu,
            },
        );

        let backend = backend_with_config(config);

        let (inherited, overridden) = async {
            let destination: std::sync::Arc<dyn crate::Context> = (backend).into();

            let patch = SandboxResourcesPatch::new()
                .cpus(2)
                .max_cpus(2)
                .memory_mib(512);
            let supplied = SandboxConfigPatch::new()
                .spec(microsandbox_types::SandboxSpecPatch::new().resources(patch));
            let inherited = destination
                .sandboxes()
                .builder("test")
                .overlay(supplied.clone())
                .image("alpine")
                .build()
                .await
                .unwrap();

            let patch = SandboxResourcesPatch::new()
                .cpu_placement(CpuPlacement::Spread)
                .thp(microsandbox_types::TransparentHugePagePolicy::Never);
            let supplied = supplied.overlay(
                SandboxConfigPatch::new()
                    .spec(microsandbox_types::SandboxSpecPatch::new().resources(patch)),
            );
            let overridden = destination
                .sandboxes()
                .builder("test")
                .overlay(supplied)
                .image("alpine")
                .build()
                .await
                .unwrap();

            (inherited, overridden)
        }
        .await;

        assert_eq!(inherited.spec.resources.cpus, 2);
        assert_eq!(inherited.spec.resources.max_cpus, 2);
        assert_eq!(inherited.spec.resources.memory_mib, 512);
        assert_eq!(inherited.spec.resources.cpu_placement, CpuPlacement::Auto);
        assert_eq!(
            inherited.spec.resources.placement_profile.as_deref(),
            Some("global-locality")
        );
        assert_eq!(
            inherited.spec.resources.thp,
            microsandbox_types::TransparentHugePagePolicy::Always
        );
        assert_eq!(inherited.spec.runtime.shell.as_deref(), Some("/bin/bash"));
        assert_eq!(
            overridden.spec.resources.cpu_placement,
            CpuPlacement::Spread
        );
        assert_eq!(
            overridden.spec.resources.thp,
            microsandbox_types::TransparentHugePagePolicy::Never
        );
    }

    #[tokio::test]
    async fn sandbox_builder_retains_construction_context_through_build() {
        let initial_backend = backend_with_config(GlobalConfig {
            sandbox_defaults: crate::config::SandboxDefaults {
                cpus: 2,
                memory_mib: 768,
                workdir: Some("/initial".into()),
                ..Default::default()
            },
            ..Default::default()
        });
        let (inherited, overridden, _cloud) = async {
            let destination: std::sync::Arc<dyn crate::Context> = (initial_backend).into();

            (
                destination.sandboxes().builder("inherited").image("alpine"),
                destination
                    .sandboxes()
                    .builder("overridden")
                    .image("alpine")
                    .cpus(3)
                    .workdir("/explicit"),
                destination.sandboxes().builder("cloud").image("alpine"),
            )
        }
        .await;

        let build_backend = backend_with_config(GlobalConfig {
            sandbox_defaults: crate::config::SandboxDefaults {
                cpus: 4,
                memory_mib: 2048,
                workdir: Some("/build".into()),
                ..Default::default()
            },
            ..Default::default()
        });
        let (inherited, overridden) = async {
            let _unrelated_context: std::sync::Arc<dyn crate::Context> = (build_backend).into();

            (
                inherited.build().await.unwrap(),
                overridden.build().await.unwrap(),
            )
        }
        .await;
        assert_eq!(inherited.spec.resources.cpus, 2);
        assert_eq!(inherited.spec.resources.memory_mib, 768);
        assert_eq!(inherited.spec.runtime.workdir.as_deref(), Some("/initial"));
        assert_eq!(overridden.spec.resources.cpus, 3);
        assert_eq!(overridden.spec.resources.memory_mib, 768);
        assert_eq!(
            overridden.spec.runtime.workdir.as_deref(),
            Some("/explicit")
        );

        #[cfg(feature = "cloud")]
        {
            let backend =
                crate::test_support::cloud_backend(crate::DEFAULT_CLOUD_API_URL, "test-key")
                    .unwrap();
            let cloud = async {
                let destination: std::sync::Arc<dyn crate::Context> = (backend).into();
                destination
                    .sandboxes()
                    .builder("cloud")
                    .image("alpine")
                    .build()
                    .await
            }
            .await
            .unwrap();
            let defaults = SandboxConfig::default();
            assert_eq!(cloud.spec.resources.cpus, defaults.spec.resources.cpus);
            assert_eq!(
                cloud.spec.resources.memory_mib,
                defaults.spec.resources.memory_mib
            );
            assert_eq!(cloud.spec.runtime.workdir, defaults.spec.runtime.workdir);
        }
    }

    #[test]
    fn operator_deployment_profile_overrides_sandbox_request() {
        let backend = backend_with_config(GlobalConfig {
            deployment_profile: Some(DeploymentProfile::MultiTenant),
            ..Default::default()
        });
        let mut config = SandboxConfig::default();
        config.spec.name = "profile-test".into();
        config.spec.deployment_profile = DeploymentProfile::SingleTenant;

        config.spec.deployment_profile =
            backend.resolve_deployment_profile(&config.spec.name, config.spec.deployment_profile);

        assert_eq!(
            config.spec.deployment_profile,
            DeploymentProfile::MultiTenant
        );
    }

    #[test]
    fn sandbox_deployment_profile_is_preserved_without_operator_override() {
        let backend = backend_with_config(GlobalConfig::default());
        let mut config = SandboxConfig::default();
        config.spec.deployment_profile = DeploymentProfile::MultiTenant;

        config.spec.deployment_profile =
            backend.resolve_deployment_profile(&config.spec.name, config.spec.deployment_profile);

        assert_eq!(
            config.spec.deployment_profile,
            DeploymentProfile::MultiTenant
        );
    }

    #[tokio::test]
    async fn test_connect_and_migrate_creates_db_and_tables() {
        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path().join("db");
        let database = DatabaseConfig::default();

        let pools = connect_and_migrate(&db_dir, &database, &tmp.path().join("snapshots"))
            .await
            .unwrap();
        let conn = pools.read();

        // DB file should exist on disk.
        assert!(db_dir.join(microsandbox_utils::DB_FILENAME).exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            assert_eq!(
                std::fs::metadata(&db_dir).unwrap().permissions().mode() & 0o777,
                microsandbox_db::pool::PRIVATE_DATABASE_DIRECTORY_MODE
            );
            assert_eq!(
                std::fs::metadata(db_dir.join(microsandbox_utils::DB_FILENAME))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                microsandbox_db::pool::PRIVATE_DATABASE_FILE_MODE
            );
        }

        // All migrated tables should be present.
        let rows = conn
            .query_all_raw(Statement::from_string(
                sea_orm::DatabaseBackend::Sqlite,
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'seaql_%' AND name != 'sqlite_sequence' ORDER BY name",
            ))
            .await
            .unwrap();

        let table_names: Vec<String> = rows
            .iter()
            .map(|r| r.try_get_by_index::<String>(0).unwrap())
            .collect();

        let expected = vec![
            "config",
            "cpu_allocation",
            "cpu_allocation_cpu",
            "image_ref",
            "layer",
            "maintenance_lease",
            "manifest",
            "manifest_layer",
            "memory_allocation_node",
            "protected_sandbox_state",
            "run",
            "sandbox",
            "sandbox_labels",
            "sandbox_rootfs",
            "snapshot_artifact_migration",
            "snapshot_index",
            "volume",
            "volume_attach",
            "writeback_allocation",
        ];

        assert_eq!(table_names, expected);
    }

    #[tokio::test]
    async fn test_connect_and_migrate_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path().join("db");
        let database = DatabaseConfig::default();

        let pools = connect_and_migrate(&db_dir, &database, &tmp.path().join("snapshots"))
            .await
            .unwrap();

        // Running migrations again on the same DB should succeed.
        Migrator::up(pools.write().inner(), None).await.unwrap();
    }

    #[tokio::test]
    async fn test_connect_and_migrate_translates_v066_parent_graph() {
        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path().join("db");
        let snapshots_dir = tmp.path().join("snapshots");
        let root_dir = snapshots_dir.join("root");
        let child_dir = snapshots_dir.join("child");
        std::fs::create_dir_all(&root_dir).unwrap();
        std::fs::create_dir_all(&child_dir).unwrap();
        std::fs::write(root_dir.join("upper.ext4"), b"root!").unwrap();
        std::fs::write(child_dir.join("upper.ext4"), b"child").unwrap();

        let root = br#"{"schema":1,"format":"raw","fstype":"ext4","image":{"ref":"docker.io/library/alpine:3.20","manifest_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"parent":null,"created_at":"2026-07-01T10:00:00Z","labels":{},"upper":{"file":"upper.ext4","size_bytes":5,"integrity":null},"source_sandbox":"root"}"#;
        let root_source_digest = format!("sha256:{}", hex::encode(Sha256::digest(root)));
        let child = format!(
            "{{\"schema\":1,\"format\":\"raw\",\"fstype\":\"ext4\",\"image\":{{\"ref\":\"docker.io/library/alpine:3.20\",\"manifest_digest\":\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}},\"parent\":\"{root_source_digest}\",\"created_at\":\"2026-07-01T10:01:00Z\",\"labels\":{{}},\"upper\":{{\"file\":\"upper.ext4\",\"size_bytes\":5,\"integrity\":null}},\"source_sandbox\":\"child\"}}"
        );
        std::fs::write(root_dir.join("manifest.json"), root).unwrap();
        std::fs::write(child_dir.join("manifest.json"), child).unwrap();

        let pools = connect_and_migrate(&db_dir, &DatabaseConfig::default(), &snapshots_dir)
            .await
            .unwrap();

        let root_manifest =
            Manifest::from_bytes(&std::fs::read(root_dir.join("snapshot.json")).unwrap()).unwrap();
        let child_manifest =
            Manifest::from_bytes(&std::fs::read(child_dir.join("snapshot.json")).unwrap()).unwrap();
        assert_eq!(
            child_manifest.parent.as_ref().map(|parent| parent.as_str()),
            Some(root_manifest.snapshot_id.as_str())
        );
        assert!(!root_dir.join("manifest.json").exists());
        assert!(!child_dir.join("manifest.json").exists());
        assert!(root_dir.join(".manifest.json.legacy").exists());
        assert!(child_dir.join(".manifest.json.legacy").exists());

        let count = pools
            .read()
            .query_one_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT COUNT(*) FROM snapshot_index",
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get_by_index::<i64>(0)
            .unwrap();
        assert_eq!(count, 2);
    }

    #[tokio::test]
    async fn test_connect_and_migrate_refuses_active_install_lease() {
        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path().join("db");
        let database = DatabaseConfig::default();

        let pools = connect_and_migrate(&db_dir, &database, &tmp.path().join("snapshots"))
            .await
            .unwrap();
        let future = chrono::Utc::now().naive_utc() + chrono::Duration::minutes(10);
        pools
            .write()
            .inner()
            .execute_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT OR REPLACE INTO maintenance_lease (name, holder_pid, lease_expires_at, last_completed_at) VALUES (?, ?, ?, NULL)",
                [
                    "install_exclusive".into(),
                    (std::process::id() as i32).into(),
                    future.into(),
                ],
            ))
            .await
            .unwrap();
        // Keep the installer's own catalog connection alive while another opener
        // is refused. This also pins SQLite's WAL for the duration of the check.

        let err = connect_and_migrate(&db_dir, &database, &tmp.path().join("snapshots"))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("install operation in progress"));

        // Refusal releases the migration lock without clearing or waiting out
        // a genuine exclusive installation operation.
        let _lock = tokio::time::timeout(Duration::from_secs(5), acquire_migration_lock(&db_dir))
            .await
            .expect("failed startup must release the migration lock")
            .unwrap();
        let error =
            microsandbox_runtime::maintenance::refuse_if_install_exclusive_held(pools.write())
                .await
                .unwrap_err();
        assert!(error.to_string().contains("install operation in progress"));
    }

    #[tokio::test]
    async fn test_connect_and_migrate_releases_install_lease_when_dropped() {
        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path().join("db");
        let snapshots_dir = tmp.path().join("snapshots");
        let database = DatabaseConfig::default();

        // A first open creates the catalog so the lease row can be observed
        // from an independent pool while a later open is in flight.
        let probe = connect_and_migrate(&db_dir, &database, &snapshots_dir)
            .await
            .unwrap();
        let pid = i64::from(std::process::id());

        let mut dropped_while_held = false;
        for _ in 0..50 {
            let open = connect_and_migrate(&db_dir, &database, &snapshots_dir);
            tokio::pin!(open);
            while futures::poll!(open.as_mut()).is_pending() {
                let holder = probe
                    .read()
                    .query_one_raw(Statement::from_string(
                        DatabaseBackend::Sqlite,
                        "SELECT holder_pid FROM maintenance_lease WHERE name = 'install_exclusive'",
                    ))
                    .await
                    .unwrap()
                    .and_then(|row| row.try_get_by_index::<Option<i64>>(0).unwrap());
                if holder == Some(pid) {
                    dropped_while_held = true;
                    break;
                }
            }
            // Leaving the scope drops the open, as a cancelled caller would.
            if dropped_while_held {
                break;
            }
        }
        assert!(
            dropped_while_held,
            "the open never yielded while holding the install lease"
        );

        // The same live process must be able to open the catalog again.
        tokio::time::timeout(
            Duration::from_secs(30),
            connect_and_migrate(&db_dir, &database, &snapshots_dir),
        )
        .await
        .expect("a dropped open must release the migration lock")
        .unwrap();
        microsandbox_runtime::maintenance::refuse_if_install_exclusive_held(probe.write())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_connect_and_migrate_refuses_schema_ahead() {
        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path().join("db");
        let database = DatabaseConfig::default();

        let pools = connect_and_migrate(&db_dir, &database, &tmp.path().join("snapshots"))
            .await
            .unwrap();
        pools
            .write()
            .inner()
            .execute_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT INTO seaql_migrations (version, applied_at) VALUES (?, ?)",
                ["m20990101_000001_future".into(), 4_102_444_800_i64.into()],
            ))
            .await
            .unwrap();
        drop(pools);

        let err = connect_and_migrate(&db_dir, &database, &tmp.path().join("snapshots"))
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("newer or unrecognized database schema")
        );
    }

    #[tokio::test]
    async fn test_connect_upgrades_v0_6_15_catalog_in_release_order() {
        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path().join("db");
        let db_path = db_dir.join(microsandbox_utils::DB_FILENAME);
        std::fs::create_dir_all(&db_dir).unwrap();

        let db = microsandbox_db::connection::DbWriteConnection::open(
            &db_path,
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let released_prefix_len = schema_metadata::migration_ids()
            .position(|id| id == schema_metadata::SHARED_CPU_ALLOCATION_MIGRATION_ID)
            .unwrap()
            + 1;
        Migrator::up(db.inner(), Some(released_prefix_len as u32))
            .await
            .unwrap();

        // v0.6.15 ended with this schema-free compatibility marker. Insert
        // its migration row to reproduce a database last opened by v0.6.15.
        db.inner()
            .execute_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "INSERT INTO seaql_migrations (version, applied_at) VALUES (?, ?)",
                [
                    schema_metadata::MOUNT_OWNER_CONFIG_MIGRATION_ID.into(),
                    1_i64.into(),
                ],
            ))
            .await
            .unwrap();
        drop(db);

        let pools = connect_and_migrate(
            &db_dir,
            &DatabaseConfig::default(),
            &tmp.path().join("snapshots"),
        )
        .await
        .unwrap();
        let network_slot_migration = pools
            .read()
            .query_one_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "SELECT version FROM seaql_migrations WHERE version = ?",
                [schema_metadata::SANDBOX_NETWORK_SLOT_MIGRATION_ID.into()],
            ))
            .await
            .unwrap();
        let network_slot_column = pools
            .read()
            .query_one_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT name FROM pragma_table_info('sandbox') WHERE name = 'network_slot'"
                    .to_owned(),
            ))
            .await
            .unwrap();

        assert!(network_slot_migration.is_some());
        assert!(network_slot_column.is_some());
    }

    #[tokio::test]
    async fn test_connect_and_migrate_accepts_equal_migration_timestamps() {
        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path().join("db");
        let database = DatabaseConfig::default();

        let pools = connect_and_migrate(&db_dir, &database, &tmp.path().join("snapshots"))
            .await
            .unwrap();
        pools
            .write()
            .inner()
            .execute_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "UPDATE seaql_migrations SET applied_at = 1",
            ))
            .await
            .unwrap();
        drop(pools);

        // Reopening must use the canonical metadata order rather than sorting equal timestamps by
        // their backdated migration names.
        connect_and_migrate(&db_dir, &database, &tmp.path().join("snapshots"))
            .await
            .unwrap();
    }

    #[test]
    fn test_startup_refuses_incomplete_self_downgrade_before_database_open() {
        let temp = tempfile::tempdir().unwrap();
        let db_dir = temp.path().join("db");
        let operation = db_dir.join("self-downgrade/op-1");
        std::fs::create_dir_all(&operation).unwrap();
        std::fs::write(
            operation.join("journal.json"),
            br#"{"phase":"database_reverted"}"#,
        )
        .unwrap();

        let error = refuse_incomplete_self_downgrade(&db_dir).unwrap_err();

        assert!(
            error
                .to_string()
                .contains("self_downgrade_recovery_required")
        );
        assert!(!db_dir.join(microsandbox_utils::DB_FILENAME).exists());
    }

    #[tokio::test]
    async fn test_connect_and_migrate_recovers_from_partial_storage_migration() {
        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path().join("db");
        tokio::fs::create_dir_all(&db_dir).await.unwrap();

        let db_path = db_dir.join(microsandbox_utils::DB_FILENAME);
        let db_url = format!("sqlite://{}?mode=rwc", db_path.display());

        let conn = Database::connect(&db_url).await.unwrap();

        conn.execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "PRAGMA foreign_keys = ON;",
        ))
        .await
        .unwrap();

        // Apply only migrations 1 and 2 so migration 3 is still pending.
        Migrator::up(&conn, Some(2)).await.unwrap();

        // Simulate a half-applied migration 3.
        conn.execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "CREATE TABLE IF NOT EXISTS volume (
                id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                quota_mib INTEGER,
                size_bytes BIGINT,
                labels TEXT,
                created_at DATETIME,
                updated_at DATETIME
            )",
        ))
        .await
        .unwrap();

        conn.execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "CREATE TABLE IF NOT EXISTS snapshot (
                id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                sandbox_id INTEGER,
                size_bytes BIGINT,
                description TEXT,
                created_at DATETIME,
                FOREIGN KEY (sandbox_id) REFERENCES sandbox(id) ON DELETE SET NULL
            )",
        ))
        .await
        .unwrap();

        conn.execute_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "CREATE UNIQUE INDEX idx_snapshots_name_sandbox_unique ON snapshot (name, sandbox_id)",
        ))
        .await
        .unwrap();

        drop(conn);

        let database = DatabaseConfig::default();
        let recovered = connect_and_migrate(&db_dir, &database, &tmp.path().join("snapshots"))
            .await
            .unwrap();

        let migration_row_count = recovered
            .read()
            .query_one_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT COUNT(*) FROM seaql_migrations WHERE version = 'm20260305_000003_create_storage_tables'",
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get_by_index::<i64>(0)
            .unwrap();
        assert_eq!(migration_row_count, 1);
    }

    /// Regression test for Defect 1: under `with_backend(custom_local, ...)`,
    /// volume FS ops must route to the custom backend's `volumes_dir`, not
    /// the resolved default's.
    ///
    /// Pre-fix, `volume::fs::local::*` reached into `LocalContext::ambient()`
    /// so a `with_backend` scope would write the DB row to the custom but
    /// route filesystem ops to the ambient default. Two backends with
    /// distinct `volumes_dir`s make the leak observable: writes through B's
    /// trait impl must land under B's `volumes_dir`, not under A's.
    #[tokio::test]
    async fn with_backend_scope_isolates_volume_fs_paths() {
        let home_a = tempfile::tempdir().unwrap();
        let home_b = tempfile::tempdir().unwrap();

        let backend_a: Arc<dyn Context> = Arc::new(
            LocalContext::builder()
                .config_path(home_a.path().join("config.json"))
                .managed_config_path(home_a.path().join("managed.json"))
                .home(home_a.path())
                .build()
                .unwrap(),
        );
        let backend_b: Arc<dyn Context> = Arc::new(
            LocalContext::builder()
                .config_path(home_b.path().join("config.json"))
                .managed_config_path(home_b.path().join("managed.json"))
                .home(home_b.path())
                .build()
                .unwrap(),
        );

        // Create the volume in backend B only.
        backend_b
            .volume_ops()
            .create(
                backend_b.clone(),
                VolumeConfig {
                    name: "vol".into(),
                    kind: crate::volume::VolumeKind::Directory,
                    quota_mib: None,
                    capacity_mib: None,
                    labels: Vec::new(),
                },
            )
            .await
            .unwrap();

        // Inside a `with_backend(B)` scope, write a file through B's trait.
        // Without the fix, `fs_write` would re-resolve via the ambient
        // `LocalContext` and write to A (or to the global ambient).
        let backend_b_clone = backend_b.clone();
        async {
            let _unrelated_context: std::sync::Arc<dyn crate::Context> = backend_a.clone();

            backend_b_clone
                .volume_ops()
                .fs_write("vol", "hello.txt", b"world".to_vec())
                .await
                .unwrap();
        }
        .await;

        // Expect the file under B's volumes_dir, not A's.
        let expected_path = backend_b
            .as_local()
            .unwrap()
            .volume_path("vol")
            .join("hello.txt");
        let unexpected_path = backend_a
            .as_local()
            .unwrap()
            .volumes_dir()
            .join("vol")
            .join("hello.txt");

        let contents = tokio::fs::read_to_string(&expected_path)
            .await
            .expect("file should exist under backend B's volumes_dir");
        assert_eq!(contents, "world");
        assert!(
            !unexpected_path.exists(),
            "file must NOT appear under backend A's volumes_dir; \
             ambient() leak regressed"
        );
    }

    #[test]
    fn managed_file_enforces_policy_and_errors_reach_backend_construction() {
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("config.json");
        let managed = dir.path().join("managed.json");
        std::fs::write(&user, r#"{"sandbox_defaults":{"cpus":3}}"#).unwrap();
        let build = || {
            LocalContext::builder()
                .config_path(&user)
                .managed_config_path(&managed)
                .default_cpus(4)
                .build()
        };

        // A missing policy is unmanaged. Reading the same file later must enforce it.
        assert_eq!(build().unwrap().config().sandbox_defaults.cpus, 4);
        std::fs::write(&managed, r#"{"overrides":{"sandbox_defaults":{"cpus":2}}}"#).unwrap();
        assert_eq!(build().unwrap().config().sandbox_defaults.cpus, 2);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            for path in [managed.as_path(), dir.path()] {
                let original = std::fs::metadata(path).unwrap().permissions();
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o777)).unwrap();
                let result = build();
                std::fs::set_permissions(path, original).unwrap();
                let error = result.err().expect("unsafe policy must block construction");
                assert!(
                    error
                        .to_string()
                        .contains("unsafe managed config permissions")
                );
                assert!(error.to_string().contains(&path.display().to_string()));
            }
        }

        for raw in [
            "not json",
            r#"{"version":2}"#,
            r#"{"overrides":{"sandbox_defaults":{"placement_profile":"missing"}}}"#,
        ] {
            std::fs::write(&managed, raw).unwrap();
            assert!(build().is_err(), "accepted {raw}");
        }
        std::fs::remove_file(&managed).unwrap();
        std::fs::create_dir(&managed).unwrap();
        assert!(
            build().is_err(),
            "an unreadable policy must fail construction"
        );
    }

    #[test_utils::msb_test]
    async fn live_managed_files_control_creation_and_preserve_existing_sandboxes() {
        use futures::FutureExt;
        #[cfg(all(unix, feature = "net"))]
        use futures::StreamExt;
        #[cfg(all(unix, feature = "net"))]
        use microsandbox_network::policy::{Action, NetworkPolicy};

        let supports_events = cfg!(all(unix, feature = "net"));

        let binary =
            PathBuf::from(std::env::var_os("MSB_PATH").expect("explicit candidate runtime"));
        let firmware = std::env::var_os("MSB_LIBKRUNFW_PATH").map(PathBuf::from);
        // Retain the directory if cleanup fails, rather than deleting a live VM's disks.
        let temporary = if cfg!(windows) {
            std::env::temp_dir()
        } else {
            PathBuf::from("/tmp")
        };
        let root = tempfile::Builder::new()
            .prefix("msb-policy-")
            .tempdir_in(temporary)
            .unwrap()
            .keep();
        let user = root.join("config.json");
        let managed = root.join("managed.json");
        std::fs::write(
            &user,
            serde_json::to_vec(&serde_json::json!({
                "paths": {"msb": binary, "libkrunfw": firmware},
                "runtime": {"block_writeback": {"mode": "off"}},
                "sandbox_defaults": {"cpus": 3, "memory_mib": 512, "workdir": "/",
                    "events": {"record": if supports_events { vec!["network"] } else { vec![] }}}
            }))
            .unwrap(),
        )
        .unwrap();
        let policy = |cpus, memory, require_recording| {
            let mut defaults = serde_json::json!({
                "cpus": cpus, "memory_mib": memory, "workdir": "/tmp"
            });
            if supports_events && require_recording {
                defaults["events"]["record"] = serde_json::json!([
                    {"category": "network", "kind": "dns", "outcomes": ["allowed"], "directions": ["egress"]},
                    {"category": "network", "kind": "secret", "outcomes": ["blocked"]},
                ]);
            }
            std::fs::write(
                &managed,
                serde_json::to_vec(&serde_json::json!({
                    "version": 1,
                    "overrides": {"sandbox_defaults": defaults}
                }))
                .unwrap(),
            )
            .unwrap();
        };
        let build = || -> Arc<dyn Context> {
            Arc::new(
                LocalContext::builder()
                    .config_path(&user)
                    .managed_config_path(&managed)
                    .home(root.join("home"))
                    .default_cpus(4)
                    .build()
                    .unwrap(),
            )
        };
        let request = |context: &dyn crate::Context, name| {
            let builder = context
                .sandboxes()
                .builder(name)
                .image("ghcr.io/superradcompany/ci/alpine")
                .cpus(8)
                .memory(768u32)
                .workdir("/")
                .disable_event_recording()
                .max_duration(std::time::Duration::from_secs(120));
            #[cfg(all(unix, feature = "net"))]
            let builder = builder
                .network(|network| {
                    let policy = NetworkPolicy::builder()
                        .default_egress(Action::Allow)
                        .build()
                        .unwrap();
                    network.policy(policy)
                })
                .secret(|secret| {
                    secret
                        .env("MANAGED_POLICY_TOKEN")
                        .placeholder("$MANAGED_POLICY_TOKEN")
                        .value("managed-policy-test-value")
                        .allow("other.invalid")
                        .require_tls_identity(false)
                        .violation_action(microsandbox_types::SecretViolationAction::Block)
                });
            builder
        };
        #[cfg(all(unix, feature = "net"))]
        async fn recorded_policy_events(sandbox: &crate::Sandbox) -> (bool, bool) {
            let name = "host.microsandbox.internal";
            let lookup = sandbox.exec("nslookup", ["-type=A", name]).await.unwrap();
            assert!(lookup.status().success, "{lookup:?}");

            let origin = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{name}:{}/", origin.local_addr().unwrap().port());
            let request = sandbox
                .exec(
                    "wget",
                    [
                        "-T",
                        "3",
                        "-qO-",
                        "--header",
                        "Authorization: Bearer $MANAGED_POLICY_TOKEN",
                        &url,
                    ],
                )
                .await
                .unwrap();
            assert!(!request.status().success, "{request:?}");

            let options = crate::logs::EventStreamOptions::default();
            let mut events = sandbox.event_stream(&options).await.unwrap();
            let mut dns = false;
            let mut secret = false;
            while let Some(event) = events.next().await {
                let event = event.unwrap();
                let details = event.json_details().unwrap();
                match (event.kind(), event.outcome()) {
                    ("dns", "allowed") => dns |= details["destination"] == name,
                    ("secret", "blocked") => {
                        secret |= details["secret_env_var"] == "MANAGED_POLICY_TOKEN"
                    }
                    decision => panic!("unexpected managed policy event: {decision:?}"),
                }
            }
            (dns, secret)
        }

        policy(1, 256, false);
        let captured = build();
        let result = std::panic::AssertUnwindSafe(async {
            let first = async {
                let destination: std::sync::Arc<dyn crate::Context> = captured.clone();
                request(destination.as_ref(), "policy-first").create().await
            }
            .await
            .unwrap();
            assert_eq!(
                first
                    .config()
                    .await
                    .unwrap()
                    .local_spec()
                    .unwrap()
                    .resources
                    .cpus,
                1
            );
            assert_eq!(
                first
                    .config()
                    .await
                    .unwrap()
                    .local_spec()
                    .unwrap()
                    .resources
                    .memory_mib,
                256
            );
            let output = first.exec("sh", ["-c", "nproc; pwd"]).await.unwrap();
            assert!(output.status().success);
            assert_eq!(output.stdout().unwrap().trim(), "1\n/tmp");
            #[cfg(all(unix, feature = "net"))]
            assert_eq!(recorded_policy_events(&first).await, (false, false));
            first.stop().await.unwrap();

            policy(2, 384, true);
            let retained = async {
                let destination: std::sync::Arc<dyn crate::Context> = captured.clone();
                request(destination.as_ref(), "policy-retained")
                    .create()
                    .await
            }
            .await
            .unwrap();
            assert_eq!(
                retained
                    .config()
                    .await
                    .unwrap()
                    .local_spec()
                    .unwrap()
                    .resources
                    .cpus,
                1
            );
            retained.stop().await.unwrap();

            let updated = build();
            let fresh = async {
                let destination: std::sync::Arc<dyn crate::Context> = updated.clone();
                request(destination.as_ref(), "policy-fresh").create().await
            }
            .await
            .unwrap();
            assert_eq!(
                fresh
                    .config()
                    .await
                    .unwrap()
                    .local_spec()
                    .unwrap()
                    .resources
                    .cpus,
                2
            );
            assert_eq!(
                fresh
                    .config()
                    .await
                    .unwrap()
                    .local_spec()
                    .unwrap()
                    .resources
                    .memory_mib,
                384
            );
            #[cfg(all(unix, feature = "net"))]
            assert_eq!(recorded_policy_events(&fresh).await, (true, true));
            fresh.stop().await.unwrap();

            // Restart keeps the saved resources and applies the managed recording policy.
            let handle = async {
                let destination: std::sync::Arc<dyn crate::Context> = updated.clone();
                destination
                    .sandbox_ops()
                    .get(destination.clone(), "policy-first")
                    .await
            }
            .await
            .unwrap();
            assert_eq!(handle.config().unwrap().spec.resources.cpus, 1);
            let restarted = handle.start().await.unwrap();
            let output = restarted
                .exec("nproc", std::iter::empty::<&str>())
                .await
                .unwrap();
            assert!(output.status().success);
            assert_eq!(output.stdout().unwrap().trim(), "1");
            #[cfg(all(unix, feature = "net"))]
            {
                let local = updated.as_local().unwrap();
                let running = handle.refresh().await.unwrap();
                let saved = running.config().unwrap();
                let active = running.active_config().unwrap().unwrap();
                let selectors = local.config_sources().event_selectors(&saved).unwrap();
                assert_eq!(saved.spec.events.record.as_deref(), Some(&[][..]));
                assert_eq!(active.spec.events.record.as_deref(), Some(selectors));

                let directory = local.sandboxes_dir().join(running.name());
                let journal = RetentionJournal::read(&directory).unwrap().unwrap();
                let active_json =
                    serde_json::from_str(running.active_config_json().unwrap()).unwrap();
                let retained = journal.current(&journal.owner).unwrap();
                assert!(retained.source.as_ref() == Some(&active_json));
                assert_eq!(recorded_policy_events(&restarted).await, (true, true));

                running
                    .modify()
                    .label("team", "platform")
                    .apply()
                    .await
                    .unwrap();
                let edited = running.refresh().await.unwrap();
                let active = edited.active_config().unwrap().unwrap();
                let saved = edited.config().unwrap();
                assert_eq!(
                    active.spec.labels.get("team").map(String::as_str),
                    Some("platform")
                );
                assert_eq!(saved.spec.events.record.as_deref(), Some(&[][..]));
                assert_eq!(active.spec.events.record.as_deref(), Some(selectors));

                let journal = RetentionJournal::read(&directory).unwrap().unwrap();
                let active_json =
                    serde_json::from_str(edited.active_config_json().unwrap()).unwrap();
                let retained = journal.current(&journal.owner).unwrap();
                assert!(retained.source.as_ref() == Some(&active_json));

                // A saved setting overridden by managed policy can be edited without rebooting.
                edited
                    .modify()
                    .record_events([crate::logs::EventCategory::Network])
                    .apply()
                    .await
                    .unwrap();
                edited
                    .modify()
                    .disable_event_recording()
                    .restart()
                    .apply()
                    .await
                    .unwrap();
                let disabled = edited.refresh().await.unwrap();
                assert_eq!(
                    disabled.config().unwrap().spec.events.record.as_deref(),
                    Some(&[][..])
                );
                assert!(disabled.active_config_json() == edited.active_config_json());
                let after_edit = RetentionJournal::read(&directory).unwrap().unwrap();
                assert_eq!(after_edit.owner.run_id, journal.owner.run_id);

                if let Some(older) = std::env::var_os("MSB_TEST_OLDER_EVENT_RUNTIME") {
                    std::fs::write(
                        &managed,
                        serde_json::to_vec(&serde_json::json!({
                            "overrides": {
                                "paths": {"msb": PathBuf::from(older), "libkrunfw": firmware},
                                "sandbox_defaults": {"events": {"record": ["network"]}}
                            }
                        }))
                        .unwrap(),
                    )
                    .unwrap();
                    let older = build();
                    let existing = older
                        .sandbox_ops()
                        .get(older.clone(), "policy-first")
                        .await
                        .unwrap();
                    let error = existing
                        .modify()
                        .max_cpus(2)
                        .restart()
                        .apply()
                        .await
                        .expect_err("a restart-backed modification requires recording support");
                    assert!(
                        error.to_string().contains("network policy event recording"),
                        "{error}"
                    );
                    assert_eq!(
                        restarted.status().await.unwrap(),
                        crate::sandbox::SandboxStatus::Running
                    );
                    let result = restarted
                        .exec("true", std::iter::empty::<&str>())
                        .await
                        .unwrap();
                    assert!(result.status().success);

                    let error = existing
                        .restart()
                        .await
                        .err()
                        .expect("the older runtime cannot record events");
                    assert!(
                        error.to_string().contains("network policy event recording"),
                        "{error}"
                    );
                    let result = restarted
                        .exec("true", std::iter::empty::<&str>())
                        .await
                        .unwrap();
                    assert!(result.status().success);
                }
            }
            restarted.stop().await.unwrap();
        })
        .catch_unwind()
        .await;
        async {
            let destination: std::sync::Arc<dyn crate::Context> = captured;

            for name in ["policy-first", "policy-retained", "policy-fresh"] {
                match destination
                    .sandbox_ops()
                    .get(destination.clone(), name)
                    .await
                {
                    Ok(handle) => {
                        let _ = handle.stop().await;
                        handle.remove().await.unwrap();
                    }
                    Err(crate::MicrosandboxError::SandboxNotFound(_)) => {}
                    Err(error) => panic!(
                        "policy fixture cleanup failed at {}: {error}",
                        root.display()
                    ),
                }
            }
        }
        .await;
        std::fs::remove_dir_all(&root).unwrap();
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    #[test]
    fn explicit_config_path_ignores_invalid_environment_config() {
        let _env_guard = crate::test_support::lock_env();
        let temp = tempfile::tempdir().unwrap();
        let invalid = temp.path().join("invalid.json");
        let configured = temp.path().join("config.json");
        std::fs::write(&invalid, "not json").unwrap();
        std::fs::write(&configured, r#"{"sandbox_defaults":{"cpus":3}}"#).unwrap();
        let previous = std::env::var_os("MSB_CONFIG_PATH");
        let _restore = scopeguard::guard(previous, |previous| {
            // SAFETY: the shared environment lock remains held during restoration.
            unsafe {
                match previous {
                    Some(value) => std::env::set_var("MSB_CONFIG_PATH", value),
                    None => std::env::remove_var("MSB_CONFIG_PATH"),
                }
            }
        });
        // SAFETY: environment-dependent SDK tests hold the shared lock.
        unsafe { std::env::set_var("MSB_CONFIG_PATH", &invalid) };
        assert!(LocalContext::lazy().is_err());
        let backend = LocalContext::builder()
            .config_path(&configured)
            .managed_config_path(configured.with_file_name("managed.json"))
            .build()
            .unwrap();
        assert_eq!(backend.config().sandbox_defaults.cpus, 3);
        assert!(backend.inner.db.get().is_none());
    }

    #[test]
    fn local_construction_checks_final_policy_without_creating_home_or_database() {
        let _env_guard = crate::test_support::lock_env();
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("runtime");
        let user = dir.path().join("config.json");
        let managed = dir.path().join("managed.json");
        for (ordinary, enforced, builder_policy, allowed) in [
            (
                r#"{"allowed_backends":["cloud"]}"#,
                r#"{"overrides":{}}"#,
                None,
                false,
            ),
            (
                r#"{"allowed_backends":["local"]}"#,
                r#"{"overrides":{"allowed_backends":["cloud"]}}"#,
                None,
                false,
            ),
            (
                r#"{"allowed_backends":[]}"#,
                r#"{"overrides":{}}"#,
                None,
                false,
            ),
            (
                "{}",
                r#"{"overrides":{}}"#,
                Some(vec![ContextKind::Remote]),
                false,
            ),
            (
                "{}",
                r#"{"overrides":{"allowed_backends":["local"]}}"#,
                Some(vec![ContextKind::Remote]),
                true,
            ),
        ] {
            std::fs::write(&user, ordinary).unwrap();
            std::fs::write(&managed, enforced).unwrap();
            let mut builder = LocalContext::builder()
                .config_path(&user)
                .managed_config_path(&managed)
                .home(&home);
            if let Some(policy) = builder_policy {
                builder.config.allowed_backends_mut(policy);
            }

            let result = builder.build();
            if allowed {
                assert!(result.unwrap().inner.db.get().is_none());
            } else {
                let error = result.err().unwrap();
                assert!(
                    error.to_string().contains("allowed_backends")
                        || error.to_string().contains("allowed backends")
                );
            }
            assert!(!home.exists());
        }
    }

    #[test]
    fn build_rejects_invalid_persisted_config() {
        let temp = tempfile::tempdir().unwrap();
        let config_path = temp.path().join("config.json");
        std::fs::write(&config_path, "not json").unwrap();
        let result = LocalContext::builder()
            .config_path(&config_path)
            .managed_config_path(config_path.with_file_name("managed.json"))
            .build();

        let error = match result {
            Ok(_) => panic!("invalid persisted config must fail lazy construction"),
            Err(error) => error,
        };
        assert!(matches!(error, MicrosandboxError::InvalidConfig(_)));
    }

    #[test]
    fn constructing_a_replacement_reads_new_config_and_keeps_database_lazy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let home = dir.path().join("not-created");
        let write_config = |cpus| {
            std::fs::write(
                &path,
                serde_json::to_vec(&serde_json::json!({
                    "home": home, "sandbox_defaults": {"cpus": cpus}
                }))
                .unwrap(),
            )
            .unwrap();
        };
        write_config(2);
        let original = LocalContext::builder()
            .config_path(&path)
            .managed_config_path(path.with_file_name("managed.json"))
            .build();
        write_config(4);
        let replacement = LocalContext::builder()
            .config_path(&path)
            .managed_config_path(path.with_file_name("managed.json"))
            .build();
        std::fs::write(&path, "invalid").unwrap();
        let invalid_replacement = LocalContext::builder()
            .config_path(&path)
            .managed_config_path(path.with_file_name("managed.json"))
            .build();
        let original = original.unwrap();
        let replacement = replacement.unwrap();
        assert_eq!(original.config().sandbox_defaults.cpus, 2);
        assert_eq!(replacement.config().sandbox_defaults.cpus, 4);
        assert!(invalid_replacement.is_err());
        assert!(original.inner.db.get().is_none());
        assert!(replacement.inner.db.get().is_none());
        assert!(!home.exists());
    }

    /// The public builder preserves persisted fields that it does not override.
    #[test]
    fn builder_merge_preserves_persisted_fields_when_not_overridden() {
        let temp = tempfile::tempdir().unwrap();
        let config_path = temp.path().join("config.json");
        let base = GlobalConfig {
            log_level: Some(microsandbox_runtime::logging::LogLevel::Debug),
            deployment_profile: Some(DeploymentProfile::MultiTenant),
            database: DatabaseConfig {
                url: None,
                max_connections: 9,
                connect_timeout_secs: 17,
                busy_timeout_secs: 23,
            },
            sandbox_defaults: crate::config::SandboxDefaults {
                cpus: 4,
                memory_mib: 2048,
                cpu_placement: microsandbox_types::CpuPlacement::Spread,
                placement_profile: None,
                thp: microsandbox_types::TransparentHugePagePolicy::Always,
                nested_virt: None,
                oci: crate::config::OciSandboxDefaults::default(),
                events: Default::default(),
                shell: "/bin/zsh".into(),
                workdir: Some("/work".into()),
                outbound_proxy: None,
                metrics_sample_interval_ms: NonZero::new(750),
                disable_metrics_sample: true,
            },
            ..Default::default()
        };

        std::fs::write(&config_path, serde_json::to_vec(&base).unwrap()).unwrap();
        let result = LocalContext::builder()
            .config_path(&config_path)
            .managed_config_path(config_path.with_file_name("managed.json"))
            .default_cpus(2)
            .build();
        let backend = result.unwrap();
        let merged = backend.config();

        // The overridden field reflects the builder.
        assert_eq!(merged.sandbox_defaults.cpus, 2);

        // Everything else must survive from the persisted base.
        assert_eq!(merged.sandbox_defaults.memory_mib, 2048);
        assert_eq!(merged.sandbox_defaults.shell, "/bin/zsh");
        assert_eq!(merged.sandbox_defaults.workdir, Some("/work".into()));
        assert_eq!(
            merged.sandbox_defaults.metrics_sample_interval_ms,
            NonZero::new(750)
        );
        assert!(merged.sandbox_defaults.disable_metrics_sample);

        assert_eq!(merged.database.max_connections, 9);
        assert_eq!(merged.database.connect_timeout_secs, 17);
        assert_eq!(merged.database.busy_timeout_secs, 23);

        assert_eq!(
            merged.log_level,
            Some(microsandbox_runtime::logging::LogLevel::Debug)
        );
        assert_eq!(
            merged.deployment_profile,
            Some(DeploymentProfile::MultiTenant)
        );
    }

    #[test]
    fn builder_deployment_profile_overrides_persisted_policy() {
        let temp = tempfile::tempdir().unwrap();
        let config_path = temp.path().join("config.json");
        let base = GlobalConfig {
            deployment_profile: Some(DeploymentProfile::SingleTenant),
            ..Default::default()
        };

        std::fs::write(&config_path, serde_json::to_vec(&base).unwrap()).unwrap();
        let result = LocalContext::builder()
            .config_path(&config_path)
            .managed_config_path(config_path.with_file_name("managed.json"))
            .deployment_profile(DeploymentProfile::MultiTenant)
            .build();
        let backend = result.unwrap();
        let merged = backend.config();

        assert_eq!(
            merged.deployment_profile,
            Some(DeploymentProfile::MultiTenant)
        );
    }

    #[test]
    fn builder_ssh_inactivity_timeout_overrides_persisted_default() {
        let temp = tempfile::tempdir().unwrap();
        let config_path = temp.path().join("config.json");
        let base = GlobalConfig {
            ssh: crate::config::SshConfig {
                inactivity_timeout_secs: 1800,
            },
            ..Default::default()
        };

        std::fs::write(&config_path, serde_json::to_vec(&base).unwrap()).unwrap();
        let result = LocalContext::builder()
            .config_path(&config_path)
            .managed_config_path(config_path.with_file_name("managed.json"))
            .ssh_inactivity_timeout_secs(0)
            .build();
        let backend = result.unwrap();
        let merged = backend.config();

        assert_eq!(merged.ssh.inactivity_timeout_secs, 0);
    }
}
