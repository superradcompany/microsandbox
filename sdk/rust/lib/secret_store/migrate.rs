//! Explicit, resumable migration of legacy plaintext sandbox secrets and store-to-store transfers.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::Duration,
};

use chrono::Utc;
use microsandbox_db::{
    DbReadConnection, DbWriteConnection, compat,
    entity::sandbox::{self as sandbox_entity, SandboxStatus},
    private_storage::validate_database_inspection,
};
use microsandbox_types::{OutboundProxy, SecretEntry, SecretSource};
use microsandbox_utils::{DB_FILENAME, DB_SUBDIR, SECRETS_SUBDIR, resolve_home};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DbBackend, EntityTrait, QueryFilter, QueryOrder, Statement,
    sea_query::Expr,
    sqlx::{self, Connection, Row, SqliteConnection, sqlite::SqliteConnectOptions},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::task;
use zeroize::Zeroizing;

use super::{
    backend::{SecretNamespace, SecretStore, SecretStoreMode},
    managed::{
        LocalManagedSecrets, StagedManagedSecrets, existing_owner_uuid, format_managed_reference,
        random_uuid_v4,
    },
};
use crate::{
    MicrosandboxError, MicrosandboxResult,
    config::{GlobalConfigPatch, layers::BackendConfig},
    context::{LocalContext, local::RETAINED_SANDBOX_PREFIX},
    sandbox::SandboxConfig,
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Options controlling [`LocalContext::migrate_secrets`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecretMigrationOptions {
    /// Migrate only the named sandbox when set; otherwise scan the entire local catalog.
    pub sandbox: Option<String>,

    /// Explicit target store (`keyring` or `file`).
    ///
    /// When `None`, uses the active process store (`MSB_SECRET_STORE`, `config.json`, or default
    /// `keyring`) and converts legacy inline plaintext secrets only. When `Some(mode)`, converts
    /// legacy inline plaintext secrets into `mode` and copies sandbox-referenced store entries from
    /// the alternate store into `mode` without modifying `config.json`. Source entries are kept
    /// intact unless [`Self::prune_source`] is also enabled.
    pub to: Option<SecretStoreMode>,

    /// Inspect eligible sandboxes without modifying catalog rows, permissions, or secret stores.
    ///
    /// Note that SQLite may create temporary `-shm`/`-wal` read-lock sidecars when inspecting a
    /// WAL-mode database.
    pub dry_run: bool,

    /// Remove verified `msb-managed/` copies from the source store after a clean cross-store
    /// migration (`to: Some(...)`).
    ///
    /// Ignored on dry runs; skipped if any scanned sandbox fails or is skipped. Never removes
    /// user-owned references outside the `msb-managed/` namespace.
    pub prune_source: bool,
}

/// Summary of legacy plaintext sandbox secrets found by a read-only local catalog scan.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacySecretInventory {
    /// Number of sandboxes still containing legacy plaintext secrets or stale plaintext overrides.
    pub sandboxes: usize,

    /// Total distinct legacy plaintext secret entries across those sandboxes.
    pub secrets: usize,
}

/// Outcome of migrating secrets for a single sandbox row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretMigrationStatus {
    /// Legacy plaintext or store-backed secrets were migrated (or would be migrated in dry-run mode).
    Migrated,

    /// No secrets needed migration or transfer on this row.
    Unchanged,

    /// Row changed concurrently or was starting during migration; newly written entries were rolled back.
    Skipped,

    /// Row could not be parsed, staged, or transferred; SQLite was left untouched and new writes rolled back.
    Failed,
}

/// Per-sandbox entry in a [`SecretMigrationReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxSecretMigration {
    /// Sandbox name in the local catalog.
    pub name: String,

    /// Outcome for this sandbox row.
    pub status: SecretMigrationStatus,

    /// Distinct secret entries migrated or transferred (or eligible in dry-run mode).
    pub migrated_secrets: usize,

    /// Sorted unique environment variable or credential names migrated or eligible.
    pub env_vars: Vec<String>,

    /// Whether a dead, digest-mismatched `caller_config_overrides` blob with plaintext was cleared.
    pub cleared_stale_overrides: bool,

    /// Human-readable detail when `status` is `skipped` or `failed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Aggregate result of migrating sandbox secrets in a local catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMigrationReport {
    /// Whether this run was a non-mutating preview.
    pub dry_run: bool,

    /// Host secret-store backend selected as the destination (`keyring` or `file`).
    pub store_mode: String,

    /// Whether the catalog database was compacted afterward to reclaim historical pages.
    pub compacted: bool,

    /// Human-readable notice when compaction was deferred (for example while sandboxes are running).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction_message: Option<String>,

    /// Total sandbox rows inspected.
    pub sandboxes_scanned: usize,

    /// Sandboxes migrated (or eligible in dry-run mode).
    pub sandboxes_migrated: usize,

    /// Sandboxes that needed no secret migration or transfer.
    pub sandboxes_unchanged: usize,

    /// Sandboxes skipped due to concurrent catalog changes or active startup.
    pub sandboxes_skipped: usize,

    /// Sandboxes that failed migration without modifying SQLite.
    pub sandboxes_failed: usize,

    /// Total distinct secret entries migrated or transferred (or eligible in dry-run mode).
    pub secrets_migrated: usize,

    /// Number of verified `msb-managed/` entries pruned from the source store (`--prune-source`).
    #[serde(default)]
    pub source_secrets_pruned: usize,

    /// Human-readable notice when source pruning was skipped or partially failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prune_message: Option<String>,

    /// Per-sandbox outcomes in ascending name order.
    pub sandboxes: Vec<SandboxSecretMigration>,
}

struct MigrationRunContext<'a> {
    read_db: &'a DbReadConnection,
    write_db: &'a DbWriteConnection,
    active_mode: SecretStoreMode,
    target_is_active: bool,
    target_store: &'a SecretStore,
    source_store: Option<&'a SecretStore>,
    catalog_uuid: &'a str,
}

struct ReadOnlySandboxRow {
    model: sandbox_entity::Model,
    has_pending_replacement: bool,
    invalid_status: Option<String>,
}

struct PreparedRowMigration {
    config: SandboxConfig,
    config_has_literals: bool,
    active_config: Option<SandboxConfig>,
    active_has_literals: bool,
    overrides_have_literals: bool,
    cleared_stale_overrides: bool,
    env_vars: BTreeSet<String>,
    distinct_literal_count: usize,
    transfer_refs: Vec<TransferCandidate>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TransferCandidate {
    namespace: SecretNamespace,
    reference: String,
    label: String,
}

struct StagedRowUpdate {
    needs_db_update: bool,
    commit_payload: RowCommitPayload,
    staged: StagedManagedSecrets,
    prunable_source_managed: Vec<String>,
    migrated_count: usize,
    env_vars: Vec<String>,
}

struct RowCommitPayload {
    new_config_json: String,
    new_active_json: Option<String>,
    new_overrides_json: Option<String>,
}

enum TransferDisposition {
    TargetOnly,
    MatchingInBoth,
    CopyFromSource(Zeroizing<Vec<u8>>),
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LegacySecretInventory {
    /// Returns true when no legacy plaintext secrets were found.
    pub fn is_empty(&self) -> bool {
        self.sandboxes == 0
    }

    /// Resolve the configured local home without opening or migrating the database, then scan it
    /// strictly read-only for legacy plaintext sandbox secrets.
    ///
    /// Falls back to `MSB_HOME` / default home if configuration files are unreadable so diagnostics
    /// remain usable on broken setups.
    pub async fn scan_configured_local() -> MicrosandboxResult<Self> {
        let home = resolve_configured_local_home();
        Self::scan_home(&home).await
    }

    /// Scan `<home>/db/msb.db` read-only for legacy plaintext sandbox secrets.
    ///
    /// Never modifies catalog rows, runs migrations, or repairs file permissions (SQLite itself
    /// may create temporary read-lock WAL sidecars when inspecting a WAL-mode database).
    pub async fn scan_home(home: &Path) -> MicrosandboxResult<Self> {
        let rows = load_rows_read_only(home, None).await?;
        let mut inventory = Self::default();
        for row in rows {
            if let Ok(Some(prepared)) = prepare_row_migration(&row.model, false, true) {
                inventory.sandboxes += 1;
                inventory.secrets += prepared.distinct_literal_count;
            }
        }

        Ok(inventory)
    }
}

impl SecretMigrationReport {
    fn new(dry_run: bool, store_mode: String, capacity: usize) -> Self {
        Self {
            dry_run,
            store_mode,
            compacted: false,
            compaction_message: None,
            sandboxes_scanned: 0,
            sandboxes_migrated: 0,
            sandboxes_unchanged: 0,
            sandboxes_skipped: 0,
            sandboxes_failed: 0,
            secrets_migrated: 0,
            source_secrets_pruned: 0,
            prune_message: None,
            sandboxes: Vec::with_capacity(capacity),
        }
    }

    /// Returns true if any sandbox row failed migration.
    pub fn has_failures(&self) -> bool {
        self.sandboxes_failed > 0
    }

    /// Returns true if any sandbox row was skipped due to concurrent catalog modification.
    pub fn has_skipped(&self) -> bool {
        self.sandboxes_skipped > 0
    }

    fn record(&mut self, entry: SandboxSecretMigration) {
        self.sandboxes_scanned += 1;
        match entry.status {
            SecretMigrationStatus::Migrated => {
                self.sandboxes_migrated += 1;
                self.secrets_migrated += entry.migrated_secrets;
            }
            SecretMigrationStatus::Unchanged => self.sandboxes_unchanged += 1,
            SecretMigrationStatus::Skipped => self.sandboxes_skipped += 1,
            SecretMigrationStatus::Failed => self.sandboxes_failed += 1,
        }
        self.sandboxes.push(entry);
    }
}

impl SandboxSecretMigration {
    fn unchanged(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: SecretMigrationStatus::Unchanged,
            migrated_secrets: 0,
            env_vars: Vec::new(),
            cleared_stale_overrides: false,
            message: None,
        }
    }

    fn skipped(name: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: SecretMigrationStatus::Skipped,
            migrated_secrets: 0,
            env_vars: Vec::new(),
            cleared_stale_overrides: false,
            message: Some(message.into()),
        }
    }

    fn failed(name: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: SecretMigrationStatus::Failed,
            migrated_secrets: 0,
            env_vars: Vec::new(),
            cleared_stale_overrides: false,
            message: Some(message.into()),
        }
    }

    fn with_env_vars(mut self, env_vars: Vec<String>) -> Self {
        self.env_vars = env_vars;
        self
    }
}

impl PreparedRowMigration {
    fn has_literal_work(&self) -> bool {
        self.config_has_literals
            || self.active_has_literals
            || self.overrides_have_literals
            || self.cleared_stale_overrides
    }
}

impl<'a> LocalManagedSecrets<'a> {
    /// Migrate legacy plaintext secrets persisted in the local catalog into the host secret store,
    /// optionally transferring sandbox-referenced entries to an explicit target backend.
    ///
    /// Acquires each sandbox's shared transition guard and reloads its row before mutating so a
    /// concurrent `Sandbox::start` cannot restore plaintext into `active_config`.
    pub(crate) async fn migrate(
        &self,
        options: &SecretMigrationOptions,
    ) -> MicrosandboxResult<SecretMigrationReport> {
        if options.prune_source && options.to.is_none() {
            return Err(MicrosandboxError::InvalidConfig(
                "pruning source secrets requires an explicit target secret store (`keyring` or `file`)"
                    .to_string(),
            ));
        }

        let home = self.local.config().home();
        let secrets_dir = home.join(SECRETS_SUBDIR);
        let active_status = self.local.secret_store_status()?;
        let target_store = match options.to {
            Some(mode) => {
                if active_status.is_managed() && active_status.mode != mode {
                    let path = active_status
                        .source_path
                        .as_ref()
                        .map(|path| format!(" `{}`", path.display()))
                        .unwrap_or_default();
                    let enforced = active_status.mode;
                    return Err(MicrosandboxError::InvalidConfig(format!(
                        "cannot migrate secrets to `{mode}`: managed policy{path} enforces `{enforced}`"
                    )));
                }
                if options.prune_source && active_status.mode != mode {
                    let active = active_status.mode;
                    let other = mode.other();
                    return Err(MicrosandboxError::InvalidConfig(format!(
                        "cannot prune source secrets from `{other}` while `{active}` is still the active secret store; activate `{mode}` first (via config.json or MSB_SECRET_STORE={mode}) and verify sandboxes before pruning source secrets"
                    )));
                }
                SecretStore::for_mode_with_secrets_dir(mode, secrets_dir.clone())?
            }
            None => {
                SecretStore::for_mode_with_secrets_dir(active_status.mode, secrets_dir.clone())?
            }
        };
        let target_is_active = target_store.mode() == active_status.mode;
        let source_store = options
            .to
            .map(|mode| SecretStore::for_mode_with_secrets_dir(mode.other(), secrets_dir))
            .transpose()?;
        let store_mode = target_store.mode().to_string();

        if options.dry_run {
            let rows = load_rows_read_only(&home, options.sandbox.as_deref()).await?;
            let mut report = SecretMigrationReport::new(true, store_mode, rows.len());

            for row in rows {
                report.record(
                    preview_row_migration(
                        &row,
                        active_status.mode,
                        target_is_active,
                        &target_store,
                        source_store.as_ref(),
                    )
                    .await,
                );
            }

            return Ok(report);
        }

        // When transferring to an inactive store, pre-check read-only before calling `local.db()`
        // so refusing legacy plaintext conversion never initializes or upgrades SQLite first.
        if !target_is_active {
            let preflight_rows = load_rows_read_only(&home, options.sandbox.as_deref()).await?;
            let mut blocked =
                SecretMigrationReport::new(false, store_mode.clone(), preflight_rows.len());
            let mut has_inactive_literal_failure = false;
            for row in &preflight_rows {
                if row.invalid_status.is_none()
                    && !row.has_pending_replacement
                    && row.model.status != SandboxStatus::Starting
                    && let Ok(Some(prepared)) = prepare_row_migration(&row.model, false, true)
                    && prepared.has_literal_work()
                {
                    has_inactive_literal_failure = true;
                    blocked.record(
                        SandboxSecretMigration::failed(
                            &row.model.name,
                            inactive_store_plaintext_error(target_store.mode(), active_status.mode),
                        )
                        .with_env_vars(prepared.env_vars.into_iter().collect()),
                    );
                } else {
                    blocked.record(SandboxSecretMigration::unchanged(&row.model.name));
                }
            }
            if has_inactive_literal_failure || preflight_rows.is_empty() {
                return Ok(blocked);
            }
        }

        let pools = self.local.db().await?;
        let rows = load_candidate_rows(pools.read(), options.sandbox.as_deref()).await?;

        let mut report = SecretMigrationReport::new(false, store_mode, rows.len());

        let catalog_uuid = self.local.catalog_uuid().await?;
        let ctx = MigrationRunContext {
            read_db: pools.read(),
            write_db: pools.write(),
            active_mode: active_status.mode,
            target_is_active,
            target_store: &target_store,
            source_store: source_store.as_ref(),
            catalog_uuid: &catalog_uuid,
        };
        let mut prunable_source_managed = BTreeSet::<String>::new();

        for row in rows {
            let (outcome, row_prunable) = self.migrate_row(&ctx, &row).await;
            prunable_source_managed.extend(row_prunable);
            report.record(outcome);
        }

        if options.prune_source
            && let Some(source) = &source_store
        {
            if report.has_failures() || report.has_skipped() {
                report.prune_message = Some(
                    "skipped pruning source secrets because one or more sandboxes failed or were skipped; rerun migration with source pruning once all rows succeed"
                        .to_string(),
                );
            } else if !prunable_source_managed.is_empty() {
                let (pruned, failure_count) = prune_verified_source_managed(
                    target_store.clone(),
                    source.clone(),
                    prunable_source_managed.into_iter().collect(),
                )
                .await?;
                report.source_secrets_pruned = pruned;
                if failure_count > 0 {
                    report.prune_message = Some(format!(
                        "pruned {pruned} source secret(s), but {failure_count} could not be removed from the {} store; rerun migration with source pruning to retry",
                        source.mode()
                    ));
                }
            }
        }

        if !report.has_failures() {
            match compact_catalog(pools.write()).await {
                Ok(()) => report.compacted = true,
                Err(message) => report.compaction_message = Some(message),
            }
        }

        Ok(report)
    }

    /// Migrate a single sandbox row under its transition guard: skip parked replacement rows and
    /// `Starting` rows, stage and read-back verify target store entries, commit the SQLite update
    /// inside a cancellation-resistant task with compare-and-swap, roll back freshly minted
    /// managed entries on conflict or error, and return verified prunable source managed refs
    /// without deleting them prematurely.
    async fn migrate_row(
        &self,
        ctx: &MigrationRunContext<'_>,
        initial_row: &sandbox_entity::Model,
    ) -> (SandboxSecretMigration, Vec<String>) {
        let MigrationRunContext {
            read_db,
            write_db,
            active_mode,
            target_is_active,
            target_store,
            source_store,
            catalog_uuid,
        } = *ctx;
        let include_transfers = source_store.is_some();

        if initial_row.name.starts_with(RETAINED_SANDBOX_PREFIX) {
            return (
                SandboxSecretMigration::skipped(
                    &initial_row.name,
                    "sandbox is retained for an in-progress replacement; rerun migration after replacement completes",
                ),
                Vec::new(),
            );
        }

        // Hold the sandbox transition guard and reload the row so concurrent starts cannot save a
        // pre-migration plaintext `active_config` after this migration commits.
        let run_dir = self.local.config().run_dir();
        let transition_guard =
            match LocalContext::acquire_sandbox_transition_guard(&run_dir, &initial_row.name).await
            {
                Ok(guard) => guard,
                Err(error) => {
                    return (
                        SandboxSecretMigration::failed(&initial_row.name, error.to_string()),
                        Vec::new(),
                    );
                }
            };

        let row = match sandbox_entity::Entity::find()
            .filter(sandbox_entity::Column::Id.eq(initial_row.id))
            .filter(sandbox_entity::Column::Name.eq(&initial_row.name))
            .one(read_db)
            .await
        {
            Ok(Some(fresh)) => fresh,
            Ok(None) => {
                return (
                    SandboxSecretMigration::skipped(
                        &initial_row.name,
                        "sandbox was removed or replaced concurrently; rerun migration if needed",
                    ),
                    Vec::new(),
                );
            }
            Err(error) => {
                return (
                    SandboxSecretMigration::failed(&initial_row.name, error.to_string()),
                    Vec::new(),
                );
            }
        };

        match LocalContext::has_pending_replacement_for_row(read_db, row.id, &row.name).await {
            Ok(true) => {
                return (
                    SandboxSecretMigration::skipped(
                        row.name,
                        "sandbox has an in-progress replacement; rerun migration after replacement completes",
                    ),
                    Vec::new(),
                );
            }
            Ok(false) => {}
            Err(error) => {
                return (
                    SandboxSecretMigration::failed(row.name, error.to_string()),
                    Vec::new(),
                );
            }
        }

        if row.status == SandboxStatus::Starting {
            return (
                SandboxSecretMigration::skipped(
                    row.name,
                    "sandbox is currently starting; rerun migration after startup completes",
                ),
                Vec::new(),
            );
        }

        let prepared = match prepare_row_migration(&row, include_transfers, false) {
            Ok(Some(prepared)) => prepared,
            Ok(None) => return (SandboxSecretMigration::unchanged(row.name), Vec::new()),
            Err(error) => {
                return (
                    SandboxSecretMigration::failed(row.name, error.to_string()),
                    Vec::new(),
                );
            }
        };

        if !target_is_active && prepared.has_literal_work() {
            return (
                SandboxSecretMigration::failed(
                    row.name,
                    inactive_store_plaintext_error(target_store.mode(), active_mode),
                )
                .with_env_vars(prepared.env_vars.into_iter().collect()),
                Vec::new(),
            );
        }

        let cleared_stale_overrides = prepared.cleared_stale_overrides;

        let update = match stage_and_verify_row(
            target_store.clone(),
            source_store.cloned(),
            catalog_uuid.to_owned(),
            prepared,
            &row,
        )
        .await
        {
            Ok(Some(update)) => update,
            Ok(None) => return (SandboxSecretMigration::unchanged(row.name), Vec::new()),
            Err(error) => {
                return (
                    SandboxSecretMigration::failed(row.name, error.to_string()),
                    Vec::new(),
                );
            }
        };

        let StagedRowUpdate {
            needs_db_update,
            commit_payload,
            mut staged,
            prunable_source_managed,
            migrated_count,
            env_vars,
        } = update;

        if needs_db_update {
            let write_db = write_db.clone();
            let row_for_commit = row.clone();
            match staged
                .commit_with(
                    async move {
                        let _transition_guard = transition_guard;
                        commit_row_cas(&write_db, &row_for_commit, &commit_payload).await
                    },
                    |result| matches!(result, Ok(true)),
                )
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    return (
                        SandboxSecretMigration::skipped(
                            row.name,
                            "sandbox configuration changed concurrently; rerun migration to retry",
                        )
                        .with_env_vars(env_vars),
                        Vec::new(),
                    );
                }
                Err(error) => {
                    return (
                        SandboxSecretMigration::failed(row.name, error.to_string())
                            .with_env_vars(env_vars),
                        Vec::new(),
                    );
                }
            }
        } else {
            staged.disarm();
            match verify_row_unchanged_without_replacement(read_db, &row).await {
                Ok(true) => {}
                Ok(false) => {
                    return (
                        SandboxSecretMigration::skipped(
                            row.name,
                            "sandbox configuration or replacement state changed concurrently; rerun migration to retry",
                        )
                        .with_env_vars(env_vars),
                        Vec::new(),
                    );
                }
                Err(error) => {
                    return (
                        SandboxSecretMigration::failed(row.name, error.to_string())
                            .with_env_vars(env_vars),
                        Vec::new(),
                    );
                }
            }

            if migrated_count == 0 {
                return (
                    SandboxSecretMigration::unchanged(row.name),
                    prunable_source_managed,
                );
            }
        }

        (
            SandboxSecretMigration {
                name: row.name,
                status: SecretMigrationStatus::Migrated,
                migrated_secrets: migrated_count,
                env_vars,
                cleared_stale_overrides,
                message: None,
            },
            prunable_source_managed,
        )
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

fn resolve_configured_local_home() -> std::path::PathBuf {
    BackendConfig::load()
        .and_then(|sources| sources.prepare_for_local_backend(GlobalConfigPatch::new()))
        .map(|sources| sources.resolved_config().home())
        .unwrap_or_else(|_| resolve_home())
}

fn inactive_store_plaintext_error(target: SecretStoreMode, active: SecretStoreMode) -> String {
    format!(
        "cannot convert legacy plaintext secrets into inactive `{target}` store while `{active}` is active; activate `{target}` first (via config.json or MSB_SECRET_STORE={target}) or migrate plaintext into `{active}` before transferring"
    )
}

/// Preview migration and optional store-transfer eligibility for a single row without writing to
/// SQLite or either host secret store.
async fn preview_row_migration(
    read_only: &ReadOnlySandboxRow,
    active_mode: SecretStoreMode,
    target_is_active: bool,
    target_store: &SecretStore,
    source_store: Option<&SecretStore>,
) -> SandboxSecretMigration {
    let row = &read_only.model;
    if let Some(invalid_status) = &read_only.invalid_status {
        return SandboxSecretMigration::failed(&row.name, invalid_status);
    }

    if row.name.starts_with(RETAINED_SANDBOX_PREFIX) || read_only.has_pending_replacement {
        return SandboxSecretMigration::skipped(
            &row.name,
            "sandbox has an in-progress replacement; rerun migration after replacement completes",
        );
    }

    if row.status == SandboxStatus::Starting {
        return SandboxSecretMigration::skipped(
            &row.name,
            "sandbox is currently starting; rerun migration after startup completes",
        );
    }

    let prepared = match prepare_row_migration(row, source_store.is_some(), true) {
        Ok(Some(prepared)) => prepared,
        Ok(None) => return SandboxSecretMigration::unchanged(&row.name),
        Err(error) => return SandboxSecretMigration::failed(&row.name, error.to_string()),
    };

    if !target_is_active && prepared.has_literal_work() {
        return SandboxSecretMigration::failed(
            &row.name,
            inactive_store_plaintext_error(target_store.mode(), active_mode),
        )
        .with_env_vars(prepared.env_vars.into_iter().collect());
    }

    let mut env_vars = prepared.env_vars;
    let mut eligible_count = prepared.distinct_literal_count;

    if let Some(source_store) = source_store.cloned()
        && !prepared.transfer_refs.is_empty()
    {
        let target = target_store.clone();
        let candidates = prepared.transfer_refs;
        let check = task::spawn_blocking(move || {
            let mut to_transfer = Vec::new();
            for candidate in candidates {
                if let TransferDisposition::CopyFromSource(_) =
                    inspect_transfer_candidate(&target, &source_store, &candidate)?
                {
                    to_transfer.push(candidate.label);
                }
            }
            Ok::<_, MicrosandboxError>(to_transfer)
        })
        .await;

        match check {
            Ok(Ok(labels)) => {
                eligible_count += labels.len();
                env_vars.extend(labels);
            }
            Ok(Err(error)) => {
                return SandboxSecretMigration::failed(&row.name, error.to_string())
                    .with_env_vars(env_vars.into_iter().collect());
            }
            Err(error) => {
                return SandboxSecretMigration::failed(
                    &row.name,
                    format!("secret preview task failed: {error}"),
                )
                .with_env_vars(env_vars.into_iter().collect());
            }
        }
    }

    if eligible_count == 0 && !prepared.cleared_stale_overrides {
        return SandboxSecretMigration::unchanged(&row.name);
    }

    SandboxSecretMigration {
        name: row.name.clone(),
        status: SecretMigrationStatus::Migrated,
        migrated_secrets: eligible_count,
        env_vars: env_vars.into_iter().collect(),
        cleared_stale_overrides: prepared.cleared_stale_overrides,
        message: None,
    }
}

/// Open `<home>/db/msb.db` read-only (`read_only(true)`, `create_if_missing(false)`) after
/// private-storage inspection validation, tolerating pre-v0.8 schemas that lack `active_config`,
/// `caller_config_overrides`, or `status` without modifying rows, running migrations, or altering
/// file permissions. SQLite itself may still create temporary `-shm`/`-wal` read-lock sidecars
/// when inspecting a WAL-mode database.
async fn load_rows_read_only(
    home: &Path,
    sandbox_name: Option<&str>,
) -> MicrosandboxResult<Vec<ReadOnlySandboxRow>> {
    let db_path = home.join(DB_SUBDIR).join(DB_FILENAME);
    if !db_path.exists() {
        if let Some(name) = sandbox_name {
            return Err(MicrosandboxError::SandboxNotFound(name.to_string()));
        }
        return Ok(Vec::new());
    }

    let validated = validate_database_inspection(&db_path)?;
    let options = SqliteConnectOptions::new()
        .filename(validated)
        .read_only(true)
        .create_if_missing(false)
        .busy_timeout(Duration::from_secs(2));
    let mut conn = SqliteConnection::connect_with(&options)
        .await
        .map_err(|error| MicrosandboxError::Custom(error.to_string()))?;

    // Execute schema inspection, sandbox query, and replacement ownership queries inside one
    // read transaction so dry-run observes a single consistent snapshot.
    sqlx::query("BEGIN DEFERRED")
        .execute(&mut conn)
        .await
        .map_err(|error| MicrosandboxError::Custom(error.to_string()))?;

    let snapshot = async {
        let columns: BTreeSet<String> = sqlx::query("PRAGMA table_info(sandbox)")
            .fetch_all(&mut conn)
            .await
            .map_err(|error| MicrosandboxError::Custom(error.to_string()))?
            .into_iter()
            .filter_map(|row| row.try_get::<String, _>(1).ok())
            .collect();

        if !columns.contains("config") {
            if let Some(name) = sandbox_name {
                return Err(MicrosandboxError::SandboxNotFound(name.to_string()));
            }
            return Ok(Vec::new());
        }

        let has_status_column = columns.contains("status");
        let id_expr = if columns.contains("id") { "id" } else { "0" };
        let active_expr = if columns.contains("active_config") {
            "active_config"
        } else {
            "NULL"
        };
        let overrides_expr = if columns.contains("caller_config_overrides") {
            "caller_config_overrides"
        } else {
            "NULL"
        };
        let status_expr = if has_status_column { "status" } else { "NULL" };

        let rows = match sandbox_name {
            Some(name) => {
                let sql = format!(
                    "SELECT {id_expr}, name, config, {active_expr}, {overrides_expr}, {status_expr} FROM sandbox WHERE name = ?"
                );
                sqlx::query(sqlx::AssertSqlSafe(sql))
                    .bind(name)
                    .fetch_all(&mut conn)
                    .await
                    .map_err(|error| MicrosandboxError::Custom(error.to_string()))?
            }
            None => {
                let sql = format!(
                    "SELECT {id_expr}, name, config, {active_expr}, {overrides_expr}, {status_expr} FROM sandbox ORDER BY name ASC"
                );
                sqlx::query(sqlx::AssertSqlSafe(sql))
                    .fetch_all(&mut conn)
                    .await
                    .map_err(|error| MicrosandboxError::Custom(error.to_string()))?
            }
        };

        let mut pending_names = BTreeSet::<String>::new();
        let mut pending_ids = BTreeSet::<i32>::new();
        let tables: BTreeSet<String> =
            sqlx::query("SELECT name FROM sqlite_master WHERE type = 'table'")
                .fetch_all(&mut conn)
                .await
                .map_err(|error| MicrosandboxError::Custom(error.to_string()))?
                .into_iter()
                .filter_map(|row| row.try_get::<String, _>(0).ok())
                .collect();

        if tables.contains("sandbox_replacement_storage") {
            for row in sqlx::query("SELECT name FROM sandbox_replacement_storage")
                .fetch_all(&mut conn)
                .await
                .map_err(|error| MicrosandboxError::Custom(error.to_string()))?
            {
                if let Ok(name) = row.try_get::<String, _>(0) {
                    pending_names.insert(name);
                }
            }
        }
        if tables.contains("sandbox_replacement") {
            for row in sqlx::query("SELECT name, original, candidate FROM sandbox_replacement")
                .fetch_all(&mut conn)
                .await
                .map_err(|error| MicrosandboxError::Custom(error.to_string()))?
            {
                if let Ok(name) = row.try_get::<String, _>(0) {
                    pending_names.insert(name);
                }
                if let Ok(original) = row.try_get::<i32, _>(1) {
                    pending_ids.insert(original);
                }
                if let Ok(Some(candidate)) = row.try_get::<Option<i32>, _>(2) {
                    pending_ids.insert(candidate);
                }
            }
        }

        let mut models = Vec::with_capacity(rows.len());
        for row in rows {
            let id: i32 = row.try_get(0).unwrap_or(0);
            let name: String = row
                .try_get(1)
                .map_err(|error| MicrosandboxError::Custom(error.to_string()))?;
            let config: String = row
                .try_get(2)
                .map_err(|error| MicrosandboxError::Custom(error.to_string()))?;
            let active_config: Option<String> = row.try_get(3).ok().flatten();
            let caller_config_overrides: Option<String> = row.try_get(4).ok().flatten();
            let status_raw: Option<String> = row.try_get(5).ok().flatten();
            let (status, invalid_status) =
                match parse_sandbox_status(status_raw.as_deref(), has_status_column) {
                    Ok(status) => (status, None),
                    Err(message) => (SandboxStatus::Stopped, Some(message)),
                };
            let has_pending_replacement = name.starts_with(RETAINED_SANDBOX_PREFIX)
                || pending_names.contains(&name)
                || (id != 0 && pending_ids.contains(&id));

            models.push(ReadOnlySandboxRow {
                model: sandbox_entity::Model {
                    id,
                    name,
                    config,
                    caller_config_overrides,
                    active_config,
                    status,
                    network_slot: None,
                    ephemeral: false,
                    created_at: None,
                    updated_at: None,
                },
                has_pending_replacement,
                invalid_status,
            });
        }

        if let Some(name) = sandbox_name
            && models.is_empty()
        {
            return Err(MicrosandboxError::SandboxNotFound(name.to_string()));
        }

        Ok(models)
    }
    .await;

    let _ = sqlx::query("ROLLBACK").execute(&mut conn).await;
    let _ = conn.close().await;

    snapshot
}

fn parse_sandbox_status(
    raw: Option<&str>,
    has_status_column: bool,
) -> Result<SandboxStatus, String> {
    if !has_status_column {
        return Ok(SandboxStatus::Stopped);
    }
    match raw.map(str::to_ascii_lowercase).as_deref() {
        Some("created") => Ok(SandboxStatus::Created),
        Some("starting") => Ok(SandboxStatus::Starting),
        Some("running") => Ok(SandboxStatus::Running),
        Some("draining") => Ok(SandboxStatus::Draining),
        Some("paused") => Ok(SandboxStatus::Paused),
        Some("stopped") => Ok(SandboxStatus::Stopped),
        Some("crashed") => Ok(SandboxStatus::Crashed),
        _ => Err(format!(
            "unrecognized sandbox status {:?}; cannot determine migration eligibility",
            raw
        )),
    }
}

async fn load_candidate_rows(
    read_db: &DbReadConnection,
    sandbox_name: Option<&str>,
) -> MicrosandboxResult<Vec<sandbox_entity::Model>> {
    if let Some(name) = sandbox_name {
        let row = sandbox_entity::Entity::find()
            .filter(sandbox_entity::Column::Name.eq(name))
            .one(read_db)
            .await?
            .ok_or_else(|| MicrosandboxError::SandboxNotFound(name.to_string()))?;
        return Ok(vec![row]);
    }

    let rows = sandbox_entity::Entity::find()
        .order_by_asc(sandbox_entity::Column::Name)
        .all(read_db)
        .await?;
    Ok(rows)
}

/// Normalize historical saved-config JSON (e.g. v0.6.5 `image.oci`, `vcpus`, `pull_policy`,
/// and v0.5.0 `secrets.entries`) in memory via `microsandbox_db::compat::config::to_current`.
/// Returns `Ok(None)` when the JSON already matches the current schema so callers can reuse
/// exact persisted bytes for `caller_config_overrides` digest verification.
fn convert_legacy_config_json(raw: &str) -> MicrosandboxResult<Option<String>> {
    let mut value: Value = serde_json::from_str(raw)?;
    let original = value.clone();
    compat::config::to_current(&mut value)
        .map_err(|reason| MicrosandboxError::Custom(reason.to_string()))?;
    if value == original {
        Ok(None)
    } else {
        Ok(Some(serde_json::to_string(&value)?))
    }
}

/// Decode a sandbox row's desired config, active config, and caller overrides to determine
/// whether legacy plaintext secrets, stale plaintext overrides, or store-transfer candidates
/// require work. Set `normalize_legacy_schema` on read-only paths that bypassed SeaORM migrations.
fn prepare_row_migration(
    row: &sandbox_entity::Model,
    include_transfers: bool,
    normalize_legacy_schema: bool,
) -> MicrosandboxResult<Option<PreparedRowMigration>> {
    let converted_config = if normalize_legacy_schema {
        convert_legacy_config_json(&row.config)?
    } else {
        None
    };
    let config_json = converted_config.as_deref().unwrap_or(&row.config);
    let config = SandboxConfig::from_stored(config_json, row.caller_config_overrides.as_deref())?;
    let active_config = row
        .active_config
        .as_deref()
        .map(|raw| {
            let converted = if normalize_legacy_schema {
                convert_legacy_config_json(raw)?
            } else {
                None
            };
            let bytes = converted.as_deref().unwrap_or(raw);
            serde_json::from_str::<SandboxConfig>(bytes).map_err(MicrosandboxError::from)
        })
        .transpose()?;

    let cleared_stale_overrides = row.caller_config_overrides.as_deref().is_some_and(|raw| {
        config.caller_config_overrides.is_none() && raw_json_contains_literal_secret(raw)
    });

    let dedup_salt: [u8; 32] = rand::random();
    let mut env_vars = BTreeSet::new();
    let mut distinct_pairs = BTreeSet::<[u8; 32]>::new();

    let config_has_literals = collect_literal_secret_entries(
        config
            .spec
            .network
            .secrets
            .as_ref()
            .map(|secrets| secrets.secrets.as_slice()),
        &dedup_salt,
        &mut env_vars,
        &mut distinct_pairs,
    )?;
    let active_has_literals = collect_literal_secret_entries(
        active_config
            .as_ref()
            .and_then(|active| active.spec.network.secrets.as_ref())
            .map(|secrets| secrets.secrets.as_slice()),
        &dedup_salt,
        &mut env_vars,
        &mut distinct_pairs,
    )?;
    let overrides_have_literals = collect_literal_secret_entries(
        config
            .caller_config_overrides
            .as_ref()
            .and_then(|overrides| overrides.spec.network.secrets.as_ref())
            .and_then(|secrets| secrets.get_secrets())
            .map(Vec::as_slice),
        &dedup_salt,
        &mut env_vars,
        &mut distinct_pairs,
    )?;

    let transfer_refs = if include_transfers {
        collect_transfer_candidates(&config, active_config.as_ref())
    } else {
        Vec::new()
    };

    if distinct_pairs.is_empty() && !cleared_stale_overrides && transfer_refs.is_empty() {
        return Ok(None);
    }

    Ok(Some(PreparedRowMigration {
        config,
        config_has_literals,
        active_config,
        active_has_literals,
        overrides_have_literals,
        cleared_stale_overrides,
        env_vars,
        distinct_literal_count: distinct_pairs.len(),
        transfer_refs,
    }))
}

fn collect_transfer_candidates(
    config: &SandboxConfig,
    active_config: Option<&SandboxConfig>,
) -> Vec<TransferCandidate> {
    let mut by_key = BTreeMap::<(u8, String), TransferCandidate>::new();

    for candidate_cfg in [Some(config), active_config].into_iter().flatten() {
        if let Some(secrets) = &candidate_cfg.spec.network.secrets {
            for entry in &secrets.secrets {
                if let Some(SecretSource::Store { reference }) = &entry.source {
                    insert_transfer_candidate(&mut by_key, reference, &entry.env_var);
                }
            }
        }
        if let Some(proxy) = &candidate_cfg.spec.network.outbound_proxy {
            collect_proxy_transfer_candidate(&mut by_key, proxy);
        }
    }

    if let Some(overrides) = &config.caller_config_overrides {
        if let Some(entries) = overrides
            .spec
            .network
            .secrets
            .as_ref()
            .and_then(|secrets| secrets.get_secrets())
        {
            for entry in entries {
                if let Some(SecretSource::Store { reference }) = &entry.source {
                    insert_transfer_candidate(&mut by_key, reference, &entry.env_var);
                }
            }
        }
        if let Some(Some(proxy)) = &overrides.spec.network.outbound_proxy {
            collect_proxy_transfer_candidate(&mut by_key, proxy);
        }
    }

    by_key.into_values().collect()
}

fn collect_proxy_transfer_candidate(
    by_key: &mut BTreeMap<(u8, String), TransferCandidate>,
    proxy: &OutboundProxy,
) {
    let password = match proxy {
        OutboundProxy::HttpConnect {
            credentials: Some(credentials),
            ..
        } => Some(&credentials.password),
        OutboundProxy::Socks5 {
            credentials: Some(credentials),
            ..
        } => Some(&credentials.password),
        _ => None,
    };

    if let Some(SecretSource::Store { reference }) = password {
        insert_transfer_candidate(by_key, reference, "outbound_proxy");
    }
}

fn insert_transfer_candidate(
    by_key: &mut BTreeMap<(u8, String), TransferCandidate>,
    reference: &str,
    label: &str,
) {
    let namespace = SecretNamespace::for_reference(reference);
    let ns_key = match namespace {
        SecretNamespace::User => 0,
        SecretNamespace::Managed => 1,
    };
    by_key
        .entry((ns_key, reference.to_owned()))
        .or_insert_with(|| TransferCandidate {
            namespace,
            reference: reference.to_owned(),
            label: label.to_owned(),
        });
}

fn collect_literal_secret_entries(
    entries: Option<&[SecretEntry]>,
    dedup_salt: &[u8; 32],
    env_vars: &mut BTreeSet<String>,
    distinct_pairs: &mut BTreeSet<[u8; 32]>,
) -> MicrosandboxResult<bool> {
    let Some(entries) = entries else {
        return Ok(false);
    };

    let mut found = false;
    for entry in entries {
        if entry.value.is_empty() {
            continue;
        }
        if entry.source.is_some() {
            return Err(MicrosandboxError::InvalidConfig(format!(
                "secret {}: value and source are mutually exclusive",
                entry.env_var
            )));
        }

        found = true;
        env_vars.insert(entry.env_var.clone());
        distinct_pairs.insert(secret_pair_fingerprint(
            dedup_salt,
            &entry.env_var,
            entry.value.as_str(),
        ));
    }

    Ok(found)
}

fn secret_pair_fingerprint(salt: &[u8; 32], env_var: &str, value: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(salt);
    hasher.update((env_var.len() as u64).to_le_bytes());
    hasher.update(env_var.as_bytes());
    hasher.update((value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
    hasher.finalize().into()
}

fn raw_json_contains_literal_secret(raw: &str) -> bool {
    let Ok(value) = serde_json::from_str::<Value>(raw) else {
        return false;
    };

    json_value_contains_literal_secret(&value)
}

fn json_value_contains_literal_secret(value: &Value) -> bool {
    match value {
        Value::Object(map) => {
            for key in ["secrets", "entries"] {
                if let Some(Value::Array(entries)) = map.get(key) {
                    for entry in entries {
                        let has_literal = entry
                            .as_object()
                            .and_then(|obj| obj.get("value"))
                            .and_then(Value::as_str)
                            .is_some_and(|val| !val.is_empty());
                        if has_literal {
                            return true;
                        }
                    }
                }
            }

            map.values().any(json_value_contains_literal_secret)
        }
        Value::Array(items) => items.iter().any(json_value_contains_literal_secret),
        _ => false,
    }
}

/// Stage and read-back verify all newly minted `msb-managed/` entries (from legacy plaintext)
/// and any missing `--to` store-transfer entries on a blocking thread.
///
/// Freshly minted managed entries are armed in a [`StagedManagedSecrets`] guard before each write
/// so blocking errors roll back synchronously and async task cancellation cleans them up via
/// `Drop`. Existing `Store` entries transferred during `--to` (including shared user secrets) are
/// intentionally excluded from rollback so a failed or conflicting row cannot delete a secret
/// already referenced by another sandbox or concurrent migration.
async fn stage_and_verify_row(
    target_store: SecretStore,
    source_store: Option<SecretStore>,
    catalog_uuid: String,
    mut prepared: PreparedRowMigration,
    row: &sandbox_entity::Model,
) -> MicrosandboxResult<Option<StagedRowUpdate>> {
    let owner_uuid = existing_owner_uuid(
        &prepared.config,
        prepared.active_config.as_ref(),
        &catalog_uuid,
    )
    .unwrap_or_else(random_uuid_v4);

    let (prepared, staged, prunable_source_managed, env_vars, migrated_count) =
        task::spawn_blocking(move || {
            // Only freshly minted `msb-managed/` entries created from legacy plaintext are armed
            // for rollback. Existing `Store` references transferred during `--to` (especially
            // shared `User` secrets) must never be deleted on rollback, or a failed/conflicting
            // row could delete a secret already owned by another sandbox or concurrent migration.
            let mut staged = StagedManagedSecrets::new(target_store.clone(), Vec::new());
            let mut prunable_source_managed = Vec::<String>::new();
            let dedup_salt: [u8; 32] = rand::random();
            let mut ref_by_pair = BTreeMap::<[u8; 32], String>::new();
            let mut env_vars = prepared.env_vars.clone();
            let mut transferred_count = 0usize;

            let result = (|| -> MicrosandboxResult<()> {
                if prepared.config_has_literals
                    && let Some(secrets) = prepared.config.spec.network.secrets.as_mut()
                {
                    stage_and_verify_entries(
                        &target_store,
                        &catalog_uuid,
                        &owner_uuid,
                        &dedup_salt,
                        &mut secrets.secrets,
                        &mut ref_by_pair,
                        &mut staged,
                    )?;
                }

                if prepared.active_has_literals
                    && let Some(active) = prepared.active_config.as_mut()
                    && let Some(secrets) = active.spec.network.secrets.as_mut()
                {
                    stage_and_verify_entries(
                        &target_store,
                        &catalog_uuid,
                        &owner_uuid,
                        &dedup_salt,
                        &mut secrets.secrets,
                        &mut ref_by_pair,
                        &mut staged,
                    )?;
                }

                if prepared.overrides_have_literals
                    && let Some(overrides) = prepared.config.caller_config_overrides.as_mut()
                    && let Some(secrets_patch) = overrides.spec.network.secrets.as_mut()
                    && let Some(existing) = secrets_patch.get_secrets()
                {
                    let mut updated = existing.to_vec();
                    stage_and_verify_entries(
                        &target_store,
                        &catalog_uuid,
                        &owner_uuid,
                        &dedup_salt,
                        &mut updated,
                        &mut ref_by_pair,
                        &mut staged,
                    )?;
                    *secrets_patch = secrets_patch.clone().replace_secrets(updated);
                }

                if let Some(source) = &source_store {
                    for candidate in &prepared.transfer_refs {
                        match inspect_transfer_candidate(&target_store, source, candidate)? {
                            TransferDisposition::TargetOnly => {}
                            TransferDisposition::MatchingInBoth => {
                                if candidate.namespace == SecretNamespace::Managed {
                                    prunable_source_managed.push(candidate.reference.clone());
                                }
                            }
                            TransferDisposition::CopyFromSource(value) => {
                                // Use atomic create-if-absent so a concurrent destination update
                                // is never silently overwritten.
                                let created = target_store
                                    .set_if_absent(
                                        candidate.namespace,
                                        &candidate.reference,
                                        value.as_slice(),
                                    )
                                    .map_err(|error| {
                                        MicrosandboxError::Custom(format!(
                                            "failed to write `{}` to target {} store: {error}",
                                            candidate.reference,
                                            target_store.mode()
                                        ))
                                    })?;

                                let readback = target_store
                                    .get(candidate.namespace, &candidate.reference)
                                    .map_err(|error| {
                                        MicrosandboxError::Custom(format!(
                                            "failed to verify `{}` in target {} store: {error}",
                                            candidate.reference,
                                            target_store.mode()
                                        ))
                                    })?
                                    .ok_or_else(|| {
                                        MicrosandboxError::Custom(format!(
                                            "transferred secret `{}` was missing on read-back verification",
                                            candidate.reference
                                        ))
                                    })?;
                                validate_secret_bytes(&candidate.reference, readback.as_slice())?;
                                if readback.as_slice() != value.as_slice() {
                                    if !created {
                                        return Err(MicrosandboxError::Custom(format!(
                                            "secret store reference `{}` exists in both {} and {} stores with different values; resolve the conflict before migrating",
                                            candidate.reference,
                                            source.mode(),
                                            target_store.mode()
                                        )));
                                    }
                                    return Err(MicrosandboxError::Custom(format!(
                                        "transferred secret `{}` failed read-back verification",
                                        candidate.reference
                                    )));
                                }

                                if created {
                                    transferred_count += 1;
                                    env_vars.insert(candidate.label.clone());
                                }
                                if candidate.namespace == SecretNamespace::Managed {
                                    prunable_source_managed.push(candidate.reference.clone());
                                }
                            }
                        }
                    }
                }

                Ok(())
            })();

            if let Err(error) = result {
                staged.rollback_sync();
                return Err(error);
            }

            let migrated_count = staged.references().len() + transferred_count;
            Ok((
                prepared,
                staged,
                prunable_source_managed,
                env_vars.into_iter().collect::<Vec<_>>(),
                migrated_count,
            ))
        })
        .await
        .map_err(|error| {
            MicrosandboxError::Runtime(format!("secret migration staging task failed: {error}"))
        })??;

    let needs_db_update = prepared.has_literal_work();

    if !needs_db_update && migrated_count == 0 && prunable_source_managed.is_empty() {
        return Ok(None);
    }

    let new_config_json = if prepared.config_has_literals {
        serde_json::to_string(&prepared.config)?
    } else {
        row.config.clone()
    };

    let new_active_json = if prepared.active_has_literals {
        prepared
            .active_config
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?
    } else {
        row.active_config.clone()
    };

    let new_overrides_json = if prepared.config.caller_config_overrides.is_some()
        && (prepared.config_has_literals || prepared.overrides_have_literals)
    {
        prepared
            .config
            .caller_config_overrides_json(&new_config_json)?
    } else if prepared.cleared_stale_overrides {
        None
    } else {
        row.caller_config_overrides.clone()
    };

    Ok(Some(StagedRowUpdate {
        needs_db_update,
        commit_payload: RowCommitPayload {
            new_config_json,
            new_active_json,
            new_overrides_json,
        },
        staged,
        prunable_source_managed,
        migrated_count,
        env_vars,
    }))
}

fn validate_secret_bytes(reference: &str, bytes: &[u8]) -> MicrosandboxResult<()> {
    SecretStore::decode_utf8_non_empty(reference, bytes)
        .map(|_| ())
        .map_err(MicrosandboxError::Custom)
}

fn inspect_transfer_candidate(
    target_store: &SecretStore,
    source_store: &SecretStore,
    candidate: &TransferCandidate,
) -> MicrosandboxResult<TransferDisposition> {
    let target_value = target_store
        .get(candidate.namespace, &candidate.reference)
        .map_err(|error| {
            MicrosandboxError::Custom(format!(
                "failed to inspect `{}` in target {} store: {error}",
                candidate.reference,
                target_store.mode()
            ))
        })?;
    let source_value = source_store
        .get(candidate.namespace, &candidate.reference)
        .map_err(|error| {
            MicrosandboxError::Custom(format!(
                "failed to inspect `{}` in source {} store: {error}",
                candidate.reference,
                source_store.mode()
            ))
        })?;

    match (target_value, source_value) {
        (Some(target_bytes), Some(source_bytes)) => {
            validate_secret_bytes(&candidate.reference, target_bytes.as_slice())?;
            validate_secret_bytes(&candidate.reference, source_bytes.as_slice())?;
            if target_bytes.as_slice() != source_bytes.as_slice() {
                return Err(MicrosandboxError::Custom(format!(
                    "secret store reference `{}` exists in both {} and {} stores with different values; resolve the conflict before migrating",
                    candidate.reference,
                    source_store.mode(),
                    target_store.mode()
                )));
            }
            Ok(TransferDisposition::MatchingInBoth)
        }
        (Some(target_bytes), None) => {
            validate_secret_bytes(&candidate.reference, target_bytes.as_slice())?;
            Ok(TransferDisposition::TargetOnly)
        }
        (None, Some(source_bytes)) => {
            validate_secret_bytes(&candidate.reference, source_bytes.as_slice())?;
            Ok(TransferDisposition::CopyFromSource(source_bytes))
        }
        (None, None) => Err(MicrosandboxError::Custom(format!(
            "secret store reference `{}` was not found in either {} or {} store",
            candidate.reference,
            target_store.mode(),
            source_store.mode()
        ))),
    }
}

async fn prune_verified_source_managed(
    target_store: SecretStore,
    source_store: SecretStore,
    references: Vec<String>,
) -> MicrosandboxResult<(usize, usize)> {
    task::spawn_blocking(move || {
        let mut pruned = 0usize;
        let mut failures = 0usize;

        for reference in references {
            if !SecretStore::is_managed_reference(&reference) {
                continue;
            }
            let target_value = target_store.get(SecretNamespace::Managed, &reference);
            let source_value = source_store.get(SecretNamespace::Managed, &reference);
            match (target_value, source_value) {
                (Ok(Some(t)), Ok(Some(s))) if t.as_slice() == s.as_slice() => {
                    match source_store.remove(SecretNamespace::Managed, &reference) {
                        Ok(()) => pruned += 1,
                        Err(error) => {
                            failures += 1;
                            tracing::warn!(
                                reference = %reference,
                                store = %source_store.mode(),
                                %error,
                                "failed to prune migrated managed secret from source store"
                            );
                        }
                    }
                }
                (Ok(_), Ok(None)) => {}
                (target_res, source_res) => {
                    failures += 1;
                    tracing::warn!(
                        reference = %reference,
                        target_ok = target_res.is_ok(),
                        source_ok = source_res.is_ok(),
                        "skipping source prune because target verification no longer matches"
                    );
                }
            }
        }

        (pruned, failures)
    })
    .await
    .map_err(|error| {
        MicrosandboxError::Runtime(format!("source secret prune task failed: {error}"))
    })
}

/// Convert inline literal secrets in `entries` into freshly minted `msb-managed/` references,
/// deduplicating identical `(env_var, value)` pairs within the same row via a per-run salted
/// digest, arming each new reference in `staged` before writing, and verifying read-back equality
/// before clearing the in-memory literal.
fn stage_and_verify_entries(
    store: &SecretStore,
    catalog_uuid: &str,
    owner_uuid: &str,
    dedup_salt: &[u8; 32],
    entries: &mut [SecretEntry],
    ref_by_pair: &mut BTreeMap<[u8; 32], String>,
    staged: &mut StagedManagedSecrets,
) -> MicrosandboxResult<()> {
    for entry in entries.iter_mut() {
        if entry.value.is_empty() {
            continue;
        }
        if entry.source.is_some() {
            return Err(MicrosandboxError::InvalidConfig(format!(
                "secret {}: value and source are mutually exclusive",
                entry.env_var
            )));
        }

        let pair = secret_pair_fingerprint(dedup_salt, &entry.env_var, entry.value.as_str());
        if let Some(existing_ref) = ref_by_pair.get(&pair) {
            entry.value = Zeroizing::new(String::new());
            entry.source = Some(SecretSource::store(existing_ref.clone()));
            continue;
        }

        let reference = format_managed_reference(catalog_uuid, owner_uuid, &random_uuid_v4());
        // Track before writing so rollback removes any file left behind if post-publish sync fails.
        staged.push(reference.clone());

        store
            .set(SecretNamespace::Managed, &reference, entry.value.as_bytes())
            .map_err(|error| {
                MicrosandboxError::Custom(format!(
                    "failed to store secret `{}` in host secret store: {error}",
                    entry.env_var
                ))
            })?;

        let readback = store.resolve_reference(&reference).map_err(|error| {
            MicrosandboxError::Custom(format!(
                "failed to verify stored secret `{}` in host secret store: {error}",
                entry.env_var
            ))
        })?;
        if readback.as_str() != entry.value.as_str() {
            return Err(MicrosandboxError::Custom(format!(
                "stored secret `{}` failed read-back verification",
                entry.env_var
            )));
        }

        ref_by_pair.insert(pair, reference.clone());
        entry.value = Zeroizing::new(String::new());
        entry.source = Some(SecretSource::store(reference));
    }

    Ok(())
}

/// Commit migrated config columns in a single transaction only if the sandbox has no pending
/// replacement and `config`, `active_config`, and `caller_config_overrides` still match the exact
/// snapshot reloaded under the transition guard. Returns `Ok(false)` on concurrent modification
/// so the caller skips the row and rolls back freshly staged managed entries.
async fn commit_row_cas(
    write_db: &DbWriteConnection,
    row: &sandbox_entity::Model,
    payload: &RowCommitPayload,
) -> MicrosandboxResult<bool> {
    let row_id = row.id;
    let row_name = row.name.clone();
    let expected_config = row.config.clone();
    let expected_active = row.active_config.clone();
    let expected_overrides = row.caller_config_overrides.clone();
    let new_config = payload.new_config_json.clone();
    let new_active = payload.new_active_json.clone();
    let new_overrides = payload.new_overrides_json.clone();

    write_db
        .transaction(|txn| {
            let row_name = row_name.clone();
            let expected_config = expected_config.clone();
            let expected_active = expected_active.clone();
            let expected_overrides = expected_overrides.clone();
            let new_config = new_config.clone();
            let new_active = new_active.clone();
            let new_overrides = new_overrides.clone();

            async move {
                if LocalContext::has_pending_replacement_for_row(&txn, row_id, &row_name).await? {
                    return Ok::<_, MicrosandboxError>((txn, false));
                }

                let mut query = sandbox_entity::Entity::update_many()
                    .col_expr(sandbox_entity::Column::Config, Expr::value(new_config))
                    .col_expr(
                        sandbox_entity::Column::ActiveConfig,
                        Expr::value(new_active),
                    )
                    .col_expr(
                        sandbox_entity::Column::CallerConfigOverrides,
                        Expr::value(new_overrides),
                    )
                    .col_expr(
                        sandbox_entity::Column::UpdatedAt,
                        Expr::value(Utc::now().naive_utc()),
                    )
                    .filter(sandbox_entity::Column::Id.eq(row_id))
                    .filter(sandbox_entity::Column::Name.eq(&row_name))
                    .filter(sandbox_entity::Column::Status.ne(SandboxStatus::Starting))
                    .filter(sandbox_entity::Column::Config.eq(expected_config));

                query = match expected_active {
                    Some(expected) => {
                        query.filter(sandbox_entity::Column::ActiveConfig.eq(expected))
                    }
                    None => query.filter(sandbox_entity::Column::ActiveConfig.is_null()),
                };

                query = match expected_overrides {
                    Some(expected) => {
                        query.filter(sandbox_entity::Column::CallerConfigOverrides.eq(expected))
                    }
                    None => query.filter(sandbox_entity::Column::CallerConfigOverrides.is_null()),
                };

                let result = query.exec(&txn).await?;
                Ok((txn, result.rows_affected == 1))
            }
        })
        .await
}

/// Verify that a transfer-only row has neither been claimed by an in-progress replacement nor
/// modified concurrently while store transfers were running.
async fn verify_row_unchanged_without_replacement(
    read_db: &DbReadConnection,
    row: &sandbox_entity::Model,
) -> MicrosandboxResult<bool> {
    if LocalContext::has_pending_replacement_for_row(read_db, row.id, &row.name).await? {
        return Ok(false);
    }

    let Some(fresh) = sandbox_entity::Entity::find()
        .filter(sandbox_entity::Column::Id.eq(row.id))
        .filter(sandbox_entity::Column::Name.eq(&row.name))
        .one(read_db)
        .await?
    else {
        return Ok(false);
    };

    Ok(fresh.status != SandboxStatus::Starting
        && fresh.config == row.config
        && fresh.active_config == row.active_config
        && fresh.caller_config_overrides == row.caller_config_overrides)
}

/// Reclaim historical SQLite pages containing pre-migration plaintext by running `VACUUM`
/// followed by `PRAGMA wal_checkpoint(TRUNCATE)`. Failures are non-fatal and returned as a
/// user-facing message when another process holds the database busy; migrated rows remain
/// durably committed and re-running migration completes compaction.
async fn compact_catalog(write_db: &DbWriteConnection) -> Result<(), String> {
    write_db.execute_unprepared("VACUUM").await.map_err(|error| {
        format!(
            "migrated rows, but could not compact historical catalog pages while the database is busy ({error}); stop running sandboxes and rerun secret migration"
        )
    })?;

    // Checkpoint after VACUUM so freshly compacted pages flush out of the WAL into `msb.db` and
    // the WAL file is truncated.
    let checkpoint = write_db
        .query_one_raw(Statement::from_string(
            DbBackend::Sqlite,
            "PRAGMA wal_checkpoint(TRUNCATE)",
        ))
        .await
        .map_err(|error| {
            format!(
                "migrated rows, but could not finalize catalog compaction ({error}); stop running sandboxes and rerun secret migration"
            )
        })?;
    if let Some(row) = checkpoint {
        let busy: i64 = row.try_get_by_index(0).unwrap_or(0);
        let log_frames: i64 = row.try_get_by_index(1).unwrap_or(0);
        let checkpointed: i64 = row.try_get_by_index(2).unwrap_or(0);
        if busy != 0 || checkpointed < log_frames {
            return Err(
                "migrated rows, but could not compact historical catalog pages while another process is using the database; stop running sandboxes and rerun secret migration"
                    .to_string(),
            );
        }
    }

    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::{env, fs, future::Future, path::Path, time::Duration};

    use microsandbox_db::entity::sandbox::{self as sandbox_entity, SandboxStatus};
    use microsandbox_types::{
        HostPattern, SecretEntry, SecretSource, SecretSubstitution, SecretViolationAction,
        SecretsConfig,
    };
    use microsandbox_utils::SECRETS_SUBDIR;
    use sea_orm::{
        ActiveModelTrait,
        ActiveValue::Set,
        ColumnTrait, EntityTrait, QueryFilter,
        sqlx::{self, Connection, SqliteConnection, sqlite::SqliteConnectOptions},
    };
    use zeroize::Zeroizing;

    use super::{
        LegacySecretInventory, SecretMigrationOptions, SecretMigrationStatus, commit_row_cas,
        prepare_row_migration, stage_and_verify_row,
    };
    use crate::{
        context::LocalContext,
        sandbox::SandboxConfig,
        secret_store::backend::{
            SECRET_STORE_ENV_VAR, SecretNamespace, SecretStore, SecretStoreMode,
        },
    };

    fn literal_entry(env_var: &str, value: &str) -> SecretEntry {
        SecretEntry {
            env_var: env_var.to_string(),
            value: Zeroizing::new(value.to_string()),
            source: None,
            placeholder: format!("$MSB_{env_var}"),
            allowed_hosts: vec![HostPattern::Exact("api.example.com".to_string())],
            substitution: SecretSubstitution::default(),
            passthrough_hosts: Vec::new(),
            violation_action: Some(SecretViolationAction::Block),
            require_tls_identity: true,
        }
    }

    fn count_managed_files(dir: &Path) -> usize {
        let managed = dir.join("managed");
        if !managed.exists() {
            return 0;
        }
        fs::read_dir(managed)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| !name.starts_with(".tmp."))
            })
            .count()
    }

    fn run_with_clean_secret_store_env<F>(future: F)
    where
        F: Future<Output = ()>,
    {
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
        // SAFETY: the shared environment lock serializes process-global env mutation.
        unsafe { env::remove_var(SECRET_STORE_ENV_VAR) };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(future);
    }

    #[tokio::test]
    async fn staging_failure_rolls_back_earlier_entries_without_modifying_sqlite() {
        let dir = tempfile::tempdir().unwrap();
        let secrets_dir = dir.path().join("secrets");
        let store = SecretStore::file(secrets_dir.clone());

        let mut config = SandboxConfig::default();
        config.spec.name = "partial-failure".to_string();
        config.spec.network.secrets = Some(SecretsConfig {
            secrets: vec![
                literal_entry("FIRST_KEY", "valid-first-secret"),
                // Exceeds FileSecretStore's 1 MiB value limit.
                literal_entry("HUGE_KEY", &"x".repeat(1024 * 1024 + 64)),
            ],
            ..Default::default()
        });

        let row = sandbox_entity::Model {
            id: 1,
            name: "partial-failure".to_string(),
            config: serde_json::to_string(&config).unwrap(),
            caller_config_overrides: None,
            active_config: None,
            status: SandboxStatus::Stopped,
            network_slot: None,
            ephemeral: false,
            created_at: None,
            updated_at: None,
        };

        let prepared = prepare_row_migration(&row, false, false).unwrap().unwrap();
        let err = stage_and_verify_row(
            store,
            None,
            "00000000-0000-4000-8000-000000000001".to_string(),
            prepared,
            &row,
        )
        .await
        .err()
        .expect("oversized second secret must fail staging");
        assert!(err.to_string().contains("HUGE_KEY"));
        assert_eq!(count_managed_files(&secrets_dir), 0);
    }

    #[tokio::test]
    async fn cas_conflict_skips_row_and_rolls_back_newly_staged_entries() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let local = LocalContext::builder()
            .home(&home)
            .config_path(dir.path().join("config.json"))
            .build()
            .unwrap();
        let pools = local.db().await.unwrap();
        let secrets_dir = home.join("secrets");
        let store = SecretStore::file(secrets_dir.clone());

        let mut config = SandboxConfig::default();
        config.spec.name = "cas-race".to_string();
        config.spec.network.secrets = Some(SecretsConfig {
            secrets: vec![literal_entry("API_KEY", "race-secret-value")],
            ..Default::default()
        });
        let config_json = serde_json::to_string(&config).unwrap();

        let inserted = sandbox_entity::ActiveModel {
            name: Set("cas-race".to_string()),
            config: Set(config_json),
            status: Set(SandboxStatus::Stopped),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();

        let prepared = prepare_row_migration(&inserted, false, false)
            .unwrap()
            .unwrap();
        let update = stage_and_verify_row(
            store,
            None,
            local.catalog_uuid().await.unwrap(),
            prepared,
            &inserted,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(count_managed_files(&secrets_dir), 1);

        // Mutate the row concurrently before commit_row_cas executes.
        let mut concurrent = config.clone();
        concurrent.spec.resources.cpus = 4;
        sandbox_entity::Entity::update_many()
            .col_expr(
                sandbox_entity::Column::Config,
                sea_orm::sea_query::Expr::value(serde_json::to_string(&concurrent).unwrap()),
            )
            .filter(sandbox_entity::Column::Id.eq(inserted.id))
            .exec(pools.write())
            .await
            .unwrap();

        let committed = commit_row_cas(pools.write(), &inserted, &update.commit_payload)
            .await
            .unwrap();
        assert!(!committed);

        update.staged.rollback().await;
        assert_eq!(count_managed_files(&secrets_dir), 0);
    }

    #[test]
    fn migration_waits_for_sandbox_transition_guard_and_reloads_post_start_row() {
        run_with_clean_secret_store_env(async {
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path().join("home");
            fs::create_dir_all(&home).unwrap();
            let local = LocalContext::builder()
                .home(&home)
                .config_path(dir.path().join("config.json"))
                .secret_store(SecretStoreMode::File)
                .build()
                .unwrap();
            let pools = local.db().await.unwrap();

            let mut config = SandboxConfig::default();
            config.spec.name = "booting-box".to_string();
            config.spec.network.secrets = Some(SecretsConfig {
                secrets: vec![literal_entry("API_KEY", "boot-race-secret")],
                ..Default::default()
            });
            let config_json = serde_json::to_string(&config).unwrap();

            let inserted = sandbox_entity::ActiveModel {
                name: Set("booting-box".to_string()),
                config: Set(config_json.clone()),
                status: Set(SandboxStatus::Stopped),
                ..Default::default()
            }
            .insert(pools.write())
            .await
            .unwrap();

            // Hold the sandbox transition guard just like `Sandbox::start` does during boot.
            let guard = LocalContext::acquire_sandbox_transition_guard(
                &local.config().run_dir(),
                "booting-box",
            )
            .await
            .unwrap();

            let local_for_task = local.clone();
            let migrate_task = tokio::spawn(async move {
                local_for_task
                    .migrate_secrets(&SecretMigrationOptions {
                        sandbox: Some("booting-box".to_string()),
                        to: Some(SecretStoreMode::File),
                        dry_run: false,
                        prune_source: false,
                    })
                    .await
            });

            // Migration must remain blocked while start holds the transition guard.
            tokio::time::sleep(Duration::from_millis(80)).await;
            assert!(!migrate_task.is_finished());

            // Simulate start finishing and writing plaintext `active_config`, then releasing the guard.
            sandbox_entity::Entity::update_many()
                .col_expr(
                    sandbox_entity::Column::ActiveConfig,
                    sea_orm::sea_query::Expr::value(Some(config_json)),
                )
                .col_expr(
                    sandbox_entity::Column::Status,
                    sea_orm::sea_query::Expr::value(SandboxStatus::Running),
                )
                .filter(sandbox_entity::Column::Id.eq(inserted.id))
                .exec(pools.write())
                .await
                .unwrap();
            drop(guard);

            let report = migrate_task.await.unwrap().unwrap();
            assert_eq!(report.sandboxes_migrated, 1);
            assert_eq!(report.sandboxes[0].status, SecretMigrationStatus::Migrated);

            // Reloaded row migrated BOTH `config` and the newly written `active_config`.
            let final_row = sandbox_entity::Entity::find_by_id(inserted.id)
                .one(pools.read())
                .await
                .unwrap()
                .unwrap();
            assert!(!final_row.config.contains("boot-race-secret"));
            let active = final_row.active_config.as_deref().unwrap();
            assert!(active.contains("msb-managed/"));
            assert!(!active.contains("boot-race-secret"));
        });
    }

    #[tokio::test]
    async fn legacy_inventory_scan_is_read_only_and_does_not_repair_permissions() {
        let empty = tempfile::tempdir().unwrap();
        let inventory = LegacySecretInventory::scan_home(empty.path())
            .await
            .unwrap();
        assert!(inventory.is_empty());
        assert!(!empty.path().join("db").exists());

        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let local = LocalContext::builder()
            .home(&home)
            .config_path(dir.path().join("config.json"))
            .build()
            .unwrap();
        let pools = local.db().await.unwrap();

        let mut config = SandboxConfig::default();
        config.spec.name = "legacy-box".to_string();
        config.spec.network.secrets = Some(SecretsConfig {
            secrets: vec![
                literal_entry("API_KEY", "secret-one"),
                literal_entry("OTHER_KEY", "secret-two"),
            ],
            ..Default::default()
        });
        sandbox_entity::ActiveModel {
            name: Set("legacy-box".to_string()),
            config: Set(serde_json::to_string(&config).unwrap()),
            status: Set(SandboxStatus::Stopped),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();
        drop(local);

        #[cfg(unix)]
        let db_path = home.join("db").join("msb.db");
        #[cfg(unix)]
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o644)).unwrap();

        let inventory = LegacySecretInventory::scan_home(&home).await.unwrap();
        assert_eq!(inventory.sandboxes, 1);
        assert_eq!(inventory.secrets, 2);

        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&db_path).unwrap().permissions().mode() & 0o777,
            0o644,
            "read-only legacy scan must not mutate catalog file permissions"
        );
    }

    #[test]
    fn dry_run_opens_catalog_read_only_without_creating_db_or_repairing_permissions() {
        run_with_clean_secret_store_env(async {
            let empty = tempfile::tempdir().unwrap();
            let empty_home = empty.path().join("home");
            let empty_local = LocalContext::builder()
                .home(&empty_home)
                .config_path(empty.path().join("config.json"))
                .build()
                .unwrap();

            let empty_report = empty_local
                .migrate_secrets(&SecretMigrationOptions {
                    sandbox: None,
                    to: Some(SecretStoreMode::File),
                    dry_run: true,
                    prune_source: false,
                })
                .await
                .unwrap();
            assert!(empty_report.dry_run);
            assert_eq!(empty_report.sandboxes_scanned, 0);
            assert!(!empty_home.join("db").exists());

            let missing = empty_local
                .migrate_secrets(&SecretMigrationOptions {
                    sandbox: Some("missing-box".to_string()),
                    to: Some(SecretStoreMode::File),
                    dry_run: true,
                    prune_source: false,
                })
                .await;
            assert!(matches!(
                missing,
                Err(crate::MicrosandboxError::SandboxNotFound(name)) if name == "missing-box"
            ));

            let dir = tempfile::tempdir().unwrap();
            let home = dir.path().join("home");
            fs::create_dir_all(&home).unwrap();
            let local = LocalContext::builder()
                .home(&home)
                .config_path(dir.path().join("config.json"))
                .build()
                .unwrap();
            let pools = local.db().await.unwrap();

            let mut config = SandboxConfig::default();
            config.spec.name = "dry-run-box".to_string();
            config.spec.network.secrets = Some(SecretsConfig {
                secrets: vec![literal_entry("API_KEY", "dry-run-secret")],
                ..Default::default()
            });
            sandbox_entity::ActiveModel {
                name: Set("dry-run-box".to_string()),
                config: Set(serde_json::to_string(&config).unwrap()),
                status: Set(SandboxStatus::Stopped),
                ..Default::default()
            }
            .insert(pools.write())
            .await
            .unwrap();
            drop(local);

            #[cfg(unix)]
            let db_path = home.join("db").join("msb.db");
            #[cfg(unix)]
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o644)).unwrap();

            let fresh_local = LocalContext::builder()
                .home(&home)
                .config_path(dir.path().join("config.json"))
                .secret_store(SecretStoreMode::File)
                .build()
                .unwrap();
            let report = fresh_local
                .migrate_secrets(&SecretMigrationOptions {
                    sandbox: Some("dry-run-box".to_string()),
                    to: Some(SecretStoreMode::File),
                    dry_run: true,
                    prune_source: false,
                })
                .await
                .unwrap();
            assert!(report.dry_run);
            assert_eq!(report.sandboxes_scanned, 1);
            assert_eq!(report.sandboxes_migrated, 1);
            assert_eq!(report.secrets_migrated, 1);

            #[cfg(unix)]
            assert_eq!(
                fs::metadata(&db_path).unwrap().permissions().mode() & 0o777,
                0o644,
                "dry-run migration must not mutate catalog file permissions"
            );
        });
    }

    #[tokio::test]
    async fn dropping_staged_row_update_cleans_up_fresh_managed_entries_without_touching_user_entries()
     {
        let dir = tempfile::tempdir().unwrap();
        let target_dir = dir.path().join("target-secrets");
        let source_dir = dir.path().join("source-secrets");
        let target_store = SecretStore::file(target_dir.clone());
        let source_store = SecretStore::file(source_dir.clone());

        source_store
            .set(SecretNamespace::User, "shared-token", b"shared-user-secret")
            .unwrap();

        let mut user_entry = literal_entry("SHARED_TOKEN", "");
        user_entry.source = Some(SecretSource::store("shared-token"));

        let mut config = SandboxConfig::default();
        config.spec.name = "cancel-and-shared".to_string();
        config.spec.network.secrets = Some(SecretsConfig {
            secrets: vec![literal_entry("LEGACY_KEY", "legacy-value"), user_entry],
            ..Default::default()
        });

        let row = sandbox_entity::Model {
            id: 1,
            name: "cancel-and-shared".to_string(),
            config: serde_json::to_string(&config).unwrap(),
            caller_config_overrides: None,
            active_config: None,
            status: SandboxStatus::Stopped,
            network_slot: None,
            ephemeral: false,
            created_at: None,
            updated_at: None,
        };

        let prepared = prepare_row_migration(&row, true, false).unwrap().unwrap();
        let update = stage_and_verify_row(
            target_store.clone(),
            Some(source_store),
            "00000000-0000-4000-8000-000000000002".to_string(),
            prepared,
            &row,
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(update.migrated_count, 2);
        assert_eq!(count_managed_files(&target_dir), 1);
        assert_eq!(
            target_store
                .get(SecretNamespace::User, "shared-token")
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(b"shared-user-secret".as_slice())
        );

        // Simulate task cancellation dropping the armed `StagedRowUpdate` before CAS commit.
        drop(update);

        for _ in 0..40 {
            if count_managed_files(&target_dir) == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            count_managed_files(&target_dir),
            0,
            "dropping an armed staged update must clean up newly minted managed entries"
        );
        assert_eq!(
            target_store
                .get(SecretNamespace::User, "shared-token")
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(b"shared-user-secret".as_slice()),
            "rollback must not delete transferred shared user secrets"
        );
    }

    #[test]
    fn dry_run_and_inventory_scan_decode_v0_6_5_catalog_rows_without_mutating_sqlite() {
        run_with_clean_secret_store_env(async {
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path().join("home");
            let db_dir = home.join("db");
            fs::create_dir_all(&db_dir).unwrap();
            let db_path = db_dir.join("msb.db");

            // Build an unmigrated v0.6.5-format catalog row directly using the historical fixture
            // (`image.oci`, `vcpus`, `pull_policy: "if_missing"`, `network.secrets.entries`).
            let mut legacy_json: serde_json::Value =
                serde_json::from_str(include_str!("../db/fixtures/config-0.6.5.json")).unwrap();
            legacy_json["network"]["secrets"]["entries"] = serde_json::json!([
                {
                    "env_var": "LEGACY_TOKEN",
                    "value": "v065-plaintext-secret",
                    "placeholder": "$MSB_LEGACY_TOKEN",
                    "allowed_hosts": [{ "exact": "api.example.com" }],
                    "injection": {
                        "headers": true,
                        "basic_auth": true,
                        "query_params": false,
                        "body": false
                    },
                    "require_tls_identity": true
                }
            ]);
            let legacy_raw = serde_json::to_string(&legacy_json).unwrap();

            let create_opts = SqliteConnectOptions::new()
                .filename(&db_path)
                .create_if_missing(true);
            let mut conn = SqliteConnection::connect_with(&create_opts).await.unwrap();
            sqlx::query(
            "CREATE TABLE sandbox (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, config TEXT NOT NULL, status TEXT NOT NULL)",
        )
        .execute(&mut conn)
        .await
        .unwrap();
            sqlx::query("INSERT INTO sandbox (name, config, status) VALUES (?, ?, ?)")
                .bind("v065-box")
                .bind(&legacy_raw)
                .bind("stopped")
                .execute(&mut conn)
                .await
                .unwrap();
            conn.close().await.unwrap();

            #[cfg(unix)]
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o644)).unwrap();

            let inventory = LegacySecretInventory::scan_home(&home).await.unwrap();
            assert_eq!(inventory.sandboxes, 1);
            assert_eq!(inventory.secrets, 1);

            let local = LocalContext::builder()
                .home(&home)
                .config_path(dir.path().join("config.json"))
                .secret_store(SecretStoreMode::File)
                .build()
                .unwrap();
            let report = local
                .migrate_secrets(&SecretMigrationOptions {
                    sandbox: Some("v065-box".to_string()),
                    to: Some(SecretStoreMode::File),
                    dry_run: true,
                    prune_source: false,
                })
                .await
                .unwrap();
            assert!(report.dry_run);
            assert_eq!(report.sandboxes_scanned, 1);
            assert_eq!(report.sandboxes_migrated, 1);
            assert_eq!(report.sandboxes_failed, 0);
            assert_eq!(report.secrets_migrated, 1);
            assert_eq!(report.sandboxes[0].status, SecretMigrationStatus::Migrated);
            assert_eq!(report.sandboxes[0].env_vars, vec!["LEGACY_TOKEN"]);

            #[cfg(unix)]
            assert_eq!(
                fs::metadata(&db_path).unwrap().permissions().mode() & 0o777,
                0o644,
                "v0.6.5 dry-run preview must not mutate catalog permissions"
            );
        });
    }

    #[test]
    fn migrate_refuses_target_forbidden_by_managed_policy_or_invalid_env_without_mutation() {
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

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let dir = tempfile::tempdir().unwrap();
                let home = dir.path().join("home");
                fs::create_dir_all(&home).unwrap();
                let cfg_path = dir.path().join("config.json");
                let managed_path = dir.path().join("managed.json");

                let seed_local = LocalContext::builder()
                    .home(&home)
                    .config_path(&cfg_path)
                    .build()
                    .unwrap();
                let pools = seed_local.db().await.unwrap();
                let sentinel = "MANAGED_POLICY_REFUSAL_SECRET";
                let mut cfg = SandboxConfig::default();
                cfg.spec.name = "policy-box".to_string();
                cfg.spec.network.secrets = Some(SecretsConfig {
                    secrets: vec![SecretEntry {
                        env_var: "API_KEY".to_string(),
                        value: Zeroizing::new(sentinel.to_string()),
                        source: None,
                        placeholder: "$MSB_API_KEY".to_string(),
                        allowed_hosts: vec![HostPattern::Exact("api.example.com".to_string())],
                        substitution: SecretSubstitution::default(),
                        passthrough_hosts: Vec::new(),
                        violation_action: Some(SecretViolationAction::Block),
                        require_tls_identity: true,
                    }],
                    ..Default::default()
                });
                let original_config_json = serde_json::to_string(&cfg).unwrap();
                sandbox_entity::ActiveModel {
                    name: Set("policy-box".to_string()),
                    config: Set(original_config_json.clone()),
                    status: Set(SandboxStatus::Stopped),
                    ..Default::default()
                }
                .insert(pools.write())
                .await
                .unwrap();
                drop(seed_local);

                // Both explicit `keyring` and explicit `null` clear in managed.json forbid `--to file`.
                for managed_body in [
                    r#"{"overrides":{"secrets":{"store":"keyring"}}}"#,
                    r#"{"overrides":{"secrets":{"store":null}}}"#,
                ] {
                    fs::write(&managed_path, managed_body).unwrap();
                    let local = LocalContext::builder()
                        .home(&home)
                        .config_path(&cfg_path)
                        .managed_config_path(&managed_path)
                        .build()
                        .unwrap();

                    for dry_run in [true, false] {
                        let error = local
                            .migrate_secrets(&SecretMigrationOptions {
                                sandbox: None,
                                to: Some(SecretStoreMode::File),
                                dry_run,
                                prune_source: false,
                            })
                            .await
                            .unwrap_err()
                            .to_string();
                        assert!(
                            error.contains("managed policy"),
                            "expected managed policy refusal, got: {error}"
                        );
                    }

                    // Neither file store nor catalog row was mutated.
                    assert!(!home.join(SECRETS_SUBDIR).exists());
                    let row = sandbox_entity::Entity::find()
                        .filter(sandbox_entity::Column::Name.eq("policy-box"))
                        .one(local.db().await.unwrap().read())
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(row.config, original_config_json);
                }

                // Invalid MSB_SECRET_STORE fails closed before any mutation even when `--to` is explicit.
                fs::remove_file(&managed_path).unwrap();
                // SAFETY: environment-dependent SDK tests hold the shared lock.
                unsafe { env::set_var(SECRET_STORE_ENV_VAR, "plaintext") };
                let local = LocalContext::builder()
                    .home(&home)
                    .config_path(&cfg_path)
                    .managed_config_path(&managed_path)
                    .build()
                    .unwrap();
                let error = local
                    .migrate_secrets(&SecretMigrationOptions {
                        sandbox: None,
                        to: Some(SecretStoreMode::File),
                        dry_run: false,
                        prune_source: false,
                    })
                    .await
                    .unwrap_err()
                    .to_string();
                assert!(error.contains(SECRET_STORE_ENV_VAR));
                assert!(!home.join(SECRETS_SUBDIR).exists());
            });
    }

    #[test]
    fn prune_source_requires_explicit_target_store() {
        run_with_clean_secret_store_env(async {
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path().join("home");
            let local = LocalContext::builder()
                .home(&home)
                .config_path(dir.path().join("config.json"))
                .secret_store(SecretStoreMode::File)
                .build()
                .unwrap();

            let err = local
                .migrate_secrets(&SecretMigrationOptions {
                    sandbox: None,
                    to: None,
                    dry_run: false,
                    prune_source: true,
                })
                .await
                .unwrap_err()
                .to_string();
            assert!(err.contains("pruning source secrets"), "{err}");
            assert!(err.contains("target secret store"), "{err}");

            // `--prune-source` also refuses to prune when the destination store is not active.
            let inactive_prune_err = local
                .migrate_secrets(&SecretMigrationOptions {
                    sandbox: None,
                    to: Some(SecretStoreMode::Keyring),
                    dry_run: false,
                    prune_source: true,
                })
                .await
                .unwrap_err()
                .to_string();
            assert!(
                inactive_prune_err.contains("still the active secret store"),
                "{inactive_prune_err}"
            );
        });
    }

    #[test]
    fn inactive_target_refuses_legacy_plaintext_conversion_and_invalid_status_fails_dry_run() {
        run_with_clean_secret_store_env(async {
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path().join("home");
            fs::create_dir_all(&home).unwrap();

            // Active store is keyring, destination is file: legacy plaintext must not be converted
            // into an inactive store that the active context cannot resolve.
            let keyring_local = LocalContext::builder()
                .home(&home)
                .config_path(dir.path().join("config.json"))
                .secret_store(SecretStoreMode::Keyring)
                .build()
                .unwrap();
            let pools = keyring_local.db().await.unwrap();

            let mut cfg = SandboxConfig::default();
            cfg.spec.name = "legacy-inactive".to_string();
            cfg.spec.network.secrets = Some(SecretsConfig {
                secrets: vec![literal_entry("API_KEY", "inactive-cutover-secret")],
                ..Default::default()
            });
            let original_json = serde_json::to_string(&cfg).unwrap();
            sandbox_entity::ActiveModel {
                name: Set("legacy-inactive".to_string()),
                config: Set(original_json.clone()),
                status: Set(SandboxStatus::Stopped),
                ..Default::default()
            }
            .insert(pools.write())
            .await
            .unwrap();

            for dry_run in [true, false] {
                let report = keyring_local
                    .migrate_secrets(&SecretMigrationOptions {
                        sandbox: None,
                        to: Some(SecretStoreMode::File),
                        dry_run,
                        prune_source: false,
                    })
                    .await
                    .unwrap();
                assert_eq!(report.sandboxes_failed, 1);
                assert_eq!(report.sandboxes_migrated, 0);
                let msg = report.sandboxes[0].message.as_deref().unwrap_or_default();
                assert!(msg.contains("inactive `file` store"), "{msg}");
            }
            assert!(!home.join(SECRETS_SUBDIR).exists());
            let row = sandbox_entity::Entity::find()
                .filter(sandbox_entity::Column::Name.eq("legacy-inactive"))
                .one(pools.read())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.config, original_json);
            drop(keyring_local);

            // An unrecognized status value in SQLite must fail dry-run rather than default to Stopped.
            let db_path = home.join("db").join("msb.db");
            let opts = SqliteConnectOptions::new().filename(&db_path);
            let mut conn = SqliteConnection::connect_with(&opts).await.unwrap();
            sqlx::query("UPDATE sandbox SET status = ? WHERE name = ?")
                .bind("FuturePendingState")
                .bind("legacy-inactive")
                .execute(&mut conn)
                .await
                .unwrap();
            conn.close().await.unwrap();

            let file_local = LocalContext::builder()
                .home(&home)
                .config_path(dir.path().join("config.json"))
                .secret_store(SecretStoreMode::File)
                .build()
                .unwrap();
            let preview = file_local
                .migrate_secrets(&SecretMigrationOptions {
                    sandbox: Some("legacy-inactive".to_string()),
                    to: None,
                    dry_run: true,
                    prune_source: false,
                })
                .await
                .unwrap();
            assert_eq!(preview.sandboxes_failed, 1);
            assert_eq!(preview.sandboxes_migrated, 0);
            let msg = preview.sandboxes[0].message.as_deref().unwrap_or_default();
            assert!(msg.contains("unrecognized sandbox status"), "{msg}");
        });
    }

    #[tokio::test]
    async fn destination_conflict_fails_without_printing_secret_values_and_preserves_source() {
        let dir = tempfile::tempdir().unwrap();
        let source_dir = dir.path().join("source-secrets");
        let target_dir = dir.path().join("target-secrets");
        let source_store = SecretStore::file(source_dir.clone());
        let target_store = SecretStore::file(target_dir.clone());

        let source_sentinel = "SOURCE_ONLY_CONFLICT_SECRET";
        let target_sentinel = "TARGET_ONLY_CONFLICT_SECRET";
        let managed_ref = "msb-managed/00000000-0000-4000-8000-000000000001/00000000-0000-4000-8000-000000000002/00000000-0000-4000-8000-000000000003";
        source_store
            .set(
                SecretNamespace::Managed,
                managed_ref,
                source_sentinel.as_bytes(),
            )
            .unwrap();
        target_store
            .set(
                SecretNamespace::Managed,
                managed_ref,
                target_sentinel.as_bytes(),
            )
            .unwrap();

        let mut entry = literal_entry("API_KEY", "");
        entry.source = Some(SecretSource::store(managed_ref));
        let mut config = SandboxConfig::default();
        config.spec.name = "conflict-box".to_string();
        config.spec.network.secrets = Some(SecretsConfig {
            secrets: vec![entry],
            ..Default::default()
        });
        let row = sandbox_entity::Model {
            id: 1,
            name: "conflict-box".to_string(),
            config: serde_json::to_string(&config).unwrap(),
            caller_config_overrides: None,
            active_config: None,
            status: SandboxStatus::Stopped,
            network_slot: None,
            ephemeral: false,
            created_at: None,
            updated_at: None,
        };

        // Preview reports conflict without echoing either secret value.
        let read_only = super::ReadOnlySandboxRow {
            model: row.clone(),
            has_pending_replacement: false,
            invalid_status: None,
        };
        let preview = super::preview_row_migration(
            &read_only,
            SecretStoreMode::File,
            true,
            &target_store,
            Some(&source_store),
        )
        .await;
        assert_eq!(preview.status, SecretMigrationStatus::Failed);
        let preview_msg = preview.message.as_deref().unwrap_or_default();
        assert!(preview_msg.contains("different values"), "{preview_msg}");
        assert!(!preview_msg.contains(source_sentinel), "{preview_msg}");
        assert!(!preview_msg.contains(target_sentinel), "{preview_msg}");

        // Apply staging also fails with conflict without mutating either store.
        let prepared = prepare_row_migration(&row, true, false).unwrap().unwrap();
        let err = stage_and_verify_row(
            target_store.clone(),
            Some(source_store.clone()),
            "00000000-0000-4000-8000-000000000001".to_string(),
            prepared,
            &row,
        )
        .await
        .err()
        .expect("conflicting values must fail staging")
        .to_string();
        assert!(err.contains("different values"), "{err}");
        assert!(!err.contains(source_sentinel), "{err}");
        assert!(!err.contains(target_sentinel), "{err}");
        assert_eq!(
            source_store
                .resolve_reference(managed_ref)
                .unwrap()
                .as_str(),
            source_sentinel
        );
        assert_eq!(
            target_store
                .resolve_reference(managed_ref)
                .unwrap()
                .as_str(),
            target_sentinel
        );

        // Once matching, apply returns the ref as prunable without deleting it immediately;
        // explicit prune removes the verified source copy while keeping target intact.
        target_store
            .set(
                SecretNamespace::Managed,
                managed_ref,
                source_sentinel.as_bytes(),
            )
            .unwrap();
        let prepared = prepare_row_migration(&row, true, false).unwrap().unwrap();
        let update = stage_and_verify_row(
            target_store.clone(),
            Some(source_store.clone()),
            "00000000-0000-4000-8000-000000000001".to_string(),
            prepared,
            &row,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            update.prunable_source_managed,
            vec![managed_ref.to_string()]
        );
        assert_eq!(
            source_store
                .resolve_reference(managed_ref)
                .unwrap()
                .as_str(),
            source_sentinel,
            "staging must keep source entry intact until explicit prune"
        );

        let (pruned, failures) = super::prune_verified_source_managed(
            target_store.clone(),
            source_store.clone(),
            update.prunable_source_managed,
        )
        .await
        .unwrap();
        assert_eq!((pruned, failures), (1, 0));
        assert!(
            source_store
                .get(SecretNamespace::Managed, managed_ref)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            target_store
                .resolve_reference(managed_ref)
                .unwrap()
                .as_str(),
            source_sentinel
        );
    }

    #[test]
    fn dry_run_and_apply_skip_starting_and_parked_replacement_rows() {
        run_with_clean_secret_store_env(async {
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path().join("home");
            fs::create_dir_all(&home).unwrap();
            let local = LocalContext::builder()
                .home(&home)
                .config_path(dir.path().join("config.json"))
                .secret_store(SecretStoreMode::File)
                .build()
                .unwrap();
            let pools = local.db().await.unwrap();

            let make_cfg = |name: &str, secret: &str| {
                let mut cfg = SandboxConfig::default();
                cfg.spec.name = name.to_string();
                cfg.spec.network.secrets = Some(SecretsConfig {
                    secrets: vec![literal_entry("API_KEY", secret)],
                    ..Default::default()
                });
                serde_json::to_string(&cfg).unwrap()
            };

            let starting_json = make_cfg("starting-box", "starting-secret");
            let parked_json = make_cfg("original-box", "parked-secret");

            sandbox_entity::ActiveModel {
                name: Set("starting-box".to_string()),
                config: Set(starting_json.clone()),
                status: Set(SandboxStatus::Starting),
                ..Default::default()
            }
            .insert(pools.write())
            .await
            .unwrap();

            sandbox_entity::ActiveModel {
                name: Set(".msb-retained-42".to_string()),
                config: Set(parked_json.clone()),
                status: Set(SandboxStatus::Stopped),
                ..Default::default()
            }
            .insert(pools.write())
            .await
            .unwrap();

            // Dry run must report BOTH `starting-box` and `.msb-retained-42` as skipped.
            let preview = local
                .migrate_secrets(&SecretMigrationOptions {
                    sandbox: None,
                    to: None,
                    dry_run: true,
                    prune_source: false,
                })
                .await
                .unwrap();
            assert_eq!(preview.sandboxes_scanned, 2);
            assert_eq!(preview.sandboxes_skipped, 2);
            assert_eq!(preview.sandboxes_migrated, 0);

            // Apply must also skip both without mutating either row or writing secrets.
            let applied = local
                .migrate_secrets(&SecretMigrationOptions {
                    sandbox: None,
                    to: None,
                    dry_run: false,
                    prune_source: false,
                })
                .await
                .unwrap();
            assert_eq!(applied.sandboxes_scanned, 2);
            assert_eq!(applied.sandboxes_skipped, 2);
            assert_eq!(applied.sandboxes_migrated, 0);
            assert_eq!(count_managed_files(&home.join(SECRETS_SUBDIR)), 0);

            let parked = sandbox_entity::Entity::find()
                .filter(sandbox_entity::Column::Name.eq(".msb-retained-42"))
                .one(pools.read())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(parked.config, parked_json);
        });
    }

    #[tokio::test]
    async fn cancelling_caller_after_commit_acceptance_preserves_committed_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let local = LocalContext::builder()
            .home(&home)
            .config_path(dir.path().join("config.json"))
            .secret_store(SecretStoreMode::File)
            .build()
            .unwrap();
        let pools = local.db().await.unwrap();
        let secrets_dir = home.join(SECRETS_SUBDIR);
        let store = SecretStore::file(secrets_dir.clone());

        let mut config = SandboxConfig::default();
        config.spec.name = "cancel-mid-commit".to_string();
        config.spec.network.secrets = Some(SecretsConfig {
            secrets: vec![literal_entry("API_KEY", "survives-cancel-secret")],
            ..Default::default()
        });
        let inserted = sandbox_entity::ActiveModel {
            name: Set("cancel-mid-commit".to_string()),
            config: Set(serde_json::to_string(&config).unwrap()),
            status: Set(SandboxStatus::Stopped),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();

        let prepared = prepare_row_migration(&inserted, false, false)
            .unwrap()
            .unwrap();
        let update = stage_and_verify_row(
            store.clone(),
            None,
            local.catalog_uuid().await.unwrap(),
            prepared,
            &inserted,
        )
        .await
        .unwrap()
        .unwrap();
        let staged_ref = update.staged.references()[0].clone();

        let (committed_tx, committed_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let write_db = pools.write().clone();
        let row_for_commit = inserted.clone();
        let payload = update.commit_payload;
        let mut commit_future = Box::pin(update.staged.commit_with(
            async move {
                let committed = commit_row_cas(&write_db, &row_for_commit, &payload).await?;
                let _ = committed_tx.send(committed);
                let _ = release_rx.await;
                Ok(committed)
            },
            |result| matches!(result, Ok(true)),
        ));

        // Poll until SQLite has durably committed the row, then cancel the outer future before
        // it observes completion.
        let mut committed_rx = committed_rx;
        let committed = tokio::select! {
            biased;
            res = &mut committed_rx => res.unwrap(),
            _ = &mut commit_future => panic!("commit future should wait on release_rx"),
        };
        assert!(committed);
        drop(commit_future);

        // Allow the cancellation-resistant commit task to finish and disarm.
        let _ = release_tx.send(());
        tokio::time::sleep(Duration::from_millis(50)).await;

        assert_eq!(
            store.resolve_reference(&staged_ref).unwrap().as_str(),
            "survives-cancel-secret",
            "committed credentials must not be deleted when the caller cancels mid-commit"
        );
    }
}
