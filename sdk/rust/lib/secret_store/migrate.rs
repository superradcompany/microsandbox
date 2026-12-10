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
use tokio::task;
use zeroize::Zeroizing;

use super::{
    backend::{SecretNamespace, SecretStore, SecretStoreMode},
    managed::{
        LocalManagedSecrets, ManagedSecretStore, StagedManagedSecrets, existing_owner_uuid,
        format_managed_reference, random_uuid_v4,
    },
};
use crate::{
    MicrosandboxError, MicrosandboxResult,
    config::{GlobalConfigPatch, layers::BackendConfig},
    context::LocalContext,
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
    /// When `None`, uses the active process store (`MSB_SECRET_STORE`, defaulting to `keyring`)
    /// and converts legacy inline plaintext secrets only. When `Some(mode)`, converts legacy
    /// inline plaintext secrets into `mode` and transfers sandbox-referenced store entries from
    /// the alternate store into `mode` without modifying `config.json`.
    pub to: Option<SecretStoreMode>,

    /// Inspect eligible sandboxes without writing to the host secret store or SQLite.
    pub dry_run: bool,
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

    /// Per-sandbox outcomes in ascending name order.
    pub sandboxes: Vec<SandboxSecretMigration>,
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
    new_config_json: String,
    new_active_json: Option<String>,
    new_overrides_json: Option<String>,
    staged: StagedManagedSecrets,
    source_managed_to_cleanup: Vec<String>,
    migrated_count: usize,
    env_vars: Vec<String>,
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

    /// Scan `<home>/db/msb.db` strictly read-only for legacy plaintext sandbox secrets.
    ///
    /// Never creates files, runs migrations, or repairs file permissions.
    pub async fn scan_home(home: &Path) -> MicrosandboxResult<Self> {
        let rows = load_rows_read_only(home, None).await?;
        let mut inventory = Self::default();
        for model in rows {
            if let Ok(Some(prepared)) = prepare_row_migration(&model, false, true) {
                inventory.sandboxes += 1;
                inventory.secrets += prepared.distinct_literal_count;
            }
        }

        Ok(inventory)
    }
}

impl SecretMigrationReport {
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
        let home = self.local.config().home();
        let secrets_dir = home.join(SECRETS_SUBDIR);
        let target_store = match options.to {
            Some(mode) => SecretStore::for_mode_with_secrets_dir(mode, secrets_dir.clone())?,
            None => self.local.secret_store()?,
        };
        let source_store = options
            .to
            .map(|mode| SecretStore::for_mode_with_secrets_dir(mode.other(), secrets_dir))
            .transpose()?;
        let store_mode = target_store.mode().to_string();

        if options.dry_run {
            let rows = load_rows_read_only(&home, options.sandbox.as_deref()).await?;
            let mut report = SecretMigrationReport {
                dry_run: true,
                store_mode,
                compacted: false,
                compaction_message: None,
                sandboxes_scanned: 0,
                sandboxes_migrated: 0,
                sandboxes_unchanged: 0,
                sandboxes_skipped: 0,
                sandboxes_failed: 0,
                secrets_migrated: 0,
                sandboxes: Vec::with_capacity(rows.len()),
            };

            for row in rows {
                report.record(
                    preview_row_migration(&row, &target_store, source_store.as_ref()).await,
                );
            }

            return Ok(report);
        }

        let pools = self.local.db().await?;
        let rows = load_candidate_rows(pools.read(), options.sandbox.as_deref()).await?;

        let mut report = SecretMigrationReport {
            dry_run: false,
            store_mode,
            compacted: false,
            compaction_message: None,
            sandboxes_scanned: 0,
            sandboxes_migrated: 0,
            sandboxes_unchanged: 0,
            sandboxes_skipped: 0,
            sandboxes_failed: 0,
            secrets_migrated: 0,
            sandboxes: Vec::with_capacity(rows.len()),
        };

        let catalog_uuid = self.local.catalog_uuid().await?;

        for row in rows {
            let outcome = self
                .migrate_row(
                    pools.read(),
                    pools.write(),
                    &target_store,
                    source_store.as_ref(),
                    &catalog_uuid,
                    &row,
                )
                .await;
            report.record(outcome);
        }

        if !report.has_failures() {
            match compact_catalog(pools.write()).await {
                Ok(()) => report.compacted = true,
                Err(message) => report.compaction_message = Some(message),
            }
        }

        Ok(report)
    }

    /// Migrate a single sandbox row under its transition guard: reload the row after acquiring
    /// the guard, skip `Starting` rows, stage and read-back verify target store entries, commit
    /// the SQLite update with compare-and-swap, roll back freshly minted managed entries on
    /// conflict or error, and delete transferred source managed entries only after commit succeeds.
    async fn migrate_row(
        &self,
        read_db: &DbReadConnection,
        write_db: &DbWriteConnection,
        target_store: &SecretStore,
        source_store: Option<&SecretStore>,
        catalog_uuid: &str,
        initial_row: &sandbox_entity::Model,
    ) -> SandboxSecretMigration {
        let include_transfers = source_store.is_some();

        // Hold the sandbox transition guard and reload the row so concurrent starts cannot save a
        // pre-migration plaintext `active_config` after this migration commits.
        let run_dir = self.local.config().run_dir();
        let _transition_guard =
            match LocalContext::acquire_sandbox_transition_guard(&run_dir, &initial_row.name).await
            {
                Ok(guard) => guard,
                Err(error) => {
                    return SandboxSecretMigration {
                        name: initial_row.name.clone(),
                        status: SecretMigrationStatus::Failed,
                        migrated_secrets: 0,
                        env_vars: Vec::new(),
                        cleared_stale_overrides: false,
                        message: Some(error.to_string()),
                    };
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
                return SandboxSecretMigration {
                    name: initial_row.name.clone(),
                    status: SecretMigrationStatus::Skipped,
                    migrated_secrets: 0,
                    env_vars: Vec::new(),
                    cleared_stale_overrides: false,
                    message: Some(
                        "sandbox was removed or replaced concurrently; rerun migration if needed"
                            .to_string(),
                    ),
                };
            }
            Err(error) => {
                return SandboxSecretMigration {
                    name: initial_row.name.clone(),
                    status: SecretMigrationStatus::Failed,
                    migrated_secrets: 0,
                    env_vars: Vec::new(),
                    cleared_stale_overrides: false,
                    message: Some(error.to_string()),
                };
            }
        };

        if row.status == SandboxStatus::Starting {
            return SandboxSecretMigration {
                name: row.name,
                status: SecretMigrationStatus::Skipped,
                migrated_secrets: 0,
                env_vars: Vec::new(),
                cleared_stale_overrides: false,
                message: Some(
                    "sandbox is currently starting; rerun migration after startup completes"
                        .to_string(),
                ),
            };
        }

        let prepared = match prepare_row_migration(&row, include_transfers, false) {
            Ok(Some(prepared)) => prepared,
            Ok(None) => {
                return SandboxSecretMigration {
                    name: row.name,
                    status: SecretMigrationStatus::Unchanged,
                    migrated_secrets: 0,
                    env_vars: Vec::new(),
                    cleared_stale_overrides: false,
                    message: None,
                };
            }
            Err(error) => {
                return SandboxSecretMigration {
                    name: row.name,
                    status: SecretMigrationStatus::Failed,
                    migrated_secrets: 0,
                    env_vars: Vec::new(),
                    cleared_stale_overrides: false,
                    message: Some(error.to_string()),
                };
            }
        };

        let cleared_stale_overrides = prepared.cleared_stale_overrides;

        let mut update = match stage_and_verify_row(
            target_store.clone(),
            source_store.cloned(),
            catalog_uuid.to_owned(),
            prepared,
            &row,
        )
        .await
        {
            Ok(Some(update)) => update,
            Ok(None) => {
                return SandboxSecretMigration {
                    name: row.name,
                    status: SecretMigrationStatus::Unchanged,
                    migrated_secrets: 0,
                    env_vars: Vec::new(),
                    cleared_stale_overrides: false,
                    message: None,
                };
            }
            Err(error) => {
                return SandboxSecretMigration {
                    name: row.name,
                    status: SecretMigrationStatus::Failed,
                    migrated_secrets: 0,
                    env_vars: Vec::new(),
                    cleared_stale_overrides: false,
                    message: Some(error.to_string()),
                };
            }
        };

        if update.needs_db_update {
            match commit_row_cas(write_db, &row, &update).await {
                Ok(true) => update.staged.disarm(),
                Ok(false) => {
                    update.staged.rollback().await;
                    return SandboxSecretMigration {
                        name: row.name,
                        status: SecretMigrationStatus::Skipped,
                        migrated_secrets: 0,
                        env_vars: update.env_vars,
                        cleared_stale_overrides: false,
                        message: Some(
                            "sandbox configuration changed concurrently; rerun migration to retry"
                                .to_string(),
                        ),
                    };
                }
                Err(error) => {
                    update.staged.rollback().await;
                    return SandboxSecretMigration {
                        name: row.name,
                        status: SecretMigrationStatus::Failed,
                        migrated_secrets: 0,
                        env_vars: update.env_vars,
                        cleared_stale_overrides: false,
                        message: Some(error.to_string()),
                    };
                }
            }
        } else {
            update.staged.disarm();
        }

        if let Some(source) = source_store
            && !update.source_managed_to_cleanup.is_empty()
        {
            ManagedSecretStore::new(source.clone())
                .delete(update.source_managed_to_cleanup)
                .await;
        }

        SandboxSecretMigration {
            name: row.name,
            status: SecretMigrationStatus::Migrated,
            migrated_secrets: update.migrated_count,
            env_vars: update.env_vars,
            cleared_stale_overrides,
            message: None,
        }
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

/// Preview migration and optional store-transfer eligibility for a single row without writing to
/// SQLite or either host secret store.
async fn preview_row_migration(
    row: &sandbox_entity::Model,
    target_store: &SecretStore,
    source_store: Option<&SecretStore>,
) -> SandboxSecretMigration {
    let prepared = match prepare_row_migration(row, source_store.is_some(), true) {
        Ok(Some(prepared)) => prepared,
        Ok(None) => {
            return SandboxSecretMigration {
                name: row.name.clone(),
                status: SecretMigrationStatus::Unchanged,
                migrated_secrets: 0,
                env_vars: Vec::new(),
                cleared_stale_overrides: false,
                message: None,
            };
        }
        Err(error) => {
            return SandboxSecretMigration {
                name: row.name.clone(),
                status: SecretMigrationStatus::Failed,
                migrated_secrets: 0,
                env_vars: Vec::new(),
                cleared_stale_overrides: false,
                message: Some(error.to_string()),
            };
        }
    };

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
                let already_present = target
                    .get(candidate.namespace, &candidate.reference)
                    .map_err(|error| {
                        MicrosandboxError::Custom(format!(
                            "failed to inspect `{}` in target {} store: {error}",
                            candidate.reference,
                            target.mode()
                        ))
                    })?
                    .is_some();
                if already_present {
                    continue;
                }

                let in_source = source_store
                    .get(candidate.namespace, &candidate.reference)
                    .map_err(|error| {
                        MicrosandboxError::Custom(format!(
                            "failed to inspect `{}` in source {} store: {error}",
                            candidate.reference,
                            source_store.mode()
                        ))
                    })?
                    .is_some();
                if !in_source {
                    return Err(MicrosandboxError::Custom(format!(
                        "secret store reference `{}` was not found in either {} or {} store",
                        candidate.reference,
                        target.mode(),
                        source_store.mode()
                    )));
                }

                to_transfer.push(candidate.label);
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
                return SandboxSecretMigration {
                    name: row.name.clone(),
                    status: SecretMigrationStatus::Failed,
                    migrated_secrets: 0,
                    env_vars: env_vars.into_iter().collect(),
                    cleared_stale_overrides: false,
                    message: Some(error.to_string()),
                };
            }
            Err(error) => {
                return SandboxSecretMigration {
                    name: row.name.clone(),
                    status: SecretMigrationStatus::Failed,
                    migrated_secrets: 0,
                    env_vars: env_vars.into_iter().collect(),
                    cleared_stale_overrides: false,
                    message: Some(format!("secret preview task failed: {error}")),
                };
            }
        }
    }

    if eligible_count == 0 && !prepared.cleared_stale_overrides {
        return SandboxSecretMigration {
            name: row.name.clone(),
            status: SecretMigrationStatus::Unchanged,
            migrated_secrets: 0,
            env_vars: Vec::new(),
            cleared_stale_overrides: false,
            message: None,
        };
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

/// Open `<home>/db/msb.db` strictly read-only (`read_only(true)`, `create_if_missing(false)`)
/// after private-storage inspection validation, tolerating pre-v0.8 schemas that lack
/// `active_config` or `caller_config_overrides` without creating files, running migrations, or
/// altering file permissions.
async fn load_rows_read_only(
    home: &Path,
    sandbox_name: Option<&str>,
) -> MicrosandboxResult<Vec<sandbox_entity::Model>> {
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

    let columns: BTreeSet<String> = sqlx::query("PRAGMA table_info(sandbox)")
        .fetch_all(&mut conn)
        .await
        .map_err(|error| MicrosandboxError::Custom(error.to_string()))?
        .into_iter()
        .filter_map(|row| row.try_get::<String, _>(1).ok())
        .collect();

    if !columns.contains("config") {
        let _ = conn.close().await;
        if let Some(name) = sandbox_name {
            return Err(MicrosandboxError::SandboxNotFound(name.to_string()));
        }
        return Ok(Vec::new());
    }

    let has_active = columns.contains("active_config");
    let has_overrides = columns.contains("caller_config_overrides");
    let rows = match sandbox_name {
        Some(name) => {
            let sql = match (has_active, has_overrides) {
                (true, true) => {
                    "SELECT name, config, active_config, caller_config_overrides FROM sandbox WHERE name = ?"
                }
                (true, false) => {
                    "SELECT name, config, active_config, NULL FROM sandbox WHERE name = ?"
                }
                (false, true) => {
                    "SELECT name, config, NULL, caller_config_overrides FROM sandbox WHERE name = ?"
                }
                (false, false) => "SELECT name, config, NULL, NULL FROM sandbox WHERE name = ?",
            };
            sqlx::query(sql)
                .bind(name)
                .fetch_all(&mut conn)
                .await
                .map_err(|error| MicrosandboxError::Custom(error.to_string()))?
        }
        None => {
            let sql = match (has_active, has_overrides) {
                (true, true) => {
                    "SELECT name, config, active_config, caller_config_overrides FROM sandbox ORDER BY name ASC"
                }
                (true, false) => {
                    "SELECT name, config, active_config, NULL FROM sandbox ORDER BY name ASC"
                }
                (false, true) => {
                    "SELECT name, config, NULL, caller_config_overrides FROM sandbox ORDER BY name ASC"
                }
                (false, false) => "SELECT name, config, NULL, NULL FROM sandbox ORDER BY name ASC",
            };
            sqlx::query(sql)
                .fetch_all(&mut conn)
                .await
                .map_err(|error| MicrosandboxError::Custom(error.to_string()))?
        }
    };
    let _ = conn.close().await;

    let mut models = Vec::with_capacity(rows.len());
    for row in rows {
        let name: String = row
            .try_get(0)
            .map_err(|error| MicrosandboxError::Custom(error.to_string()))?;
        let config: String = row
            .try_get(1)
            .map_err(|error| MicrosandboxError::Custom(error.to_string()))?;
        let active_config: Option<String> = row.try_get(2).ok().flatten();
        let caller_config_overrides: Option<String> = row.try_get(3).ok().flatten();

        models.push(sandbox_entity::Model {
            id: 0,
            name,
            config,
            caller_config_overrides,
            active_config,
            status: SandboxStatus::Stopped,
            network_slot: None,
            ephemeral: false,
            created_at: None,
            updated_at: None,
        });
    }

    if let Some(name) = sandbox_name
        && models.is_empty()
    {
        return Err(MicrosandboxError::SandboxNotFound(name.to_string()));
    }

    Ok(models)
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

    let mut env_vars = BTreeSet::new();
    let mut distinct_pairs = BTreeSet::<(String, String)>::new();

    let config_has_literals = collect_literal_secrets(&config, &mut env_vars, &mut distinct_pairs)?;
    let active_has_literals = match &active_config {
        Some(active) => collect_literal_secrets(active, &mut env_vars, &mut distinct_pairs)?,
        None => false,
    };
    let overrides_have_literals =
        collect_override_literal_secrets(&config, &mut env_vars, &mut distinct_pairs)?;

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

fn collect_literal_secrets(
    config: &SandboxConfig,
    env_vars: &mut BTreeSet<String>,
    distinct_pairs: &mut BTreeSet<(String, String)>,
) -> MicrosandboxResult<bool> {
    let Some(secrets) = &config.spec.network.secrets else {
        return Ok(false);
    };

    let mut found = false;
    for entry in &secrets.secrets {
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
        distinct_pairs.insert((entry.env_var.clone(), entry.value.as_str().to_owned()));
    }

    Ok(found)
}

fn collect_override_literal_secrets(
    config: &SandboxConfig,
    env_vars: &mut BTreeSet<String>,
    distinct_pairs: &mut BTreeSet<(String, String)>,
) -> MicrosandboxResult<bool> {
    let Some(entries) = config
        .caller_config_overrides
        .as_ref()
        .and_then(|overrides| overrides.spec.network.secrets.as_ref())
        .and_then(|secrets| secrets.get_secrets())
    else {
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
        distinct_pairs.insert((entry.env_var.clone(), entry.value.as_str().to_owned()));
    }

    Ok(found)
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

    let (prepared, staged, source_managed_to_cleanup, env_vars, migrated_count) =
        task::spawn_blocking(move || {
            // Only freshly minted `msb-managed/` entries created from legacy plaintext are armed
            // for rollback. Existing `Store` references transferred during `--to` (especially
            // shared `User` secrets) must never be deleted on rollback, or a failed/conflicting
            // row could delete a secret already owned by another sandbox or concurrent migration.
            let mut staged = StagedManagedSecrets::new(target_store.clone(), Vec::new());
            let mut source_managed_to_cleanup = Vec::<String>::new();
            let mut ref_by_pair = BTreeMap::<(String, String), String>::new();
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
                        &mut updated,
                        &mut ref_by_pair,
                        &mut staged,
                    )?;
                    *secrets_patch = secrets_patch.clone().replace_secrets(updated);
                }

                if let Some(source) = &source_store {
                    for candidate in &prepared.transfer_refs {
                        let already_in_target = target_store
                            .get(candidate.namespace, &candidate.reference)
                            .map_err(|error| {
                                MicrosandboxError::Custom(format!(
                                    "failed to check `{}` in target {} store: {error}",
                                    candidate.reference,
                                    target_store.mode()
                                ))
                            })?
                            .is_some();
                        if already_in_target {
                            continue;
                        }

                        let value = source
                            .get(candidate.namespace, &candidate.reference)
                            .map_err(|error| {
                                MicrosandboxError::Custom(format!(
                                    "failed to read `{}` from source {} store: {error}",
                                    candidate.reference,
                                    source.mode()
                                ))
                            })?
                            .ok_or_else(|| {
                                MicrosandboxError::Custom(format!(
                                    "secret store reference `{}` was not found in either {} or {} store",
                                    candidate.reference,
                                    target_store.mode(),
                                    source.mode()
                                ))
                            })?;

                        target_store
                            .set(candidate.namespace, &candidate.reference, value.as_slice())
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
                        if readback.as_slice() != value.as_slice() {
                            return Err(MicrosandboxError::Custom(format!(
                                "transferred secret `{}` failed read-back verification",
                                candidate.reference
                            )));
                        }

                        transferred_count += 1;
                        env_vars.insert(candidate.label.clone());
                        if candidate.namespace == SecretNamespace::Managed {
                            source_managed_to_cleanup.push(candidate.reference.clone());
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
                source_managed_to_cleanup,
                env_vars.into_iter().collect::<Vec<_>>(),
                migrated_count,
            ))
        })
        .await
        .map_err(|error| {
            MicrosandboxError::Runtime(format!("secret migration staging task failed: {error}"))
        })??;

    let needs_db_update = prepared.config_has_literals
        || prepared.active_has_literals
        || prepared.overrides_have_literals
        || prepared.cleared_stale_overrides;

    if !needs_db_update && migrated_count == 0 {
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
        new_config_json,
        new_active_json,
        new_overrides_json,
        staged,
        source_managed_to_cleanup,
        migrated_count,
        env_vars,
    }))
}

/// Convert inline literal secrets in `entries` into freshly minted `msb-managed/` references,
/// deduplicating identical `(env_var, value)` pairs within the same row, arming each new
/// reference in `staged` before writing, and verifying read-back equality before clearing the
/// in-memory literal.
fn stage_and_verify_entries(
    store: &SecretStore,
    catalog_uuid: &str,
    owner_uuid: &str,
    entries: &mut [SecretEntry],
    ref_by_pair: &mut BTreeMap<(String, String), String>,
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

        let pair = (entry.env_var.clone(), entry.value.as_str().to_owned());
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
    update: &StagedRowUpdate,
) -> MicrosandboxResult<bool> {
    let row_id = row.id;
    let row_name = row.name.clone();
    let expected_config = row.config.clone();
    let expected_active = row.active_config.clone();
    let expected_overrides = row.caller_config_overrides.clone();
    let new_config = update.new_config_json.clone();
    let new_active = update.new_active_json.clone();
    let new_overrides = update.new_overrides_json.clone();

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
                if LocalContext::has_pending_replacement(&txn, &row_name).await? {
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
    use std::{fs, path::Path, time::Duration};

    use microsandbox_db::entity::sandbox::{self as sandbox_entity, SandboxStatus};
    use microsandbox_types::{
        HostPattern, SecretEntry, SecretSource, SecretSubstitution, SecretViolationAction,
        SecretsConfig,
    };
    use sea_orm::{ActiveModelTrait, ActiveValue::Set, ColumnTrait, EntityTrait, QueryFilter};
    use zeroize::Zeroizing;

    use super::{
        LegacySecretInventory, SecretMigrationOptions, SecretMigrationStatus, commit_row_cas,
        prepare_row_migration, stage_and_verify_row,
    };
    use crate::{
        context::LocalContext,
        sandbox::SandboxConfig,
        secret_store::backend::{SecretNamespace, SecretStore, SecretStoreMode},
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

        let committed = commit_row_cas(pools.write(), &inserted, &update)
            .await
            .unwrap();
        assert!(!committed);

        update.staged.rollback().await;
        assert_eq!(count_managed_files(&secrets_dir), 0);
    }

    #[tokio::test]
    async fn migration_waits_for_sandbox_transition_guard_and_reloads_post_start_row() {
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

    #[tokio::test]
    async fn dry_run_opens_catalog_read_only_without_creating_db_or_repairing_permissions() {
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
            .build()
            .unwrap();
        let report = fresh_local
            .migrate_secrets(&SecretMigrationOptions {
                sandbox: Some("dry-run-box".to_string()),
                to: Some(SecretStoreMode::File),
                dry_run: true,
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

    #[tokio::test]
    async fn dry_run_and_inventory_scan_decode_v0_6_5_catalog_rows_without_mutating_sqlite() {
        use sea_orm::sqlx::{self, Connection, SqliteConnection, sqlite::SqliteConnectOptions};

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
            .build()
            .unwrap();
        let report = local
            .migrate_secrets(&SecretMigrationOptions {
                sandbox: Some("v065-box".to_string()),
                to: Some(SecretStoreMode::File),
                dry_run: true,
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
    }
}
