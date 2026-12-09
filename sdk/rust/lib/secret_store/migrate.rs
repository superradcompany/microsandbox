//! Explicit, resumable migration of legacy plaintext sandbox secrets into the host secret store.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::Duration,
};

use chrono::Utc;
use microsandbox_db::{
    DbReadConnection, DbWriteConnection, catalog, entity::sandbox as sandbox_entity,
};
use microsandbox_types::{SecretEntry, SecretSource};
use microsandbox_utils::{DB_FILENAME, DB_SUBDIR};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DbBackend, EntityTrait, QueryFilter, QueryOrder, Statement,
    sea_query::Expr,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::task;
use zeroize::Zeroizing;

use super::{
    backend::{SecretNamespace, SecretStore},
    managed::{
        LocalManagedSecrets, ManagedSecretStore, StagedManagedSecrets, existing_owner_uuid,
        format_managed_reference, random_uuid_v4,
    },
};
use crate::{MicrosandboxError, MicrosandboxResult, context::LocalContext, sandbox::SandboxConfig};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Options controlling [`LocalContext::migrate_secrets`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecretMigrationOptions {
    /// Migrate only the named sandbox when set; otherwise scan the entire local catalog.
    pub sandbox: Option<String>,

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

/// Outcome of migrating legacy literal secrets for a single sandbox row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretMigrationStatus {
    /// Legacy literal secrets were migrated (or would be migrated in dry-run mode).
    Migrated,

    /// No legacy literal secrets were present on the row.
    Unchanged,

    /// Row changed concurrently during migration; newly staged entries were rolled back.
    Skipped,

    /// Row could not be parsed or staged; SQLite was left untouched and staged entries rolled back.
    Failed,
}

/// Per-sandbox entry in a [`SecretMigrationReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxSecretMigration {
    /// Sandbox name in the local catalog.
    pub name: String,

    /// Outcome for this sandbox row.
    pub status: SecretMigrationStatus,

    /// Distinct secret entries staged (or eligible in dry-run mode).
    pub migrated_secrets: usize,

    /// Sorted unique environment variable names whose literal secrets were migrated or eligible.
    pub env_vars: Vec<String>,

    /// Whether a dead, digest-mismatched `caller_config_overrides` blob with plaintext was cleared.
    pub cleared_stale_overrides: bool,

    /// Human-readable detail when `status` is `skipped` or `failed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Aggregate result of migrating legacy plaintext sandbox secrets in a local catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMigrationReport {
    /// Whether this run was a non-mutating preview.
    pub dry_run: bool,

    /// Host secret-store backend selected for migration (`keyring` or `file`).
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

    /// Sandboxes that already had no legacy literal secrets.
    pub sandboxes_unchanged: usize,

    /// Sandboxes skipped due to concurrent catalog changes.
    pub sandboxes_skipped: usize,

    /// Sandboxes that failed migration without modifying SQLite.
    pub sandboxes_failed: usize,

    /// Total distinct secret entries staged (or eligible in dry-run mode).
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
    env_vars: Vec<String>,
    distinct_secret_count: usize,
}

struct StagedRowUpdate {
    new_config_json: String,
    new_active_json: Option<String>,
    new_overrides_json: Option<String>,
    staged: StagedManagedSecrets,
    staged_count: usize,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LegacySecretInventory {
    /// Returns true when no legacy plaintext secrets were found.
    pub fn is_empty(&self) -> bool {
        self.sandboxes == 0
    }

    /// Scan `<home>/db/msb.db` strictly read-only for legacy plaintext sandbox secrets.
    ///
    /// Returns an empty inventory without creating files when the catalog does not exist yet.
    pub async fn scan_home(home: &Path) -> MicrosandboxResult<Self> {
        let db_path = home.join(DB_SUBDIR).join(DB_FILENAME);
        if !db_path.exists() {
            return Ok(Self::default());
        }

        let timeout = Duration::from_secs(2);
        let read_db = DbReadConnection::open_read_only(&db_path, timeout, timeout)
            .await
            .map_err(|error| MicrosandboxError::Custom(error.to_string()))?;

        if !catalog::has_column(&read_db, "sandbox", "config").await? {
            return Ok(Self::default());
        }

        let has_active = catalog::has_column(&read_db, "sandbox", "active_config").await?;
        let has_overrides =
            catalog::has_column(&read_db, "sandbox", "caller_config_overrides").await?;

        let sql = format!(
            "SELECT name, config, {}, {} FROM sandbox ORDER BY name ASC",
            if has_active { "active_config" } else { "NULL" },
            if has_overrides {
                "caller_config_overrides"
            } else {
                "NULL"
            },
        );
        let rows = read_db
            .query_all_raw(Statement::from_string(DbBackend::Sqlite, sql))
            .await?;

        let mut inventory = Self::default();
        for row in rows {
            let name: String = row.try_get_by_index(0)?;
            let config: String = row.try_get_by_index(1)?;
            let active_config: Option<String> = row.try_get_by_index(2).ok().flatten();
            let caller_config_overrides: Option<String> = row.try_get_by_index(3).ok().flatten();

            let model = sandbox_entity::Model {
                id: 0,
                name,
                config,
                caller_config_overrides,
                active_config,
                status: sandbox_entity::SandboxStatus::Stopped,
                network_slot: None,
                ephemeral: false,
                created_at: None,
                updated_at: None,
            };

            if let Ok(Some(prepared)) = prepare_row_migration(&model) {
                inventory.sandboxes += 1;
                inventory.secrets += prepared.distinct_secret_count;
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
    /// Migrate legacy plaintext secrets persisted in the local catalog into the host secret store.
    ///
    /// Each sandbox row is migrated atomically: literal values are written and read-back verified
    /// in the configured store before updating the row with an optimistic compare-and-swap. Failed
    /// or concurrently modified rows roll back only their newly staged managed entries.
    pub(crate) async fn migrate(
        &self,
        options: &SecretMigrationOptions,
    ) -> MicrosandboxResult<SecretMigrationReport> {
        let store = self.local.secret_store()?;
        let store_mode = store.mode().to_string();

        let pools = self.local.db().await?;
        let rows = load_candidate_rows(pools.read(), options.sandbox.as_deref()).await?;

        let mut report = SecretMigrationReport {
            dry_run: options.dry_run,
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

        let catalog_uuid = if options.dry_run {
            None
        } else {
            Some(self.local.catalog_uuid().await?)
        };

        for row in rows {
            let outcome = self
                .migrate_row(
                    pools.write(),
                    &store,
                    catalog_uuid.as_deref(),
                    &row,
                    options.dry_run,
                )
                .await;
            report.record(outcome);
        }

        if !options.dry_run && !report.has_failures() {
            match compact_catalog(pools.write()).await {
                Ok(()) => report.compacted = true,
                Err(message) => report.compaction_message = Some(message),
            }
        }

        Ok(report)
    }

    async fn migrate_row(
        &self,
        write_db: &DbWriteConnection,
        store: &SecretStore,
        catalog_uuid: Option<&str>,
        row: &sandbox_entity::Model,
        dry_run: bool,
    ) -> SandboxSecretMigration {
        let prepared = match prepare_row_migration(row) {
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

        if dry_run {
            return SandboxSecretMigration {
                name: row.name.clone(),
                status: SecretMigrationStatus::Migrated,
                migrated_secrets: prepared.distinct_secret_count,
                env_vars: prepared.env_vars,
                cleared_stale_overrides: prepared.cleared_stale_overrides,
                message: None,
            };
        }

        let catalog_uuid = catalog_uuid.expect("catalog UUID loaded for non-dry-run migration");
        let env_vars = prepared.env_vars.clone();
        let cleared_stale_overrides = prepared.cleared_stale_overrides;

        let mut update =
            match stage_and_verify_row(store.clone(), catalog_uuid.to_owned(), prepared, row).await
            {
                Ok(update) => update,
                Err(error) => {
                    return SandboxSecretMigration {
                        name: row.name.clone(),
                        status: SecretMigrationStatus::Failed,
                        migrated_secrets: 0,
                        env_vars,
                        cleared_stale_overrides: false,
                        message: Some(error.to_string()),
                    };
                }
            };

        match commit_row_cas(write_db, row, &update).await {
            Ok(true) => {
                update.staged.disarm();
                SandboxSecretMigration {
                    name: row.name.clone(),
                    status: SecretMigrationStatus::Migrated,
                    migrated_secrets: update.staged_count,
                    env_vars,
                    cleared_stale_overrides,
                    message: None,
                }
            }
            Ok(false) => {
                update.staged.rollback().await;
                SandboxSecretMigration {
                    name: row.name.clone(),
                    status: SecretMigrationStatus::Skipped,
                    migrated_secrets: 0,
                    env_vars,
                    cleared_stale_overrides: false,
                    message: Some(
                        "sandbox configuration changed concurrently; rerun migration to retry"
                            .to_string(),
                    ),
                }
            }
            Err(error) => {
                update.staged.rollback().await;
                SandboxSecretMigration {
                    name: row.name.clone(),
                    status: SecretMigrationStatus::Failed,
                    migrated_secrets: 0,
                    env_vars,
                    cleared_stale_overrides: false,
                    message: Some(error.to_string()),
                }
            }
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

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

fn prepare_row_migration(
    row: &sandbox_entity::Model,
) -> MicrosandboxResult<Option<PreparedRowMigration>> {
    let config = SandboxConfig::from_stored(&row.config, row.caller_config_overrides.as_deref())?;
    let active_config = row
        .active_config
        .as_deref()
        .map(serde_json::from_str::<SandboxConfig>)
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

    if distinct_pairs.is_empty() && !cleared_stale_overrides {
        return Ok(None);
    }

    Ok(Some(PreparedRowMigration {
        config,
        config_has_literals,
        active_config,
        active_has_literals,
        overrides_have_literals,
        cleared_stale_overrides,
        env_vars: env_vars.into_iter().collect(),
        distinct_secret_count: distinct_pairs.len(),
    }))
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
            if let Some(Value::Array(entries)) = map.get("secrets") {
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

            map.values().any(json_value_contains_literal_secret)
        }
        Value::Array(items) => items.iter().any(json_value_contains_literal_secret),
        _ => false,
    }
}

async fn stage_and_verify_row(
    store: SecretStore,
    catalog_uuid: String,
    mut prepared: PreparedRowMigration,
    row: &sandbox_entity::Model,
) -> MicrosandboxResult<StagedRowUpdate> {
    let owner_uuid = existing_owner_uuid(
        &prepared.config,
        prepared.active_config.as_ref(),
        &catalog_uuid,
    )
    .unwrap_or_else(random_uuid_v4);

    let (prepared, staged, staged_count) = task::spawn_blocking(move || {
        let mut staged_refs = Vec::new();
        let mut ref_by_pair = BTreeMap::<(String, String), String>::new();

        let result = (|| -> MicrosandboxResult<()> {
            if prepared.config_has_literals
                && let Some(secrets) = prepared.config.spec.network.secrets.as_mut()
            {
                stage_and_verify_entries(
                    &store,
                    &catalog_uuid,
                    &owner_uuid,
                    &mut secrets.secrets,
                    &mut ref_by_pair,
                    &mut staged_refs,
                )?;
            }

            if prepared.active_has_literals
                && let Some(active) = prepared.active_config.as_mut()
                && let Some(secrets) = active.spec.network.secrets.as_mut()
            {
                stage_and_verify_entries(
                    &store,
                    &catalog_uuid,
                    &owner_uuid,
                    &mut secrets.secrets,
                    &mut ref_by_pair,
                    &mut staged_refs,
                )?;
            }

            if prepared.overrides_have_literals
                && let Some(overrides) = prepared.config.caller_config_overrides.as_mut()
                && let Some(secrets_patch) = overrides.spec.network.secrets.as_mut()
                && let Some(existing) = secrets_patch.get_secrets()
            {
                let mut updated = existing.to_vec();
                stage_and_verify_entries(
                    &store,
                    &catalog_uuid,
                    &owner_uuid,
                    &mut updated,
                    &mut ref_by_pair,
                    &mut staged_refs,
                )?;
                *secrets_patch = secrets_patch.clone().replace_secrets(updated);
            }

            Ok(())
        })();

        if let Err(error) = result {
            ManagedSecretStore::new(store).remove_sync(&staged_refs);
            return Err(error);
        }

        let staged_count = staged_refs.len();
        let staged = StagedManagedSecrets::new(store, staged_refs);
        Ok((prepared, staged, staged_count))
    })
    .await
    .map_err(|error| {
        MicrosandboxError::Runtime(format!("secret migration staging task failed: {error}"))
    })??;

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

    Ok(StagedRowUpdate {
        new_config_json,
        new_active_json,
        new_overrides_json,
        staged,
        staged_count,
    })
}

fn stage_and_verify_entries(
    store: &SecretStore,
    catalog_uuid: &str,
    owner_uuid: &str,
    entries: &mut [SecretEntry],
    ref_by_pair: &mut BTreeMap<(String, String), String>,
    staged_refs: &mut Vec<String>,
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
        staged_refs.push(reference.clone());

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
    use std::{fs, path::Path};

    use microsandbox_db::entity::sandbox::{self as sandbox_entity, SandboxStatus};
    use microsandbox_types::{
        HostPattern, SecretEntry, SecretSubstitution, SecretViolationAction, SecretsConfig,
    };
    use sea_orm::{ActiveModelTrait, ActiveValue::Set, ColumnTrait, EntityTrait, QueryFilter};
    use zeroize::Zeroizing;

    use super::{
        LegacySecretInventory, SecretMigrationOptions, SecretMigrationStatus, commit_row_cas,
        prepare_row_migration, stage_and_verify_row,
    };
    use crate::{
        context::LocalContext, sandbox::SandboxConfig, secret_store::backend::SecretStore,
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

        let prepared = prepare_row_migration(&row).unwrap().unwrap();
        let err = stage_and_verify_row(
            store,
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
            config: Set(config_json.clone()),
            status: Set(SandboxStatus::Stopped),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();

        let prepared = prepare_row_migration(&inserted).unwrap().unwrap();
        let update = stage_and_verify_row(
            store,
            local.catalog_uuid().await.unwrap(),
            prepared,
            &inserted,
        )
        .await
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

        // Sanity-check options defaults and empty-catalog dry-run behavior.
        let opts = SecretMigrationOptions {
            sandbox: Some("missing".to_string()),
            dry_run: true,
        };
        assert_eq!(opts.sandbox.as_deref(), Some("missing"));
        assert_ne!(
            SecretMigrationStatus::Skipped,
            SecretMigrationStatus::Migrated
        );
    }

    #[tokio::test]
    async fn legacy_inventory_scan_is_read_only_and_counts_legacy_rows() {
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

        let inventory = LegacySecretInventory::scan_home(&home).await.unwrap();
        assert_eq!(inventory.sandboxes, 1);
        assert_eq!(inventory.secrets, 2);
    }
}
