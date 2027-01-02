//! Atomic snapshot retirement and recovery of interrupted directory cleanup.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

#[cfg(windows)]
use cap_primitives::fs::_WindowsByHandle;
use cap_primitives::fs::{FollowSymlinks, open_dir_nofollow};
use cap_std::fs::Dir;
#[cfg(unix)]
use cap_std::fs::MetadataExt;
use microsandbox_image::storage_lease::StorageLease;
use microsandbox_runtime::checkpoint::MemoryCacheState;
use microsandbox_runtime::ipc::SandboxLifecycleGuard;
use microsandbox_utils::process_lock;
use sea_orm::{ColumnTrait, ConnectionTrait, DatabaseBackend, EntityTrait, QueryFilter, Statement};
use sha2::{Digest, Sha256};

use crate::context::LocalContext;
use crate::db::entity::{run, sandbox, snapshot};
use crate::sandbox::validate_sandbox_name;
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const MEMORY_CACHE_EVICT_BATCH_LIMIT: usize = 8;
const MEMORY_CACHE_EVICT_MAX_RETRIES: usize = 3;
const MEMORY_CACHE_SCAN_PAGE_SIZE: i64 = 64;
const PENDING_MEMORY_EVICTIONS_TABLE: &str = "microsandbox_pending_memory_evictions";
const PENDING_MEMORY_EVICTIONS_CLEAR_TIMEOUT: std::time::Duration =
    std::time::Duration::from_millis(250);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StoreCleanup {
    /// Reclaimed, absent, or owned by a runtime whose next stop will request cleanup.
    Finished,
    /// A source transition or capture publication still owns the stopped store.
    Deferred,
}

#[derive(Debug, PartialEq, Eq)]
struct CheckpointCatalogWatermark {
    count: i64,
    max_rowid: i64,
    sum_rowid: i64,
    max_indexed_at: String,
    publishing_count: i64,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// The caller holds the source's exclusive lease (and group lock when grouped). Readers
/// see either a complete artifact or no artifact; recursive cleanup never uses its live name.
pub(super) fn quarantine(source: &Path) -> MicrosandboxResult<()> {
    let parent = source
        .parent()
        .ok_or_else(|| std::io::Error::other("snapshot has no parent"))?;
    let (path, lock) = prepare_retirement(parent, source.file_name().unwrap())?;
    let root = parent.join(".snapshot-deletions");
    std::fs::rename(source, path.join("payload")).map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!("move snapshot into deletion quarantine: {error}"),
        )
    })?;
    sync_dir(parent)?;
    sync_dir(&path)?;
    std::fs::remove_dir_all(path.join("payload")).map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!("remove quarantined snapshot: {error}"),
        )
    })?;
    // Keep the intent until catalog deletion has committed. Recovery may finish the row
    // removal if the process dies between retiring the directory and updating the index.
    drop(lock);
    sync_dir(&root)?;
    Ok(())
}

/// Create a recoverable catalog-retirement receipt without changing the live member.
/// The returned lock must span publication. A complete-generation publisher places this
/// record in its private view, making the absent member and recovery intent visible together.
pub(super) fn prepare_retirement(
    parent: &Path,
    name: &std::ffi::OsStr,
) -> MicrosandboxResult<(PathBuf, File)> {
    let name_path = Path::new(name);
    if name_path.components().count() != 1
        || !matches!(name_path.components().next(), Some(Component::Normal(_)))
    {
        return Err(std::io::Error::other("invalid snapshot retirement name").into());
    }
    let root = parent.join(".snapshot-deletions");
    std::fs::create_dir_all(&root)?;
    if !std::fs::symlink_metadata(&root)?.file_type().is_dir() {
        return Err(
            std::io::Error::other("snapshot deletion directory is not a real directory").into(),
        );
    }
    let coordination = coordinate(&root)?;
    let path = root.join(format!("delete-{:032x}", rand::random::<u128>()));
    std::fs::create_dir(&path)?;
    let lock = process_lock::open_lock_file(&path.join("active.lock"))?;
    process_lock::lock_exclusive(&lock)?;
    let record = path.join("source.json");
    let temporary = path.join("source.json.part");
    let mut file = File::create(&temporary)?;
    file.write_all(&serde_json::to_vec(&PathBuf::from(name))?)?;
    file.sync_all()?;
    drop(file);

    std::fs::rename(&temporary, &record)?;
    sync_dir(&path)?;
    sync_dir(&root)?;
    drop(coordination);
    Ok((path, lock))
}

/// Recovery never removes a new artifact at the original name. Only an absent source permits
/// deletion of its stale catalog row. The exact entry lease spans that check and row deletion.
pub(super) async fn recover_parent(local: &LocalContext, parent: &Path) -> MicrosandboxResult<()> {
    super::group::recover_histories(local, parent).await?;

    // Recovery creates namespace leases and retires journal paths too. It must
    // enter before those operations, otherwise a group exchange could move its
    // journal while the worker is still using the old pathname. Busy recovery is
    // deferred; never wait on admission while catalog initialization owns locks.
    let writer = if super::group::is_group(parent) {
        let Some(writer) = super::writer::WriterLease::try_acquire(parent)? else {
            return Ok(());
        };
        Some(writer)
    } else {
        None
    };
    recover_parent_owned(local, parent, writer).await
}

/// A whole-history remover already owns admission; do not skip its final recovery pass.
pub(super) async fn recover_parent_admitted(
    local: &LocalContext,
    parent: &Path,
    writer: super::writer::WriterLease,
) -> MicrosandboxResult<()> {
    writer.validate(parent)?;
    recover_parent_owned(local, parent, Some(writer)).await
}

async fn recover_parent_owned(
    local: &LocalContext,
    parent: &Path,
    writer: Option<super::writer::WriterLease>,
) -> MicrosandboxResult<()> {
    if let Some(admission) = writer.clone() {
        let directory = parent.to_path_buf();
        tokio::task::spawn_blocking(move || {
            let _admission = admission;
            super::group::recover_retired(&directory)
        })
        .await
        .map_err(|error| {
            MicrosandboxError::Custom(format!("group generation recovery: {error}"))
        })??;
    }
    let root = parent.join(".snapshot-deletions");
    match std::fs::symlink_metadata(&root) {
        Ok(metadata) if metadata.file_type().is_dir() => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
        Ok(_) => {
            return Err(std::io::Error::other(
                "snapshot deletion directory is not a real directory",
            )
            .into());
        }
    }
    let entries = match std::fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let mut deleted_rows = false;
    let mut recovered_memory_ids = BTreeSet::new();
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_dir()
            || !entry.file_name().to_string_lossy().starts_with("delete-")
        {
            continue;
        }
        let coordination = coordinate(&root)?;
        let lock = match process_lock::open_existing_lock_file(&entry.path().join("active.lock")) {
            Ok(lock) => lock,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match process_lock::create_new_lock_file(&entry.path().join("active.lock")) {
                    Ok(lock) => lock,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error.into()),
                }
            }
            Err(error) => return Err(error.into()),
        };
        if !process_lock::try_lock_exclusive(&lock)? {
            continue;
        }
        drop(coordination);
        let record = match std::fs::read(entry.path().join("source.json")) {
            Ok(record) => record,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                discard(&entry.path())?;
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        let name: PathBuf = match serde_json::from_slice(&record) {
            Ok(name) => name,
            Err(error) => {
                // Older writers could leave a partial record before moving the source.
                // Without a valid name, never discard a quarantined payload or an index row.
                match std::fs::symlink_metadata(entry.path().join("payload")) {
                    Err(missing) if missing.kind() == std::io::ErrorKind::NotFound => {
                        discard(&entry.path())?;
                        continue;
                    }
                    Err(error) => return Err(error.into()),
                    Ok(_) => {
                        return Err(MicrosandboxError::SnapshotIntegrity(format!(
                            "cannot read snapshot deletion record {}: {error}; quarantined payload retained at {}; inspect the journal before retrying",
                            entry.path().join("source.json").display(),
                            entry.path().join("payload").display(),
                        )));
                    }
                }
            }
        };
        if name.components().count() != 1
            || !matches!(name.components().next(), Some(Component::Normal(_)))
        {
            return Err(std::io::Error::other("invalid snapshot deletion record").into());
        }
        let source = parent.join(name);
        let Some(lease) = StorageLease::try_exclusive(&source)? else {
            continue;
        };
        match std::fs::symlink_metadata(&source) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // The receipt may have arrived in a complete-directory exchange whose
                // publisher died before flushing the group's parent. Confirm that view
                // is durable before releasing its catalog/image roots.
                sync_dir(parent)?;
                if let Some(container) = parent.parent() {
                    sync_dir(container)?;
                }
                // Current rows use the resolved address; older catalogs can retain
                // the original spelling through a symlinked parent.
                let canonical_key = StorageLease::key(&source)?.display().to_string();
                let original_key = source.display().to_string();
                let result = snapshot::Entity::delete_many()
                    .filter(snapshot::Column::ArtifactPath.is_in([canonical_key, original_key]))
                    .exec(local.db().await?.write())
                    .await?;
                deleted_rows |= result.rows_affected > 0;
                super::store::recompute_children(local.db().await?.write()).await?;
            }
            Err(error) => return Err(error.into()),
            Ok(_) => {} // Publication or a crash before retirement left a valid live name.
        }
        let path = entry.path();
        let worker_writer = writer.clone();
        let recovered_memory = tokio::task::spawn_blocking(move || {
            let _guards = (lease, lock, worker_writer);
            let memory_id = checkpoint_memory_id(&path.join("payload"));
            discard(&path)?;
            Ok::<_, MicrosandboxError>(memory_id)
        })
        .await
        .map_err(|error| {
            MicrosandboxError::Custom(format!("snapshot cleanup recovery: {error}"))
        })??;
        if let Some(memory_id) = recovered_memory {
            recovered_memory_ids.insert(memory_id);
        }
    }
    let recorded = !recovered_memory_ids.is_empty();
    if recorded {
        record_pending_memory_evictions_before_delete(local, &recovered_memory_ids).await;
    }
    if recorded || deleted_rows {
        evict_pending_snapshot_memory_cache(local).await;
    }
    Ok(())
}

fn read_checkpoint_memory_id(
    artifact_path: &Path,
) -> Result<Option<microsandbox_image::checkpoint::ObjectId>, String> {
    let checkpoint_dir = artifact_path.join(super::create::CHECKPOINT_DIRECTORY);
    match microsandbox_image::checkpoint::CheckpointClosure::inspect_manifest(&checkpoint_dir, None)
    {
        Ok(manifest) => Ok(Some(manifest.memory)),
        Err(microsandbox_image::ImageError::Io(error))
            if error.kind() == io::ErrorKind::NotFound =>
        {
            Ok(None)
        }
        Err(error) => Err(format!(
            "inspect checkpoint manifest {}: {error}",
            checkpoint_dir.display()
        )),
    }
}

/// Extract the logical memory manifest `ObjectId` from a local checkpoint directory, if present.
pub(super) fn checkpoint_memory_id(
    artifact_path: &Path,
) -> Option<microsandbox_image::checkpoint::ObjectId> {
    match read_checkpoint_memory_id(artifact_path) {
        Ok(memory_id) => memory_id,
        Err(error) => {
            tracing::warn!(%error, "could not read checkpoint memory id for cache eviction");
            None
        }
    }
}

async fn record_pending_memory_evictions(
    db: &microsandbox_db::DbWriteConnection,
    candidates: &BTreeSet<microsandbox_image::checkpoint::ObjectId>,
) -> Result<(), sea_orm::DbErr> {
    let ids: Vec<String> = candidates.iter().map(|id| id.as_str().to_owned()).collect();
    db.transaction_immediate(|txn| {
        let ids = ids.clone();
        async move {
            if !microsandbox_db::catalog::has_table(&txn, PENDING_MEMORY_EVICTIONS_TABLE).await? {
                txn.execute_unprepared(
                    "CREATE TABLE microsandbox_pending_memory_evictions (\
                        seq INTEGER PRIMARY KEY AUTOINCREMENT, \
                        memory_id TEXT NOT NULL UNIQUE\
                    )",
                )
                .await?;
            }
            for memory_id in ids {
                txn.execute_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "INSERT OR REPLACE INTO microsandbox_pending_memory_evictions (memory_id) VALUES (?)",
                    [memory_id.into()],
                ))
                .await?;
            }
            Ok((txn, ()))
        }
    })
    .await
}

async fn load_pending_memory_evictions(
    db: &microsandbox_db::DbReadConnection,
) -> Result<BTreeMap<microsandbox_image::checkpoint::ObjectId, i64>, sea_orm::DbErr> {
    if !microsandbox_db::catalog::has_table(db, PENDING_MEMORY_EVICTIONS_TABLE).await? {
        return Ok(BTreeMap::new());
    }
    let rows = db
        .query_all_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "SELECT memory_id, seq FROM microsandbox_pending_memory_evictions ORDER BY seq ASC",
        ))
        .await?;
    let mut pending = BTreeMap::new();
    for row in rows {
        let raw_id: String = row.try_get("", "memory_id")?;
        let seq: i64 = row.try_get("", "seq")?;
        if let Ok(id) = microsandbox_image::checkpoint::ObjectId::new(raw_id) {
            pending.insert(id, seq);
        }
    }
    Ok(pending)
}

async fn clear_pending_memory_evictions(
    db: &microsandbox_db::DbWriteConnection,
    entries: Vec<(microsandbox_image::checkpoint::ObjectId, i64)>,
) {
    if entries.is_empty() {
        return;
    }
    let write = db.transaction_immediate(|txn| {
        let entries = entries.clone();
        async move {
            if !microsandbox_db::catalog::has_table(&txn, PENDING_MEMORY_EVICTIONS_TABLE).await? {
                return Ok::<_, sea_orm::DbErr>((txn, ()));
            }
            for (id, expected_seq) in entries {
                txn.execute_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    "DELETE FROM microsandbox_pending_memory_evictions \
                     WHERE memory_id = ? AND seq = ?",
                    [id.as_str().into(), expected_seq.into()],
                ))
                .await?;
            }
            Ok::<_, sea_orm::DbErr>((txn, ()))
        }
    });
    match tokio::time::timeout(PENDING_MEMORY_EVICTIONS_CLEAR_TIMEOUT, write).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            tracing::warn!(%error, "could not clear pending memory cache eviction rows");
        }
        Err(_) => {
            tracing::debug!("deferred clearing pending memory cache eviction rows on busy writer");
        }
    }
}

pub(super) async fn record_pending_memory_evictions_before_delete(
    local: &LocalContext,
    candidates: &BTreeSet<microsandbox_image::checkpoint::ObjectId>,
) {
    if candidates.is_empty() || !is_default_cache_path(local).await {
        return;
    }
    let pools = match local.db().await {
        Ok(pools) => pools,
        Err(error) => {
            tracing::warn!(%error, "could not open catalog to record pending memory cache eviction");
            return;
        }
    };
    if let Err(error) = record_pending_memory_evictions(pools.write(), candidates).await {
        tracing::warn!(%error, "could not record pending memory cache eviction");
    }
}

async fn read_checkpoint_catalog_watermark(
    db: &microsandbox_db::DbReadConnection,
) -> Result<CheckpointCatalogWatermark, sea_orm::DbErr> {
    let row = db
        .query_one_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "SELECT COUNT(*) AS cnt, \
             COALESCE(MAX(rowid), 0) AS max_rowid, \
             COALESCE(SUM(rowid), 0) AS sum_rowid, \
             COALESCE(MAX(indexed_at), '') AS max_indexed_at, \
             COALESCE(SUM(CASE WHEN availability = 'publishing' THEN 1 ELSE 0 END), 0) AS pub_cnt \
             FROM snapshot_index WHERE state_kind = 'checkpoint'",
        ))
        .await?;
    let Some(row) = row else {
        return Ok(CheckpointCatalogWatermark {
            count: 0,
            max_rowid: 0,
            sum_rowid: 0,
            max_indexed_at: String::new(),
            publishing_count: 0,
        });
    };
    Ok(CheckpointCatalogWatermark {
        count: row.try_get("", "cnt")?,
        max_rowid: row.try_get("", "max_rowid")?,
        sum_rowid: row.try_get("", "sum_rowid")?,
        max_indexed_at: row.try_get("", "max_indexed_at")?,
        publishing_count: row.try_get("", "pub_cnt")?,
    })
}

async fn read_checkpoint_catalog_page(
    db: &microsandbox_db::DbReadConnection,
    after_path: Option<&str>,
) -> Result<Vec<(String, String)>, sea_orm::DbErr> {
    let statement = if let Some(after_path) = after_path {
        Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "SELECT artifact_path, availability FROM snapshot_index \
             WHERE state_kind = 'checkpoint' AND artifact_path > ? \
             ORDER BY artifact_path LIMIT ?",
            [after_path.into(), MEMORY_CACHE_SCAN_PAGE_SIZE.into()],
        )
    } else {
        Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "SELECT artifact_path, availability FROM snapshot_index \
             WHERE state_kind = 'checkpoint' \
             ORDER BY artifact_path LIMIT ?",
            [MEMORY_CACHE_SCAN_PAGE_SIZE.into()],
        )
    };
    let rows = db.query_all_raw(statement).await?;
    let mut page = Vec::with_capacity(rows.len());
    for row in rows {
        page.push((
            row.try_get("", "artifact_path")?,
            row.try_get("", "availability")?,
        ));
    }
    Ok(page)
}

async fn filter_candidates_against_catalog(
    db: &microsandbox_db::DbReadConnection,
    candidates: &mut BTreeMap<microsandbox_image::checkpoint::ObjectId, i64>,
    cleared: &mut Vec<(microsandbox_image::checkpoint::ObjectId, i64)>,
) -> Option<CheckpointCatalogWatermark> {
    let watermark = match read_checkpoint_catalog_watermark(db).await {
        Ok(watermark) => watermark,
        Err(error) => {
            tracing::warn!(%error, "could not query catalog watermark for memory cache eviction");
            return None;
        }
    };
    if watermark.publishing_count > 0 {
        return None;
    }

    let mut after_path: Option<String> = None;
    loop {
        let page = match read_checkpoint_catalog_page(db, after_path.as_deref()).await {
            Ok(page) => page,
            Err(error) => {
                tracing::warn!(%error, "could not query catalog page for memory cache eviction");
                return None;
            }
        };
        if page.is_empty() {
            break;
        }
        after_path = page.last().map(|(path, _)| path.clone());
        let page_len = page.len() as i64;
        let mut remaining = std::mem::take(candidates);
        let outcome = match tokio::task::spawn_blocking(move || {
            let mut referenced = Vec::new();
            for (artifact_path, availability) in page {
                if availability == "publishing" {
                    return None;
                }
                match read_checkpoint_memory_id(Path::new(&artifact_path)) {
                    Ok(Some(memory_id)) => {
                        if let Some(expected_seq) = remaining.remove(&memory_id) {
                            referenced.push((memory_id, expected_seq));
                        }
                        if remaining.is_empty() {
                            return Some((remaining, referenced));
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        tracing::warn!(
                            %error,
                            "could not inspect remaining checkpoint manifest; skipping memory cache eviction"
                        );
                        return None;
                    }
                }
            }
            Some((remaining, referenced))
        })
        .await
        {
            Ok(Some(outcome)) => outcome,
            Ok(None) => return None,
            Err(error) => {
                tracing::warn!(%error, "memory cache eviction catalog scan task failed");
                return None;
            }
        };
        *candidates = outcome.0;
        cleared.extend(outcome.1);
        if candidates.is_empty() || page_len < MEMORY_CACHE_SCAN_PAGE_SIZE {
            break;
        }
    }
    Some(watermark)
}

async fn is_default_cache_path(local: &LocalContext) -> bool {
    let Some(override_dir) = local.config().paths.cache.clone() else {
        return true;
    };
    let default_dir = local.config().home().join(microsandbox_utils::CACHE_SUBDIR);
    if override_dir == default_dir {
        return true;
    }
    tokio::task::spawn_blocking(move || {
        matches!(
            (
                std::fs::canonicalize(&override_dir),
                std::fs::canonicalize(&default_dir),
            ),
            (Ok(left), Ok(right)) if left == right
        )
    })
    .await
    .unwrap_or(false)
}

pub(crate) async fn evict_pending_snapshot_memory_cache(local: &LocalContext) {
    if !is_default_cache_path(local).await {
        return;
    }
    let pools = match local.db().await {
        Ok(pools) => pools,
        Err(error) => {
            tracing::warn!(%error, "could not open catalog for memory cache eviction");
            return;
        }
    };
    let candidates = match load_pending_memory_evictions(pools.read()).await {
        Ok(ids) => ids,
        Err(error) => {
            tracing::warn!(%error, "could not load pending memory cache evictions");
            return;
        }
    };
    if candidates.is_empty() {
        return;
    }

    let cache_root = local.memory_cache_dir();
    if matches!(
        tokio::fs::try_exists(cache_root.join("snapshots")).await,
        Ok(false)
    ) {
        clear_pending_memory_evictions(pools.write(), candidates.into_iter().collect()).await;
        return;
    }

    drain_pending_memory_evictions(pools.read(), pools.write(), &cache_root, candidates).await;
}

fn should_clear_pending_entry(
    cache: &microsandbox_runtime::checkpoint::MemoryCache,
    memory_id: &microsandbox_image::checkpoint::ObjectId,
    state: MemoryCacheState,
) -> bool {
    match state {
        MemoryCacheState::Removed => true,
        MemoryCacheState::Changed => !cache.entry_exists(memory_id),
        MemoryCacheState::InUse
        | MemoryCacheState::PendingHandoff
        | MemoryCacheState::MissingHandoffLock
        | MemoryCacheState::TooYoung
        | MemoryCacheState::Reclaimable
        | MemoryCacheState::Error => false,
    }
}

async fn drain_pending_memory_evictions(
    read_db: &microsandbox_db::DbReadConnection,
    write_db: &microsandbox_db::DbWriteConnection,
    cache_root: &Path,
    mut candidates: BTreeMap<microsandbox_image::checkpoint::ObjectId, i64>,
) {
    let mut cleared = Vec::new();
    let mut watermark =
        match filter_candidates_against_catalog(read_db, &mut candidates, &mut cleared).await {
            Some(watermark) => watermark,
            None => return,
        };
    if candidates.is_empty() {
        clear_pending_memory_evictions(write_db, cleared).await;
        return;
    }

    let open_root = cache_root.to_path_buf();
    let cache = match tokio::task::spawn_blocking(move || {
        microsandbox_runtime::checkpoint::MemoryCache::open(&open_root).map(Arc::new)
    })
    .await
    {
        Ok(Ok(cache)) => cache,
        Ok(Err(error)) => {
            tracing::warn!(%error, "could not open memory cache for eviction");
            clear_pending_memory_evictions(write_db, cleared).await;
            return;
        }
        Err(error) => {
            tracing::warn!(%error, "memory cache open task failed");
            clear_pending_memory_evictions(write_db, cleared).await;
            return;
        }
    };

    let mut retries = 0usize;
    while !candidates.is_empty() {
        let current_watermark = match read_checkpoint_catalog_watermark(read_db).await {
            Ok(current) => current,
            Err(error) => {
                tracing::warn!(%error, "could not recheck catalog watermark for memory cache eviction");
                break;
            }
        };
        if current_watermark.publishing_count > 0 {
            break;
        }
        if current_watermark != watermark {
            retries += 1;
            if retries > MEMORY_CACHE_EVICT_MAX_RETRIES {
                break;
            }
            watermark =
                match filter_candidates_against_catalog(read_db, &mut candidates, &mut cleared)
                    .await
                {
                    Some(refreshed) => refreshed,
                    None => break,
                };
            continue;
        }

        let batch: Vec<_> = candidates
            .iter()
            .take(MEMORY_CACHE_EVICT_BATCH_LIMIT)
            .map(|(id, seq)| (id.clone(), *seq))
            .collect();
        for (id, _) in &batch {
            candidates.remove(id);
        }
        let batch_cache = Arc::clone(&cache);
        let evict_result = tokio::task::spawn_blocking(move || {
            let mut evicted = Vec::new();
            for (memory_id, expected_seq) in batch {
                match batch_cache.evict_status(&memory_id) {
                    Ok(state) => {
                        if should_clear_pending_entry(&batch_cache, &memory_id, state) {
                            evicted.push((memory_id, expected_seq));
                        }
                    }
                    Err(error) => {
                        tracing::warn!(
                            %error,
                            memory_id = %memory_id,
                            "could not evict unreferenced memory cache entry"
                        );
                    }
                }
            }
            evicted
        })
        .await;
        match evict_result {
            Ok(evicted) => cleared.extend(evicted),
            Err(error) => {
                tracing::warn!(%error, "memory cache eviction worker task failed");
                break;
            }
        }
    }
    clear_pending_memory_evictions(write_db, cleared).await;
}

/// A removal has no later stop to rely on when its source is already stopped. Keep
/// contention queued in the shared worker; its individual attempts must not enqueue
/// themselves, or each retry would also request another complete memory-cache scan.
pub(super) async fn release_store_objects_after_removal(
    local: &LocalContext,
    source: &str,
) -> MicrosandboxResult<()> {
    if release_store_objects(local, source).await? == StoreCleanup::Deferred {
        local.schedule_stopped_storage_cleanup(source);
    }
    Ok(())
}

/// Release unused objects only after excluding both runtime activity and capture publication.
/// Captures can still be publishing after their VM exits, so the lifecycle lock alone is
/// insufficient. The existing transition -> lineage -> lifecycle order also fences restarts.
pub(crate) async fn release_store_objects(
    local: &LocalContext,
    source: &str,
) -> MicrosandboxResult<StoreCleanup> {
    if validate_sandbox_name(source).is_err() {
        return Ok(StoreCleanup::Finished);
    }
    if !checkpoint_store_may_exist(&local.sandboxes_dir(), source) {
        return Ok(StoreCleanup::Finished);
    }
    let db = local.db().await?;
    // Imported descriptors carry advisory source names. Do not create persistent lock
    // entries for absent sources, and bind cleanup to this catalog incarnation below.
    let Some(expected) = sandbox::Entity::find()
        .filter(sandbox::Column::Name.eq(source))
        .one(db.read())
        .await?
    else {
        return Ok(StoreCleanup::Finished);
    };
    // A restarted runtime can coexist with an older capture still publishing. Do not
    // keep a stop waiter alive for that capture when the next stop owns reclamation.
    if has_live_store_owner(local, &expected).await? {
        return Ok(StoreCleanup::Finished);
    }
    let run_dir = local.config().run_dir();
    let Some(transition) =
        microsandbox_runtime::ipc::try_acquire_transition_guard(&run_dir, source)?
    else {
        // Do not probe lifecycle ownership without transition ownership: taking that
        // lock even briefly could make an in-progress start mistake us for a runtime.
        return Ok(StoreCleanup::Deferred);
    };
    let lineage = microsandbox_runtime::ipc::try_acquire_snapshot_lineage_guard(&run_dir, source)?;
    // Probe lifecycle ownership even if capture publication is busy: recorded runtime
    // status can be stale. No earlier lock is acquired while this guard is held;
    // incomplete acquisition immediately drops every guard.
    let Some(lifecycle) = SandboxLifecycleGuard::try_acquire(&run_dir, source)? else {
        return Ok(StoreCleanup::Finished);
    };
    let Some(lineage) = lineage else {
        return Ok(StoreCleanup::Deferred);
    };
    let Some(registered) = sandbox::Entity::find()
        .filter(sandbox::Column::Name.eq(source))
        .one(db.read())
        .await?
    else {
        return Ok(StoreCleanup::Finished);
    };
    if registered.id != expected.id || has_live_store_owner(local, &registered).await? {
        return Ok(StoreCleanup::Finished);
    }
    let sandboxes = local.sandboxes_dir();
    let source = source.to_owned();
    tokio::task::spawn_blocking(move || -> MicrosandboxResult<()> {
        // Cancellation of the async caller must not release guards during the filesystem scan.
        let _guards = (transition, lineage, lifecycle);
        match release_stopped_store(&sandboxes, &source) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result.map_err(Into::into),
        }
    })
    .await
    .map_err(|error| MicrosandboxError::Custom(format!("checkpoint object release: {error}")))??;
    Ok(StoreCleanup::Finished)
}

async fn has_live_store_owner(
    local: &LocalContext,
    registered: &sandbox::Model,
) -> MicrosandboxResult<bool> {
    if registered.status.has_active_runtime_state() {
        return Ok(true);
    }
    // Older Windows runtimes do not own the modern lifecycle lock. Retain their store
    // whenever a recorded active process is alive rather than treating a free lock as exit.
    let active_runs = run::Entity::find()
        .filter(run::Column::SandboxId.eq(registered.id))
        .filter(run::Column::Status.eq(run::RunStatus::Running))
        .all(local.db().await?.read())
        .await?;
    Ok(active_runs
        .iter()
        .any(|run| run.pid.is_none_or(LocalContext::pid_is_alive)))
}

/// Probe whether a sandbox has a checkpoint store before taking lifecycle or
/// transition locks. Never follows symlinks or Windows reparse points: any
/// non-`NotFound` error falls through to `release_stopped_store` so corrupt
/// stores still report an error.
fn checkpoint_store_may_exist(sandboxes: &Path, source: &str) -> bool {
    let mut parent = match Dir::open_ambient_dir(sandboxes, cap_std::ambient_authority()) {
        Ok(dir) => dir.into_std_file(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    for name in [source, "checkpoint-store"] {
        match open_dir_nofollow(&parent, Path::new(name)) {
            Ok(next) => parent = next,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return false,
            Err(_) => return true,
        }
    }
    true
}

/// Every child is opened relative to an admitted directory, without following symlinks or
/// Windows reparse points. A corrupt store must never redirect cleanup into another host tree.
fn release_stopped_store(sandboxes: &Path, source: &str) -> io::Result<()> {
    let mut parent =
        Dir::open_ambient_dir(sandboxes, cap_std::ambient_authority())?.into_std_file();
    for name in [source, "checkpoint-store", "objects", "sha256"] {
        parent = open_dir_nofollow(&parent, Path::new(name))?;
    }
    let store = Dir::from_std_file(parent);
    let shards = store.entries()?;
    let store = store.into_std_file();
    for shard in shards {
        let shard = shard?;
        if !is_hex(&shard.file_name().to_string_lossy(), 2) || !shard.file_type()?.is_dir() {
            continue;
        }
        let shard = Dir::from_std_file(open_dir_nofollow(&store, Path::new(&shard.file_name()))?);
        let objects = shard.entries()?;
        let shard = shard.into_std_file();
        for object in objects {
            let object = object?;
            if is_hex(&object.file_name().to_string_lossy(), 64) {
                release_unlinked(&shard, Path::new(&object.file_name()))?;
            }
        }
    }
    Ok(())
}

/// Never erase a receipt skipped because another process still owns its active lock.
/// Called under the group publication lock after admitted recovery has completed.
pub(super) fn require_no_pending(parent: &Path) -> MicrosandboxResult<()> {
    let root = parent.join(".snapshot-deletions");
    match std::fs::symlink_metadata(&root) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
        Ok(metadata) if metadata.file_type().is_dir() => {}
        Ok(_) => {
            return Err(MicrosandboxError::SnapshotIntegrity(
                "snapshot deletion directory is not a real directory".into(),
            ));
        }
    }
    for entry in std::fs::read_dir(root)? {
        if entry?.file_name().to_string_lossy().starts_with("delete-") {
            return Err(MicrosandboxError::SnapshotIntegrity(
                "snapshot group still has pending member cleanup; retry removal after recovery"
                    .into(),
            ));
        }
    }
    Ok(())
}

/// Remember external parents before retiring the last indexed member. These small
/// pointers are coordination records, not a recursive search through arbitrary host data.
pub(super) fn register_parent(local: &LocalContext, parent: &Path) -> std::io::Result<()> {
    let parent = parent.canonicalize()?;
    let root = local.cache_dir().join(".snapshot-deletion-parents");
    std::fs::create_dir_all(&root)?;
    if !std::fs::symlink_metadata(&root)?.file_type().is_dir() {
        return Err(std::io::Error::other("invalid snapshot recovery registry"));
    }
    let bytes = serde_json::to_vec(&parent).map_err(std::io::Error::other)?;
    let key = hex::encode(Sha256::digest(&bytes));
    let mut temporary = tempfile::NamedTempFile::new_in(&root)?;
    temporary.write_all(&bytes)?;
    temporary.as_file().sync_all()?;
    temporary
        .persist(root.join(format!("{key}.json")))
        .map_err(|error| error.error)?;
    sync_dir(&root)
}

pub(crate) fn recovery_parents(local: &LocalContext) -> std::io::Result<BTreeSet<PathBuf>> {
    let managed = local.snapshots_dir();
    let mut parents = BTreeSet::from([managed.clone()]);
    if managed.exists() {
        for entry in std::fs::read_dir(&managed)? {
            let entry = entry?;
            // Private/retired generations carry group.json too. Only the live
            // group may recover their receipts under its stable writer key.
            if !entry
                .file_name()
                .to_string_lossy()
                .starts_with(".group-generation-")
                && entry.file_type()?.is_dir()
                && entry.path().join(super::group::GROUP_FILENAME).is_file()
            {
                parents.insert(entry.path());
            }
        }
    }
    let root = local.cache_dir().join(".snapshot-deletion-parents");
    if root.exists() {
        if !std::fs::symlink_metadata(&root)?.file_type().is_dir() {
            return Err(std::io::Error::other("invalid snapshot recovery registry"));
        }
        for entry in std::fs::read_dir(root)? {
            let entry = entry?;
            if entry.path().extension().and_then(|ext| ext.to_str()) != Some("json") {
                continue;
            }
            if !entry.file_type()?.is_file() {
                return Err(std::io::Error::other("invalid snapshot recovery pointer"));
            }
            let parent: PathBuf = serde_json::from_slice(&std::fs::read(entry.path())?)
                .map_err(std::io::Error::other)?;
            if !parent.is_absolute() {
                return Err(std::io::Error::other(
                    "snapshot recovery parent must be absolute",
                ));
            }
            parents.insert(parent);
        }
    }
    Ok(parents)
}

fn release_unlinked(directory: &File, name: &Path) -> io::Result<()> {
    // Windows directory enumeration does not provide the link count. A no-follow,
    // handle-relative stat obtains it on both platforms through the existing cap APIs.
    let metadata = match cap_primitives::fs::stat(directory, name, FollowSymlinks::No) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    #[cfg(unix)]
    let unlinked = metadata.nlink() == 1;
    #[cfg(windows)]
    let unlinked = _WindowsByHandle::number_of_links(&metadata) == Some(1)
        && _WindowsByHandle::file_attributes(&metadata) & 0x400 == 0;
    #[cfg(not(any(unix, windows)))]
    let unlinked = false;
    if !metadata.is_file() || !unlinked {
        return Ok(());
    }
    match cap_primitives::fs::remove_file(directory, name) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

fn is_hex(name: &str, length: usize) -> bool {
    name.len() == length && name.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn coordinate(root: &Path) -> std::io::Result<File> {
    let file = process_lock::open_lock_file(&root.join("coordination.lock"))?;
    process_lock::lock_exclusive(&file)?;
    Ok(file)
}

fn discard(path: &Path) -> std::io::Result<()> {
    let _coordination = coordinate(path.parent().unwrap())?;
    // Payload first, records last: no interruption can hide retained payload from recovery.
    match std::fs::symlink_metadata(path.join("payload")) {
        Ok(metadata) if metadata.file_type().is_dir() => {
            std::fs::remove_dir_all(path.join("payload"))?
        }
        Ok(_) => {
            return Err(std::io::Error::other(
                "snapshot quarantine payload is not a directory",
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    sync_dir(path)?;
    for name in ["source.json.part", "source.json", "active.lock"] {
        match std::fs::remove_file(path.join(name)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        sync_dir(path)?;
    }
    std::fs::remove_dir(path)?;
    sync_dir(path.parent().unwrap())
}

fn sync_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    async fn store_fixture() -> (
        tempfile::TempDir,
        LocalContext,
        microsandbox_image::checkpoint::LocalObjectStore,
        i32,
    ) {
        use sea_orm::{ActiveModelTrait, Set};
        let home = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(home.path())
            .build()
            .unwrap();
        let model = sandbox::ActiveModel {
            name: Set("box".into()),
            config: Set("{}".into()),
            status: Set(crate::sandbox::SandboxStatus::Stopped),
            ephemeral: Set(false),
            ..Default::default()
        }
        .insert(local.db().await.unwrap().write())
        .await
        .unwrap();
        let store = microsandbox_image::checkpoint::LocalObjectStore::open(
            local.sandboxes_dir().join("box/checkpoint-store"),
        )
        .unwrap();
        (home, local, store, model.id)
    }

    #[tokio::test]
    async fn checkpoint_store_skips_absent_sources_without_creating_lock_files() {
        let (_home, local, _, _) = store_fixture().await;
        let run_dir = local.config().run_dir();
        release_store_objects(&local, "absent-source")
            .await
            .unwrap();
        assert!(
            !microsandbox_runtime::ipc::sandbox_transition_lock_path(&run_dir, "absent-source")
                .exists()
        );
        assert!(
            !microsandbox_runtime::ipc::snapshot_lineage_lock_path(&run_dir, "absent-source")
                .exists()
        );
        assert!(
            !microsandbox_runtime::ipc::lifecycle_lock_path(&run_dir, "absent-source").exists()
        );
    }

    #[tokio::test]
    async fn checkpoint_store_skips_lifecycle_lock_when_store_is_absent() {
        use sea_orm::{ActiveModelTrait, Set};

        let home = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(home.path())
            .build()
            .unwrap();
        sandbox::ActiveModel {
            name: Set("no-store".into()),
            config: Set("{}".into()),
            status: Set(crate::sandbox::SandboxStatus::Stopped),
            ephemeral: Set(false),
            ..Default::default()
        }
        .insert(local.db().await.unwrap().write())
        .await
        .unwrap();
        std::fs::create_dir_all(local.sandboxes_dir().join("no-store")).unwrap();
        let run_dir = local.config().run_dir();
        assert_eq!(
            release_store_objects(&local, "no-store").await.unwrap(),
            StoreCleanup::Finished
        );
        assert!(
            !microsandbox_runtime::ipc::sandbox_transition_lock_path(&run_dir, "no-store").exists()
        );
        assert!(
            !microsandbox_runtime::ipc::snapshot_lineage_lock_path(&run_dir, "no-store").exists()
        );
        assert!(!microsandbox_runtime::ipc::lifecycle_lock_path(&run_dir, "no-store").exists());
    }

    #[tokio::test]
    async fn checkpoint_store_reclaims_orphans_and_preserves_snapshots_and_recovery_captures() {
        let (_home, local, store, _) = store_fixture().await;
        let orphan = store.object_path(&store.put_bytes(b"orphan").unwrap());
        let shared = store.object_path(&store.put_bytes(b"snapshot").unwrap());
        let recovery = store.object_path(&store.put_bytes(b"recovery").unwrap());
        let snapshot_link = local.sandboxes_dir().join("retained-snapshot-object");
        std::fs::hard_link(&shared, &snapshot_link).unwrap();
        let capture = local.sandboxes_dir().join("box/checkpoints/checkpoint_old");
        std::fs::create_dir_all(&capture).unwrap();
        let recovery_link = capture.join("recovery-object");
        std::fs::hard_link(&recovery, &recovery_link).unwrap();
        let independent_copy = local.sandboxes_dir().join("copied-snapshot-object");
        std::fs::copy(&orphan, &independent_copy).unwrap();
        let unknown = orphan.parent().unwrap().join("unrecognized-file");
        std::fs::write(&unknown, b"retain").unwrap();

        release_store_objects(&local, "box").await.unwrap();

        assert!(!orphan.exists());
        assert!(shared.exists() && recovery.exists() && unknown.exists());
        assert_eq!(std::fs::read(recovery_link).unwrap(), b"recovery");
        assert_eq!(std::fs::read(snapshot_link).unwrap(), b"snapshot");
        assert_eq!(std::fs::read(independent_copy).unwrap(), b"orphan");
        // A later pass becomes eligible only once the protected capture link is gone.
        std::fs::remove_dir_all(capture).unwrap();
        release_store_objects(&local, "box").await.unwrap();
        assert!(!recovery.exists());
    }

    #[tokio::test]
    async fn checkpoint_store_defers_for_transition_capture_and_runtime_owners() {
        let (_home, local, store, _) = store_fixture().await;
        let orphan = store.object_path(&store.put_bytes(b"orphan").unwrap());
        let run_dir = local.config().run_dir();
        let transition = microsandbox_runtime::ipc::try_acquire_transition_guard(&run_dir, "box")
            .unwrap()
            .unwrap();
        release_store_objects(&local, "box").await.unwrap();
        assert!(orphan.exists());
        drop(transition);
        let capture = super::super::lineage::lock_source(&run_dir, "box")
            .await
            .unwrap();
        release_store_objects(&local, "box").await.unwrap();
        assert!(orphan.exists());
        drop(capture);
        let runtime = SandboxLifecycleGuard::try_acquire(&run_dir, "box")
            .unwrap()
            .unwrap();
        release_store_objects(&local, "box").await.unwrap();
        assert!(orphan.exists());
        drop(runtime);
        release_store_objects(&local, "box").await.unwrap();
        assert!(!orphan.exists());
    }

    #[tokio::test]
    async fn checkpoint_store_preserves_a_live_legacy_process_without_a_lifecycle_lock() {
        use sea_orm::{ActiveModelTrait, Set};
        let (_home, local, store, id) = store_fixture().await;
        let orphan = store.object_path(&store.put_bytes(b"orphan").unwrap());
        let active = run::ActiveModel {
            sandbox_id: Set(id),
            pid: Set(Some(std::process::id() as i32)),
            status: Set(run::RunStatus::Running),
            ..Default::default()
        }
        .insert(local.db().await.unwrap().write())
        .await
        .unwrap();
        release_store_objects(&local, "box").await.unwrap();
        assert!(orphan.exists());
        run::Entity::delete_by_id(active.id)
            .exec(local.db().await.unwrap().write())
            .await
            .unwrap();
        release_store_objects(&local, "box").await.unwrap();
        assert!(!orphan.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn checkpoint_store_never_follows_symlinked_directories_or_objects() {
        use std::os::unix::fs::symlink;
        let (home, local, store, _) = store_fixture().await;
        let orphan = store.object_path(&store.put_bytes(b"orphan").unwrap());
        let sandbox = local.sandboxes_dir().join("box");
        // Move each admitted subtree out, then substitute a symlink. No outside file may be deleted.
        for relative in [
            "checkpoint-store/objects/sha256",
            "checkpoint-store/objects",
            "checkpoint-store",
        ] {
            let path = sandbox.join(relative);
            let outside = home.path().join("outside");
            std::fs::rename(&path, &outside).unwrap();
            symlink(&outside, &path).unwrap();
            assert!(release_store_objects(&local, "box").await.is_err());
            assert!(orphan.exists());
            std::fs::remove_file(&path).unwrap();
            std::fs::rename(&outside, &path).unwrap();
        }
        let outside = home.path().join("outside-object");
        std::fs::write(&outside, b"outside").unwrap();
        let alias = orphan.parent().unwrap().join("a".repeat(64));
        symlink(&outside, &alias).unwrap();
        release_store_objects(&local, "box").await.unwrap();
        assert_eq!(std::fs::read(&outside).unwrap(), b"outside");
        assert!(alias.symlink_metadata().unwrap().file_type().is_symlink());
        assert!(!orphan.exists());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn checkpoint_store_never_follows_windows_directory_junctions() {
        let (home, local, store, _) = store_fixture().await;
        let object = store.object_path(&store.put_bytes(b"outside object").unwrap());
        let root = local.sandboxes_dir().join("box/checkpoint-store");
        let outside = home.path().join("outside");
        std::fs::rename(&root, &outside).unwrap();
        // Unlike Rust's filesystem APIs, cmd's mklink parses forward slashes as
        // switches. Use native separators for both generated fixture paths.
        let created = std::process::Command::new("cmd")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(root.as_os_str().to_string_lossy().replace('/', "\\"))
            .arg(outside.as_os_str().to_string_lossy().replace('/', "\\"))
            .output()
            .unwrap();
        assert!(
            created.status.success(),
            "{}",
            String::from_utf8_lossy(&created.stderr)
        );

        assert!(release_store_objects(&local, "box").await.is_err());
        assert_eq!(std::fs::read(&object).unwrap(), b"outside object");
        // Remove the junction itself so TempDir cleanup never needs to inspect its target.
        std::fs::remove_dir(&root).unwrap();
        std::fs::rename(&outside, &root).unwrap();
    }

    #[tokio::test]
    async fn discovery_never_recovers_a_private_generation_as_a_live_group() {
        let home = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(home.path())
            .build()
            .unwrap();
        let group = super::super::group::ensure(&local.snapshots_dir(), Some("history"))
            .await
            .unwrap();
        let private = local.snapshots_dir().join(".group-generation-interrupted");
        std::fs::create_dir(&private).unwrap();
        std::fs::copy(
            group.join(super::super::group::GROUP_FILENAME),
            private.join(super::super::group::GROUP_FILENAME),
        )
        .unwrap();
        let parents = recovery_parents(&local).unwrap();
        assert!(parents.contains(&group));
        assert!(!parents.contains(&private));
    }

    #[tokio::test]
    async fn group_recovery_defers_namespace_and_journal_mutation_until_writer_finishes() {
        let home = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(home.path())
            .build()
            .unwrap();
        local.db().await.unwrap();
        let group = super::super::group::ensure(&local.snapshots_dir(), Some("history"))
            .await
            .unwrap();
        let journal = group.join(".snapshot-deletions/delete-interrupted");
        std::fs::create_dir_all(journal.join("payload")).unwrap();
        std::fs::write(journal.join("source.json"), b"\"retired\"").unwrap();
        std::fs::write(journal.join("payload/marker"), b"retained").unwrap();
        let admission = super::super::writer::WriterLease::acquire(&group)
            .await
            .unwrap();

        recover_parent(&local, &group).await.unwrap();
        assert!(journal.join("payload/marker").is_file());
        assert!(!group.join(".msb-leases").exists());

        drop(admission);
        recover_parent(&local, &group).await.unwrap();
        assert!(!journal.exists());
        assert!(group.join(super::super::group::GROUP_FILENAME).is_file());
    }
}
