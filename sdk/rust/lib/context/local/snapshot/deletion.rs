//! Atomic snapshot retirement and recovery of interrupted directory cleanup.

use std::collections::BTreeSet;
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
use microsandbox_runtime::ipc::SandboxLifecycleGuard;
use microsandbox_utils::process_lock;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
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

enum EvictBatchOutcome {
    Abort,
    Refresh(Vec<snapshot::Model>),
    Evicted,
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
        tokio::task::spawn_blocking(move || {
            let _guards = (lease, lock, worker_writer);
            discard(&path)
        })
        .await
        .map_err(|error| {
            MicrosandboxError::Custom(format!("snapshot cleanup recovery: {error}"))
        })??;
    }
    if deleted_rows {
        evict_orphaned_snapshot_memory_cache(local).await;
    }
    Ok(())
}

fn read_checkpoint_memory_id(
    artifact_path: &Path,
) -> Result<Option<microsandbox_image::checkpoint::ObjectId>, String> {
    let checkpoint_path = artifact_path
        .join(super::create::CHECKPOINT_DIRECTORY)
        .join("checkpoint.json");
    let bytes = match std::fs::read(&checkpoint_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(format!(
                "read checkpoint manifest {}: {error}",
                checkpoint_path.display()
            ));
        }
    };
    microsandbox_image::checkpoint::CheckpointManifest::from_bytes(&bytes)
        .map(|manifest| Some(manifest.memory))
        .map_err(|error| {
            format!(
                "parse checkpoint manifest {}: {error}",
                checkpoint_path.display()
            )
        })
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

fn filter_referenced_memory_ids(
    rows: &[snapshot::Model],
    candidates: &mut BTreeSet<microsandbox_image::checkpoint::ObjectId>,
    checked: &mut BTreeSet<(String, String)>,
) -> bool {
    for row in rows {
        if row.availability == "publishing" {
            return false;
        }
        let key = (row.artifact_path.clone(), row.digest.clone());
        if checked.contains(&key) {
            continue;
        }
        match read_checkpoint_memory_id(Path::new(&row.artifact_path)) {
            Ok(Some(memory_id)) => {
                candidates.remove(&memory_id);
                if candidates.is_empty() {
                    return false;
                }
                checked.insert(key);
            }
            Ok(None) => {
                checked.insert(key);
            }
            Err(error) => {
                tracing::warn!(
                    %error,
                    "could not inspect remaining checkpoint manifest; skipping memory cache eviction"
                );
                return false;
            }
        }
    }
    true
}

async fn has_home_private_memory_cache(local: &LocalContext) -> bool {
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

/// Best-effort eviction of cached `.ram` files that no remaining cataloged checkpoint references.
pub(super) async fn evict_unreferenced_memory_cache(
    local: &LocalContext,
    mut candidates: BTreeSet<microsandbox_image::checkpoint::ObjectId>,
) {
    if candidates.is_empty() || !has_home_private_memory_cache(local).await {
        return;
    }
    let cache_root = local.memory_cache_dir();
    if !tokio::fs::try_exists(cache_root.join("snapshots"))
        .await
        .unwrap_or(false)
    {
        return;
    }
    let pools = match local.db().await {
        Ok(pools) => pools,
        Err(error) => {
            tracing::warn!(%error, "could not open catalog for memory cache eviction");
            return;
        }
    };
    let initial_rows = match snapshot::Entity::find()
        .filter(snapshot::Column::StateKind.eq("checkpoint"))
        .all(pools.read())
        .await
    {
        Ok(rows) => rows,
        Err(error) => {
            tracing::warn!(%error, "could not query catalog for memory cache eviction");
            return;
        }
    };
    let open_root = cache_root.clone();
    let Some((mut candidates, mut checked, cache)) = (match tokio::task::spawn_blocking(move || {
        let mut checked = BTreeSet::new();
        if !filter_referenced_memory_ids(&initial_rows, &mut candidates, &mut checked) {
            return None;
        }
        if !open_root.join("snapshots").exists() {
            return None;
        }
        let cache = match microsandbox_runtime::checkpoint::MemoryCache::open(&open_root) {
            Ok(cache) => Arc::new(cache),
            Err(error) => {
                tracing::warn!(%error, "could not open memory cache for eviction");
                return None;
            }
        };
        Some((candidates, checked, cache))
    })
    .await
    {
        Ok(filtered) => filtered,
        Err(error) => {
            tracing::warn!(%error, "memory cache eviction pre-scan task failed");
            return;
        }
    }) else {
        return;
    };

    let mut retries = 0usize;
    while !candidates.is_empty() {
        let batch: Vec<_> = candidates
            .iter()
            .take(MEMORY_CACHE_EVICT_BATCH_LIMIT)
            .cloned()
            .collect();
        let outcome = match pools
            .write()
            .transaction_immediate(|txn| {
                let batch = batch.clone();
                let checked = checked.clone();
                let cache = Arc::clone(&cache);
                async move {
                    let current_rows = snapshot::Entity::find()
                        .filter(snapshot::Column::StateKind.eq("checkpoint"))
                        .all(&txn)
                        .await?;
                    let mut unseen = Vec::new();
                    for row in current_rows {
                        if row.availability == "publishing" {
                            return Ok::<_, MicrosandboxError>((txn, EvictBatchOutcome::Abort));
                        }
                        if !checked.contains(&(row.artifact_path.clone(), row.digest.clone())) {
                            unseen.push(row);
                        }
                    }
                    if !unseen.is_empty() {
                        return Ok((txn, EvictBatchOutcome::Refresh(unseen)));
                    }
                    for memory_id in &batch {
                        if let Err(error) = cache.evict(memory_id) {
                            tracing::warn!(
                                %error,
                                memory_id = %memory_id,
                                "could not evict unreferenced memory cache entry"
                            );
                        }
                    }
                    Ok((txn, EvictBatchOutcome::Evicted))
                }
            })
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                tracing::warn!(%error, "could not serialize catalog check for memory cache eviction");
                return;
            }
        };
        match outcome {
            EvictBatchOutcome::Abort => return,
            EvictBatchOutcome::Evicted => {
                for memory_id in &batch {
                    candidates.remove(memory_id);
                }
            }
            EvictBatchOutcome::Refresh(unseen) => {
                retries += 1;
                if retries > MEMORY_CACHE_EVICT_MAX_RETRIES {
                    return;
                }
                let Some((next_candidates, next_checked)) =
                    (match tokio::task::spawn_blocking(move || {
                        if !filter_referenced_memory_ids(&unseen, &mut candidates, &mut checked) {
                            return None;
                        }
                        Some((candidates, checked))
                    })
                    .await
                    {
                        Ok(filtered) => filtered,
                        Err(error) => {
                            tracing::warn!(%error, "memory cache eviction refresh task failed");
                            return;
                        }
                    })
                else {
                    return;
                };
                candidates = next_candidates;
                checked = next_checked;
            }
        }
    }
}

/// Evict any cached snapshot `.ram` entries left unreferenced after a pinned child exits.
pub(crate) async fn evict_orphaned_snapshot_memory_cache(local: &LocalContext) {
    if !has_home_private_memory_cache(local).await {
        return;
    }
    let snapshots_cache = local.memory_cache_dir().join("snapshots");
    let candidates = match tokio::task::spawn_blocking(move || {
        match std::fs::symlink_metadata(&snapshots_cache) {
            Ok(metadata) if metadata.file_type().is_dir() => {}
            Ok(_) => return BTreeSet::new(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return BTreeSet::new(),
            Err(error) => {
                tracing::warn!(%error, "could not stat snapshot memory cache directory for sweep");
                return BTreeSet::new();
            }
        }
        let entries = match std::fs::read_dir(&snapshots_cache) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return BTreeSet::new(),
            Err(error) => {
                tracing::warn!(%error, "could not read snapshot memory cache directory for sweep");
                return BTreeSet::new();
            }
        };
        let mut ids = BTreeSet::new();
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            let Some((raw_id, page_size)) =
                name.strip_suffix(".ram").and_then(|s| s.rsplit_once('-'))
            else {
                continue;
            };
            if !page_size
                .parse::<u64>()
                .is_ok_and(|size| size.is_power_of_two())
            {
                continue;
            }
            if let Some(hex) = raw_id.strip_prefix("sha256-")
                && let Ok(id) =
                    microsandbox_image::checkpoint::ObjectId::new(format!("sha256:{hex}"))
            {
                ids.insert(id);
            }
        }
        ids
    })
    .await
    {
        Ok(ids) => ids,
        Err(error) => {
            tracing::warn!(%error, "snapshot memory cache sweep scan task failed");
            return;
        }
    };
    evict_unreferenced_memory_cache(local, candidates).await;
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
