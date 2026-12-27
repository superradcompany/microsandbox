//! Recoverable image unlink intents. Hard links retain the exact admitted inode, so recovery
//! cannot unlink a new publication at the same name after an interrupted cleanup.

use std::fs::{DirEntry, File};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use microsandbox_image::{
    CachedImageMetadata, GlobalCache, Reference,
    storage_lease::{StorageLease, same_file},
};
use microsandbox_utils::process_lock;
use sea_orm::EntityTrait;

use super::cleanup::{
    IsolatedOwners, digest_from_path_safe_stem, flat_blob_is_referenced_on_disk,
    is_reparse_or_symlink, isolated_cache_manifest_layers_on_disk, validate_cache_layout,
};
use crate::MicrosandboxResult;
use crate::context::LocalContext;
use crate::db::{
    DbReadConnection,
    entity::{image_ref, layer, manifest, snapshot},
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(super) struct Journal {
    path: PathBuf,
    root: PathBuf,
    files: Vec<PathBuf>,
    _lock: File,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Journal {
    /// Recover abandoned unlink intents in the default cache while preserving current owners.
    pub(super) async fn recover(local: &LocalContext) -> MicrosandboxResult<()> {
        Self::recover_at(local, &local.cache_dir()).await
    }

    /// Recover abandoned unlink intents in `root` while preserving current owners and replacements.
    pub(super) async fn recover_at(local: &LocalContext, root: &Path) -> MicrosandboxResult<()> {
        let directory = root.join(".image-deletions");
        match std::fs::symlink_metadata(&directory) {
            Ok(metadata) if metadata.is_dir() && !is_reparse_or_symlink(&metadata) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
            Ok(_) => {
                return Err(std::io::Error::other(
                    "image deletion journal directory is not a real directory",
                )
                .into());
            }
        }
        validate_cache_layout(root)?;
        let cache = GlobalCache::new(root)?;
        let is_default_cache = local.is_default_image_cache_dir(Some(root));
        let entries = match std::fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        for entry in entries {
            if let Some(journal) = Self::open_abandoned(root, &directory, &entry?)? {
                journal
                    .recover_files(local, &cache, is_default_cache)
                    .await?;
            }
        }
        Ok(())
    }

    /// Admit only abandoned directories while coordinating with live creation and disposal.
    fn open_abandoned(
        root: &Path,
        directory: &Path,
        entry: &DirEntry,
    ) -> MicrosandboxResult<Option<Self>> {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let preparing = name.starts_with(".prepare-");
        if (!preparing && !name.starts_with("delete-")) || !entry.file_type()?.is_dir() {
            return Ok(None);
        }

        let coordination = coordinate(directory)?;
        let lock = match process_lock::open_existing_lock_file(&entry.path().join("active.lock")) {
            Ok(lock) => lock,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // Creation and disposal hold the parent coordinator. With it held, a
                // missing active lock cannot be a live creator waiting to install it.
                discard_directory(&entry.path())?;
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        };
        if !process_lock::try_lock_exclusive(&lock)? {
            return Ok(None);
        }
        drop(coordination);

        if preparing {
            // The catalog transaction cannot commit until this directory is published.
            // A crashed preparation owns only extra hard links, never the source entries.
            let _coordination = coordinate(directory)?;
            discard_directory(&entry.path())?;
            drop(lock);
            sync_dir(directory)?;
            return Ok(None);
        }

        let record = match std::fs::read(entry.path().join("files.json")) {
            Ok(record) => record,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let _coordination = coordinate(directory)?;
                discard_directory(&entry.path())?;
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        };
        let files: Vec<PathBuf> = serde_json::from_slice(&record)?;
        for relative in &files {
            validate_relative(relative)?;
        }

        Ok(Some(Self {
            path: entry.path(),
            root: root.to_path_buf(),
            files,
            _lock: lock,
        }))
    }

    /// Recover entries independently; a busy entry keeps the journal for a later pass.
    async fn recover_files(
        self,
        local: &LocalContext,
        cache: &GlobalCache,
        is_default_cache: bool,
    ) -> MicrosandboxResult<()> {
        let pools = local.db().await?;
        let mut busy = false;
        for (index, relative) in self.files.iter().enumerate() {
            if !self
                .recover_file(
                    local,
                    pools.read(),
                    cache,
                    is_default_cache,
                    index,
                    relative,
                )
                .await?
            {
                busy = true;
            }
        }

        if !busy {
            let directory = self.path.parent().unwrap();
            let _coordination = coordinate(directory)?;
            discard_directory(&self.path)?;
            sync_dir(directory)?;
        }
        drop(self._lock);
        Ok(())
    }

    /// Hold one exclusive claim through ownership revalidation and exact-inode unlink.
    async fn recover_file(
        &self,
        local: &LocalContext,
        db: &DbReadConnection,
        cache: &GlobalCache,
        is_default_cache: bool,
        index: usize,
        relative: &Path,
    ) -> MicrosandboxResult<bool> {
        let path = self.root.join(relative);
        let pinned = self.path.join(index.to_string());
        validate_contained_target(&self.root, relative)?;
        let Some(_lease) = StorageLease::try_exclusive(&path)? else {
            return Ok(false);
        };
        let _gate_lease = if !is_default_cache
            && let Some(gate_path) = isolated_gate_path(cache, relative, &path, &pinned)
            && gate_path != path
        {
            let Some(gate) = StorageLease::try_exclusive(&gate_path)? else {
                return Ok(false);
            };
            Some(gate)
        } else {
            None
        };

        let owned = if is_default_cache {
            Self::file_is_owned_default(db, cache, relative, &path, &pinned).await?
        } else {
            Self::file_is_owned_isolated(local, db, cache, &self.root, relative, &path, &pinned)
                .await?
        };
        if !owned {
            validate_contained_target(&self.root, relative)?;
            match same_file(&path, &pinned) {
                Ok(true) => {
                    std::fs::remove_file(&path)?;
                    sync_dir(path.parent().unwrap())?;
                }
                Ok(false) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }

        remove_if_present(&pinned)?;
        Ok(true)
    }

    /// Query owners only after entry admission, never from an earlier catalog snapshot.
    async fn file_is_owned_default(
        db: &DbReadConnection,
        cache: &GlobalCache,
        relative: &Path,
        path: &Path,
        pinned: &Path,
    ) -> MicrosandboxResult<bool> {
        let components = relative
            .components()
            .filter_map(|part| part.as_os_str().to_str())
            .collect::<Vec<_>>();
        let owned = match components.as_slice() {
            ["manifests", _] => Self::metadata_is_owned(db, cache, path, pinned).await?,
            ["layers", _] => layer::Entity::find().all(db).await?.into_iter().any(|row| {
                row.diff_id
                    .parse()
                    .ok()
                    .is_some_and(|digest| cache.layer_erofs_path(&digest) == path)
            }),
            ["flat", "blobs", _] => flat_blob_is_referenced_on_disk(cache, path, &[])?,
            ["flat", "refs", _] | ["fsmeta", _] | ["vmdk", _] => manifest::Entity::find()
                .all(db)
                .await?
                .into_iter()
                .any(|row| {
                    row.digest.parse().ok().is_some_and(|digest| {
                        cache.fsmeta_erofs_path(&digest) == path
                            || cache.vmdk_path(&digest) == path
                            || cache.flat_ref_path(&digest) == path
                    })
                }),
            _ => true,
        };

        Ok(owned)
    }

    /// Query isolated-cache owners from durable sandbox/snapshot pins and surviving cache files.
    async fn file_is_owned_isolated(
        local: &LocalContext,
        db: &DbReadConnection,
        cache: &GlobalCache,
        root: &Path,
        relative: &Path,
        path: &Path,
        pinned: &Path,
    ) -> MicrosandboxResult<bool> {
        let owners = IsolatedOwners::load(local, db, cache, root).await?;
        if owners.incomplete_sandbox_pins {
            return Ok(true);
        }
        let components = relative
            .components()
            .filter_map(|part| part.as_os_str().to_str())
            .collect::<Vec<_>>();
        let owned = match components.as_slice() {
            ["manifests", _] => {
                if owners.pinned_metadata_paths.contains(path) {
                    return Ok(true);
                }
                let bytes = match std::fs::read(pinned) {
                    Ok(bytes) => bytes,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                    Err(error) => return Err(error.into()),
                };
                match serde_json::from_slice::<CachedImageMetadata>(&bytes) {
                    Ok(metadata) => owners.pinned_digests.contains(&metadata.manifest_digest),
                    // Fail closed if the journaled manifest metadata cannot be parsed.
                    Err(_) => true,
                }
            }
            ["flat", "blobs", _] => flat_blob_is_referenced_on_disk(cache, path, &[])?,
            ["flat", "refs", _] | ["fsmeta", _] | ["vmdk", _] => {
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    return Ok(true);
                };
                let Some(digest) = digest_from_path_safe_stem(stem) else {
                    return Ok(true);
                };
                let digest_str = digest.to_string();
                if owners.pinned_digests.contains(&digest_str) {
                    return Ok(true);
                }
                let (manifest_digests, _, any_unreadable) =
                    isolated_cache_manifest_layers_on_disk(cache)?;
                any_unreadable || manifest_digests.contains(&digest_str)
            }
            ["layers", _] => {
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    return Ok(true);
                };
                let Some(digest) = digest_from_path_safe_stem(stem) else {
                    return Ok(true);
                };
                let (manifest_digests, layer_digests, any_unreadable) =
                    isolated_cache_manifest_layers_on_disk(cache)?;
                if any_unreadable
                    || owners
                        .pinned_digests
                        .iter()
                        .any(|pinned| !manifest_digests.contains(pinned))
                {
                    return Ok(true);
                }
                layer_digests.contains(&digest.to_string())
            }
            _ => true,
        };
        Ok(owned)
    }

    /// Metadata can be retained by its reference name or by the pinned generation's digest.
    async fn metadata_is_owned(
        db: &DbReadConnection,
        cache: &GlobalCache,
        path: &Path,
        pinned: &Path,
    ) -> MicrosandboxResult<bool> {
        let named = image_ref::Entity::find()
            .all(db)
            .await?
            .into_iter()
            .any(|row| {
                row.reference
                    .parse::<Reference>()
                    .ok()
                    .is_some_and(|reference| cache.image_metadata_path(&reference) == path)
            });
        let snapshots = snapshot::Entity::find().all(db).await?;
        let snapshot_named = snapshots.iter().any(|row| {
            row.image_ref
                .parse::<Reference>()
                .ok()
                .is_some_and(|reference| cache.image_metadata_path(&reference) == path)
        });
        let bytes = match std::fs::read(pinned) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error.into()),
        };
        let metadata = serde_json::from_slice::<CachedImageMetadata>(&bytes).ok();
        let mut retained_generation = metadata.as_ref().is_some_and(|metadata| {
            snapshots
                .iter()
                .any(|row| row.image_manifest_digest == metadata.manifest_digest)
        });
        if !retained_generation && let Some(metadata) = metadata {
            let roots = microsandbox_db::catalog::rootfs_query(db)
                .await?
                .all(db)
                .await?;
            let manifests = manifest::Entity::find().all(db).await?;
            retained_generation = manifests.iter().any(|manifest| {
                manifest.digest == metadata.manifest_digest
                    && roots
                        .iter()
                        .any(|root| root.manifest_id == Some(manifest.id))
            });
        }
        Ok(named || snapshot_named || retained_generation)
    }

    /// Call with exclusive entry leases held, before committing removal of catalog ownership.
    /// Preparation waits on journal coordination and fsyncs; never hold the catalog writer here.
    pub(super) fn prepare(root: &Path, files: &[PathBuf]) -> MicrosandboxResult<Option<Self>> {
        if files.is_empty() {
            return Ok(None);
        }
        let directory = root.join(".image-deletions");
        std::fs::create_dir_all(&directory)?;
        if !std::fs::symlink_metadata(&directory)?.file_type().is_dir() {
            return Err(std::io::Error::other(
                "image deletion journal directory is not a real directory",
            )
            .into());
        }
        let _coordination = coordinate(&directory)?;
        let stage = tempfile::Builder::new()
            .prefix(".prepare-")
            .tempdir_in(&directory)?;
        let lock = process_lock::open_lock_file(&stage.path().join("active.lock"))?;
        process_lock::lock_exclusive(&lock)?;
        let mut retained = Vec::new();
        for path in files {
            let relative = path
                .strip_prefix(root)
                .map_err(|_| std::io::Error::other("cleanup path is outside cache"))?;
            validate_relative(relative)?;
            validate_contained_target(root, relative)?;
            match std::fs::symlink_metadata(path) {
                Ok(metadata) if metadata.is_file() && !is_reparse_or_symlink(&metadata) => {}
                Ok(_) => {
                    return Err(std::io::Error::other(
                        "cache cleanup target is not a regular file",
                    )
                    .into());
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            }
            let pinned = stage.path().join(retained.len().to_string());
            std::fs::hard_link(path, &pinned)?;
            retained.push(relative.to_path_buf());
        }
        let record = stage.path().join("files.json");
        let mut file = File::create(&record)?;
        file.write_all(&serde_json::to_vec(&retained)?)?;
        file.sync_all()?;
        drop(file);
        sync_dir(stage.path())?;
        let path = directory.join(format!("delete-{:032x}", rand::random::<u128>()));
        // Windows cannot rename a directory with an open child, even with delete sharing.
        // The parent coordinator excludes recovery until the active lock is held again.
        #[cfg(windows)]
        drop(lock);
        std::fs::rename(stage.path(), &path)?;
        #[cfg(windows)]
        let lock = {
            let lock = process_lock::open_existing_lock_file(&path.join("active.lock"))?;
            process_lock::lock_exclusive(&lock)?;
            lock
        };
        sync_dir(&directory)?;
        Ok(Some(Self {
            path,
            root: root.to_path_buf(),
            files: retained,
            _lock: lock,
        }))
    }

    /// Remove only generations approved after catalog revalidation, retaining the journal
    /// on any I/O failure. Preparation can journal a superset; recovery still rechecks owners.
    pub(super) fn finish(self, approved: &[PathBuf]) -> MicrosandboxResult<Vec<(PathBuf, u64)>> {
        let mut removed = Vec::new();
        for (index, relative) in self.files.iter().enumerate() {
            let path = self.root.join(relative);
            if !approved.contains(&path) {
                continue;
            }

            let pinned = self.path.join(index.to_string());
            validate_contained_target(&self.root, relative)?;
            match same_file(&path, &pinned) {
                Ok(true) => {
                    let size = std::fs::metadata(&pinned)?.len();
                    std::fs::remove_file(&path)?;
                    sync_dir(path.parent().unwrap())?;
                    removed.push((path, size));
                }
                Ok(false) => {} // A later publisher owns the name now.
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        self.discard()?;
        Ok(removed)
    }

    fn discard(self) -> MicrosandboxResult<()> {
        // Keep the lock held through removal. Recovery opens existing lock files only;
        // directory names are unique and never reused.
        let _coordination = coordinate(self.path.parent().unwrap())?;
        discard_directory(&self.path)?;
        drop(self._lock);
        sync_dir(self.path.parent().unwrap())?;
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Serializes only journal creation/disposal, never image work or catalog transactions.
fn coordinate(directory: &Path) -> std::io::Result<File> {
    let lock = process_lock::open_lock_file(&directory.join("coordination.lock"))?;
    process_lock::lock_exclusive(&lock)?;
    Ok(lock)
}

fn discard_directory(path: &Path) -> std::io::Result<()> {
    let entries = match std::fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    // Drop extra hard links first. A crash after removing the record or lock can then
    // leave only an empty shell, and recovery also tolerates older unordered disposal.
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        if name == "files.json" || name == "active.lock" {
            continue;
        }
        if name
            .to_str()
            .is_none_or(|name| name.parse::<usize>().is_err())
            || !entry.file_type()?.is_file()
        {
            return Err(std::io::Error::other("unexpected image journal member"));
        }
        remove_if_present(&entry.path())?;
    }
    sync_dir(path)?;
    remove_if_present(&path.join("files.json"))?;
    sync_dir(path)?;
    remove_if_present(&path.join("active.lock"))?;
    std::fs::remove_dir(path)
}

fn remove_if_present(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn validate_relative(path: &Path) -> MicrosandboxResult<()> {
    let components = path.components().collect::<Vec<_>>();
    if !components
        .iter()
        .all(|part| matches!(part, Component::Normal(_)))
    {
        return Err(std::io::Error::other("invalid cache deletion journal path").into());
    }
    let expected = match components
        .iter()
        .map(|part| part.as_os_str().to_str())
        .collect::<Vec<_>>()
        .as_slice()
    {
        [Some("manifests"), Some(_)] => "json",
        [Some("layers" | "fsmeta"), Some(_)] => "erofs",
        [Some("vmdk"), Some(_)] => "vmdk",
        [Some("flat"), Some("refs"), Some(_)] => "json",
        [Some("flat"), Some("blobs"), Some(_)] => "raw",
        _ => {
            return Err(std::io::Error::other("invalid cache deletion journal path").into());
        }
    };
    let extension = path.extension().and_then(|part| part.to_str());
    if extension != Some(expected) {
        return Err(
            std::io::Error::other("deletion journal cannot target coordination files").into(),
        );
    }
    Ok(())
}

fn validate_contained_target(root: &Path, relative: &Path) -> MicrosandboxResult<()> {
    validate_relative(relative)?;
    let mut current = root.to_path_buf();
    let components: Vec<_> = relative.components().collect();
    for (idx, component) in components.iter().enumerate() {
        current.push(component);
        let is_leaf = idx + 1 == components.len();
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) if is_leaf => {
                if !metadata.is_file() || is_reparse_or_symlink(&metadata) {
                    return Err(std::io::Error::other(
                        "cache cleanup target is not a regular file inside cache",
                    )
                    .into());
                }
            }
            Ok(metadata) => {
                if !metadata.is_dir() || is_reparse_or_symlink(&metadata) {
                    return Err(std::io::Error::other(
                        "cache cleanup directory is a symlink or reparse point",
                    )
                    .into());
                }
            }
            Err(error) if is_leaf && error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

/// Return the common manifest fsmeta admission-gate path for an isolated cache journal entry.
fn isolated_gate_path(
    cache: &GlobalCache,
    relative: &Path,
    path: &Path,
    pinned: &Path,
) -> Option<PathBuf> {
    let components = relative
        .components()
        .filter_map(|part| part.as_os_str().to_str())
        .collect::<Vec<_>>();
    match components.as_slice() {
        ["manifests", _] => {
            let bytes = std::fs::read(pinned).ok()?;
            let metadata = serde_json::from_slice::<CachedImageMetadata>(&bytes).ok()?;
            let digest = metadata.manifest_digest.parse().ok()?;
            Some(cache.fsmeta_erofs_path(&digest))
        }
        ["vmdk", _] | ["flat", "refs", _] => {
            let stem = path.file_stem()?.to_str()?;
            let digest = digest_from_path_safe_stem(stem)?;
            Some(cache.fsmeta_erofs_path(&digest))
        }
        _ => None,
    }
}

fn sync_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
