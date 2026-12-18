//! Image deletion coordinates with file readers and publishers through catalog commit.
//!
//! Prepare bounded entry claims and durable inode pins before taking the catalog writer.
//! The transaction rechecks current ownership and selects only already-journaled entries;
//! unlink and journal disposal run after commit. No cache-file I/O holds the writer.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use microsandbox_image::{
    CachedImageMetadata, Digest, GlobalCache, Reference, storage_lease::StorageLease,
};
use sea_orm::{ColumnTrait, DatabaseTransaction, EntityTrait, PaginatorTrait, QueryFilter};

use super::cleanup_journal::Journal;
use crate::context::local::snapshot::cache_binding::{self, INDEX_BINDING};
use crate::context::{LocalContext, configured_context_async};
use crate::db::{
    DbReadConnection,
    entity::{image_ref, layer, manifest, manifest_layer, snapshot},
};
use crate::error::Operation;
use crate::sandbox::RootfsSource;
use crate::{Image, MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Options for removing cached image data.
#[derive(Debug, Clone, Default)]
pub struct ImagePruneOptions {
    /// Remove only manifests with no image reference and no sandbox or snapshot pin.
    pub dangling_only: bool,
    /// OCI references to preserve from reference removal.
    ///
    /// Must be empty when `dangling_only` is set; dangling-only removes no references.
    pub keep_references: Vec<String>,
    /// Optional isolated OCI image cache directory to prune instead of the default global cache.
    ///
    /// When `None` (or when the path resolves to the default local cache), prunes the
    /// default global image cache backed by the local catalog. When set to an isolated
    /// cache directory (such as a per-org `image_cache_dir`), prunes unpinned artifacts
    /// in that directory while preserving any image pinned by sandboxes, snapshots,
    /// `keep_references`, or active storage leases.
    pub cache_dir: Option<PathBuf>,
}

/// Summary of artifacts removed by an image prune operation.
#[derive(Debug, Clone, Default)]
pub struct ImagePruneReport {
    /// Cached image references removed from the local image index (or isolated cache metadata).
    pub image_refs_removed: u32,
    /// OCI manifests removed from the local image index.
    pub manifests_removed: u32,
    /// Layer records (or isolated cache layer files) removed.
    pub layers_removed: u32,
    /// Merged fsmeta EROFS artifacts removed from disk.
    pub fsmeta_removed: u32,
    /// VMDK descriptor artifacts removed from disk.
    pub vmdk_removed: u32,
    /// Manifest-keyed flat rootfs reference files removed from disk.
    pub flat_refs_removed: u32,
    /// Content-addressed flat ext4 rootfs blobs removed from disk.
    pub flat_blobs_removed: u32,
    /// Best-effort count of bytes reclaimed from deleted on-disk artifacts.
    pub bytes_reclaimed: Option<u64>,
    /// Independently locked image references, manifests, or layers skipped because they are busy.
    pub skipped_in_use: u32,
}

#[derive(Clone, Default)]
struct Cleanup {
    files: Vec<PathBuf>,
    // These MUST outlive both the transaction and disk cleanup. Acquiring them only after
    // commit allows a publisher to recreate the same path in the intervening window.
    leases: HashMap<PathBuf, StorageLease>,
    more: bool,
    skipped: HashSet<PathBuf>,
    /// Metadata generations read under exclusive claims, outside the writer transaction.
    metadata_digests: HashMap<PathBuf, Option<String>>,
}

/// Advisory catalog snapshot used only to choose bounded preparation candidates.
struct CleanupCatalog {
    references: Vec<(image_ref::Model, Option<manifest::Model>)>,
    manifests: Vec<manifest::Model>,
    layers: Vec<layer::Model>,
    manifest_layers: Vec<manifest_layer::Model>,
    sandbox_refs: HashSet<i32>,
    snapshot_refs: HashSet<String>,
}

/// Current durable owners, reloaded inside each cleanup transaction.
struct CleanupOwners {
    sandbox_refs: HashSet<i32>,
    snapshot_refs: HashSet<String>,
}

/// Frozen scope of an explicit removal, or all eligible entries for prune.
#[derive(Clone, Default)]
struct CleanupScope {
    selected: Option<(String, bool)>,
    selected_manifests: HashSet<i32>,
    selected_layers: HashSet<i32>,
    keep_refs: HashSet<String>,
    dangling_only: bool,
}

/// Prepared claims and journal remain owned until catalog commit and filesystem cleanup finish.
struct PreparedCleanup {
    scope: CleanupScope,
    cleanup: Cleanup,
    journal: Option<Journal>,
    skipped_in_use: u32,
    claimed_orphan_flat_refs: Vec<(PathBuf, String)>,
    claimed_flat_blobs: Vec<PathBuf>,
}

/// Durable sandbox and snapshot pins targeting one isolated cache directory.
#[derive(Default)]
pub(super) struct IsolatedOwners {
    pub(super) pinned_digests: HashSet<String>,
    pub(super) pinned_metadata_paths: HashSet<PathBuf>,
    pub(super) incomplete_sandbox_pins: bool,
}

#[derive(serde::Deserialize)]
struct SandboxCacheConfig {
    #[serde(default)]
    image_cache_dir: Option<PathBuf>,
    #[serde(default)]
    manifest_digest: Option<String>,
    #[serde(default)]
    image: Option<serde_json::Value>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Image {
    /// Remove cached image data that is not used by any sandbox or indexed snapshot.
    ///
    /// If a later cleanup batch fails, the error message includes removal counts from
    /// completed batches. The failing batch may have made additional progress.
    pub async fn prune() -> MicrosandboxResult<ImagePruneReport> {
        Self::prune_with_options(&ImagePruneOptions::default()).await
    }

    /// Remove cached image data according to `options`.
    ///
    /// With `dangling_only`, manifests that no image reference points to and that are
    /// not used by any sandbox or indexed snapshot are removed, while every referenced
    /// image is preserved.
    pub async fn prune_with_options(
        options: &ImagePruneOptions,
    ) -> MicrosandboxResult<ImagePruneReport> {
        let backend = configured_context_async().await;
        let local = backend
            .as_local()
            .ok_or_else(|| MicrosandboxError::local_only(Operation::ImagePrune))?;
        Self::prune_local_with_options(local, options).await
    }

    /// Remove an image from the database and clean up orphaned layers on disk.
    ///
    /// Referenced images require `force` to untag, while their backing remains available to
    /// sandboxes and snapshots. Active storage operations always return
    /// [`MicrosandboxError::ImageInUse`], including with `force`.
    pub async fn remove_local(
        local: &LocalContext,
        reference: &str,
        force: bool,
    ) -> MicrosandboxResult<()> {
        Self::delete_local(
            local,
            CleanupScope {
                selected: Some((reference.to_owned(), force)),
                ..CleanupScope::default()
            },
        )
        .await?;
        Ok(())
    }

    /// Remove cached image data that is not used by any sandbox or indexed snapshot.
    ///
    /// Pruning removes unused image references, then removes manifests and layers
    /// that become unreachable. Images used by existing sandboxes or snapshots
    /// are preserved.
    /// If a later cleanup batch fails, the error message includes removal counts from
    /// completed batches. The failing batch may have made additional progress.
    pub async fn prune_local(local: &LocalContext) -> MicrosandboxResult<ImagePruneReport> {
        Self::prune_local_with_options(local, &ImagePruneOptions::default()).await
    }

    /// Remove cached image data according to `options`.
    ///
    /// With `dangling_only`, only manifests that no image reference points to and
    /// that are not used by any sandbox or indexed snapshot are removed. Every
    /// referenced image, including an idle one, is preserved and no image
    /// reference is removed.
    ///
    /// Each entry in `keep_references` is normalized using the same OCI reference
    /// rules as image pulls and the local cache. Matching cached image references,
    /// their manifests, and their referenced layers are preserved.
    ///
    /// Returns [`MicrosandboxError::InvalidConfig`] if any reference in
    /// `keep_references` is invalid, or if `dangling_only` is set together with a
    /// non-empty `keep_references`, before removing any cached entries.
    pub async fn prune_local_with_options(
        local: &LocalContext,
        options: &ImagePruneOptions,
    ) -> MicrosandboxResult<ImagePruneReport> {
        let mut keep_refs = HashSet::new();
        for reference in &options.keep_references {
            keep_refs.insert(normalize_reference(reference)?);
        }
        if options.dangling_only && !options.keep_references.is_empty() {
            return Err(MicrosandboxError::InvalidConfig(
                "keep_references cannot be used with dangling-only pruning".into(),
            ));
        }
        let scope = CleanupScope {
            keep_refs,
            dangling_only: options.dangling_only,
            ..CleanupScope::default()
        };
        if let Some(cache_dir) = &options.cache_dir {
            let resolved = local.resolve_image_cache_dir(Some(cache_dir))?;
            validate_cache_layout(&resolved)?;
            if !local.is_default_image_cache_dir(Some(&resolved)) {
                return Self::prune_isolated_cache(local, &resolved, scope).await;
            }
        }
        Self::delete_local(local, scope).await
    }

    /// Remove cached image data that is not used by any sandbox, indexed snapshot,
    /// or listed in `keep_references`.
    ///
    /// Each entry in `keep_references` is normalized using the same OCI reference
    /// rules as image pulls and the local cache. Matching cached image references,
    /// their manifests, and their referenced layers are preserved.
    ///
    /// Returns [`MicrosandboxError::InvalidConfig`] if any reference in
    /// `keep_references` is invalid, before removing any cached entries.
    pub async fn prune_local_with_keep<I, S>(
        local: &LocalContext,
        keep_references: I,
    ) -> MicrosandboxResult<ImagePruneReport>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let options = ImagePruneOptions {
            dangling_only: false,
            keep_references: keep_references
                .into_iter()
                .map(|reference| reference.as_ref().to_owned())
                .collect(),
            cache_dir: None,
        };
        Self::prune_local_with_options(local, &options).await
    }

    async fn delete_local(
        local: &LocalContext,
        mut scope: CleanupScope,
    ) -> MicrosandboxResult<ImagePruneReport> {
        crate::context::local::snapshot::publication::recover(local).await?;
        Journal::recover(local).await?;
        let pools = local.db().await?;
        // Freeze the scope of an explicit removal, not the mutable catalog contents. Every
        // batch rechecks owners inside its write transaction before removing an object.
        if let Some((name, _)) = &scope.selected {
            let reference = image_ref::Entity::find()
                .filter(image_ref::Column::Reference.eq(name))
                .one(pools.read())
                .await?
                .ok_or_else(|| MicrosandboxError::ImageNotFound(name.clone()))?;

            scope.selected_manifests.insert(reference.manifest_id);
            scope.selected_layers.extend(
                manifest_layer::Entity::find()
                    .filter(manifest_layer::Column::ManifestId.eq(reference.manifest_id))
                    .all(pools.read())
                    .await?
                    .into_iter()
                    .map(|row| row.layer_id),
            );
        }

        let mut total = ImagePruneReport::default();
        let mut skipped = HashSet::new();
        let mut completed_batches = 0;
        loop {
            let result = Self::delete_local_batch(local, &scope, skipped).await;
            let (report, more, next_skipped) = match result {
                Ok(batch) => batch,
                Err(error) if scope.selected.is_none() && completed_batches > 0 => {
                    // Only completed batches are counted. A failing batch can already
                    // have committed catalog changes or unlinked some of its files.
                    return Err(MicrosandboxError::Custom(format!(
                        "image prune failed after completed batches removed {} image references, \
                         {} manifests, {} layers, {} fsmeta files, {} VMDK files, \
                         {} flat refs and {} flat blobs \
                         ({} bytes reclaimed; {} busy entries skipped); \
                         the failing batch may have made additional progress: {error}",
                        total.image_refs_removed,
                        total.manifests_removed,
                        total.layers_removed,
                        total.fsmeta_removed,
                        total.vmdk_removed,
                        total.flat_refs_removed,
                        total.flat_blobs_removed,
                        total.bytes_reclaimed.unwrap_or(0),
                        total.skipped_in_use,
                    )));
                }
                Err(error) => return Err(error),
            };

            completed_batches += 1;
            accumulate_prune_report(&mut total, &report);
            if !more {
                return Ok(total);
            }
            skipped = next_skipped;
        }
    }

    async fn delete_local_batch(
        local: &LocalContext,
        scope: &CleanupScope,
        skipped: HashSet<PathBuf>,
    ) -> MicrosandboxResult<(ImagePruneReport, bool, HashSet<PathBuf>)> {
        let cache = GlobalCache::new_async(&local.cache_dir()).await?;
        let pools = local.db().await?;
        let catalog = CleanupCatalog::load(pools.read()).await?;
        let prepared = PreparedCleanup::prepare(
            local.cache_dir(),
            cache.clone(),
            catalog,
            scope.clone(),
            skipped,
        )
        .await?;

        prepared.commit(local, cache).await
    }

    /// Prune an isolated per-org cache directory while preserving live sandbox, snapshot,
    /// `keep_references`, and active storage-lease roots.
    async fn prune_isolated_cache(
        local: &LocalContext,
        cache_dir: &Path,
        scope: CleanupScope,
    ) -> MicrosandboxResult<ImagePruneReport> {
        crate::context::local::snapshot::publication::recover(local).await?;
        Journal::recover_at(local, cache_dir).await?;

        let mut total = ImagePruneReport::default();
        let mut skipped = HashSet::new();
        let mut completed_batches = 0;
        loop {
            let result = Self::prune_isolated_batch(local, cache_dir, &scope, skipped).await;
            let (report, more, next_skipped) = match result {
                Ok(batch) => batch,
                Err(error) if completed_batches > 0 => {
                    return Err(MicrosandboxError::Custom(format!(
                        "isolated image prune failed after completed batches removed {} image references, \
                         {} layers, {} fsmeta files, {} VMDK files, {} flat refs and {} flat blobs \
                         ({} bytes reclaimed; {} busy entries skipped); \
                         the failing batch may have made additional progress: {error}",
                        total.image_refs_removed,
                        total.layers_removed,
                        total.fsmeta_removed,
                        total.vmdk_removed,
                        total.flat_refs_removed,
                        total.flat_blobs_removed,
                        total.bytes_reclaimed.unwrap_or(0),
                        total.skipped_in_use,
                    )));
                }
                Err(error) => return Err(error),
            };

            completed_batches += 1;
            accumulate_prune_report(&mut total, &report);
            if !more {
                return Ok(total);
            }
            skipped = next_skipped;
        }
    }

    async fn prune_isolated_batch(
        local: &LocalContext,
        cache_dir: &Path,
        scope: &CleanupScope,
        skipped: HashSet<PathBuf>,
    ) -> MicrosandboxResult<(ImagePruneReport, bool, HashSet<PathBuf>)> {
        let cache = GlobalCache::new_async(cache_dir).await?;
        let pools = local.db().await?;
        let initial_owners = IsolatedOwners::load(local, pools.read(), &cache, cache_dir).await?;

        let root = cache_dir.to_path_buf();
        let prep_cache = cache.clone();
        let prep_scope = scope.clone();
        let PreparedIsolatedBatch {
            mut cleanup,
            journal,
            skipped_in_use,
            metadata_map: metadata_digests_map,
        } = tokio::task::spawn_blocking(move || {
            prepare_isolated_batch(&root, &prep_cache, &initial_owners, &prep_scope, skipped)
        })
        .await
        .map_err(|error| {
            MicrosandboxError::Custom(format!("isolated image cleanup preparation: {error}"))
        })??;

        // Recheck durable DB owners AFTER acquiring all exclusive StorageLeases and BEFORE
        // unlinking. Any concurrent sandbox or snapshot either already committed to msb.db
        // (visible here) or still holds a shared StorageLease (which blocked try_exclusive).
        let fresh_owners = IsolatedOwners::load(local, pools.read(), &cache, cache_dir).await?;
        let finish_cache = cache.clone();
        tokio::task::spawn_blocking(move || {
            filter_isolated_approved_files(
                &finish_cache,
                &fresh_owners,
                &metadata_digests_map,
                &mut cleanup.files,
            )?;
            if cleanup.files.is_empty() {
                cleanup.more = false;
            }
            let report = ImagePruneReport {
                skipped_in_use,
                ..Default::default()
            };
            cleanup.finish(journal, report, true)
        })
        .await
        .map_err(|error| {
            MicrosandboxError::Custom(format!("isolated image cleanup task: {error}"))
        })?
    }
}

impl Cleanup {
    /// Acquire bounded, nonblocking claims in filesystem work, never under the catalog writer.
    fn claim(
        &mut self,
        mut paths: Vec<PathBuf>,
        report: &mut ImagePruneReport,
    ) -> MicrosandboxResult<bool> {
        paths.sort();
        paths.dedup();
        if paths.iter().any(|path| self.skipped.contains(path)) {
            return Ok(false);
        }
        let additional = paths
            .iter()
            .filter(|path| !self.leases.contains_key(*path))
            .count();
        if self.leases.len() + additional > 48 {
            self.more = true;
            return Ok(false);
        }

        let mut leases = Vec::new();
        for path in &paths {
            if self.leases.contains_key(path) {
                continue;
            }
            let Some(lease) = StorageLease::try_exclusive(path)? else {
                self.skipped.extend(paths);
                report.skipped_in_use += 1;
                return Ok(false);
            };
            leases.push((path.clone(), lease));
        }
        for path in paths {
            if !self.files.contains(&path) {
                self.files.push(path);
            }
        }
        self.leases.extend(leases);
        Ok(true)
    }

    /// Acquire a nonblocking exclusive admission gate lease without scheduling `gate` itself
    /// for deletion. Used to serialize isolated deletion against snapshot reindexing, which
    /// holds a shared fsmeta lease through database publication.
    fn claim_gate(
        &mut self,
        gate: PathBuf,
        report: &mut ImagePruneReport,
    ) -> MicrosandboxResult<bool> {
        if self.skipped.contains(&gate) {
            return Ok(false);
        }
        if self.leases.contains_key(&gate) {
            return Ok(true);
        }
        if self.leases.len() + 1 > 48 {
            self.more = true;
            return Ok(false);
        }
        let Some(lease) = StorageLease::try_exclusive(&gate)? else {
            self.skipped.insert(gate);
            report.skipped_in_use += 1;
            return Ok(false);
        };
        self.leases.insert(gate, lease);
        Ok(true)
    }

    /// The transaction may select existing claims, but must never acquire new ones or do I/O.
    fn select(&mut self, paths: Vec<PathBuf>) -> bool {
        if paths.iter().any(|path| self.skipped.contains(path)) {
            return false;
        }
        if paths.iter().any(|path| !self.leases.contains_key(path)) {
            // Ownership may have changed since preparation. Reconsider in a fresh batch.
            self.more = true;
            return false;
        }
        for path in paths {
            if !self.files.contains(&path) {
                self.files.push(path);
            }
        }
        true
    }
    /// Remove eligible references, then keep metadata still owned by aliases or roots.
    async fn remove_references(
        &mut self,
        txn: &DatabaseTransaction,
        cache: &GlobalCache,
        owners: &CleanupOwners,
        scope: &CleanupScope,
        report: &mut ImagePruneReport,
    ) -> MicrosandboxResult<()> {
        if scope.dangling_only {
            return Ok(());
        }
        let references = image_ref::Entity::find()
            .find_also_related(manifest::Entity)
            .all(txn)
            .await?;
        let retained_ids = references
            .iter()
            .filter_map(|(_, manifest)| manifest.as_ref())
            .filter(|manifest| owners.retains(manifest))
            .map(|manifest| manifest.id)
            .collect::<HashSet<_>>();
        let retained_paths = references
            .iter()
            .filter(|(reference, _)| retained_ids.contains(&reference.manifest_id))
            .filter_map(|(reference, _)| reference.reference.parse::<Reference>().ok())
            .map(|reference| cache.image_metadata_path(&reference))
            .collect::<HashSet<_>>();
        for (reference, manifest) in references {
            if self
                .remove_reference(txn, cache, owners, scope, reference, manifest)
                .await?
            {
                report.image_refs_removed += 1;
            }
        }

        self.preserve_metadata(txn, cache, owners, &retained_paths)
            .await
    }

    async fn remove_reference(
        &mut self,
        txn: &DatabaseTransaction,
        cache: &GlobalCache,
        owners: &CleanupOwners,
        scope: &CleanupScope,
        reference: image_ref::Model,
        manifest: Option<manifest::Model>,
    ) -> MicrosandboxResult<bool> {
        if let Some((name, _)) = &scope.selected
            && &reference.reference != name
        {
            return Ok(false);
        }
        let Some(manifest) = manifest else {
            return Ok(false);
        };
        if scope.selected.is_some() && !scope.selected_manifests.contains(&manifest.id) {
            return Err(MicrosandboxError::ImageInUse(
                "image reference changed during removal; retry".into(),
            ));
        }
        if scope.selected.is_none() && is_kept_reference(&scope.keep_refs, &reference.reference) {
            return Ok(false);
        }
        let retained = owners.retains(&manifest);
        if retained {
            match &scope.selected {
                None => return Ok(false),
                Some((_, false)) => {
                    return Err(MicrosandboxError::ImageInUse(
                        "sandbox or snapshot dependency".into(),
                    ));
                }
                Some((_, true)) => {} // Force may untag; durable backing remains protected below.
            }
        }
        let parsed: Reference = reference
            .reference
            .parse::<Reference>()
            .map_err(|error| MicrosandboxError::InvalidConfig(error.to_string()))?;
        let path = cache.image_metadata_path(&parsed);
        if !self.select(vec![path.clone()]) {
            if scope.selected.is_some() && !self.more {
                return Err(MicrosandboxError::ImageInUse(
                    "active storage operation".into(),
                ));
            }
            return Ok(false);
        }
        if retained {
            // Snapshot export still reads the cached config by its original
            // reference. Untagging must preserve that metadata as well as disks.
            self.files.retain(|candidate| candidate != &path);
        }
        image_ref::Entity::delete_by_id(reference.id)
            .exec(txn)
            .await?;
        Ok(true)
    }

    async fn preserve_metadata(
        &mut self,
        txn: &DatabaseTransaction,
        cache: &GlobalCache,
        owners: &CleanupOwners,
        retained_paths: &HashSet<PathBuf>,
    ) -> MicrosandboxResult<()> {
        // A metadata pathname can have several catalog aliases, including aliases
        // whose older catalog digest differs from the currently published bytes.
        let remaining_paths = image_ref::Entity::find()
            .all(txn)
            .await?
            .into_iter()
            .filter_map(|reference| reference.reference.parse::<Reference>().ok())
            .map(|reference| cache.image_metadata_path(&reference))
            .collect::<HashSet<_>>();
        let retained_digests = manifest::Entity::find()
            .all(txn)
            .await?
            .into_iter()
            .filter(|manifest| owners.retains(manifest))
            .map(|manifest| manifest.digest)
            .collect::<HashSet<_>>();
        let mut deletable = Vec::new();
        for path in &self.files {
            let retained_generation = self
                .metadata_digests
                .get(path)
                .and_then(Option::as_ref)
                .is_some_and(|digest| retained_digests.contains(digest));
            if !remaining_paths.contains(path)
                && !retained_paths.contains(path)
                && !retained_generation
            {
                deletable.push(path.clone());
            }
        }
        self.files = deletable;
        Ok(())
    }

    async fn remove_manifests(
        &mut self,
        txn: &DatabaseTransaction,
        cache: &GlobalCache,
        owners: &CleanupOwners,
        scope: &CleanupScope,
        report: &mut ImagePruneReport,
    ) -> MicrosandboxResult<()> {
        for manifest in manifest::Entity::find().all(txn).await? {
            if scope.selected.is_some() && !scope.selected_manifests.contains(&manifest.id) {
                continue;
            }

            if owners.retains(&manifest) {
                continue;
            }

            if image_ref::Entity::find()
                .filter(image_ref::Column::ManifestId.eq(manifest.id))
                .count(txn)
                .await?
                != 0
            {
                continue;
            }

            let digest: Digest = manifest.digest.parse()?;
            if !self.select(vec![
                cache.fsmeta_erofs_path(&digest),
                cache.vmdk_path(&digest),
                cache.flat_ref_path(&digest),
            ]) {
                continue;
            }

            manifest::Entity::delete_by_id(manifest.id)
                .exec(txn)
                .await?;

            report.manifests_removed += 1;
        }
        Ok(())
    }

    async fn remove_layers(
        &mut self,
        txn: &DatabaseTransaction,
        cache: &GlobalCache,
        scope: &CleanupScope,
        report: &mut ImagePruneReport,
    ) -> MicrosandboxResult<()> {
        let orphaned = layer::Entity::find()
            .left_join(manifest_layer::Entity)
            .filter(manifest_layer::Column::Id.is_null())
            .all(txn)
            .await?;
        for layer in orphaned {
            if scope.selected.is_some() && !scope.selected_layers.contains(&layer.id) {
                continue;
            }
            if !self.select(vec![cache.layer_erofs_path(&layer.diff_id.parse()?)]) {
                continue;
            }
            layer::Entity::delete_by_id(layer.id).exec(txn).await?;
            report.layers_removed += 1;
        }
        Ok(())
    }

    /// Consume the batch in its blocking worker so claims survive caller cancellation.
    fn finish(
        self,
        journal: Option<Journal>,
        mut report: ImagePruneReport,
        count_all_artifact_types: bool,
    ) -> MicrosandboxResult<(ImagePruneReport, bool, HashSet<PathBuf>)> {
        let _leases = self.leases;
        let removed = match journal {
            Some(journal) => journal.finish(&self.files)?,
            None => Vec::new(),
        };

        for (path, size) in removed {
            report.bytes_reclaimed = Some(report.bytes_reclaimed.unwrap_or(0).saturating_add(size));
            let parent = path
                .parent()
                .and_then(|parent| parent.file_name())
                .and_then(|name| name.to_str());
            let grandparent = path
                .parent()
                .and_then(|parent| parent.parent())
                .and_then(|parent| parent.file_name())
                .and_then(|name| name.to_str());
            match (grandparent, parent) {
                (Some("flat"), Some("refs")) => report.flat_refs_removed += 1,
                (Some("flat"), Some("blobs")) => report.flat_blobs_removed += 1,
                (_, Some("fsmeta")) => report.fsmeta_removed += 1,
                (_, Some("vmdk")) => report.vmdk_removed += 1,
                (_, Some("manifests")) if count_all_artifact_types => {
                    report.image_refs_removed += 1;
                }
                (_, Some("layers")) if count_all_artifact_types => {
                    report.layers_removed += 1;
                }
                _ => {}
            }
        }

        Ok((report, self.more, self.skipped))
    }
}

impl CleanupOwners {
    async fn load(txn: &DatabaseTransaction) -> MicrosandboxResult<Self> {
        let sandbox_refs = microsandbox_db::catalog::rootfs_query(txn)
            .await?
            .all(txn)
            .await?
            .into_iter()
            .filter_map(|root| root.manifest_id)
            .collect::<HashSet<_>>();
        let snapshot_refs = snapshot::Entity::find()
            .all(txn)
            .await?
            .into_iter()
            .filter(|row| row.storage_binding_id.as_deref() != Some(INDEX_BINDING))
            .map(|row| row.image_manifest_digest)
            .collect::<HashSet<_>>();
        Ok(Self {
            sandbox_refs,
            snapshot_refs,
        })
    }

    fn retains(&self, manifest: &manifest::Model) -> bool {
        self.sandbox_refs.contains(&manifest.id) || self.snapshot_refs.contains(&manifest.digest)
    }
}

impl CleanupCatalog {
    async fn load(db: &DbReadConnection) -> MicrosandboxResult<Self> {
        Ok(Self {
            references: image_ref::Entity::find()
                .find_also_related(manifest::Entity)
                .all(db)
                .await?,
            manifests: manifest::Entity::find().all(db).await?,
            layers: layer::Entity::find().all(db).await?,
            manifest_layers: manifest_layer::Entity::find().all(db).await?,
            sandbox_refs: microsandbox_db::catalog::rootfs_query(db)
                .await?
                .all(db)
                .await?
                .into_iter()
                .filter_map(|root| root.manifest_id)
                .collect(),
            snapshot_refs: snapshot::Entity::find()
                .all(db)
                .await?
                .into_iter()
                .filter(|row| row.storage_binding_id.as_deref() != Some(INDEX_BINDING))
                .map(|row| row.image_manifest_digest)
                .collect(),
        })
    }

    fn retains(&self, manifest: &manifest::Model) -> bool {
        self.sandbox_refs.contains(&manifest.id) || self.snapshot_refs.contains(&manifest.digest)
    }
}

impl PreparedCleanup {
    async fn prepare(
        root: PathBuf,
        cache: GlobalCache,
        catalog: CleanupCatalog,
        scope: CleanupScope,
        skipped: HashSet<PathBuf>,
    ) -> MicrosandboxResult<Self> {
        tokio::task::spawn_blocking(move || {
            let mut cleanup = Cleanup {
                skipped,
                ..Default::default()
            };
            let mut report = ImagePruneReport::default();
            let mut claimed_references = HashSet::new();
            if !scope.dangling_only {
                for (reference, manifest) in &catalog.references {
                    if let Some((name, _)) = &scope.selected
                        && &reference.reference != name
                    {
                        continue;
                    }
                    let Some(manifest) = manifest else {
                        continue;
                    };
                    if scope.selected.is_some() && !scope.selected_manifests.contains(&manifest.id)
                    {
                        return Err(MicrosandboxError::ImageInUse(
                            "image reference changed during removal; retry".into(),
                        ));
                    }
                    if scope.selected.is_none()
                        && is_kept_reference(&scope.keep_refs, &reference.reference)
                    {
                        continue;
                    }
                    if catalog.retains(manifest) {
                        match &scope.selected {
                            None => continue,
                            Some((_, false)) => {
                                return Err(MicrosandboxError::ImageInUse(
                                    "sandbox or snapshot dependency".into(),
                                ));
                            }
                            Some((_, true)) => {}
                        }
                    }
                    let reference_path = cache.image_metadata_path(
                        &reference
                            .reference
                            .parse::<Reference>()
                            .map_err(|error| MicrosandboxError::InvalidConfig(error.to_string()))?,
                    );
                    if cleanup.claim(vec![reference_path], &mut report)? {
                        claimed_references.insert(reference.id);
                    }
                }
            }

            // Simulate only the removals whose entries were claimed. This prevents busy
            // references from filling later batches with backing that cannot be removed.
            let referenced_manifests: HashSet<_> = catalog
                .references
                .iter()
                .filter(|(reference, _)| !claimed_references.contains(&reference.id))
                .map(|(reference, _)| reference.manifest_id)
                .collect();
            let mut claimed_manifests = HashSet::new();
            let mut claimed_manifest_flat_blobs = Vec::new();
            for manifest in &catalog.manifests {
                if (scope.selected.is_some() && !scope.selected_manifests.contains(&manifest.id))
                    || catalog.retains(manifest)
                    || referenced_manifests.contains(&manifest.id)
                {
                    continue;
                }
                let digest: Digest = manifest.digest.parse()?;
                let flat_ref_path = cache.flat_ref_path(&digest);
                if cleanup.claim(
                    vec![
                        cache.fsmeta_erofs_path(&digest),
                        cache.vmdk_path(&digest),
                        flat_ref_path.clone(),
                    ],
                    &mut report,
                )? {
                    claimed_manifests.insert(manifest.id);
                    if let Ok(Some(flat_ref)) = GlobalCache::read_flat_ref_file(&flat_ref_path)
                        && let Ok(blob_digest) = flat_ref.artifact_digest.parse::<Digest>()
                    {
                        claimed_manifest_flat_blobs.push(cache.flat_blob_path(&blob_digest));
                    }
                }
            }
            // Reclaim orphaned flat refs whose manifest is no longer in the catalog (prune only).
            let mut claimed_orphan_flat_refs = Vec::new();
            if scope.selected.is_none() {
                let surviving_manifest_digests: HashSet<&str> = catalog
                    .manifests
                    .iter()
                    .filter(|manifest| !claimed_manifests.contains(&manifest.id))
                    .map(|manifest| manifest.digest.as_str())
                    .collect();
                for ref_path in list_dir_files_with_ext(cache.flat_refs_dir(), "json")? {
                    if cleanup.leases.contains_key(&ref_path) {
                        continue;
                    }
                    let digest = ref_path
                        .file_stem()
                        .and_then(|stem| stem.to_str())
                        .and_then(digest_from_path_safe_stem);
                    let Some(digest) = digest else {
                        continue;
                    };
                    let digest_str = digest.to_string();
                    if surviving_manifest_digests.contains(digest_str.as_str()) {
                        continue;
                    }
                    if cleanup.claim(vec![ref_path.clone()], &mut report)? {
                        claimed_orphan_flat_refs.push((ref_path, digest_str));
                    }
                }
            }

            // Claim unreferenced flat blobs BEFORE layers so a single-image removal with 44+
            // exclusive layers cannot exhaust the 48-lease batch cap and strand its flat blob
            // after the manifest and flat ref are deleted in the first batch.
            let mut claimed_flat_blobs = Vec::new();
            let claimed_ref_set: HashSet<&Path> = cleanup
                .files
                .iter()
                .filter(|path| path.parent() == Some(cache.flat_refs_dir()))
                .map(PathBuf::as_path)
                .collect();
            let (live_flat_blobs, flat_blobs_unsafe) =
                collect_referenced_flat_blobs(&cache, &claimed_ref_set)?;
            if !flat_blobs_unsafe {
                let candidate_blobs = if scope.selected.is_some() {
                    claimed_manifest_flat_blobs
                } else {
                    list_dir_files_with_ext(cache.flat_blobs_dir(), "raw")?
                };
                for blob_path in candidate_blobs {
                    if cleanup.leases.contains_key(&blob_path) {
                        continue;
                    }
                    if live_flat_blobs.contains(&blob_path) {
                        continue;
                    }
                    if cleanup.claim(vec![blob_path.clone()], &mut report)? {
                        claimed_flat_blobs.push(blob_path);
                    }
                }
            }

            let retained_layers: HashSet<_> = catalog
                .manifest_layers
                .iter()
                .filter(|link| !claimed_manifests.contains(&link.manifest_id))
                .map(|link| link.layer_id)
                .collect();
            for layer in &catalog.layers {
                if (scope.selected.is_some() && !scope.selected_layers.contains(&layer.id))
                    || retained_layers.contains(&layer.id)
                {
                    continue;
                }
                cleanup.claim(
                    vec![cache.layer_erofs_path(&layer.diff_id.parse()?)],
                    &mut report,
                )?;
            }

            for path in &cleanup.files {
                if path.parent() != Some(cache.manifests_dir()) {
                    continue;
                }
                let bytes = match std::fs::read(path) {
                    Ok(bytes) => Some(bytes),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                    Err(error) => return Err(error.into()),
                };
                let digest = bytes
                    .as_deref()
                    .and_then(|bytes| serde_json::from_slice::<CachedImageMetadata>(bytes).ok())
                    .map(|metadata| metadata.manifest_digest);
                cleanup.metadata_digests.insert(path.clone(), digest);
            }
            let journal = Journal::prepare(&root, &cleanup.files)?;
            Ok(Self {
                scope,
                cleanup,
                journal,
                skipped_in_use: report.skipped_in_use,
                claimed_orphan_flat_refs,
                claimed_flat_blobs,
            })
        })
        .await
        .map_err(|error| MicrosandboxError::Custom(format!("image cleanup preparation: {error}")))?
    }

    /// Recheck owners and commit only prepared entries, then finish filesystem cleanup.
    async fn commit(
        self,
        local: &LocalContext,
        cache: GlobalCache,
    ) -> MicrosandboxResult<(ImagePruneReport, bool, HashSet<PathBuf>)> {
        let scope = &self.scope;
        let prepared_more = self.cleanup.more;
        let claimed_orphan_flat_refs = self.claimed_orphan_flat_refs;
        let claimed_flat_blobs = self.claimed_flat_blobs;
        let pools = local.db().await?;
        let (report, mut cleanup) = pools
            .write()
            .transaction(|txn| {
                let cache = cache.clone();
                let mut cleanup = self.cleanup.clone();
                cleanup.files.clear();
                cleanup.more = false;
                let skipped_in_use = self.skipped_in_use;
                let claimed_orphan_flat_refs = claimed_orphan_flat_refs.clone();

                async move {
                    let owners = CleanupOwners::load(&txn).await?;
                    let mut report = ImagePruneReport {
                        skipped_in_use,
                        ..Default::default()
                    };
                    cleanup
                        .remove_references(&txn, &cache, &owners, scope, &mut report)
                        .await?;
                    cleanup
                        .remove_manifests(&txn, &cache, &owners, scope, &mut report)
                        .await?;
                    cleanup
                        .remove_layers(&txn, &cache, scope, &mut report)
                        .await?;

                    if scope.selected.is_none() && !claimed_orphan_flat_refs.is_empty() {
                        let remaining_digests: HashSet<String> = manifest::Entity::find()
                            .all(&txn)
                            .await?
                            .into_iter()
                            .map(|row| row.digest)
                            .collect();
                        for (ref_path, digest) in claimed_orphan_flat_refs {
                            if !remaining_digests.contains(&digest) {
                                cleanup.select(vec![ref_path]);
                            }
                        }
                    }

                    Ok::<_, MicrosandboxError>((txn, (report, cleanup)))
                }
            })
            .await?;

        // Catalog ownership is gone before unlink; the worker owns claims through disposal.
        // Recheck claimed flat blobs against surviving flat refs while exclusive leases are held.
        let journal = self.journal;
        tokio::task::spawn_blocking(move || {
            let approved_blobs =
                filter_deletable_flat_blobs(&cache, &cleanup.files, &claimed_flat_blobs)?;
            for blob_path in approved_blobs {
                cleanup.select(vec![blob_path]);
            }
            if prepared_more && !cleanup.files.is_empty() {
                cleanup.more = true;
            }
            cleanup.finish(journal, report, false)
        })
        .await
        .map_err(|error| MicrosandboxError::Custom(format!("image cleanup task: {error}")))?
    }
}

impl IsolatedOwners {
    /// Load durable sandbox and snapshot pins targeting `cache_dir`.
    pub(super) async fn load(
        local: &LocalContext,
        db: &DbReadConnection,
        cache: &GlobalCache,
        cache_dir: &Path,
    ) -> MicrosandboxResult<Self> {
        let mut owners = Self::default();
        let sandboxes = microsandbox_db::catalog::sandbox_query(db)
            .await?
            .all(db)
            .await?;
        for row in sandboxes {
            let configs = std::iter::once(row.config.as_str()).chain(row.active_config.as_deref());
            for raw in configs {
                let Ok(parsed) = serde_json::from_str::<SandboxCacheConfig>(raw) else {
                    owners.incomplete_sandbox_pins = true;
                    continue;
                };
                let Some(sandbox_cache_dir) = parsed.image_cache_dir.as_deref() else {
                    continue;
                };
                if !local.same_image_cache_dir(sandbox_cache_dir, cache_dir) {
                    continue;
                }
                match parsed.manifest_digest.as_deref() {
                    Some(raw_digest) if !raw_digest.is_empty() => {
                        match raw_digest.parse::<Digest>() {
                            Ok(digest) => {
                                owners.pinned_digests.insert(digest.to_string());
                            }
                            Err(_) => {
                                owners.incomplete_sandbox_pins = true;
                            }
                        }
                    }
                    _ => match parsed.image {
                        Some(image_val) => {
                            match serde_json::from_value::<RootfsSource>(image_val) {
                                Ok(RootfsSource::Oci(oci)) => {
                                    match oci.reference.parse::<Reference>() {
                                        Ok(reference) => {
                                            owners
                                                .pinned_metadata_paths
                                                .insert(cache.image_metadata_path(&reference));
                                        }
                                        Err(_) => {
                                            owners.incomplete_sandbox_pins = true;
                                        }
                                    }
                                }
                                Ok(_) => {}
                                Err(_) => {
                                    owners.incomplete_sandbox_pins = true;
                                }
                            }
                        }
                        None => {
                            // A sandbox targeting this cache with neither a valid manifest digest
                            // nor an image source cannot prove what it pins; fail closed.
                            owners.incomplete_sandbox_pins = true;
                        }
                    },
                }
            }
        }

        let snapshots = snapshot::Entity::find().all(db).await?;
        for row in snapshots {
            if row.storage_binding_id.as_deref() != Some(INDEX_BINDING) {
                continue;
            }
            let descriptor_digest = row.descriptor_digest.as_deref().unwrap_or(&row.digest);
            let pin_snapshot = match cache_binding::read_managed(
                local,
                Path::new(&row.artifact_path),
                descriptor_digest,
            ) {
                Ok(Some(bound_dir)) => local.same_image_cache_dir(&bound_dir, cache_dir),
                // Fail closed when an explicitly isolated snapshot's binding file is missing
                // (e.g., mid-publication before staged snapshot lands) or unreadable. Only
                // disregard bindings positively verified to belong to another cache.
                Ok(None) | Err(_) => true,
            };
            if pin_snapshot {
                match row.image_manifest_digest.parse::<Digest>() {
                    Ok(digest) => {
                        owners.pinned_digests.insert(digest.to_string());
                    }
                    Err(_) => {
                        owners.incomplete_sandbox_pins = true;
                    }
                }
                if let Ok(reference) = row.image_ref.parse::<Reference>() {
                    owners
                        .pinned_metadata_paths
                        .insert(cache.image_metadata_path(&reference));
                }
            }
        }

        Ok(owners)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn accumulate_prune_report(total: &mut ImagePruneReport, report: &ImagePruneReport) {
    total.image_refs_removed += report.image_refs_removed;
    total.manifests_removed += report.manifests_removed;
    total.layers_removed += report.layers_removed;
    total.fsmeta_removed += report.fsmeta_removed;
    total.vmdk_removed += report.vmdk_removed;
    total.flat_refs_removed += report.flat_refs_removed;
    total.flat_blobs_removed += report.flat_blobs_removed;
    total.skipped_in_use += report.skipped_in_use;
    if let Some(bytes) = report.bytes_reclaimed {
        total.bytes_reclaimed = Some(total.bytes_reclaimed.unwrap_or(0).saturating_add(bytes));
    }
}

/// Convert a path-safe digest stem (`sha256_<hex>`) back into a validated [`Digest`].
pub(super) fn digest_from_path_safe_stem(stem: &str) -> Option<Digest> {
    let (alg, hex) = stem.split_once('_')?;
    format!("{alg}:{hex}").parse().ok()
}

pub(super) fn is_reparse_or_symlink(metadata: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_type().is_symlink() || (metadata.file_attributes() & 0x400 != 0)
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

fn ensure_real_directory(path: &Path, must_exist: bool) -> MicrosandboxResult<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() && !is_reparse_or_symlink(&metadata) => Ok(()),
        Ok(_) => Err(MicrosandboxError::InvalidConfig(format!(
            "image cache path is not a real directory: {}",
            path.display()
        ))),
        Err(error) if !must_exist && error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Err(MicrosandboxError::InvalidConfig(format!(
                "image cache directory does not exist: {}",
                path.display()
            )))
        }
        Err(error) => Err(error.into()),
    }
}

/// Reject symlinked or Windows-reparse-point cache roots and subdirectories so cleanup
/// cannot be redirected outside the selected cache directory.
pub(super) fn validate_cache_layout(root: &Path) -> MicrosandboxResult<()> {
    ensure_real_directory(root, true)?;
    for sub in [
        "manifests",
        "layers",
        "fsmeta",
        "vmdk",
        "flat",
        "flat/refs",
        "flat/blobs",
        ".image-deletions",
        ".locks",
    ] {
        ensure_real_directory(&root.join(sub), false)?;
    }
    Ok(())
}

fn list_dir_files_with_ext(dir: &Path, expected_ext: &str) -> MicrosandboxResult<Vec<PathBuf>> {
    match std::fs::symlink_metadata(dir) {
        Ok(metadata) if metadata.is_dir() && !is_reparse_or_symlink(&metadata) => {}
        Ok(_) => {
            return Err(MicrosandboxError::InvalidConfig(format!(
                "image cache subdirectory is not a real directory: {}",
                dir.display()
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some(expected_ext) {
            continue;
        }
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        if is_reparse_or_symlink(&metadata) {
            return Err(MicrosandboxError::InvalidConfig(format!(
                "image cache entry is a symlink or reparse point: {}",
                path.display()
            )));
        }
        if metadata.is_file() {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

/// Scan surviving `flat/refs/*.json` files (excluding `excluded_refs`) to find all referenced
/// `flat/blobs/*.raw` paths. Returns `(referenced_blobs, any_unreadable_ref)`.
fn collect_referenced_flat_blobs(
    cache: &GlobalCache,
    excluded_refs: &HashSet<&Path>,
) -> MicrosandboxResult<(HashSet<PathBuf>, bool)> {
    let mut referenced = HashSet::new();
    let mut any_unreadable = false;
    for ref_path in list_dir_files_with_ext(cache.flat_refs_dir(), "json")? {
        if excluded_refs.contains(ref_path.as_path()) {
            continue;
        }
        match GlobalCache::read_flat_ref_file(&ref_path) {
            Ok(Some(flat_ref)) => {
                if let Ok(blob_digest) = flat_ref.artifact_digest.parse::<Digest>() {
                    referenced.insert(cache.flat_blob_path(&blob_digest));
                } else {
                    any_unreadable = true;
                }
            }
            Ok(None) => {}
            Err(_) => {
                any_unreadable = true;
            }
        }
    }
    Ok((referenced, any_unreadable))
}

/// Whether `blob_path` is still referenced by any `flat/refs/*.json` on disk (not in `excluded`),
/// failing closed (`true`) if any surviving flat ref is corrupt or unreadable.
pub(super) fn flat_blob_is_referenced_on_disk(
    cache: &GlobalCache,
    blob_path: &Path,
    excluded_refs: &[PathBuf],
) -> MicrosandboxResult<bool> {
    let excluded: HashSet<&Path> = excluded_refs.iter().map(PathBuf::as_path).collect();
    let (referenced, any_unreadable) = collect_referenced_flat_blobs(cache, &excluded)?;
    Ok(any_unreadable || referenced.contains(blob_path))
}

/// Return claimed flat blob paths that remain unreferenced by all surviving `flat/refs/*.json`.
fn filter_deletable_flat_blobs(
    cache: &GlobalCache,
    approved_files: &[PathBuf],
    claimed_blobs: &[PathBuf],
) -> MicrosandboxResult<Vec<PathBuf>> {
    if claimed_blobs.is_empty() {
        return Ok(Vec::new());
    }
    let deleting_refs: HashSet<&Path> = approved_files
        .iter()
        .filter(|path| path.parent() == Some(cache.flat_refs_dir()))
        .map(PathBuf::as_path)
        .collect();
    let (referenced, any_unreadable) = collect_referenced_flat_blobs(cache, &deleting_refs)?;
    if any_unreadable {
        return Ok(Vec::new());
    }
    Ok(claimed_blobs
        .iter()
        .filter(|blob| !referenced.contains(*blob))
        .cloned()
        .collect())
}

/// Scan all `manifests/*.json` in an isolated cache directory and return
/// `(manifest_digests, layer_diff_ids, any_unreadable)`.
pub(super) fn isolated_cache_manifest_layers_on_disk(
    cache: &GlobalCache,
) -> MicrosandboxResult<(HashSet<String>, HashSet<String>, bool)> {
    let mut manifests = HashSet::new();
    let mut layers = HashSet::new();
    let mut any_unreadable = false;
    for path in list_dir_files_with_ext(cache.manifests_dir(), "json")? {
        match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<CachedImageMetadata>(&bytes) {
                Ok(metadata) => {
                    manifests.insert(metadata.manifest_digest);
                    for layer in metadata.layers {
                        layers.insert(layer.diff_id);
                    }
                }
                Err(_) => any_unreadable = true,
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok((manifests, layers, any_unreadable))
}

struct PreparedIsolatedBatch {
    cleanup: Cleanup,
    journal: Option<Journal>,
    skipped_in_use: u32,
    metadata_map: HashMap<PathBuf, Option<CachedImageMetadata>>,
}

fn prepare_isolated_batch(
    root: &Path,
    cache: &GlobalCache,
    owners: &IsolatedOwners,
    scope: &CleanupScope,
    skipped: HashSet<PathBuf>,
) -> MicrosandboxResult<PreparedIsolatedBatch> {
    validate_cache_layout(root)?;
    let mut cleanup = Cleanup {
        skipped,
        ..Default::default()
    };
    let mut report = ImagePruneReport::default();
    if owners.incomplete_sandbox_pins {
        return Ok(PreparedIsolatedBatch {
            cleanup,
            journal: None,
            skipped_in_use: 0,
            metadata_map: HashMap::new(),
        });
    }

    let kept_metadata_paths: HashSet<PathBuf> = scope
        .keep_refs
        .iter()
        .filter_map(|reference| reference.parse::<Reference>().ok())
        .map(|reference| cache.image_metadata_path(&reference))
        .collect();

    let manifest_files = list_dir_files_with_ext(cache.manifests_dir(), "json")?;
    let mut metadata_map: HashMap<PathBuf, Option<CachedImageMetadata>> = HashMap::new();
    for path in &manifest_files {
        let parsed = match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice::<CachedImageMetadata>(&bytes).ok(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        metadata_map.insert(path.clone(), parsed);
    }

    // Determine retained vs removable manifests/*.json files.
    let mut retained_manifest_files = HashSet::new();
    for path in &manifest_files {
        let parsed = metadata_map.get(path).and_then(Option::as_ref);
        let is_pinned = scope.dangling_only
            || kept_metadata_paths.contains(path)
            || owners.pinned_metadata_paths.contains(path)
            || parsed.is_some_and(|meta| owners.pinned_digests.contains(&meta.manifest_digest))
            || parsed.is_none();
        if is_pinned {
            retained_manifest_files.insert(path.clone());
            continue;
        }
        let gate_ok = match parsed.and_then(|meta| meta.manifest_digest.parse::<Digest>().ok()) {
            Some(digest) => cleanup.claim_gate(cache.fsmeta_erofs_path(&digest), &mut report)?,
            None => false,
        };
        if !gate_ok || !cleanup.claim(vec![path.clone()], &mut report)? {
            retained_manifest_files.insert(path.clone());
        }
    }

    // Collect retained manifest digests from durable pins + all retained metadata files.
    let mut retained_digests = owners.pinned_digests.clone();
    let mut retained_manifest_layers: HashMap<String, Vec<String>> = HashMap::new();
    let mut any_unreadable_retained_metadata = false;
    for path in &retained_manifest_files {
        if let Some(meta) = metadata_map.get(path).and_then(Option::as_ref) {
            retained_digests.insert(meta.manifest_digest.clone());
            retained_manifest_layers
                .entry(meta.manifest_digest.clone())
                .or_insert_with(|| meta.layers.iter().map(|l| l.diff_id.clone()).collect());
        } else {
            any_unreadable_retained_metadata = true;
        }
    }

    // Reclaim unretained fsmeta, vmdk, flat/refs, and flat/blobs only when all retained
    // manifests/*.json files were readable (fail closed so we never delete backing files of a
    // retained image whose manifest metadata cannot be parsed, and never churn batches).
    if !any_unreadable_retained_metadata {
        for (dir, ext) in [
            (cache.fsmeta_dir(), "erofs"),
            (cache.vmdk_dir(), "vmdk"),
            (cache.flat_refs_dir(), "json"),
        ] {
            for path in list_dir_files_with_ext(dir, ext)? {
                let Some(digest) = path
                    .file_stem()
                    .and_then(|stem| stem.to_str())
                    .and_then(digest_from_path_safe_stem)
                else {
                    continue;
                };
                if retained_digests.contains(&digest.to_string()) {
                    continue;
                }
                if !cleanup.claim_gate(cache.fsmeta_erofs_path(&digest), &mut report)? {
                    retained_digests.insert(digest.to_string());
                    continue;
                }
                cleanup.claim(vec![path], &mut report)?;
            }
        }

        // Reclaim flat/blobs not referenced by any surviving flat/refs/*.json.
        let claimed_ref_set: HashSet<&Path> = cleanup
            .files
            .iter()
            .filter(|path| path.parent() == Some(cache.flat_refs_dir()))
            .map(PathBuf::as_path)
            .collect();
        let (live_flat_blobs, flat_blobs_unsafe) =
            collect_referenced_flat_blobs(cache, &claimed_ref_set)?;
        if !flat_blobs_unsafe {
            for blob_path in list_dir_files_with_ext(cache.flat_blobs_dir(), "raw")? {
                if live_flat_blobs.contains(&blob_path) {
                    continue;
                }
                cleanup.claim(vec![blob_path], &mut report)?;
            }
        }
    }

    // Reclaim layers/*.erofs only if every retained manifest digest has known layers (fail closed).
    let all_retained_manifests_known = !any_unreadable_retained_metadata
        && retained_digests
            .iter()
            .all(|digest| retained_manifest_layers.contains_key(digest));
    if all_retained_manifests_known {
        let retained_layers: HashSet<&str> = retained_manifest_layers
            .values()
            .flat_map(|layers| layers.iter().map(String::as_str))
            .collect();
        for layer_path in list_dir_files_with_ext(cache.layers_dir(), "erofs")? {
            let Some(digest) = layer_path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .and_then(digest_from_path_safe_stem)
            else {
                continue;
            };
            if retained_layers.contains(digest.to_string().as_str()) {
                continue;
            }
            cleanup.claim(vec![layer_path], &mut report)?;
        }
    }

    let journal = Journal::prepare(root, &cleanup.files)?;
    Ok(PreparedIsolatedBatch {
        cleanup,
        journal,
        skipped_in_use: report.skipped_in_use,
        metadata_map,
    })
}

/// Filter `approved_files` against freshly loaded DB pins and current on-disk `manifests/*.json`
/// while exclusive StorageLeases are held.
fn filter_isolated_approved_files(
    cache: &GlobalCache,
    fresh_owners: &IsolatedOwners,
    metadata_map: &HashMap<PathBuf, Option<CachedImageMetadata>>,
    approved_files: &mut Vec<PathBuf>,
) -> MicrosandboxResult<()> {
    if fresh_owners.incomplete_sandbox_pins {
        approved_files.clear();
        return Ok(());
    }

    // First drop any manifests/*.json newly pinned by fresh_owners (re-reading from disk under
    // the held exclusive lease so concurrent tag updates are observed).
    approved_files.retain(|path| {
        if path.parent() != Some(cache.manifests_dir()) {
            return true;
        }
        if fresh_owners.pinned_metadata_paths.contains(path) {
            return false;
        }
        let fresh_meta = match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice::<CachedImageMetadata>(&bytes).ok(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return false,
        };
        let meta = fresh_meta
            .as_ref()
            .or_else(|| metadata_map.get(path).and_then(Option::as_ref));
        !meta.is_some_and(|meta| fresh_owners.pinned_digests.contains(&meta.manifest_digest))
    });

    // Re-read EVERY surviving manifests/*.json currently on disk (including retained tags that
    // may have been updated to a newer digest by a concurrent pull before backing-file leases
    // were acquired).
    let deleting_manifests: HashSet<&Path> = approved_files
        .iter()
        .filter(|path| path.parent() == Some(cache.manifests_dir()))
        .map(PathBuf::as_path)
        .collect();
    let mut retained_digests = fresh_owners.pinned_digests.clone();
    let mut retained_manifest_layers: HashMap<String, Vec<String>> = HashMap::new();
    let mut any_unreadable_retained_metadata = false;
    for path in list_dir_files_with_ext(cache.manifests_dir(), "json")? {
        if deleting_manifests.contains(path.as_path()) {
            continue;
        }
        match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<CachedImageMetadata>(&bytes) {
                Ok(meta) => {
                    retained_digests.insert(meta.manifest_digest.clone());
                    retained_manifest_layers
                        .entry(meta.manifest_digest)
                        .or_insert_with(|| meta.layers.into_iter().map(|l| l.diff_id).collect());
                }
                Err(_) => any_unreadable_retained_metadata = true,
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => any_unreadable_retained_metadata = true,
        }
    }

    // Drop any fsmeta, vmdk, or flat/refs whose digest is now retained (or fail closed if any
    // surviving manifest metadata could not be parsed).
    approved_files.retain(|path| {
        let is_manifest_derived = path.parent() == Some(cache.fsmeta_dir())
            || path.parent() == Some(cache.vmdk_dir())
            || path.parent() == Some(cache.flat_refs_dir());
        if !is_manifest_derived {
            return true;
        }
        if any_unreadable_retained_metadata {
            return false;
        }
        !path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .and_then(digest_from_path_safe_stem)
            .is_some_and(|digest| retained_digests.contains(&digest.to_string()))
    });

    // Re-verify flat/blobs against all surviving flat/refs/*.json (not in approved_files).
    let deleting_refs: HashSet<&Path> = approved_files
        .iter()
        .filter(|path| path.parent() == Some(cache.flat_refs_dir()))
        .map(PathBuf::as_path)
        .collect();
    let (live_flat_blobs, flat_blobs_unsafe) =
        collect_referenced_flat_blobs(cache, &deleting_refs)?;
    approved_files.retain(|path| {
        if path.parent() == Some(cache.flat_blobs_dir()) {
            !flat_blobs_unsafe && !live_flat_blobs.contains(path)
        } else {
            true
        }
    });

    // Re-verify layers/*.erofs fail-closed against all retained digests (including any manifest
    // metadata captured in metadata_map for digests pinned directly in msb.db).
    let mut protected_layers = HashSet::new();
    let mut unknown_layers = any_unreadable_retained_metadata;
    if !unknown_layers {
        for digest in &retained_digests {
            if let Some(layers) = retained_manifest_layers.get(digest) {
                protected_layers.extend(layers.iter().cloned());
            } else if let Some(meta) = metadata_map
                .values()
                .flatten()
                .find(|meta| &meta.manifest_digest == digest)
            {
                protected_layers.extend(meta.layers.iter().map(|l| l.diff_id.clone()));
            } else {
                unknown_layers = true;
                break;
            }
        }
    }
    approved_files.retain(|path| {
        if path.parent() != Some(cache.layers_dir()) {
            return true;
        }
        if unknown_layers {
            return false;
        }
        path.file_stem()
            .and_then(|stem| stem.to_str())
            .and_then(digest_from_path_safe_stem)
            .is_some_and(|digest| !protected_layers.contains(&digest.to_string()))
    });

    Ok(())
}

fn normalize_reference(reference: &str) -> MicrosandboxResult<String> {
    reference
        .parse::<Reference>()
        .map(|parsed| parsed.to_string())
        .map_err(|error| {
            MicrosandboxError::InvalidConfig(format!(
                "invalid image reference '{reference}': {error}"
            ))
        })
}

fn is_kept_reference(keep_refs: &HashSet<String>, reference: &str) -> bool {
    if keep_refs.is_empty() {
        return false;
    }
    reference
        .parse::<Reference>()
        .ok()
        .is_some_and(|parsed| keep_refs.contains(&parsed.to_string()))
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::process::Command;
    use std::sync::Arc;
    use std::time::Duration;

    use microsandbox_image::{CachedImageMetadata, CachedLayerMetadata, ImageConfig};
    use sea_orm::{ConnectionTrait, Set};

    use super::*;
    use crate::Image;

    #[cfg(unix)]
    fn recovery_fixture_in_child(name: &str) -> bool {
        if std::env::var("MSB_TEST_IMAGE_RECOVERY").as_deref() == Ok(name) {
            return false;
        }
        // These fixtures assert immediate recovery after dropping the last lock.
        // A sibling test's fork can retain that descriptor until exec, so create
        // the locks in a child with no unrelated process-spawning test threads.
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("image::cleanup::tests::{name}"),
                "--nocapture",
            ])
            .env("MSB_TEST_IMAGE_RECOVERY", name)
            .status()
            .unwrap();
        assert!(
            status.success(),
            "isolated recovery fixture {name} failed: {status}"
        );
        true
    }

    async fn local(home: &std::path::Path) -> LocalContext {
        crate::test_support::local_backend_builder(home)
            .build()
            .unwrap()
    }

    fn metadata(id: char, layer: char) -> CachedImageMetadata {
        CachedImageMetadata {
            manifest_digest: format!("sha256:{}", id.to_string().repeat(64)),
            config_digest: format!("sha256:{}", id.to_string().repeat(64)),
            raw_manifest_json: "{}".into(),
            raw_config_json: "{}".into(),
            config: ImageConfig::default(),
            layers: vec![CachedLayerMetadata {
                digest: format!("sha256:{}", layer.to_string().repeat(64)),
                media_type: None,
                size_bytes: Some(7),
                diff_id: format!("sha256:{}", layer.to_string().repeat(64)),
            }],
        }
    }

    async fn install(
        local: &LocalContext,
        reference: &str,
        metadata: &CachedImageMetadata,
    ) -> GlobalCache {
        let cache = GlobalCache::new(&local.cache_dir()).unwrap();
        for path in cache.metadata_paths(metadata).unwrap() {
            std::fs::write(path, b"payload").unwrap();
        }
        cache
            .write_image_metadata_async(&reference.parse().unwrap(), metadata)
            .await
            .unwrap();
        Image::persist(local, reference, metadata.clone())
            .await
            .unwrap();
        cache
    }

    #[tokio::test]
    async fn aliases_share_one_deletion_lease_and_leave_no_broken_reference() {
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;
        let data = metadata('a', 'c');
        let cache = install(&local, "audit-tiny:latest", &data).await;
        install(&local, "docker.io/library/audit-tiny:latest", &data).await;
        let report = Image::prune_local(&local).await.unwrap();
        assert_eq!(report.image_refs_removed, 2);
        assert_eq!(report.skipped_in_use, 0);
        assert_eq!(report.layers_removed, 1);
        assert!(
            !cache
                .image_metadata_path(&"audit-tiny:latest".parse().unwrap())
                .exists()
        );
    }

    #[tokio::test]
    async fn cleanup_spans_bounded_batches() {
        #[cfg(unix)]
        if std::env::var_os("MSB_TEST_BOUNDED_PRUNE").is_none() {
            use std::os::unix::process::CommandExt;
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child
                .args([
                    "--exact",
                    "image::cleanup::tests::cleanup_spans_bounded_batches",
                    "--nocapture",
                ])
                .env("MSB_TEST_BOUNDED_PRUNE", "1");
            // Isolate the process-wide descriptor limit from other parallel tests.
            unsafe {
                child.pre_exec(|| {
                    let limit = libc::rlimit {
                        rlim_cur: 256,
                        rlim_max: 256,
                    };
                    if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            assert!(child.status().unwrap().success());
            return;
        }
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;
        for index in 0..80 {
            let mut data = metadata('a', 'c');
            data.manifest_digest = format!("sha256:{index:064x}");
            install(&local, &format!("example.com/image-{index}:latest"), &data).await;
        }
        let report = Image::prune_local(&local).await.unwrap();
        assert_eq!(report.image_refs_removed, 80);
        assert_eq!(report.manifests_removed, 80);
        assert_eq!(report.layers_removed, 1);
        assert_eq!(report.skipped_in_use, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn journal_preparation_does_not_hold_the_catalog_writer() {
        let home = tempfile::tempdir().unwrap();
        let local = Arc::new(local(home.path()).await);
        let reference = "example.com/a:latest";
        let cache = install(&local, reference, &metadata('a', 'c')).await;
        let path = cache.image_metadata_path(&reference.parse().unwrap());
        let directory = local.cache_dir().join(".image-deletions");
        std::fs::create_dir_all(&directory).unwrap();
        let coordinator =
            microsandbox_utils::process_lock::open_lock_file(&directory.join("coordination.lock"))
                .unwrap();
        microsandbox_utils::process_lock::lock_exclusive(&coordinator).unwrap();
        let pruning_local = Arc::clone(&local);
        let pruning = tokio::spawn(async move {
            loop {
                let report = Image::prune_local(&pruning_local).await.unwrap();
                if report.skipped_in_use == 0 {
                    return report;
                }
                // The nonblocking probe below can briefly win the entry claim.
                tokio::task::yield_now().await;
            }
        });

        let claimed = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if StorageLease::try_exclusive(&path).unwrap().is_none() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        let write =
            tokio::time::timeout(
                Duration::from_secs(1),
                local.db().await.unwrap().write().execute_unprepared(
                    "CREATE TABLE unrelated_prune_writer (id INTEGER PRIMARY KEY)",
                ),
            )
            .await;

        // Always unblock the journal and join cleanup before asserting failures.
        drop(coordinator);
        let report = tokio::time::timeout(Duration::from_secs(5), pruning)
            .await
            .unwrap()
            .unwrap();

        assert!(claimed.is_ok(), "prune must reach journal preparation");
        assert!(
            write.is_ok(),
            "journal waits must not occupy the catalog writer"
        );
        write.unwrap().unwrap();
        assert_eq!(report.image_refs_removed, 1);
    }

    #[tokio::test]
    async fn prune_failure_reports_completed_batches_without_claiming_success() {
        for image_count in [1, 80] {
            let home = tempfile::tempdir().unwrap();
            let local = local(home.path()).await;
            let data = metadata('a', 'c');
            let mut metadata_files = Vec::new();
            for index in 0..image_count {
                let reference = format!("example.com/image-{index}:latest");
                let cache = install(&local, &reference, &data).await;
                let path = cache.image_metadata_path(&reference.parse().unwrap());
                let size = std::fs::metadata(&path).unwrap().len();
                metadata_files.push((path, size));
            }
            let pools = local.db().await.unwrap();
            // Shared backing cannot be removed until every reference has gone. With
            // many references, earlier batches commit before this deletion is attempted.
            pools
                .write()
                .execute_unprepared(
                    "CREATE TRIGGER fail_manifest_delete BEFORE DELETE ON manifest
                     BEGIN SELECT RAISE(ABORT, 'injected prune failure'); END",
                )
                .await
                .unwrap();

            let error = Image::prune_local(&local).await.unwrap_err();
            let remaining = image_ref::Entity::find().count(pools.read()).await.unwrap();
            let removed = image_count - remaining;
            let message = error.to_string();

            assert!(message.contains("injected prune failure"), "{message}");
            assert_eq!(
                manifest::Entity::find().count(pools.read()).await.unwrap(),
                1
            );
            assert_eq!(layer::Entity::find().count(pools.read()).await.unwrap(), 1);
            let removed_files: Vec<_> = metadata_files
                .iter()
                .filter(|(path, _)| !path.exists())
                .collect();
            assert_eq!(removed_files.len() as u64, removed);

            if image_count == 1 {
                assert_eq!(removed, 0);
                assert!(matches!(error, MicrosandboxError::Database(_)));
            } else {
                assert!(removed > 0 && remaining > 0);
                let reclaimed: u64 = removed_files.iter().map(|(_, size)| *size).sum();
                assert!(
                    message.contains(&format!("{removed} image references")),
                    "{message}"
                );
                assert!(message.contains("0 manifests, 0 layers"), "{message}");
                assert!(
                    message.contains(&format!("{reclaimed} bytes reclaimed")),
                    "{message}"
                );
                assert!(message.contains("failing batch may have made additional progress"));
            }
        }
    }

    #[tokio::test]
    async fn interrupted_journal_disposal_without_active_lock_is_recovered() {
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;
        let journal = local
            .cache_dir()
            .join(".image-deletions/delete-interrupted");
        std::fs::create_dir_all(&journal).unwrap();
        std::fs::write(journal.join("0"), b"retained orphan").unwrap();
        std::fs::write(journal.join("files.json"), b"[]").unwrap();
        Journal::recover(&local).await.unwrap();
        assert!(!journal.exists());
    }

    #[tokio::test]
    async fn busy_image_does_not_block_unrelated_pruning_or_lose_shared_layer() {
        #[cfg(unix)]
        if std::env::var_os("MSB_TEST_BUSY_IMAGE_PRUNE").is_none() {
            // Parallel tests can fork with our lease descriptors open and retain their
            // locks until exec, even after drop(operation). Create the leases in an
            // isolated process so the final prune can assert immediate reclamation.
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "image::cleanup::tests::busy_image_does_not_block_unrelated_pruning_or_lose_shared_layer",
                    "--nocapture",
                ])
                .env("MSB_TEST_BUSY_IMAGE_PRUNE", "1")
                .status()
                .unwrap();
            assert!(
                status.success(),
                "isolated image prune test failed: {status}"
            );
            return;
        }

        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;
        let a = "example.com/a:latest";
        let b = "example.com/b:latest";
        let metadata_a = metadata('a', 'c');
        let cache = install(&local, a, &metadata_a).await;
        install(&local, b, &metadata('b', 'c')).await;
        let operation = cache.operation();
        operation
            .lease_paths(vec![cache.image_metadata_path(&a.parse().unwrap())])
            .unwrap();
        let report = Image::prune_local(&local).await.unwrap();
        assert_eq!(report.image_refs_removed, 1);
        assert_eq!(report.skipped_in_use, 1);
        assert_eq!(report.layers_removed, 0);
        assert!(Image::get_local(&local, a).await.is_ok());
        assert!(Image::get_local(&local, b).await.is_err());
        assert!(
            cache
                .layer_erofs_path(&metadata_a.layers[0].diff_id.parse().unwrap())
                .exists()
        );
        assert!(
            Image::remove_local(&local, a, true)
                .await
                .unwrap_err()
                .to_string()
                .contains("active storage operation")
        );
        drop(operation);
        let report = Image::prune_local(&local).await.unwrap();
        assert_eq!(report.layers_removed, 1);
    }

    #[tokio::test]
    async fn shared_layer_publisher_is_protected_before_new_catalog_reference_exists() {
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;
        let old = metadata('a', 'c');
        let cache = install(&local, "example.com/old:latest", &old).await;
        let operation = cache.operation();
        operation
            .lease_paths(cache.metadata_paths(&old).unwrap())
            .unwrap();
        let report = Image::prune_local(&local).await.unwrap();
        assert!(report.skipped_in_use > 0);
        let new = metadata('b', 'c');
        Image::persist(&local, "example.com/new:latest", new)
            .await
            .unwrap();
        drop(operation);
        assert!(
            cache
                .layer_erofs_path(&old.layers[0].diff_id.parse().unwrap())
                .exists()
        );
        Image::prune_local(&local).await.unwrap();
    }

    #[tokio::test]
    async fn pending_snapshot_publication_roots_survive_prune_until_abandoned() {
        #[cfg(unix)]
        if std::env::var_os("MSB_TEST_PENDING_PUBLICATION_PRUNE").is_none() {
            // A parallel fork may retain the publisher's descriptor until exec. Keep
            // this immediate post-drop reclamation assertion in its own process,
            // just like the busy-image fixture; do not weaken production lock safety.
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "image::cleanup::tests::pending_snapshot_publication_roots_survive_prune_until_abandoned",
                    "--nocapture",
                ])
                .env("MSB_TEST_PENDING_PUBLICATION_PRUNE", "1")
                .status()
                .unwrap();
            assert!(
                status.success(),
                "isolated publication prune test failed: {status}"
            );
            return;
        }
        use sea_orm::Set;
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;
        let metadata = metadata('a', 'c');
        let reference = "example.com/a:latest";
        let cache = install(&local, reference, &metadata).await;
        let path = home.path().join("not-published-yet");
        let publisher = microsandbox_image::storage_lease::StorageLease::shared(&path).unwrap();
        let now = chrono::Utc::now().naive_utc();
        // Publication installs this durable root before renaming any snapshot payload.
        snapshot::Entity::insert(snapshot::ActiveModel {
            artifact_path: Set(path.display().to_string()),
            digest: Set("pending-descriptor".into()),
            scope: Set("disk".into()),
            state_kind: Set("file".into()),
            image_ref: Set(reference.into()),
            image_manifest_digest: Set(metadata.manifest_digest.clone()),
            locality: Set("embedded".into()),
            availability: Set("publishing".into()),
            migration_state: Set("current".into()),
            created_at: Set(now),
            indexed_at: Set(now),
            child_count: Set(0),
            ..Default::default()
        })
        .exec(local.db().await.unwrap().write())
        .await
        .unwrap();
        assert_eq!(
            Image::prune_local(&local).await.unwrap().image_refs_removed,
            0
        );
        for path in cache.metadata_paths(&metadata).unwrap() {
            assert!(path.exists(), "{}", path.display());
        }
        // A dead publisher with no installed artifact must not leak an image root forever.
        drop(publisher);
        let report = Image::prune_local(&local).await.unwrap();
        assert_eq!(report.image_refs_removed, 1);
        assert_eq!(report.layers_removed, 1);
        assert!(
            snapshot::Entity::find()
                .all(local.db().await.unwrap().read())
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn isolated_snapshot_does_not_retain_a_shared_manifest_with_the_same_digest() {
        use sea_orm::Set;
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;
        let metadata = metadata('a', 'c');
        let reference = "example.com/shared:latest";
        let cache = install(&local, reference, &metadata).await;
        let now = chrono::Utc::now().naive_utc();
        snapshot::Entity::insert(snapshot::ActiveModel {
            artifact_path: Set(home.path().join("isolated-snapshot").display().to_string()),
            digest: Set("isolated-descriptor".into()),
            scope: Set("disk".into()),
            state_kind: Set("file".into()),
            image_ref: Set(reference.into()),
            image_manifest_digest: Set(metadata.manifest_digest.clone()),
            locality: Set("embedded".into()),
            storage_binding_id: Set(Some(INDEX_BINDING.into())),
            availability: Set("ready".into()),
            migration_state: Set("complete".into()),
            created_at: Set(now),
            indexed_at: Set(now),
            child_count: Set(0),
            ..Default::default()
        })
        .exec(local.db().await.unwrap().write())
        .await
        .unwrap();

        Image::remove_local(&local, reference, false).await.unwrap();
        assert!(
            !cache
                .image_metadata_path(&reference.parse().unwrap())
                .exists()
        );
        assert_eq!(
            snapshot::Entity::find()
                .count(local.db().await.unwrap().read())
                .await
                .unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn force_untags_but_preserves_snapshot_backing_until_last_dependency_is_gone() {
        use sea_orm::Set;
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;
        let metadata = metadata('a', 'c');
        let reference = "example.com/a:latest";
        let cache = install(&local, reference, &metadata).await;
        let now = chrono::Utc::now().naive_utc();
        snapshot::Entity::insert(snapshot::ActiveModel {
            artifact_path: Set(home.path().join("saved").display().to_string()),
            digest: Set("saved-descriptor".into()),
            scope: Set("disk".into()),
            state_kind: Set("file".into()),
            image_ref: Set(reference.into()),
            image_manifest_digest: Set(metadata.manifest_digest.clone()),
            locality: Set("embedded".into()),
            availability: Set("available".into()),
            migration_state: Set("current".into()),
            created_at: Set(now),
            indexed_at: Set(now),
            child_count: Set(0),
            ..Default::default()
        })
        .exec(local.db().await.unwrap().write())
        .await
        .unwrap();
        assert_eq!(
            Image::prune_local(&local).await.unwrap().image_refs_removed,
            0
        );
        assert!(Image::remove_local(&local, reference, false).await.is_err());
        Image::remove_local(&local, reference, true).await.unwrap();
        assert_eq!(
            cache
                .read_image_metadata_async(&reference.parse().unwrap())
                .await
                .unwrap()
                .unwrap()
                .manifest_digest,
            metadata.manifest_digest,
        );
        for path in cache.metadata_paths(&metadata).unwrap() {
            assert!(path.exists(), "{}", path.display());
        }
        assert_eq!(Image::prune_local(&local).await.unwrap().layers_removed, 0);
        snapshot::Entity::delete_many()
            .exec(local.db().await.unwrap().write())
            .await
            .unwrap();
        assert_eq!(Image::prune_local(&local).await.unwrap().layers_removed, 1);
    }

    #[tokio::test]
    async fn cancelling_cleanup_keeps_worker_claims_until_journal_disposal() {
        let home = tempfile::tempdir().unwrap();
        let local = Arc::new(local(home.path()).await);
        let reference = "example.com/a:latest";
        let cache = install(&local, reference, &metadata('a', 'c')).await;
        let path = cache.image_metadata_path(&reference.parse().unwrap());
        let catalog = CleanupCatalog::load(local.db().await.unwrap().read())
            .await
            .unwrap();
        let prepared = PreparedCleanup::prepare(
            local.cache_dir(),
            cache.clone(),
            catalog,
            CleanupScope::default(),
            HashSet::new(),
        )
        .await
        .unwrap();
        let directory = local.cache_dir().join(".image-deletions");
        let coordinator =
            microsandbox_utils::process_lock::open_lock_file(&directory.join("coordination.lock"))
                .unwrap();
        microsandbox_utils::process_lock::lock_exclusive(&coordinator).unwrap();
        let cleaning_local = Arc::clone(&local);
        let cleaning = tokio::spawn(async move { prepared.commit(&cleaning_local, cache).await });

        // The worker unlinks first, then waits on coordination to dispose its journal.
        let unlinked = tokio::time::timeout(Duration::from_secs(2), async {
            while path.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        cleaning.abort();
        let cancelled = cleaning.await;
        let claim = StorageLease::try_exclusive(&path).unwrap();

        // Always let the detached worker finish, including when an assertion will fail.
        drop(coordinator);
        let disposed = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let pending = std::fs::read_dir(&directory).unwrap().any(|entry| {
                    entry
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .starts_with("delete-")
                });
                if !pending {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;

        assert!(unlinked.is_ok(), "cleanup must reach journal disposal");
        assert!(cancelled.unwrap_err().is_cancelled());
        assert!(
            claim.is_none(),
            "detached cleanup must retain its entry claims"
        );
        assert!(disposed.is_ok(), "detached cleanup must finish its journal");
    }

    #[tokio::test]
    async fn prepared_cleanup_rechecks_new_owners_before_unlinking() {
        use sea_orm::Set;

        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;
        let metadata = metadata('a', 'c');
        let reference = "example.com/a:latest";
        let cache = install(&local, reference, &metadata).await;
        let catalog = CleanupCatalog::load(local.db().await.unwrap().read())
            .await
            .unwrap();

        // Publication can add an owner after the advisory read but before entry claims.
        let now = chrono::Utc::now().naive_utc();
        snapshot::Entity::insert(snapshot::ActiveModel {
            artifact_path: Set(home.path().join("saved").display().to_string()),
            digest: Set("saved-descriptor".into()),
            scope: Set("disk".into()),
            state_kind: Set("file".into()),
            image_ref: Set(reference.into()),
            image_manifest_digest: Set(metadata.manifest_digest.clone()),
            locality: Set("embedded".into()),
            availability: Set("available".into()),
            migration_state: Set("current".into()),
            created_at: Set(now),
            indexed_at: Set(now),
            child_count: Set(0),
            ..Default::default()
        })
        .exec(local.db().await.unwrap().write())
        .await
        .unwrap();

        let prepared = PreparedCleanup::prepare(
            local.cache_dir(),
            cache.clone(),
            catalog,
            CleanupScope::default(),
            HashSet::new(),
        )
        .await
        .unwrap();
        let (report, _, _) = prepared.commit(&local, cache.clone()).await.unwrap();

        assert_eq!(report.image_refs_removed, 0);
        assert_eq!(report.manifests_removed, 0);
        assert_eq!(report.layers_removed, 0);
        assert!(
            cache
                .image_metadata_path(&reference.parse().unwrap())
                .exists()
        );
        for path in cache.metadata_paths(&metadata).unwrap() {
            assert!(path.exists(), "{}", path.display());
        }
        assert!(Image::get_local(&local, reference).await.is_ok());
    }

    #[tokio::test]
    async fn interrupted_cleanup_rechecks_catalog_and_never_unlinks_replacement() {
        #[cfg(unix)]
        if recovery_fixture_in_child(
            "interrupted_cleanup_rechecks_catalog_and_never_unlinks_replacement",
        ) {
            return;
        }
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;
        let metadata = metadata('a', 'c');
        let cache = install(&local, "example.com/a:latest", &metadata).await;
        let path = cache.layer_erofs_path(&metadata.layers[0].diff_id.parse().unwrap());
        // A crash after preparing the full batch but before commit must preserve owners.
        let catalog = CleanupCatalog::load(local.db().await.unwrap().read())
            .await
            .unwrap();
        let prepared = PreparedCleanup::prepare(
            local.cache_dir(),
            cache.clone(),
            catalog,
            CleanupScope::default(),
            HashSet::new(),
        )
        .await
        .unwrap();
        drop(prepared);
        Journal::recover(&local).await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"payload");
        assert!(
            cache
                .image_metadata_path(&"example.com/a:latest".parse().unwrap())
                .exists()
        );
        for path in cache.metadata_paths(&metadata).unwrap() {
            assert!(path.exists(), "{}", path.display());
        }
        // A committed deletion followed by a new publication at the same name. Recovery
        // owns an old hard link, not permission to unlink the new generation.
        let journal = Journal::prepare(&local.cache_dir(), std::slice::from_ref(&path)).unwrap();
        drop(journal);
        image_ref::Entity::delete_many()
            .exec(local.db().await.unwrap().write())
            .await
            .unwrap();
        manifest::Entity::delete_many()
            .exec(local.db().await.unwrap().write())
            .await
            .unwrap();
        layer::Entity::delete_many()
            .exec(local.db().await.unwrap().write())
            .await
            .unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"replacement").unwrap();
        Journal::recover(&local).await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"replacement");
        // With no replacement, the admitted orphan is removed on the next recovery.
        let journal = Journal::prepare(&local.cache_dir(), std::slice::from_ref(&path)).unwrap();
        drop(journal);
        Journal::recover(&local).await.unwrap();
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn recovery_discards_abandoned_preparation_without_unlinking_sources() {
        #[cfg(unix)]
        if recovery_fixture_in_child(
            "recovery_discards_abandoned_preparation_without_unlinking_sources",
        ) {
            return;
        }
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;
        let metadata = metadata('a', 'c');
        let cache = install(&local, "example.com/a:latest", &metadata).await;
        let source = cache.layer_erofs_path(&metadata.layers[0].diff_id.parse().unwrap());
        let stage = local
            .cache_dir()
            .join(".image-deletions/.prepare-interrupted");
        std::fs::create_dir_all(&stage).unwrap();
        let active =
            microsandbox_utils::process_lock::open_lock_file(&stage.join("active.lock")).unwrap();
        microsandbox_utils::process_lock::lock_exclusive(&active).unwrap();
        std::fs::hard_link(&source, stage.join("0")).unwrap();
        Journal::recover(&local).await.unwrap();
        assert!(stage.exists());
        drop(active);
        Journal::recover(&local).await.unwrap();
        assert!(!stage.exists());
        assert_eq!(std::fs::read(source).unwrap(), b"payload");
    }

    #[tokio::test]
    async fn concurrent_pruners_preserve_stable_lock_files() {
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;
        let metadata = metadata('a', 'c');
        let cache = install(&local, "example.com/a:latest", &metadata).await;
        let materializer =
            cache.layer_erofs_lock_path(&metadata.layers[0].diff_id.parse().unwrap());
        let lock = microsandbox_utils::process_lock::open_lock_file(&materializer).unwrap();
        let (first, second) = tokio::join!(Image::prune_local(&local), Image::prune_local(&local));
        assert!(first.is_ok(), "{first:?}");
        assert!(second.is_ok(), "{second:?}");
        assert!(materializer.exists());
        assert_eq!(lock.metadata().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn prune_with_keep_preserves_pinned_images_and_layers_while_pruning_unpinned() {
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;

        let shared_layer = CachedLayerMetadata {
            digest: format!("sha256:{}", "0".repeat(64)),
            media_type: None,
            size_bytes: Some(7),
            diff_id: format!("sha256:{}", "0".repeat(64)),
        };
        let mut pinned_meta = metadata('a', '1');
        pinned_meta.layers.insert(0, shared_layer.clone());

        let mut unpinned_meta = metadata('b', '2');
        unpinned_meta.layers.insert(0, shared_layer.clone());

        let cache = install(&local, "docker.io/library/alpine:3.20", &pinned_meta).await;
        install(&local, "docker.io/library/ubuntu:24.04", &unpinned_meta).await;

        let report = Image::prune_local_with_keep(&local, ["alpine:3.20"])
            .await
            .unwrap();

        assert_eq!(report.image_refs_removed, 1);
        assert_eq!(report.manifests_removed, 1);
        assert_eq!(report.layers_removed, 1);

        let remaining: Vec<String> = Image::list_local(&local)
            .await
            .unwrap()
            .into_iter()
            .map(|handle| handle.reference().to_string())
            .collect();
        assert_eq!(remaining, vec!["docker.io/library/alpine:3.20"]);

        // Pinned image metadata, manifest artifacts, shared layer, and unique layer survive.
        assert!(
            cache
                .image_metadata_path(&"docker.io/library/alpine:3.20".parse().unwrap())
                .exists()
        );
        assert!(
            cache
                .fsmeta_erofs_path(&pinned_meta.manifest_digest.parse().unwrap())
                .exists()
        );
        assert!(
            cache
                .vmdk_path(&pinned_meta.manifest_digest.parse().unwrap())
                .exists()
        );
        assert!(
            cache
                .layer_erofs_path(&shared_layer.diff_id.parse().unwrap())
                .exists()
        );
        assert!(
            cache
                .layer_erofs_path(&pinned_meta.layers[1].diff_id.parse().unwrap())
                .exists()
        );

        // Unpinned image metadata, manifest artifacts, and unique layer are removed.
        assert!(
            !cache
                .image_metadata_path(&"docker.io/library/ubuntu:24.04".parse().unwrap())
                .exists()
        );
        assert!(
            !cache
                .fsmeta_erofs_path(&unpinned_meta.manifest_digest.parse().unwrap())
                .exists()
        );
        assert!(
            !cache
                .vmdk_path(&unpinned_meta.manifest_digest.parse().unwrap())
                .exists()
        );
        assert!(
            !cache
                .layer_erofs_path(&unpinned_meta.layers[1].diff_id.parse().unwrap())
                .exists()
        );
    }

    #[tokio::test]
    async fn prune_with_keep_normalizes_short_names_in_both_directions() {
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;

        let alpine_meta = metadata('a', '1');
        let python_meta = metadata('b', '2');
        let busybox_meta = metadata('c', '3');
        let unpinned_meta = metadata('d', '4');

        install(&local, "docker.io/library/alpine:3.20", &alpine_meta).await;
        install(&local, "python:3.12-slim", &python_meta).await;
        install(&local, "docker.io/library/busybox:latest", &busybox_meta).await;
        install(&local, "ghcr.io/example/ephemeral:v1", &unpinned_meta).await;

        let report = Image::prune_local_with_keep(
            &local,
            [
                "alpine:3.20",
                "docker.io/library/python:3.12-slim",
                "busybox",
            ],
        )
        .await
        .unwrap();

        assert_eq!(report.image_refs_removed, 1);
        assert_eq!(report.manifests_removed, 1);
        assert_eq!(report.layers_removed, 1);

        let remaining: HashSet<String> = Image::list_local(&local)
            .await
            .unwrap()
            .into_iter()
            .map(|handle| handle.reference().to_string())
            .collect();
        assert_eq!(
            remaining,
            HashSet::from([
                "docker.io/library/alpine:3.20".to_string(),
                "python:3.12-slim".to_string(),
                "docker.io/library/busybox:latest".to_string(),
            ])
        );
    }

    #[tokio::test]
    async fn prune_with_keep_rejects_invalid_reference_without_deleting_anything() {
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;
        let data = metadata('a', '1');
        let cache = install(&local, "docker.io/library/alpine:3.20", &data).await;

        let error = Image::prune_local_with_keep(&local, ["NOT::VALID!!!"])
            .await
            .unwrap_err();
        assert!(matches!(error, MicrosandboxError::InvalidConfig(_)));

        assert_eq!(Image::list_local(&local).await.unwrap().len(), 1);
        assert!(
            cache
                .image_metadata_path(&"docker.io/library/alpine:3.20".parse().unwrap())
                .exists()
        );
    }

    #[tokio::test]
    async fn dangling_only_prunes_superseded_manifest_and_keeps_referenced_image() {
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;

        let shared = CachedLayerMetadata {
            digest: format!("sha256:{}", "0".repeat(64)),
            media_type: None,
            size_bytes: Some(7),
            diff_id: format!("sha256:{}", "0".repeat(64)),
        };
        let mut old = metadata('a', '1');
        old.layers.insert(0, shared.clone());
        let mut new = metadata('b', '2');
        new.layers.insert(0, shared.clone());

        let cache = install(&local, "example.com/app:latest", &old).await;
        install(&local, "example.com/app:latest", &new).await;

        let report = Image::prune_local_with_options(
            &local,
            &ImagePruneOptions {
                dangling_only: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(report.image_refs_removed, 0);
        assert_eq!(report.manifests_removed, 1);
        assert_eq!(report.layers_removed, 1);
        assert_eq!(report.fsmeta_removed, 1);
        assert_eq!(report.vmdk_removed, 1);

        let old_digest: Digest = old.manifest_digest.parse().unwrap();
        let new_digest: Digest = new.manifest_digest.parse().unwrap();
        assert!(!cache.fsmeta_erofs_path(&old_digest).exists());
        assert!(!cache.vmdk_path(&old_digest).exists());
        assert!(cache.fsmeta_erofs_path(&new_digest).exists());
        assert!(
            !cache
                .layer_erofs_path(&format!("sha256:{}", "1".repeat(64)).parse().unwrap())
                .exists()
        );
        assert!(
            cache
                .layer_erofs_path(&format!("sha256:{}", "0".repeat(64)).parse().unwrap())
                .exists()
        );

        let images = Image::list_local(&local).await.unwrap();
        assert_eq!(images.len(), 1);
        assert_eq!(
            images[0].manifest_digest(),
            Some(new.manifest_digest.as_str())
        );
    }

    #[tokio::test]
    async fn dangling_only_keeps_pinned_dangling_manifest() {
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;
        let old = metadata('a', '1');
        let new = metadata('b', '2');
        let cache = install(&local, "example.com/app:latest", &old).await;
        install(&local, "example.com/app:latest", &new).await;

        let now = chrono::Utc::now().naive_utc();
        snapshot::Entity::insert(snapshot::ActiveModel {
            artifact_path: Set(home.path().join("pinned").display().to_string()),
            digest: Set("pinned-descriptor".into()),
            scope: Set("disk".into()),
            state_kind: Set("file".into()),
            image_ref: Set("example.com/app:latest".into()),
            image_manifest_digest: Set(old.manifest_digest.clone()),
            locality: Set("embedded".into()),
            availability: Set("available".into()),
            migration_state: Set("current".into()),
            created_at: Set(now),
            indexed_at: Set(now),
            child_count: Set(0),
            ..Default::default()
        })
        .exec(local.db().await.unwrap().write())
        .await
        .unwrap();

        let report = Image::prune_local_with_options(
            &local,
            &ImagePruneOptions {
                dangling_only: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(report.manifests_removed, 0);
        assert!(
            cache
                .fsmeta_erofs_path(&old.manifest_digest.parse().unwrap())
                .exists()
        );

        snapshot::Entity::delete_many()
            .filter(snapshot::Column::Digest.eq("pinned-descriptor"))
            .exec(local.db().await.unwrap().write())
            .await
            .unwrap();
        let report = Image::prune_local_with_options(
            &local,
            &ImagePruneOptions {
                dangling_only: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(report.manifests_removed, 1);
    }

    #[tokio::test]
    async fn dangling_only_rechecks_references_before_commit() {
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;
        let old = metadata('a', '1');
        let new = metadata('b', '2');
        let cache = install(&local, "example.com/app:latest", &old).await;
        install(&local, "example.com/app:latest", &new).await;

        let pools = local.db().await.unwrap();
        let catalog = CleanupCatalog::load(pools.read()).await.unwrap();
        let prepared = PreparedCleanup::prepare(
            local.cache_dir(),
            cache.clone(),
            catalog,
            CleanupScope {
                dangling_only: true,
                ..CleanupScope::default()
            },
            HashSet::new(),
        )
        .await
        .unwrap();

        let old_manifest = manifest::Entity::find()
            .filter(manifest::Column::Digest.eq(old.manifest_digest.clone()))
            .one(pools.read())
            .await
            .unwrap()
            .unwrap();
        image_ref::Entity::insert(image_ref::ActiveModel {
            reference: Set("example.com/revived:latest".into()),
            manifest_id: Set(old_manifest.id),
            ..Default::default()
        })
        .exec(pools.write())
        .await
        .unwrap();

        let (report, _, _) = prepared.commit(&local, cache.clone()).await.unwrap();

        assert_eq!(report.manifests_removed, 0);
        assert!(
            cache
                .fsmeta_erofs_path(&old.manifest_digest.parse().unwrap())
                .exists()
        );
        assert_eq!(Image::list_local(&local).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn dangling_only_rejects_keep_references() {
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;

        let error = Image::prune_local_with_options(
            &local,
            &ImagePruneOptions {
                dangling_only: true,
                keep_references: vec!["alpine:3.20".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap_err();

        assert!(matches!(error, MicrosandboxError::InvalidConfig(_)));
    }

    fn write_flat_artifacts(
        cache: &GlobalCache,
        manifest_digest: &Digest,
        artifact_digest: &Digest,
        payload: &[u8],
    ) {
        let blob_path = cache.flat_blob_path(artifact_digest);
        std::fs::write(&blob_path, payload).unwrap();
        let flat_ref = microsandbox_image::FlatRootfsRef {
            schema: 1,
            manifest_digest: manifest_digest.to_string(),
            derivation_digest: format!("sha256:{}", "d".repeat(64)),
            artifact_digest: artifact_digest.to_string(),
            materializer_abi: 2,
            uuid: "00000000000000000000000000000000".into(),
            virtual_size_bytes: payload.len() as u64,
            inode_count: 1,
            content_bytes: payload.len() as u64,
        };
        cache.write_flat_ref(manifest_digest, &flat_ref).unwrap();
    }

    #[tokio::test]
    async fn prune_reclaims_flat_refs_and_unreferenced_blobs_while_keeping_shared_blob() {
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;

        let old_exclusive = metadata('a', '1');
        let old_shared = metadata('b', '2');
        let live_shared = metadata('c', '3');

        let cache = install(&local, "example.com/app:latest", &old_exclusive).await;
        install(&local, "example.com/app:latest", &old_shared).await;
        install(&local, "example.com/app:latest", &live_shared).await;

        let d_a: Digest = old_exclusive.manifest_digest.parse().unwrap();
        let d_b: Digest = old_shared.manifest_digest.parse().unwrap();
        let d_c: Digest = live_shared.manifest_digest.parse().unwrap();
        let blob_exclusive: Digest = format!("sha256:{}", "1".repeat(64)).parse().unwrap();
        let blob_shared: Digest = format!("sha256:{}", "2".repeat(64)).parse().unwrap();

        write_flat_artifacts(&cache, &d_a, &blob_exclusive, b"exclusive-flat-blob");
        write_flat_artifacts(&cache, &d_b, &blob_shared, b"shared-flat-blob-bytes");
        write_flat_artifacts(&cache, &d_c, &blob_shared, b"shared-flat-blob-bytes");

        // Dangling-only removes old_exclusive and old_shared manifests + flat refs,
        // deletes blob_exclusive, and keeps blob_shared because live_shared still references it.
        let report = Image::prune_local_with_options(
            &local,
            &ImagePruneOptions {
                dangling_only: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(report.manifests_removed, 2);
        assert_eq!(report.flat_refs_removed, 2);
        assert_eq!(report.flat_blobs_removed, 1);
        assert!(!cache.flat_ref_path(&d_a).exists());
        assert!(!cache.flat_ref_path(&d_b).exists());
        assert!(cache.flat_ref_path(&d_c).exists());
        assert!(!cache.flat_blob_path(&blob_exclusive).exists());
        assert!(cache.flat_blob_path(&blob_shared).exists());

        // Full prune removes live_shared and now reclaims the shared blob too.
        let report = Image::prune_local(&local).await.unwrap();
        assert_eq!(report.image_refs_removed, 1);
        assert_eq!(report.manifests_removed, 1);
        assert_eq!(report.flat_refs_removed, 1);
        assert_eq!(report.flat_blobs_removed, 1);
        assert!(!cache.flat_ref_path(&d_c).exists());
        assert!(!cache.flat_blob_path(&blob_shared).exists());
    }

    #[tokio::test]
    async fn flat_blob_shared_lease_blocks_reclamation_until_released() {
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;
        let cache = GlobalCache::new(&local.cache_dir()).unwrap();
        let orphan_blob: Digest = format!("sha256:{}", "9".repeat(64)).parse().unwrap();
        let blob_path = cache.flat_blob_path(&orphan_blob);
        std::fs::write(&blob_path, b"in-flight-flat-blob").unwrap();

        let leases = cache.lease_paths(vec![blob_path.clone()]).unwrap();
        let report = Image::prune_local(&local).await.unwrap();
        assert_eq!(report.flat_blobs_removed, 0);
        assert_eq!(report.skipped_in_use, 1);
        assert!(blob_path.exists());

        drop(leases);
        let report = Image::prune_local(&local).await.unwrap();
        assert_eq!(report.flat_blobs_removed, 1);
        assert!(!blob_path.exists());
    }

    #[tokio::test]
    async fn isolated_cache_dir_prune_reclaims_superseded_org_builds_and_keeps_active_sandbox() {
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;
        let org_cache_dir = local.cache_dir().join("orgs").join("org-trade");
        let org_cache = GlobalCache::new(&org_cache_dir).unwrap();

        let shared_layer = CachedLayerMetadata {
            digest: format!("sha256:{}", "0".repeat(64)),
            media_type: None,
            size_bytes: Some(7),
            diff_id: format!("sha256:{}", "0".repeat(64)),
        };
        let mut old_meta = metadata('a', '1');
        old_meta.layers.insert(0, shared_layer.clone());
        let mut active_meta = metadata('b', '2');
        active_meta.layers.insert(0, shared_layer.clone());

        let old_digest: Digest = old_meta.manifest_digest.parse().unwrap();
        let active_digest: Digest = active_meta.manifest_digest.parse().unwrap();
        let old_blob: Digest = format!("sha256:{}", "e".repeat(64)).parse().unwrap();
        let active_blob: Digest = format!("sha256:{}", "f".repeat(64)).parse().unwrap();

        for meta in [&old_meta, &active_meta] {
            for path in org_cache.metadata_paths(meta).unwrap() {
                std::fs::write(path, b"payload").unwrap();
            }
        }
        write_flat_artifacts(&org_cache, &old_digest, &old_blob, b"old-flat-rootfs");
        write_flat_artifacts(
            &org_cache,
            &active_digest,
            &active_blob,
            b"active-flat-rootfs",
        );

        let old_digest_ref: Reference = format!("docker.io/acme/app@{}", old_meta.manifest_digest)
            .parse()
            .unwrap();
        let active_digest_ref: Reference =
            format!("docker.io/acme/app@{}", active_meta.manifest_digest)
                .parse()
                .unwrap();
        let tag_ref: Reference = "docker.io/acme/app:latest".parse().unwrap();
        org_cache
            .write_image_metadata_async(&old_digest_ref, &old_meta)
            .await
            .unwrap();
        org_cache
            .write_image_metadata_async(&active_digest_ref, &active_meta)
            .await
            .unwrap();
        org_cache
            .write_image_metadata_async(&tag_ref, &active_meta)
            .await
            .unwrap();

        // Pin active_meta via a sandbox row in msb.db pointing at org_cache_dir.
        let now = chrono::Utc::now().naive_utc();
        let sandbox_config = serde_json::json!({
            "name": "trade-sbx",
            "image": RootfsSource::oci("docker.io/acme/app:latest"),
            "image_cache_dir": org_cache_dir,
            "manifest_digest": active_meta.manifest_digest,
        });
        crate::db::entity::sandbox::Entity::insert(crate::db::entity::sandbox::ActiveModel {
            name: Set("trade-sbx".into()),
            config: Set(sandbox_config.to_string()),
            status: Set(crate::db::entity::sandbox::SandboxStatus::Running),
            ephemeral: Set(false),
            created_at: Set(Some(now)),
            updated_at: Set(Some(now)),
            ..Default::default()
        })
        .exec(local.db().await.unwrap().write())
        .await
        .unwrap();

        let report = Image::prune_local_with_options(
            &local,
            &ImagePruneOptions {
                cache_dir: Some(org_cache_dir.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(report.image_refs_removed, 1);
        assert_eq!(report.fsmeta_removed, 1);
        assert_eq!(report.vmdk_removed, 1);
        assert_eq!(report.flat_refs_removed, 1);
        assert_eq!(report.flat_blobs_removed, 1);
        assert_eq!(report.layers_removed, 1);
        assert!(report.bytes_reclaimed.unwrap_or(0) > 0);

        // Superseded build artifacts are gone.
        assert!(!org_cache.image_metadata_path(&old_digest_ref).exists());
        assert!(!org_cache.fsmeta_erofs_path(&old_digest).exists());
        assert!(!org_cache.vmdk_path(&old_digest).exists());
        assert!(!org_cache.flat_ref_path(&old_digest).exists());
        assert!(!org_cache.flat_blob_path(&old_blob).exists());
        assert!(
            !org_cache
                .layer_erofs_path(&format!("sha256:{}", "1".repeat(64)).parse().unwrap())
                .exists()
        );

        // Active sandbox's manifest, tag, shared layer, active layer, and flat rootfs survive.
        assert!(org_cache.image_metadata_path(&active_digest_ref).exists());
        assert!(org_cache.image_metadata_path(&tag_ref).exists());
        assert!(org_cache.fsmeta_erofs_path(&active_digest).exists());
        assert!(org_cache.vmdk_path(&active_digest).exists());
        assert!(org_cache.flat_ref_path(&active_digest).exists());
        assert!(org_cache.flat_blob_path(&active_blob).exists());
        assert!(
            org_cache
                .layer_erofs_path(&format!("sha256:{}", "0".repeat(64)).parse().unwrap())
                .exists()
        );
        assert!(
            org_cache
                .layer_erofs_path(&format!("sha256:{}", "2".repeat(64)).parse().unwrap())
                .exists()
        );
    }

    #[tokio::test]
    async fn isolated_cache_dir_prune_handles_missing_dir_keep_refs_dangling_and_fail_closed_layers()
     {
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;

        // Missing isolated cache directory returns InvalidConfig.
        let missing = local.cache_dir().join("orgs").join("does-not-exist");
        let err = Image::prune_local_with_options(
            &local,
            &ImagePruneOptions {
                cache_dir: Some(missing),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, MicrosandboxError::InvalidConfig(_)));

        // Setup isolated cache with two images: kept_meta (kept via keep_references) and
        // orphaned flat ref/blob + unpinned_meta.
        let org_cache_dir = local.cache_dir().join("orgs").join("org-edge");
        let org_cache = GlobalCache::new(&org_cache_dir).unwrap();
        let kept_meta = metadata('a', '1');
        let orphan_digest: Digest = format!("sha256:{}", "c".repeat(64)).parse().unwrap();
        let orphan_blob: Digest = format!("sha256:{}", "d".repeat(64)).parse().unwrap();

        for path in org_cache.metadata_paths(&kept_meta).unwrap() {
            std::fs::write(path, b"payload").unwrap();
        }
        let kept_ref: Reference = "docker.io/acme/kept:1.0".parse().unwrap();
        org_cache
            .write_image_metadata_async(&kept_ref, &kept_meta)
            .await
            .unwrap();
        write_flat_artifacts(&org_cache, &orphan_digest, &orphan_blob, b"orphan-flat");

        // Dangling-only keeps manifests/*.json and still removes orphaned flat ref + blob.
        let report = Image::prune_local_with_options(
            &local,
            &ImagePruneOptions {
                dangling_only: true,
                cache_dir: Some(org_cache_dir.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(report.image_refs_removed, 0);
        assert_eq!(report.flat_refs_removed, 1);
        assert_eq!(report.flat_blobs_removed, 1);
        assert!(org_cache.image_metadata_path(&kept_ref).exists());

        // keep_references preserves kept_ref on normal prune.
        let report = Image::prune_local_with_options(
            &local,
            &ImagePruneOptions {
                keep_references: vec!["docker.io/acme/kept:1.0".into()],
                cache_dir: Some(org_cache_dir.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(report.image_refs_removed, 0);
        assert!(org_cache.image_metadata_path(&kept_ref).exists());

        // Fail-closed: if a live sandbox pins a digest with no readable manifests/*.json,
        // prune must NOT delete any layers/*.erofs.
        let missing_meta_digest = format!("sha256:{}", "7".repeat(64));
        let now = chrono::Utc::now().naive_utc();
        let sandbox_config = serde_json::json!({
            "name": "missing-meta-sbx",
            "image": RootfsSource::oci("docker.io/acme/unknown:latest"),
            "image_cache_dir": org_cache_dir,
            "manifest_digest": missing_meta_digest,
        });
        crate::db::entity::sandbox::Entity::insert(crate::db::entity::sandbox::ActiveModel {
            name: Set("missing-meta-sbx".into()),
            config: Set(sandbox_config.to_string()),
            status: Set(crate::db::entity::sandbox::SandboxStatus::Running),
            ephemeral: Set(false),
            created_at: Set(Some(now)),
            updated_at: Set(Some(now)),
            ..Default::default()
        })
        .exec(local.db().await.unwrap().write())
        .await
        .unwrap();

        let layer_path =
            org_cache.layer_erofs_path(&format!("sha256:{}", "1".repeat(64)).parse().unwrap());
        let report = Image::prune_local_with_options(
            &local,
            &ImagePruneOptions {
                cache_dir: Some(org_cache_dir),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(report.layers_removed, 0);
        assert!(layer_path.exists());
    }

    #[tokio::test]
    async fn isolated_cache_filter_spares_backing_files_when_retained_tag_advances() {
        let home = tempfile::tempdir().unwrap();
        let org_cache_dir = home.path().join("orgs").join("org-race");
        let org_cache = GlobalCache::new(&org_cache_dir).unwrap();

        let meta_a = metadata('a', '1');
        let meta_b = metadata('b', '2');
        let digest_b: Digest = meta_b.manifest_digest.parse().unwrap();
        let blob_b: Digest = format!("sha256:{}", "f".repeat(64)).parse().unwrap();

        for meta in [&meta_a, &meta_b] {
            for path in org_cache.metadata_paths(meta).unwrap() {
                std::fs::write(path, b"payload").unwrap();
            }
        }
        write_flat_artifacts(&org_cache, &digest_b, &blob_b, b"new-flat-rootfs");

        // Initially the retained tag points to A while B's backing files are already on disk.
        let tag_ref: Reference = "docker.io/acme/app:latest".parse().unwrap();
        org_cache
            .write_image_metadata_async(&tag_ref, &meta_a)
            .await
            .unwrap();

        let scope = CleanupScope {
            dangling_only: true,
            ..Default::default()
        };
        let owners = IsolatedOwners::default();
        let mut prepared =
            prepare_isolated_batch(&org_cache_dir, &org_cache, &owners, &scope, HashSet::new())
                .unwrap();

        // Before filtering under held leases, B's backing files were candidates for deletion.
        let layer_b =
            org_cache.layer_erofs_path(&format!("sha256:{}", "2".repeat(64)).parse().unwrap());
        assert!(prepared.cleanup.files.contains(&layer_b));
        assert!(
            prepared
                .cleanup
                .files
                .contains(&org_cache.fsmeta_erofs_path(&digest_b))
        );
        assert!(
            prepared
                .cleanup
                .files
                .contains(&org_cache.vmdk_path(&digest_b))
        );
        assert!(
            prepared
                .cleanup
                .files
                .contains(&org_cache.flat_ref_path(&digest_b))
        );
        assert!(
            prepared
                .cleanup
                .files
                .contains(&org_cache.flat_blob_path(&blob_b))
        );

        // Simulate a concurrent pull that updated the retained tag from A -> B after
        // prepare_isolated_batch read manifests/*.json and before backing-file leases were taken.
        std::fs::write(
            org_cache.image_metadata_path(&tag_ref),
            serde_json::to_vec(&meta_b).unwrap(),
        )
        .unwrap();

        filter_isolated_approved_files(
            &org_cache,
            &owners,
            &prepared.metadata_map,
            &mut prepared.cleanup.files,
        )
        .unwrap();

        // Every backing file for B must now be spared.
        assert!(!prepared.cleanup.files.contains(&layer_b));
        assert!(
            !prepared
                .cleanup
                .files
                .contains(&org_cache.fsmeta_erofs_path(&digest_b))
        );
        assert!(
            !prepared
                .cleanup
                .files
                .contains(&org_cache.vmdk_path(&digest_b))
        );
        assert!(
            !prepared
                .cleanup
                .files
                .contains(&org_cache.flat_ref_path(&digest_b))
        );
        assert!(
            !prepared
                .cleanup
                .files
                .contains(&org_cache.flat_blob_path(&blob_b))
        );
    }

    #[tokio::test]
    async fn isolated_cache_prune_terminates_with_unreadable_metadata_and_many_backing_files() {
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;
        let org_cache_dir = local.cache_dir().join("orgs").join("org-corrupt");
        let org_cache = GlobalCache::new(&org_cache_dir).unwrap();

        // Corrupt retained manifest file.
        std::fs::write(org_cache.manifests_dir().join("corrupt.json"), b"{bad json").unwrap();

        // More than MAX_FILES_PER_BATCH (48) unretained backing files across fsmeta.
        for i in 0..60u32 {
            let digest: Digest = format!("sha256:{i:064x}").parse().unwrap();
            std::fs::write(org_cache.fsmeta_erofs_path(&digest), b"fsmeta").unwrap();
        }

        let report = Image::prune_local_with_options(
            &local,
            &ImagePruneOptions {
                cache_dir: Some(org_cache_dir),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(report.fsmeta_removed, 0);
        assert_eq!(
            list_dir_files_with_ext(org_cache.fsmeta_dir(), "erofs")
                .unwrap()
                .len(),
            60
        );
    }

    #[tokio::test]
    async fn isolated_cache_missing_snapshot_binding_fails_closed_until_verified_elsewhere() {
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;
        let org_cache_dir = local.cache_dir().join("orgs").join("org-snap");
        let org_cache = GlobalCache::new(&org_cache_dir).unwrap();

        let meta = metadata('a', '1');
        let digest: Digest = meta.manifest_digest.parse().unwrap();
        let blob: Digest = format!("sha256:{}", "e".repeat(64)).parse().unwrap();
        for path in org_cache.metadata_paths(&meta).unwrap() {
            std::fs::write(path, b"payload").unwrap();
        }
        write_flat_artifacts(&org_cache, &digest, &blob, b"snap-flat");
        let tag_ref: Reference = "docker.io/acme/snap:1.0".parse().unwrap();
        org_cache
            .write_image_metadata_async(&tag_ref, &meta)
            .await
            .unwrap();

        // Snapshot row marked with isolated INDEX_BINDING, but artifact_path has no binding file yet
        // (e.g., missing binding or mid-publication before staged snapshot lands).
        let snap_path = home.path().join("missing-binding-snapshot");
        let now = chrono::Utc::now().naive_utc();
        snapshot::Entity::insert(snapshot::ActiveModel {
            artifact_path: Set(snap_path.display().to_string()),
            digest: Set("snap-missing-binding".into()),
            scope: Set("disk".into()),
            state_kind: Set("file".into()),
            image_ref: Set("docker.io/acme/snap:1.0".into()),
            image_manifest_digest: Set(meta.manifest_digest.clone()),
            locality: Set("embedded".into()),
            availability: Set("ready".into()),
            migration_state: Set("current".into()),
            storage_binding_id: Set(Some(INDEX_BINDING.into())),
            created_at: Set(now),
            indexed_at: Set(now),
            child_count: Set(0),
            ..Default::default()
        })
        .exec(local.db().await.unwrap().write())
        .await
        .unwrap();

        let report = Image::prune_local_with_options(
            &local,
            &ImagePruneOptions {
                cache_dir: Some(org_cache_dir),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(report.image_refs_removed, 0);
        assert_eq!(report.fsmeta_removed, 0);
        assert_eq!(report.vmdk_removed, 0);
        assert_eq!(report.flat_refs_removed, 0);
        assert_eq!(report.flat_blobs_removed, 0);
        assert_eq!(report.layers_removed, 0);
        assert!(org_cache.image_metadata_path(&tag_ref).exists());
        assert!(org_cache.fsmeta_erofs_path(&digest).exists());
        assert!(org_cache.flat_blob_path(&blob).exists());
    }

    #[tokio::test]
    async fn isolated_journal_recovery_preserves_artifacts_on_unreadable_metadata() {
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;
        let org_cache_dir = local.cache_dir().join("orgs").join("org-journal-corrupt");
        let org_cache = GlobalCache::new(&org_cache_dir).unwrap();

        let digest: Digest = format!("sha256:{}", "a".repeat(64)).parse().unwrap();
        let blob: Digest = format!("sha256:{}", "b".repeat(64)).parse().unwrap();
        let fsmeta_path = org_cache.fsmeta_erofs_path(&digest);
        let vmdk_path = org_cache.vmdk_path(&digest);
        std::fs::write(&fsmeta_path, b"fsmeta").unwrap();
        std::fs::write(&vmdk_path, b"vmdk").unwrap();
        write_flat_artifacts(&org_cache, &digest, &blob, b"flat-blob");
        let malformed_manifest = org_cache.manifests_dir().join("malformed.json");
        std::fs::write(&malformed_manifest, b"{not json").unwrap();

        // Prepare an isolated deletion journal and abandon it (dropping the lock without finishing).
        let journal = Journal::prepare(
            &org_cache_dir,
            &[
                malformed_manifest.clone(),
                fsmeta_path.clone(),
                vmdk_path.clone(),
                org_cache.flat_ref_path(&digest),
                org_cache.flat_blob_path(&blob),
            ],
        )
        .unwrap()
        .unwrap();
        drop(journal);

        // Also keep a corrupt surviving manifest file in manifests/.
        std::fs::write(
            org_cache.manifests_dir().join("surviving-corrupt.json"),
            b"{",
        )
        .unwrap();

        Journal::recover_at(&local, &org_cache_dir).await.unwrap();

        // Every artifact must survive recovery when surviving or journaled manifest metadata is corrupt.
        assert!(malformed_manifest.exists());
        assert!(fsmeta_path.exists());
        assert!(vmdk_path.exists());
        assert!(org_cache.flat_ref_path(&digest).exists());
        assert!(org_cache.flat_blob_path(&blob).exists());
    }

    #[tokio::test]
    async fn isolated_prune_respects_fsmeta_shared_lease_gate_during_snapshot_indexing() {
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;
        let org_cache_dir = local.cache_dir().join("orgs").join("org-reindex");
        let org_cache = GlobalCache::new(&org_cache_dir).unwrap();

        let meta = metadata('a', '1');
        let digest: Digest = meta.manifest_digest.parse().unwrap();
        let blob: Digest = format!("sha256:{}", "e".repeat(64)).parse().unwrap();
        for path in org_cache.metadata_paths(&meta).unwrap() {
            std::fs::write(path, b"payload").unwrap();
        }
        write_flat_artifacts(&org_cache, &digest, &blob, b"reindex-flat");
        let tag_ref: Reference = "docker.io/acme/reindex:1.0".parse().unwrap();
        org_cache
            .write_image_metadata_async(&tag_ref, &meta)
            .await
            .unwrap();

        // Hold only the shared fsmeta lease (simulating snapshot/store.rs paused right before index_write).
        let _reindex_lease = org_cache
            .lease_paths_async(vec![org_cache.fsmeta_erofs_path(&digest)])
            .await
            .unwrap();

        let report = Image::prune_local_with_options(
            &local,
            &ImagePruneOptions {
                cache_dir: Some(org_cache_dir),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        assert!(report.skipped_in_use > 0);
        assert_eq!(report.image_refs_removed, 0);
        assert_eq!(report.fsmeta_removed, 0);
        assert_eq!(report.vmdk_removed, 0);
        assert_eq!(report.flat_refs_removed, 0);
        assert_eq!(report.flat_blobs_removed, 0);
        assert_eq!(report.layers_removed, 0);
        assert!(org_cache.image_metadata_path(&tag_ref).exists());
        assert!(org_cache.fsmeta_erofs_path(&digest).exists());
        assert!(org_cache.vmdk_path(&digest).exists());
        assert!(org_cache.flat_ref_path(&digest).exists());
        assert!(org_cache.flat_blob_path(&blob).exists());
        assert!(
            org_cache
                .layer_erofs_path(&format!("sha256:{}", "1".repeat(64)).parse().unwrap())
                .exists()
        );
    }

    #[tokio::test]
    async fn isolated_prune_rejects_redirected_cache_subdirectories() {
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;
        let org_cache_dir = local.cache_dir().join("orgs").join("org-symlink");
        let outside_dir = home.path().join("outside-target");
        std::fs::create_dir_all(&org_cache_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();
        let outside_file = outside_dir.join(format!("sha256_{}.erofs", "a".repeat(64)));
        std::fs::write(&outside_file, b"precious").unwrap();

        let layers_alias = org_cache_dir.join("layers");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside_dir, &layers_alias).unwrap();
        #[cfg(windows)]
        {
            let status = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    layers_alias.to_str().unwrap(),
                    outside_dir.to_str().unwrap(),
                ])
                .status()
                .unwrap();
            assert!(status.success(), "mklink /J failed");
        }

        let err = Image::prune_local_with_options(
            &local,
            &ImagePruneOptions {
                cache_dir: Some(org_cache_dir),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, MicrosandboxError::InvalidConfig(_)));
        assert!(outside_file.exists());

        #[cfg(windows)]
        let _ = std::fs::remove_dir(&layers_alias);
    }

    #[tokio::test]
    async fn isolated_owners_fail_closed_on_malformed_or_missing_sandbox_pins() {
        let home = tempfile::tempdir().unwrap();
        let local1 = local(home.path()).await;
        let org_cache_dir = local1.cache_dir().join("orgs").join("org-bad-pins");
        let org_cache = GlobalCache::new(&org_cache_dir).unwrap();
        let now = chrono::Utc::now().naive_utc();

        // Case 1: malformed non-empty manifest_digest in desired config.
        let malformed_config = serde_json::json!({
            "name": "bad-digest-sbx",
            "image_cache_dir": org_cache_dir,
            "manifest_digest": "not-a-valid-digest",
        });
        crate::db::entity::sandbox::Entity::insert(crate::db::entity::sandbox::ActiveModel {
            name: Set("bad-digest-sbx".into()),
            config: Set(malformed_config.to_string()),
            status: Set(crate::db::entity::sandbox::SandboxStatus::Running),
            ephemeral: Set(false),
            created_at: Set(Some(now)),
            updated_at: Set(Some(now)),
            ..Default::default()
        })
        .exec(local1.db().await.unwrap().write())
        .await
        .unwrap();

        let owners = IsolatedOwners::load(
            &local1,
            local1.db().await.unwrap().read(),
            &org_cache,
            &org_cache_dir,
        )
        .await
        .unwrap();
        assert!(owners.incomplete_sandbox_pins);

        // Case 2: active_config targets org_cache_dir with neither manifest_digest nor image.
        let home2 = tempfile::tempdir().unwrap();
        let local2 = local(home2.path()).await;
        let org_cache_dir2 = local2.cache_dir().join("orgs").join("org-empty-pins");
        let org_cache2 = GlobalCache::new(&org_cache_dir2).unwrap();
        let valid_desired = serde_json::json!({
            "name": "empty-active-sbx",
            "image_cache_dir": org_cache_dir2,
            "manifest_digest": format!("sha256:{}", "a".repeat(64)),
        });
        let empty_active = serde_json::json!({
            "name": "empty-active-sbx",
            "image_cache_dir": org_cache_dir2,
        });
        crate::db::entity::sandbox::Entity::insert(crate::db::entity::sandbox::ActiveModel {
            name: Set("empty-active-sbx".into()),
            config: Set(valid_desired.to_string()),
            active_config: Set(Some(empty_active.to_string())),
            status: Set(crate::db::entity::sandbox::SandboxStatus::Running),
            ephemeral: Set(false),
            created_at: Set(Some(now)),
            updated_at: Set(Some(now)),
            ..Default::default()
        })
        .exec(local2.db().await.unwrap().write())
        .await
        .unwrap();

        let owners2 = IsolatedOwners::load(
            &local2,
            local2.db().await.unwrap().read(),
            &org_cache2,
            &org_cache_dir2,
        )
        .await
        .unwrap();
        assert!(owners2.incomplete_sandbox_pins);
    }

    #[tokio::test]
    async fn single_image_removal_with_many_layers_still_reclaims_flat_blob() {
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;

        let mut meta = metadata('a', '0');
        meta.layers = (0..45u32)
            .map(|i| CachedLayerMetadata {
                digest: format!("sha256:{:064x}", i + 1000),
                media_type: None,
                size_bytes: Some(16),
                diff_id: format!("sha256:{i:064x}"),
            })
            .collect();
        let reference = "docker.io/acme/many-layers:1.0";
        let cache = install(&local, reference, &meta).await;
        let digest: Digest = meta.manifest_digest.parse().unwrap();
        let blob: Digest = format!("sha256:{}", "f".repeat(64)).parse().unwrap();
        write_flat_artifacts(&cache, &digest, &blob, b"many-layer-flat-blob");

        Image::remove_local(&local, reference, false).await.unwrap();

        assert!(!cache.flat_ref_path(&digest).exists());
        assert!(!cache.flat_blob_path(&blob).exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlinked_flat_ref_is_rejected_and_preserves_its_blob() {
        let home = tempfile::tempdir().unwrap();
        let local = local(home.path()).await;
        let org_cache_dir = local.cache_dir().join("orgs").join("org-symlink-ref");
        let org_cache = GlobalCache::new(&org_cache_dir).unwrap();

        let digest: Digest = format!("sha256:{}", "c".repeat(64)).parse().unwrap();
        let blob: Digest = format!("sha256:{}", "d".repeat(64)).parse().unwrap();
        write_flat_artifacts(&org_cache, &digest, &blob, b"keep-me");

        // Replace the flat ref with a symlink to an external JSON file.
        let ref_path = org_cache.flat_ref_path(&digest);
        let outside_ref = home.path().join("outside-flat-ref.json");
        std::fs::rename(&ref_path, &outside_ref).unwrap();
        std::os::unix::fs::symlink(&outside_ref, &ref_path).unwrap();

        let err = Image::prune_local_with_options(
            &local,
            &ImagePruneOptions {
                cache_dir: Some(org_cache_dir),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, MicrosandboxError::InvalidConfig(_)));
        assert!(org_cache.flat_blob_path(&blob).exists());
    }
}
