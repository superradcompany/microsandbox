//! Explicit, offline provenance operations for cached OCI images.

use oci_client::Reference;

use crate::{
    CacheAuthProvenance, CachedImageMetadata, Digest, GlobalCache, ImageError, ImageResult,
    Platform, RootfsMaterialization, cache::lock::CacheLockGuard,
};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Mark a cached image as `local_archive` when it was imported from a local
/// archive. This records offline provenance for an image that is already cached,
/// so a subsequent pull attempts to reuse it without contacting a registry.
///
/// The operation is refused when the cache entry is missing, its recorded
/// provenance was authenticated (which cannot be re-attributed locally), or its
/// backing artifacts are incomplete for `materialization`. This completeness
/// check applies even when the entry is already `local_archive`, so an entry
/// loaded for one materialization cannot report success for another it cannot
/// actually serve. Re-marking a complete entry that is already `local_archive`
/// is a no-op.
pub async fn mark_local_archive(
    cache: &GlobalCache,
    reference: &Reference,
    materialization: RootfsMaterialization,
) -> ImageResult<()> {
    // Serialize with `Registry::pull_scoped_inner`, which holds this same
    // per-reference lock across its revalidation-and-publish. Without it, a
    // concurrent credentialed pull could publish `Authenticated` between our
    // read and write, and we would then overwrite it with `LocalArchive`,
    // bypassing the refusal below. Mirror pull's lock order: shared reference
    // lease first, then the exclusive image lock.
    let _reference_lease = cache
        .lease_paths_async(vec![cache.image_metadata_path(reference)])
        .await?;
    let image_lock_path = cache.image_lock_path(reference);
    let image_lock_guard = CacheLockGuard::acquire_async(&image_lock_path).await?;
    // Lock files are intentionally never deleted — stable inodes prevent TOCTOU
    // races where two processes flock different inodes at the same path.
    let _image_lock_guard = image_lock_guard;

    let Some(entry) = cache.read_image_entry_async(reference).await? else {
        return Err(ImageError::NotCached {
            reference: reference.to_string(),
        });
    };

    match entry.pull_auth {
        CacheAuthProvenance::Authenticated => {
            return Err(ImageError::ProvenanceNotMarkable {
                reference: reference.to_string(),
                provenance: entry.pull_auth,
            });
        }
        CacheAuthProvenance::LocalArchive
        | CacheAuthProvenance::Unknown
        | CacheAuthProvenance::Anonymous => {}
    }

    let platform = Platform::host_linux();
    if !cached_entry_is_complete(cache, &entry.metadata, materialization, &platform)? {
        return Err(ImageError::LocalArchiveIncomplete {
            reference: reference.to_string(),
        });
    }

    // Already local and now confirmed complete for this materialization.
    if entry.pull_auth == CacheAuthProvenance::LocalArchive {
        return Ok(());
    }

    cache
        .write_image_metadata_with_provenance_async(
            reference,
            &entry.metadata,
            CacheAuthProvenance::LocalArchive,
        )
        .await
}

/// Whether every backing artifact required by `materialization` is present for
/// the cached entry. Missing artifacts report `Ok(false)`; only parse and I/O
/// failures propagate.
pub(crate) fn cached_entry_is_complete(
    cache: &GlobalCache,
    metadata: &CachedImageMetadata,
    materialization: RootfsMaterialization,
    platform: &Platform,
) -> ImageResult<bool> {
    let diff_ids = metadata
        .layers
        .iter()
        .map(|layer| layer.diff_id.parse::<Digest>())
        .collect::<ImageResult<Vec<Digest>>>()?;

    let layers_ok = cache.all_layers_materialized(&diff_ids);

    let manifest_digest = metadata.manifest_digest.parse::<Digest>()?;

    let layered_ok = !materialization.includes_layered()
        || (cache.is_fsmeta_materialized(&manifest_digest)
            && cache.is_vmdk_materialized(&manifest_digest));

    let flat_ok = !materialization.includes_flat()
        || crate::flat::read_current_flat_ref(cache, &manifest_digest, &diff_ids, platform)?
            .is_some();

    Ok(layers_ok && layered_ok && flat_ok)
}
