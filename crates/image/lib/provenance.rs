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
/// backing artifacts are incomplete for `materialization`. If the cache entry
/// changes during validation, the mark is refused. The completeness
/// check applies even when the entry is already `local_archive`, so an entry
/// loaded for one materialization cannot report success for another it cannot
/// actually serve. Re-marking a complete entry that is already `local_archive`
/// is a no-op.
pub async fn mark_local_archive(
    cache: &GlobalCache,
    reference: &Reference,
    materialization: RootfsMaterialization,
) -> ImageResult<()> {
    // Retain the reference and its artifacts through validation and publication.
    // Use the same lock order as a registry pull: reference lease, then image lock.
    let cache = cache.operation_or_new();
    cache
        .lease_paths_async(vec![cache.image_metadata_path(reference)])
        .await?;
    let _image_lock = CacheLockGuard::acquire_async(&cache.image_lock_path(reference)).await?;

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
    if !cached_entry_is_complete(&cache, &entry.metadata, materialization, &platform).await? {
        return Err(ImageError::LocalArchiveIncomplete {
            reference: reference.to_string(),
        });
    }

    cache.mark_image_entry_local_async(reference, entry).await
}

/// Whether every backing artifact required by `materialization` is present for
/// the cached entry. Missing artifacts report `Ok(false)`; only parse and I/O
/// failures propagate.
pub(crate) async fn cached_entry_is_complete(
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

    let manifest_digest = metadata.manifest_digest.parse::<Digest>()?;

    let cache = cache.clone();
    let platform = platform.clone();
    tokio::task::spawn_blocking(move || {
        let layers_ok = if materialization.includes_layered() {
            cache.is_vmdk_complete_for_layers(&manifest_digest, &diff_ids)
        } else {
            cache.all_layers_materialized(&diff_ids)
        };
        if !layers_ok {
            return Ok(false);
        }

        Ok(!materialization.includes_flat()
            || crate::flat::read_current_flat_ref(&cache, &manifest_digest, &diff_ids, &platform)?
                .is_some())
    })
    .await
    .map_err(std::io::Error::other)?
}
