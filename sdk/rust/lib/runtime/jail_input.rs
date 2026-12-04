//! Host-authoritative inputs for the private-root compiler.

use std::path::PathBuf;

use microsandbox_image::{Digest, GlobalCache};
use microsandbox_runtime::prepared_launch::PreparedLaunch;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder};

use crate::LocalContext as LocalBackend;
use crate::db::entity::{layer, manifest, manifest_layer};
use crate::sandbox::SandboxConfig;
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Recover the immutable image closure from its catalog digest, not a mutable tag or a
/// runtime-writable VMDK descriptor. The operation lease covers launch preparation; the
/// sandbox's existing catalog manifest pin retains these cache entries after publication.
pub(super) async fn image_extents(
    local: &LocalBackend,
    config: &SandboxConfig,
    launch: &PreparedLaunch,
) -> MicrosandboxResult<(GlobalCache, Vec<PathBuf>)> {
    let cache = GlobalCache::new(&local.cache_dir())?.operation();
    if launch.execution.rootfs.disk_format.as_deref() != Some("vmdk") {
        return Ok((cache, Vec::new()));
    }
    let digest = config.manifest_digest.as_ref().ok_or_else(|| {
        MicrosandboxError::Runtime("jailed VMDK root has no pinned manifest".into())
    })?;
    let parsed: Digest = digest.parse()?;
    let db = local.db().await?;
    let manifest = manifest::Entity::find()
        .filter(manifest::Column::Digest.eq(digest))
        .one(db.read())
        .await?
        .ok_or_else(|| {
            MicrosandboxError::Runtime("jailed image manifest is absent from the catalog".into())
        })?;
    let layers = manifest_layer::Entity::find()
        .filter(manifest_layer::Column::ManifestId.eq(manifest.id))
        .order_by_asc(manifest_layer::Column::Position)
        .find_also_related(layer::Entity)
        .all(db.read())
        .await?;
    if manifest.layer_count != Some(layers.len() as i32) {
        return Err(MicrosandboxError::Runtime(
            "jailed image layer closure is incomplete".into(),
        ));
    }
    let mut paths = vec![cache.fsmeta_erofs_path(&parsed), cache.vmdk_path(&parsed)];
    for (position, (relation, layer)) in layers.into_iter().enumerate() {
        if relation.position != position as i32 {
            return Err(MicrosandboxError::Runtime(
                "jailed image layer order is incomplete".into(),
            ));
        }
        let layer = layer.ok_or_else(|| {
            MicrosandboxError::Runtime("jailed image has a missing layer record".into())
        })?;
        paths.push(cache.layer_erofs_path(&layer.diff_id.parse()?));
    }
    // Do not project a different descriptor merely because it names the expected extents.
    if launch.execution.rootfs.disk.as_ref() != Some(&cache.vmdk_path(&parsed)) {
        return Err(MicrosandboxError::Runtime(
            "jailed root descriptor differs from its pinned image".into(),
        ));
    }
    cache.lease_paths_async(paths.clone()).await?;
    Ok((cache, paths))
}
