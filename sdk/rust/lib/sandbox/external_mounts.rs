//! Resolve external checkpoint bindings against explicit or source-local authorization.

use std::collections::BTreeSet;
use std::io;

use microsandbox_image::checkpoint::{
    CheckpointClosure, CheckpointManifest, ObjectId, ResourceDescriptor,
};
use microsandbox_image::snapshot::CheckpointSnapshotState;
use microsandbox_protocol::bootstrap::BootstrapDirMount;
use microsandbox_runtime::{
    checkpoint::ExternalMountAuthorization, launch::ExternalMountRestoreBinding,
    retention::CapturedConfiguration,
};
use microsandbox_types::{
    ExternalMountRestorePolicy, VolumeKind, VolumeMount, canonical_guest_mount_path,
    canonicalize_volume_mounts,
};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

use super::SandboxConfig;
use crate::{
    MicrosandboxError, MicrosandboxResult,
    context::LocalContext,
    db::entity::{sandbox, volume},
    error::RestoreKind,
    snapshot::Manifest,
};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Refuse a disk restore that would silently drop mounts its snapshot recorded.
///
/// A disk snapshot carries only guest paths, never host paths, so each one needs a destination
/// mapping unless the restore opted out with `allow_missing_resources`.
pub(crate) fn require_recorded_mounts(
    config: &SandboxConfig,
    manifest: &Manifest,
) -> MicrosandboxResult<()> {
    let guest_paths = manifest.external_mounts().map_err(integrity)?;

    require_guest_mounts(config, guest_paths)
}

/// Guest paths of the external bind mounts a checkpoint captured (owned directories are restored
/// from the snapshot and need no mapping).
pub(crate) fn external_bind_guest_paths(
    resources: &[ResourceDescriptor],
) -> MicrosandboxResult<Vec<String>> {
    let mut guest_paths = Vec::new();
    for resource in resources {
        let is_external_bind = resource
            .binding
            .get("role")
            .is_some_and(|role| role == "external_bind");
        if !is_external_bind {
            continue;
        }

        let guest_mount = resource
            .binding
            .get("guest_mount")
            .ok_or_else(|| integrity("external resource is missing its guest mount"))?;
        let mount: BootstrapDirMount = serde_json::from_str(guest_mount).map_err(integrity)?;

        guest_paths.push(mount.guest_path);
    }

    Ok(guest_paths)
}

/// Preserve only source guest paths before the fork builder substitutes child bindings.
pub(crate) fn wasm_source_mounts(config: &SandboxConfig) -> Vec<String> {
    if config.effective_vm_backend() != microsandbox_protocol::AGENT_BACKEND_WASM {
        return Vec::new();
    }
    config
        .spec
        .mounts
        .iter()
        .filter_map(|mount| match mount {
            VolumeMount::Bind { guest, .. }
            | VolumeMount::Named { guest, .. }
            | VolumeMount::DiskImage { guest, .. } => Some(guest.clone()),
            VolumeMount::Owned { .. } | VolumeMount::Tmpfs { .. } => None,
        })
        .collect()
}

/// Missing backing can be waived. Missing reconstruction metadata cannot.
pub(crate) fn require_captured_mounts(
    expected: &[String],
    resources: &[ResourceDescriptor],
) -> MicrosandboxResult<()> {
    if expected.is_empty() {
        return Ok(());
    }
    let mut recorded = external_bind_guest_paths(resources)?
        .into_iter()
        .collect::<BTreeSet<_>>();
    for resource in resources {
        if resource
            .binding
            .get("managed_disk")
            .is_some_and(|value| value == "true")
            && let Some(path) = resource.binding.get("guest_path")
        {
            recorded.insert(path.clone());
        }
    }
    for path in expected {
        let guest = canonical_guest_mount_path(path)?;
        if !recorded.contains(&guest) {
            return Err(integrity(format!(
                "cannot reconstruct external mount {guest}: the source runtime omitted its checkpoint binding. Restart the source with an updated wasm runtime and capture again"
            )));
        }
    }
    Ok(())
}

fn records_mount_sync_status(resources: &[ResourceDescriptor]) -> bool {
    resources.iter().any(|resource| {
        resource.id == "guest:agentd" && resource.binding.contains_key("external_mounts_synced")
    })
}

/// Early wasm full snapshots only recorded the source mount list in a private
/// receipt. Match the exact capture, never the current config of a reused name.
pub(crate) fn check_legacy_wasm_mounts(
    local: &LocalContext,
    manifest: &Manifest,
    state: &CheckpointSnapshotState,
    checkpoint: &CheckpointManifest,
) -> MicrosandboxResult<()> {
    if !checkpoint.devices.is_empty() || records_mount_sync_status(&checkpoint.resources) {
        return Ok(());
    }
    let Some(source) = manifest.capture.source_lineage.as_deref() else {
        return Ok(());
    };
    microsandbox_types::validate_sandbox_name(source).map_err(integrity)?;
    let paths = match CapturedConfiguration::local_external_mount_paths(
        &local.sandboxes_dir().join(source),
        &state.checkpoint_id,
        &format!("full:{}", state.checkpoint_root),
    ) {
        Ok(paths) => paths,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(integrity(error)),
    };
    require_captured_mounts(&paths, &checkpoint.resources)
}

/// Require a destination mapping for each guest path unless the restore opted out.
pub(crate) fn require_guest_mounts(
    config: &SandboxConfig,
    guest_paths: Vec<String>,
) -> MicrosandboxResult<()> {
    if !config.restore_resources.require_complete {
        return Ok(());
    }

    // The backend canonicalizes mounts later; compare the same form (`/data/` is `/data`).
    let mut mounts = config.spec.mounts.clone();
    canonicalize_volume_mounts(&mut mounts)?;

    // Only host-backed kinds satisfy a recorded path; tmpfs or owned mounts would
    // restart with empty state in place of the captured host binding.
    let mut destination_paths = BTreeSet::new();
    for mount in &mounts {
        if matches!(
            mount,
            VolumeMount::Bind { .. } | VolumeMount::Named { .. } | VolumeMount::DiskImage { .. }
        ) {
            destination_paths.insert(mount.guest());
        }
    }

    let mut missing = BTreeSet::new();
    for guest in guest_paths {
        if !destination_paths.contains(guest.as_str()) {
            missing.insert(format!("mount {guest}"));
        }
    }

    if missing.is_empty() {
        Ok(())
    } else {
        Err(missing_disk_mounts(missing))
    }
}

/// Reconnect only user-selected bindings or an exact locally recorded source binding.
pub(crate) async fn resolve_external_mounts(
    local: &LocalContext,
    config: &mut SandboxConfig,
) -> MicrosandboxResult<()> {
    let Some(restore) = config.checkpoint_restore.as_ref() else {
        return Ok(());
    };
    let resources = if restore.local_branch {
        microsandbox_runtime::checkpoint::LocalBranchState::open(&restore.closure)?.resources
    } else {
        let root = ObjectId::new(&restore.checkpoint_root).map_err(integrity)?;
        CheckpointClosure::inspect_manifest(&restore.closure, Some(&root))
            .map_err(integrity)?
            .resources
    };
    // An explicit destination cannot supply identity or writeback evidence
    // that a legacy source omitted, even when its private receipt is gone.
    if !records_mount_sync_status(&resources) {
        require_captured_mounts(&wasm_source_mounts(config), &resources)?;
    }
    let mut bindings = Vec::new();
    let mut missing = BTreeSet::new();
    let mut unavailable_disks = std::collections::BTreeMap::new();
    let mut disk_ids = BTreeSet::new();
    let mut paths = BTreeSet::new();
    for resource in resources.iter().filter(|resource| {
        resource
            .binding
            .get("managed_disk")
            .is_some_and(|value| value == "true")
    }) {
        let guest = resource
            .binding
            .get("guest_path")
            .ok_or_else(|| integrity("disk resource lacks guest path"))?;
        let id = resource
            .binding
            .get("device_id")
            .ok_or_else(|| integrity("disk resource lacks device identity"))?;
        let expected_id = if resource
            .binding
            .get("lifecycle_owned")
            .is_some_and(|value| value == "true")
        {
            microsandbox_types::owned_volume_mount_id(guest)
        } else {
            crate::runtime::spawn::guest_mount_tag(guest)
        };
        if guest == "/"
            || !guest.starts_with('/')
            || expected_id != *id
            || !disk_ids.insert(id.clone())
            || !paths.insert(guest.clone())
        {
            return Err(integrity("invalid additional disk binding"));
        }
        let selected = config
            .spec
            .mounts
            .iter()
            .find(|mount| mount.guest() == guest)
            .cloned();
        let available = if let Some(selected) = &selected {
            match selected {
                VolumeMount::DiskImage { host, .. } => backing_exists(host).await?,
                VolumeMount::Owned {
                    storage: microsandbox_types::OwnedVolumeStorage::Disk { .. },
                    ..
                } => true,
                VolumeMount::Named { name, .. } => {
                    let db = local.db().await?;
                    let model = volume::Entity::find()
                        .filter(volume::Column::Name.eq(name.as_str()))
                        .one(db.read())
                        .await?;
                    if let Some(model) = model {
                        if model.kind != "disk" {
                            return Err(integrity("captured block device requires a disk mapping"));
                        }
                        backing_exists(&local.volume_path(name).join("disk.raw")).await?
                    } else {
                        false
                    }
                }
                _ => return Err(integrity("captured block device requires a disk mapping")),
            }
        } else {
            false
        };
        if !available {
            if selected.is_some()
                && !config.restore_resources.require_complete
                && !config.restore_resources.allow_missing
            {
                return Err(integrity("explicit disk volume does not exist"));
            }
            config.spec.mounts.retain(|mount| mount.guest() != guest);
            missing.insert(format!("disk {guest}"));
            if unavailable_disks
                .insert(id.clone(), guest.clone())
                .is_some()
            {
                return Err(integrity("duplicate additional disk binding"));
            }
        }
    }
    let mut captured_unavailable = 0;
    let mut tags = BTreeSet::new();
    for resource in resources.iter().filter(|resource| {
        resource
            .binding
            .get("role")
            .is_some_and(|role| role == "external_bind" || role == "owned_directory")
    }) {
        let mount: BootstrapDirMount = serde_json::from_str(
            resource
                .binding
                .get("guest_mount")
                .ok_or_else(|| integrity("external resource is missing its guest mount"))?,
        )
        .map_err(integrity)?;
        if !mount.guest_path.starts_with('/')
            || !tags.insert(mount.tag.clone())
            || !paths.insert(mount.guest_path.clone())
        {
            return Err(integrity("duplicate or invalid external mount topology"));
        }
        let device_id = resource
            .binding
            .get("device_id")
            .ok_or_else(|| integrity("external resource has no device identity"))?
            .clone();
        let explicit = config
            .spec
            .mounts
            .iter()
            .find(|candidate| candidate.guest() == mount.guest_path)
            .cloned();
        let explicitly_mapped = explicit.is_some();
        let owned = resource
            .binding
            .get("role")
            .is_some_and(|role| role == "owned_directory");
        if resource
            .binding
            .get("unavailable")
            .is_some_and(|value| value == "true")
        {
            if config.effective_vm_backend() != microsandbox_protocol::AGENT_BACKEND_WASM
                || owned
                || explicitly_mapped
                || !config.restore_resources.allow_missing
                || config.external_mount_policy != ExternalMountRestorePolicy::Relaxed
            {
                return Err(MicrosandboxError::InvalidConfig(format!(
                    "mount {} was unavailable at capture and can only remain unavailable with relaxed validation and explicit permission for missing resources",
                    mount.guest_path
                )));
            }
            captured_unavailable += 1;
            missing.insert(format!("filesystem {}", mount.guest_path));
            bindings.push(ExternalMountRestoreBinding {
                require_backing: false,
                device_id,
                mount,
                filename: resource.binding.get("filename").cloned(),
                remapped: false,
                unavailable: true,
            });
            continue;
        }
        if owned
            && !matches!(
                explicit,
                Some(VolumeMount::Owned {
                    storage: microsandbox_types::OwnedVolumeStorage::Directory { .. },
                    ..
                })
            )
        {
            return Err(integrity(
                "required owned directory has no privately materialized backing",
            ));
        }
        let (selected, remapped) = match explicit {
            Some(selected) => (Some(selected), !owned && !restore.local_branch),
            None if config.restore_resources.inherit => (
                authorized_source_mount(local, resource, &mount.guest_path).await?,
                false,
            ),
            None => (None, false),
        };
        let mut selected = admit_existing_named_mount(local, selected).await?;
        // Missing backing is not a stale-object mismatch. Resolve it before launch so
        // opting out grants an unavailable device, never a newly created empty export.
        if (config.restore_resources.require_complete || config.restore_resources.allow_missing)
            && let Some(mount) = &selected
        {
            let path = match mount {
                VolumeMount::Bind { host, .. } => Some(host.clone()),
                VolumeMount::Named { name, .. } => Some(local.volume_path(name)),
                _ => None,
            };
            if let Some(path) = path {
                match tokio::fs::metadata(&path).await {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => selected = None,
                    Err(error) => {
                        return Err(MicrosandboxError::InvalidConfig(format!(
                            "cannot access restore filesystem {}: {error}",
                            mount.guest()
                        )));
                    }
                    Ok(_) => {}
                }
            }
        }
        let unavailable = selected.is_none();
        if unavailable {
            missing.insert(format!("filesystem {}", mount.guest_path));
        }
        if let Some(selected) = selected {
            let options = match &selected {
                VolumeMount::Bind { options, .. }
                | VolumeMount::Named { options, .. }
                | VolumeMount::Owned { options, .. } => options,
                _ => {
                    return Err(MicrosandboxError::InvalidConfig(format!(
                        "external mount {} requires a directory volume mapping",
                        mount.guest_path
                    )));
                }
            };
            if (
                options.readonly,
                options.noexec,
                options.nosuid,
                options.nodev,
            ) != (
                mount.flags.readonly,
                mount.flags.noexec,
                mount.flags.nosuid,
                mount.flags.nodev,
            ) {
                return Err(MicrosandboxError::InvalidConfig(format!(
                    "external mount {} must retain captured mount flags",
                    mount.guest_path
                )));
            }
            if let Some(existing) = config
                .spec
                .mounts
                .iter_mut()
                .find(|existing| existing.guest() == mount.guest_path)
            {
                *existing = selected;
            } else {
                config.spec.mounts.push(selected);
            }
        } else if explicitly_mapped
            && !config.restore_resources.require_complete
            && !config.restore_resources.allow_missing
            && config.external_mount_policy == ExternalMountRestorePolicy::Strict
        {
            return Err(MicrosandboxError::InvalidConfig(format!(
                "explicit external mount {} is unavailable; provide an existing compatible volume or select relaxed validation",
                mount.guest_path
            )));
        } else {
            config
                .spec
                .mounts
                .retain(|existing| existing.guest() != mount.guest_path);
        }
        bindings.push(ExternalMountRestoreBinding {
            require_backing: !owned
                && config.restore_resources.require_complete
                && config.external_mount_policy == ExternalMountRestorePolicy::Relaxed,
            device_id,
            mount,
            filename: resource.binding.get("filename").cloned(),
            remapped,
            unavailable,
        });
    }
    if config.restore_resources.require_complete && !missing.is_empty() {
        return Err(missing_resources(missing));
    }
    // The source's complete writeback evidence belongs to this captured boundary, not a
    // caller option. Relaxed mode does not waive it or repair old dirty memory images.
    // Only exports already unavailable at capture may lack a writeback boundary.
    // A missing destination never waives proof for a previously present export.
    let sync_field = if captured_unavailable == 0 {
        "external_mounts_synced"
    } else {
        "available_mounts_synced"
    };
    if bindings.len() > captured_unavailable
        && !resources.iter().any(|resource| {
            resource.id == "guest:agentd"
                && resource
                    .binding
                    .get(sync_field)
                    .is_some_and(|value| value == "true")
        })
    {
        return Err(integrity(
            "external mount checkpoint lacks a clean guest writeback boundary",
        ));
    }
    bindings.sort_by_key(|binding| {
        binding
            .device_id
            .strip_prefix("virtio_fs")
            .and_then(|index| index.parse::<usize>().ok())
            .unwrap_or(usize::MAX)
    });
    let restore = config
        .checkpoint_restore
        .as_mut()
        .expect("restore was resolved above");
    restore.external_mount_policy = config.external_mount_policy;
    restore.external_mounts = bindings;
    restore.unavailable_disks = unavailable_disks;
    Ok(())
}

async fn admit_existing_named_mount(
    local: &LocalContext,
    selected: Option<VolumeMount>,
) -> MicrosandboxResult<Option<VolumeMount>> {
    let Some(mut selected) = selected else {
        return Ok(None);
    };
    if let VolumeMount::Named { name, create, .. } = &mut selected {
        let db = local.db().await?;
        let Some(model) = volume::Entity::find()
            .filter(volume::Column::Name.eq(name.as_str()))
            .one(db.read())
            .await?
        else {
            // Restoring a logical dependency must never recreate a missing named
            // resource, even when the source originally declared create-if-absent.
            return Ok(None);
        };
        if VolumeKind::from_db_value(&model.kind) != VolumeKind::Directory {
            return Err(MicrosandboxError::InvalidConfig(format!(
                "external filesystem mapping {name:?} must be an existing directory volume"
            )));
        }
        // The later volume-lock admission still validates this record. Removing
        // creation intent makes a deletion race fail closed instead of making data.
        *create = None;
    }
    Ok(Some(selected))
}

async fn authorized_source_mount(
    local: &LocalContext,
    resource: &ResourceDescriptor,
    guest: &str,
) -> MicrosandboxResult<Option<VolumeMount>> {
    let Some(source) = resource.binding.get("source_sandbox") else {
        return Ok(None);
    };
    microsandbox_types::validate_sandbox_name(source).map_err(integrity)?;
    let Some(token) = resource.binding.get("source_binding_token") else {
        return Ok(None);
    };
    let runtime = local.sandboxes_dir().join(source).join("runtime");
    let authorization = match ExternalMountAuthorization::read(&runtime) {
        Ok(authorization) if authorization.token == *token => authorization,
        _ => return Ok(None),
    };
    let Some(tag) = resource.binding.get("guest_tag") else {
        return Ok(None);
    };
    if !authorization.mounts.iter().any(|spec| {
        spec.split_once(':')
            .is_some_and(|(actual, _)| actual == tag)
    }) {
        return Ok(None);
    }
    let database = local.db().await?;
    let Some(model) = sandbox::Entity::find()
        .filter(sandbox::Column::Name.eq(source))
        .one(database.read())
        .await?
    else {
        return Ok(None);
    };
    let source: SandboxConfig =
        serde_json::from_str(model.active_config.as_deref().unwrap_or(&model.config))?;
    Ok(source
        .spec
        .mounts
        .into_iter()
        .find(|mount| mount.guest() == guest))
}

fn integrity(error: impl std::fmt::Display) -> MicrosandboxError {
    MicrosandboxError::SnapshotIntegrity(error.to_string())
}

/// Keep the entire missing set actionable without disclosing source host paths.
fn missing_resources(missing: BTreeSet<String>) -> MicrosandboxError {
    MicrosandboxError::MissingRestoreBindings {
        missing: missing.into_iter().collect(),
        restore: RestoreKind::Full,
    }
}

/// A disk restore maps host paths itself; captured disks cannot satisfy this check.
fn missing_disk_mounts(missing: BTreeSet<String>) -> MicrosandboxError {
    MicrosandboxError::MissingRestoreBindings {
        missing: missing.into_iter().collect(),
        restore: RestoreKind::Disk,
    }
}

async fn backing_exists(path: &std::path::Path) -> MicrosandboxResult<bool> {
    match tokio::fs::metadata(path).await {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use microsandbox_image::checkpoint::ResourceTreatment;
    use sea_orm::Set;

    use super::*;
    use crate::{Sandbox, sandbox::SandboxBuilder};

    #[test]
    fn missing_resource_diagnostic_lists_dependencies_and_explicit_opt_out() {
        let error = missing_resources(BTreeSet::from([
            "filesystem /work".into(),
            "disk /data".into(),
        ]))
        .to_string();

        assert!(error.contains("disk /data, filesystem /work"));
        assert!(error.contains("select a captured disk"));
        assert!(error.contains("explicitly allow missing resources"));
        assert!(!error.contains("--"));
        assert!(!error.contains("select relaxed"));
    }

    fn resource(role: &str, guest: &str) -> ResourceDescriptor {
        let mount = serde_json::json!({ "tag": "t", "guest_path": guest });
        ResourceDescriptor {
            id: format!("fs:{guest}"),
            kind: "filesystem".into(),
            treatment: ResourceTreatment::Reconnect,
            binding: BTreeMap::from([
                ("role".into(), role.into()),
                ("guest_mount".into(), mount.to_string()),
            ]),
        }
    }

    #[test]
    fn missing_capture_metadata_cannot_be_waived_or_replaced_by_an_owned_directory() {
        let paths = vec!["/mnt/".to_owned()];
        require_captured_mounts(&[], &[]).unwrap();
        require_captured_mounts(&paths, &[resource("external_bind", "/mnt")]).unwrap();

        for resources in [
            vec![],
            vec![resource("owned_directory", "/mnt")],
            vec![resource("external_bind", "/other")],
        ] {
            let error = require_captured_mounts(&paths, &resources).unwrap_err();
            assert!(error.to_string().contains("external mount /mnt"));
        }
    }

    #[test]
    fn disk_restore_of_a_checkpoint_requires_its_external_binds() {
        let resources = [
            resource("external_bind", "/data"),
            resource("owned_directory", "/own"),
        ];

        let paths = external_bind_guest_paths(&resources).unwrap();

        assert_eq!(paths, ["/data"]);

        let config = |builder: SandboxBuilder, complete: bool| {
            let mut config = builder.config.into_config();
            config.restore_resources.require_complete = complete;
            config
        };
        let unmapped = config(SandboxBuilder::new("restore"), true);

        let refusal = require_guest_mounts(&unmapped, paths.clone()).unwrap_err();
        let error = refusal.to_string();
        let MicrosandboxError::MissingRestoreBindings { missing, restore } = refusal else {
            panic!("an unmapped disk restore must report missing bindings");
        };

        assert_eq!(missing, ["mount /data"]);
        assert_eq!(restore, RestoreKind::Disk);
        assert!(error.contains("restore requires destination bindings for: mount /data;"));
        assert!(error.contains("provide a destination mount for each path"));
        assert!(error.contains("explicitly allow missing resources"));
        assert!(!error.contains("--"));
        assert!(!error.contains("captured disk"));

        let tmpfs = config(
            SandboxBuilder::new("restore").volume("/data", |m| m.tmpfs()),
            true,
        );

        let Err(MicrosandboxError::MissingRestoreBindings { missing, restore }) =
            require_guest_mounts(&tmpfs, paths.clone())
        else {
            panic!("a tmpfs is not a host binding");
        };

        assert_eq!(missing, ["mount /data"]);
        assert_eq!(restore, RestoreKind::Disk);

        let mapped = config(
            SandboxBuilder::new("restore").volume("/data/", |m| m.bind("/tmp/d")),
            true,
        );
        let opted_out = config(SandboxBuilder::new("restore"), false);

        require_guest_mounts(&mapped, paths.clone()).unwrap();
        require_guest_mounts(&opted_out, paths).unwrap();
    }

    async fn requested_mount() -> VolumeMount {
        Sandbox::builder("mount-admission")
            .image("/tmp/rootfs")
            .volume("/data", |mount| {
                mount.named_with("external-dir", |volume| volume.ensure_exists())
            })
            .build()
            .await
            .unwrap()
            .spec
            .mounts
            .remove(0)
    }

    #[tokio::test]
    async fn missing_named_external_mount_never_recreates_catalog_or_directory() {
        let temp = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(temp.path())
            .build()
            .unwrap();
        assert!(
            admit_existing_named_mount(&local, Some(requested_mount().await))
                .await
                .unwrap()
                .is_none()
        );
        assert!(!local.volume_path("external-dir").exists());
        let db = local.db().await.unwrap();
        assert!(
            volume::Entity::find()
                .one(db.read())
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn existing_named_external_mount_loses_creation_intent_without_creating_path() {
        let temp = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(temp.path())
            .build()
            .unwrap();
        let db = local.db().await.unwrap();
        volume::Entity::insert(volume::ActiveModel {
            name: Set("external-dir".into()),
            kind: Set(VolumeKind::Directory.as_str().into()),
            ..Default::default()
        })
        .exec(db.write())
        .await
        .unwrap();
        let admitted = admit_existing_named_mount(&local, Some(requested_mount().await))
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(admitted, VolumeMount::Named { create: None, .. }));
        assert!(!local.volume_path("external-dir").exists());
    }

    #[tokio::test]
    async fn named_disk_cannot_replace_an_external_filesystem_transport() {
        let temp = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend_builder(temp.path())
            .build()
            .unwrap();
        let db = local.db().await.unwrap();
        volume::Entity::insert(volume::ActiveModel {
            name: Set("external-dir".into()),
            kind: Set(VolumeKind::Disk.as_str().into()),
            ..Default::default()
        })
        .exec(db.write())
        .await
        .unwrap();
        assert!(
            admit_existing_named_mount(&local, Some(requested_mount().await))
                .await
                .unwrap_err()
                .to_string()
                .contains("directory volume")
        );
        assert!(!local.volume_path("external-dir").exists());
    }
}
