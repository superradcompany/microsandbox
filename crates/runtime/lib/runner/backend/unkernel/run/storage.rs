//! Wasm runner storage setup.

use super::*;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl UnkernelRunner {
    pub(super) fn build_capture_authority(
        &self,
        plan: &UnkernelLaunchPlan,
        retention: Arc<Mutex<RetentionJournal>>,
    ) -> UnkernelCaptureAuthority {
        let mut fs_inventory = MountedFilesystemInventory::default();
        for share in &plan.spec.shares {
            match share {
                UnkernelShareSpec::Directory { tag, .. } => {
                    fs_inventory.record_available(tag, MountedFilesystemKind::Directory, None);
                }
                UnkernelShareSpec::SingleFile { tag, .. } => {
                    fs_inventory.record_available(tag, MountedFilesystemKind::File, None);
                }
                UnkernelShareSpec::Unavailable { .. } => {}
            }
        }
        let storage = fs_inventory.guest_evidence(&plan.bootstrap);
        let block_mounts =
            managed_block_mounts(&self.ctx.config.vm.disks, &self.ctx.config.vm.bootstrap);
        let disk_guest_names = plan.disk_guest_names.clone();
        let runtime_script_root = File::open(&self.ctx.guest_dir).ok();

        UnkernelCaptureAuthority {
            retention,
            db: self.ctx.db.clone(),
            tokio_handle: self.ctx.tokio_rt.handle().clone(),
            runtime_script_root,
            storage,
            block_mounts,
            disk_guest_names,
            exec_limits: plan.bootstrap.exec_limits,
        }
    }

    pub(super) fn build_disk_authority(
        &self,
        plan: &mut UnkernelLaunchPlan,
        restore: Option<&UnkernelRestore>,
    ) -> RuntimeResult<UnkernelDiskAuthority> {
        let config = &self.ctx.config;
        let root_guest_name = plan.root_guest_name.clone();
        let disk_guest_name_for = |disk: &DiskMountSpec| -> Option<String> {
            plan.disk_guest_names.get(&disk.id).cloned()
        };
        let owned_mounts = config
            .vm
            .disks
            .iter()
            .filter(|d| d.lifecycle_owned && !d.readonly)
            .filter_map(|disk| {
                let guest_path = config
                    .vm
                    .bootstrap
                    .disk_mounts
                    .iter()
                    .find(|m| m.id == disk.id)
                    .map(|m| m.guest_path.clone())?;
                let guest_name = disk_guest_name_for(disk)?;
                Some((guest_path, guest_name))
            })
            .collect();

        let mut owned_volumes = Vec::with_capacity(config.vm.owned_volumes.len());
        for mount in &config.vm.owned_volumes {
            let mount_id = microsandbox_types::owned_volume_mount_id(mount.guest());
            let snapshot_meta = OwnedMountSnapshot::from_mount(mount)
                .map_err(|err| RuntimeError::Custom(format!("owned volume {mount_id}: {err}")))?;
            let source = match mount {
                VolumeMount::Owned {
                    storage: OwnedVolumeStorage::Directory { .. },
                    ..
                } => {
                    let host_path = plan
                        .spec
                        .shares
                        .iter()
                        .find_map(|share| match share {
                            UnkernelShareSpec::Directory { tag, host_path, .. }
                                if tag == &mount_id =>
                            {
                                Some(host_path.clone())
                            }
                            _ => None,
                        })
                        .ok_or_else(|| {
                            RuntimeError::Custom(format!(
                                "owned directory volume {mount_id} has no matching 9P share"
                            ))
                        })?;
                    UnkernelOwnedVolumeSource::Directory { host_path }
                }
                VolumeMount::Owned {
                    storage: OwnedVolumeStorage::Disk { .. },
                    ..
                } => {
                    let disk = config
                        .vm
                        .disks
                        .iter()
                        .find(|d| d.id == mount_id)
                        .ok_or_else(|| {
                            RuntimeError::Custom(format!(
                                "owned disk volume {mount_id} has no matching disk attachment"
                            ))
                        })?;
                    let guest_name = disk_guest_name_for(disk).ok_or_else(|| {
                        RuntimeError::Custom(format!(
                            "owned disk volume {mount_id} has no matching kwblk slot"
                        ))
                    })?;
                    UnkernelOwnedVolumeSource::Disk {
                        guest_name,
                        source_path: disk.host.clone(),
                        readonly: disk.readonly,
                    }
                }
                _ => continue,
            };
            owned_volumes.push(UnkernelOwnedVolume {
                mount_id,
                mount: snapshot_meta,
                source,
            });
        }

        let root_launch_base = root_guest_name.as_deref().and_then(|guest_name| {
            plan.spec
                .disks
                .iter()
                .find(|d| d.guest_name == guest_name)
                .and_then(|d| {
                    d.layers
                        .first()
                        .map(|l| l.path.clone())
                        .or_else(|| Some(d.path.clone()))
                })
        });

        let mut external_disks = Vec::new();
        let mut unmanaged_disks = Vec::new();
        for disk in config.vm.disks.iter().filter(|d| !d.lifecycle_owned) {
            let label = config
                .vm
                .bootstrap
                .disk_mounts
                .iter()
                .find(|m| m.id == disk.id)
                .map(|m| m.guest_path.clone())
                .unwrap_or_else(|| disk.id.clone());
            if !disk.snapshot_owned {
                unmanaged_disks.push(label);
                continue;
            }
            if !RuntimeOwnedAdditionalDisk::supports_independent_provider(disk) {
                if restore.is_some() {
                    return Err(RuntimeError::Custom(format!(
                        "restored managed disk {} ({label}) is incompatible with independent snapshot capture",
                        disk.id
                    )));
                }
                tracing::warn!(
                    "wasm full snapshot provider unavailable for disk {} ({label}): unsupported id or format",
                    disk.id
                );
                unmanaged_disks.push(label);
                continue;
            }
            let mut opened = RuntimeOwnedAdditionalDisk::open_independent(
                std::slice::from_ref(disk),
                &config.vm.bootstrap,
            )
            .map_err(|err| {
                RuntimeError::Custom(format!("admit managed disk {} ({label}): {err}", disk.id))
            })?;
            let provider = opened.remove(&disk.id).ok_or_else(|| {
                RuntimeError::Custom(format!(
                    "managed disk {} ({label}) failed to produce a pinned provider",
                    disk.id
                ))
            })?;
            let guest_name = disk_guest_name_for(disk).ok_or_else(|| {
                RuntimeError::Custom(format!(
                    "managed disk {} has no matching kwblk slot",
                    disk.id
                ))
            })?;
            let mount = config
                .vm
                .bootstrap
                .disk_mounts
                .iter()
                .find(|m| m.id == disk.id)
                .ok_or_else(|| {
                    RuntimeError::Custom(format!(
                        "managed disk {} has no matching bootstrap mount",
                        disk.id
                    ))
                })?;
            let slot = plan
                .spec
                .disks
                .iter_mut()
                .find(|slot| slot.guest_name == guest_name)
                .ok_or_else(|| {
                    RuntimeError::Custom(format!("missing managed disk slot {guest_name}"))
                })?;
            let capacity = provider.pinned_capacity().map_err(RuntimeError::Custom)?;
            if slot.size_bytes.is_some_and(|expected| expected != capacity) || slot.layers.len() > 1
            {
                return Err(RuntimeError::Custom(format!(
                    "managed disk {} differs from the captured standalone slot",
                    disk.id
                )));
            }
            slot.size_bytes = Some(capacity);
            plan.spec
                .disk_identities
                .insert(guest_name.clone(), provider.worker_identity());
            external_disks.push(UnkernelExternalDisk {
                guest_name,
                guest_path: mount.guest_path.clone(),
                mount_flags: mount.flags,
                provider,
            });
        }

        let unavailable_disks: Vec<String> = plan
            .unavailable_disk_slots
            .iter()
            .map(|slot| {
                tracing::warn!(
                    device_id = %slot.device_id,
                    guest_path = %slot.guest_path,
                    "restored wasm sandbox without host backing for external disk; guest I/O will return EIO"
                );
                slot.guest_path.clone()
            })
            .collect();

        Ok(UnkernelDiskAuthority {
            sandboxes_dir: config.sandboxes_dir.clone(),
            source_name: config.sandbox_name.clone(),
            runtime_dir: config.runtime_dir.clone(),
            agent_sock: Some(config.agent_sock_path.clone()),
            launch_base: root_launch_base,
            tokio_handle: self.ctx.tokio_rt.handle().clone(),
            root_guest_name,
            disks: Mutex::new(plan.spec.disks.clone()),
            owned_mounts,
            owned_volumes,
            external_disks: Mutex::new(external_disks),
            unmanaged_disks,
            unavailable_disks,
            generation: AtomicU64::new(
                crate::checkpoint::root_disk_generation(&config.runtime_dir)
                    .map_err(RuntimeError::Custom)?,
            ),
        })
    }

    pub(super) fn build_branch_resources(
        &self,
        plan: &UnkernelLaunchPlan,
    ) -> RuntimeResult<Vec<ResourceDescriptor>> {
        let config = &self.ctx.config;
        let mut branch_resources = Vec::new();
        let bindings = crate::checkpoint::external_mount_bindings(
            &config.runtime_dir,
            &config.vm,
            &plan.bootstrap,
        )
        .map_err(RuntimeError::Custom)?;
        // Missing exports have no host mount spec or source-local access grant.
        // Keep their guest topology and the original device IDs even when removing
        // one backing would otherwise renumber subsequent mounts.
        let mut external = BTreeMap::new();
        for (id, binding) in bindings {
            if binding["role"] == "external_bind" {
                external.insert(binding["guest_tag"].clone(), (id, binding));
            }
        }
        if let Some(restore) = &config.vm.checkpoint_restore {
            let mut warnings = Vec::new();
            for saved in &restore.external_mounts {
                let tag = &saved.mount.tag;
                if plan.spec.shares.iter().any(|share| {
                    matches!(share, UnkernelShareSpec::Unavailable { tag: missing } if missing == tag)
                }) {
                    warnings.push(ExternalMountWarning {
                        guest_path: saved.mount.guest_path.clone(),
                        reason: "no trusted destination mapping is available; filesystem operations return EIO".into(),
                        stale_inodes: Vec::new(),
                    });
                    let guest_mount = serde_json::to_string(&saved.mount)
                        .map_err(|err| RuntimeError::Custom(err.to_string()))?;
                    let mut binding = BTreeMap::from([
                        ("role".into(), "external_bind".into()),
                        ("guest_tag".into(), tag.clone()),
                        ("guest_mount".into(), guest_mount),
                        ("unavailable".into(), "true".into()),
                    ]);
                    if let Some(filename) = &saved.filename {
                        binding.insert("filename".into(), filename.clone());
                    }
                    external.insert(tag.clone(), (saved.device_id.clone(), binding));
                } else if let Some((id, _)) = external.get_mut(tag) {
                    id.clone_from(&saved.device_id);
                }
            }
            for slot in &plan.unavailable_disk_slots {
                warnings.push(ExternalMountWarning {
                    guest_path: slot.guest_path.clone(),
                    reason:
                        "no trusted destination disk backing is available; block I/O returns EIO"
                            .into(),
                    stale_inodes: Vec::new(),
                });
            }
            crate::checkpoint::publish_mount_warnings(&config.runtime_dir, &warnings)
                .map_err(RuntimeError::Custom)?;
        }
        for (device_id, mut binding) in external.into_values() {
            binding.insert("device_id".into(), device_id.clone());
            binding.insert("lifecycle_owned".into(), "false".into());
            branch_resources.push(ResourceDescriptor {
                id: format!("virtio:26:{device_id}"),
                kind: "virtiofs".into(),
                treatment: ResourceTreatment::Reconnect,
                binding,
            });
        }
        #[cfg(feature = "net")]
        if let Some(network) = &plan.bootstrap.network {
            let gateway = config
                .vm
                .checkpoint_restore
                .as_ref()
                .and_then(|restore| restore.network_gateway_mac)
                .unwrap_or_else(|| SmoltcpNetwork::default_gateway_mac(config.vm.sandbox_slot));
            if let (Ok(guest_network), Ok(gateway_mac)) = (
                serde_json::to_string(network),
                serde_json::to_string(&gateway),
            ) {
                branch_resources.push(ResourceDescriptor {
                    id: "net:eth0".into(),
                    kind: "network".into(),
                    treatment: ResourceTreatment::Reconnect,
                    binding: BTreeMap::from([
                        ("guest_network".into(), guest_network),
                        ("gateway_mac".into(), gateway_mac),
                    ]),
                });
            }
        }
        Ok(branch_resources)
    }
}
