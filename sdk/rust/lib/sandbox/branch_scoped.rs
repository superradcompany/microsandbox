//! Supervisor-owned branch admission and independent child publication.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use microsandbox_control_client::{BranchCaptureScoped, CaptureBranchScoped};
use microsandbox_runtime::branch_grant::{BranchGrantDescriptor, BranchGrantObject, OUTPUT_ROOT};
use microsandbox_runtime::checkpoint::{
    BranchAdoptionLimits, HostMemoryReservation, LocalBranchState, LocalMemory, LocalMemoryPin,
    MemoryReservationHolder, MemoryReservationIdentity, adopt_prepared_branch,
    adopt_prepared_branch_memory,
};
use microsandbox_runtime::supervised_host::HostRunWitness;
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

use crate::context::local::creation::CreationStorage;
use crate::context::{ControlSession, LocalContext};
use crate::sandbox::{RootDisk, RootfsSource, SandboxConfig};
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

// A 16-MiB bounded branch manifest cannot represent more SHA-256 member identities than this.
const MAX_MEMBERS: usize = 16 * 1024 * 1024 / 64;
const EXECUTION_BYTES: u64 = 512 * 1024 * 1024;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(super) struct ScopedCapture {
    pub state: Arc<LocalBranchState>,
    pub pin: Arc<LocalMemoryPin>,
    pub closure: PathBuf,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Detached worker ownership spans request delivery, adoption and pinning. Cancelling its local
/// waiter cannot release source sequencing or child storage while these effects are in flight.
pub(super) async fn capture<G: Send + Sync + 'static>(
    local: &LocalContext,
    source: &super::identity::BranchSource,
    child: &CreationStorage,
    session: ControlSession,
    id: String,
    transition: Arc<G>,
    lineage_guard: crate::snapshot::lineage::CaptureLineage,
) -> MicrosandboxResult<ScopedCapture> {
    let db = local.db().await?.write().clone();
    let row = db.query_one_raw(Statement::from_sql_and_values(DatabaseBackend::Sqlite,
        "SELECT sandbox_lineage_id FROM sandbox_local_control WHERE sandbox_id = ? AND sandbox_name = ? AND preferred_control_mode = 'supervised'",
        vec![source.run.sandbox_id.into(), source.name.clone().into()])).await?
        .ok_or_else(|| invalid("scoped branch source is not supervisor-owned"))?;
    let lineage: [u8; 16] = row
        .try_get::<Vec<u8>>("", "sandbox_lineage_id")?
        .try_into()
        .map_err(|_| invalid("invalid source lineage"))?;
    let witness = HostRunWitness::select(&db, source.run.sandbox_id, &source.name, lineage)
        .await
        .map_err(|error| invalid(error.to_string()))?;
    let state = session
        .runtime_state()
        .await
        .map_err(MicrosandboxError::ControlClient)?;
    if witness.run_id() != source.run.run_id
        || witness.pid() != source.run.pid as u32
        || state.runtime_boot_id != format!("boot_{}", hex::encode(witness.boot()))
    {
        return Err(invalid("scoped source runtime identity changed"));
    }
    let fence = crate::supervisor::next_effect_control_fence()
        .ok_or_else(|| invalid("scoped branch capture requires supervisor effect ownership"))?;
    let record =
        crate::sandbox::load_sandbox_record(local.db().await?.read(), &source.name).await?;
    let source_config: SandboxConfig =
        serde_json::from_str(record.active_config.as_deref().unwrap_or(&record.config))?;
    let sandbox = local.sandboxes_dir().join(&source.name);
    let runtime = sandbox.join("runtime");
    let cache = local.cache_dir().join("memory");
    let fs_limit = local.config().fs_state_limit();
    let boot = witness.boot();
    let grant: [u8; 16] = rand::random();
    let request = BranchCaptureScoped {
        request_id: fence.request_id,
        runtime_boot_id: state.runtime_boot_id,
        expected_revision: state.revision,
        operation_id: fence.operation_id,
        grant_id: hex::encode(grant),
        branch_id: id,
        guest_flush: source.guest_flush,
        record_integrity: source.record_integrity,
    };
    let child = child.clone();
    let capacity = session.branch_capacity(boot);
    tokio::spawn(async move {
        let _transition = transition;
        let _lineage = lineage_guard;
        let prepare_runtime = runtime.clone();
        let prepare_cache = cache.clone();
        let prepare_request = request.clone();
        let holder = MemoryReservationHolder::capture(witness.pid(), boot)?;
        witness
            .verify_catalog(&db)
            .await
            .map_err(|error| invalid(error.to_string()))?;
        let (output, descriptor, memory, reservation, limits, maximum_ram, _handoff) =
            tokio::task::spawn_blocking(move || -> MicrosandboxResult<_> {
                let limits = admission_limits(&source_config, &sandbox, fs_limit)?;
                let maximum_ram = u64::from(limits.memory_mib)
                    .checked_mul(1024 * 1024)
                    .and_then(|bytes| bytes.checked_add(EXECUTION_BYTES))
                    .ok_or_else(|| invalid("memory aperture overflow"))?;
                let output = prepare_output(&prepare_runtime, &prepare_request.grant_id)?;
                let _handoff = LocalMemory::reserve(&prepare_cache, &prepare_request.branch_id)?;
                let identity = MemoryReservationIdentity {
                    lineage,
                    boot,
                    grant,
                };
                let (memory, reservation) =
                    match capacity.filter(|capacity| *capacity <= maximum_ram) {
                        Some(capacity) => {
                            let memory =
                                microsandbox_runtime::memory_handoff::create_bounded(capacity)?;
                            match HostMemoryReservation::reserve(
                                &prepare_cache,
                                identity,
                                holder,
                                &memory,
                            )? {
                                Some(reservation) => (Some(memory), Some(reservation)),
                                None => (None, None), // Budget refusal precedes all runtime effects.
                            }
                        }
                        None => (None, None), // First capture has no observed immutable mapping aperture.
                    };
                let descriptor = BranchGrantDescriptor {
                    request: prepare_request,
                    output: BranchGrantObject::from_file(&output)?,
                    memory: memory
                        .as_ref()
                        .map(BranchGrantObject::from_file)
                        .transpose()?,
                    reservation: reservation.as_ref().map(HostMemoryReservation::identity),
                };
                microsandbox_runtime::handle_recovery::grant_branch(
                    &prepare_runtime,
                    &boot,
                    &descriptor,
                    memory.as_ref(),
                )?;
                Ok((
                    output,
                    descriptor,
                    memory,
                    reservation,
                    limits,
                    maximum_ram,
                    _handoff,
                ))
            })
            .await
            .map_err(|error| invalid(format!("branch grant preparation: {error}")))??;
        let digest = descriptor.digest()?;
        let response = session
            .capture_scoped(&CaptureBranchScoped {
                request,
                grant_digest: digest,
            })
            .await;
        if let Err(error) = response {
            let revoke_runtime = runtime.clone();
            let revoke_descriptor = descriptor.clone();
            let _ = tokio::task::spawn_blocking(move || {
                microsandbox_runtime::handle_recovery::revoke_branch(
                    &revoke_runtime,
                    &boot,
                    &revoke_descriptor,
                )
            })
            .await;
            // Unknown delivery keeps the output and RAM charge. Neither is release evidence.
            return Err(MicrosandboxError::ControlClient(error));
        }
        witness
            .verify_catalog(&db)
            .await
            .map_err(|error| invalid(error.to_string()))?;
        let result = tokio::task::spawn_blocking(move || -> MicrosandboxResult<ScopedCapture> {
            let _handoff = _handoff;
            let captured = open_dir_at(&output, "capture")?;
            let mut state = adopt_prepared_branch(
                &captured,
                &child,
                &descriptor.request.branch_id,
                fs_limit,
                limits,
            )?;
            let pin = adopt_prepared_branch_memory(
                &mut state,
                &output,
                &cache,
                memory.as_ref(),
                descriptor.reservation,
                maximum_ram,
            )?;
            if let (Some(reservation), Some(memory)) = (&reservation, &memory) {
                reservation.publish(memory)?;
            }
            let closure = child.join(".branch-restore");
            // Host-owned child metadata is rewritten only after independent backing admission.
            let mut metadata = tempfile::NamedTempFile::new_in(&closure)?;
            std::io::Write::write_all(&mut metadata, &serde_json::to_vec(&state)?)?;
            metadata
                .persist(closure.join("branch.json"))
                .map_err(|error| error.error)?;
            state.validate_files(&closure)?;
            Ok(ScopedCapture {
                state: Arc::new(state),
                pin: Arc::new(pin),
                closure,
            })
        })
        .await
        .map_err(|error| invalid(format!("branch output adoption: {error}")))??;
        session.record_branch_capacity(boot, result.pin.file().metadata()?.len());
        Ok(result)
    })
    .await
    .map_err(|error| invalid(format!("scoped branch capture: {error}")))?
}

fn prepare_output(runtime: &Path, grant: &str) -> io::Result<File> {
    if grant.len() != 32
        || !grant
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || grant.bytes().all(|byte| byte == b'0')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid branch grant identity",
        ));
    }
    // The runtime owns its projected tree and can replace entries in it. Pin the runtime
    // directory before mkdir; checking only the final output root would follow a substituted
    // runtime symlink in the trusted host's namespace.
    let runtime = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(runtime)?;
    let root_name = std::ffi::CString::new(OUTPUT_ROOT).expect("fixed branch output basename");
    if unsafe { libc::mkdirat(runtime.as_raw_fd(), root_name.as_ptr(), 0o700) } != 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::AlreadyExists {
            return Err(error);
        }
    }
    let root = open_dir_at(&runtime, OUTPUT_ROOT)?;
    let name = std::ffi::CString::new(grant).map_err(io::Error::other)?;
    if unsafe { libc::mkdirat(root.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
        return Err(io::Error::last_os_error());
    }
    open_dir_at(&root, grant)
}

fn open_dir_at(parent: &File, name: impl AsRef<std::ffi::OsStr>) -> io::Result<File> {
    let name = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(name.as_ref()))
        .map_err(io::Error::other)?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(crate) fn admission_limits(
    config: &SandboxConfig,
    sandbox: &Path,
    fs_limit: usize,
) -> MicrosandboxResult<BranchAdoptionLimits> {
    let (mut bytes, mut members) = inspect_source(sandbox)?;
    let mut disk_bytes = 0_u64;
    match &config.spec.image {
        RootfsSource::Oci(oci) => match &oci.root_disk {
            Some(RootDisk::Tmpfs { .. }) => {}
            Some(RootDisk::DiskImage { path, format, .. }) => {
                disk_bytes += disk_capacity(path, format)?;
                bytes = add(bytes, std::fs::metadata(path)?.len())?;
            }
            Some(RootDisk::Managed { size_mib }) | Some(RootDisk::Flat { size_mib, .. }) => {
                disk_bytes =
                    u64::from(size_mib.unwrap_or(super::config::DEFAULT_OCI_UPPER_SIZE_MIB))
                        * 1024
                        * 1024;
                // Flat materialization can raise the requested floor; its private raw file is included in host inspection.
                disk_bytes = disk_bytes.max(bytes);
            }
            None => {
                disk_bytes = u64::from(super::config::DEFAULT_OCI_UPPER_SIZE_MIB) * 1024 * 1024;
            }
        },
        RootfsSource::DiskImage { path, format, .. } => {
            disk_bytes = disk_capacity(path, format)?;
            bytes = add(bytes, std::fs::metadata(path)?.len())?;
        }
        RootfsSource::Bind { .. } => {}
    }
    for mount in &config.spec.mounts {
        match mount {
            microsandbox_types::VolumeMount::Owned {
                storage: microsandbox_types::OwnedVolumeStorage::Disk { capacity_mib },
                ..
            } => {
                disk_bytes = add(disk_bytes, u64::from(*capacity_mib) * 1024 * 1024)?;
            }
            microsandbox_types::VolumeMount::Owned {
                storage: microsandbox_types::OwnedVolumeStorage::Directory { quota_mib },
                ..
            } => {
                bytes = add(
                    bytes,
                    u64::from(quota_mib.unwrap_or(super::config::DEFAULT_BIND_QUOTA_MIB))
                        * 1024
                        * 1024,
                )?;
            }
            microsandbox_types::VolumeMount::DiskImage { host, format, .. } => {
                disk_bytes = add(disk_bytes, disk_capacity(host, format)?)?;
                bytes = add(bytes, std::fs::metadata(host)?.len())?;
            }
            _ => {}
        }
    }
    let devices = config
        .spec
        .mounts
        .len()
        .checked_add(64)
        .ok_or_else(|| invalid("device count overflow"))?;
    bytes = add(
        add(bytes, disk_bytes)?,
        add(
            EXECUTION_BYTES,
            (fs_limit as u64)
                .checked_mul(devices as u64)
                .ok_or_else(|| invalid("device budget overflow"))?,
        )?,
    )?;
    members = members
        .checked_add(devices * 2)
        .ok_or_else(|| invalid("member count overflow"))?;
    Ok(BranchAdoptionLimits {
        bytes,
        members: members.min(MAX_MEMBERS),
        disk_bytes,
        cpus: config
            .spec
            .resources
            .max_cpus
            .max(config.spec.resources.cpus),
        memory_mib: config
            .spec
            .resources
            .max_memory_mib
            .max(config.spec.resources.memory_mib),
    })
}

fn disk_capacity(path: &Path, format: &microsandbox_types::DiskImageFormat) -> io::Result<u64> {
    microsandbox_image::checkpoint::layer_capacities(vec![
        microsandbox_image::checkpoint::CompactLayer {
            path: path.into(),
            qcow2: *format == microsandbox_types::DiskImageFormat::Qcow2,
        },
    ])?
    .into_iter()
    .next()
    .ok_or_else(|| io::Error::other("disk capacity is absent"))
}

fn inspect_source(root: &Path) -> MicrosandboxResult<(u64, usize)> {
    let root = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(root)?;
    let mut pending = vec![(root, 0_usize)];
    let mut bytes = 0;
    let mut count = 0;
    while let Some((directory, depth)) = pending.pop() {
        if depth > 128 {
            return Err(invalid("source storage nesting exceeds capture admission"));
        }
        for entry in std::fs::read_dir(format!("/proc/self/fd/{}", directory.as_raw_fd()))? {
            let entry = entry?;
            // Previous operation outputs are not inputs of this capture.
            if entry.file_name() == OUTPUT_ROOT {
                continue;
            }
            count += 1;
            if count > MAX_MEMBERS {
                return Err(invalid("source inventory exceeds branch manifest capacity"));
            }
            let name = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(
                entry.file_name().as_os_str(),
            ))
            .map_err(io::Error::other)?;
            let fd = unsafe {
                libc::openat(
                    directory.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error().into());
            }
            let file = unsafe { File::from_raw_fd(fd) };
            let metadata = file.metadata()?;
            if metadata.is_file() {
                bytes = add(bytes, metadata.len())?;
            } else if metadata.is_dir() {
                pending.push((open_dir_at(&directory, entry.file_name())?, depth + 1));
            }
        }
    }
    Ok((bytes, count))
}

fn add(left: u64, right: u64) -> MicrosandboxResult<u64> {
    left.checked_add(right)
        .ok_or_else(|| invalid("branch admission budget overflow"))
}
fn invalid(message: impl Into<String>) -> MicrosandboxError {
    MicrosandboxError::Runtime(message.into())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn preflight_inventory_is_bounded_and_does_not_follow_source_links() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("large"), vec![1; 64 * 1024]).unwrap();
        std::fs::write(root.path().join("own"), [1; 17]).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("not-authority")).unwrap();
        let unusual = root.path().join(std::ffi::OsString::from_vec(vec![0xff]));
        std::fs::create_dir(&unusual).unwrap();
        std::fs::write(unusual.join("file"), [2; 19]).unwrap();
        assert_eq!(inspect_source(root.path()).unwrap().0, 36);
    }

    #[test]
    fn output_preparation_rejects_root_alias_and_existing_grant() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join(OUTPUT_ROOT)).unwrap();
        let grant = "11".repeat(16);
        assert!(prepare_output(root.path(), &grant).is_err());
        std::fs::remove_file(root.path().join(OUTPUT_ROOT)).unwrap();
        let output = prepare_output(root.path(), &grant).unwrap();
        assert!(output.metadata().unwrap().is_dir());
        assert!(prepare_output(root.path(), &grant).is_err());
        assert!(prepare_output(root.path(), "../not-granted").is_err());
        let runtime_alias = root.path().join("runtime-alias");
        std::os::unix::fs::symlink(outside.path(), &runtime_alias).unwrap();
        assert!(prepare_output(&runtime_alias, &"22".repeat(16)).is_err());
        assert!(!outside.path().join(OUTPUT_ROOT).exists());
    }

    #[test]
    fn output_admission_comes_from_host_configuration_and_preflight_files() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("owned"), [0; 4096]).unwrap();
        let mut config = SandboxConfig::default();
        config.spec.resources.cpus = 1;
        config.spec.resources.max_cpus = 2;
        config.spec.resources.memory_mib = 128;
        config.spec.resources.max_memory_mib = 256;
        let limits = admission_limits(&config, root.path(), 4096).unwrap();
        assert_eq!(limits.cpus, 2);
        assert_eq!(limits.memory_mib, 256);
        assert!(limits.bytes >= 4096 + EXECUTION_BYTES);
        assert!(limits.members < MAX_MEMBERS);
    }
}
