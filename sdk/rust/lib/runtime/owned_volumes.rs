//! Backing allocation and admission for sandbox-owned, unnamed volumes.

use std::collections::HashSet;
use std::fs::File;
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
#[cfg(windows)]
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use microsandbox_image::ext4::{Ext4Error, Ext4FormatOptions, format_ext4, grow_image};
use microsandbox_runtime::checkpoint::load_runtime_owned_disk_chain;
use microsandbox_types::{OwnedVolumeStorage, VolumeMount};

use crate::context::local::creation::CreationStorage;
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const BYTES_PER_MIB: u64 = 1024 * 1024;

/// Name prefix of the private directory in the sandbox root where an owned disk grows.
const GROW_STAGE_PREFIX: &str = ".owned-volume-grow-";

/// Bytes of an ext4 block group, the unit growth adds metadata for.
const EXT4_GROUP_BYTES: u64 = 128 * BYTES_PER_MIB;

/// Free space growth needs beyond the copy: per-group bitmaps, plus backup superblocks
/// and descriptor tables, which this bounds generously.
const GROW_METADATA_HEADROOM: u64 = 64 * BYTES_PER_MIB;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Why a staged copy of an owned disk image could not grow. The image itself is untouched.
#[derive(Debug)]
enum StagedGrowError {
    /// The host filesystem cannot hold the copy that growth works on.
    NoSpace { needed: u64, available: u64 },

    /// The ext4 resizer refused or failed.
    Ext4(Ext4Error),

    /// Copying, syncing, or replacing the image failed.
    Io(std::io::Error),
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl From<std::io::Error> for StagedGrowError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<Ext4Error> for StagedGrowError {
    fn from(error: Ext4Error) -> Self {
        Self::Ext4(error)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Resolve a canonical mount identity without accepting a serialized host path.
pub(crate) fn backing_path(
    sandbox_dir: &Path,
    guest: &str,
    storage: &OwnedVolumeStorage,
) -> PathBuf {
    sandbox_dir
        .join("owned-volumes")
        .join(microsandbox_types::owned_volume_mount_id(guest))
        .join(match storage {
            OwnedVolumeStorage::Directory { .. } => "data",
            OwnedVolumeStorage::Disk { .. } => "disk.raw",
        })
}

/// Allocate only on initial creation. Restarts and restores must find their existing backing.
pub(crate) async fn prepare(
    sandbox_dir: &CreationStorage,
    mounts: &[VolumeMount],
    restored: bool,
) -> MicrosandboxResult<()> {
    let owned: Vec<_> = mounts
        .iter()
        .filter(|mount| matches!(mount, VolumeMount::Owned { .. }))
        .cloned()
        .collect();
    if owned.is_empty() {
        return Ok(());
    }
    validate_tags(mounts)?;
    if restored {
        return validate(sandbox_dir, mounts);
    }
    let destination = sandbox_dir.join("owned-volumes");
    if destination.try_exists()? {
        return Err(MicrosandboxError::InvalidConfig(format!(
            "owned volume backing already exists: {}",
            destination.display()
        )));
    }
    let parent = sandbox_dir.to_path_buf();
    // The blocking worker owns its operation-unique directory. Cancellation cannot
    // leave a late formatter writing into a replacement sandbox's name.
    {
        let worker_storage = sandbox_dir.clone();
        tokio::task::spawn_blocking(move || -> MicrosandboxResult<()> {
            let _storage = worker_storage;

            std::fs::create_dir_all(&parent)?;
            let stage = tempfile::Builder::new()
                .prefix(".owned-volume-create-")
                .tempdir_in(parent)?;

            for mount in owned {
                let VolumeMount::Owned { guest, storage, .. } = mount else {
                    unreachable!()
                };

                let directory = stage
                    .path()
                    .join(microsandbox_types::owned_volume_mount_id(&guest));

                std::fs::create_dir(&directory)?;
                match storage {
                    OwnedVolumeStorage::Directory { .. } => {
                        std::fs::create_dir(directory.join("data"))?
                    }
                    OwnedVolumeStorage::Disk { capacity_mib } => {
                        if capacity_mib == 0 {
                            return Err(MicrosandboxError::InvalidConfig(
                                "owned disk size must be positive".into(),
                            ));
                        }

                        format_ext4(
                            &directory.join("disk.raw"),
                            &Ext4FormatOptions {
                                size_bytes: u64::from(capacity_mib) * 1024 * 1024,
                                ..Default::default()
                            },
                        )
                        .map_err(|error| {
                            MicrosandboxError::Custom(format!("format owned disk {guest}: {error}"))
                        })?;
                    }
                }
            }

            std::fs::rename(stage.path(), &destination)?;
            Ok(())
        })
    }
    .await
    .map_err(|error| MicrosandboxError::Custom(format!("owned volume preparation: {error}")))??;
    validate(sandbox_dir, mounts)
}

/// Admit existing backing without recreating missing state or following planted symlinks.
pub(crate) fn validate(sandbox_dir: &Path, mounts: &[VolumeMount]) -> MicrosandboxResult<()> {
    if !mounts
        .iter()
        .any(|mount| matches!(mount, VolumeMount::Owned { .. }))
    {
        return Ok(());
    }
    validate_tags(mounts)?;
    for mount in mounts {
        let VolumeMount::Owned { guest, storage, .. } = mount else {
            continue;
        };
        let path = backing_path(sandbox_dir, guest, storage);
        for component in [path.parent().and_then(Path::parent), path.parent()]
            .into_iter()
            .flatten()
        {
            let metadata = std::fs::symlink_metadata(component).map_err(|error| {
                MicrosandboxError::InvalidConfig(format!(
                    "owned volume {guest} backing unavailable at {}: {error}",
                    component.display()
                ))
            })?;
            if metadata.file_type().is_symlink() {
                return Err(MicrosandboxError::InvalidConfig(format!(
                    "owned volume {guest} backing must not be a symlink"
                )));
            }
        }
        if let OwnedVolumeStorage::Disk { capacity_mib } = storage {
            let mount_id = microsandbox_types::owned_volume_mount_id(guest);
            if let Some(chain) = microsandbox_runtime::checkpoint::load_runtime_owned_disk_chain(
                &sandbox_dir.join("runtime"),
                &mount_id,
            )
            .map_err(MicrosandboxError::InvalidConfig)?
            {
                if chain.device_id != mount_id
                    || chain.virtual_size != u64::from(*capacity_mib) * 1024 * 1024
                {
                    return Err(MicrosandboxError::InvalidConfig(format!(
                        "owned volume {guest} chain identity or capacity differs from its configuration"
                    )));
                }
                // A restored or compacted chain need not retain its original disk.raw.
                // Loading the journal validates its complete, confined physical closure.
                continue;
            }
        }
        if std::fs::symlink_metadata(&path)?.file_type().is_symlink() {
            return Err(MicrosandboxError::InvalidConfig(format!(
                "owned volume {guest} backing must not be a symlink"
            )));
        }
        let metadata = std::fs::metadata(&path)?;
        let correct = match storage {
            OwnedVolumeStorage::Directory { .. } => metadata.is_dir(),
            OwnedVolumeStorage::Disk { capacity_mib } => {
                metadata.is_file() && metadata.len() == u64::from(*capacity_mib) * 1024 * 1024
            }
        };
        if !correct {
            return Err(MicrosandboxError::InvalidConfig(format!(
                "owned volume {guest} backing kind or capacity does not match its configuration"
            )));
        }
    }
    Ok(())
}

/// Explain why the owned disk at `guest` cannot grow in place to `target_mib` — `None`
/// when it can.
///
/// A modification asks before it stops a VM or saves a capacity. This is an observation
/// without disk ownership; [`grow_disks`] decides again under it.
pub(crate) fn disk_growth_conflict(
    sandbox_dir: &Path,
    guest: &str,
    target_mib: u32,
) -> Option<String> {
    let message = growable_disk_image(sandbox_dir, guest)
        .and_then(|_| disk_capacity(sandbox_dir, guest))
        .and_then(|current_bytes| {
            match oversized_image(current_bytes, u64::from(target_mib) * BYTES_PER_MIB) {
                Some(message) => Err(message),
                None => Ok(()),
            }
        })
        .err()?;
    Some(format!("owned volume {guest} cannot grow: {message}"))
}

/// Grow the owned disks in `mounts` whose image is smaller than its configured capacity.
///
/// Each image grows as a private copy that replaces it only once complete, so a failed or
/// interrupted growth leaves the image as it was; the next call removes leftover copies.
/// An image already at its capacity is left alone, so repeating a growth whose capacity was
/// not saved finishes it; one larger than its capacity is refused. This blocks on disk I/O.
/// The caller owns the stopped sandbox's lifecycle and storage; each grown disk's own lock
/// is taken here.
pub(crate) fn grow_disks(sandbox_dir: &Path, mounts: &[VolumeMount]) -> MicrosandboxResult<()> {
    remove_grow_stages(sandbox_dir)?;
    for mount in mounts {
        grow_disk(sandbox_dir, mount, &available_space)?;
    }

    Ok(())
}

/// Lock the owned device's lifetime, not a data inode that checkpointing can replace.
pub(crate) fn disk_lock_path(sandbox_dir: &Path, guest: &str) -> MicrosandboxResult<PathBuf> {
    let path = owned_disk_lock_path(sandbox_dir, guest);
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
    {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    if !std::fs::symlink_metadata(&path)?.file_type().is_file() {
        return Err(MicrosandboxError::InvalidConfig(
            "owned disk lock must be a regular file".into(),
        ));
    }
    Ok(path)
}

/// Fence owned-disk teardown after acquiring the sandbox's transition and lifecycle guards.
///
/// Linux may release the inherited lifecycle lock before deferred KVM/file teardown releases the
/// disk locks, even with an already-zombie process leader. Inspect the resources themselves rather
/// than a recycled PID. Only owned disks belong to this fence: named/external disks can legitimately
/// have another owner after this runtime exits. Missing markers are not created by observation.
/// Windows probes the exclusive sidecar rather than the actual disk image.
pub(crate) fn try_acquire_disk_guards(
    sandbox_dir: &Path,
    mounts: &[VolumeMount],
) -> MicrosandboxResult<Option<Vec<File>>> {
    let mut guards = Vec::new();
    for mount in mounts {
        let VolumeMount::Owned {
            guest,
            storage: OwnedVolumeStorage::Disk { .. },
            ..
        } = mount
        else {
            continue;
        };
        let path = owned_disk_lock_path(sandbox_dir, guest);
        #[cfg(windows)]
        let path = super::spawn::windows_disk_lock_path(&path)?;
        // Match owned backing admission: a missing directory is fine for observation, but a
        // redirected (including dangling) parent must not turn a different inode into the fence.
        for parent in [path.parent().and_then(Path::parent), path.parent()]
            .into_iter()
            .flatten()
        {
            match std::fs::symlink_metadata(parent) {
                Ok(metadata) if !metadata.file_type().is_dir() => {
                    return Err(MicrosandboxError::InvalidConfig(format!(
                        "owned disk lock parent must be a real directory: {}",
                        parent.display()
                    )));
                }
                Ok(metadata) => {
                    #[cfg(windows)]
                    if metadata.file_attributes()
                        & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                        != 0
                    {
                        return Err(MicrosandboxError::InvalidConfig(
                            "owned disk lock parent must not be a reparse point".into(),
                        ));
                    }
                    #[cfg(unix)]
                    let _ = metadata;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        options
            // A planted FIFO must not block this synchronous probe before fstat can reject it.
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
        #[cfg(windows)]
        options
            .share_mode(0)
            .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
        let file = match options.open(&path) {
            Ok(file) => file,
            // Never-started or already-removed sandboxes need no disk ownership release.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            #[cfg(windows)]
            Err(error) if matches!(error.raw_os_error(), Some(32 | 33)) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if !file.metadata()?.is_file() {
            return Err(MicrosandboxError::InvalidConfig(format!(
                "owned disk lock is not a regular file: {}",
                path.display()
            )));
        }
        #[cfg(windows)]
        if file.metadata()?.file_attributes()
            & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
            != 0
        {
            return Err(MicrosandboxError::InvalidConfig(
                "owned disk lock must not be a reparse point".into(),
            ));
        }
        #[cfg(unix)]
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::WouldBlock {
                // Dropping partial acquisitions is important: a cancelled waiter must not
                // retain one disk while another disk's owner is still completing shutdown.
                return Ok(None);
            }
            return Err(error.into());
        }
        guards.push(file);
    }
    Ok(Some(guards))
}

/// Wait within the existing restart budget without weakening disk attachment admission.
/// Caller retains transition and lifecycle ownership until the new process is launched.
pub(crate) async fn wait_for_disk_release(
    sandbox_dir: &Path,
    mounts: &[VolumeMount],
    timeout: std::time::Duration,
) -> MicrosandboxResult<()> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if try_acquire_disk_guards(sandbox_dir, mounts)?.is_some() {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(MicrosandboxError::SandboxStillRunning(format!(
                "owned disks for {} are still held after waiting for runtime teardown",
                sandbox_dir.display()
            )));
        }
        // This is an ownership observation, not an unconditional grace period. The usual
        // released case returns above immediately; cancellation drops no persistent state.
        tokio::time::sleep_until(
            deadline.min(tokio::time::Instant::now() + std::time::Duration::from_millis(1)),
        )
        .await;
    }
}

fn owned_disk_lock_path(sandbox_dir: &Path, guest: &str) -> PathBuf {
    sandbox_dir
        .join("owned-volumes")
        .join(microsandbox_types::owned_volume_mount_id(guest))
        .join(".disk-owner")
}

/// Grow one owned disk's writable image to its configured capacity, if it is smaller.
///
/// `available` reports the free bytes of the filesystem holding a directory.
fn grow_disk(
    sandbox_dir: &Path,
    mount: &VolumeMount,
    available: &dyn Fn(&Path) -> std::io::Result<u64>,
) -> MicrosandboxResult<()> {
    let VolumeMount::Owned {
        guest,
        storage: OwnedVolumeStorage::Disk { capacity_mib },
        ..
    } = mount
    else {
        return Ok(());
    };
    let refusal = |message: String| {
        MicrosandboxError::InvalidConfig(format!(
            "owned volume {guest} cannot grow to {capacity_mib} MiB: {message}"
        ))
    };
    let target_bytes = u64::from(*capacity_mib) * BYTES_PER_MIB;
    // The caller saves this capacity next, so a disk that cannot be read must not pass.
    let current_bytes = disk_capacity(sandbox_dir, guest).map_err(refusal)?;
    // Growth replaces an image only once it is complete, so an image at its target is one
    // whose growth finished before its capacity was saved. A larger one would make that
    // capacity unbootable, so it is refused rather than counted as grown.
    if let Some(message) = oversized_image(current_bytes, target_bytes) {
        return Err(refusal(message));
    }
    if current_bytes == target_bytes {
        return Ok(());
    }

    // A free lifecycle lock does not prove that a previous runtime released this disk.
    let Some(_owner) = try_acquire_disk_guards(sandbox_dir, std::slice::from_ref(mount))? else {
        return Err(MicrosandboxError::SandboxStillRunning(format!(
            "owned volume {guest} is still held by a runtime; retry after its teardown"
        )));
    };

    let path = growable_disk_image(sandbox_dir, guest).map_err(refusal)?;
    grow_staged_copy(&path, target_bytes, sandbox_dir, available).map_err(|error| match error {
        StagedGrowError::NoSpace { needed, available } => refusal(format!(
            "growing it needs {} MiB of free host disk space for a copy of its image, and {} MiB is available",
            needed.div_ceil(BYTES_PER_MIB),
            available / BYTES_PER_MIB
        )),
        StagedGrowError::Ext4(Ext4Error::ExceedsGdtCapacity { max_size_bytes, .. }) => {
            let max_mib = max_size_bytes / BYTES_PER_MIB;
            refusal(format!("its ext4 image can grow to at most {max_mib} MiB"))
        }
        StagedGrowError::Ext4(other) => {
            MicrosandboxError::Custom(format!("grow owned volume {guest}: {other}"))
        }
        StagedGrowError::Io(other) => {
            MicrosandboxError::Custom(format!("grow owned volume {guest}: {other}"))
        }
    })?;

    Ok(())
}

/// Why an image of `current_bytes` cannot take a capacity of `target_bytes`, if it is larger.
fn oversized_image(current_bytes: u64, target_bytes: u64) -> Option<String> {
    (current_bytes > target_bytes).then(|| {
        let current_mib = current_bytes.div_ceil(BYTES_PER_MIB);
        format!(
            "its image is already {current_mib} MiB, larger than {} MiB, and owned disks never shrink; request at least {current_mib} MiB",
            target_bytes / BYTES_PER_MIB
        )
    })
}

/// Grow `image` to `target_bytes` through a private copy in `stage_parent`, then replace it.
///
/// The resizer extends its file before it writes the metadata that uses the new space, and
/// an image it failed on must be discarded. Only the copy is ever resized: the original is
/// replaced by one rename after the copy's growth is complete and synced. A filesystem with
/// copy-on-write clones makes the copy cheap; elsewhere it costs the image's allocated size,
/// which is checked against the free space first.
fn grow_staged_copy(
    image: &Path,
    target_bytes: u64,
    stage_parent: &Path,
    available: &dyn Fn(&Path) -> std::io::Result<u64>,
) -> Result<(), StagedGrowError> {
    let source = std::fs::metadata(image)?;
    let stage = tempfile::Builder::new()
        .prefix(GROW_STAGE_PREFIX)
        .tempdir_in(stage_parent)?;
    #[cfg(unix)]
    microsandbox_utils::private_file::harden_existing_directory(stage.path())?;
    let staged = stage.path().join("disk.raw");

    let added_groups = target_bytes
        .saturating_sub(source.len())
        .div_ceil(EXT4_GROUP_BYTES);
    let headroom = GROW_METADATA_HEADROOM + added_groups * 2 * 4096;
    let cloned = microsandbox_utils::copy::reflink(image, &staged).is_ok();
    let needed = if cloned {
        headroom
    } else {
        allocated_bytes(&source) + headroom
    };
    let available = available(stage.path())?;
    if available < needed {
        return Err(StagedGrowError::NoSpace { needed, available });
    }
    if !cloned {
        // Sparse-aware: holes in the image stay holes in the copy.
        microsandbox_utils::copy::sparse_copy(image, &staged)?;
    }
    std::fs::set_permissions(&staged, source.permissions())?;

    grow_image(&staged, target_bytes)?;
    // Windows flushes only through a handle opened for writing.
    File::options().write(true).open(&staged)?.sync_all()?;
    std::fs::rename(&staged, image)?;
    if let Some(parent) = image.parent() {
        sync_directory(parent)?;
    }

    Ok(())
}

/// Remove the copies that growth left behind when it was interrupted.
///
/// A stage is private to one growth, and growth runs only while the caller owns the
/// sandbox's lifecycle, so any stage found here has been abandoned.
fn remove_grow_stages(sandbox_dir: &Path) -> std::io::Result<()> {
    let entries = match std::fs::read_dir(sandbox_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    for entry in entries {
        let entry = entry?;
        if !entry
            .file_name()
            .to_string_lossy()
            .starts_with(GROW_STAGE_PREFIX)
        {
            continue;
        }
        // Never follow a link out of the sandbox.
        if entry.file_type()?.is_dir() {
            std::fs::remove_dir_all(entry.path())?;
        } else {
            std::fs::remove_file(entry.path())?;
        }
    }

    Ok(())
}

/// Host bytes a sparse-aware copy of a file can allocate.
fn allocated_bytes(metadata: &std::fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        metadata.blocks().saturating_mul(512).min(metadata.len())
    }
    #[cfg(not(unix))]
    {
        metadata.len()
    }
}

/// Free bytes available to this process on the filesystem holding `directory`.
#[cfg(unix)]
fn available_space(directory: &Path) -> std::io::Result<u64> {
    use std::os::unix::ffi::OsStrExt;

    let path = std::ffi::CString::new(directory.as_os_str().as_bytes())
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `path` is NUL-terminated and `stat` is a valid out-pointer.
    if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: statvfs succeeded, so it initialized `stat`.
    let stat = unsafe { stat.assume_init() };
    // The field types differ between platforms.
    #[allow(clippy::useless_conversion)]
    let available = u64::from(stat.f_bavail).saturating_mul(u64::from(stat.f_frsize));
    Ok(available)
}

/// Free bytes available to this process on the volume holding `directory`.
#[cfg(windows)]
fn available_space(directory: &Path) -> std::io::Result<u64> {
    use std::os::windows::ffi::OsStrExt;

    let path: Vec<u16> = directory
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut available = 0_u64;
    // SAFETY: `path` is NUL-terminated; the unused outputs may be null.
    if unsafe {
        windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
            path.as_ptr(),
            &mut available,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(available)
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> std::io::Result<()> {
    File::open(path)?.sync_all()
}

#[cfg(windows)]
fn sync_directory(_path: &Path) -> std::io::Result<()> {
    // Windows cannot open a directory for flushing; the replacing rename is atomic.
    Ok(())
}

/// Current guest-visible capacity of an owned disk, from its chain journal or `disk.raw`.
fn disk_capacity(sandbox_dir: &Path, guest: &str) -> Result<u64, String> {
    let mount_id = microsandbox_types::owned_volume_mount_id(guest);
    let chain = load_runtime_owned_disk_chain(&sandbox_dir.join("runtime"), &mount_id)?;
    if let Some(chain) = chain {
        return Ok(chain.virtual_size);
    }

    let raw = backing_path(
        sandbox_dir,
        guest,
        &OwnedVolumeStorage::Disk { capacity_mib: 0 },
    );
    let metadata = std::fs::metadata(raw).map_err(|error| error.to_string())?;
    Ok(metadata.len())
}

/// Resolve the single writable raw image that growth may rewrite in place, or say why
/// there is none.
///
/// A never-started disk has no chain journal and every boot records `disk.raw` as a
/// one-layer chain. A snapshot seals that layer under a new head, and every layer of an
/// owned chain must keep one capacity, so a layered disk is refused.
fn growable_disk_image(sandbox_dir: &Path, guest: &str) -> Result<PathBuf, String> {
    let mount_id = microsandbox_types::owned_volume_mount_id(guest);
    // Loading validates that every path stays inside the owned storage directory and
    // crosses no symlink, including fresh storage that has no journal yet.
    let chain = load_runtime_owned_disk_chain(&sandbox_dir.join("runtime"), &mount_id)?;
    let path = match chain {
        None => backing_path(
            sandbox_dir,
            guest,
            &OwnedVolumeStorage::Disk { capacity_mib: 0 },
        ),
        Some(chain) => match chain.layers.as_slice() {
            [layer] if layer.format == "raw" => layer.path.clone(),
            [_] => return Err("its image is not a raw disk".into()),
            _ => {
                return Err(
                    "it has snapshot layers, and a layered owned disk cannot grow yet".into(),
                );
            }
        },
    };

    let metadata = std::fs::symlink_metadata(&path).map_err(|error| error.to_string())?;
    if !metadata.is_file() {
        return Err("its image is not a regular file".into());
    }
    // A second name means a snapshot or another sandbox shares these bytes.
    #[cfg(unix)]
    if metadata.nlink() != 1 {
        return Err("its image is shared with another file".into());
    }

    Ok(path)
}

fn validate_tags(mounts: &[VolumeMount]) -> MicrosandboxResult<()> {
    let mut tags = HashSet::new();
    for mount in mounts {
        let tag = if matches!(mount, VolumeMount::Owned { .. }) {
            microsandbox_types::owned_volume_mount_id(mount.guest())
        } else {
            super::spawn::guest_mount_tag(mount.guest())
        };
        if !tags.insert(tag) {
            return Err(MicrosandboxError::InvalidConfig(
                "volume mount identities collide".into(),
            ));
        }
    }
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::io::{Read, Seek, SeekFrom};

    use super::*;
    use crate::sandbox::MountBuilder;

    fn disk_marker_fixture() -> (tempfile::TempDir, Vec<VolumeMount>) {
        let directory = tempfile::tempdir().unwrap();
        let mounts: Vec<_> = ["/data", "/logs"]
            .into_iter()
            .map(|guest| {
                MountBuilder::new(guest)
                    .owned_with(|owned| owned.disk().size(1_u32))
                    .build()
                    .unwrap()
            })
            .collect();
        for mount in &mounts {
            let path = owned_disk_lock_path(directory.path(), mount.guest());
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            disk_lock_path(directory.path(), mount.guest()).unwrap();
            #[cfg(windows)]
            drop(
                File::create(super::super::spawn::windows_disk_lock_path(&path).unwrap()).unwrap(),
            );
        }
        (directory, mounts)
    }

    #[test]
    fn disk_teardown_probe_releases_partial_guards_and_never_creates_markers() {
        // This assertion requires the final reference to each flock to close immediately.
        // Unrelated parallel fork tests can inherit CLOEXEC descriptors until their exec,
        // so run the unchanged ownership assertions in their own test process.
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "runtime::owned_volumes::tests::disk_teardown_probe_worker",
                "--ignored",
                "--nocapture",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    #[ignore = "subprocess-only lock release assertions"]
    fn disk_teardown_probe_worker() {
        let (directory, mounts) = disk_marker_fixture();
        let last_owner = try_acquire_disk_guards(directory.path(), &mounts[1..])
            .unwrap()
            .unwrap();
        assert!(
            try_acquire_disk_guards(directory.path(), &mounts)
                .unwrap()
                .is_none()
        );
        // A failed multi-disk probe must not leave its first disk pinned.
        assert!(
            try_acquire_disk_guards(directory.path(), &mounts[..1])
                .unwrap()
                .is_some()
        );
        drop(last_owner);
        let guards = try_acquire_disk_guards(directory.path(), &mounts)
            .unwrap()
            .unwrap();
        assert_eq!(guards.len(), 2);
        #[cfg(unix)]
        for guard in &guards {
            assert_ne!(
                unsafe { libc::fcntl(guard.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
                0
            );
        }
        drop(guards);
        let absent = directory.path().join("never-created");
        assert!(
            try_acquire_disk_guards(&absent, &mounts)
                .unwrap()
                .unwrap()
                .is_empty()
        );
        assert!(!absent.exists());
    }

    #[cfg(unix)]
    #[test]
    fn disk_teardown_probe_refuses_symlink_and_non_file_markers() {
        use std::os::unix::ffi::OsStrExt;
        let (directory, mounts) = disk_marker_fixture();
        let marker = owned_disk_lock_path(directory.path(), mounts[0].guest());
        std::fs::remove_file(&marker).unwrap();
        std::os::unix::fs::symlink(
            owned_disk_lock_path(directory.path(), mounts[1].guest()),
            &marker,
        )
        .unwrap();
        assert!(try_acquire_disk_guards(directory.path(), &mounts).is_err());
        std::fs::remove_file(&marker).unwrap();
        std::fs::create_dir(&marker).unwrap();
        assert!(try_acquire_disk_guards(directory.path(), &mounts).is_err());
        std::fs::remove_dir(&marker).unwrap();
        let fifo = std::ffi::CString::new(marker.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(try_acquire_disk_guards(directory.path(), &mounts).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn disk_teardown_probe_refuses_redirected_or_dangling_parents() {
        let (directory, mounts) = disk_marker_fixture();
        let marker = owned_disk_lock_path(directory.path(), mounts[0].guest());
        let parent = marker.parent().unwrap();
        let moved = directory.path().join("relocated");
        std::fs::rename(parent, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, parent).unwrap();
        assert!(try_acquire_disk_guards(directory.path(), &mounts).is_err());
        std::fs::remove_file(parent).unwrap();
        std::os::unix::fs::symlink(directory.path().join("absent"), parent).unwrap();
        assert!(try_acquire_disk_guards(directory.path(), &mounts).is_err());
    }

    #[tokio::test]
    async fn restart_disk_fence_is_bounded_cancel_safe_and_release_driven() {
        use std::time::Duration;
        let (directory, mounts) = disk_marker_fixture();
        let owner = try_acquire_disk_guards(directory.path(), &mounts)
            .unwrap()
            .unwrap();
        assert!(matches!(
            wait_for_disk_release(directory.path(), &mounts, Duration::from_millis(10)).await,
            Err(MicrosandboxError::SandboxStillRunning(_))
        ));
        assert!(
            tokio::time::timeout(
                Duration::from_millis(10),
                wait_for_disk_release(directory.path(), &mounts, Duration::from_secs(5))
            )
            .await
            .is_err()
        );
        assert!(
            try_acquire_disk_guards(directory.path(), &mounts)
                .unwrap()
                .is_none()
        );
        drop(owner);
        // Parallel Unix tests may temporarily inherit the owner's CLOEXEC descriptors
        // between fork and exec. Dropping our copy alone does not fence those children.
        wait_for_disk_release(directory.path(), &mounts, Duration::from_secs(5))
            .await
            .unwrap();
        // Test zero-budget admission on markers that have never been locked: even a
        // successful probe of the first fixture could itself be inherited by a fork.
        let (unowned_directory, unowned_mounts) = disk_marker_fixture();
        wait_for_disk_release(unowned_directory.path(), &unowned_mounts, Duration::ZERO)
            .await
            .unwrap();
    }

    #[test]
    fn no_owned_mounts_leave_legacy_admission_unchanged() {
        // Repeated guest tags are deliberately left to existing mount validation when
        // this feature is absent; owned admission must not inspect paths or allocate tags.
        let mount = MountBuilder::new("/legacy").tmpfs().build().unwrap();
        validate(
            Path::new("nonexistent-owned-admission-root"),
            &[mount.clone(), mount],
        )
        .unwrap();
    }

    #[tokio::test]
    async fn directory_is_empty_private_and_never_recreated_on_restart() {
        let home = tempfile::tempdir().unwrap();
        let sandbox = home.path().join("source");
        let mount = MountBuilder::new("/data").owned().build().unwrap();
        prepare(
            &CreationStorage::for_test(&sandbox),
            std::slice::from_ref(&mount),
            false,
        )
        .await
        .unwrap();
        let path = backing_path(
            &sandbox,
            "/data",
            &OwnedVolumeStorage::Directory { quota_mib: None },
        );
        assert_eq!(std::fs::read_dir(&path).unwrap().count(), 0);
        std::fs::write(path.join("kept"), b"persisted").unwrap();
        validate(&sandbox, std::slice::from_ref(&mount)).unwrap();
        assert_eq!(std::fs::read(path.join("kept")).unwrap(), b"persisted");
        assert!(
            prepare(
                &CreationStorage::for_test(&sandbox),
                std::slice::from_ref(&mount),
                false
            )
            .await
            .is_err()
        );
        std::fs::remove_dir_all(&path).unwrap();
        assert!(
            prepare(&CreationStorage::for_test(&sandbox), &[mount], true)
                .await
                .is_err()
        );
        assert!(
            !path.exists(),
            "missing data must not silently become an empty volume"
        );
    }

    #[test]
    fn owned_ids_are_portable_and_unaffected_by_argument_order() {
        for guest in ["/data", "/var/lib/docker", "/résultats/文件", "/work files"] {
            let id = microsandbox_types::owned_volume_mount_id(guest);
            assert!(id.len() <= 20);
            assert!(
                id.bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
            );
            assert_eq!(id, microsandbox_types::owned_volume_mount_id(guest));
        }
        assert_ne!(
            microsandbox_types::owned_volume_mount_id("/var/log"),
            microsandbox_types::owned_volume_mount_id("/var_log")
        );
    }

    #[tokio::test]
    async fn owned_disk_is_sized_ext4_and_detects_truncation() {
        let home = tempfile::tempdir().unwrap();
        let sandbox = home.path().join("source");
        let mount = MountBuilder::new("/data")
            .owned_with(|v| v.disk().size(256_u32))
            .build()
            .unwrap();
        prepare(
            &CreationStorage::for_test(&sandbox),
            std::slice::from_ref(&mount),
            false,
        )
        .await
        .unwrap();
        let path = backing_path(
            &sandbox,
            "/data",
            &OwnedVolumeStorage::Disk { capacity_mib: 256 },
        );
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        assert_eq!(file.metadata().unwrap().len(), 256 * 1024 * 1024);
        file.set_len(1024).unwrap();
        assert!(validate(&sandbox, &[mount]).is_err());
    }

    const MIB: u64 = 1024 * 1024;

    fn disk_mount(guest: &str, capacity_mib: u32) -> VolumeMount {
        MountBuilder::new(guest)
            .owned_with(|owned| owned.disk().size(capacity_mib))
            .build()
            .unwrap()
    }

    fn disk_image(sandbox: &Path, guest: &str) -> PathBuf {
        backing_path(
            sandbox,
            guest,
            &OwnedVolumeStorage::Disk { capacity_mib: 0 },
        )
    }

    /// Filesystem size recorded in the primary ext4 superblock.
    fn ext4_size(image: &Path) -> u64 {
        let mut superblock = [0_u8; 1024];
        let mut file = File::open(image).unwrap();
        file.seek(SeekFrom::Start(1024)).unwrap();
        file.read_exact(&mut superblock).unwrap();
        assert_eq!(&superblock[56..58], &[0x53, 0xef], "ext4 magic");
        let low = u32::from_le_bytes(superblock[4..8].try_into().unwrap());
        let high = u32::from_le_bytes(superblock[0x150..0x154].try_into().unwrap());
        let block_size = 1024_u64 << u32::from_le_bytes(superblock[24..28].try_into().unwrap());
        ((u64::from(high) << 32) | u64::from(low)) * block_size
    }

    /// Record the one-layer chain a first boot leaves behind for `guest`.
    fn seed_boot_journal(sandbox: &Path, guest: &str) {
        let runtime = sandbox.join("runtime");
        std::fs::create_dir_all(&runtime).unwrap();
        let image = disk_image(sandbox, guest);
        microsandbox_runtime::checkpoint::seed_runtime_owned_disk_chain(
            &runtime,
            &microsandbox_types::owned_volume_mount_id(guest),
            &image,
            &[microsandbox_runtime::checkpoint::RuntimeOwnedRootLayer {
                path: image.clone(),
                format: "raw".into(),
            }],
            false,
        )
        .unwrap();
    }

    #[tokio::test]
    async fn owned_disks_grow_to_their_configured_capacity_once() {
        for booted in [false, true] {
            let home = tempfile::tempdir().unwrap();
            let sandbox = home.path().join("source");
            let created = [disk_mount("/data", 256), disk_mount("/logs", 256)];
            prepare(&CreationStorage::for_test(&sandbox), &created, false)
                .await
                .unwrap();
            let image = disk_image(&sandbox, "/data");
            if booted {
                seed_boot_journal(&sandbox, "/data");
            }

            let grown = [disk_mount("/data", 512), disk_mount("/logs", 256)];
            assert!(validate(&sandbox, &grown).is_err(), "booted={booted}");
            grow_disks(&sandbox, &grown).unwrap();

            assert_eq!(std::fs::metadata(&image).unwrap().len(), 512 * MIB);
            assert_eq!(ext4_size(&image), 512 * MIB, "booted={booted}");
            assert_eq!(ext4_size(&disk_image(&sandbox, "/logs")), 256 * MIB);
            validate(&sandbox, &grown).unwrap();

            // An image at its capacity already grew, so a repeated call leaves it alone.
            grow_disks(&sandbox, &grown).unwrap();
            assert_eq!(ext4_size(&image), 512 * MIB);
            assert!(grow_stages(&sandbox).is_empty());
        }
    }

    /// Leftover growth stages in the sandbox root.
    fn grow_stages(sandbox: &Path) -> Vec<PathBuf> {
        std::fs::read_dir(sandbox)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(GROW_STAGE_PREFIX)
            })
            .collect()
    }

    #[tokio::test]
    async fn an_image_larger_than_its_capacity_is_refused_not_counted_as_grown() {
        let home = tempfile::tempdir().unwrap();
        let sandbox = home.path().join("source");
        prepare(
            &CreationStorage::for_test(&sandbox),
            &[disk_mount("/data", 256)],
            false,
        )
        .await
        .unwrap();
        grow_disks(&sandbox, &[disk_mount("/data", 512)]).unwrap();

        // Saving a smaller capacity than the image has would leave the sandbox unbootable.
        let conflict = disk_growth_conflict(&sandbox, "/data", 384).unwrap();
        let error = grow_disks(&sandbox, &[disk_mount("/data", 384)]).unwrap_err();

        assert!(
            conflict.starts_with("owned volume /data cannot grow: ")
                && conflict.contains("its image is already 512 MiB"),
            "{conflict}"
        );
        let MicrosandboxError::InvalidConfig(message) = error else {
            panic!("the refusal changed type: {error:?}");
        };
        assert!(
            message.contains("cannot grow to 384 MiB: its image is already 512 MiB")
                && message.contains("request at least 512 MiB"),
            "{message}"
        );
        assert_eq!(disk_growth_conflict(&sandbox, "/data", 512), None);
        assert_eq!(ext4_size(&disk_image(&sandbox, "/data")), 512 * MIB);
    }

    #[tokio::test]
    async fn interrupted_growth_leaves_the_image_and_is_redone_from_it() {
        let home = tempfile::tempdir().unwrap();
        let sandbox = home.path().join("source");
        prepare(
            &CreationStorage::for_test(&sandbox),
            &[disk_mount("/data", 256)],
            false,
        )
        .await
        .unwrap();
        let image = disk_image(&sandbox, "/data");
        // An interrupted growth leaves its copy extended but with its filesystem unfinished.
        let stage = sandbox.join(format!("{GROW_STAGE_PREFIX}Ab12Cd"));
        std::fs::create_dir(&stage).unwrap();
        microsandbox_utils::copy::sparse_copy(&image, &stage.join("disk.raw")).unwrap();
        File::options()
            .write(true)
            .open(stage.join("disk.raw"))
            .unwrap()
            .set_len(512 * MIB)
            .unwrap();
        assert_eq!(std::fs::metadata(&image).unwrap().len(), 256 * MIB);

        grow_disks(&sandbox, &[disk_mount("/data", 512)]).unwrap();

        assert_eq!(std::fs::metadata(&image).unwrap().len(), 512 * MIB);
        assert_eq!(ext4_size(&image), 512 * MIB);
        assert!(grow_stages(&sandbox).is_empty());
        validate(&sandbox, &[disk_mount("/data", 512)]).unwrap();
    }

    #[tokio::test]
    async fn failed_growth_leaves_the_image_untouched() {
        let home = tempfile::tempdir().unwrap();
        let sandbox = home.path().join("source");
        prepare(
            &CreationStorage::for_test(&sandbox),
            &[disk_mount("/data", 256)],
            false,
        )
        .await
        .unwrap();
        let image = disk_image(&sandbox, "/data");
        let before = std::fs::metadata(&image).unwrap().modified().unwrap();

        // Too little free space for the copy is refused before anything is written.
        let full = |_: &Path| Ok(0);
        let error = grow_disk(&sandbox, &disk_mount("/data", 512), &full).unwrap_err();
        let MicrosandboxError::InvalidConfig(message) = error else {
            panic!("the refusal changed type: {error:?}");
        };
        assert!(message.contains("free host disk space"), "{message}");

        // The resizer fails on the copy; the image is never extended.
        let unlimited = |_: &Path| Ok(u64::MAX);
        let error = grow_disk(&sandbox, &disk_mount("/data", u32::MAX), &unlimited)
            .unwrap_err()
            .to_string();
        assert!(error.contains("grow owned volume /data"), "{error}");

        let metadata = std::fs::metadata(&image).unwrap();
        assert_eq!(metadata.len(), 256 * MIB);
        assert_eq!(metadata.modified().unwrap(), before);
        assert_eq!(ext4_size(&image), 256 * MIB);
        assert!(grow_stages(&sandbox).is_empty());
        validate(&sandbox, &[disk_mount("/data", 256)]).unwrap();
    }

    #[tokio::test]
    async fn owned_disk_growth_waits_for_the_disk_owner() {
        let home = tempfile::tempdir().unwrap();
        let sandbox = home.path().join("source");
        let created = [disk_mount("/data", 256)];
        prepare(&CreationStorage::for_test(&sandbox), &created, false)
            .await
            .unwrap();
        disk_lock_path(&sandbox, "/data").unwrap();
        let owner = try_acquire_disk_guards(&sandbox, &created)
            .unwrap()
            .unwrap();

        let error = grow_disks(&sandbox, &[disk_mount("/data", 512)]).unwrap_err();

        assert!(
            matches!(error, MicrosandboxError::SandboxStillRunning(_)),
            "{error}"
        );
        assert_eq!(ext4_size(&disk_image(&sandbox, "/data")), 256 * MIB);
        drop(owner);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn owned_disks_that_cannot_grow_in_place_are_explained() {
        let home = tempfile::tempdir().unwrap();
        let sandbox = home.path().join("source");
        let created = [disk_mount("/layered", 256), disk_mount("/shared", 256)];
        prepare(&CreationStorage::for_test(&sandbox), &created, false)
            .await
            .unwrap();
        assert_eq!(disk_growth_conflict(&sandbox, "/layered", 512), None);
        assert_eq!(disk_growth_conflict(&sandbox, "/shared", 512), None);

        // A snapshot seals the image under a new writable head.
        let runtime = sandbox.join("runtime");
        std::fs::create_dir_all(&runtime).unwrap();
        let (image, checkpoint) = (
            disk_image(&sandbox, "/layered"),
            sandbox.join("checkpoints").join("first"),
        );
        // The capture drives its own runtime, so it cannot run on this test's executor.
        tokio::task::spawn_blocking(move || {
            microsandbox_runtime::checkpoint::capture_stopped_owned_disk(
                &runtime,
                &microsandbox_types::owned_volume_mount_id("/layered"),
                &image,
                false,
                &checkpoint,
            )
        })
        .await
        .unwrap()
        .unwrap();
        // A second name shares the image's bytes with something outside this sandbox.
        let shared = disk_image(&sandbox, "/shared");
        std::fs::hard_link(&shared, home.path().join("other-name")).unwrap();

        for (guest, expected) in [
            ("/layered", "it has snapshot layers"),
            ("/shared", "its image is shared with another file"),
        ] {
            let conflict = disk_growth_conflict(&sandbox, guest, 512).unwrap();
            assert!(
                conflict.starts_with(&format!("owned volume {guest} cannot grow: "))
                    && conflict.contains(expected),
                "{conflict}"
            );

            let error = grow_disks(&sandbox, &[disk_mount(guest, 512)]).unwrap_err();
            let MicrosandboxError::InvalidConfig(message) = error else {
                panic!("the refusal changed type: {error:?}");
            };
            assert!(message.contains(expected), "{message}");
        }
        assert_eq!(ext4_size(&shared), 256 * MIB);
        validate(&sandbox, &created).unwrap();

        // A disk that cannot be read is refused too: its capacity is saved after growth.
        assert!(grow_disks(&sandbox, &[disk_mount("/absent", 512)]).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn owned_backing_rejects_symlink_escape() {
        let home = tempfile::tempdir().unwrap();
        let sandbox = home.path().join("source");
        let mount = MountBuilder::new("/data").owned().build().unwrap();
        prepare(
            &CreationStorage::for_test(&sandbox),
            std::slice::from_ref(&mount),
            false,
        )
        .await
        .unwrap();
        let path = backing_path(
            &sandbox,
            "/data",
            &OwnedVolumeStorage::Directory { quota_mib: None },
        );
        std::fs::remove_dir(&path).unwrap();
        std::os::unix::fs::symlink(home.path(), &path).unwrap();
        assert!(validate(&sandbox, &[mount]).is_err());
    }
}
