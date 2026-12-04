//! Copy one untrusted runtime capture into host-owned inodes before sharing it with children.
//! The caller retains the source operation grant and the child's creation ownership throughout.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use super::LocalBranchState;
use microsandbox_image::checkpoint::{
    CompactLayer, ObjectId, layer_capacities, qcow2_backing_basename, sparse_file_integrity_handle,
    validate_standalone_qcow2,
};
use sha2::{Digest, Sha256};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
// Same construction-time limit used by the runtime's existing local restore reader.
const MAX_EXECUTION_BYTES: u64 = 512 * 1024 * 1024;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Copy limits selected from trusted source admission, never from the returned manifest.
#[derive(Clone, Copy, Debug)]
pub struct BranchAdoptionLimits {
    /// Maximum sum of declared and bounded state-object lengths copied into child storage.
    pub bytes: u64,
    /// Maximum distinct closure members.
    pub members: usize,
    /// Maximum sum of the captured disks' virtual capacities (not every layer's capacity).
    pub disk_bytes: u64,
    /// Admitted maximum CPU aperture for this source boot.
    pub cpus: u8,
    /// Admitted maximum RAM aperture for this source boot, in MiB.
    pub memory_mib: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Integrity {
    Sha256(String),
    Disk(Option<String>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Member {
    length: Option<u64>,
    limit: u64,
    integrity: Integrity,
}

#[repr(C)]
struct CloneRange {
    source_fd: i64,
    source_offset: u64,
    length: u64,
    destination_offset: u64,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Adopt only the manifest's declared closure from an exact directory capability.
///
/// `source` must be the directory pinned by the host's boot/operation admission. It is not a
/// pathname returned by the runtime. `child` is exclusively host-owned unpublished storage;
/// neither it nor the staging inode may be exposed to the source runtime. This does not grant
/// the manifest's memory paths authority: RAM descriptors and accounting are admitted separately.
pub fn adopt_prepared_branch(
    source: &File,
    child: &Path,
    expected_id: &str,
    fs_state_limit: usize,
    limits: BranchAdoptionLimits,
) -> io::Result<LocalBranchState> {
    if !source.metadata()?.is_dir() {
        return Err(invalid("branch output capability is not a directory"));
    }
    let manifest = read_manifest(source)?;
    let state: LocalBranchState = serde_json::from_slice(&manifest).map_err(invalid)?;
    if state.id != expected_id || state.architecture != std::env::consts::ARCH {
        return Err(invalid(
            "branch output does not match its admitted identity",
        ));
    }
    let inventory = inventory(&state, fs_state_limit)?;
    validate_limits(&state, &inventory, limits)?;
    let destination = child.join(".branch-restore");
    if std::fs::symlink_metadata(&destination).is_ok() {
        return Err(invalid("child already owns a branch closure"));
    }
    let staging = tempfile::Builder::new()
        .prefix(".branch-adoption-")
        .tempdir_in(child)?;
    for volume in &state.owned_volumes {
        if matches!(
            volume.data,
            microsandbox_image::snapshot::OwnedVolumeData::Directory { .. }
        ) {
            // An empty captured directory still owns an explicit empty payload directory.
            std::fs::create_dir_all(
                staging
                    .path()
                    .join("owned")
                    .join(&volume.mount_id)
                    .join("files"),
            )?;
        }
    }
    for (relative, member) in &inventory {
        let input = open_member(source, relative, false)?;
        let before = input.metadata()?;
        if !before.is_file()
            || before.len() > member.limit
            || member.length.is_some_and(|length| length != before.len())
        {
            return Err(invalid("branch member has an invalid type or length"));
        }
        let path = staging.path().join(relative);
        std::fs::create_dir_all(path.parent().expect("confined member has a parent"))?;
        let output = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        // Never hardlink a runtime-owned inode into another sandbox. FICLONE gives a distinct
        // inode; the fallback preserves sparse extents using these already-pinned handles.
        copy_exact_extent(&input, &output, before.len())?;
        let after = input.metadata()?;
        let copied = output.metadata()?;
        if copied.len() != before.len()
            || (copied.dev(), copied.ino()) == (before.dev(), before.ino())
            || before.len() != after.len()
            || (
                before.mtime(),
                before.mtime_nsec(),
                before.ctime(),
                before.ctime_nsec(),
            ) != (
                after.mtime(),
                after.mtime_nsec(),
                after.ctime(),
                after.ctime_nsec(),
            )
        {
            return Err(invalid(
                "branch source changed while its host copy was prepared",
            ));
        }
        verify_integrity(&output, &member.integrity)?;
        output.set_permissions(std::fs::Permissions::from_mode(0o400))?;
    }
    // Freeze exactly the bytes decoded above. Reopening the source manifest would let a
    // later runtime write select a different inventory after its files were admitted.
    let mut metadata = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(staging.path().join("branch.json"))?;
    metadata.write_all(&manifest)?;
    drop(metadata);
    validate_disk_closure(&state, staging.path())?;
    // This validation sees only fresh host-owned files. It verifies owned-directory payloads
    // and the released branch schema without following any runtime-selected filesystem tree.
    LocalBranchState::open(staging.path())?;
    // Source local-disk-admission receipts contain source inode identities. Intentionally do
    // not carry them across adoption; they are optional acceleration, never authority here.
    let from = CString::new(staging.path().as_os_str().as_bytes()).map_err(invalid)?;
    let to = CString::new(destination.as_os_str().as_bytes()).map_err(invalid)?;
    // A prior existence check alone is insufficient. Never replace even an empty directory
    // published after that check; lack of renameat2 support is a refusal, not a rename fallback.
    if unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(state)
}

/// Adopt RAM through a separately admitted handle or a bounded source-local basename. The
/// caller holds the ordinary host handoff reservation until this independent pin is returned.
pub fn adopt_prepared_branch_memory(
    state: &mut LocalBranchState,
    source_grant: &File,
    cache_root: &Path,
    backing: Option<&File>,
    reservation: Option<super::MemoryReservationIdentity>,
    maximum_bytes: u64,
) -> io::Result<super::LocalMemoryPin> {
    let length = state
        .memory
        .regions
        .iter()
        .try_fold(0_u64, |end, region| {
            if region.file_offset != end || region.length == 0 {
                return None;
            }
            end.checked_add(region.length)
        })
        .ok_or_else(|| invalid("invalid scoped memory extent"))?;
    if length == 0
        || length > maximum_bytes
        || state.memory.memfd_lease.is_some()
        || state.memory.supervised_reservation != reservation
        || backing.is_some() != reservation.is_some()
    {
        return Err(invalid("scoped memory exceeds its host admission"));
    }
    if let Some(backing) = backing {
        if !state.memory.path.as_os_str().is_empty() || backing.metadata()?.len() != length {
            return Err(invalid("scoped RAM differs from its granted extent"));
        }
        let readonly = crate::memory_handoff::readonly(backing, length)?;
        return state.memory.pin_backing(Some(&readonly));
    }
    let name = &state.memory.path;
    if name.components().count() != 1
        || !matches!(name.components().next(), Some(Component::Normal(_)))
    {
        return Err(invalid(
            "scoped disk RAM must be a single source-local basename",
        ));
    }
    let input = open_member(source_grant, name, false)?;
    let before = input.metadata()?;
    if !before.is_file() || before.len() != length {
        return Err(invalid("scoped disk RAM differs from captured geometry"));
    }
    let cache = super::MemoryCache::open_namespace(cache_root.into(), "branches")?;
    let destination = cache
        .root
        .join(format!("{}-{}.ram", state.id, cache.page_size));
    let output = tempfile::NamedTempFile::new_in(&cache.root)?;
    copy_exact_extent(&input, output.as_file(), length)?;
    let after = input.metadata()?;
    if before.len() != after.len()
        || (
            before.mtime(),
            before.mtime_nsec(),
            before.ctime(),
            before.ctime_nsec(),
        ) != (
            after.mtime(),
            after.mtime_nsec(),
            after.ctime(),
            after.ctime_nsec(),
        )
    {
        return Err(invalid("scoped disk RAM changed during host adoption"));
    }
    output
        .as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o400))?;
    output
        .persist_noclobber(&destination)
        .map_err(|error| error.error)?;
    state.memory.path = destination;
    state.memory.pin_backing(None)
}

/// Preserve old source accounting while replacing its RAM with an independent host-owned
/// named generation at the supervised child boundary. Direct source contracts are unchanged.
pub fn adopt_legacy_branch_memory(
    state: &mut LocalBranchState,
    pinned: &super::LocalMemoryPin,
    cache_root: &Path,
    maximum_bytes: u64,
) -> io::Result<super::LocalMemoryPin> {
    if state.memory.memfd_lease.is_none()
        || state.memory.supervised_reservation.is_some()
        || microsandbox_protocol::wire::encode(&state.memory).map_err(invalid)?
            != microsandbox_protocol::wire::encode(pinned.memory()).map_err(invalid)?
    {
        return Err(invalid(
            "legacy RAM adoption lacks its exact existing accounting pin",
        ));
    }
    let length = state.memory.length()?;
    if length > maximum_bytes || pinned.file().metadata()?.len() != length {
        return Err(invalid("legacy RAM exceeds host-admitted memory aperture"));
    }
    let seals = unsafe { libc::fcntl(pinned.file().as_raw_fd(), libc::F_GET_SEALS) };
    let required = libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    if seals < 0 || seals & required != required {
        return Err(invalid(
            "legacy RAM adoption requires the completed immutable generation",
        ));
    }
    let cache = super::MemoryCache::open_namespace(cache_root.into(), "branches")?;
    let destination = cache
        .root
        .join(format!("{}-{}.ram", state.id, cache.page_size));
    let output = tempfile::NamedTempFile::new_in(&cache.root)?;
    // Keep the legacy pin (including its accounting lease) borrowed until the independent
    // named inode is complete and pinned. The source's old descriptor/format is untouched.
    copy_exact_extent(pinned.file(), output.as_file(), length)?;
    output
        .as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o400))?;
    output
        .persist_noclobber(&destination)
        .map_err(|error| error.error)?;
    let mut memory = state.memory.clone();
    memory.path = destination;
    memory.memfd_lease = None;
    let pin = memory.pin_backing(None)?;
    state.memory = memory;
    Ok(pin)
}

/// Copy exactly the pre-admitted extent, even if a hostile source grows afterward. A range
/// clone preserves CoW acceleration without cloning unbounded newly-added source ranges.
fn copy_exact_extent(source: &File, destination: &File, length: u64) -> io::Result<()> {
    let range = CloneRange {
        source_fd: i64::from(source.as_raw_fd()),
        source_offset: 0,
        length,
        destination_offset: 0,
    };
    if length > 0
        && unsafe {
            libc::ioctl(
                destination.as_raw_fd(),
                0x4020_940d_u64 as libc::c_ulong,
                &range,
            )
        } == 0
    {
        if destination.metadata()?.len() != length {
            return Err(invalid("cloned branch extent differs"));
        }
        return Ok(());
    }
    if length > 0 {
        let error = io::Error::last_os_error();
        if !matches!(
            error.raw_os_error(),
            Some(libc::EOPNOTSUPP | libc::EXDEV | libc::EINVAL | libc::ENOSYS | libc::ENOTTY)
        ) {
            return Err(error);
        }
    }
    if length > i64::MAX as u64 {
        return Err(invalid("branch extent exceeds host file offsets"));
    }
    destination.set_len(length)?;
    let mut buffer = vec![0; 128 * 1024];
    let mut offset = 0_u64;
    while offset < length {
        let data = unsafe { libc::lseek(source.as_raw_fd(), offset as i64, libc::SEEK_DATA) };
        if data < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ENXIO) {
            break;
        }
        let start = if data < 0 {
            offset
        } else {
            (data as u64).min(length)
        };
        if start == length {
            break;
        }
        let hole = unsafe { libc::lseek(source.as_raw_fd(), start as i64, libc::SEEK_HOLE) };
        let end = if hole < 0 {
            length
        } else {
            (hole as u64).min(length)
        };
        if end <= start {
            return Err(invalid("invalid sparse branch extent"));
        }
        offset = start;
        while offset < end {
            let count = (end - offset).min(buffer.len() as u64) as usize;
            source.read_exact_at(&mut buffer[..count], offset)?;
            if buffer[..count].iter().any(|byte| *byte != 0) {
                destination.write_all_at(&buffer[..count], offset)?;
            }
            offset += count as u64;
        }
    }
    Ok(())
}

fn validate_limits(
    state: &LocalBranchState,
    inventory: &BTreeMap<PathBuf, Member>,
    limits: BranchAdoptionLimits,
) -> io::Result<()> {
    let copied = inventory
        .values()
        .try_fold(0_u64, |sum, member| {
            sum.checked_add(member.length.unwrap_or(member.limit))
        })
        .ok_or_else(|| invalid("branch copy extent overflow"))?;
    let disks = state
        .disks
        .iter()
        .try_fold(0_u64, |sum, disk| {
            sum.checked_add(disk.layers.last()?.virtual_size)
        })
        .ok_or_else(|| invalid("branch disk capacity overflow or empty generation"))?;
    if limits.bytes == 0
        || limits.members == 0
        || limits.cpus == 0
        || limits.memory_mib == 0
        || copied > limits.bytes
        || inventory.len() > limits.members
        || disks > limits.disk_bytes
        || state.vcpus == 0
        || state.vcpus > state.max_cpus
        || state.max_cpus > limits.cpus
        || state.memory_mib == 0
        || state.memory_mib > state.max_memory_mib
        || state.max_memory_mib > limits.memory_mib
    {
        return Err(invalid(
            "branch output exceeds host-admitted copy or VM bounds",
        ));
    }
    Ok(())
}

fn read_manifest(source: &File) -> io::Result<Vec<u8>> {
    let file = open_member(source, Path::new("branch.json"), false)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_MANIFEST_BYTES {
        return Err(invalid("branch manifest exceeds its type or size bound"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_MANIFEST_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(invalid("branch manifest grew beyond its size bound"));
    }
    Ok(bytes)
}

fn inventory(
    state: &LocalBranchState,
    fs_state_limit: usize,
) -> io::Result<BTreeMap<PathBuf, Member>> {
    let mut members = BTreeMap::new();
    add_object(&mut members, &state.execution_state, MAX_EXECUTION_BYTES)?;
    for device in &state.devices {
        add_object(
            &mut members,
            &device.state,
            device.max_state_bytes(fs_state_limit),
        )?;
    }
    microsandbox_image::snapshot::validate_owned_volumes(&state.owned_volumes).map_err(invalid)?;
    microsandbox_image::snapshot::validate_owned_resources(&state.owned_volumes, &state.resources)
        .map_err(invalid)?;
    for disk in &state.disks {
        disk.validate().map_err(invalid)?;
        if disk.pause_generation != state.pause_generation {
            return Err(invalid(
                "branch disk belongs to a different pause generation",
            ));
        }
        for layer in &disk.layers {
            add_member(
                &mut members,
                Path::new("layers").join(format!("{}.{}", layer.layer_id, layer.format)),
                Member {
                    length: Some(layer.file_size),
                    limit: layer.file_size,
                    integrity: Integrity::Disk(layer.integrity_root.clone()),
                },
            )?;
        }
    }
    for volume in &state.owned_volumes {
        for (path, payload) in volume.directory_payloads() {
            add_member(
                &mut members,
                path,
                Member {
                    length: Some(payload.bytes),
                    limit: payload.bytes,
                    integrity: Integrity::Sha256(payload.digest.clone()),
                },
            )?;
        }
    }
    Ok(members)
}

fn add_object(
    members: &mut BTreeMap<PathBuf, Member>,
    id: &ObjectId,
    limit: u64,
) -> io::Result<()> {
    let encoded = id.hex();
    add_member(
        members,
        Path::new("objects")
            .join("sha256")
            .join(&encoded[..2])
            .join(encoded),
        Member {
            length: None,
            limit,
            integrity: Integrity::Sha256(encoded.into()),
        },
    )
}

fn add_member(
    members: &mut BTreeMap<PathBuf, Member>,
    path: PathBuf,
    member: Member,
) -> io::Result<()> {
    if path
        .components()
        .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(invalid("branch member is not a confined relative path"));
    }
    if let Some(previous) = members.get_mut(&path) {
        if previous.length != member.length || previous.integrity != member.integrity {
            return Err(invalid("branch inventory conflicts for the same member"));
        }
        previous.limit = previous.limit.min(member.limit);
    } else {
        members.insert(path, member);
    }
    Ok(())
}

fn open_member(root: &File, relative: &Path, directory: bool) -> io::Result<File> {
    let mut parent = root.try_clone()?;
    let mut components = relative.components().peekable();
    if components.peek().is_none() {
        return Err(invalid("empty branch member"));
    }
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            return Err(invalid("branch member escapes its directory capability"));
        };
        let name = CString::new(name.as_bytes()).map_err(invalid)?;
        let is_directory = components.peek().is_some() || directory;
        let flags = libc::O_RDONLY
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | if is_directory { libc::O_DIRECTORY } else { 0 };
        // SAFETY: parent and CString remain live, and a successful openat returns fresh ownership.
        let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        parent = unsafe { File::from_raw_fd(fd) };
    }
    Ok(parent)
}

fn verify_integrity(file: &File, expected: &Integrity) -> io::Result<()> {
    match expected {
        Integrity::Sha256(expected) => {
            use std::os::unix::fs::FileExt;
            let mut hash = Sha256::new();
            let mut offset = 0;
            let mut buffer = [0; 64 * 1024];
            loop {
                let count = file.read_at(&mut buffer, offset)?;
                if count == 0 {
                    break;
                }
                hash.update(&buffer[..count]);
                offset += count as u64;
            }
            if hex::encode(hash.finalize()) != *expected {
                return Err(invalid(
                    "branch object differs from its declared content identity",
                ));
            }
        }
        Integrity::Disk(Some(expected)) => {
            if sparse_file_integrity_handle(file).map_err(invalid)?.root != *expected {
                return Err(invalid(
                    "branch disk differs from its declared content integrity",
                ));
            }
        }
        // Optional disk hashing stays optional. Independent ownership, not a source-supplied
        // digest, prevents the source from modifying another sandbox after publication.
        Integrity::Disk(None) => {}
    }
    Ok(())
}

fn validate_disk_closure(state: &LocalBranchState, root: &Path) -> io::Result<()> {
    for disk in &state.disks {
        let layers = disk
            .layers
            .iter()
            .map(|layer| CompactLayer {
                path: root
                    .join("layers")
                    .join(format!("{}.{}", layer.layer_id, layer.format)),
                qcow2: layer.format == "qcow2",
            })
            .collect::<Vec<_>>();
        for (index, layer) in layers.iter().enumerate().filter(|(_, layer)| layer.qcow2) {
            if index == 0 {
                validate_standalone_qcow2(&File::open(&layer.path)?)?;
            } else {
                qcow2_backing_basename(&layer.path)?;
            }
        }
        // The format reader uses an explicit chain and denies implicit backing/data-file
        // opens. Header-selected host paths never become filesystem authority.
        let capacities = layer_capacities(layers)?;
        if capacities
            .iter()
            .zip(&disk.layers)
            .any(|(size, layer)| *size != layer.virtual_size)
        {
            return Err(invalid(
                "branch disk capacity differs from its declared generation",
            ));
        }
    }
    Ok(())
}

fn invalid(message: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_copy_does_not_clone_beyond_the_admitted_range() {
        let source = tempfile::tempfile().unwrap();
        source.set_len(8192).unwrap();
        source.write_all_at(b"included", 0).unwrap();
        source.write_all_at(b"excluded", 4096).unwrap();
        let target = tempfile::tempfile().unwrap();
        copy_exact_extent(&source, &target, 4096).unwrap();
        assert_eq!(target.metadata().unwrap().len(), 4096);
        source.write_all_at(b"modified", 0).unwrap();
        let mut value = [0; 8];
        target.read_exact_at(&mut value, 0).unwrap();
        assert_eq!(&value, b"included");
    }

    #[test]
    fn scoped_disk_memory_is_independently_adopted_and_path_escape_rejected() {
        let mut fixture = Fixture::new();
        let grant = tempfile::tempdir().unwrap();
        let cache = tempfile::tempdir().unwrap();
        let memory = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(grant.path().join("ram"))
            .unwrap();
        memory.set_len(4096).unwrap();
        memory.write_all_at(b"captured", 0).unwrap();
        fixture.state.memory.path = "ram".into();
        fixture.state.memory.memfd_lease = None;
        fixture.state.memory.regions = vec![super::super::CachedMemoryRegion {
            guest_address: 4096,
            file_offset: 0,
            length: 4096,
        }];
        let _handoff = super::super::LocalMemory::reserve(cache.path(), &fixture.state.id).unwrap();
        let grant = File::open(grant.path()).unwrap();
        let pin = adopt_prepared_branch_memory(
            &mut fixture.state,
            &grant,
            cache.path(),
            None,
            None,
            4096,
        )
        .unwrap();
        assert_ne!(
            pin.file().metadata().unwrap().ino(),
            memory.metadata().unwrap().ino()
        );
        memory.write_all_at(b"modified", 0).unwrap();
        let mut value = [0; 8];
        pin.file().read_exact_at(&mut value, 0).unwrap();
        assert_eq!(&value, b"captured");
        fixture.state.memory.path = "../ram".into();
        assert!(
            adopt_prepared_branch_memory(
                &mut fixture.state,
                &grant,
                cache.path(),
                None,
                None,
                4096
            )
            .is_err()
        );
    }

    use crate::checkpoint::LocalMemory;
    use microsandbox_image::checkpoint::{DiskGenerationManifest, DiskLayerRef};
    use std::os::unix::fs::symlink;

    // All fixtures have the same independently selected host geometry/budget. The wrapper
    // prevents tests from deriving their acceptance bound from malicious returned metadata.
    fn adopt_prepared_branch(
        source: &File,
        child: &Path,
        id: &str,
        fs_limit: usize,
    ) -> io::Result<LocalBranchState> {
        super::adopt_prepared_branch(
            source,
            child,
            id,
            fs_limit,
            BranchAdoptionLimits {
                bytes: 1024 * 1024 * 1024,
                members: 128,
                disk_bytes: 4096,
                cpus: 1,
                memory_mib: 256,
            },
        )
    }

    struct Fixture {
        root: tempfile::TempDir,
        source: File,
        state: LocalBranchState,
    }

    impl Fixture {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let output = root.path().join("source");
            std::fs::create_dir_all(output.join("layers")).unwrap();
            std::fs::create_dir(root.path().join("child")).unwrap();
            let execution = b"captured execution object";
            let id = ObjectId::from_bytes(execution).unwrap();
            let object = output
                .join("objects/sha256")
                .join(&id.hex()[..2])
                .join(id.hex());
            std::fs::create_dir_all(object.parent().unwrap()).unwrap();
            std::fs::write(object, execution).unwrap();
            std::fs::write(output.join("layers/layer_base.raw"), vec![23; 4096]).unwrap();
            let state = LocalBranchState {
                id: "branch_test".into(),
                architecture: std::env::consts::ARCH.into(),
                pause_generation: 1,
                execution_state: id,
                devices: Vec::new(),
                resources: Vec::new(),
                disks: vec![DiskGenerationManifest {
                    schema: "microsandbox.disk-generation/1".into(),
                    volume_id: "vol_source".into(),
                    device_id: "vdb".into(),
                    generation: 1,
                    layers: vec![DiskLayerRef {
                        layer_id: "layer_base".into(),
                        format: "raw".into(),
                        virtual_size: 4096,
                        file_size: 4096,
                        predecessor: None,
                        integrity_root: None,
                    }],
                    head: "layer_base".into(),
                    pause_generation: 1,
                }],
                owned_volumes: Vec::new(),
                // This helper must neither open nor authorize memory paths. That is the
                // independent admitted RAM descriptor/accounting handoff's responsibility.
                memory: LocalMemory {
                    path: PathBuf::new(),
                    memfd_lease: Some(root.path().join("not-an-authorized-memory-path")),
                    supervised_reservation: None,
                    regions: Vec::new(),
                    generation: 1,
                    topology: 1,
                },
                vcpus: 1,
                max_cpus: 1,
                memory_mib: 256,
                max_memory_mib: 256,
            };
            let source = File::open(&output).unwrap();
            let fixture = Self {
                root,
                source,
                state,
            };
            fixture.write_manifest();
            fixture
        }

        fn write_manifest(&self) {
            std::fs::write(
                self.root.path().join("source/branch.json"),
                serde_json::to_vec(&self.state).unwrap(),
            )
            .unwrap();
        }

        fn adopt(&self) -> io::Result<LocalBranchState> {
            adopt_prepared_branch(
                &self.source,
                &self.root.path().join("child"),
                "branch_test",
                1024 * 1024,
            )
        }

        fn destination(&self) -> PathBuf {
            self.root.path().join("child/.branch-restore")
        }

        fn assert_unpublished(&self) {
            assert!(!self.destination().exists());
            assert_eq!(
                std::fs::read_dir(self.root.path().join("child"))
                    .unwrap()
                    .count(),
                0
            );
        }
    }

    #[test]
    fn legacy_ram_adoption_keeps_source_lease_and_publishes_independent_named_bytes() {
        let mut fixture = Fixture::new();
        let cache = tempfile::tempdir().unwrap();
        let lease = fixture.root.path().join("legacy.lease");
        let lease_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&lease)
            .unwrap();
        fixture.state.memory.memfd_lease = Some(lease.clone());
        fixture.state.memory.regions = vec![super::super::CachedMemoryRegion {
            guest_address: 0,
            file_offset: 0,
            length: 4096,
        }];
        let backing = crate::memory_handoff::create_bounded(4096).unwrap();
        backing.write_all_at(b"legacy-bytes", 0).unwrap();
        let backing = crate::memory_handoff::seal(&backing).unwrap();
        let old_pin = fixture.state.memory.pin_backing(Some(&backing)).unwrap();
        let old_metadata = serde_json::to_vec(old_pin.memory()).unwrap();
        let _handoff = super::super::LocalMemory::reserve(cache.path(), &fixture.state.id).unwrap();
        let adopted =
            adopt_legacy_branch_memory(&mut fixture.state, &old_pin, cache.path(), 4096).unwrap();
        assert!(fixture.state.memory.memfd_lease.is_none());
        assert!(fixture.state.memory.path.is_absolute());
        assert_eq!(serde_json::to_vec(old_pin.memory()).unwrap(), old_metadata);
        assert!(!microsandbox_utils::process_lock::try_lock_exclusive(&lease_file).unwrap());
        assert_ne!(
            adopted.file().metadata().unwrap().ino(),
            backing.metadata().unwrap().ino()
        );
        let mut bytes = [0; 12];
        adopted.file().read_exact_at(&mut bytes, 0).unwrap();
        assert_eq!(&bytes, b"legacy-bytes");
        drop(old_pin);
        // Another parallel test's Command::spawn may briefly inherit the CLOEXEC lease fd
        // between fork and exec; wait briefly for that exec to release the flock.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !microsandbox_utils::process_lock::try_lock_exclusive(&lease_file).unwrap() {
            assert!(
                std::time::Instant::now() < deadline,
                "dropping old_pin must release the source lease lock"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(lease.exists());
    }

    #[test]
    fn adoption_separates_every_source_inode_before_child_sharing() {
        let fixture = Fixture::new();
        let source = fixture.root.path().join("source");
        std::fs::write(
            source.join("local-disk-admission.json"),
            b"untrusted source inode receipt",
        )
        .unwrap();
        let state = fixture.adopt().unwrap();
        assert!(state.disks[0].layers[0].integrity_root.is_none());
        let destination = fixture.destination();
        assert!(!destination.join("local-disk-admission.json").exists());
        let object = Path::new("objects/sha256")
            .join(&state.execution_state.hex()[..2])
            .join(state.execution_state.hex());
        for member in [
            PathBuf::from("branch.json"),
            PathBuf::from("layers/layer_base.raw"),
            object,
        ] {
            let input = std::fs::metadata(source.join(&member)).unwrap();
            let output = std::fs::metadata(destination.join(&member)).unwrap();
            assert_ne!((input.dev(), input.ino()), (output.dev(), output.ino()));
            let before = std::fs::read(destination.join(&member)).unwrap();
            std::fs::write(
                source.join(&member),
                b"source changed after successful adoption",
            )
            .unwrap();
            assert_eq!(std::fs::read(destination.join(member)).unwrap(), before);
        }
    }

    #[test]
    fn retained_directory_capability_survives_source_path_replacement() {
        let fixture = Fixture::new();
        let previous = fixture.root.path().join("original");
        std::fs::rename(fixture.root.path().join("source"), &previous).unwrap();
        let foreign = fixture.root.path().join("foreign");
        std::fs::create_dir(&foreign).unwrap();
        std::fs::write(foreign.join("branch.json"), b"must not open").unwrap();
        symlink(&foreign, fixture.root.path().join("source")).unwrap();
        fixture.adopt().unwrap();
        assert_eq!(
            std::fs::read(fixture.destination().join("layers/layer_base.raw")).unwrap(),
            vec![23; 4096]
        );
    }

    #[test]
    fn member_and_parent_symlinks_are_never_followed() {
        for directory in [false, true] {
            let fixture = Fixture::new();
            let original = fixture.root.path().join("source/layers");
            if directory {
                let held = fixture.root.path().join("held");
                std::fs::rename(&original, &held).unwrap();
                symlink(held, &original).unwrap();
            } else {
                let path = original.join("layer_base.raw");
                let held = fixture.root.path().join("held.raw");
                std::fs::rename(&path, &held).unwrap();
                symlink(held, path).unwrap();
            }
            assert!(fixture.adopt().is_err());
            fixture.assert_unpublished();
        }
    }

    #[test]
    fn object_tampering_and_declared_disk_integrity_fail_closed() {
        let fixture = Fixture::new();
        let encoded = fixture.state.execution_state.hex();
        std::fs::write(
            fixture
                .root
                .path()
                .join("source/objects/sha256")
                .join(&encoded[..2])
                .join(encoded),
            b"different object",
        )
        .unwrap();
        assert!(fixture.adopt().is_err());
        fixture.assert_unpublished();

        let mut fixture = Fixture::new();
        fixture.state.disks[0].layers[0].integrity_root =
            Some(format!("blake3:{}", "0".repeat(64)));
        fixture.write_manifest();
        assert!(fixture.adopt().is_err());
        fixture.assert_unpublished();
    }

    #[test]
    fn identity_size_epoch_and_inventory_escape_refuse_publication() {
        for mutation in 0..5 {
            let mut fixture = Fixture::new();
            match mutation {
                0 => fixture.state.id = "branch_another".into(),
                1 => fixture.state.disks[0].layers[0].file_size += 1,
                2 => fixture.state.disks[0].pause_generation += 1,
                3 => fixture.state.disks[0].layers[0].layer_id = "../foreign".into(),
                4 => fixture.state.disks[0].layers[0].virtual_size += 512,
                _ => unreachable!(),
            }
            fixture.write_manifest();
            assert!(fixture.adopt().is_err(), "mutation {mutation}");
            fixture.assert_unpublished();
        }
    }

    #[test]
    fn nonregular_members_refuse_without_blocking_and_existing_child_is_untouched() {
        let fixture = Fixture::new();
        let layer = fixture.root.path().join("source/layers/layer_base.raw");
        std::fs::remove_file(&layer).unwrap();
        let name = CString::new(layer.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(fixture.adopt().is_err());
        fixture.assert_unpublished();

        let fixture = Fixture::new();
        std::fs::create_dir(fixture.destination()).unwrap();
        std::fs::write(fixture.destination().join("sentinel"), b"keep").unwrap();
        assert!(fixture.adopt().is_err());
        assert_eq!(
            std::fs::read(fixture.destination().join("sentinel")).unwrap(),
            b"keep"
        );
    }

    #[test]
    fn host_limits_are_checked_before_creating_any_child_output() {
        let fixture = Fixture::new();
        let normal = BranchAdoptionLimits {
            bytes: 1024 * 1024 * 1024,
            members: 128,
            disk_bytes: 4096,
            cpus: 1,
            memory_mib: 256,
        };
        for limits in [
            BranchAdoptionLimits { bytes: 1, ..normal },
            BranchAdoptionLimits {
                members: 1,
                ..normal
            },
            BranchAdoptionLimits {
                disk_bytes: 4095,
                ..normal
            },
            BranchAdoptionLimits { cpus: 0, ..normal },
            BranchAdoptionLimits {
                memory_mib: 255,
                ..normal
            },
        ] {
            assert!(
                super::adopt_prepared_branch(
                    &fixture.source,
                    &fixture.root.path().join("child"),
                    "branch_test",
                    4 * 1024 * 1024,
                    limits,
                )
                .is_err()
            );
            assert_eq!(
                std::fs::read_dir(fixture.root.path().join("child"))
                    .unwrap()
                    .count(),
                0
            );
        }
    }
}
