//! Admission checks for the exact file capabilities of one supervised runtime.
//!
//! These checks inspect already-open objects, never their paths. They are shared by the launcher
//! and runtime so the unjailed supervised path establishes the same state boundary as a jail.

use std::fs::File;
#[cfg(unix)]
use std::os::fd::{AsRawFd, BorrowedFd};
use std::path::{Path, PathBuf};

use thiserror::Error;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// A rejected runtime-state capability, without paths or descriptor metadata in diagnostics.
#[derive(Debug, Error)]
pub enum RuntimeStateCapabilityError {
    /// A supplied handle could not be inspected.
    #[error("runtime state capability could not be inspected")]
    Inspection,
    /// Journals and projections must be regular files, not directories, pipes, or devices.
    #[error("runtime state capability is not a regular file")]
    FileType,
    /// A new boot must never overwrite an earlier boot's evidence.
    #[error("runtime state capability is not fresh")]
    NotFresh,
    /// State files must be independently writable objects.
    #[error("runtime state capabilities refer to the same file")]
    Aliased,
    /// The runtime needs positional reads/writes, not append-only or read-only access.
    #[error("runtime state capability has invalid access flags")]
    Access,
    /// Another user must not be able to read or alter runtime evidence.
    #[error("runtime state capability is not private to its owner")]
    Permissions,
    /// This platform does not yet implement equivalent handle inspection.
    #[error("runtime state capability validation is unavailable on this host")]
    Unsupported,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Activate an already-bound Unix stream socket in the runtime process. On Linux the listen
/// call establishes the server credentials observed by SO_PEERCRED; listening in the host
/// would make otherwise correct identity checks see the supervisor instead of the runtime.
#[cfg(target_os = "linux")]
pub fn activate_bound_unix_stream_listener(socket: BorrowedFd<'_>) -> std::io::Result<()> {
    for (option, expected) in [(libc::SO_TYPE, libc::SOCK_STREAM), (libc::SO_ACCEPTCONN, 0)] {
        let mut value: libc::c_int = 0;
        let mut length = std::mem::size_of_val(&value) as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&mut value as *mut libc::c_int).cast(),
                &mut length,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        if value != expected || length as usize != std::mem::size_of_val(&value) {
            return Err(std::io::Error::other(
                "capability is not a bound, unlistened stream socket",
            ));
        }
    }
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of_val(&address) as libc::socklen_t;
    if unsafe {
        libc::getsockname(
            socket.as_raw_fd(),
            (&mut address as *mut libc::sockaddr_un).cast(),
            &mut length,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    if i32::from(address.sun_family) != libc::AF_UNIX
        || length as usize <= std::mem::offset_of!(libc::sockaddr_un, sun_path)
        || length as usize > std::mem::size_of_val(&address)
        || address.sun_path[0] == 0
    {
        return Err(std::io::Error::other(
            "capability is not a named, bound Unix stream socket",
        ));
    }
    // No bind or pathname lookup occurs in the child. Publication remains the host's job.
    if unsafe { libc::listen(socket.as_raw_fd(), 128) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    validate_unix_stream_listener(socket)
}

/// Validate an inherited stream-listener object without resolving or modifying its name.
/// The host must separately authorize the exact descriptor and own endpoint publication.
#[cfg(unix)]
pub fn validate_unix_stream_listener(listener: BorrowedFd<'_>) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    let options: &[(libc::c_int, libc::c_int)] =
        &[(libc::SO_TYPE, libc::SOCK_STREAM), (libc::SO_ACCEPTCONN, 1)];
    // Darwin returns ENOPROTOOPT for SO_ACCEPTCONN on AF_UNIX sockets; check socket type here
    // and confirm the descriptor is a bound, unconnected AF_UNIX socket below.
    #[cfg(not(target_os = "linux"))]
    let options: &[(libc::c_int, libc::c_int)] = &[(libc::SO_TYPE, libc::SOCK_STREAM)];
    for &(option, expected) in options {
        let mut value: libc::c_int = 0;
        let mut length = std::mem::size_of_val(&value) as libc::socklen_t;
        // SAFETY: the borrowed descriptor stays live and the integer output buffer is exact.
        if unsafe {
            libc::getsockopt(
                listener.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&mut value as *mut libc::c_int).cast(),
                &mut length,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        if value != expected || length as usize != std::mem::size_of_val(&value) {
            return Err(std::io::Error::other(
                "capability is not a listening stream socket",
            ));
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Reject connected stream sockets (e.g. socketpair) when SO_ACCEPTCONN is unavailable.
        let mut peer: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut peer_len = std::mem::size_of_val(&peer) as libc::socklen_t;
        let rc = unsafe {
            libc::getpeername(
                listener.as_raw_fd(),
                (&mut peer as *mut libc::sockaddr_storage).cast(),
                &mut peer_len,
            )
        };
        if rc == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOTCONN) {
            return Err(std::io::Error::other(
                "capability is not a listening stream socket",
            ));
        }
    }
    // SAFETY: sockaddr_storage is an integer/byte UAPI buffer; all-zero is valid storage.
    let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of_val(&address) as libc::socklen_t;
    // SAFETY: storage covers every native socket address. No pathname from it is opened.
    if unsafe {
        libc::getsockname(
            listener.as_raw_fd(),
            (&mut address as *mut libc::sockaddr_storage).cast(),
            &mut length,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    if length as usize > std::mem::size_of_val(&address)
        || (length as usize) < std::mem::size_of::<libc::sa_family_t>()
        || i32::from(address.ss_family) != libc::AF_UNIX
    {
        return Err(std::io::Error::other("capability is not a Unix listener"));
    }
    Ok(())
}

/// Resolve host-only run evidence after protected-layout admission. Never reuse the historical
/// guest-writable runtime directory or accept a symlink in the new state namespace.
pub fn runtime_state_directory(
    runtime_dir: &Path,
    boot_id: &[u8; 16],
    create: bool,
) -> Result<PathBuf, String> {
    use crate::checkpoint::layout;
    layout::require_ready(runtime_dir)?;
    #[cfg(target_os = "linux")]
    let directory = super::supervised_storage::evidence_directory(runtime_dir, boot_id, create)
        .map_err(|error| error.to_string())?;
    #[cfg(not(target_os = "linux"))]
    let root = layout::host_root(runtime_dir)?.join("supervised-runs");
    #[cfg(not(target_os = "linux"))]
    layout::real_directory(&root, create)?;
    #[cfg(not(target_os = "linux"))]
    let directory = root.join(hex::encode(boot_id));
    layout::real_directory(&directory, create)?;
    Ok(directory)
}

/// Validate a fresh journal and its two distinct projections before any initialization write.
///
/// Reopening the same inode or duplicating a descriptor does not create a second capability:
/// projection truncation would otherwise corrupt the journal or the other projection. Neither
/// validation nor rejection changes contents, offsets, access flags, or ownership of the handles.
#[cfg(unix)]
pub fn validate_runtime_state_files(files: [&File; 3]) -> Result<(), RuntimeStateCapabilityError> {
    validate_state_objects(files, false)
}

/// Allocate the fixed receipt extents in the host before any runtime is launched. On non-Linux
/// hosts the existing positional writer still uses fresh files. No released direct path changes.
#[cfg(unix)]
pub fn prepare_runtime_state_files(files: [&File; 3]) -> std::io::Result<()> {
    validate_runtime_state_files(files).map_err(std::io::Error::other)?;
    #[cfg(target_os = "linux")]
    for (file, capacity) in files.into_iter().zip(state_capacities()) {
        super::bounded_state::prepare(file, capacity)?;
    }
    Ok(())
}

/// Admit the exact host-prepared empty generation without allocating, truncating or resetting
/// state in the runtime. A receipt from an earlier launch is never silently reused.
#[cfg(unix)]
pub fn validate_prepared_runtime_state_files(
    files: [&File; 3],
) -> Result<(), RuntimeStateCapabilityError> {
    validate_state_objects(files, true)
}

#[cfg(windows)]
/// Admit fresh private Windows state handles prepared by the host launcher.
pub fn validate_prepared_runtime_state_files(
    files: [&File; 3],
) -> Result<(), RuntimeStateCapabilityError> {
    validate_runtime_state_files(files)
}

#[cfg(not(any(unix, windows)))]
/// This capability bootstrap is unavailable without exact handle inspection.
pub fn validate_prepared_runtime_state_files(
    _files: [&File; 3],
) -> Result<(), RuntimeStateCapabilityError> {
    Err(RuntimeStateCapabilityError::Unsupported)
}

#[cfg(target_os = "linux")]
fn state_capacities() -> [usize; 3] {
    // Logical journal bound and projection header + payload, excluding MSBMAP01's prefix.
    [64 * 1024 * 1024, 64 + 256 * 1024, 64 + 256 * 1024]
}

#[cfg(unix)]
fn validate_state_objects(
    files: [&File; 3],
    prepared: bool,
) -> Result<(), RuntimeStateCapabilityError> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;

    let mut identities = [(0, 0); 3];
    // SAFETY: geteuid has no preconditions and changes no process state.
    let owner = unsafe { libc::geteuid() };
    for (slot, file) in files.into_iter().enumerate() {
        let metadata = file
            .metadata()
            .map_err(|_| RuntimeStateCapabilityError::Inspection)?;
        if !metadata.is_file() {
            return Err(RuntimeStateCapabilityError::FileType);
        }
        #[cfg(target_os = "linux")]
        let fresh = if prepared {
            super::bounded_state::validate_prepared(file, state_capacities()[slot]).is_ok()
        } else {
            metadata.len() == 0
        };
        #[cfg(not(target_os = "linux"))]
        let fresh = {
            let _ = prepared;
            metadata.len() == 0
        };
        if !fresh {
            return Err(RuntimeStateCapabilityError::NotFresh);
        }
        if metadata.uid() != owner || metadata.mode() & 0o077 != 0 {
            return Err(RuntimeStateCapabilityError::Permissions);
        }
        let identity = (metadata.dev(), metadata.ino());
        if identities[..slot].contains(&identity) {
            return Err(RuntimeStateCapabilityError::Aliased);
        }
        identities[slot] = identity;
        // SAFETY: the borrowed File keeps this descriptor open throughout fcntl.
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 {
            return Err(RuntimeStateCapabilityError::Inspection);
        }
        if flags & libc::O_ACCMODE != libc::O_RDWR || flags & libc::O_APPEND != 0 {
            return Err(RuntimeStateCapabilityError::Access);
        }
    }
    Ok(())
}

/// Validate a fresh journal and its two distinct projections on Windows using live handle queries.
///
/// Reopening the same object or duplicating a handle does not create an independent slot. Neither
/// validation nor rejection changes contents, offsets, access flags, or security descriptors.
#[cfg(windows)]
pub fn validate_runtime_state_files(files: [&File; 3]) -> Result<(), RuntimeStateCapabilityError> {
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Wdk::Foundation::{NtQueryObject, ObjectBasicInformation};
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_READ_DATA, FILE_TYPE_DISK, FILE_WRITE_DATA, GetFileInformationByHandle, GetFileType,
    };
    use windows_sys::Win32::System::WindowsProgramming::PUBLIC_OBJECT_BASIC_INFORMATION;

    let mut identities = [(0_u32, 0_u32, 0_u32); 3];
    for (slot, file) in files.into_iter().enumerate() {
        let handle = file.as_raw_handle() as HANDLE;
        // SAFETY: the borrowed File keeps this handle open throughout the query.
        if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
            return Err(RuntimeStateCapabilityError::FileType);
        }
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
            return Err(RuntimeStateCapabilityError::Inspection);
        }
        if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(RuntimeStateCapabilityError::FileType);
        }
        let length = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
        if length != 0 {
            return Err(RuntimeStateCapabilityError::NotFresh);
        }
        let identity = (
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
        );
        if identities[..slot].contains(&identity) {
            return Err(RuntimeStateCapabilityError::Aliased);
        }
        identities[slot] = identity;
        let mut basic = PUBLIC_OBJECT_BASIC_INFORMATION::default();
        // SAFETY: the borrowed File keeps this handle open and `basic` is sized for ObjectBasicInformation.
        let status = unsafe {
            NtQueryObject(
                handle,
                ObjectBasicInformation,
                (&raw mut basic).cast(),
                std::mem::size_of::<PUBLIC_OBJECT_BASIC_INFORMATION>() as u32,
                std::ptr::null_mut(),
            )
        };
        if status < 0 {
            return Err(RuntimeStateCapabilityError::Inspection);
        }
        // Positional read/write requires both read and direct write data rights; read-only
        // handles lack FILE_WRITE_DATA and append-only handles carry FILE_APPEND_DATA without it.
        let required = FILE_READ_DATA | FILE_WRITE_DATA;
        if basic.GrantedAccess & required != required {
            return Err(RuntimeStateCapabilityError::Access);
        }
        microsandbox_utils::private_file::verify(file)
            .map_err(|_| RuntimeStateCapabilityError::Permissions)?;
    }
    Ok(())
}

/// Refuse platforms without the exact object/access checks rather than weakening admission.
#[cfg(not(any(unix, windows)))]
pub fn validate_runtime_state_files(_files: [&File; 3]) -> Result<(), RuntimeStateCapabilityError> {
    Err(RuntimeStateCapabilityError::Unsupported)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, unix))]
mod tests {
    use std::fs::{OpenOptions, Permissions};
    use std::io::{Read, Seek, Write};
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn runtime_activates_only_bound_unlistened_unix_streams() {
        use std::os::fd::{AsFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};

        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("prepared.sock");
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        assert!(fd >= 0);
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        // An unbound object has no host-authorized publication location.
        assert!(activate_bound_unix_stream_listener(socket.as_fd()).is_err());
        let bytes = path.as_os_str().as_bytes();
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        assert!(bytes.len() < address.sun_path.len());
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (target, source) in address.sun_path.iter_mut().zip(bytes) {
            *target = *source as libc::c_char;
        }
        let length = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1)
            as libc::socklen_t;
        assert_eq!(
            unsafe {
                libc::bind(
                    socket.as_raw_fd(),
                    (&address as *const libc::sockaddr_un).cast(),
                    length,
                )
            },
            0
        );
        assert!(validate_unix_stream_listener(socket.as_fd()).is_err());
        assert!(UnixStream::connect(&path).is_err());
        activate_bound_unix_stream_listener(socket.as_fd()).unwrap();
        validate_unix_stream_listener(socket.as_fd()).unwrap();
        let _client = UnixStream::connect(&path).unwrap();
        // A second activation would hide a host-created listener's wrong peer credentials.
        assert!(activate_bound_unix_stream_listener(socket.as_fd()).is_err());
        let listened = UnixListener::bind(root.path().join("listened.sock")).unwrap();
        assert!(activate_bound_unix_stream_listener(listened.as_fd()).is_err());
        let datagram = UnixDatagram::bind(root.path().join("datagram.sock")).unwrap();
        assert!(activate_bound_unix_stream_listener(datagram.as_fd()).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn host_prepares_exact_extents_and_runtime_refuses_reuse_or_partial_state() {
        use std::os::unix::fs::FileExt;

        let files: [File; 3] = std::array::from_fn(|_| {
            let file = tempfile::tempfile().unwrap();
            file.set_permissions(Permissions::from_mode(0o600)).unwrap();
            file
        });
        let refs = [&files[0], &files[1], &files[2]];
        assert!(validate_prepared_runtime_state_files(refs).is_err());
        prepare_runtime_state_files(refs).unwrap();
        validate_prepared_runtime_state_files(refs).unwrap();
        for (file, capacity) in files.iter().zip(state_capacities()) {
            assert_eq!(file.metadata().unwrap().len(), (4096 + capacity) as u64);
        }
        // Refuse a second preparation rather than resetting the prior empty generation.
        assert!(prepare_runtime_state_files(refs).is_err());
        files[0].write_all_at(&2u64.to_be_bytes(), 128).unwrap();
        assert!(validate_prepared_runtime_state_files(refs).is_err());
        let mut observed = [0; 8];
        files[0].read_exact_at(&mut observed, 128).unwrap();
        assert_eq!(observed, 2u64.to_be_bytes());
        files[0].write_all_at(&[0; 8], 128).unwrap();
        files[1].set_len(0).unwrap();
        assert!(validate_prepared_runtime_state_files(refs).is_err());
    }

    #[test]
    fn run_evidence_uses_only_the_protected_host_namespace() {
        let sandbox = tempfile::tempdir().unwrap();
        let runtime = sandbox.path().join("runtime");
        let boot = [7; 16];
        assert!(runtime_state_directory(&runtime, &boot, true).is_err());
        crate::checkpoint::layout::initialize_new(&runtime).unwrap();
        let directory = runtime_state_directory(&runtime, &boot, true).unwrap();
        assert_eq!(
            directory,
            sandbox
                .path()
                .join("supervised-runs")
                .join(hex::encode(boot))
        );
        let guest = crate::checkpoint::layout::guest_root(&runtime).unwrap();
        assert!(!directory.starts_with(&guest));
        assert!(!directory.starts_with(&runtime));
        // Guest-created aliases cannot influence host evidence discovery.
        std::os::unix::fs::symlink(sandbox.path(), guest.join("supervised-runs")).unwrap();
        assert_eq!(
            runtime_state_directory(&runtime, &boot, false).unwrap(),
            directory
        );
    }

    #[test]
    fn run_evidence_rejects_symlinked_host_directories() {
        for link_root in [true, false] {
            let sandbox = tempfile::tempdir().unwrap();
            let external = tempfile::tempdir().unwrap();
            let runtime = sandbox.path().join("runtime");
            crate::checkpoint::layout::initialize_new(&runtime).unwrap();
            let root = sandbox.path().join("supervised-runs");
            let boot = [9; 16];
            let link = if link_root {
                root
            } else {
                std::fs::create_dir(&root).unwrap();
                root.join(hex::encode(boot))
            };
            std::os::unix::fs::symlink(external.path(), link).unwrap();
            assert!(runtime_state_directory(&runtime, &boot, true).is_err());
            assert!(runtime_state_directory(&runtime, &boot, false).is_err());
            assert_eq!(std::fs::read_dir(external.path()).unwrap().count(), 0);
        }
    }

    #[test]
    fn independent_private_files_are_admitted_without_moving_offsets() {
        let mut files = [
            tempfile::tempfile().unwrap(),
            tempfile::tempfile().unwrap(),
            tempfile::tempfile().unwrap(),
        ];
        for file in &mut files {
            // Linux O_TMPFILE creation can retain the process umask-derived mode. Model the
            // launcher's explicit 0600 preparation, not an environment-dependent fixture.
            file.set_permissions(Permissions::from_mode(0o600)).unwrap();
            file.seek(std::io::SeekFrom::Start(17)).unwrap();
        }
        validate_runtime_state_files([&files[0], &files[1], &files[2]]).unwrap();
        for file in &mut files {
            assert_eq!(file.stream_position().unwrap(), 17);
            assert_eq!(file.metadata().unwrap().len(), 0);
        }
    }

    #[test]
    fn duplicate_descriptors_and_reopened_inodes_are_not_independent_slots() {
        let journal = tempfile::NamedTempFile::new().unwrap();
        let projection = tempfile::tempfile().unwrap();
        for alias in [
            journal.as_file().try_clone().unwrap(),
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(journal.path())
                .unwrap(),
        ] {
            assert!(matches!(
                validate_runtime_state_files([journal.as_file(), &alias, &projection]),
                Err(RuntimeStateCapabilityError::Aliased)
            ));
        }
    }

    #[test]
    fn existing_evidence_is_preserved_on_rejection() {
        let mut journal = tempfile::tempfile().unwrap();
        journal.write_all(b"prior boot evidence").unwrap();
        let a = tempfile::tempfile().unwrap();
        let b = tempfile::tempfile().unwrap();
        assert!(matches!(
            validate_runtime_state_files([&journal, &a, &b]),
            Err(RuntimeStateCapabilityError::NotFresh)
        ));
        journal.rewind().unwrap();
        let mut bytes = Vec::new();
        journal.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"prior boot evidence");
        assert_eq!(a.metadata().unwrap().len(), 0);
        assert_eq!(b.metadata().unwrap().len(), 0);
    }

    #[test]
    fn read_only_and_append_handles_are_rejected_before_initialization() {
        let source = tempfile::NamedTempFile::new().unwrap();
        let a = tempfile::tempfile().unwrap();
        let b = tempfile::tempfile().unwrap();
        for file in [
            File::open(source.path()).unwrap(),
            OpenOptions::new()
                .read(true)
                .append(true)
                .open(source.path())
                .unwrap(),
        ] {
            assert!(matches!(
                validate_runtime_state_files([&file, &a, &b]),
                Err(RuntimeStateCapabilityError::Access)
            ));
        }
        assert_eq!(source.as_file().metadata().unwrap().len(), 0);
    }

    #[test]
    fn directories_and_non_private_files_are_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let dir = File::open(directory.path()).unwrap();
        let a = tempfile::tempfile().unwrap();
        let b = tempfile::tempfile().unwrap();
        assert!(matches!(
            validate_runtime_state_files([&dir, &a, &b]),
            Err(RuntimeStateCapabilityError::FileType)
        ));
        let file = tempfile::tempfile().unwrap();
        file.set_permissions(Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            validate_runtime_state_files([&file, &a, &b]),
            Err(RuntimeStateCapabilityError::Permissions)
        ));
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use std::fs::OpenOptions;
    use std::io::{Read, Seek, Write};
    use std::os::windows::fs::OpenOptionsExt;

    use super::*;

    fn private_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        microsandbox_utils::private_file::harden_existing_directory(dir.path()).unwrap();
        dir
    }

    fn create_private_file(dir: &Path, name: &str) -> File {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(dir.join(name))
            .unwrap()
    }

    #[test]
    fn independent_private_files_are_admitted_without_moving_offsets() {
        let dir = private_dir();
        let mut files = [
            create_private_file(dir.path(), "a"),
            create_private_file(dir.path(), "b"),
            create_private_file(dir.path(), "c"),
        ];
        for file in &mut files {
            file.seek(std::io::SeekFrom::Start(17)).unwrap();
        }
        validate_runtime_state_files([&files[0], &files[1], &files[2]]).unwrap();
        for file in &mut files {
            assert_eq!(file.stream_position().unwrap(), 17);
            assert_eq!(file.metadata().unwrap().len(), 0);
        }
    }

    #[test]
    fn duplicate_handles_and_reopened_files_are_rejected() {
        let dir = private_dir();
        let journal = create_private_file(dir.path(), "journal");
        let projection = create_private_file(dir.path(), "projection");
        for alias in [
            journal.try_clone().unwrap(),
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(dir.path().join("journal"))
                .unwrap(),
        ] {
            assert!(matches!(
                validate_runtime_state_files([&journal, &alias, &projection]),
                Err(RuntimeStateCapabilityError::Aliased)
            ));
        }
    }

    #[test]
    fn existing_evidence_and_invalid_access_modes_are_rejected() {
        let dir = private_dir();
        let mut non_empty = create_private_file(dir.path(), "non-empty");
        non_empty.write_all(b"prior boot evidence").unwrap();
        let a = create_private_file(dir.path(), "a");
        let b = create_private_file(dir.path(), "b");
        assert!(matches!(
            validate_runtime_state_files([&non_empty, &a, &b]),
            Err(RuntimeStateCapabilityError::NotFresh)
        ));
        non_empty.rewind().unwrap();
        let mut bytes = Vec::new();
        non_empty.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"prior boot evidence");

        let source_path = dir.path().join("source");
        drop(create_private_file(dir.path(), "source"));
        for file in [
            File::open(&source_path).unwrap(),
            OpenOptions::new()
                .read(true)
                .append(true)
                .open(&source_path)
                .unwrap(),
            OpenOptions::new().write(true).open(&source_path).unwrap(),
        ] {
            assert!(matches!(
                validate_runtime_state_files([&file, &a, &b]),
                Err(RuntimeStateCapabilityError::Access)
            ));
        }

        let directory_handle = OpenOptions::new()
            .read(true)
            .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS)
            .open(dir.path())
            .unwrap();
        assert!(matches!(
            validate_runtime_state_files([&directory_handle, &a, &b]),
            Err(RuntimeStateCapabilityError::FileType)
        ));
    }
}
