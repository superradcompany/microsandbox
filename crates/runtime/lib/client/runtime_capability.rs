//! Admission checks for the exact file capabilities of one supervised runtime.
//!
//! These checks inspect already-open objects, never their paths. They are shared by the launcher
//! and runtime so the unjailed supervised path establishes the same state boundary as a jail.

use std::fs::File;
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

/// Resolve host-only run evidence after protected-layout admission. Never reuse the historical
/// guest-writable runtime directory or accept a symlink in the new state namespace.
pub fn runtime_state_directory(
    runtime_dir: &Path,
    boot_id: &[u8; 16],
    create: bool,
) -> Result<PathBuf, String> {
    use crate::checkpoint::layout;
    layout::require_ready(runtime_dir)?;
    let root = layout::host_root(runtime_dir)?.join("supervised-runs");
    layout::real_directory(&root, create)?;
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
        if metadata.len() != 0 {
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
