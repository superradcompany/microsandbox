//! Opt-in owner-private file-backed secret store under `$MSB_HOME/secrets/{user,managed}/`.

#[cfg(unix)]
use std::collections::VecDeque;
#[cfg(unix)]
use std::ffi::{CString, OsStr, OsString};
#[cfg(unix)]
use std::mem;
#[cfg(windows)]
use std::mem;
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::ffi::{OsStrExt, OsStringExt};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
#[cfg(windows)]
use std::os::windows::{
    ffi::OsStrExt,
    fs::{MetadataExt, OpenOptionsExt},
    io::AsRawHandle,
};
use std::{
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{self, Component, Path, PathBuf},
};

use microsandbox_utils::private_file;
use sha2::{Digest, Sha256};
#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, GENERIC_READ, GENERIC_WRITE},
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FileDispositionInfo, GetFileInformationByHandle, MoveFileExW, READ_CONTROL,
        SetFileInformationByHandle, WRITE_DAC,
    },
};
use zeroize::Zeroizing;

use super::backend::SecretNamespace;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Maximum secret entry size accepted when reading or writing on disk.
const MAX_SECRET_BYTES: usize = 1024 * 1024;

/// Maximum symlink hops followed while descending verified Unix ancestor directories.
#[cfg(unix)]
const MAX_SYMLINK_HOPS: usize = 40;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// File-backed secret store rooted under a local backend's `secrets/` directory.
#[derive(Debug, Clone)]
pub(crate) struct FileSecretStore {
    secrets_dir: PathBuf,
}

/// Verified handles pinning the secret store root and namespace directories against replacement
/// for the duration of a file operation.
struct VerifiedNamespaceDir {
    _ancestor_pins: Vec<File>,
    _root_dir: File,
    /// Used directly for `openat` on Unix; kept open on Windows to pin the directory against
    /// deletion/replacement for the duration of the operation.
    #[cfg_attr(not(unix), allow(dead_code))]
    ns_dir: File,
    #[cfg(not(unix))]
    ns_path: PathBuf,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl FileSecretStore {
    /// Construct a file-backed store rooted at `secrets_dir`.
    pub(crate) fn new(secrets_dir: PathBuf) -> Self {
        Self { secrets_dir }
    }

    /// Atomically store `value` under `reference` inside `secrets_dir/<namespace>/`.
    pub(crate) fn set(
        &self,
        namespace: SecretNamespace,
        reference: &str,
        value: &[u8],
    ) -> Result<(), String> {
        let _ = self.write_entry(namespace, reference, value, true)?;
        Ok(())
    }

    /// Atomically store `value` under `reference` only if no entry currently exists.
    ///
    /// Returns `Ok(true)` if published, or `Ok(false)` if an entry already existed without
    /// overwriting it.
    #[cfg(any(feature = "local", test))]
    pub(crate) fn set_if_absent(
        &self,
        namespace: SecretNamespace,
        reference: &str,
        value: &[u8],
    ) -> Result<bool, String> {
        self.write_entry(namespace, reference, value, false)
    }

    fn write_entry(
        &self,
        namespace: SecretNamespace,
        reference: &str,
        value: &[u8],
        replace: bool,
    ) -> Result<bool, String> {
        if value.len() > MAX_SECRET_BYTES {
            return Err(format!(
                "secret `{reference}` exceeds maximum size of {MAX_SECRET_BYTES} bytes"
            ));
        }

        let verified = self.ensure_verified_namespace_dir(namespace)?;
        let target_name = entry_filename(reference);
        let tmp_name = format!(".tmp.{:032x}", rand::random::<u128>());

        #[cfg(unix)]
        {
            unix_set_in_dir(
                &verified.ns_dir,
                &target_name,
                &tmp_name,
                reference,
                value,
                replace,
            )
        }
        #[cfg(not(unix))]
        {
            let target = verified.ns_path.join(&target_name);
            reject_existing_non_regular_file(&target)?;

            let tmp_path = verified.ns_path.join(&tmp_name);
            #[cfg(windows)]
            let mut file = {
                // Request WRITE_DAC so SetSecurityInfo can harden the DACL on this handle
                // before any secret bytes are written to disk.
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .access_mode(GENERIC_READ | GENERIC_WRITE | WRITE_DAC)
                    .share_mode(0)
                    .open(&tmp_path)
                    .map_err(|error| {
                        format!("failed to create private secret file for `{reference}`: {error}")
                    })?
            };
            #[cfg(not(windows))]
            let mut file = private_file::create_new(&tmp_path).map_err(|error| {
                format!("failed to create private secret file for `{reference}`: {error}")
            })?;

            let write_result = (|| -> io::Result<()> {
                #[cfg(windows)]
                {
                    verify_windows_single_link_regular(&file)?;
                    private_file::harden(&file, false)?;
                }
                private_file::verify(&file)?;
                file.write_all(value)?;
                file.sync_all()?;
                Ok(())
            })();
            drop(file);

            if let Err(error) = write_result {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!(
                    "failed to write private secret file for `{reference}`: {error}"
                ));
            }

            if replace {
                if let Err(error) = fs::rename(&tmp_path, &target) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(format!(
                        "failed to publish private secret file for `{reference}`: {error}"
                    ));
                }
                return Ok(true);
            }

            #[cfg(windows)]
            {
                let published = windows_move_no_replace(&tmp_path, &target);
                match published {
                    Ok(true) => Ok(true),
                    Ok(false) => {
                        let _ = fs::remove_file(&tmp_path);
                        Ok(false)
                    }
                    Err(error) => {
                        let _ = fs::remove_file(&tmp_path);
                        Err(format!(
                            "failed to publish private secret file for `{reference}`: {error}"
                        ))
                    }
                }
            }
            #[cfg(not(windows))]
            {
                match fs::hard_link(&tmp_path, &target) {
                    Ok(()) => {
                        let _ = fs::remove_file(&tmp_path);
                        Ok(true)
                    }
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        let _ = fs::remove_file(&tmp_path);
                        Ok(false)
                    }
                    Err(error) => {
                        let _ = fs::remove_file(&tmp_path);
                        Err(format!(
                            "failed to publish private secret file for `{reference}`: {error}"
                        ))
                    }
                }
            }
        }
    }

    /// Returns true if a verified regular secret file exists for `(namespace, reference)` without
    /// creating directories or reading the secret bytes.
    pub(crate) fn contains(&self, namespace: SecretNamespace, reference: &str) -> bool {
        let Ok(Some(verified)) = self.open_existing_verified_namespace_dir(namespace) else {
            return false;
        };
        let target_name = entry_filename(reference);

        #[cfg(unix)]
        {
            matches!(
                unix_open_regular_in_dir(&verified.ns_dir, &target_name),
                Ok(Some(_))
            )
        }
        #[cfg(not(unix))]
        {
            let target = verified.ns_path.join(&target_name);
            matches!(open_regular_no_follow(&target), Ok(Some(_)))
        }
    }

    /// Read `reference` from `secrets_dir/<namespace>/`, refusing symlinks and unsafe permissions.
    pub(crate) fn get(
        &self,
        namespace: SecretNamespace,
        reference: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        let Some(verified) = self.open_existing_verified_namespace_dir(namespace)? else {
            return Ok(None);
        };
        let target_name = entry_filename(reference);

        #[cfg(unix)]
        let file = match unix_open_regular_in_dir(&verified.ns_dir, &target_name) {
            Ok(Some(file)) => file,
            Ok(None) => return Ok(None),
            Err(error) => {
                return Err(format!(
                    "failed to open private secret file for `{reference}`: {error}"
                ));
            }
        };
        #[cfg(not(unix))]
        let file = {
            let target = verified.ns_path.join(&target_name);
            match open_regular_no_follow(&target) {
                Ok(Some(file)) => file,
                Ok(None) => return Ok(None),
                Err(error) => {
                    return Err(format!(
                        "failed to open private secret file for `{reference}`: {error}"
                    ));
                }
            }
        };

        private_file::verify(&file).map_err(|error| {
            format!("private secret file for `{reference}` failed permission check: {error}")
        })?;

        read_bounded_secret_file(file, reference, MAX_SECRET_BYTES).map(Some)
    }

    /// Remove `reference` from `secrets_dir/<namespace>/`. Removing a missing entry succeeds.
    pub(crate) fn remove(&self, namespace: SecretNamespace, reference: &str) -> Result<(), String> {
        let Some(verified) = self.open_existing_verified_namespace_dir(namespace)? else {
            return Ok(());
        };
        let target_name = entry_filename(reference);

        #[cfg(unix)]
        {
            unix_remove_in_dir(&verified.ns_dir, &target_name, reference)
        }
        #[cfg(windows)]
        {
            let target = verified.ns_path.join(&target_name);
            windows_remove_verified_regular(&target, reference)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let target = verified.ns_path.join(&target_name);
            reject_existing_non_regular_file(&target)?;
            match fs::remove_file(&target) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(format!(
                    "failed to remove private secret file for `{reference}`: {error}"
                )),
            }
        }
    }

    fn ensure_verified_namespace_dir(
        &self,
        namespace: SecretNamespace,
    ) -> Result<VerifiedNamespaceDir, String> {
        #[cfg(unix)]
        {
            let (parent_dir, root_dir) = unix_ensure_verified_target_dir(&self.secrets_dir)?;
            private_file::verify(&root_dir).map_err(|error| {
                format!(
                    "secret store directory `{}` failed permission check: {error}",
                    self.secrets_dir.display()
                )
            })?;
            let ns_dir =
                unix_ensure_subdir(&root_dir, &self.secrets_dir, OsStr::new(namespace.subdir()))?;
            Ok(VerifiedNamespaceDir {
                _ancestor_pins: vec![parent_dir],
                _root_dir: root_dir,
                ns_dir,
            })
        }
        #[cfg(not(unix))]
        {
            verify_existing_ancestors_for_create(&self.secrets_dir)?;
            let created_root = !verify_existing_dir(&self.secrets_dir)?;
            if created_root {
                private_file::create_private_dir_all(&self.secrets_dir).map_err(|error| {
                    format!(
                        "failed to create secrets directory `{}`: {error}",
                        self.secrets_dir.display()
                    )
                })?;
            }
            let (resolved_root, ancestor_pins) = verify_and_pin_ancestors(&self.secrets_dir)?;
            let root_dir = open_verified_dir(&resolved_root, true)?;
            let namespace_dir = resolved_root.join(namespace.subdir());
            if !verify_existing_dir(&namespace_dir)? {
                match private_file::create_private_directory(&namespace_dir) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => {
                        return Err(format!(
                            "failed to create secret store directory `{}`: {error}",
                            namespace_dir.display()
                        ));
                    }
                }
            }
            let ns_dir = open_verified_dir(&namespace_dir, true)?;
            Ok(VerifiedNamespaceDir {
                _ancestor_pins: ancestor_pins,
                _root_dir: root_dir,
                ns_dir,
                ns_path: namespace_dir,
            })
        }
    }

    fn open_existing_verified_namespace_dir(
        &self,
        namespace: SecretNamespace,
    ) -> Result<Option<VerifiedNamespaceDir>, String> {
        if !verify_existing_dir(&self.secrets_dir)? {
            return Ok(None);
        }

        #[cfg(unix)]
        {
            let (parent_dir, root_dir) = unix_open_verified_target_dir(&self.secrets_dir)?;
            private_file::verify(&root_dir).map_err(|error| {
                format!(
                    "secret store directory `{}` failed permission check: {error}",
                    self.secrets_dir.display()
                )
            })?;
            let Some(ns_dir) =
                unix_open_existing_subdir(&root_dir, &self.secrets_dir, namespace.subdir())?
            else {
                return Ok(None);
            };
            Ok(Some(VerifiedNamespaceDir {
                _ancestor_pins: vec![parent_dir],
                _root_dir: root_dir,
                ns_dir,
            }))
        }
        #[cfg(not(unix))]
        {
            let (resolved_root, ancestor_pins) = verify_and_pin_ancestors(&self.secrets_dir)?;
            let root_dir = open_verified_dir(&resolved_root, false)?;
            let namespace_dir = resolved_root.join(namespace.subdir());
            if !verify_existing_dir(&namespace_dir)? {
                return Ok(None);
            }
            let ns_dir = open_verified_dir(&namespace_dir, false)?;
            Ok(Some(VerifiedNamespaceDir {
                _ancestor_pins: ancestor_pins,
                _root_dir: root_dir,
                ns_dir,
                ns_path: namespace_dir,
            }))
        }
    }

    /// Validate and read a single owner-private secret file under `dir` (for example
    /// `{home}/secrets/registries/<secret_name>`), enforcing single-component filename validation,
    /// ancestor authority, no-symlink/single-link regular-file opens, private permissions, and a byte
    /// limit.
    pub(crate) fn read_verified_private_file(
        dir: &Path,
        filename: &str,
        max_bytes: usize,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        validate_single_filename_component(filename)?;

        if !verify_existing_dir(dir)? {
            return Err(format!(
                "secret file `{}` not found (directory `{}` does not exist)",
                dir.join(filename).display(),
                dir.display()
            ));
        }

        #[cfg(unix)]
        let (file, display_path) = {
            let (_parent_dir, dir_handle) = unix_open_verified_target_dir(dir)?;
            verify_directory_not_world_or_group_writable(&dir_handle, dir)?;
            let display_path = dir.join(filename);
            let file = match unix_open_regular_in_dir(&dir_handle, filename) {
                Ok(Some(file)) => file,
                Ok(None) => {
                    return Err(format!(
                        "secret file `{}` not found",
                        display_path.display()
                    ));
                }
                Err(error) => {
                    return Err(format!(
                        "failed to open private secret file `{}`: {error}",
                        display_path.display()
                    ));
                }
            };
            (file, display_path)
        };

        #[cfg(not(unix))]
        let (file, display_path) = {
            let (resolved_dir, _ancestor_pins) = verify_and_pin_ancestors(dir)?;
            let dir_handle = open_directory_no_follow(&resolved_dir).map_err(|error| {
                format!(
                    "failed to open secret directory `{}`: {error}",
                    resolved_dir.display()
                )
            })?;
            verify_directory_not_world_or_group_writable(&dir_handle, &resolved_dir)?;
            let target = resolved_dir.join(filename);
            let file = match open_regular_no_follow(&target) {
                Ok(Some(file)) => file,
                Ok(None) => {
                    return Err(format!("secret file `{}` not found", target.display()));
                }
                Err(error) => {
                    return Err(format!(
                        "failed to open private secret file `{}`: {error}",
                        target.display()
                    ));
                }
            };

            (file, target)
        };

        private_file::verify(&file).map_err(|error| {
            format!(
                "secret file `{}` failed permission check: {error}; restrict permissions with `chmod 600`",
                display_path.display()
            )
        })?;

        read_bounded_secret_file(file, filename, max_bytes)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Deterministic, path-safe filename for a secret reference.
pub(super) fn entry_filename(reference: &str) -> String {
    let digest = Sha256::digest(reference.as_bytes());
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

fn validate_single_filename_component(filename: &str) -> Result<(), String> {
    if filename.is_empty()
        || filename.contains('\0')
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains(':')
    {
        return Err(format!(
            "secret filename `{filename}` must be a single filename without path separators or stream syntax"
        ));
    }
    let mut components = Path::new(filename).components();
    if !matches!(components.next(), Some(Component::Normal(_))) || components.next().is_some() {
        return Err(format!(
            "secret filename `{filename}` must be a single filename component"
        ));
    }
    Ok(())
}

fn read_bounded_secret_file(
    file: File,
    label: &str,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut buffer = Zeroizing::new(Vec::new());
    let mut reader = file.take((max_bytes + 1) as u64);
    reader
        .read_to_end(&mut buffer)
        .map_err(|error| format!("failed to read private secret file for `{label}`: {error}"))?;
    if buffer.len() > max_bytes {
        return Err(format!(
            "private secret file for `{label}` exceeds the {max_bytes}-byte limit"
        ));
    }
    Ok(buffer)
}

#[cfg(not(unix))]
fn verify_existing_ancestors_for_create(path: &Path) -> Result<(), String> {
    let absolute = path::absolute(path).map_err(|error| {
        format!(
            "failed to resolve secret store path `{}`: {error}",
            path.display()
        )
    })?;
    let mut existing = absolute.parent();
    while let Some(candidate) = existing {
        if candidate.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(candidate) {
            Ok(_) => {
                let _ = verify_and_pin_ancestors_of_dir(candidate)?;
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                existing = candidate.parent();
            }
            Err(error) => {
                return Err(format!(
                    "failed to inspect secret store ancestor `{}`: {error}",
                    candidate.display()
                ));
            }
        }
    }
    Ok(())
}

/// Descend from `/` via verified `openat` handles and create any missing components (including the
/// final target directory) directly via `mkdirat` on each pinned parent descriptor so directory
/// creation never drops and re-walks the path.
#[cfg(unix)]
fn unix_ensure_verified_target_dir(target: &Path) -> Result<(File, File), String> {
    let absolute = path::absolute(target).map_err(|error| {
        format!(
            "failed to resolve secret store path `{}`: {error}",
            target.display()
        )
    })?;
    let parent = absolute
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| {
            format!(
                "secret store path `{}` must not be a filesystem root",
                absolute.display()
            )
        })?;
    let final_name = absolute.file_name().ok_or_else(|| {
        format!(
            "secret store path `{}` must have a final directory name",
            absolute.display()
        )
    })?;

    let uid = unsafe { libc::geteuid() };
    let mut current = open_directory_no_follow(Path::new("/")).map_err(|error| {
        format!("failed to open `/` while preparing secret store directories: {error}")
    })?;
    let mut private_boundary = verify_unix_dir_fd_authority(&current, Path::new("/"), false, uid)?;

    let mut pending = VecDeque::<OsString>::new();
    for component in parent.components() {
        match component {
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
            Component::ParentDir => pending.push_back(OsString::from("..")),
            Component::Normal(part) => pending.push_back(part.to_os_string()),
        }
    }

    let mut symlink_hops = 0usize;
    while let Some(part) = pending.pop_front() {
        if part == ".." {
            let c_dotdot = CString::new("..").expect("static dotdot");
            let next = unix_open_subdir_fd(&current, &c_dotdot).map_err(|error| {
                format!(
                    "failed to traverse parent component while preparing `{}`: {error}",
                    absolute.display()
                )
            })?;
            private_boundary = verify_unix_dir_fd_authority(&next, Path::new(".."), false, uid)?;
            current = next;
            continue;
        }

        let c_name = CString::new(part.as_bytes()).map_err(|_| {
            format!(
                "secret store ancestor component in `{}` contains NUL",
                absolute.display()
            )
        })?;
        let mut stat: libc::stat = unsafe { mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(
                current.as_raw_fd(),
                c_name.as_ptr(),
                &mut stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::NotFound {
                return Err(format!(
                    "failed to inspect secret store ancestor `{}` in `{}`: {err}",
                    Path::new(&part).display(),
                    absolute.display()
                ));
            }
            let created = unsafe { libc::mkdirat(current.as_raw_fd(), c_name.as_ptr(), 0o700) };
            let actually_created = if created == 0 {
                true
            } else {
                let mk_err = io::Error::last_os_error();
                if mk_err.kind() != io::ErrorKind::AlreadyExists {
                    return Err(format!(
                        "failed to create secret store ancestor `{}` for `{}`: {mk_err}",
                        Path::new(&part).display(),
                        absolute.display()
                    ));
                }
                false
            };
            let next = unix_open_subdir_fd(&current, &c_name).map_err(|error| {
                format!(
                    "failed to open created secret store ancestor `{}` for `{}`: {error}",
                    Path::new(&part).display(),
                    absolute.display()
                )
            })?;
            if actually_created
                && let Err(error) = private_file::harden(&next, true)
                    .and_then(|()| next.sync_all())
                    .and_then(|()| current.sync_all())
            {
                drop(next);
                unsafe {
                    libc::unlinkat(current.as_raw_fd(), c_name.as_ptr(), libc::AT_REMOVEDIR);
                }
                return Err(format!(
                    "failed to finalize secret store ancestor `{}` for `{}`: {error}",
                    Path::new(&part).display(),
                    absolute.display()
                ));
            }
            private_boundary =
                verify_unix_dir_fd_authority(&next, Path::new(&part), private_boundary, uid)?;
            current = next;
            continue;
        }

        match stat.st_mode & libc::S_IFMT {
            libc::S_IFLNK => {
                if symlink_hops >= MAX_SYMLINK_HOPS {
                    return Err(format!(
                        "too many symlink hops while preparing secret store ancestor `{}`",
                        absolute.display()
                    ));
                }
                symlink_hops += 1;
                if stat.st_uid != uid && stat.st_uid != 0 {
                    return Err(format!(
                        "secret store ancestor symlink `{}` is owned by another account",
                        Path::new(&part).display()
                    ));
                }
                let link_target = unix_readlinkat(&current, &c_name).map_err(|error| {
                    format!(
                        "failed to read secret store ancestor symlink `{}`: {error}",
                        Path::new(&part).display()
                    )
                })?;
                if link_target.is_absolute() {
                    current = open_directory_no_follow(Path::new("/")).map_err(|error| {
                        format!(
                            "failed to open `/` while resolving secret store ancestor symlink: {error}"
                        )
                    })?;
                    private_boundary =
                        verify_unix_dir_fd_authority(&current, Path::new("/"), false, uid)?;
                }
                let link_components: Vec<OsString> = link_target
                    .components()
                    .filter_map(|component| match component {
                        Component::RootDir | Component::CurDir | Component::Prefix(_) => None,
                        Component::ParentDir => Some(OsString::from("..")),
                        Component::Normal(name) => Some(name.to_os_string()),
                    })
                    .collect();
                for name in link_components.into_iter().rev() {
                    pending.push_front(name);
                }
            }
            libc::S_IFDIR => {
                let next = unix_open_subdir_fd(&current, &c_name).map_err(|error| {
                    format!(
                        "failed to open secret store ancestor `{}` in `{}`: {error}",
                        Path::new(&part).display(),
                        absolute.display()
                    )
                })?;
                private_boundary =
                    verify_unix_dir_fd_authority(&next, Path::new(&part), private_boundary, uid)?;
                current = next;
            }
            _ => {
                return Err(format!(
                    "secret store ancestor `{}` in `{}` is not a directory",
                    Path::new(&part).display(),
                    absolute.display()
                ));
            }
        }
    }

    // Create or open the final target directory directly inside the verified parent descriptor.
    let target_dir = unix_ensure_subdir(&current, parent, final_name)?;
    Ok((current, target_dir))
}

#[cfg(unix)]
fn unix_open_verified_target_dir(target: &Path) -> Result<(File, File), String> {
    let absolute = path::absolute(target).map_err(|error| {
        format!(
            "failed to resolve secret store path `{}`: {error}",
            target.display()
        )
    })?;
    let parent = absolute
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| {
            format!(
                "secret store path `{}` must not be a filesystem root",
                absolute.display()
            )
        })?;
    let name = absolute.file_name().ok_or_else(|| {
        format!(
            "secret store path `{}` must have a final directory name",
            absolute.display()
        )
    })?;
    let c_name = CString::new(name.as_bytes()).map_err(|_| {
        format!(
            "secret store directory name in `{}` contains NUL",
            absolute.display()
        )
    })?;
    let parent_fd = unix_open_verified_dir_chain(parent)?;
    let target_fd = unix_open_subdir_fd(&parent_fd, &c_name).map_err(|error| {
        format!(
            "failed to open secret store directory `{}`: {error}",
            absolute.display()
        )
    })?;
    Ok((parent_fd, target_fd))
}

/// Descend every Unix directory component from `/` using `openat(..., O_NOFOLLOW)`, verifying
/// directory authority before inspecting or following any intermediate symlink so a symlink
/// inside a writable non-sticky lexical ancestor can never bypass ancestor checks.
#[cfg(unix)]
fn unix_open_verified_dir_chain(path: &Path) -> Result<File, String> {
    let absolute = path::absolute(path).map_err(|error| {
        format!(
            "failed to resolve secret store path `{}`: {error}",
            path.display()
        )
    })?;
    let uid = unsafe { libc::geteuid() };
    let mut current = open_directory_no_follow(Path::new("/")).map_err(|error| {
        format!("failed to open `/` while verifying secret store ancestors: {error}")
    })?;
    let mut private_boundary = verify_unix_dir_fd_authority(&current, Path::new("/"), false, uid)?;

    let mut pending = VecDeque::<OsString>::new();
    for component in absolute.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => pending.push_back(OsString::from("..")),
            Component::Normal(part) => pending.push_back(part.to_os_string()),
            Component::Prefix(_) => {}
        }
    }

    let mut symlink_hops = 0usize;
    while let Some(part) = pending.pop_front() {
        if part == ".." {
            let c_dotdot = CString::new("..").expect("static dotdot");
            let next = unix_open_subdir_fd(&current, &c_dotdot).map_err(|error| {
                format!(
                    "failed to traverse parent component while verifying `{}`: {error}",
                    absolute.display()
                )
            })?;
            private_boundary = verify_unix_dir_fd_authority(&next, Path::new(".."), false, uid)?;
            current = next;
            continue;
        }

        let c_name = CString::new(part.as_bytes()).map_err(|_| {
            format!(
                "secret store ancestor component in `{}` contains NUL",
                absolute.display()
            )
        })?;
        let mut stat: libc::stat = unsafe { mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(
                current.as_raw_fd(),
                c_name.as_ptr(),
                &mut stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            return Err(format!(
                "failed to inspect secret store ancestor `{}` in `{}`: {}",
                Path::new(&part).display(),
                absolute.display(),
                io::Error::last_os_error()
            ));
        }

        match stat.st_mode & libc::S_IFMT {
            libc::S_IFLNK => {
                if symlink_hops >= MAX_SYMLINK_HOPS {
                    return Err(format!(
                        "too many symlink hops while verifying secret store ancestor `{}`",
                        absolute.display()
                    ));
                }
                symlink_hops += 1;
                if stat.st_uid != uid && stat.st_uid != 0 {
                    return Err(format!(
                        "secret store ancestor symlink `{}` is owned by another account",
                        Path::new(&part).display()
                    ));
                }
                let link_target = unix_readlinkat(&current, &c_name).map_err(|error| {
                    format!(
                        "failed to read secret store ancestor symlink `{}`: {error}",
                        Path::new(&part).display()
                    )
                })?;
                if link_target.is_absolute() {
                    current = open_directory_no_follow(Path::new("/")).map_err(|error| {
                        format!(
                            "failed to open `/` while resolving secret store ancestor symlink: {error}"
                        )
                    })?;
                    private_boundary =
                        verify_unix_dir_fd_authority(&current, Path::new("/"), false, uid)?;
                }
                let link_components: Vec<OsString> = link_target
                    .components()
                    .filter_map(|component| match component {
                        Component::RootDir | Component::CurDir | Component::Prefix(_) => None,
                        Component::ParentDir => Some(OsString::from("..")),
                        Component::Normal(name) => Some(name.to_os_string()),
                    })
                    .collect();
                for name in link_components.into_iter().rev() {
                    pending.push_front(name);
                }
            }
            libc::S_IFDIR => {
                let next = unix_open_subdir_fd(&current, &c_name).map_err(|error| {
                    format!(
                        "failed to open secret store ancestor `{}` in `{}`: {error}",
                        Path::new(&part).display(),
                        absolute.display()
                    )
                })?;
                private_boundary =
                    verify_unix_dir_fd_authority(&next, Path::new(&part), private_boundary, uid)?;
                current = next;
            }
            _ => {
                return Err(format!(
                    "secret store ancestor `{}` in `{}` is not a directory",
                    Path::new(&part).display(),
                    absolute.display()
                ));
            }
        }
    }

    Ok(current)
}

#[cfg(unix)]
fn verify_unix_dir_fd_authority(
    dir: &File,
    label: &Path,
    private_boundary: bool,
    uid: libc::uid_t,
) -> Result<bool, String> {
    let metadata = dir.metadata().map_err(|error| {
        format!(
            "failed to inspect secret store ancestor `{}`: {error}",
            label.display()
        )
    })?;
    let trusted_owner = metadata.uid() == uid || metadata.uid() == 0;
    if !metadata.is_dir()
        || !trusted_owner
        || (!private_boundary && metadata.mode() & 0o022 != 0 && metadata.mode() & 0o1000 == 0)
    {
        return Err(format!(
            "secret store ancestor `{}` permits path substitution; use a storage root protected from other accounts",
            label.display()
        ));
    }
    Ok(private_boundary || (metadata.uid() == uid && metadata.mode() & 0o077 == 0))
}

#[cfg(unix)]
fn unix_readlinkat(dir: &File, c_name: &CString) -> io::Result<PathBuf> {
    let mut buf = vec![0u8; 256];
    loop {
        let len = unsafe {
            libc::readlinkat(
                dir.as_raw_fd(),
                c_name.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        if len < 0 {
            return Err(io::Error::last_os_error());
        }
        let len = len as usize;
        if len < buf.len() {
            buf.truncate(len);
            return Ok(PathBuf::from(OsString::from_vec(buf)));
        }
        if buf.len() >= 64 * 1024 {
            return Err(io::Error::other("symlink target exceeds path limit"));
        }
        buf.resize(buf.len() * 2, 0);
    }
}

#[cfg(not(unix))]
fn verify_and_pin_ancestors(target: &Path) -> Result<(PathBuf, Vec<File>), String> {
    let absolute = path::absolute(target).map_err(|error| {
        format!(
            "failed to resolve secret store path `{}`: {error}",
            target.display()
        )
    })?;
    let parent = absolute
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| {
            format!(
                "secret store path `{}` must not be a filesystem root",
                absolute.display()
            )
        })?;
    let name = absolute.file_name().ok_or_else(|| {
        format!(
            "secret store path `{}` must have a final directory name",
            absolute.display()
        )
    })?;
    let (canonical_parent, pins) = verify_and_pin_ancestors_of_dir(parent)?;
    Ok((canonical_parent.join(name), pins))
}

#[cfg(not(unix))]
fn verify_and_pin_ancestors_of_dir(parent: &Path) -> Result<(PathBuf, Vec<File>), String> {
    let canonical_parent = fs::canonicalize(parent).map_err(|error| {
        format!(
            "failed to canonicalize secret store parent `{}`: {error}",
            parent.display()
        )
    })?;

    #[cfg(windows)]
    {
        let pins = pin_and_verify_windows_ancestors(&canonical_parent)?;
        Ok((canonical_parent, pins))
    }
    #[cfg(not(windows))]
    {
        Ok((canonical_parent, Vec::new()))
    }
}

#[cfg(windows)]
fn pin_and_verify_windows_ancestors(path: &Path) -> Result<Vec<File>, String> {
    let mut chain: Vec<_> = path.ancestors().collect();
    chain.reverse();
    let mut pins = Vec::with_capacity(chain.len());
    for ancestor in chain {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        let handle = open_directory_no_follow(ancestor).map_err(|error| {
            format!(
                "failed to pin secret store ancestor `{}`: {error}",
                ancestor.display()
            )
        })?;
        private_file::verify_ancestor(&handle).map_err(|error| {
            format!(
                "secret store ancestor `{}` failed authority check: {error}",
                ancestor.display()
            )
        })?;
        pins.push(handle);
    }
    Ok(pins)
}

fn verify_directory_not_world_or_group_writable(dir: &File, path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        let metadata = dir.metadata().map_err(|error| {
            format!(
                "failed to inspect secret directory `{}`: {error}",
                path.display()
            )
        })?;
        let uid = unsafe { libc::geteuid() };
        if metadata.uid() != uid && metadata.uid() != 0 {
            return Err(format!(
                "secret directory `{}` is owned by another account",
                path.display()
            ));
        }
        if metadata.mode() & 0o022 != 0 {
            return Err(format!(
                "secret directory `{}` permits untrusted writers; restrict its permissions",
                path.display()
            ));
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        private_file::verify_ancestor(dir).map_err(|error| {
            format!(
                "secret directory `{}` failed authority check: {error}",
                path.display()
            )
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (dir, path);
        Ok(())
    }
}

/// Returns `Ok(true)` if `path` exists as a real directory, `Ok(false)` if absent, or `Err`
/// if it is a symlink, reparse point, or non-directory.
fn verify_existing_dir(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || is_reparse_point(&metadata) {
                return Err(format!(
                    "secret store path `{}` must not be a symlink or reparse point",
                    path.display()
                ));
            }
            if !metadata.is_dir() {
                return Err(format!(
                    "secret store path `{}` is not a directory",
                    path.display()
                ));
            }
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!(
            "failed to inspect secret store directory `{}`: {error}",
            path.display()
        )),
    }
}

#[cfg(not(unix))]
fn open_verified_dir(path: &Path, publication_parent: bool) -> Result<File, String> {
    let dir = open_directory_no_follow(path).map_err(|error| {
        format!(
            "failed to open secret store directory `{}`: {error}",
            path.display()
        )
    })?;
    private_file::verify(&dir).map_err(|error| {
        format!(
            "secret store directory `{}` failed permission check: {error}",
            path.display()
        )
    })?;

    #[cfg(windows)]
    if publication_parent {
        private_file::verify_publication_parent(&dir).map_err(|error| {
            format!(
                "secret store directory `{}` failed publication authority check: {error}",
                path.display()
            )
        })?;
    }
    #[cfg(not(windows))]
    let _ = publication_parent;
    Ok(dir)
}

fn open_directory_no_follow(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        options.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        // Request FILE_LIST_DIRECTORY alongside metadata access and omit FILE_SHARE_DELETE so
        // Windows denies renaming, deleting, or junction-swapping this directory while pinned.
        options
            .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_dir() || is_reparse_point(&metadata) {
        return Err(io::Error::other(
            "secret store path must be a real directory",
        ));
    }

    Ok(file)
}

#[cfg(not(unix))]
fn open_regular_no_follow(path: &Path) -> io::Result<Option<File>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        options
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || is_reparse_point(&metadata) {
        return Err(io::Error::other(
            "secret store entry must be a regular file",
        ));
    }
    #[cfg(windows)]
    verify_windows_single_link_regular(&file)?;

    Ok(Some(file))
}

#[cfg(windows)]
fn verify_windows_single_link_regular(file: &File) -> io::Result<()> {
    let mut info = mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let info = unsafe { info.assume_init() };
    if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || info.nNumberOfLinks != 1
    {
        return Err(io::Error::other(
            "secret store entry must be a single-link regular file",
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn windows_move_no_replace(tmp_path: &Path, target: &Path) -> io::Result<bool> {
    let mut src: Vec<u16> = tmp_path.as_os_str().encode_wide().collect();
    src.push(0);
    let mut dst: Vec<u16> = target.as_os_str().encode_wide().collect();
    dst.push(0);
    // Flags = 0 omits MOVEFILE_REPLACE_EXISTING so Windows fails atomically if `target` exists.
    let ok = unsafe { MoveFileExW(src.as_ptr(), dst.as_ptr(), 0) };
    if ok != 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if matches!(
        error.raw_os_error().map(|code| code as u32),
        Some(ERROR_ALREADY_EXISTS | ERROR_FILE_EXISTS)
    ) {
        return Ok(false);
    }
    Err(error)
}

#[cfg(windows)]
fn windows_remove_verified_regular(path: &Path, reference: &str) -> Result<(), String> {
    let file = match OpenOptions::new()
        .access_mode(DELETE | FILE_READ_ATTRIBUTES | READ_CONTROL)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(format!(
                "failed to open private secret file for removal `{reference}`: {error}"
            ));
        }
    };
    verify_windows_single_link_regular(&file).map_err(|error| {
        format!("secret store entry for `{reference}` failed verification before removal: {error}")
    })?;
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&disposition as *const FILE_DISPOSITION_INFO).cast(),
            mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(format!(
            "failed to remove private secret file for `{reference}`: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn reject_existing_non_regular_file(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || is_reparse_point(&metadata) {
                return Err(format!(
                    "secret store entry `{}` must not be a symlink or reparse point",
                    path.display()
                ));
            }
            if !metadata.is_file() {
                return Err(format!(
                    "secret store entry `{}` is not a regular file",
                    path.display()
                ));
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "failed to inspect secret store entry `{}`: {error}",
            path.display()
        )),
    }
}

fn is_reparse_point(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        metadata.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        let _ = metadata;
        false
    }
}

#[cfg(unix)]
fn unix_ensure_subdir(root_dir: &File, secrets_dir: &Path, subdir: &OsStr) -> Result<File, String> {
    let display = secrets_dir.join(subdir);
    let c_name = CString::new(subdir.as_bytes()).map_err(|_| {
        format!(
            "invalid secret store directory name `{}`",
            display.display()
        )
    })?;
    let created = unsafe { libc::mkdirat(root_dir.as_raw_fd(), c_name.as_ptr(), 0o700) };
    if created == 0 {
        let dir = unix_open_subdir_fd(root_dir, &c_name).map_err(|error| {
            format!(
                "failed to open created secret store directory `{}`: {error}",
                display.display()
            )
        })?;
        if let Err(error) = private_file::harden(&dir, true)
            .and_then(|()| dir.sync_all())
            .and_then(|()| root_dir.sync_all())
        {
            drop(dir);
            unsafe {
                libc::unlinkat(root_dir.as_raw_fd(), c_name.as_ptr(), libc::AT_REMOVEDIR);
            }
            return Err(format!(
                "failed to finalize secret store directory `{}`: {error}",
                display.display()
            ));
        }

        return Ok(dir);
    }

    let err = io::Error::last_os_error();
    if err.kind() != io::ErrorKind::AlreadyExists {
        return Err(format!(
            "failed to create secret store directory `{}`: {err}",
            display.display()
        ));
    }

    let dir = unix_open_subdir_fd(root_dir, &c_name).map_err(|error| {
        format!(
            "failed to open secret store directory `{}`: {error}",
            display.display()
        )
    })?;
    private_file::verify(&dir).map_err(|error| {
        format!(
            "secret store directory `{}` failed permission check: {error}",
            display.display()
        )
    })?;

    Ok(dir)
}

#[cfg(unix)]
fn unix_open_existing_subdir(
    root_dir: &File,
    secrets_dir: &Path,
    subdir: &str,
) -> Result<Option<File>, String> {
    let c_name = unix_c_string(subdir)?;
    let display = secrets_dir.join(subdir);
    let dir = match unix_open_subdir_fd(root_dir, &c_name) {
        Ok(dir) => dir,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(format!(
                "failed to open secret store directory `{}`: {error}",
                display.display()
            ));
        }
    };
    private_file::verify(&dir).map_err(|error| {
        format!(
            "secret store directory `{}` failed permission check: {error}",
            display.display()
        )
    })?;

    Ok(Some(dir))
}

#[cfg(unix)]
fn unix_set_in_dir(
    ns_dir: &File,
    target_name: &str,
    tmp_name: &str,
    reference: &str,
    value: &[u8],
    replace: bool,
) -> Result<bool, String> {
    let c_target = unix_c_string(target_name)?;
    let c_tmp = unix_c_string(tmp_name)?;
    unix_reject_non_regular_at(ns_dir, &c_target, reference)?;

    let fd = unsafe {
        libc::openat(
            ns_dir.as_raw_fd(),
            c_tmp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(format!(
            "failed to create private secret file for `{reference}`: {}",
            io::Error::last_os_error()
        ));
    }

    let mut file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let write_result = (|| -> io::Result<()> {
        private_file::harden(&file, false)?;
        file.write_all(value)?;
        file.sync_all()?;
        private_file::verify(&file)?;
        Ok(())
    })();
    drop(file);

    if let Err(error) = write_result {
        unsafe {
            libc::unlinkat(ns_dir.as_raw_fd(), c_tmp.as_ptr(), 0);
        }
        return Err(format!(
            "failed to write private secret file for `{reference}`: {error}"
        ));
    }

    if replace {
        let renamed = unsafe {
            libc::renameat(
                ns_dir.as_raw_fd(),
                c_tmp.as_ptr(),
                ns_dir.as_raw_fd(),
                c_target.as_ptr(),
            )
        };
        if renamed != 0 {
            let error = io::Error::last_os_error();
            unsafe {
                libc::unlinkat(ns_dir.as_raw_fd(), c_tmp.as_ptr(), 0);
            }
            return Err(format!(
                "failed to publish private secret file for `{reference}`: {error}"
            ));
        }
    } else {
        // Atomic create-if-absent without a two-link window on macOS/Linux.
        let published = unix_publish_no_replace(ns_dir, &c_tmp, &c_target, reference)?;
        if !published {
            return Ok(false);
        }
    }

    ns_dir.sync_all().map_err(|error| {
        format!("failed to sync secret store directory for `{reference}`: {error}")
    })?;

    Ok(true)
}

#[cfg(unix)]
fn unix_unlink_temp_checked(ns_dir: &File, c_tmp: &CString, reference: &str) -> Result<(), String> {
    let rc = unsafe { libc::unlinkat(ns_dir.as_raw_fd(), c_tmp.as_ptr(), 0) };
    if rc == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::NotFound {
        return Ok(());
    }
    Err(format!(
        "failed to remove temporary private secret file for `{reference}`: {error}"
    ))
}

#[cfg(unix)]
fn unix_publish_no_replace(
    ns_dir: &File,
    c_tmp: &CString,
    c_target: &CString,
    reference: &str,
) -> Result<bool, String> {
    #[cfg(target_os = "macos")]
    {
        let rc = unsafe {
            libc::renameatx_np(
                ns_dir.as_raw_fd(),
                c_tmp.as_ptr(),
                ns_dir.as_raw_fd(),
                c_target.as_ptr(),
                libc::RENAME_EXCL,
            )
        };
        if rc == 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        let cleanup = unix_unlink_temp_checked(ns_dir, c_tmp, reference);
        if error.kind() == io::ErrorKind::AlreadyExists {
            cleanup?;
            return Ok(false);
        }
        Err(format!(
            "failed to publish private secret file for `{reference}`: {error}"
        ))
    }

    #[cfg(target_os = "linux")]
    {
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                ns_dir.as_raw_fd(),
                c_tmp.as_ptr(),
                ns_dir.as_raw_fd(),
                c_target.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if rc == 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::AlreadyExists {
            unix_unlink_temp_checked(ns_dir, c_tmp, reference)?;
            return Ok(false);
        }
        if error.raw_os_error() != Some(libc::ENOSYS) && error.raw_os_error() != Some(libc::EINVAL)
        {
            let _ = unix_unlink_temp_checked(ns_dir, c_tmp, reference);
            return Err(format!(
                "failed to publish private secret file for `{reference}`: {error}"
            ));
        }
    }

    // Fallback for Unix filesystems without atomic rename-noreplace: capture `linkat`'s errno
    // before unlinking the temp name and report unlink failures explicitly on both success and
    // conflict paths.
    #[cfg(not(target_os = "macos"))]
    {
        let linked = unsafe {
            libc::linkat(
                ns_dir.as_raw_fd(),
                c_tmp.as_ptr(),
                ns_dir.as_raw_fd(),
                c_target.as_ptr(),
                0,
            )
        };
        let link_error = (linked != 0).then(io::Error::last_os_error);
        let cleanup = unix_unlink_temp_checked(ns_dir, c_tmp, reference);

        if let Some(error) = link_error {
            if error.kind() == io::ErrorKind::AlreadyExists {
                cleanup?;
                return Ok(false);
            }
            return Err(format!(
                "failed to publish private secret file for `{reference}`: {error}"
            ));
        }
        cleanup?;
        Ok(true)
    }
}

#[cfg(unix)]
fn unix_open_regular_in_dir(ns_dir: &File, target_name: &str) -> io::Result<Option<File>> {
    let c_target = CString::new(target_name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid entry filename"))?;
    let fd = unsafe {
        libc::openat(
            ns_dir.as_raw_fd(),
            c_target.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(err);
    }

    let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(io::Error::other(
            "secret store entry must be a single-link regular file",
        ));
    }

    Ok(Some(file))
}

#[cfg(unix)]
fn unix_remove_in_dir(ns_dir: &File, target_name: &str, reference: &str) -> Result<(), String> {
    let c_target = unix_c_string(target_name)?;
    if !unix_reject_non_regular_at(ns_dir, &c_target, reference)? {
        return Ok(());
    }

    let removed = unsafe { libc::unlinkat(ns_dir.as_raw_fd(), c_target.as_ptr(), 0) };
    if removed != 0 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::NotFound {
            return Err(format!(
                "failed to remove private secret file for `{reference}`: {err}"
            ));
        }
    }

    Ok(())
}

#[cfg(unix)]
fn unix_open_subdir_fd(root_dir: &File, c_name: &CString) -> io::Result<File> {
    let fd = unsafe {
        libc::openat(
            root_dir.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let dir = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    if !dir.metadata()?.is_dir() {
        return Err(io::Error::other(
            "secret store path must be a real directory",
        ));
    }

    Ok(dir)
}

/// Returns `Ok(true)` if the entry exists as a regular file, `Ok(false)` if absent, or `Err`
/// if it is a symlink or non-regular file.
#[cfg(unix)]
fn unix_reject_non_regular_at(
    ns_dir: &File,
    c_name: &CString,
    reference: &str,
) -> Result<bool, String> {
    let mut stat: libc::stat = unsafe { mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(
            ns_dir.as_raw_fd(),
            c_name.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound {
            return Ok(false);
        }
        return Err(format!(
            "failed to inspect secret store entry for `{reference}`: {err}"
        ));
    }
    if (stat.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(format!(
            "secret store entry for `{reference}` must be a regular file (not a symlink or directory)"
        ));
    }

    Ok(true)
}

#[cfg(unix)]
fn unix_c_string(name: &str) -> Result<CString, String> {
    CString::new(name).map_err(|_| format!("invalid secret store filename `{name}`"))
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::{FileSecretStore, MAX_SECRET_BYTES, entry_filename};
    use crate::secret_store::backend::SecretNamespace;

    #[test]
    fn round_trips_and_separates_user_and_managed_namespaces() {
        let dir = tempfile::tempdir().unwrap();
        let secrets_dir = dir.path().join("secrets");
        let store = FileSecretStore::new(secrets_dir.clone());

        assert!(
            store
                .get(SecretNamespace::User, "shared-key")
                .unwrap()
                .is_none()
        );

        store
            .set(SecretNamespace::User, "shared-key", b"user-val")
            .unwrap();
        store
            .set(SecretNamespace::Managed, "shared-key", b"managed-val")
            .unwrap();

        assert_eq!(
            store
                .get(SecretNamespace::User, "shared-key")
                .unwrap()
                .unwrap()
                .as_slice(),
            b"user-val"
        );
        assert_eq!(
            store
                .get(SecretNamespace::Managed, "shared-key")
                .unwrap()
                .unwrap()
                .as_slice(),
            b"managed-val"
        );

        store
            .set(SecretNamespace::User, "shared-key", b"updated-user-val")
            .unwrap();
        assert_eq!(
            store
                .get(SecretNamespace::User, "shared-key")
                .unwrap()
                .unwrap()
                .as_slice(),
            b"updated-user-val"
        );

        #[cfg(unix)]
        {
            let root_mode = fs::metadata(&secrets_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(root_mode, 0o700);
            let user_dir_mode = fs::metadata(secrets_dir.join("user"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(user_dir_mode, 0o700);
            let file_mode =
                fs::metadata(secrets_dir.join("user").join(entry_filename("shared-key")))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
            assert_eq!(file_mode, 0o600);
        }

        store.remove(SecretNamespace::User, "shared-key").unwrap();
        store.remove(SecretNamespace::User, "shared-key").unwrap();
        assert!(
            store
                .get(SecretNamespace::User, "shared-key")
                .unwrap()
                .is_none()
        );
        assert_eq!(
            store
                .get(SecretNamespace::Managed, "shared-key")
                .unwrap()
                .unwrap()
                .as_slice(),
            b"managed-val"
        );
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinks_permissive_parent_dirs_and_world_readable_files() {
        let dir = tempfile::tempdir().unwrap();
        let secrets_dir = dir.path().join("secrets");
        let store = FileSecretStore::new(secrets_dir.clone());
        let outside = dir.path().join("outside");
        fs::write(&outside, b"should-never-read").unwrap();

        store.set(SecretNamespace::User, "k", b"v").unwrap();
        let target = secrets_dir.join("user").join(entry_filename("k"));

        // Permissive parent $MSB_HOME/secrets directory must be rejected for read, write, and remove.
        fs::set_permissions(&secrets_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            store
                .get(SecretNamespace::User, "k")
                .unwrap_err()
                .contains("permission check")
        );
        assert!(
            store
                .set(SecretNamespace::User, "k", b"v2")
                .unwrap_err()
                .contains("permission check")
        );
        assert!(
            store
                .remove(SecretNamespace::User, "k")
                .unwrap_err()
                .contains("permission check")
        );
        fs::set_permissions(&secrets_dir, fs::Permissions::from_mode(0o700)).unwrap();

        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        let err = store.get(SecretNamespace::User, "k").unwrap_err();
        assert!(err.contains("permission check"), "{err}");

        fs::remove_file(&target).unwrap();
        symlink(&outside, &target).unwrap();
        assert!(store.get(SecretNamespace::User, "k").is_err());
        assert!(store.set(SecretNamespace::User, "k", b"x").is_err());
        assert!(store.remove(SecretNamespace::User, "k").is_err());

        let symlinked_root = dir.path().join("linked-secrets");
        symlink(&secrets_dir, &symlinked_root).unwrap();
        let symlinked_store = FileSecretStore::new(symlinked_root);
        assert!(symlinked_store.get(SecretNamespace::User, "k").is_err());
        assert!(
            symlinked_store
                .set(SecretNamespace::User, "k", b"x")
                .is_err()
        );
    }

    #[test]
    fn rejects_oversized_values_without_overwriting_existing_entry() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileSecretStore::new(dir.path().join("secrets"));

        store
            .set(SecretNamespace::User, "api-key", b"working")
            .unwrap();

        let oversized = vec![b'a'; MAX_SECRET_BYTES + 1];
        let err = store
            .set(SecretNamespace::User, "api-key", &oversized)
            .unwrap_err();
        assert!(err.contains("exceeds maximum size"), "{err}");

        assert_eq!(
            store
                .get(SecretNamespace::User, "api-key")
                .unwrap()
                .unwrap()
                .as_slice(),
            b"working"
        );
    }

    #[cfg(unix)]
    #[test]
    fn refuses_hardlinked_entries_and_world_writable_non_sticky_ancestors() {
        let dir = tempfile::tempdir().unwrap();
        let secrets_dir = dir.path().join("secrets");
        let store = FileSecretStore::new(secrets_dir.clone());
        store.set(SecretNamespace::User, "hl", b"secret").unwrap();

        // A hard-linked alias of a secret file must be rejected.
        let target = secrets_dir.join("user").join(entry_filename("hl"));
        let alias = dir.path().join("hardlink-alias");
        fs::hard_link(&target, &alias).unwrap();
        let err = store.get(SecretNamespace::User, "hl").unwrap_err();
        assert!(err.contains("single-link"), "{err}");
        fs::remove_file(&alias).unwrap();
        assert_eq!(
            store
                .get(SecretNamespace::User, "hl")
                .unwrap()
                .unwrap()
                .as_slice(),
            b"secret"
        );

        // A group/world-writable non-sticky ancestor outside a private boundary must be rejected,
        // including when a symlink inside that writable ancestor points to a private directory.
        let tmp_root = tempfile::tempdir_in("/tmp").unwrap();
        fs::set_permissions(tmp_root.path(), fs::Permissions::from_mode(0o777)).unwrap();
        let nested_secrets = tmp_root.path().join("child").join("secrets");
        let nested_store = FileSecretStore::new(nested_secrets);
        let err = nested_store
            .set(SecretNamespace::User, "k", b"v")
            .unwrap_err();
        assert!(err.contains("path substitution"), "{err}");

        let private_target = tempfile::tempdir().unwrap();
        let symlink_under_writable = tmp_root.path().join("hop");
        symlink(private_target.path(), &symlink_under_writable).unwrap();
        let linked_store = FileSecretStore::new(symlink_under_writable.join("secrets"));
        let err = linked_store
            .set(SecretNamespace::User, "k", b"v")
            .unwrap_err();
        assert!(err.contains("path substitution"), "{err}");

        // Atomic `set_if_absent` must never overwrite an existing entry.
        assert!(
            !store
                .set_if_absent(SecretNamespace::User, "hl", b"overwrite-attempt")
                .unwrap()
        );
        assert_eq!(
            store
                .get(SecretNamespace::User, "hl")
                .unwrap()
                .unwrap()
                .as_slice(),
            b"secret"
        );
        assert!(
            store
                .set_if_absent(SecretNamespace::User, "fresh-key", b"fresh-val")
                .unwrap()
        );
        assert_eq!(
            store
                .get(SecretNamespace::User, "fresh-key")
                .unwrap()
                .unwrap()
                .as_slice(),
            b"fresh-val"
        );
    }
}
