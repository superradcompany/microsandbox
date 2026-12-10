//! Opt-in owner-private file-backed secret store under `$MSB_HOME/secrets/{user,managed}/`.

#[cfg(unix)]
use std::ffi::CString;
#[cfg(any(test, feature = "local"))]
use std::io::Read;
#[cfg(unix)]
use std::mem;
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(all(unix, any(test, feature = "local")))]
use std::os::unix::fs::MetadataExt;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(windows)]
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::{
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

use microsandbox_utils::private_file;
use sha2::{Digest, Sha256};
#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::{GENERIC_READ, GENERIC_WRITE},
    Storage::FileSystem::WRITE_DAC,
};
#[cfg(any(test, feature = "local"))]
use zeroize::Zeroizing;

use super::backend::SecretNamespace;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Maximum secret entry size accepted when reading or writing on disk.
const MAX_SECRET_BYTES: usize = 1024 * 1024;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// File-backed secret store rooted under a local backend's `secrets/` directory.
#[derive(Debug, Clone)]
pub(crate) struct FileSecretStore {
    secrets_dir: PathBuf,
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
        if value.len() > MAX_SECRET_BYTES {
            return Err(format!(
                "secret `{reference}` exceeds maximum size of {MAX_SECRET_BYTES} bytes"
            ));
        }

        let (_root_dir, ns_dir) = self.ensure_verified_namespace_dir(namespace)?;
        let target_name = entry_filename(reference);
        let tmp_name = format!(".tmp.{:032x}", rand::random::<u128>());

        #[cfg(unix)]
        {
            unix_set_in_dir(&ns_dir, &target_name, &tmp_name, reference, value)
        }
        #[cfg(not(unix))]
        {
            let _ = &ns_dir;
            let ns_path = self.secrets_dir.join(namespace.subdir());
            let target = ns_path.join(&target_name);
            reject_existing_non_regular_file(&target)?;

            let tmp_path = ns_path.join(&tmp_name);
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
                private_file::harden(&file, false)?;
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

            if let Err(error) = fs::rename(&tmp_path, &target) {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!(
                    "failed to publish private secret file for `{reference}`: {error}"
                ));
            }

            Ok(())
        }
    }

    /// Returns true if a verified regular secret file exists for `(namespace, reference)` without
    /// creating directories or reading the secret bytes.
    #[cfg(any(test, feature = "local"))]
    pub(crate) fn contains(&self, namespace: SecretNamespace, reference: &str) -> bool {
        let Ok(Some((_root_dir, ns_dir))) = self.open_existing_verified_namespace_dir(namespace)
        else {
            return false;
        };
        let target_name = entry_filename(reference);

        #[cfg(unix)]
        {
            matches!(unix_open_regular_in_dir(&ns_dir, &target_name), Ok(Some(_)))
        }
        #[cfg(not(unix))]
        {
            let _ = &ns_dir;
            let target = self.secrets_dir.join(namespace.subdir()).join(&target_name);
            matches!(open_regular_no_follow(&target), Ok(Some(_)))
        }
    }

    /// Read `reference` from `secrets_dir/<namespace>/`, refusing symlinks and unsafe permissions.
    #[cfg(any(test, feature = "local"))]
    pub(crate) fn get(
        &self,
        namespace: SecretNamespace,
        reference: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
        let Some((_root_dir, ns_dir)) = self.open_existing_verified_namespace_dir(namespace)?
        else {
            return Ok(None);
        };
        let target_name = entry_filename(reference);

        #[cfg(unix)]
        let file = match unix_open_regular_in_dir(&ns_dir, &target_name) {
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
            let _ = &ns_dir;
            let target = self.secrets_dir.join(namespace.subdir()).join(&target_name);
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

        let mut buffer = Zeroizing::new(Vec::new());
        let mut reader = file.take((MAX_SECRET_BYTES + 1) as u64);
        reader.read_to_end(&mut buffer).map_err(|error| {
            format!("failed to read private secret file for `{reference}`: {error}")
        })?;
        if buffer.len() > MAX_SECRET_BYTES {
            return Err(format!(
                "private secret file for `{reference}` exceeds the {MAX_SECRET_BYTES}-byte limit"
            ));
        }

        Ok(Some(buffer))
    }

    /// Remove `reference` from `secrets_dir/<namespace>/`. Removing a missing entry succeeds.
    pub(crate) fn remove(&self, namespace: SecretNamespace, reference: &str) -> Result<(), String> {
        let Some((_root_dir, ns_dir)) = self.open_existing_verified_namespace_dir(namespace)?
        else {
            return Ok(());
        };
        let target_name = entry_filename(reference);

        #[cfg(unix)]
        {
            unix_remove_in_dir(&ns_dir, &target_name, reference)
        }
        #[cfg(not(unix))]
        {
            let _ = &ns_dir;
            let target = self.secrets_dir.join(namespace.subdir()).join(&target_name);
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
    ) -> Result<(File, File), String> {
        let created_root = !verify_existing_dir(&self.secrets_dir)?;
        if created_root {
            private_file::create_private_dir_all(&self.secrets_dir).map_err(|error| {
                format!(
                    "failed to create secrets directory `{}`: {error}",
                    self.secrets_dir.display()
                )
            })?;
        }

        let root_dir = open_verified_dir(&self.secrets_dir)?;
        #[cfg(unix)]
        if created_root {
            root_dir.sync_all().map_err(|error| {
                format!(
                    "failed to sync secrets directory `{}`: {error}",
                    self.secrets_dir.display()
                )
            })?;
            unix_sync_parent_dir(&self.secrets_dir)?;
        }

        #[cfg(unix)]
        {
            let ns_dir = unix_ensure_subdir(&root_dir, &self.secrets_dir, namespace.subdir())?;
            Ok((root_dir, ns_dir))
        }
        #[cfg(not(unix))]
        {
            let namespace_dir = self.secrets_dir.join(namespace.subdir());
            if !verify_existing_dir(&namespace_dir)? {
                private_file::create_private_dir_all(&namespace_dir).map_err(|error| {
                    format!(
                        "failed to create secret store directory `{}`: {error}",
                        namespace_dir.display()
                    )
                })?;
            }
            let ns_dir = open_verified_dir(&namespace_dir)?;
            Ok((root_dir, ns_dir))
        }
    }

    fn open_existing_verified_namespace_dir(
        &self,
        namespace: SecretNamespace,
    ) -> Result<Option<(File, File)>, String> {
        if !verify_existing_dir(&self.secrets_dir)? {
            return Ok(None);
        }

        let root_dir = open_verified_dir(&self.secrets_dir)?;

        #[cfg(unix)]
        {
            let Some(ns_dir) =
                unix_open_existing_subdir(&root_dir, &self.secrets_dir, namespace.subdir())?
            else {
                return Ok(None);
            };
            Ok(Some((root_dir, ns_dir)))
        }
        #[cfg(not(unix))]
        {
            let namespace_dir = self.secrets_dir.join(namespace.subdir());
            if !verify_existing_dir(&namespace_dir)? {
                return Ok(None);
            }
            let ns_dir = open_verified_dir(&namespace_dir)?;
            Ok(Some((root_dir, ns_dir)))
        }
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

fn open_verified_dir(path: &Path) -> Result<File, String> {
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
        options
            .access_mode(0x0002_0000 | 0x0000_0080)
            .share_mode(0x7)
            .custom_flags(0x0220_0000);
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

#[cfg(all(not(unix), any(test, feature = "local")))]
fn open_regular_no_follow(path: &Path) -> io::Result<Option<File>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        options.custom_flags(0x0020_0000);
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

    Ok(Some(file))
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
fn unix_ensure_subdir(root_dir: &File, secrets_dir: &Path, subdir: &str) -> Result<File, String> {
    let c_name = unix_c_string(subdir)?;
    let display = secrets_dir.join(subdir);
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
) -> Result<(), String> {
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

    ns_dir.sync_all().map_err(|error| {
        format!("failed to sync secret store directory for `{reference}`: {error}")
    })?;

    Ok(())
}

#[cfg(unix)]
fn unix_sync_parent_dir(path: &Path) -> Result<(), String> {
    let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    else {
        return Ok(());
    };

    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(parent)
        .map_err(|error| {
            format!(
                "failed to open parent directory `{}` for sync: {error}",
                parent.display()
            )
        })?;
    dir.sync_all().map_err(|error| {
        format!(
            "failed to sync parent directory `{}`: {error}",
            parent.display()
        )
    })
}

#[cfg(all(unix, any(test, feature = "local")))]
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
}
