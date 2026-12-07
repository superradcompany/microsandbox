//! Host-only, inode-pinned confinement evidence. Nothing here is inherited by a runtime.

use std::ffi::CStr;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const CGROUP2_MAGIC: u64 = 0x6367_7270;
const MAX_CONTROL_BYTES: u64 = 64 * 1024;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Durable confinement identity selected by the trusted host before spawning a run.
///
/// The paths are lookup coordinates only: every use reopens without following symlinks and
/// checks the recorded filesystem identity. Digests bind the separately verified launch plan.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JailRunRecord {
    /// Expected per-boot settings. Not applied evidence until authenticated activation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared_limits: Option<microsandbox_protocol::supervisor::JailLimitRequest>,
    /// Exact admitted launch plan digest.
    pub plan_digest: [u8; 32],
    /// Verified immutable runtime bundle digest.
    pub bundle_digest: [u8; 32],
    /// Runtime syscall policy digest.
    pub runtime_policy_digest: [u8; 32],
    /// Bootstrap syscall policy digest.
    pub bootstrap_policy_digest: [u8; 32],
    /// Host-only cgroup-v2 leaf path.
    pub cgroup_path: PathBuf,
    /// Filesystem device containing the admitted cgroup.
    pub cgroup_dev: u64,
    /// Exact cgroup directory inode.
    pub cgroup_ino: u64,
    /// Host-side empty mount staging directory, never the sandbox storage root.
    pub staging_path: PathBuf,
    /// Filesystem device containing the admitted staging directory.
    pub staging_dev: u64,
    /// Exact staging directory inode.
    pub staging_ino: u64,
    /// Separate broker mount namespace: only its exact empty staging inode may be retired.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker_staging: Option<(PathBuf, u64, u64)>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl JailRunRecord {
    /// Check both exact directories and the empty cgroup before storing launch authority.
    pub(crate) fn validate_prepared(&self) -> io::Result<()> {
        self.validate_shape()?;
        let group = self.open_group()?;
        if !group_empty(&group)? {
            return Err(invalid("prepared jail cgroup is populated"));
        }
        self.open_staging()?;
        if let Some((path, dev, ino)) = &self.broker_staging {
            open_directory(path, *dev, *ino)?;
        }
        Ok(())
    }

    pub(crate) fn validate_shape(&self) -> io::Result<()> {
        if [
            self.plan_digest,
            self.bundle_digest,
            self.runtime_policy_digest,
            self.bootstrap_policy_digest,
        ]
        .contains(&[0; 32])
            || self.cgroup_ino == 0
            || self.staging_ino == 0
            || self.cgroup_path == self.staging_path
        {
            return Err(invalid("incomplete jail ownership evidence"));
        }
        validate_path(&self.cgroup_path)?;
        if let Some((path, dev, ino)) = &self.broker_staging {
            validate_path(path)?;
            if *ino == 0
                || path == &self.staging_path
                || path == &self.cgroup_path
                || (*dev, *ino) == (self.staging_dev, self.staging_ino)
            {
                return Err(invalid("broker staging is not independent"));
            }
        }
        validate_path(&self.staging_path)
    }

    /// A clone-into-cgroup child must appear in this exact leaf before activation is permitted.
    pub(crate) fn verify_process(&self, pid: u32) -> io::Result<()> {
        let group = self.open_group()?;
        let members = read_control(&group, c"cgroup.procs")?;
        let mut found = false;
        for member in members.lines() {
            let member = member
                .parse::<u32>()
                .map_err(|_| invalid("invalid cgroup process list"))?;
            found |= member == pid;
        }
        if !found {
            return Err(invalid("admitted runtime is not in its exact cgroup"));
        }
        Ok(())
    }

    /// Recursive task emptiness, not a claim that exported memory backings have disappeared.
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> io::Result<bool> {
        group_empty(&self.open_group()?)
    }

    /// Recursive task emptiness when the caller has already verified that the committed runtime
    /// (and broker, if any) exited, or that startup failed before process commit.
    ///
    /// A vanished directory inside a verified cgroup-v2 mount (`CGROUP2_MAGIC`) proves kernel
    /// `cgroup_rmdir` succeeded, which Linux refuses with `EBUSY` while any task or descendant
    /// cgroup remains in that subtree. Missing paths outside cgroup-v2 still fail closed.
    pub(crate) fn is_empty_or_removed(&self) -> io::Result<bool> {
        match self.open_group_if_present()? {
            Some(group) => group_empty(&group),
            None => Ok(true),
        }
    }

    /// A caller that already verified durable terminal reconciliation may observe an already
    /// removed leaf. The same observation is deliberately forbidden for active runs.
    pub(crate) fn terminal_is_empty(&self) -> io::Result<bool> {
        match self.open_group() {
            Ok(group) => group_empty(&group),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
            Err(error) => Err(error),
        }
    }

    /// Terminate this exact confined subtree when its cgroup still exists, returning whether the
    /// cgroup was present. Missing paths outside a verified cgroup-v2 mount still fail closed.
    pub(crate) fn kill_if_present(&self) -> io::Result<bool> {
        let Some(group) = self.open_group_if_present()? else {
            return Ok(false);
        };
        kill_group(&group)?;
        Ok(true)
    }

    /// Called only after durable terminal reconciliation. Missing directories are idempotent
    /// *here*, never evidence that a still-active run or a missing cgroup has terminated.
    pub(crate) fn cleanup_terminal(&self, previous_host_boot: bool) -> io::Result<()> {
        if !previous_host_boot {
            match self.open_group() {
                Ok(group) => {
                    if !group_empty(&group)? {
                        return Err(invalid("terminal jail cgroup remains populated"));
                    }
                    remove_exact_empty(&self.cgroup_path, &group)?;
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        // Never touch a new kernel's cgroup based on an old kernel's inode numbers. Ordinary
        // staging survives reboot and is still removed only when its exact inode is empty.
        if let Some((path, dev, ino)) = &self.broker_staging {
            match open_directory(path, *dev, *ino) {
                Ok(dir) => remove_exact_empty(path, &dir)?,
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error),
            }
        }
        match self.open_staging() {
            Ok(staging) => remove_exact_empty(&self.staging_path, &staging),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn open_group(&self) -> io::Result<File> {
        let file = open_directory(&self.cgroup_path, self.cgroup_dev, self.cgroup_ino)?;
        if !is_cgroup2(&file)? || read_control(&file, c"cgroup.type")?.trim() != "domain" {
            return Err(invalid(
                "jail ownership directory is not a cgroup-v2 domain",
            ));
        }
        Ok(file)
    }

    fn open_group_if_present(&self) -> io::Result<Option<File>> {
        open_cgroup_directory_if_present(&self.cgroup_path, self.cgroup_dev, self.cgroup_ino)
    }

    fn open_staging(&self) -> io::Result<File> {
        open_directory(&self.staging_path, self.staging_dev, self.staging_ino)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn validate_path(path: &Path) -> io::Result<()> {
    if !path.is_absolute()
        || path.parent().is_none()
        || path.file_name().is_none()
        || path.components().any(|part| {
            matches!(
                part,
                Component::ParentDir | Component::CurDir | Component::Prefix(_)
            )
        })
    {
        return Err(invalid("jail ownership requires an absolute leaf path"));
    }
    Ok(())
}

fn open_directory(path: &Path, dev: u64, ino: u64) -> io::Result<File> {
    validate_path(path)?;
    let mut directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open("/")?;
    for component in path.components() {
        let Component::Normal(name) = component else {
            continue;
        };
        let name = std::ffi::CString::new(name.as_encoded_bytes())
            .map_err(|_| invalid("jail ownership path contains NUL"))?;
        // SAFETY: each single component is opened relative to a retained directory. NOFOLLOW
        // rejects intermediate as well as final symlink replacement.
        let raw = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        directory = unsafe { File::from_raw_fd(raw) };
    }
    let metadata = directory.metadata()?;
    if (metadata.dev(), metadata.ino()) != (dev, ino)
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o022 != 0
    {
        return Err(invalid(
            "jail ownership directory identity or permissions changed",
        ));
    }
    Ok(directory)
}

fn open_cgroup_directory_if_present(path: &Path, dev: u64, ino: u64) -> io::Result<Option<File>> {
    validate_path(path)?;
    let mut directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open("/")?;
    for component in path.components() {
        let Component::Normal(name) = component else {
            continue;
        };
        let name = std::ffi::CString::new(name.as_encoded_bytes())
            .map_err(|_| invalid("jail ownership path contains NUL"))?;
        // SAFETY: each single component is opened relative to a retained directory. NOFOLLOW
        // rejects intermediate as well as final symlink replacement.
        let raw = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if raw < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::NotFound && is_cgroup2(&directory)? {
                return Ok(None);
            }
            return Err(error);
        }
        directory = unsafe { File::from_raw_fd(raw) };
    }
    let metadata = directory.metadata()?;
    if (metadata.dev(), metadata.ino()) != (dev, ino)
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o022 != 0
    {
        return Err(invalid(
            "jail ownership directory identity or permissions changed",
        ));
    }
    if !is_cgroup2(&directory)? || read_control(&directory, c"cgroup.type")?.trim() != "domain" {
        return Err(invalid(
            "jail ownership directory is not a cgroup-v2 domain",
        ));
    }
    Ok(Some(directory))
}

fn is_cgroup2(directory: &File) -> io::Result<bool> {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: stat is a correctly-sized writable output for the live directory descriptor.
    if unsafe { libc::fstatfs(directory.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    #[allow(clippy::unnecessary_cast)]
    let kind = unsafe { stat.assume_init() }.f_type as u64;
    Ok(kind == CGROUP2_MAGIC)
}

fn kill_group(group: &File) -> io::Result<()> {
    if group_empty(group)? {
        return Ok(());
    }
    let mut control = open_control(group, c"cgroup.kill", libc::O_WRONLY)?;
    if control.write(b"1")? != 1 {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short cgroup.kill write",
        ));
    }
    Ok(())
}

fn open_control(directory: &File, name: &CStr, flags: i32) -> io::Result<File> {
    // SAFETY: the callers supply fixed cgroupfs component names, not runtime input.
    let raw = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(raw) })
}

fn read_control(directory: &File, name: &CStr) -> io::Result<String> {
    let mut value = String::new();
    open_control(directory, name, libc::O_RDONLY)?
        .take(MAX_CONTROL_BYTES + 1)
        .read_to_string(&mut value)?;
    if value.len() as u64 > MAX_CONTROL_BYTES {
        return Err(invalid("cgroup observation exceeds bound"));
    }
    Ok(value)
}

fn group_empty(directory: &File) -> io::Result<bool> {
    let value = read_control(directory, c"cgroup.events")?;
    let mut found = None;
    for line in value.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() == Some("populated") {
            let empty = match (fields.next(), fields.next()) {
                (Some("0"), None) => true,
                (Some("1"), None) => false,
                _ => return Err(invalid("invalid cgroup populated observation")),
            };
            if found.replace(empty).is_some() {
                return Err(invalid("duplicate cgroup populated observation"));
            }
        }
    }
    found.ok_or_else(|| invalid("missing cgroup populated observation"))
}

fn remove_exact_empty(path: &Path, pinned: &File) -> io::Result<()> {
    let expected = pinned.metadata()?;
    let parent = path
        .parent()
        .ok_or_else(|| invalid("jail directory has no parent"))?;
    let parent_metadata = std::fs::metadata(parent)?;
    let parent = open_directory(parent, parent_metadata.dev(), parent_metadata.ino())?;
    let name = std::ffi::CString::new(
        path.file_name()
            .ok_or_else(|| invalid("jail directory has no leaf"))?
            .as_encoded_bytes(),
    )
    .map_err(|_| invalid("jail leaf contains NUL"))?;
    let mut actual = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: bounded C string and valid stat output; final symlinks are never followed.
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            actual.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let actual = unsafe { actual.assume_init() };
    if (actual.st_dev, actual.st_ino) != (expected.dev(), expected.ino()) {
        return Err(invalid("jail cleanup target changed"));
    }
    // The host holds launch/transition exclusion and the runtime cannot access these parents.
    // rmdir never traverses contents: a nonempty/replaced staging tree is retained on error.
    if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn ownership_rejects_wrong_inode_symlinks_and_ordinary_filesystem() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let leaf = root.join("leaf");
        std::fs::create_dir(&leaf).unwrap();
        std::fs::set_permissions(&leaf, std::fs::Permissions::from_mode(0o700)).unwrap();
        let metadata = std::fs::metadata(&leaf).unwrap();
        assert!(open_directory(&leaf, metadata.dev(), metadata.ino()).is_ok());
        assert!(open_directory(&leaf, metadata.dev(), metadata.ino() + 1).is_err());
        let link = root.join("link");
        symlink(&leaf, &link).unwrap();
        assert!(open_directory(&link, metadata.dev(), metadata.ino()).is_err());
        let record = JailRunRecord {
            prepared_limits: None,
            plan_digest: [1; 32],
            bundle_digest: [2; 32],
            runtime_policy_digest: [3; 32],
            bootstrap_policy_digest: [4; 32],
            cgroup_path: leaf.clone(),
            cgroup_dev: metadata.dev(),
            cgroup_ino: metadata.ino(),
            staging_path: root.clone(),
            broker_staging: None,
            staging_dev: metadata.dev(),
            staging_ino: std::fs::metadata(&root).unwrap().ino(),
        };
        assert!(
            record.validate_prepared().is_err(),
            "ordinary directories cannot attest cgroup emptiness"
        );
        assert!(record.is_empty().is_err());
        assert!(record.is_empty_or_removed().is_err());
        assert!(record.kill_if_present().is_err());

        // Removing an ordinary directory must never masquerade as cgroup-v2 subtree removal.
        std::fs::remove_dir(&leaf).unwrap();
        assert_eq!(
            record.is_empty_or_removed().unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(
            record.kill_if_present().unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn removed_cgroup2_leaf_is_recognized_only_under_real_cgroup2() {
        let root = Path::new("/sys/fs/cgroup");
        let Ok(file) = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(root)
        else {
            return;
        };
        if !is_cgroup2(&file).unwrap_or(false) {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let staging = temp.path().canonicalize().unwrap();
        let staging_meta = std::fs::metadata(&staging).unwrap();
        let record = JailRunRecord {
            prepared_limits: None,
            plan_digest: [1; 32],
            bundle_digest: [2; 32],
            runtime_policy_digest: [3; 32],
            bootstrap_policy_digest: [4; 32],
            cgroup_path: root.join("msb-nonexistent-session.scope/msb-run-vanished"),
            cgroup_dev: file.metadata().unwrap().dev(),
            cgroup_ino: 12345,
            staging_path: staging,
            broker_staging: None,
            staging_dev: staging_meta.dev(),
            staging_ino: staging_meta.ino(),
        };
        assert_eq!(
            record.is_empty().unwrap_err().kind(),
            io::ErrorKind::NotFound,
            "strict is_empty must continue rejecting vanished leaves"
        );
        assert!(record.is_empty_or_removed().unwrap());
        assert!(!record.kill_if_present().unwrap());
    }

    #[test]
    fn terminal_cleanup_never_recurses_or_removes_a_replacement() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let leaf = root.join("leaf");
        std::fs::create_dir(&leaf).unwrap();
        std::fs::set_permissions(&leaf, std::fs::Permissions::from_mode(0o700)).unwrap();
        let metadata = std::fs::metadata(&leaf).unwrap();
        let pin = open_directory(&leaf, metadata.dev(), metadata.ino()).unwrap();
        std::fs::write(leaf.join("retained"), b"receipt").unwrap();
        assert!(remove_exact_empty(&leaf, &pin).is_err());
        std::fs::rename(&leaf, root.join("old")).unwrap();
        std::fs::create_dir(&leaf).unwrap();
        assert!(remove_exact_empty(&leaf, &pin).is_err());
        assert!(leaf.is_dir());
        assert_eq!(
            std::fs::read(root.join("old/retained")).unwrap(),
            b"receipt"
        );
    }
}
