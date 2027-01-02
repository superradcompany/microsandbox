//! Pin guest trust directories across planning, publication and rollback.

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

pub(super) const LEDGER: &str = "/var/lib/microsandbox/tls/ownership.json";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Paths returned by this store stay relative to an open guest directory.
pub(super) struct TrustPaths {
    root: File,
    parents: Vec<File>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl TrustPaths {
    pub(super) fn new(root: &Path) -> io::Result<Self> {
        Ok(Self {
            root: File::open(root)?,
            parents: Vec::new(),
        })
    }

    pub(super) fn file(&mut self, path: &Path, create: bool) -> io::Result<PathBuf> {
        self.pin(self.root.try_clone()?, path, create)
    }

    /// The ledger and its sibling journal must persist with the root disk,
    /// even when a user mount covers /var. Only these private records use
    /// the underlying tree. CA destinations must stay visible to workloads.
    pub(super) fn ledger(&mut self, create: bool) -> io::Result<PathBuf> {
        let path = Path::new(LEDGER);
        match self.file(path, create) {
            Err(error) if error.raw_os_error() == Some(libc::EXDEV) => {}
            result => return result,
        }

        // A non-recursive clone omits child mounts without changing the guest
        // namespace. Keep NO_XDEV and O_NOFOLLOW on every component as usual.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_open_tree,
                self.root.as_raw_fd(),
                c".".as_ptr(),
                libc::OPEN_TREE_CLONE | libc::OPEN_TREE_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let root = unsafe { File::from_raw_fd(fd as i32) };
        self.pin(root, path, create)
    }

    fn pin(&mut self, mut directory: File, path: &Path, create: bool) -> io::Result<PathBuf> {
        let relative = path.strip_prefix("/").map_err(io::Error::other)?;
        let parent = relative
            .parent()
            .ok_or_else(|| io::Error::other("missing trust directory"))?;
        for component in parent.components() {
            let Component::Normal(name) = component else {
                return Err(io::Error::other("invalid trust directory"));
            };
            let name = CString::new(name.as_bytes())?;
            let open = || open_component(&directory, &name, libc::O_DIRECTORY);
            directory = match open() {
                Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
                    if unsafe { libc::mkdirat(directory.as_raw_fd(), name.as_ptr(), 0o755) } < 0 {
                        let error = io::Error::last_os_error();
                        if error.kind() != io::ErrorKind::AlreadyExists {
                            return Err(error);
                        }
                    }
                    open()?
                }
                result => result?,
            };
        }
        let name = relative
            .file_name()
            .ok_or_else(|| io::Error::other("missing trust filename"))?;
        let pinned = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd())).join(name);
        self.parents.push(directory);
        Ok(pinned)
    }

    /// Resolve distro-provided bundle symlinks, then pin the resulting parent
    /// beneath the guest root with the same mount restrictions as other files.
    pub(super) fn bundle(&mut self, root: &Path, path: &Path) -> io::Result<PathBuf> {
        let path = fs::canonicalize(path)?;
        let relative = path.strip_prefix(root).map_err(io::Error::other)?;
        self.file(&Path::new("/").join(relative), false)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Read a file relative to its already pinned guest directory.
pub(super) fn open_file(path: &Path) -> io::Result<File> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("missing trust directory"))?;
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(parent)?;
    let name = CString::new(
        path.file_name()
            .ok_or_else(|| io::Error::other("missing trust filename"))?
            .as_bytes(),
    )?;
    open_component(&directory, &name, libc::O_NONBLOCK)
}

fn open_component(directory: &File, name: &CString, flags: i32) -> io::Result<File> {
    // Resolve one component relative to the held parent. NO_XDEV also
    // rejects bind mounts that share the same filesystem device number.
    let mut how: libc::open_how = unsafe { mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC | libc::O_NOFOLLOW) as u64;
    how.resolve = libc::RESOLVE_NO_XDEV;
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            directory.as_raw_fd(),
            name.as_ptr(),
            &how,
            mem::size_of_val(&how),
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd as i32) })
    }
}
