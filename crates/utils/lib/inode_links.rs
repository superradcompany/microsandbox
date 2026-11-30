//! Bounded hardlink accounting beneath an already-owned Linux directory.
//!
//! Path containment alone cannot protect a host reader from an inode also writable through
//! another tree. Callers hold lifecycle/storage exclusion: this is not a concurrent filesystem
//! snapshot. Symlinks are never followed and nested mounts are never traversed.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{File, Metadata};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const MAX_ENTRIES: usize = 65_536;
const MAX_DEPTH: usize = 64;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Every observed name for one regular inode beneath the retained tree.
pub struct InodeLinks {
    /// Exact metadata seen at every name during inspection.
    pub metadata: Metadata,
    /// Relative paths containing normal components only.
    pub paths: Vec<PathBuf>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl InodeLinks {
    /// Every live directory link to this inode was found inside the inspected tree.
    pub fn contained(&self) -> bool {
        self.metadata.nlink() == self.paths.len() as u64
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Count regular inodes, rejecting mount crossings and inconsistent observations.
/// Special nodes are ignored here; the caller separately admits any socket/device capabilities.
pub fn inspect(root: BorrowedFd<'_>) -> io::Result<BTreeMap<(u64, u64), InodeLinks>> {
    let mut entries = MAX_ENTRIES;
    let mut groups = BTreeMap::new();
    walk(root, Path::new(""), 0, &mut entries, &mut groups)?;
    Ok(groups)
}

/// Reject every regular inode with a directory link outside this tree.
pub fn validate(root: BorrowedFd<'_>) -> io::Result<()> {
    if inspect(root)?.values().any(|group| !group.contained()) {
        return Err(io::Error::other(
            "execution backing has external hardlink aliases",
        ));
    }
    Ok(())
}

/// Open an exact normal-component path beneath a retained root without symlinks or submounts.
pub fn open_beneath(root: BorrowedFd<'_>, path: &Path, flags: i32) -> io::Result<File> {
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(io::Error::other("invalid confined relative path"));
    }
    let name = CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)?;
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC | libc::O_NOFOLLOW) as u64;
    how.resolve = 0x01 | 0x04 | 0x08; // NO_XDEV | NO_SYMLINKS | BENEATH.
    let raw = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            name.as_ptr(),
            &how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(raw as i32) })
}

fn walk(
    root: BorrowedFd<'_>,
    prefix: &Path,
    depth: usize,
    remaining: &mut usize,
    groups: &mut BTreeMap<(u64, u64), InodeLinks>,
) -> io::Result<()> {
    if depth > MAX_DEPTH {
        return Err(io::Error::other("inode inspection exceeds depth limit"));
    }
    for entry in std::fs::read_dir(format!("/proc/self/fd/{}", root.as_raw_fd()))? {
        *remaining = remaining
            .checked_sub(1)
            .ok_or_else(|| io::Error::other("inode inspection exceeds entry limit"))?;
        let name = entry?.file_name();
        let path = prefix.join(&name);
        let file = open_beneath(root, Path::new(&name), libc::O_PATH)?;
        let metadata = file.metadata()?;
        if metadata.is_dir() {
            walk(file.as_fd(), &path, depth + 1, remaining, groups)?;
        } else if metadata.is_file() {
            let identity = (metadata.dev(), metadata.ino());
            if let Some(group) = groups.get_mut(&identity) {
                if !same_generation(&group.metadata, &metadata) {
                    return Err(io::Error::other("inode changed during inspection"));
                }
                group.paths.push(path);
            } else {
                groups.insert(
                    identity,
                    InodeLinks {
                        metadata,
                        paths: vec![path],
                    },
                );
            }
        }
    }
    Ok(())
}

/// Compare identity and mutation-sensitive fields, excluding atime changed by reads.
pub fn same_generation(left: &Metadata, right: &Metadata) -> bool {
    (
        left.dev(),
        left.ino(),
        left.len(),
        left.nlink(),
        left.mode(),
        left.mtime(),
        left.mtime_nsec(),
        left.ctime(),
        left.ctime_nsec(),
    ) == (
        right.dev(),
        right.ino(),
        right.len(),
        right.nlink(),
        right.mode(),
        right.mtime(),
        right.mtime_nsec(),
        right.ctime(),
        right.ctime_nsec(),
    )
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contains_all_internal_links_but_rejects_one_external_link() {
        let tree = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(tree.path().join("sub")).unwrap();
        let source = tree.path().join("one");
        std::fs::write(&source, b"content").unwrap();
        std::fs::hard_link(&source, tree.path().join("sub/two")).unwrap();
        let root = File::open(tree.path()).unwrap();
        validate(root.as_fd()).unwrap();
        std::fs::hard_link(&source, outside.path().join("three")).unwrap();
        assert!(validate(root.as_fd()).is_err());
    }

    #[test]
    fn symlink_never_adds_external_links_to_the_count() {
        let tree = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let source = tree.path().join("one");
        std::fs::write(&source, b"content").unwrap();
        std::fs::hard_link(&source, outside.path().join("two")).unwrap();
        std::os::unix::fs::symlink(outside.path(), tree.path().join("outside")).unwrap();
        assert!(validate(File::open(tree.path()).unwrap().as_fd()).is_err());
    }
}
