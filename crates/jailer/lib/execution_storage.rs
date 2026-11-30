//! Conservative admission of a managed writable execution tree.
//!
//! Read-only disk backends are not an isolation boundary if another writable pathname shares
//! their inode. All hardlink names must belong to this same execution tree; shared ancestors
//! must be independently adopted before this check. Undeclared nested mounts are rejected.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::File;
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

/// One already-bound endpoint pathname whose filesystem inode is retained by the trusted host.
pub struct ExecutionSocketNode {
    /// Exact path relative to the retained execution directory, with only normal components.
    pub path: PathBuf,
    /// Device of the pinned filesystem node, not the listener descriptor's sockfs device.
    pub device: u64,
    /// Inode of the pinned filesystem node.
    pub inode: u64,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Inspect only this retained directory, without following any symlink or crossing any mount.
/// This does not authorize future host publication of shared writable inodes. Direct storage
/// and explicitly shared user bind grants do not use this conservative admission rule.
/// The caller must retain lifecycle/transition exclusion and these endpoint pins through launch;
/// no prior runtime may still modify the managed tree. This is a trusted-host preparation step.
pub fn validate_execution_storage(
    root: BorrowedFd<'_>,
    sockets: &[ExecutionSocketNode],
) -> io::Result<()> {
    if sockets.len() > 2
        || sockets.iter().any(|node| {
            node.path.as_os_str().is_empty()
                || node.path.as_os_str().len() > 4096
                || node
                    .path
                    .components()
                    .any(|part| !matches!(part, Component::Normal(_)))
        })
    {
        return Err(io::Error::other("invalid prepared endpoint identities"));
    }
    let mut remaining = MAX_ENTRIES;
    let mut links = BTreeMap::new();
    walk(root, Path::new(""), sockets, 0, &mut remaining, &mut links)?;
    if links
        .values()
        .any(|(expected, observed)| expected != observed)
    {
        return Err(io::Error::other(
            "managed execution storage has external regular backing aliases",
        ));
    }
    Ok(())
}

fn walk(
    directory: BorrowedFd<'_>,
    relative: &Path,
    sockets: &[ExecutionSocketNode],
    depth: usize,
    remaining: &mut usize,
    links: &mut BTreeMap<(u64, u64), (u64, u64)>,
) -> io::Result<()> {
    if depth > MAX_DEPTH {
        return Err(io::Error::other(
            "managed execution storage exceeds inspection depth",
        ));
    }
    // procfd refers to our retained handle, not an ambient or caller-provided source path.
    // Each resulting name is reopened relative to that same handle with openat2's kernel
    // containment and no-mount-crossing checks, rather than trusting DirEntry metadata.
    for entry in std::fs::read_dir(format!("/proc/self/fd/{}", directory.as_raw_fd()))? {
        *remaining = remaining.checked_sub(1).ok_or_else(|| {
            io::Error::other("managed execution storage exceeds inspection entry limit")
        })?;
        let name = entry?.file_name();
        let child = relative.join(&name);
        let name = CString::new(name.as_bytes()).map_err(io::Error::other)?;
        let mut how: libc::open_how = unsafe { std::mem::zeroed() };
        how.flags = (libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW) as u64;
        how.resolve = 0x01 | 0x04 | 0x08; // NO_XDEV | NO_SYMLINKS | BENEATH.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                directory.as_raw_fd(),
                name.as_ptr(),
                &how,
                std::mem::size_of::<libc::open_how>(),
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd as i32) };
        let metadata = file.metadata()?;
        match metadata.mode() & libc::S_IFMT {
            libc::S_IFREG => {
                let group = links
                    .entry((metadata.dev(), metadata.ino()))
                    .or_insert((metadata.nlink(), 0));
                if group.0 != metadata.nlink() || metadata.nlink() == 0 {
                    return Err(io::Error::other("backing aliases changed during admission"));
                }
                group.1 += 1;
            }
            libc::S_IFDIR => walk(file.as_fd(), &child, sockets, depth + 1, remaining, links)?,
            // The link itself is inert inside the private root. Never follow its destination.
            libc::S_IFLNK => {}
            libc::S_IFSOCK
                if metadata.nlink() == 1
                    && sockets.iter().any(|node| {
                        node.path == child
                            && node.device == metadata.dev()
                            && node.inode == metadata.ino()
                    }) => {}
            _ => {
                return Err(io::Error::other(
                    "managed execution storage contains an undeclared special object",
                ));
            }
        }
    }
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn managed_storage_rejects_hardlinks_without_following_symlinks() {
        let tree = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let path = tree.path().join("disk");
        std::fs::write(&path, b"disk").unwrap();
        symlink(outside.path(), tree.path().join("inert-link")).unwrap();
        let root = File::open(tree.path()).unwrap();
        validate_execution_storage(root.as_fd(), &[]).unwrap();
        std::fs::hard_link(&path, tree.path().join("same-tree-disk")).unwrap();
        validate_execution_storage(root.as_fd(), &[]).unwrap();
        std::fs::hard_link(&path, outside.path().join("sibling-disk")).unwrap();
        assert!(validate_execution_storage(root.as_fd(), &[]).is_err());
    }

    #[test]
    fn inspection_bounds_and_special_objects_fail_closed() {
        let tree = tempfile::tempdir().unwrap();
        std::fs::write(tree.path().join("one"), b"one").unwrap();
        let root = File::open(tree.path()).unwrap();
        let mut remaining = MAX_ENTRIES;
        assert!(
            walk(
                root.as_fd(),
                Path::new(""),
                &[],
                0,
                &mut 0,
                &mut BTreeMap::new()
            )
            .is_err()
        );
        assert!(
            walk(
                root.as_fd(),
                Path::new(""),
                &[],
                MAX_DEPTH + 1,
                &mut remaining,
                &mut BTreeMap::new()
            )
            .is_err()
        );
        let fifo = CString::new(tree.path().join("fifo").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(validate_execution_storage(root.as_fd(), &[]).is_err());
    }

    #[test]
    fn only_exact_retained_endpoint_node_is_allowed() {
        let tree = tempfile::tempdir().unwrap();
        let path = tree.path().join("agent.new");
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let metadata = std::fs::symlink_metadata(&path).unwrap();
        let root = File::open(tree.path()).unwrap();
        assert!(validate_execution_storage(root.as_fd(), &[]).is_err());
        let mut node = ExecutionSocketNode {
            path: "agent.new".into(),
            device: metadata.dev(),
            inode: metadata.ino(),
        };
        validate_execution_storage(root.as_fd(), std::slice::from_ref(&node)).unwrap();
        node.inode += 1;
        assert!(validate_execution_storage(root.as_fd(), &[node]).is_err());
    }
}
