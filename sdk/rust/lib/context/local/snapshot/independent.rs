//! Independent bounded publication across an enforcing runtime boundary.
//!
//! Source paths are resolved beneath a retained directory; destination storage is unpublished
//! and host-owned. No source inode is ever linked into another runtime or durable artifact.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use microsandbox_utils::inode_links::{open_beneath, same_generation};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const MAX_MEMBERS: usize = 65_536;
const MAX_DEPTH: usize = 64;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

struct Budget {
    bytes: u64,
    members: usize,
    durable: bool,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(crate) fn jailed_destination() -> bool {
    matches!(
        crate::supervisor::current_effect_isolation(),
        crate::supervisor::SupervisorRuntimeIsolation::LinuxJailV1(_)
    )
}

pub(crate) fn open_root(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(path)
}

/// Copy a selected closure with one pre-admitted aggregate limit. Missing optional directories
/// are ignored; the mandatory root manifest is checked by the ordinary closure validator.
pub(crate) fn copy_closure(
    source: &File,
    destination: &Path,
    members: &[&str],
    bytes: u64,
    durable: bool,
) -> io::Result<()> {
    std::fs::create_dir_all(destination)?;
    let mut budget = Budget {
        bytes,
        members: MAX_MEMBERS,
        durable,
    };
    for member in members {
        match copy_member(source, Path::new(member), destination, 0, &mut budget) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            result => result?,
        }
    }
    if durable {
        File::open(destination)?.sync_all()?;
    }
    Ok(())
}

/// Host-owned input still needs distinct inodes when it becomes writable in a new jail.
pub(crate) fn copy_owned_closure(
    source: &Path,
    destination: &Path,
    members: &[&str],
    durable: bool,
) -> io::Result<()> {
    let source = open_root(source)?;
    let bytes = microsandbox_utils::inode_links::inspect(source.as_fd())?
        .values()
        .try_fold(0_u64, |sum, group| {
            sum.checked_add(group.metadata.len().checked_mul(group.paths.len() as u64)?)
        })
        .ok_or_else(|| io::Error::other("closure size overflow"))?;
    copy_closure(&source, destination, members, bytes, durable)
}

pub(crate) fn copy_file(source: &Path, destination: &Path) -> io::Result<()> {
    let parent = open_root(
        source
            .parent()
            .ok_or_else(|| io::Error::other("missing source parent"))?,
    )?;
    let relative = Path::new(
        source
            .file_name()
            .ok_or_else(|| io::Error::other("missing source filename"))?,
    );
    let file = open_beneath(parent.as_fd(), relative, libc::O_RDONLY)?;
    let metadata = file.metadata()?;
    copy_open_file(&file, &metadata, destination, true)
}

fn copy_member(
    source: &File,
    relative: &Path,
    destination: &Path,
    depth: usize,
    budget: &mut Budget,
) -> io::Result<()> {
    if depth > MAX_DEPTH {
        return Err(io::Error::other("closure depth exceeds bound"));
    }
    budget.members = budget
        .members
        .checked_sub(1)
        .ok_or_else(|| io::Error::other("closure member count exceeds bound"))?;
    // O_PATH cannot block on a hostile FIFO. Reopen regular members only after checking type.
    let pin = open_beneath(source.as_fd(), relative, libc::O_PATH)?;
    let metadata = pin.metadata()?;
    let target = destination.join(relative);
    if metadata.is_dir() {
        std::fs::create_dir(&target)?;
        for entry in std::fs::read_dir(format!("/proc/self/fd/{}", pin.as_raw_fd()))? {
            let child: PathBuf = relative.join(entry?.file_name());
            copy_member(source, &child, destination, depth + 1, budget)?;
        }
        if budget.durable {
            File::open(&target)?.sync_all()?;
        }
    } else if metadata.is_file() {
        budget.bytes = budget
            .bytes
            .checked_sub(metadata.len())
            .ok_or_else(|| io::Error::other("closure bytes exceed pre-admitted budget"))?;
        let file = open_beneath(source.as_fd(), relative, libc::O_RDONLY)?;
        if !same_generation(&metadata, &file.metadata()?) {
            return Err(io::Error::other("closure member changed before copy"));
        }
        copy_open_file(&file, &metadata, &target, budget.durable)?;
    } else {
        return Err(io::Error::other(
            "closure member is not a regular file or directory",
        ));
    }
    Ok(())
}

fn copy_open_file(
    source: &File,
    admitted: &std::fs::Metadata,
    destination: &Path,
    durable: bool,
) -> io::Result<()> {
    let target = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(destination)?;
    microsandbox_utils::copy::copy_exact_file_extent(source, &target, admitted.len())?;
    if !same_generation(admitted, &source.metadata()?)
        || (admitted.dev(), admitted.ino()) == (target.metadata()?.dev(), target.metadata()?.ino())
    {
        return Err(io::Error::other(
            "closure member changed during independent copy",
        ));
    }
    if durable {
        target.sync_all()?;
    }
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_closure_cannot_be_modified_through_source_alias() {
        let source = tempfile::tempdir().unwrap();
        let destination = tempfile::tempdir().unwrap();
        std::fs::create_dir(source.path().join("layers")).unwrap();
        let original = source.path().join("layers/disk");
        std::fs::write(&original, b"saved").unwrap();
        copy_owned_closure(source.path(), destination.path(), &["layers"], false).unwrap();
        let adopted = destination.path().join("layers/disk");
        assert_ne!(
            std::fs::metadata(&original).unwrap().ino(),
            std::fs::metadata(&adopted).unwrap().ino()
        );
        std::fs::write(&original, b"other").unwrap();
        assert_eq!(std::fs::read(adopted).unwrap(), b"saved");
    }

    #[test]
    fn untrusted_closure_refuses_symlinks_and_excess_bytes() {
        let source = tempfile::tempdir().unwrap();
        let destination = tempfile::tempdir().unwrap();
        std::fs::write(source.path().join("object"), b"saved").unwrap();
        let root = open_root(source.path()).unwrap();
        assert!(copy_closure(&root, destination.path(), &["object"], 4, false).is_err());
        std::os::unix::fs::symlink("object", source.path().join("alias")).unwrap();
        assert!(copy_closure(&root, destination.path(), &["alias"], 100, false).is_err());
    }
}
