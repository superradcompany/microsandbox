//! Cancellable recursive directory removal.
//!
//! `std::fs::remove_dir_all` cannot be interrupted once it starts. This traversal checks for
//! cancellation before every entry and keeps the same symlink handling: every step below the root is
//! relative to an open directory descriptor, and symlinks found there are unlinked, not followed.

use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use super::{DirStream, next_dir_name};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Removes the directory at `path` and everything below it.
///
/// Returns `ErrorKind::Interrupted` once `is_cancelled` reports true, leaving the entries not yet
/// visited in place. A symlink at `path` is removed without touching its target. As with
/// `std::fs::remove_dir_all`, a trailing slash makes the kernel resolve that symlink first, so
/// `link/` empties the target directory and then fails with `ENOTDIR`.
pub(super) fn remove_dir_tree(path: &Path, is_cancelled: impl Fn() -> bool) -> io::Result<()> {
    if is_cancelled() {
        return Err(io::ErrorKind::Interrupted.into());
    }

    // `symlink_metadata` goes first so a path with a NUL byte keeps the `std::fs` error text.
    let file_type = std::fs::symlink_metadata(path)?.file_type();
    let root = CString::new(path.as_os_str().as_bytes())?;
    if file_type.is_symlink() {
        return unlink_at(libc::AT_FDCWD, &root, 0);
    }

    // An explicit stack keeps deeply nested trees from overflowing the thread's call stack. Each
    // level holds its open directory and its name relative to the level above.
    let mut levels = vec![(open_dir_at(libc::AT_FDCWD, &root)?, root)];
    while let Some((stream, _)) = levels.last_mut() {
        if is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }

        let Some((name, d_type)) = next_dir_name(stream)? else {
            if let Some((_, name)) = levels.pop() {
                let parent_fd = levels
                    .last()
                    .map_or(libc::AT_FDCWD, |(stream, _)| stream.fd());
                ignore_not_found(unlink_at(parent_fd, &name, libc::AT_REMOVEDIR))?;
            }
            continue;
        };

        let name = CString::new(name)?;
        let dir_fd = stream.fd();
        if matches!(d_type, libc::DT_DIR | libc::DT_UNKNOWN) {
            match open_dir_at(dir_fd, &name) {
                Ok(child) => {
                    levels.push((child, name));
                    continue;
                }
                // Not a directory, or replaced by a symlink since `readdir`.
                Err(e) if matches!(e.raw_os_error(), Some(libc::ENOTDIR | libc::ELOOP)) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            }
        }
        ignore_not_found(unlink_at(dir_fd, &name, 0))?;
    }

    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

/// Opens `name` relative to `dir_fd` as a directory, refusing a symlink as the final component.
///
/// `O_NOFOLLOW` does not apply when `name` ends in a slash. Only the root path can, because names
/// read from a directory never contain one.
fn open_dir_at(dir_fd: RawFd, name: &CStr) -> io::Result<DirStream> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    loop {
        let fd = unsafe { libc::openat(dir_fd, name.as_ptr(), flags) };
        if fd >= 0 {
            // SAFETY: `openat` just returned this descriptor and nothing else owns it.
            return DirStream::from_fd(unsafe { OwnedFd::from_raw_fd(fd) });
        }

        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn unlink_at(dir_fd: RawFd, name: &CStr, flags: libc::c_int) -> io::Result<()> {
    if unsafe { libc::unlinkat(dir_fd, name.as_ptr(), flags) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Treats an entry that something else already removed as removed.
fn ignore_not_found(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn removes_nested_tree() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(root.join("a/b/c")).unwrap();
        std::fs::create_dir(root.join("empty")).unwrap();
        std::fs::write(root.join("file"), b"data").unwrap();
        std::fs::write(root.join("a/b/c/file"), b"data").unwrap();

        remove_dir_tree(&root, || false).unwrap();

        assert!(!root.exists());
        assert!(dir.path().exists());
    }

    #[test]
    fn missing_root_is_not_found() {
        let dir = tempfile::tempdir().unwrap();

        let error = remove_dir_tree(&dir.path().join("missing"), || false).unwrap_err();

        assert_eq!(error.raw_os_error(), Some(libc::ENOENT));
    }

    #[test]
    fn file_root_is_not_directory() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, b"data").unwrap();

        let error = remove_dir_tree(&file, || false).unwrap_err();

        assert_eq!(error.raw_os_error(), Some(libc::ENOTDIR));
        assert_eq!(std::fs::read(&file).unwrap(), b"data");
    }

    #[test]
    fn does_not_follow_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let outside = create_outside_dir(dir.path());
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        symlink(&outside, root.join("dir-link")).unwrap();
        symlink(outside.join("file"), root.join("file-link")).unwrap();
        symlink(dir.path().join("missing"), root.join("dangling-link")).unwrap();

        remove_dir_tree(&root, || false).unwrap();

        assert!(!root.exists());
        assert_eq!(std::fs::read(outside.join("file")).unwrap(), b"outside");
    }

    #[test]
    fn open_dir_at_refuses_a_directory_swapped_for_a_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let outside = create_outside_dir(dir.path());
        let link = dir.path().join("link");
        symlink(&outside, &link).unwrap();
        let name = CString::new(link.as_os_str().as_bytes()).unwrap();

        let error = open_dir_at(libc::AT_FDCWD, &name).err().unwrap();

        assert!(matches!(
            error.raw_os_error(),
            Some(libc::ENOTDIR | libc::ELOOP)
        ));
    }

    #[test]
    fn symlink_root_removes_only_the_link() {
        let dir = tempfile::tempdir().unwrap();
        let outside = create_outside_dir(dir.path());
        let link = dir.path().join("link");
        symlink(&outside, &link).unwrap();

        remove_dir_tree(&link, || false).unwrap();

        assert!(link.symlink_metadata().is_err());
        assert_eq!(std::fs::read(outside.join("file")).unwrap(), b"outside");
    }

    #[test]
    fn handles_deep_trees_without_recursion() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let mut deepest = root.clone();
        deepest.extend(std::iter::repeat_n("d", 500));
        std::fs::create_dir_all(&deepest).unwrap();

        // One call frame per level would not fit in this stack.
        let target = root.clone();
        std::thread::Builder::new()
            .stack_size(64 * 1024)
            .spawn(move || remove_dir_tree(&target, || false))
            .unwrap()
            .join()
            .unwrap()
            .unwrap();

        assert!(!root.exists());
    }

    #[test]
    fn stops_at_the_first_entry_when_already_cancelled() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        create_files(&root, 10);

        let error = remove_dir_tree(&root, || true).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 10);
    }

    #[test]
    fn stops_mid_walk_and_leaves_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        create_files(&root, 100);

        let checks_left = Cell::new(20);
        let error = remove_dir_tree(&root, || {
            checks_left.set(checks_left.get() - 1);
            checks_left.get() == 0
        })
        .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        let remaining = std::fs::read_dir(&root).unwrap().count();
        assert!(
            remaining > 0 && remaining < 100,
            "{remaining} entries remain"
        );
    }

    fn create_outside_dir(parent: &Path) -> PathBuf {
        let outside = parent.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("file"), b"outside").unwrap();
        outside
    }

    fn create_files(root: &Path, count: usize) {
        std::fs::create_dir(root).unwrap();
        for index in 0..count {
            std::fs::write(root.join(index.to_string()), b"data").unwrap();
        }
    }
}
