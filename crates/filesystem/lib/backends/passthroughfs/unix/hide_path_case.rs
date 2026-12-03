//! Hide-path case-sensitivity and mount-root helpers for the Unix backend.
//!
//! Kept out of the module root so the backend root only wires submodules and
//! shared state; the casefold probe and mount-root helpers live here. The
//! methods stay visible to the sibling hide-path modules through `pub(super)`.

use std::os::fd::RawFd;
use std::path::Path;
#[cfg(target_os = "linux")]
use std::sync::atomic::Ordering;

#[cfg(target_os = "linux")]
use crate::backends::passthroughfs::hide_path;
#[cfg(target_os = "linux")]
use crate::backends::shared::inode_table::CaseFoldState;

use super::PassthroughFs;

impl PassthroughFs {
    /// Case behavior of the directory `dir_inode` for hide-path matching.
    ///
    /// Linux ext4/btrfs can enable case folding per directory (`FS_CASEFOLD_FL`),
    /// which a mount-root probe cannot see. The flag is probed once per inode and
    /// cached alongside it, so a casefolded child cannot defeat a hide-path pattern on
    /// an otherwise case-sensitive mount. When the directory cannot be reopened to
    /// read the flag, matching folds conservatively rather than assuming it does not
    /// fold (on non-Linux hosts, case behavior is a volume property).
    #[cfg(target_os = "linux")]
    pub(super) fn hide_path_case_insensitive(&self, dir_inode: u64) -> bool {
        if self.hide_path.is_empty() {
            return false;
        }
        if self.hide_path.default_case_insensitive() {
            return true;
        }
        let data = self.inodes.read().unwrap().get(&dir_inode).cloned();
        let Some(data) = data else {
            return false;
        };
        match data.case_insensitive.load(Ordering::Relaxed) {
            CaseFoldState::Insensitive => true,
            CaseFoldState::Sensitive => false,
            CaseFoldState::Unknown => {
                // A directory we cannot reopen is inconclusive, so fold
                // conservatively: over-hiding is safe, exposing a casefold alias
                // is not. A directory that answers the flag ioctl but does not
                // set `FS_CASEFOLD_FL` is definitively case-sensitive.
                let casefold = self.probe_dir_casefold(dir_inode).unwrap_or(true);
                let state = if casefold {
                    CaseFoldState::Insensitive
                } else {
                    CaseFoldState::Sensitive
                };
                data.case_insensitive.store(state, Ordering::Relaxed);
                casefold
            }
        }
    }

    /// Case behavior of the directory `dir_inode` for hide-path matching.
    #[cfg(not(target_os = "linux"))]
    pub(super) fn hide_path_case_insensitive(&self, _dir_inode: u64) -> bool {
        self.hide_path.default_case_insensitive()
    }

    /// Case behavior for matching a path pattern against an entry in `parent`.
    ///
    /// A path pattern matches the whole mount-relative path, so a casefold on
    /// any directory the path crosses can change one of its components (Linux
    /// ext4/btrfs set `FS_CASEFOLD_FL` per directory). Fold the comparison when
    /// the entry's directory or any ancestor folds. This over-matches inside a
    /// casefold tree, which is the safe direction: it can only hide more, never
    /// re-expose a name the destination hide-path list hides.
    #[cfg(target_os = "linux")]
    pub(super) fn hide_path_pattern_case_insensitive(&self, parent: u64) -> bool {
        if self.hide_path.is_empty() {
            return false;
        }
        if self.hide_path.default_case_insensitive() {
            return true;
        }
        let mut current = parent;
        let mut seen = std::collections::HashSet::new();
        loop {
            if self.hide_path_case_insensitive(current) {
                return true;
            }
            if current == 1 || !seen.insert(current) {
                return false;
            }
            let data = self.inodes.read().unwrap().get(&current).cloned();
            let Some(data) = data else {
                return false;
            };
            let next = data.anchor_parent.load(Ordering::Acquire);
            if next == 0 {
                return false;
            }
            current = next;
        }
    }

    /// Case behavior for matching a path pattern against an entry in `parent`.
    #[cfg(not(target_os = "linux"))]
    pub(super) fn hide_path_pattern_case_insensitive(&self, _parent: u64) -> bool {
        self.hide_path.default_case_insensitive()
    }

    /// Probe `dir_inode`'s `FS_CASEFOLD_FL` through a fresh directory fd.
    #[cfg(target_os = "linux")]
    pub(super) fn probe_dir_casefold(&self, dir_inode: u64) -> Option<bool> {
        let Ok(fd) = crate::backends::passthroughfs::unix::inode::open_inode_fd(
            self,
            dir_inode,
            libc::O_RDONLY | libc::O_DIRECTORY,
        ) else {
            // The directory cannot be reopened to read its flags (for example
            // host permissions deny `O_RDONLY`). Its casefold state is unknown,
            // so return `None` and let the caller fold conservatively rather
            // than assume the directory does not fold.
            return None;
        };
        // A failed flag ioctl means the filesystem does not implement
        // `FS_IOC_GETFLAGS`, so it cannot set `FS_CASEFOLD_FL`: the directory is
        // definitively case-sensitive, not unknown.
        let result = hide_path::dir_is_casefold(fd).unwrap_or(false);
        unsafe { libc::close(fd) };
        Some(result)
    }

    /// Case behavior for hide-path matching from an already-open directory
    /// descriptor, used where a directory fd is at hand and no inode lookup is
    /// needed (readdir snapshots, restore).
    #[cfg(target_os = "linux")]
    pub(super) fn hide_path_case_insensitive_from_fd(&self, fd: RawFd) -> bool {
        if self.hide_path.is_empty() {
            return false;
        }
        if self.hide_path.default_case_insensitive() {
            return true;
        }
        matches!(hide_path::dir_is_casefold(fd), Some(true))
    }

    /// Case behavior for hide-path matching from an already-open directory fd.
    #[cfg(not(target_os = "linux"))]
    pub(super) fn hide_path_case_insensitive_from_fd(&self, _fd: RawFd) -> bool {
        self.hide_path.default_case_insensitive()
    }

    /// Canonical mount root used to strip the root prefix when reconstructing
    /// a mount-relative path on macOS.
    #[cfg(target_os = "macos")]
    pub(super) fn hide_path_root(&self) -> &Path {
        &self.root_path
    }

    /// Linux reconstructs mount-relative paths from the inode anchor chain,
    /// so no separate root is needed.
    #[cfg(target_os = "linux")]
    pub(super) fn hide_path_root(&self) -> &Path {
        Path::new("/")
    }
}
