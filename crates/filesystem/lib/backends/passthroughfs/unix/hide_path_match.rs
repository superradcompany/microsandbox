//! Hide-path entry matching for the Unix passthrough backend.
//!
//! Kept out of the module root so the backend root only wires submodules and
//! shared state; the matching rules live here.

use std::os::unix::ffi::OsStrExt;

use super::PassthroughFs;
use super::inode;
use crate::backends::passthroughfs::hide_path;

impl PassthroughFs {
    /// Whether `name` in `parent` is denied by the hide-path list.
    ///
    /// `is_dir` defines whether the entry is a directory, enabling support for
    /// dir-only hide-path patterns.
    ///
    /// Fails closed (returns `true`) when the parent-inode path cannot be
    /// reconstructed under active path patterns, so a hide-path list is never
    /// silently bypassed on an unresolvable path.
    pub(super) fn hide_path_matches_name(&self, parent: u64, name: &[u8], is_dir: bool) -> bool {
        // The structural `.` and `..` entries must never be denied, otherwise a
        // `.*` or `*` pattern would break path walks and directory listings.
        if name == b"." || name == b".." {
            return false;
        }
        let case_insensitive = if self.hide_path.needs_path_reconstruction() {
            self.hide_path_pattern_case_insensitive(parent)
        } else {
            self.hide_path_case_insensitive(parent)
        };
        if !self.hide_path.needs_path_reconstruction() {
            return self
                .hide_path
                .matches_basename_with_case(name, is_dir, case_insensitive);
        }
        let root = self.hide_path_root();
        let Some(parent_components) = inode::parent_path_components(&self.inodes, parent, root)
        else {
            // Fail closed
            return true;
        };
        self.hide_path_matches_name_in_dir(Some(&parent_components), name, is_dir, case_insensitive)
    }

    /// Whether `name` under a parent whose mount-relative components are
    /// already known is denied by the hide-path list.
    ///
    /// Lets callers that check many names in the same directory (readdir) reuse
    /// the parent's resolved components instead of reconstructing them (an
    /// inode-table walk on Linux, an `F_GETPATH` syscall on macOS) once per
    /// entry.
    ///
    /// `parent_components` is the parent's mount-relative components as produced
    /// by [`inode::parent_path_components`], used only when a path pattern is
    /// active. The caller is responsible for the parent-path resolution and its
    /// fail-closed handling.
    ///
    /// `case_insensitive` is the parent directory's case behavior, from
    /// [`Self::hide_path_case_insensitive`] or [`Self::hide_path_case_insensitive_from_fd`].
    pub(super) fn hide_path_matches_name_in_dir(
        &self,
        parent_components: Option<&[Vec<u8>]>,
        name: &[u8],
        is_dir: bool,
        case_insensitive: bool,
    ) -> bool {
        // The structural `.` and `..` entries must never be denied.
        if name == b"." || name == b".." {
            return false;
        }
        if !self.hide_path.needs_path_reconstruction() {
            return self
                .hide_path
                .matches_basename_with_case(name, is_dir, case_insensitive);
        }
        let mut components = parent_components.unwrap_or_default().to_vec();
        components.push(name.to_vec());
        self.hide_path.matches_path_with_case(
            hide_path::join_path(&components).as_os_str().as_bytes(),
            is_dir,
            case_insensitive,
        )
    }
}
