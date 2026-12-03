//! Hide-path entry matching for the Windows passthrough backend.
//!
//! Kept out of the module root so the backend root only wires submodules and
//! shared state; the matching rules live here.

use std::borrow::Cow;
use std::ffi::CStr;
use std::io;
use std::path::{Component, Path};

use super::PassthroughFs;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl PassthroughFs {
    /// Whether `name` in `parent` is denied by the hide-path list.
    ///
    /// Fails closed (returns `true`) when the parent-inode path cannot be
    /// reconstructed under active path patterns, so a hide-path list is never
    /// silently bypassed on an unresolvable path.
    ///
    /// `is_dir` defines whether the entry is a directory, enabling support for
    /// dir-only hide-path patterns.
    pub(super) fn hide_path_matches_name(&self, parent: u64, name: &CStr, is_dir: bool) -> bool {
        let name_bytes = name.to_bytes();
        // The structural `.` and `..` entries must never be denied, otherwise a
        // `.*` or `*` pattern would break path walks and directory listings.
        if name_bytes == b"." || name_bytes == b".." {
            return false;
        }
        // A component that could be an 8.3 short-name alias (`NODE_M~1`) must
        // not name a denied long name. Resolving the long name needs the live
        // child path and `GetLongPathNameW`, which is not available on every
        // volume; fail closed instead by denying any `~`+digit component while
        // a hide-path list is active. This over-matches — a legitimately named
        // `report~1` is hidden too — in the safe direction required for NTFS.
        if !self.hide_path.is_empty()
            && let Ok(component) = canonical_component(name)
            && short_name_alias(component.as_ref())
        {
            return true;
        }
        if !self.hide_path.needs_path_reconstruction() {
            return self.hide_path.matches_basename(name_bytes, is_dir);
        }
        let Ok(parent_data) = self.inode(parent) else {
            // Fail closed: an unresolvable parent under active path patterns
            // must hide, never allow.
            return true;
        };

        // Fail closed: a parent path outside the mount root, or a name that
        // cannot be decoded to UTF-8, cannot be matched against a path pattern.
        let Some(rel_parent) = relative_path_string(&parent_data.path(), &self.root) else {
            return true;
        };
        let Ok(name_str) = std::str::from_utf8(name_bytes) else {
            return true;
        };
        self.hide_path
            .matches_relative(&rel_parent, name_str, is_dir)
    }

    /// Whether the entry at `path` (a host path under the mount root) is denied,
    /// given its type.
    ///
    /// Path-backed backends re-resolve an entry by path on inode-scoped
    /// operations: `opendir` on Windows re-reads the live directory, so it must
    /// re-apply the hide-path rule to avoid exposing a directory that replaced an
    /// allowed file at a directory-only-denied name. Fails closed when the path
    /// cannot be matched.
    ///
    /// Unlike [`Self::hide_path_matches_name`], this does not apply the fail-closed
    /// 8.3 short-name over-match: it only ever receives canonical long names —
    /// host paths interned by lookup (which the over-match already denied while
    /// a hide-path list is active) or stored canonical paths from a checkpoint. A
    /// legitimate long name may itself contain a `~`+digit shape, so
    /// over-matching here would over-hide_path real entries; callers must not pass a
    /// guest-supplied short alias to this function.
    pub(super) fn hide_path_matches_path(&self, path: &Path, is_dir: bool) -> bool {
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            return true;
        };
        if !self.hide_path.needs_path_reconstruction() {
            return self.hide_path.matches_basename(name.as_bytes(), is_dir);
        }
        let Some(parent) = path.parent() else {
            return true;
        };
        let Some(rel_parent) = relative_path_string(parent, &self.root) else {
            return true;
        };
        self.hide_path.matches_relative(&rel_parent, name, is_dir)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// The mount-relative path of `path` under `root`, as a `/`-separated string.
///
/// Returns `None` when `path` is not lexically under `root`, so a hide-path check can
/// fail closed. The root itself yields the empty string.
fn relative_path_string(path: &Path, root: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let mut rel_str = String::new();
    for component in rel.components() {
        if let Component::Normal(part) = component {
            if !rel_str.is_empty() {
                rel_str.push('/');
            }
            rel_str.push_str(&part.to_string_lossy());
        }
    }
    Some(rel_str)
}

/// Map a guest-supplied component to the on-disk name a hide_path decision must use.
///
/// The current implementation validates the component and returns it unchanged:
/// Win32 alternate names (8.3 short names) are handled by a fail-closed
/// over-match in [`PassthroughFs::hide_path_matches_name`], because resolving the
/// long name requires a live child path and `GetLongPathNameW` is not available
/// on every volume. The [`Cow`] return leaves room for a future long-name
/// resolver without changing callers.
fn canonical_component(name: &CStr) -> io::Result<Cow<'_, str>> {
    super::validate_component(name).map(Cow::Borrowed)
}

/// Whether `component` could be an 8.3 short-name alias.
///
/// Short names encode a `~` followed by one or more decimal digits (for example
/// `NODE_M~1`). Any component of that shape is treated as a possible alias and
/// denied while a hide-path list is active, so a denied long name can never be
/// reached through its short form. See [`PassthroughFs::hide_path_matches_name`].
fn short_name_alias(component: &str) -> bool {
    component
        .as_bytes()
        .windows(2)
        .any(|pair| pair[0] == b'~' && pair[1].is_ascii_digit())
}
