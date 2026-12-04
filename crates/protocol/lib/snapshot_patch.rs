//! Private input to the isolated snapshot child-disk editor.

use serde::{Deserialize, Serialize};

/// This argument selects the editor in the embedded guest running as PID 1.
pub const BOOT_ARG: &str = "--msb-private-disk-editor-v1";
/// Acknowledged only after the edited filesystem has been synced and unmounted.
pub const RECEIPT: &str = "microsandbox-private-disk-editor/1";

/// Paths are Linux bytes, including names discovered by CopyDir. File data is
/// streamed in order from one separate file so large inputs do not expand into JSON.
#[derive(Serialize, Deserialize)]
pub struct Edit {
    /// Absolute path in the captured filesystem.
    pub path: Vec<u8>,
    /// Operation requested on this path.
    pub action: Action,
}

/// Ordered mutations on the mounted guest view.
#[derive(Serialize, Deserialize)]
pub enum Action {
    /// Ensure a directory exists. An existing directory keeps its metadata.
    Directory {
        /// Unix permission bits.
        mode: u32,
    },
    /// Copy a directory and preserve its declared permissions.
    CopyDirectory {
        /// Unix permission bits of the source directory.
        mode: u32,
        /// Merge with a directory or replace another existing entry.
        replace: bool,
    },
    /// Replace or create a regular file with the next bytes from the payload.
    Write {
        /// Unix permission bits.
        mode: u32,
        /// Permit replacement of an existing entry.
        replace: bool,
        /// Exact byte count from the ordered data stream.
        len: u64,
    },
    /// Append the next bytes to an existing regular file.
    Append {
        /// Exact byte count from the ordered data stream.
        len: u64,
    },
    /// Create a symbolic link with a guest-local target.
    Symlink {
        /// Raw guest symlink target.
        target: Vec<u8>,
        /// Permit replacement of an existing entry.
        replace: bool,
    },
    /// Remove the named entry, including a directory tree.
    Remove,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Check a destination using Linux path semantics, independently of the host platform.
/// Filesystem existence, symlinks and operation-specific requirements are checked by the editor.
pub fn validate_destination(path: &[u8]) -> std::io::Result<()> {
    let mut has_name = false;
    for component in path.split(|byte| *byte == b'/') {
        if component == b".." {
            return Err(std::io::Error::other(
                "expected an absolute non-root guest path",
            ));
        }
        has_name |= !component.is_empty() && component != b".";
    }
    if !path.starts_with(b"/") || !has_name {
        return Err(std::io::Error::other(
            "expected an absolute non-root guest path",
        ));
    }
    Ok(())
}

/// Check a symlink target without resolving it in the guest filesystem.
/// Relative, absolute and dangling targets remain valid.
pub fn validate_symlink_target(target: &[u8]) -> std::io::Result<()> {
    if target.is_empty() || target.contains(&0) {
        return Err(std::io::Error::other(
            "symlink target must be non-empty and contain no NUL bytes",
        ));
    }
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::ffi::OsStr;
    #[cfg(unix)]
    use std::os::unix::ffi::OsStrExt;
    #[cfg(unix)]
    use std::path::{Component, Path};

    #[cfg(unix)]
    use super::validate_destination;
    use super::validate_symlink_target;

    #[test]
    fn symlink_target_rejects_empty_and_nul_values() {
        for target in [b"".as_slice(), b"target\0name".as_slice()] {
            let error = validate_symlink_target(target).unwrap_err();

            assert_eq!(
                error.to_string(),
                "symlink target must be non-empty and contain no NUL bytes",
                "{target:?}"
            );
        }
    }

    #[test]
    fn symlink_target_accepts_unresolved_guest_paths() {
        for target in [
            b"../missing".as_slice(),
            b"/missing".as_slice(),
            b"name\xff".as_slice(),
        ] {
            assert!(validate_symlink_target(target).is_ok(), "{target:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn destination_validation_preserves_the_editors_unix_path_rules() {
        // Synthetic byte paths include separators, dot components, backslashes,
        // NUL and non-UTF-8 names. Filesystem-level errors remain deferred.
        let alphabet = [b'/', b'.', b'a', b'\\', 0, 0xff];
        for len in 0..=7 {
            for mut value in 0..alphabet.len().pow(len) {
                let mut bytes = vec![0; len as usize];
                for byte in &mut bytes {
                    *byte = alphabet[value % alphabet.len()];
                    value /= alphabet.len();
                }
                let path = Path::new(OsStr::from_bytes(&bytes));
                let accepted = path.is_absolute()
                    && path.file_name().is_some()
                    && !path.components().any(|c| c == Component::ParentDir);
                assert_eq!(validate_destination(&bytes).is_ok(), accepted, "{bytes:?}");
            }
        }
    }
}
