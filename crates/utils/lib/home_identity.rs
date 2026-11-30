//! Canonical local-home identity shared by supervisor clients and servers.

use std::{io, path::Path};

use sha2::{Digest as _, Sha256};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Hash one canonical microsandbox home together with its operating-system user scope.
///
/// The raw path never crosses the supervisor protocol. Canonically equivalent path spellings
/// produce the same digest, while homes owned by another Unix user fail before discovery.
pub fn canonical_home_digest(home: &Path) -> io::Result<[u8; 32]> {
    let canonical = std::fs::canonicalize(home)?;
    let mut hasher = Sha256::new();
    hasher.update(b"microsandbox-home-v1\0");

    #[cfg(unix)]
    {
        use std::os::unix::{ffi::OsStrExt as _, fs::MetadataExt as _};

        let metadata = std::fs::metadata(&canonical)?;
        let effective_uid = unsafe { libc::geteuid() };
        if metadata.uid() != effective_uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "microsandbox home is not owned by the current user",
            ));
        }
        let path = canonical.as_os_str().as_bytes();
        hasher.update(b"unix\0");
        hasher.update(effective_uid.to_be_bytes());
        hasher.update((path.len() as u64).to_be_bytes());
        hasher.update(path);
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt as _;

        let path: Vec<u16> = canonical.as_os_str().encode_wide().collect();
        hasher.update(b"windows\0");
        hasher.update((path.len() as u64).to_be_bytes());
        for unit in path {
            hasher.update(unit.to_le_bytes());
        }
    }

    Ok(hasher.finalize().into())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn canonical_aliases_have_one_identity() {
        let parent = tempfile::tempdir().unwrap();
        let home = parent.path().join("home");
        let alias = parent.path().join("alias");
        std::fs::create_dir(&home).unwrap();
        symlink(&home, &alias).unwrap();

        assert_eq!(
            canonical_home_digest(&home).unwrap(),
            canonical_home_digest(&alias).unwrap()
        );
    }
}
