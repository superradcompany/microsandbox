//! Fixed, empty mount staging for the administrator-installed namespace qualification helper.

use std::fs::{self, File};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::PathBuf;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(super) struct QualificationRoot {
    pub(super) bundle: crate::qualification_bundle::QualificationBundle,
    _directory: OwnedFd,
    path: PathBuf,
    identity: (u64, u64),
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl QualificationRoot {
    pub(super) fn create() -> io::Result<Self> {
        let bundle = crate::qualification_bundle::QualificationBundle::create()?;
        let path = PathBuf::from(format!("/tmp/msb-jailer-root-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(&path)?;
        let stat = file.metadata()?;
        Ok(Self {
            bundle,
            _directory: file.into(),
            path,
            identity: (stat.dev(), stat.ino()),
        })
    }

    pub(super) fn finish(&self) -> io::Result<()> {
        let stat = fs::symlink_metadata(&self.path)?;
        if !stat.is_dir() || (stat.dev(), stat.ino()) != self.identity {
            return Err(io::Error::other("qualification staging identity changed"));
        }
        // Mounts exist only in the child namespace; no host files are created below this root.
        fs::remove_dir(&self.path)
    }

    pub(super) fn child_staging(&self) -> io::Result<OwnedFd> {
        // Cloning the mount namespace disconnects parent-tree descriptors from the child's tree.
        // Re-resolve ONLY this generated empty mountpoint, never a user resource. The parent's
        // retained descriptor pins the original inode; identity checks reject replacement races.
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(&self.path)?;
        let actual = file.metadata()?;
        if (actual.dev(), actual.ino()) != self.identity {
            return Err(io::Error::other(
                "child staging differs from pinned launch staging",
            ));
        }
        Ok(file.into())
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for QualificationRoot {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}
