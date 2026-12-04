//! Fixed-path test-host cgroup ownership. Never used by production runtime launch.

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::PathBuf;

use crate::{CgroupLimits, RunCgroup};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(super) struct QualificationCgroup {
    pub(super) group: RunCgroup,
    path: PathBuf,
    device: u64,
    inode: u64,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl QualificationCgroup {
    pub(super) fn create(attempt: u8) -> io::Result<Self> {
        // This qualification fixture uses uid 1000's delegated test root.
        // No environment variable, argument or input file can redirect this helper elsewhere.
        // SAFETY: geteuid has no arguments or side effects.
        if unsafe { libc::geteuid() } != 1000 {
            return Err(io::Error::other(
                "cgroup qualification requires the configured test user",
            ));
        }
        let path = PathBuf::from(format!(
            "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/msb-jailer-qualification-{}-{attempt}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let result = (|| {
            let file = File::options()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
                .open(&path)?;
            let stat = file.metadata()?;
            let group = RunCgroup::configure_empty(
                file.into(),
                CgroupLimits {
                    memory_bytes: 64 * 1024 * 1024,
                    swap_bytes: 0,
                    tasks: 1,
                },
            )
            .map_err(io::Error::other)?;
            Ok(Self {
                group,
                path: path.clone(),
                device: stat.dev(),
                inode: stat.ino(),
            })
        })();
        if result.is_err() {
            // No process can have been spawned by this helper before configuration succeeds.
            let _ = fs::remove_dir(&path);
        }
        result
    }

    pub(super) fn finish(&self) -> io::Result<()> {
        if !self.group.is_empty().map_err(io::Error::other)? {
            return Err(io::Error::other("qualification cgroup remains populated"));
        }
        let stat = fs::symlink_metadata(&self.path)?;
        if stat.dev() != self.device || stat.ino() != self.inode || !stat.is_dir() {
            return Err(io::Error::other("qualification cgroup identity changed"));
        }
        fs::remove_dir(&self.path)
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for QualificationCgroup {
    fn drop(&mut self) {
        // Test-only cleanup. Child guards run first; never kill an unrelated PID or recursively
        // remove a path. Failed cleanup remains on disk rather than hiding an uncertain owner.
        let _ = self.finish();
    }
}
