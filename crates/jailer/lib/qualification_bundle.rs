//! Fixed filesystem fixtures for namespace qualification, not production bundle provisioning.

use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(super) struct QualificationBundle {
    pub(super) immutable: File,
    pub(super) writable: File,
    pub(super) immutable_identity: crate::DescriptorIdentity,
    pub(super) writable_identity: crate::DescriptorIdentity,
    pub(super) path: PathBuf,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl QualificationBundle {
    pub(super) fn create() -> io::Result<Self> {
        // An administrator supplies this dedicated test filesystem. Never enable features on a
        // host filesystem or select a caller-provided program/path in the fixed-action helper.
        let path = PathBuf::from(format!(
            "/tmp/msb-jailer-verity-fixture/probe-{}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let prepare = || {
            let mut output = File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path.join("bundle"))?;
            output.write_all(b"immutable-capability")?;
            output.sync_all()?;
            drop(output);
            let immutable = File::open(path.join("bundle"))?;
            crate::verity::enable(immutable.as_fd())?;
            crate::verity::measure(immutable.as_fd())?;
            let writable = File::options()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path.join("disk"))?;
            // Keep identity inspection in preparation so errors also clean up fixture files.
            let immutable_identity =
                crate::DescriptorIdentity::capture(immutable.as_fd()).map_err(io::Error::other)?;
            let writable_identity =
                crate::DescriptorIdentity::capture(writable.as_fd()).map_err(io::Error::other)?;
            Ok((immutable, writable, immutable_identity, writable_identity))
        };
        match prepare() {
            Ok((immutable, writable, immutable_identity, writable_identity)) => Ok(Self {
                immutable,
                writable,
                immutable_identity,
                writable_identity,
                path,
            }),
            Err(error) => {
                let _ = fs::remove_file(path.join("bundle"));
                let _ = fs::remove_file(path.join("disk"));
                let _ = fs::remove_dir(path);
                Err(error)
            }
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for QualificationBundle {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.path.join("bundle"));
        let _ = fs::remove_file(self.path.join("disk"));
        let _ = fs::remove_dir(&self.path);
    }
}
