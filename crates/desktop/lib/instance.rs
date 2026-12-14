//! Per-user process ownership and coalesced requests to reveal the existing window.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Startup must acquire ownership before constructing a runtime or a native window.
pub(crate) enum Launch {
    /// Keep this guard alive until the event loop and its window have exited.
    Primary(Instance),
    /// The existing process was asked to reveal its window; this process must exit.
    Existing,
}

/// The OS releases ownership on normal exit or process death, without deleting the lock file.
pub(crate) struct Instance {
    /// Held open for the whole GUI lifetime; never unlinked while another process may open it.
    _lock: File,
    /// An empty marker coalesces activation requests without carrying executable input.
    activation: PathBuf,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Instance {
    /// Acquire the same identity for live, preview, and differently located app copies.
    ///
    /// The identity deliberately does not depend on the runtime catalog or executable path.
    pub fn acquire() -> Result<Launch> {
        let directory = dirs::data_local_dir()
            .context("Cannot locate the per-user desktop instance directory")?
            .join("microsandbox-desktop/instance");
        Self::acquire_in(&directory)
    }

    /// Atomically claim a per-user identity, or signal its current owner.
    fn acquire_in(directory: &Path) -> Result<Launch> {
        let mut directory_builder = fs::DirBuilder::new();
        directory_builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            directory_builder.mode(0o700);
        }
        directory_builder
            .create(directory)
            .context("Cannot create the desktop instance directory")?;

        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options
            .open(directory.join("instance.lock"))
            .context("Cannot open the desktop instance lock")?;
        let activation = directory.join("activate");
        match lock.try_lock() {
            Ok(()) => Ok(Launch::Primary(Self {
                _lock: lock,
                activation,
            })),
            Err(TryLockError::WouldBlock) => {
                match options.create_new(true).open(&activation) {
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error).context("Cannot activate the existing window"),
                }
                Ok(Launch::Existing)
            }
            Err(TryLockError::Error(error)) => {
                Err(error).context("Cannot establish exclusive desktop ownership")
            }
        }
    }

    /// Consume pending requests; atomic removal avoids losing a concurrent new request.
    pub fn take_activation(&self) -> io::Result<bool> {
        match fs::remove_file(&self.activation) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::process::{Child, Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    use super::*;

    /// Always reap contenders, including when an assertion fails before shutdown.
    struct Contender(Child);

    impl Drop for Contender {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// Exercise OS ownership across concurrent processes, notification, and abrupt death.
    #[test]
    fn one_owner_across_processes_and_crash_recovery() -> Result<()> {
        if let Some(directory) = std::env::var_os("MSB_DESKTOP_INSTANCE_FIXTURE") {
            return contender(Path::new(&directory));
        }

        let home = tempfile::tempdir()?;
        let mut children = Vec::new();
        for _ in 0..6 {
            children.push(Contender(
                Command::new(std::env::current_exe()?)
                    .args([
                        "--exact",
                        "instance::tests::one_owner_across_processes_and_crash_recovery",
                        "--nocapture",
                    ])
                    .env("MSB_DESKTOP_INSTANCE_FIXTURE", home.path())
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .spawn()?,
            ));
        }

        wait_until(|| {
            children
                .iter_mut()
                .map(|child| child.0.try_wait().expect("read child status").is_some())
                .filter(|finished| *finished)
                .count()
                == 5
        });
        let winners: Vec<_> = fs::read_dir(home.path())?
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().starts_with("owner-"))
            .collect();
        assert_eq!(
            winners.len(),
            1,
            "exactly one concurrent launch owns the GUI"
        );
        let mut owner = None;
        for (index, child) in children.iter_mut().enumerate() {
            match child.0.try_wait()? {
                Some(status) => assert!(status.success(), "secondary launch must exit cleanly"),
                None => owner = Some(index),
            }
        }
        let owner = &mut children[owner.expect("one running owner")];
        owner.0.stdin.as_mut().unwrap().write_all(b"a")?;
        wait_until(|| home.path().join("activated").exists());

        // Simulate a crash, without giving the owner an opportunity to clean up files.
        owner.0.kill()?;
        owner.0.wait()?;
        let Launch::Primary(recovered) = Instance::acquire_in(home.path())? else {
            panic!("a dead process must not leave stale ownership");
        };
        assert!(!recovered.take_activation()?);
        drop(recovered);
        assert!(matches!(
            Instance::acquire_in(home.path())?,
            Launch::Primary(_)
        ));

        let invalid = home.path().join("not-a-directory");
        fs::write(&invalid, b"occupied")?;
        assert!(Instance::acquire_in(&invalid).is_err());
        Ok(())
    }

    /// Subprocess side of the OS-boundary test, holding ownership until the parent kills it.
    fn contender(directory: &Path) -> Result<()> {
        if let Launch::Primary(instance) = Instance::acquire_in(directory)? {
            fs::write(directory.join(format!("owner-{}", std::process::id())), [])?;
            let mut command = [0];
            std::io::stdin().read_exact(&mut command)?;
            assert_eq!(command, [b'a']);
            assert!(
                instance.take_activation()?,
                "secondary launches request focus"
            );
            assert!(!instance.take_activation()?, "requests are coalesced");
            fs::write(directory.join("activated"), [])?;
            let _ = std::io::stdin().read_exact(&mut command);
        }
        Ok(())
    }

    /// Bound process coordination so a lock regression fails instead of hanging the suite.
    fn wait_until(mut ready: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for contenders"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }
}
