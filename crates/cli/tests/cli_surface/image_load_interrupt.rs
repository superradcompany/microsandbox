//! Interrupt handling for piped image archives.

use std::io::Write;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[test]
fn image_load_sigterm_removes_partial_stdin_archive() {
    let home = tempfile::tempdir().unwrap();
    let staging = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_msb"))
        .args(["load", "--quiet"])
        .env("MSB_HOME", home.path())
        .env("TMPDIR", staging.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();

    let probe = (|| -> std::io::Result<_> {
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"partial archive")?;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            // Wait until stdin staging has actually started, while keeping the pipe open.
            let copied = staging.path().read_dir()?.flatten().any(|entry| {
                entry
                    .metadata()
                    .is_ok_and(|metadata| metadata.is_file() && metadata.len() > 0)
            });
            if copied {
                break;
            }
            if child.try_wait()?.is_some() || Instant::now() >= deadline {
                return Err(std::io::Error::other("load did not stage its stdin"));
            }
            thread::sleep(Duration::from_millis(10));
        }

        // SAFETY: This is our spawned child and try_wait has not reaped it.
        if unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            thread::sleep(Duration::from_millis(10));
        }
        Err(std::io::Error::other("load did not exit after SIGTERM"))
    })();
    if probe.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }

    assert_eq!(probe.unwrap().code(), Some(143));
    assert_eq!(staging.path().read_dir().unwrap().count(), 0);
}
