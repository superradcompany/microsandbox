//! Spawn SDK-owned processes without changing the Unix host's signal handlers.

use std::io;

#[cfg(not(unix))]
pub(crate) use tokio::process::Child;
use tokio::process::Command;
#[cfg(unix)]
pub(crate) use unix::Child;

#[cfg(unix)]
mod unix;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Spawn a child that can outlive its SDK handle.
pub(crate) fn spawn(command: &mut Command) -> io::Result<Child> {
    #[cfg(unix)]
    return Child::spawn(command.as_std_mut(), false);
    #[cfg(not(unix))]
    command.spawn()
}

/// Spawn a helper that should be terminated if its caller drops it.
pub(crate) fn spawn_kill_on_drop(command: &mut Command) -> io::Result<Child> {
    #[cfg(unix)]
    return Child::spawn(command.as_std_mut(), true);
    #[cfg(not(unix))]
    command.kill_on_drop(true).spawn()
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, unix))]
mod tests {
    use std::env;
    use std::mem::MaybeUninit;
    use std::process::{Command as StdCommand, Stdio};
    use std::ptr;
    use std::thread;
    use std::time::{Duration, Instant};

    use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, sigaction};
    use tokio::process::Command;

    #[test]
    fn spawn_and_wait_preserve_sigchld_handler() {
        const FIXTURE_ENV: &str = "MSB_TEST_SIGCHLD_PRESERVATION";

        // SIGCHLD disposition and Tokio's signal registration are process-wide.
        if env::var_os(FIXTURE_ENV).is_some() {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(sigchld_fixture());
            return;
        }

        let mut fixture = StdCommand::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "runtime::child_process::tests::spawn_and_wait_preserve_sigchld_handler",
                "--nocapture",
            ])
            .env(FIXTURE_ENV, "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(15);
        while fixture.try_wait().unwrap().is_none() {
            if Instant::now() >= deadline {
                let _ = fixture.kill();
                let _ = fixture.wait();
                panic!("SIGCHLD fixture timed out");
            }
            thread::sleep(Duration::from_millis(20));
        }

        let output = fixture.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("SIGCHLD fixture passed"),
            "SIGCHLD fixture failed: {}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status
        );
    }

    async fn sigchld_fixture() {
        extern "C" fn handle_sigchld(_: libc::c_int) {}

        let action = SigAction::new(
            SigHandler::Handler(handle_sigchld),
            SaFlags::SA_ONSTACK,
            SigSet::empty(),
        );
        // SAFETY: The handler has static lifetime and does no work in signal context.
        unsafe { sigaction(Signal::SIGCHLD, &action) }.unwrap();
        let expected = sigchld_disposition();

        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "read -r line || exit 42"])
            .stdin(Stdio::piped());
        let mut child = super::spawn(&mut command).unwrap();
        assert_eq!(
            sigchld_disposition(),
            expected,
            "SIGCHLD changed after spawn"
        );

        // Hold stdin open until wait has polled the still-running child.
        let stdin = child.stdin.take().unwrap();
        let (status, ()) = tokio::join!(biased; child.wait(), async { drop(stdin) });

        assert_eq!(status.unwrap().code(), Some(42));
        assert_eq!(
            sigchld_disposition(),
            expected,
            "SIGCHLD changed after wait"
        );
        println!("SIGCHLD fixture passed");
    }

    fn sigchld_disposition() -> (libc::sighandler_t, libc::c_int) {
        let mut action = MaybeUninit::<libc::sigaction>::uninit();
        // SAFETY: A null new action queries the disposition into writable storage.
        let result = unsafe { libc::sigaction(libc::SIGCHLD, ptr::null(), action.as_mut_ptr()) };
        assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
        // SAFETY: The successful query initialized the action.
        let action = unsafe { action.assume_init() };
        (action.sa_sigaction, action.sa_flags)
    }
}
