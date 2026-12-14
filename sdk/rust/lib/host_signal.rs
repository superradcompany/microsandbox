//! Host signal-handler compatibility for embedded SDK runtimes.

use tokio::signal::unix::{Signal, SignalKind};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Register a tokio signal listener whose installed action is safe for Go hosts.
///
/// Go installs its own handlers with `SA_ONSTACK` and aborts the process when a chained non-Go
/// handler enters one from an ordinary stack. `signal-hook-registry`, which tokio uses, installs
/// its action without that flag, so patch the action immediately after registration.
pub(crate) fn register(kind: SignalKind) -> std::io::Result<Signal> {
    let signal = tokio::signal::unix::signal(kind)?;
    ensure_handler_uses_alt_stack(kind.as_raw_value());
    Ok(signal)
}

/// Ensure the action installed for `signal` runs on the alternate signal stack.
fn ensure_handler_uses_alt_stack(signal: libc::c_int) {
    unsafe {
        let mut action = std::mem::MaybeUninit::<libc::sigaction>::uninit();
        if libc::sigaction(signal, std::ptr::null(), action.as_mut_ptr()) != 0 {
            return;
        }

        let mut action = action.assume_init();
        if action.sa_flags & libc::SA_ONSTACK != 0 {
            return;
        }

        action.sa_flags |= libc::SA_ONSTACK;
        let _ = libc::sigaction(signal, &action, std::ptr::null_mut());
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use tokio::signal::unix::SignalKind;

    #[tokio::test]
    async fn test_registered_signal_uses_alt_stack() {
        let _signal = super::register(SignalKind::window_change()).unwrap();

        unsafe {
            let mut action = std::mem::MaybeUninit::<libc::sigaction>::uninit();
            let rc = libc::sigaction(libc::SIGWINCH, std::ptr::null(), action.as_mut_ptr());
            assert_eq!(rc, 0, "failed to read SIGWINCH action");

            let action = action.assume_init();
            assert_ne!(
                action.sa_flags & libc::SA_ONSTACK,
                0,
                "SIGWINCH handler should run on the alternate signal stack"
            );
        }
    }
}
