//! Mandatory abstract Unix-socket scoping for jailed custom-vsock routes.
//!
//! This restricts new abstract connections, not already-connected inherited descriptors. The
//! launcher must still close ambient descriptors and project only authorized filesystem sockets.

use std::io;
use std::marker::PhantomData;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::rc::Rc;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// First Landlock ABI implementing abstract Unix-socket scopes.
pub const CUSTOM_VSOCK_MIN_LANDLOCK_ABI: u32 = 6;
const CREATE_RULESET_VERSION: u32 = 1;
const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[repr(C)]
struct RulesetAttributes {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

/// Proof that this thread entered a new abstract-socket domain. Not transferable to another
/// thread: Landlock applies to the caller and future descendants, not pre-existing siblings.
pub struct AbstractSocketScope {
    thread: libc::pid_t,
    _thread_bound: PhantomData<Rc<()>>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl AbstractSocketScope {
    pub(crate) fn verify_current_thread(&self) -> io::Result<()> {
        // SAFETY: gettid has no arguments or side effects.
        if unsafe { libc::syscall(libc::SYS_gettid) } != self.thread as libc::c_long {
            return Err(io::Error::other("Landlock scope belongs to another thread"));
        }
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Read-only prerequisite check for admission. Unsupported, disabled or inaccessible Landlock
/// is an error, never permission to accept custom-vsock and remove its confinement later.
pub fn require_custom_vsock_landlock() -> io::Result<u32> {
    // SAFETY: VERSION requires a null attribute pointer and zero size; it allocates no ruleset.
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<u8>(),
            0usize,
            CREATE_RULESET_VERSION,
        )
    };
    if abi < 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "jailed custom-vsock requires Landlock ABI 6: {}",
                io::Error::last_os_error()
            ),
        ));
    }
    require_abi(abi as u32)?;
    Ok(abi as u32)
}

/// Install the mandatory scope before any VMM/worker threads or untrusted input processing.
/// This does not claim filesystem confinement or revoke previously connected sockets.
///
/// # Safety
/// Call only in the single-threaded runtime bootstrap. Failure must abort launch; the caller
/// must never enable AF_UNIX creation without retaining and validating the returned proof.
pub unsafe fn restrict_custom_vsock() -> io::Result<AbstractSocketScope> {
    require_custom_vsock_landlock()?;
    // Require the launcher's irreversible privilege boundary rather than silently repairing it.
    if unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } != 1 {
        return Err(io::Error::other(
            "Landlock activation requires no-new-privileges",
        ));
    }
    let attributes = RulesetAttributes {
        handled_access_fs: 0,
        handled_access_net: 0,
        scoped: SCOPE_ABSTRACT_UNIX_SOCKET,
    };
    // No best-effort ABI masking: every requested restriction is mandatory.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attributes,
            std::mem::size_of::<RulesetAttributes>(),
            0u32,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the syscall returned a new, independently owned descriptor.
    let ruleset = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    if unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0u32) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // Closing the ruleset does not undo the irreversible process restriction.
    drop(ruleset);
    Ok(AbstractSocketScope {
        thread: unsafe { libc::syscall(libc::SYS_gettid) } as libc::pid_t,
        _thread_bound: PhantomData,
    })
}

fn require_abi(abi: u32) -> io::Result<()> {
    if abi < CUSTOM_VSOCK_MIN_LANDLOCK_ABI {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "jailed custom-vsock requires Landlock ABI 6 or newer",
        ));
    }
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn older_abis_are_rejected_not_downgraded() {
        for abi in 0..6 {
            assert_eq!(
                require_abi(abi).unwrap_err().kind(),
                io::ErrorKind::Unsupported
            );
        }
        for abi in [6, 7, 8, u32::MAX] {
            require_abi(abi).unwrap();
        }
    }
}
