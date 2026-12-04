//! Irreversible post-mount restrictions for the single-threaded namespace child.

use std::io;

use crate::LimitPlan;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

// Lock out root/set-ID capability recovery and ambient capabilities; KEEP_CAPS stays disabled.
const SECURE_BITS: libc::c_ulong = 1 | 2 | 4 | 8 | 32 | 64 | 128;
const CAPABILITY_VERSION_3: u32 = 0x2008_0522;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[repr(C)]
struct CapabilityHeader {
    version: u32,
    pid: i32,
}

#[derive(Default)]
#[repr(C)]
struct CapabilityWords {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Drop namespace capabilities and impose exact finite process limits after mount setup.
/// Supplementary groups are deliberately retained according to the parent-verified identity.
/// This does not install seccomp, attest cgroups, or authorize runtime activation. Linux exec
/// resets dumpability: call `restrict_runtime_dumpability` again immediately after runtime exec.
///
/// # Safety
/// Only call in the dedicated single-threaded PID-namespace child after resource preparation.
/// Any failure requires terminating that child; partially applied restrictions are irreversible.
/// Surviving descriptor numbers must already fit below `limits.open_files`.
pub unsafe fn restrict_namespace_child(limits: &LimitPlan) -> io::Result<()> {
    if unsafe { libc::getpid() } != 1 {
        return Err(io::Error::other("VMM must be namespace PID 1"));
    }
    restrict_mapped_child(limits)
}

/// Common irreversible restrictions. Broker stage one checks its *different* namespace
/// contract before entering this function; the public VMM entry still requires PID 1.
pub(crate) fn restrict_mapped_child(limits: &LimitPlan) -> io::Result<()> {
    if unsafe { libc::geteuid() } != 0
        || limits.open_files < 3
        || limits.open_files == u32::MAX
        || limits.user_processes == 0
        || limits.user_processes == u32::MAX
        || limits.locked_memory_bytes == u64::MAX
    {
        return Err(io::Error::other("invalid child restriction preconditions"));
    }
    for (resource, value) in [
        (libc::RLIMIT_CORE, 0),
        (libc::RLIMIT_NOFILE, u64::from(limits.open_files)),
        (libc::RLIMIT_NPROC, u64::from(limits.user_processes)),
        (libc::RLIMIT_MEMLOCK, limits.locked_memory_bytes),
    ] {
        let requested = libc::rlimit {
            rlim_cur: value,
            rlim_max: value,
        };
        if unsafe { libc::setrlimit(resource, &requested) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut actual = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::getrlimit(resource, &mut actual) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if actual.rlim_cur != value || actual.rlim_max != value {
            return Err(io::Error::other("child resource limit readback differs"));
        }
    }

    prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0)?;
    prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL as _, 0)?;
    prctl(libc::PR_SET_SECUREBITS, SECURE_BITS, 0)?;
    // capset v3 represents 64 capabilities. Refuse a future larger kernel set rather than
    // truncating it and accidentally retaining unrepresentable privilege.
    let beyond = unsafe { libc::prctl(libc::PR_CAPBSET_READ, 64, 0, 0, 0) };
    if beyond != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL) {
        return Err(io::Error::other("unsupported kernel capability width"));
    }
    for capability in 0..64 {
        let present = unsafe { libc::prctl(libc::PR_CAPBSET_READ, capability, 0, 0, 0) };
        if present == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
            break;
        }
        if present < 0 {
            return Err(io::Error::last_os_error());
        }
        prctl(libc::PR_CAPBSET_DROP, capability as _, 0)?;
        if unsafe { libc::prctl(libc::PR_CAPBSET_READ, capability, 0, 0, 0) } != 0 {
            return Err(io::Error::other("capability bounding-set drop failed"));
        }
    }
    let header = CapabilityHeader {
        version: CAPABILITY_VERSION_3,
        pid: 0,
    };
    let empty = [CapabilityWords::default(), CapabilityWords::default()];
    if unsafe { libc::syscall(libc::SYS_capset, &header, empty.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut actual = [CapabilityWords::default(), CapabilityWords::default()];
    if unsafe { libc::syscall(libc::SYS_capget, &header, actual.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if actual
        .iter()
        .any(|word| word.effective | word.permitted | word.inheritable != 0)
        || unsafe { libc::prctl(libc::PR_GET_SECUREBITS, 0, 0, 0, 0) } != SECURE_BITS as i32
    {
        return Err(io::Error::other(
            "runtime retained capabilities or unlocked securebits",
        ));
    }
    restrict_runtime_dumpability()
}

/// Reassert non-dumpability after exec, before processing untrusted runtime input.
/// Requires inherited no-new-privileges; does not claim the remainder of confinement is ready.
pub fn restrict_runtime_dumpability() -> io::Result<()> {
    if unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } != 1 {
        return Err(io::Error::other("runtime requires no-new-privileges"));
    }
    prctl(libc::PR_SET_DUMPABLE, 0, 0)?;
    if unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(io::Error::other("runtime remains dumpable"));
    }
    Ok(())
}

fn prctl(option: i32, arg2: libc::c_ulong, arg3: libc::c_ulong) -> io::Result<()> {
    if unsafe { libc::prctl(option, arg2, arg3, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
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
    fn ordinary_process_rejection_precedes_mutation() {
        assert_ne!(unsafe { libc::getpid() }, 1);
        let before = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
        let limits = LimitPlan {
            memory_bytes: 1024 * 1024,
            swap_bytes: 0,
            processes: 1,
            open_files: 64,
            user_processes: 64,
            locked_memory_bytes: 0,
        };
        assert!(unsafe { restrict_namespace_child(&limits) }.is_err());
        assert_eq!(
            unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) },
            before
        );
    }
}
