//! Narrow policy for the per-run resource broker, which deliberately stays in the host PID
//! namespace. It cannot reuse VMM rules whose signal safety depends on being namespace PID1.

use std::io;

use crate::{ArgumentCondition, SeccompFilter, SyscallRule};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Compile the final broker policy. The private root and exact handle set must already exist.
/// Unlike the VMM, the broker may send ancillary data, but only its authenticated core selects
/// the exact retained objects. No filesystem opens, process inspection or signals remain.
pub fn broker_seccomp_policy() -> io::Result<SeccompFilter> {
    compile(false)
}

/// Identity of both fixed broker stages; never accepts a tenant-authored policy.
pub fn broker_policy_digests() -> io::Result<([u8; 32], [u8; 32])> {
    Ok((
        bootstrap_policy()?.digest(),
        broker_seccomp_policy()?.digest(),
    ))
}

pub(crate) fn bootstrap_policy() -> io::Result<SeccompFilter> {
    compile(true)
}

fn compile(bootstrap: bool) -> io::Result<SeccompFilter> {
    let mut rules = Vec::new();
    for syscall in [
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_pread64,
        libc::SYS_close,
        libc::SYS_lseek,
        libc::SYS_ppoll,
        libc::SYS_recvmsg,
        libc::SYS_sendmsg,
        libc::SYS_recvfrom,
        libc::SYS_sendto,
        libc::SYS_accept4,
        libc::SYS_bind,
        libc::SYS_connect,
        libc::SYS_getsockopt,
        libc::SYS_setsockopt,
        libc::SYS_getsockname,
        libc::SYS_getpeername,
        libc::SYS_shutdown,
        libc::SYS_fstat,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_munmap,
        libc::SYS_madvise,
        libc::SYS_brk,
        libc::SYS_futex,
        libc::SYS_clock_gettime,
        libc::SYS_clock_nanosleep,
        libc::SYS_nanosleep,
        libc::SYS_getrandom,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_getuid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_getegid,
        libc::SYS_set_tid_address,
        libc::SYS_set_robust_list,
        libc::SYS_rseq,
        libc::SYS_sigaltstack,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sched_yield,
        libc::SYS_restart_syscall,
        libc::SYS_exit,
        libc::SYS_exit_group,
        // Datagram response endpoints live only in the broker's bounded private /run.
        libc::SYS_unlinkat,
    ] {
        rules.push(rule(syscall, vec![]));
    }
    #[cfg(target_arch = "x86_64")]
    for syscall in [libc::SYS_unlink, libc::SYS_poll] {
        rules.push(rule(syscall, vec![]));
    }
    for syscall in [libc::SYS_mmap, libc::SYS_mprotect] {
        rules.push(rule(
            syscall,
            if bootstrap {
                vec![]
            } else {
                vec![ArgumentCondition {
                    index: 2,
                    mask: libc::PROT_EXEC as u64,
                    value: 0,
                }]
            },
        ));
    }
    for command in [
        libc::F_GETFD,
        libc::F_SETFD,
        libc::F_GETFL,
        libc::F_SETFL,
        libc::F_DUPFD_CLOEXEC,
        libc::F_GET_SEALS,
    ] {
        rules.push(rule(libc::SYS_fcntl, vec![exact(1, command as u64)]));
    }
    for operation in [
        libc::PR_GET_NO_NEW_PRIVS,
        libc::PR_GET_DUMPABLE,
        libc::PR_GET_SECCOMP,
        libc::PR_GET_NAME,
        libc::PR_SET_NAME,
    ] {
        rules.push(rule(libc::SYS_prctl, vec![exact(0, operation as u64)]));
    }
    rules.push(rule(
        libc::SYS_prctl,
        vec![exact(0, libc::PR_SET_DUMPABLE as u64), exact(1, 0)],
    ));
    for kind in [libc::SOCK_STREAM, libc::SOCK_DGRAM, libc::SOCK_SEQPACKET] {
        rules.push(rule(
            libc::SYS_socket,
            vec![
                exact(0, libc::AF_UNIX as u64),
                ArgumentCondition {
                    index: 1,
                    mask: !((libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK) as u64),
                    value: kind as u64,
                },
                exact(2, 0),
            ],
        ));
    }
    let required = (libc::CLONE_VM | libc::CLONE_SIGHAND | libc::CLONE_THREAD) as u64;
    let optional = (libc::CLONE_FS
        | libc::CLONE_FILES
        | libc::CLONE_SYSVSEM
        | libc::CLONE_DETACHED
        | libc::CLONE_SETTLS
        | libc::CLONE_PARENT_SETTID
        | libc::CLONE_CHILD_SETTID
        | libc::CLONE_CHILD_CLEARTID) as u64;
    rules.push(rule(
        libc::SYS_clone,
        vec![ArgumentCondition {
            index: 0,
            mask: !optional,
            value: required,
        }],
    ));
    rules.push(rule(libc::SYS_prlimit64, vec![exact(0, 0), exact(2, 0)]));
    if bootstrap {
        // The loader sees only verified read-only bundle files inside the already-pivoted root.
        for syscall in [
            libc::SYS_openat,
            libc::SYS_readlinkat,
            libc::SYS_faccessat,
            libc::SYS_faccessat2,
            libc::SYS_getcwd,
        ] {
            rules.push(rule(syscall, vec![]));
        }
        #[cfg(target_arch = "x86_64")]
        for syscall in [
            libc::SYS_open,
            libc::SYS_stat,
            libc::SYS_lstat,
            libc::SYS_readlink,
            libc::SYS_access,
            libc::SYS_getrlimit,
        ] {
            rules.push(rule(syscall, vec![]));
        }
        #[cfg(target_arch = "x86_64")]
        rules.push(rule(libc::SYS_arch_prctl, vec![exact(0, 0x1002)]));
        rules.push(rule(
            libc::SYS_execveat,
            vec![exact(0, 79), exact(4, libc::AT_EMPTY_PATH as u64)],
        ));
        rules.push(rule(libc::SYS_seccomp, vec![exact(0, 1), exact(1, 1)]));
        // Read-only liveness verification of the pinned VM before activating the broker core.
        rules.push(rule(
            libc::SYS_pidfd_send_signal,
            vec![exact(0, 80), exact(1, 0), exact(2, 0), exact(3, 0)],
        ));
    }
    // Same strict pthread-only clone fallback as libc expects; no arbitrary clone3 flag pointer.
    SeccompFilter::compile_vmm(&rules)
}

fn rule(number: libc::c_long, conditions: Vec<ArgumentCondition>) -> SyscallRule {
    SyscallRule {
        number: number as u32,
        conditions,
    }
}

fn exact(index: u8, value: u64) -> ArgumentCondition {
    ArgumentCondition {
        index,
        mask: u64::MAX,
        value,
    }
}
