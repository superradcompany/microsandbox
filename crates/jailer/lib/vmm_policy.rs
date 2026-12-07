//! Candidate final-stage policy for the pinned KVM VMM and in-process devices.
//!
//! This is not the launcher's namespace/mount policy. Install only after the
//! private root, descriptor closure, credentials and limits are established.
//! File operations rely on that capability boundary; seccomp cannot inspect
//! pathnames. Keeping a host directory descriptor would invalidate this policy.
//! Qualification against complete jailed VM workflows is required before admission.

use std::io;

use kvm_bindings::*;

use crate::{ArgumentCondition, SeccompFilter, SyscallRule};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Linux UAPI `_IOW(0x94, 9, int)` (`FICLONE`), identical on x86_64 and aarch64 glibc/musl.
const FICLONE: u64 = 0x4004_9409;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Compile the final native VMM policy. The exact digest belongs in the verified
/// runtime bundle, not in mutable sandbox configuration. No tracing-mode fallback.
pub fn vmm_seccomp_policy() -> io::Result<SeccompFilter> {
    compile_vmm_policy(false)
}

/// Install the Unix-route variant on the bootstrap thread that entered the Landlock scope.
/// Return its artifact digest only after TSYNC succeeds. Do not return a transferable filter:
/// compiling on a scoped thread must not authorize installation on an unscoped thread later.
/// Filesystem sockets still require exact private-root projections and descriptor closure.
pub fn activate_scoped_vmm_seccomp(scope: &crate::AbstractSocketScope) -> io::Result<[u8; 32]> {
    scope.verify_current_thread()?;
    let policy = compile_vmm_policy(true)?;
    policy.install_tsync()?;
    Ok(policy.digest())
}

fn compile_vmm_policy(scoped_unix: bool) -> io::Result<SeccompFilter> {
    SeccompFilter::compile_final_vmm(&vmm_rules(scoped_unix))
}

/// Bundle-bound bootstrap/final policy identities. Compilation does not authorize installation.
pub fn jail_policy_digests(custom_vsock: bool) -> io::Result<([u8; 32], [u8; 32])> {
    Ok((
        bootstrap_policy(custom_vsock)?.digest(),
        compile_vmm_policy(custom_vsock)?.digest(),
    ))
}

pub(crate) fn bootstrap_policy(custom_vsock: bool) -> io::Result<SeccompFilter> {
    let mut rules = vmm_rules(custom_vsock);
    // Only the trusted bootstrap executable can occupy this slot. It is closed atomically on
    // exec, and the runtime must stack the final no-exec filter before processing guest input.
    rules.push(rule(
        libc::SYS_execveat,
        vec![exact(0, 79), exact(4, libc::AT_EMPTY_PATH as u64)],
    ));
    rules.push(rule(libc::SYS_seccomp, vec![exact(0, 1), exact(1, 1)]));
    // The newly executed x86 ELF loader installs its initial TLS base. Workers subsequently
    // use CLONE_SETTLS; the final filter deliberately has no architecture-control syscall.
    #[cfg(target_arch = "x86_64")]
    rules.push(rule(libc::SYS_arch_prctl, vec![exact(0, 0x1002)]));
    if custom_vsock {
        // The newly executed single-threaded runtime reenters its own nested scope before it
        // creates threads. These calls can only add restrictions; the final policy removes them.
        rules.push(rule(libc::SYS_landlock_create_ruleset, vec![]));
        rules.push(rule(libc::SYS_landlock_restrict_self, vec![]));
    }
    SeccompFilter::compile_vmm(&rules)
}

fn vmm_rules(scoped_unix: bool) -> Vec<SyscallRule> {
    let mut rules = Vec::new();
    // The filesystem backend uses the 24-byte Linux open_how ABI for contained opens.
    // Like the existing openat rule this operates only on private-root paths and retained
    // descriptors. The resolver can add kernel containment checks, not host authority.
    rules.push(rule(libc::SYS_openat2, vec![exact(3, 24)]));
    // The virtio block backend separately submits and waits for dirty ranges on its own
    // disk image. fsync is already permitted; admit only the two flags that backend emits.
    for flags in [
        libc::SYNC_FILE_RANGE_WRITE,
        libc::SYNC_FILE_RANGE_WAIT_AFTER,
    ] {
        rules.push(rule(
            libc::SYS_sync_file_range,
            vec![exact(3, flags as u64)],
        ));
    }
    // Rust/libc allocation, Tokio/epoll, console and block/virtiofs data paths.
    // No process creation, namespace changes, tracing, executable launch, kernel
    // programmable interfaces or access to another process's descriptors.
    for number in [
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_pread64,
        libc::SYS_pwrite64,
        libc::SYS_preadv,
        libc::SYS_pwritev,
        libc::SYS_close,
        libc::SYS_lseek,
        libc::SYS_fstat,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_openat,
        libc::SYS_readlinkat,
        libc::SYS_getdents64,
        libc::SYS_fsync,
        libc::SYS_fdatasync,
        libc::SYS_ftruncate,
        libc::SYS_fallocate,
        libc::SYS_fstatfs,
        libc::SYS_statfs,
        libc::SYS_unlinkat,
        libc::SYS_renameat,
        libc::SYS_renameat2,
        libc::SYS_mkdirat,
        libc::SYS_linkat,
        libc::SYS_symlinkat,
        libc::SYS_fchmod,
        libc::SYS_fchmodat,
        libc::SYS_fchown,
        libc::SYS_fchownat,
        libc::SYS_utimensat,
        libc::SYS_getxattr,
        libc::SYS_lgetxattr,
        libc::SYS_fgetxattr,
        libc::SYS_listxattr,
        libc::SYS_llistxattr,
        libc::SYS_flistxattr,
        libc::SYS_setxattr,
        libc::SYS_lsetxattr,
        libc::SYS_fsetxattr,
        libc::SYS_removexattr,
        libc::SYS_lremovexattr,
        libc::SYS_fremovexattr,
        libc::SYS_flock,
        libc::SYS_faccessat,
        libc::SYS_faccessat2,
        libc::SYS_copy_file_range,
        libc::SYS_sendfile,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mprotect,
        libc::SYS_mremap,
        libc::SYS_madvise,
        // Upstream msb_krun_vmm samples live host-resident guest memory with mincore(2).
        // Remove once upstream libkrun exposes a /proc/self/pagemap residency sampler.
        libc::SYS_mincore,
        libc::SYS_msync,
        libc::SYS_brk,
        libc::SYS_mlock,
        libc::SYS_munlock,
        libc::SYS_getrandom,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_getuid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_getegid,
        libc::SYS_getgroups,
        libc::SYS_clock_gettime,
        libc::SYS_clock_nanosleep,
        libc::SYS_gettimeofday,
        libc::SYS_nanosleep,
        libc::SYS_sched_yield,
        libc::SYS_sched_getaffinity,
        libc::SYS_sched_setaffinity,
        libc::SYS_sigaltstack,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_rt_sigtimedwait,
        libc::SYS_rt_sigsuspend,
        libc::SYS_set_tid_address,
        libc::SYS_set_robust_list,
        libc::SYS_rseq,
        libc::SYS_futex,
        libc::SYS_restart_syscall,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_epoll_create1,
        libc::SYS_epoll_ctl,
        libc::SYS_epoll_pwait,
        libc::SYS_epoll_pwait2,
        libc::SYS_eventfd2,
        libc::SYS_timerfd_create,
        libc::SYS_timerfd_settime,
        libc::SYS_timerfd_gettime,
        libc::SYS_pipe2,
        libc::SYS_dup,
        libc::SYS_dup3,
        libc::SYS_ppoll,
        libc::SYS_pselect6,
        libc::SYS_recvfrom,
        libc::SYS_recvmsg,
        libc::SYS_sendto,
        libc::SYS_recvmmsg,
        libc::SYS_accept4,
        libc::SYS_bind,
        libc::SYS_connect,
        libc::SYS_listen,
        libc::SYS_shutdown,
        libc::SYS_getsockname,
        libc::SYS_getpeername,
        libc::SYS_getsockopt,
        libc::SYS_setsockopt,
        libc::SYS_uname,
        libc::SYS_getcwd,
    ] {
        rules.push(rule(number, vec![]));
    }
    // The resource broker owns recovery and transfers bounded capabilities into the VMM.
    // Neither sendmsg nor sendmmsg is allowed here: seccomp cannot inspect their pointed-to
    // ancillary data, and an FD-number exception can be recycled with dup2/dup3. Ordinary
    // bytes still use write/writev/sendto; there is no runtime descriptor-export exception.
    // Older x86 libc paths have separate syscalls; aarch64 only uses *at/epoll_pwait.
    #[cfg(target_arch = "x86_64")]
    for number in [
        libc::SYS_open,
        libc::SYS_stat,
        libc::SYS_lstat,
        libc::SYS_readlink,
        libc::SYS_access,
        libc::SYS_poll,
        libc::SYS_select,
        libc::SYS_epoll_wait,
        libc::SYS_dup2,
        libc::SYS_pipe,
        libc::SYS_unlink,
        libc::SYS_rename,
        libc::SYS_mkdir,
        libc::SYS_rmdir,
        libc::SYS_getrlimit,
    ] {
        rules.push(rule(number, vec![]));
    }

    // Only pthread-style clones: no separate process, namespace, vfork, ptrace
    // or exit signal. All high bits are checked, not just the flags' low word.
    let required = (libc::CLONE_VM | libc::CLONE_SIGHAND | libc::CLONE_THREAD) as u64;
    let optional = (libc::CLONE_FS
        | libc::CLONE_FILES
        | libc::CLONE_SYSVSEM
        // musl pthread_create still supplies this legacy, kernel-ignored bit.
        // CLONE_PIDFD is not allowed, nor any process/namespace creation flag.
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
    // The namespace init is the runtime. Signal only its own threads.
    rules.push(rule(libc::SYS_tgkill, vec![exact(0, 1)]));
    // Queries only; finite jail limits must not be raised by the runtime.
    rules.push(rule(libc::SYS_prlimit64, vec![exact(0, 0), exact(2, 0)]));
    for command in [
        libc::F_GETFD,
        libc::F_SETFD,
        libc::F_GETFL,
        libc::F_SETFL,
        libc::F_DUPFD_CLOEXEC,
        libc::F_GETLK,
        libc::F_SETLK,
        libc::F_SETLKW,
        libc::F_OFD_GETLK,
        libc::F_OFD_SETLK,
        libc::F_OFD_SETLKW,
        libc::F_GET_SEALS,
    ] {
        rules.push(rule(libc::SYS_fcntl, vec![exact(1, command as u64)]));
    }
    // The host grants an already size-bounded memfd for branch RAM. Finishing capture may
    // only add the immutable publication seals; it cannot remove seals or resize the grant.
    rules.push(rule(
        libc::SYS_fcntl,
        vec![
            exact(1, libc::F_ADD_SEALS as u64),
            exact(
                2,
                (libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_WRITE | libc::F_SEAL_SEAL)
                    as u64,
            ),
        ],
    ));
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
    // In-process networking is an explicit profile authority, not an egress
    // isolation guarantee. No raw, packet, netlink or ambient abstract Unix sockets.
    for domain in [libc::AF_INET, libc::AF_INET6] {
        let ping_protocol = if domain == libc::AF_INET {
            libc::IPPROTO_ICMP
        } else {
            libc::IPPROTO_ICMPV6
        };
        // socket2 uses explicit TCP/UDP; the ping relay uses restricted datagram
        // ICMP sockets (not SOCK_RAW). Match each protocol to its socket type.
        for (kind, protocol) in [
            (libc::SOCK_STREAM, 0),
            (libc::SOCK_STREAM, libc::IPPROTO_TCP),
            (libc::SOCK_DGRAM, 0),
            (libc::SOCK_DGRAM, libc::IPPROTO_UDP),
            (libc::SOCK_DGRAM, ping_protocol),
        ] {
            rules.push(rule(
                libc::SYS_socket,
                vec![
                    exact(0, domain as u64),
                    ArgumentCondition {
                        index: 1,
                        mask: !((libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK) as u64),
                        value: kind as u64,
                    },
                    exact(2, protocol as u64),
                ],
            ));
        }
    }
    if scoped_unix {
        for kind in [libc::SOCK_STREAM, libc::SOCK_DGRAM] {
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
    }
    rules.push(rule(
        libc::SYS_socketpair,
        vec![
            exact(0, libc::AF_UNIX as u64),
            ArgumentCondition {
                index: 1,
                mask: !((libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK) as u64),
                value: libc::SOCK_STREAM as u64,
            },
            exact(2, 0),
        ],
    ));
    for request in kvm_requests() {
        rules.push(rule(libc::SYS_ioctl, vec![exact(1, request)]));
    }
    // libc's ioctl constants are c_int on musl and c_ulong on glibc.
    #[allow(clippy::unnecessary_cast)]
    let device_queries = [
        // imago probes sector size even on an ordinary disk image (which answers ENOTTY).
        // Do not admit the block ioctl family or any write/resize command.
        libc::BLKSSZGET as u64,
        // Live snapshot/checkpoint rollover and passthroughfs copy paths attempt whole-file
        // reflinks (`ioctl(dst, FICLONE, src)`) on already-admitted private files before
        // falling back to sparse copies (`copy_file_range` is already admitted above).
        FICLONE,
        libc::FIONREAD as u64,
        libc::FIONBIO as u64,
        libc::TCGETS as u64,
        libc::TIOCGWINSZ as u64,
    ];
    for request in device_queries {
        rules.push(rule(libc::SYS_ioctl, vec![exact(1, request)]));
    }
    rules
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

// Linux asm-generic _IOC encoding, shared by x86_64 and aarch64. Encoding the
// selected UAPI type prevents allowing another request with only a matching nr.
fn kvm<T>(direction: u64, number: u64) -> u64 {
    (direction << 30) | ((std::mem::size_of::<T>() as u64) << 16) | (0xae << 8) | number
}

fn kvm_requests() -> Vec<u64> {
    let mut values = vec![
        kvm::<()>(0, 0x00), // GET_API_VERSION
        kvm::<()>(0, 0x01), // CREATE_VM
        kvm::<()>(0, 0x03), // CHECK_EXTENSION
        kvm::<()>(0, 0x04), // GET_VCPU_MMAP_SIZE
        kvm::<()>(0, 0x41), // CREATE_VCPU
        kvm::<kvm_dirty_log>(1, 0x42),
        kvm::<kvm_userspace_memory_region>(1, 0x46),
        kvm::<kvm_irq_routing>(1, 0x6a),
        kvm::<kvm_irqfd>(1, 0x76),
        kvm::<kvm_ioeventfd>(1, 0x79),
        kvm::<()>(0, 0x80), // RUN
        kvm::<kvm_mp_state>(2, 0x98),
        kvm::<kvm_mp_state>(1, 0x99),
        kvm::<kvm_enable_cap>(1, 0xa3),
    ];
    #[cfg(target_arch = "x86_64")]
    values.extend([
        kvm::<kvm_msr_list>(3, 0x02),
        kvm::<kvm_cpuid2>(3, 0x05),
        kvm::<kvm_msr_list>(3, 0x0a),
        kvm::<()>(0, 0x47),  // SET_TSS_ADDR
        kvm::<u64>(1, 0x48), // SET_IDENTITY_MAP_ADDR
        kvm::<()>(0, 0x60),  // CREATE_IRQCHIP
        kvm::<kvm_irqchip>(3, 0x62),
        kvm::<kvm_irqchip>(2, 0x63), // UAPI SET_IRQCHIP really uses _IOR.
        kvm::<kvm_pit_config>(1, 0x77),
        kvm::<kvm_clock_data>(1, 0x7b),
        kvm::<kvm_clock_data>(2, 0x7c),
        kvm::<kvm_regs>(2, 0x81),
        kvm::<kvm_regs>(1, 0x82),
        kvm::<kvm_sregs>(2, 0x83),
        kvm::<kvm_sregs>(1, 0x84),
        kvm::<kvm_msrs>(3, 0x88),
        kvm::<kvm_msrs>(1, 0x89),
        kvm::<kvm_fpu>(2, 0x8c),
        kvm::<kvm_fpu>(1, 0x8d),
        kvm::<kvm_lapic_state>(2, 0x8e),
        kvm::<kvm_lapic_state>(1, 0x8f),
        kvm::<kvm_cpuid2>(1, 0x90),
        kvm::<kvm_cpuid2>(3, 0x91),
        kvm::<kvm_pit_state2>(2, 0x9f),
        kvm::<kvm_pit_state2>(1, 0xa0),
        kvm::<kvm_vcpu_events>(2, 0x9f),
        kvm::<kvm_vcpu_events>(1, 0xa0),
        kvm::<kvm_debugregs>(2, 0xa1),
        kvm::<kvm_debugregs>(1, 0xa2),
        kvm::<()>(0, 0xa2),
        kvm::<()>(0, 0xa3), // SET/GET_TSC_KHZ
        kvm::<kvm_xsave>(2, 0xa4),
        kvm::<kvm_xsave>(1, 0xa5),
        kvm::<kvm_xcrs>(2, 0xa6),
        kvm::<kvm_xcrs>(1, 0xa7),
        kvm::<kvm_nested_state>(3, 0xbe),
        kvm::<kvm_nested_state>(1, 0xbf),
        kvm::<kvm_xsave>(2, 0xcf), // GET_XSAVE2
    ]);
    #[cfg(target_arch = "aarch64")]
    values.extend([
        kvm::<kvm_one_reg>(1, 0xab),
        kvm::<kvm_one_reg>(1, 0xac),
        kvm::<kvm_vcpu_init>(1, 0xae),
        kvm::<kvm_vcpu_init>(2, 0xaf),
        kvm::<kvm_reg_list>(3, 0xb0),
        kvm::<i32>(1, 0xc2),
        kvm::<kvm_create_device>(3, 0xe0),
        kvm::<kvm_device_attr>(1, 0xe1),
        kvm::<kvm_device_attr>(1, 0xe2),
        kvm::<kvm_device_attr>(1, 0xe3),
    ]);
    values
}
