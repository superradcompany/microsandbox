use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::*;

fn rule(number: i64, conditions: Vec<ArgumentCondition>) -> SyscallRule {
    SyscallRule {
        number: number as u32,
        conditions,
    }
}

#[test]
fn production_bootstrap_has_one_exec_slot_and_final_removes_setup_authority() {
    let bootstrap = crate::vmm_policy::bootstrap_policy(false).unwrap();
    let final_policy = crate::vmm_seccomp_policy().unwrap();
    let arch = native_architecture().unwrap();
    for fd in [0, 3, 78, 79, 80, 99, 0x1_0000_004f] {
        let mut args = [0; 6];
        args[0] = fd;
        args[4] = libc::AT_EMPTY_PATH as u64;
        assert_eq!(
            evaluate(&bootstrap, arch, libc::SYS_execveat as u32, args),
            if fd == 79 { ALLOW } else { KILL }
        );
        assert_eq!(
            evaluate(&final_policy, arch, libc::SYS_execveat as u32, args),
            KILL
        );
    }
    for syscall in [
        libc::SYS_mount,
        libc::SYS_ptrace,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_bpf,
    ] {
        assert_eq!(evaluate(&bootstrap, arch, syscall as u32, [0; 6]), KILL);
        assert_eq!(evaluate(&final_policy, arch, syscall as u32, [0; 6]), KILL);
    }
    let mut install = [0; 6];
    install[0] = 1;
    install[1] = 1;
    assert_eq!(
        evaluate(&bootstrap, arch, libc::SYS_seccomp as u32, install),
        ALLOW
    );
    assert_eq!(
        evaluate(&final_policy, arch, libc::SYS_seccomp as u32, install),
        KILL
    );
    assert_ne!(bootstrap.digest(), final_policy.digest());
}

#[test]
fn confined_file_open_uses_known_abi_and_init_needs_no_memfd_authority() {
    let arch = native_architecture().unwrap();
    for policy in [
        crate::vmm_policy::bootstrap_policy(false).unwrap(),
        crate::vmm_seccomp_policy().unwrap(),
    ] {
        for size in [0, 8, 24, 32, (1 << 32) + 24] {
            let args = [0, 0, 0, size, 0, 0];
            assert_eq!(
                evaluate(&policy, arch, libc::SYS_openat2 as u32, args),
                if size == 24 { ALLOW } else { KILL }
            );
        }
        assert_eq!(
            evaluate(&policy, arch, libc::SYS_memfd_create as u32, [0; 6]),
            KILL
        );
        for (flags, expected) in [
            (libc::SYNC_FILE_RANGE_WRITE as u64, ALLOW),
            (libc::SYNC_FILE_RANGE_WAIT_AFTER as u64, ALLOW),
            (u64::MAX, KILL),
        ] {
            assert_eq!(
                evaluate(
                    &policy,
                    arch,
                    libc::SYS_sync_file_range as u32,
                    [0, 0, 0, flags, 0, 0]
                ),
                expected
            );
        }
        // Upstream msb_krun_vmm samples host-resident guest memory with mincore(2).
        assert_eq!(
            evaluate(&policy, arch, libc::SYS_mincore as u32, [0; 6]),
            ALLOW
        );
    }
}

#[test]
fn lifecycle_mapping_guard_matches_full_width_interval_model() {
    let filter = crate::vmm_seccomp_policy().unwrap();
    let arch = native_architecture().unwrap();
    let start = crate::lifecycle_policy::ADDRESS;
    let end = start + crate::lifecycle_policy::LENGTH;
    let addresses = [
        0,
        1,
        u32::MAX as u64,
        start - (1 << 32),
        start - 65536,
        start - 4096,
        start - 1,
        start,
        end - 1,
        end,
        end + 1,
        u64::MAX,
    ];
    let lengths = [0, 1, 4096, 65536, u32::MAX as u64, 1 << 32, start, u64::MAX];
    for address in addresses {
        for length in lengths.into_iter().chain([
            start.saturating_sub(address),
            start.saturating_sub(address).saturating_add(1),
        ]) {
            let overlap = length != 0
                && address < end
                && u128::from(address) + u128::from(length) > u128::from(start);
            let expected = if overlap { KILL } else { ALLOW };
            assert_eq!(
                evaluate(
                    &filter,
                    arch,
                    libc::SYS_munmap as u32,
                    [address, length, 0, 0, 0, 0]
                ),
                expected,
                "munmap {address:x} {length:x}"
            );
            assert_eq!(
                evaluate(
                    &filter,
                    arch,
                    libc::SYS_mmap as u32,
                    [address, length, 0, libc::MAP_FIXED as u64, 0, 0]
                ),
                expected
            );
            assert_eq!(
                evaluate(
                    &filter,
                    arch,
                    libc::SYS_mremap as u32,
                    [address, length, 4096, 0, 0, 0]
                ),
                expected
            );
            assert_eq!(
                evaluate(
                    &filter,
                    arch,
                    libc::SYS_mremap as u32,
                    [end, 4096, length, libc::MREMAP_FIXED as u64, address, 0]
                ),
                expected
            );
            // Hints and NOREPLACE cannot evict an existing VMA. Their ordinary kernel failure
            // behavior remains available rather than turning harmless allocator probes fatal.
            for flags in [0, libc::MAP_FIXED_NOREPLACE as u64] {
                assert_eq!(
                    evaluate(
                        &filter,
                        arch,
                        libc::SYS_mmap as u32,
                        [address, length, 0, flags, 0, 0]
                    ),
                    ALLOW
                );
            }
        }
    }
}

// Independently interpret the tiny compiler output against seccomp_data-shaped words. This
// catches wrong branch distances and high-word omissions without installing a test-process filter.
fn evaluate(filter: &SeccompFilter, arch: u32, number: u32, args: [u64; 6]) -> u32 {
    let mut data = [0_u32; 16];
    data[0] = number;
    data[1] = arch;
    for (index, value) in args.into_iter().enumerate() {
        data[4 + index * 2] = value as u32;
        data[5 + index * 2] = (value >> 32) as u32;
    }
    let (mut pc, mut accumulator, mut index_register) = (0, 0_u32, 0_u32);
    let mut scratch = [0_u32; 16];
    while pc < filter.instructions.len() {
        let entry = filter.instructions[pc];
        match entry.code {
            LOAD => accumulator = data[entry.k as usize / 4],
            AND => accumulator &= entry.k,
            0x00 => accumulator = entry.k,
            0x02 => scratch[entry.k as usize] = accumulator,
            0x60 => accumulator = scratch[entry.k as usize],
            0x61 => index_register = scratch[entry.k as usize],
            0x07 => index_register = accumulator,
            0x14 => accumulator = accumulator.wrapping_sub(entry.k),
            0x1c => accumulator = accumulator.wrapping_sub(index_register),
            0x05 => pc += entry.k as usize,
            0x25 | 0x2d | 0x1d => {
                let yes = match entry.code {
                    0x25 => accumulator > entry.k,
                    0x2d => accumulator > index_register,
                    _ => accumulator == index_register,
                };
                pc += usize::from(if yes { entry.jt } else { entry.jf });
            }
            EQUAL => {
                pc += usize::from(if accumulator == entry.k {
                    entry.jt
                } else {
                    entry.jf
                })
            }
            0x35 => {
                pc += usize::from(if accumulator >= entry.k {
                    entry.jt
                } else {
                    entry.jf
                })
            }
            RETURN => return entry.k,
            _ => panic!("unexpected opcode"),
        }
        pc += 1;
    }
    panic!("filter fell off its instruction array")
}

#[test]
fn architecture_unknown_calls_and_high_argument_bits_fail_closed() {
    let filter = SeccompFilter::compile(&[
        rule(
            7,
            vec![ArgumentCondition {
                index: 3,
                mask: u64::MAX,
                value: 17,
            }],
        ),
        rule(
            8,
            vec![ArgumentCondition {
                index: 0,
                mask: 0xffff_ffff_ffff_fffc,
                value: 4,
            }],
        ),
        rule(
            7,
            vec![ArgumentCondition {
                index: 3,
                mask: u64::MAX,
                value: 19,
            }],
        ),
    ])
    .unwrap();
    let arch = native_architecture().unwrap();
    let mut args = [0; 6];
    args[3] = 17;
    assert_eq!(evaluate(&filter, arch, 7, args), ALLOW);
    assert_eq!(evaluate(&filter, arch ^ 1, 7, args), KILL);
    assert_eq!(evaluate(&filter, arch, 7 | 0x4000_0000, args), KILL);
    assert_eq!(evaluate(&filter, arch, u32::MAX, args), KILL);
    assert_eq!(evaluate(&filter, arch, 9, args), KILL);
    args[3] |= 1 << 32;
    assert_eq!(evaluate(&filter, arch, 7, args), KILL);
    args[3] = 19;
    assert_eq!(evaluate(&filter, arch, 7, args), ALLOW);
    for value in 0..12 {
        args[0] = value;
        assert_eq!(
            evaluate(&filter, arch, 8, args),
            if (4..8).contains(&value) { ALLOW } else { KILL }
        );
    }
}

#[test]
fn malformed_or_oversized_policy_is_rejected_and_digest_binds_arguments() {
    for condition in [
        ArgumentCondition {
            index: 6,
            mask: u64::MAX,
            value: 0,
        },
        ArgumentCondition {
            index: 0,
            mask: 0,
            value: 0,
        },
        ArgumentCondition {
            index: 0,
            mask: 1,
            value: 2,
        },
    ] {
        assert!(SeccompFilter::compile(&[rule(1, vec![condition])]).is_err());
    }
    assert!(SeccompFilter::compile(&[rule(0x4000_0000, vec![])]).is_err());
    assert!(
        SeccompFilter::compile(&(0..257).map(|n| rule(n, vec![])).collect::<Vec<_>>()).is_err()
    );
    assert!(
        SeccompFilter::compile(&[rule(
            1,
            vec![
                ArgumentCondition {
                    index: 0,
                    mask: 1,
                    value: 0
                };
                7
            ]
        )])
        .is_err()
    );
    let a = SeccompFilter::compile(&[rule(1, vec![])]).unwrap();
    let b = SeccompFilter::compile(&[rule(
        1,
        vec![ArgumentCondition {
            index: 0,
            mask: 1,
            value: 0,
        }],
    )])
    .unwrap();
    assert_ne!(a.digest(), b.digest());
    assert_eq!(
        a.digest(),
        SeccompFilter::compile(&[rule(1, vec![])]).unwrap().digest()
    );
    assert_eq!(
        evaluate(
            &SeccompFilter::compile(&[]).unwrap(),
            native_architecture().unwrap(),
            1,
            [0; 6]
        ),
        KILL
    );
}

#[test]
fn every_argument_and_both_words_are_checked() {
    for index in 0..6 {
        let value = 0x1234_5678_90ab_cdef;
        let filter = SeccompFilter::compile(&[rule(
            1,
            vec![ArgumentCondition {
                index,
                mask: u64::MAX,
                value,
            }],
        )])
        .unwrap();
        let mut args = [0; 6];
        args[index as usize] = value;
        assert_eq!(
            evaluate(&filter, native_architecture().unwrap(), 1, args),
            ALLOW
        );
        for bit in 0..64 {
            args[index as usize] = value ^ (1 << bit);
            assert_eq!(
                evaluate(&filter, native_architecture().unwrap(), 1, args),
                KILL
            );
        }
    }
}

#[test]
fn vmm_policy_denies_escape_syscalls_and_uninspectable_clone_flags() {
    let filter = crate::vmm_seccomp_policy().unwrap();
    let arch = native_architecture().unwrap();
    for syscall in [
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_pidfd_getfd,
        libc::SYS_open_by_handle_at,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_io_uring_setup,
        libc::SYS_keyctl,
        libc::SYS_reboot,
        libc::SYS_setuid,
        libc::SYS_setgid,
        libc::SYS_capset,
        libc::SYS_setrlimit,
        libc::SYS_seccomp,
        libc::SYS_sendmsg,
        libc::SYS_sendmmsg,
    ] {
        assert_eq!(
            evaluate(&filter, arch, syscall as u32, [0; 6]),
            KILL,
            "syscall {syscall}"
        );
    }
    assert_eq!(
        evaluate(&filter, arch, libc::SYS_clone3 as u32, [u64::MAX; 6]),
        0x0005_0000 | libc::ENOSYS as u32
    );
    assert_eq!(
        evaluate(&filter, arch ^ 1, libc::SYS_clone3 as u32, [0; 6]),
        KILL
    );
    let flags = (libc::CLONE_VM
        | libc::CLONE_SIGHAND
        | libc::CLONE_THREAD
        | libc::CLONE_FS
        | libc::CLONE_FILES
        | libc::CLONE_SETTLS
        | libc::CLONE_CHILD_CLEARTID) as u64;
    assert_eq!(
        evaluate(
            &filter,
            arch,
            libc::SYS_clone as u32,
            [flags, 0, 0, 0, 0, 0]
        ),
        ALLOW
    );
    for flags in [
        0,
        libc::SIGCHLD as u64,
        flags | libc::CLONE_NEWUSER as u64,
        flags | libc::CLONE_NEWPID as u64,
        flags | libc::CLONE_VFORK as u64,
        flags | (1 << 32),
        flags & !(libc::CLONE_THREAD as u64),
    ] {
        assert_eq!(
            evaluate(
                &filter,
                arch,
                libc::SYS_clone as u32,
                [flags, 0, 0, 0, 0, 0]
            ),
            KILL
        );
    }
    #[allow(clippy::unnecessary_cast)] // libc uses different ioctl types on musl/glibc.
    let forbidden_ioctls = [
        libc::TIOCSTI as u64,
        0xaeff,
        0xae00 | (1 << 32),
        0x4004_9409 | (1 << 32),
        0x4020_940d, // FICLONERANGE takes a pointer and is host-only.
    ];
    for request in forbidden_ioctls {
        assert_eq!(
            evaluate(
                &filter,
                arch,
                libc::SYS_ioctl as u32,
                [0, request, 0, 0, 0, 0]
            ),
            KILL
        );
    }
    assert_eq!(
        evaluate(
            &filter,
            arch,
            libc::SYS_ioctl as u32,
            [0, 0xae00, 0, 0, 0, 0]
        ),
        ALLOW
    );
    assert_eq!(
        evaluate(
            &filter,
            arch,
            libc::SYS_ioctl as u32,
            [0, 0x4004_9409, 0, 0, 0, 0]
        ),
        ALLOW
    );
    assert_eq!(
        evaluate(
            &filter,
            arch,
            libc::SYS_prctl as u32,
            [libc::PR_SET_DUMPABLE as u64, 1, 0, 0, 0, 0]
        ),
        KILL
    );
    assert_eq!(
        evaluate(
            &filter,
            arch,
            libc::SYS_socket as u32,
            [libc::AF_UNIX as u64, libc::SOCK_STREAM as u64, 0, 0, 0, 0]
        ),
        KILL
    );
    assert!(SeccompFilter::compile_vmm(&[rule(libc::SYS_clone3, vec![])]).is_err());
}

#[test]
fn vmm_policy_kernel_enforces_thread_fallback_and_forbidden_operations() {
    run_probe("vmm-clone3", None);
    run_probe("vmm-thread", None);
    run_probe("vmm-ptrace", Some(libc::SIGSYS));
    run_probe("vmm-ioctl", Some(libc::SIGSYS));
    run_probe("vmm-exec", Some(libc::SIGSYS));
    run_probe("vmm-sendmsg", Some(libc::SIGSYS));
    run_probe("vmm-sendmmsg", Some(libc::SIGSYS));
    run_probe("vmm-unmap-witness", Some(libc::SIGSYS));
    run_probe("vmm-map-witness", Some(libc::SIGSYS));
    run_probe("vmm-remap-source-witness", Some(libc::SIGSYS));
    run_probe("vmm-remap-target-witness", Some(libc::SIGSYS));
}

fn run_probe(mode: &str, signal: Option<i32>) {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "seccomp::tests::kernel_probe",
            "--ignored",
            "--nocapture",
        ])
        .env("MSB_SECCOMP_PROBE", mode)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("seccomp probe timed out: {mode}");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(status.signal(), signal, "{mode}: {status}");
    if signal.is_none() {
        assert!(status.success(), "{mode}: {status}");
    }
}

#[test]
fn kernel_enforces_allow_deny_full_width_and_thread_synchronization() {
    run_probe("allowed", None);
    run_probe("denied", Some(libc::SIGSYS));
    run_probe("high-word", Some(libc::SIGSYS));
    run_probe("thread", Some(libc::SIGSYS));
    run_probe("stack", Some(libc::SIGSYS));
    run_probe("divergent", None);
}

#[test]
#[ignore = "isolated subprocess fixture; invoked by the kernel enforcement test"]
fn kernel_probe() {
    let mode = std::env::var("MSB_SECCOMP_PROBE").unwrap();
    // Prevent a deliberately killed child from producing a core file containing test state.
    let zero = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) }, 0);
    let filter = SeccompFilter::compile(&[
        rule(
            libc::SYS_write,
            vec![ArgumentCondition {
                index: 0,
                mask: u64::MAX,
                value: 1,
            }],
        ),
        rule(libc::SYS_exit_group, vec![]),
        rule(
            libc::SYS_prctl,
            vec![ArgumentCondition {
                index: 0,
                mask: u64::MAX,
                value: libc::PR_GET_NO_NEW_PRIVS as u64,
            }],
        ),
        rule(
            libc::SYS_seccomp,
            vec![
                ArgumentCondition {
                    index: 0,
                    mask: u64::MAX,
                    value: SET_MODE_FILTER as u64,
                },
                ArgumentCondition {
                    index: 1,
                    mask: u64::MAX,
                    value: TSYNC as u64,
                },
            ],
        ),
    ])
    .unwrap();
    let filter = if mode.starts_with("vmm-") {
        crate::vmm_seccomp_policy().unwrap()
    } else {
        filter
    };
    let broader = SeccompFilter::compile(&[
        rule(libc::SYS_getppid, vec![]),
        rule(libc::SYS_exit_group, vec![]),
    ])
    .unwrap();
    let ready = Arc::new(AtomicBool::new(false));
    let go = Arc::new(AtomicBool::new(false));
    assert_eq!(
        unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) },
        0
    );
    if mode == "thread" || mode == "divergent" {
        let (worker_ready, worker_go) = (Arc::clone(&ready), Arc::clone(&go));
        let divergent = mode == "divergent";
        let worker_filter = SeccompFilter::compile(&[]).unwrap();
        std::thread::spawn(move || {
            if divergent {
                // Deliberately give only this test worker a different filter ancestry. TSYNC
                // must fail with its positive TID, which must not be mistaken for success.
                let program = libc::sock_fprog {
                    len: worker_filter.instructions.len() as u16,
                    filter: worker_filter.instructions.as_ptr().cast_mut(),
                };
                if unsafe { libc::syscall(libc::SYS_seccomp, SET_MODE_FILTER, 0, &program) } != 0 {
                    unsafe {
                        libc::_exit(76);
                    }
                }
            }
            worker_ready.store(true, Ordering::Release);
            while !worker_go.load(Ordering::Acquire) {
                std::hint::spin_loop();
            }
            unsafe {
                libc::syscall(libc::SYS_getppid);
                libc::_exit(71);
            }
        });
        while !ready.load(Ordering::Acquire) {
            std::hint::spin_loop();
        }
    }
    // After installation use raw syscalls/atomics only, then _exit without Rust cleanup.
    let installed = filter.install_tsync();
    if mode == "divergent" {
        unsafe {
            libc::_exit(if installed.is_err() { 0 } else { 77 });
        }
    }
    if installed.is_err() {
        unsafe { libc::_exit(72) };
    }
    match mode.as_str() {
        "vmm-clone3" => unsafe {
            let result = libc::syscall(libc::SYS_clone3, std::ptr::null::<libc::c_void>(), 0);
            libc::_exit(
                if result == -1
                    && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOSYS)
                {
                    0
                } else {
                    81
                },
            );
        },
        "vmm-thread" => {
            let worker = std::thread::spawn(|| 42);
            let passed = worker.join().unwrap() == 42;
            unsafe {
                libc::_exit(if passed { 0 } else { 82 });
            }
        }
        "vmm-ptrace" => unsafe {
            libc::syscall(libc::SYS_ptrace, 0, 0, 0, 0);
        },
        "vmm-ioctl" => unsafe {
            libc::syscall(libc::SYS_ioctl, -1, 0xaeff, 0);
        },
        "vmm-exec" => unsafe {
            libc::syscall(libc::SYS_execve, c"/does-not-exist".as_ptr(), 0, 0);
        },
        "vmm-sendmsg" => unsafe {
            // Even an invalid descriptor is denied by seccomp before socket lookup. There
            // must be no trusted-number exception an attacker could reach with dup3.
            libc::syscall(libc::SYS_sendmsg, 90, std::ptr::null::<libc::msghdr>(), 0);
        },
        "vmm-sendmmsg" => unsafe {
            libc::syscall(
                libc::SYS_sendmmsg,
                90,
                std::ptr::null::<libc::mmsghdr>(),
                0,
                0,
            );
        },
        "vmm-unmap-witness" => unsafe {
            libc::syscall(libc::SYS_munmap, crate::lifecycle_policy::ADDRESS, 4096);
        },
        "vmm-map-witness" => unsafe {
            libc::syscall(
                libc::SYS_mmap,
                crate::lifecycle_policy::ADDRESS,
                4096,
                0,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                -1,
                0,
            );
        },
        "vmm-remap-source-witness" => unsafe {
            libc::syscall(
                libc::SYS_mremap,
                crate::lifecycle_policy::ADDRESS,
                4096,
                4096,
                0,
                0,
            );
        },
        "vmm-remap-target-witness" => unsafe {
            libc::syscall(
                libc::SYS_mremap,
                0,
                4096,
                4096,
                libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED,
                crate::lifecycle_policy::ADDRESS,
            );
        },
        "allowed" => unsafe {
            if libc::syscall(libc::SYS_write, 1_u64, c"ok".as_ptr(), 2_u64) != 2 {
                libc::_exit(73);
            }
            libc::_exit(0);
        },
        "high-word" => unsafe {
            libc::syscall(libc::SYS_write, 0x1_0000_0001_u64, c"x".as_ptr(), 1_u64);
        },
        "thread" => {
            go.store(true, Ordering::Release);
            loop {
                std::hint::spin_loop();
            }
        }
        "stack" => {
            if broader.install_tsync().is_err() {
                unsafe { libc::_exit(74) };
            }
            unsafe {
                libc::syscall(libc::SYS_getppid);
            }
        }
        _ => unsafe {
            libc::syscall(libc::SYS_getppid);
        },
    }
    unsafe {
        libc::_exit(75);
    }
}
