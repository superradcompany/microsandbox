//! Rootless namespace/bootstrap qualification, deliberately separate from runtime activation.
//!
//! No VM or caller-supplied executable is admitted here. The short-lived child waits at a barrier,
//! checks its identity and projects only fixed filesystem fixture objects into a private root.
//! The static executable is not an arbitrary-command userns helper or production launcher.

use std::ffi::CStr;
use std::fs::File;
use std::io::{self, Read, Write};
use std::mem::{size_of, zeroed};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::time::{Duration, Instant};

use crate::qualification_cgroup::QualificationCgroup;
use crate::qualification_root::QualificationRoot;
use crate::{CredentialPlan, RunCgroup};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const RELEASE: u8 = 0xa5;
const BARRIER_CLOSED: i32 = 42;
const WAIT_MS: i32 = 5_000;
const NAMESPACES: [&str; 5] = ["user", "mnt", "pid", "ipc", "uts"];
// Linux UAPI <linux/sched.h>; clone3's 64-bit flag is absent from libc's legacy clone flags.
const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Owned exact child handle plus the sole parent-side barrier writer.
struct NamespaceChild {
    pidfd: OwnedFd,
    gate: Option<OwnedFd>,
    proc_dir: Option<File>,
    pid: libc::pid_t,
    reaped: bool,
    diagnostic: File,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl NamespaceChild {
    /// Caller must be the single-threaded launcher; the child never returns to Rust callers.
    unsafe fn spawn(
        group: &RunCgroup,
        root: Option<&QualificationRoot>,
        forbidden_syscall: bool,
    ) -> io::Result<Self> {
        // A bounded diagnostic capability survives descriptor cleanup; no host log directory is
        // exposed to the child, and the parent retains its independent handle for failure reports.
        let fd = unsafe { libc::memfd_create(c"msb-probe-diagnostic".as_ptr(), libc::MFD_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let diagnostic = unsafe { File::from_raw_fd(fd) };
        let mut pipe = [-1; 2];
        // SAFETY: pipe has two writable int slots; CLOEXEC applies atomically to both handles.
        if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful pipe2 returned two fresh, independently owned descriptors.
        let (read, write) =
            unsafe { (OwnedFd::from_raw_fd(pipe[0]), OwnedFd::from_raw_fd(pipe[1])) };
        let mut pidfd = -1_i32;
        // SAFETY: clone_args is an integer-only Linux ABI structure; zero disables unused fields.
        let mut args: libc::clone_args = unsafe { zeroed() };
        args.flags = (libc::CLONE_PIDFD
            | libc::CLONE_NEWUSER
            | libc::CLONE_NEWNS
            | libc::CLONE_NEWPID
            | libc::CLONE_NEWIPC
            | libc::CLONE_NEWUTS) as u64;
        args.pidfd = (&mut pidfd as *mut i32) as u64;
        // Atomic placement: no numeric-PID migration window and no child execution outside its
        // limits. Unsupported CLONE_INTO_CGROUP is a hard qualification failure.
        args.flags |= CLONE_INTO_CGROUP;
        args.cgroup = group.as_fd().as_raw_fd() as u64;
        args.exit_signal = libc::SIGCHLD as u64;
        // SAFETY: no shared address space/stack or thread flags are requested. The caller's
        // single-thread contract permits fork-like execution; pidfd points to live parent memory.
        let pid = unsafe { libc::syscall(libc::SYS_clone3, &args, size_of::<libc::clone_args>()) };
        if pid < 0 {
            return Err(io::Error::last_os_error());
        }
        if pid == 0 {
            drop(write);
            child_probe(read, root, diagnostic.as_fd(), forbidden_syscall);
        }
        drop(read);
        // SAFETY: CLONE_PIDFD atomically created this parent-owned fd for the exact new child.
        let mut child = Self {
            pidfd: unsafe { OwnedFd::from_raw_fd(pidfd) },
            gate: Some(write),
            proc_dir: None,
            pid: pid as libc::pid_t,
            reaped: false,
            diagnostic,
        };
        // Keep the child unreaped while resolving procfs: its PID cannot be recycled. Pin the
        // directory once and use openat for every later observation/map write.
        let path = format!("/proc/{}", child.pid);
        let path = std::ffi::CString::new(path).map_err(io::Error::other)?;
        // SAFETY: path is NUL-terminated; O_NOFOLLOW/O_DIRECTORY reject substituted path objects.
        let fd = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: open returned a new owned descriptor.
        child.proc_dir = Some(unsafe { File::from_raw_fd(fd) });
        Ok(child)
    }

    fn open_proc(&self, name: &CStr, flags: i32) -> io::Result<File> {
        let dir = self
            .proc_dir
            .as_ref()
            .ok_or_else(|| io::Error::other("missing child proc handle"))?;
        // SAFETY: dir remains open; names are compile-time single-component proc entry names.
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            let error = io::Error::last_os_error();
            return Err(io::Error::new(
                error.kind(),
                format!("open proc {}: {error}", name.to_string_lossy()),
            ));
        }
        // SAFETY: successful openat returned a newly owned fd.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn read_proc(&self, name: &CStr) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.open_proc(name, libc::O_RDONLY)?
            .take(1024 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > 1024 * 1024 {
            return Err(io::Error::other("oversized proc observation"));
        }
        Ok(bytes)
    }

    fn map_identity(&self, credentials: &CredentialPlan) -> io::Result<()> {
        self.open_proc(c"setgroups", libc::O_WRONLY)?
            .write_all(b"deny\n")?;
        self.open_proc(c"uid_map", libc::O_WRONLY)?
            .write_all(credentials.uid_map().as_bytes())?;
        self.open_proc(c"gid_map", libc::O_WRONLY)?
            .write_all(credentials.gid_map().as_bytes())?;
        credentials
            .verify_namespace_maps(
                &self.read_proc(c"uid_map")?,
                &self.read_proc(c"gid_map")?,
                &self.read_proc(c"setgroups")?,
            )
            .map_err(io::Error::other)?;
        credentials
            .verify_child_status(&self.read_proc(c"status")?)
            .map_err(io::Error::other)?;
        for namespace in NAMESPACES {
            // Read the kernel's namespace identity links rather than opening disconnected nsfs
            // objects. This avoids depending on host-policy allowances for disconnected handles.
            // The unreaped child pins its PID, and both procfs paths are generated here.
            let parent = std::fs::read_link(format!("/proc/self/ns/{namespace}"))?;
            let child = std::fs::read_link(format!("/proc/{}/ns/{namespace}", self.pid))?;
            if parent == child {
                return Err(io::Error::other("namespace identity did not change"));
            }
        }
        Ok(())
    }

    fn release_probe(&mut self, token: u8) -> io::Result<()> {
        let gate = self
            .gate
            .take()
            .ok_or_else(|| io::Error::other("barrier already closed"))?;
        File::from(gate).write_all(&[token])
    }

    fn kill(&self) -> io::Result<()> {
        // SAFETY: pidfd identifies the exact child; the null siginfo and zero flags are required.
        let result = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.pidfd.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
        Ok(())
    }

    fn wait(&mut self) -> io::Result<(i32, i32)> {
        wait_readable(self.pidfd.as_raw_fd(), WAIT_MS)?;
        // SAFETY: siginfo_t can be zero-initialized, and waitid initializes it on successful exit.
        let mut info: libc::siginfo_t = unsafe { zeroed() };
        loop {
            // SAFETY: pidfd is owned and info points to the ABI-sized output structure.
            if unsafe {
                libc::waitid(
                    libc::P_PIDFD,
                    self.pidfd.as_raw_fd() as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG,
                )
            } == 0
            {
                break;
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
        // SAFETY: WEXITED describes child status, making the corresponding siginfo union valid.
        if unsafe { info.si_pid() } != self.pid {
            return Err(io::Error::other("child exit not established"));
        }
        self.reaped = true;
        // SAFETY: successful WEXITED populated the child-status member.
        Ok((info.si_code, unsafe { info.si_status() }))
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for NamespaceChild {
    fn drop(&mut self) {
        if !self.reaped {
            self.gate.take();
            // Qualification children only poll a pipe; rollback targets the pidfd, never a PID.
            // Production integration must durably retain any cleanup failure, not discard it.
            let _ = self.kill();
            let _ = self.wait();
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Exercise real namespace creation, exact maps, pidfd cleanup and fail-closed bootstrap barriers.
///
/// Host policy must permit the required namespace and mount operations. This driver neither
/// installs nor selects a host security profile. It is not a VM launch or a security attestation
/// for `linux-jail-v1`.
///
/// # Safety
/// Call only from the dedicated single-threaded static qualification binary, before installing
/// signal handlers or invoking code that could retain locks across a fork-like syscall.
pub unsafe fn qualify_namespace_bootstrap() -> io::Result<()> {
    let credentials = CredentialPlan::capture_current().map_err(io::Error::other)?;
    if credentials.uid() == 0 {
        return Err(io::Error::other("qualification must run without host root"));
    }
    let threads = std::fs::read_dir("/proc/self/task")?.count();
    if threads != 1 {
        return Err(io::Error::other("namespace bootstrap requires one thread"));
    }
    let root = QualificationRoot::create()?;
    // Two distinct successful namespace children project the same pinned bundle inode. No copy
    // per simulated sandbox is made; the intermediate failure scenarios retain their checks.
    for action in 0..8 {
        // Each simulated boot owns a fresh cgroup. A completed kill must never race a new boot
        // placed in the old group, even if the old group's populated count reached zero.
        let cgroup = QualificationCgroup::create(action)?;
        credentials.verify_current().map_err(io::Error::other)?;
        // SAFETY: upheld by the public function's caller contract and the one-thread check above.
        let mut child = unsafe {
            NamespaceChild::spawn(
                &cgroup.group,
                matches!(action, 0 | 6 | 7).then_some(&root),
                action == 7,
            )
        }
        .map_err(|error| io::Error::new(error.kind(), format!("clone action {action}: {error}")))?;
        if action != 4
            && let Err(error) = child.map_identity(&credentials)
        {
            // Fixed probe children have a bounded self-timeout; retain their exit outcome
            // when diagnosing a setup race instead of reporting an opaque procfs denial.
            let outcome = child.wait();
            return Err(io::Error::new(
                error.kind(),
                format!("identity action {action}: {error}; child outcome: {outcome:?}"),
            ));
        }
        if action == 5 {
            let observer = child.pidfd.try_clone()?;
            drop(child);
            wait_readable(observer.as_raw_fd(), WAIT_MS)?;
            // SAFETY: waitid receives a live pidfd and initialized output storage. The child's
            // RAII guard should already have reaped it, so this must report ECHILD, not success.
            let mut info: libc::siginfo_t = unsafe { zeroed() };
            let result = unsafe {
                libc::waitid(
                    libc::P_PIDFD,
                    observer.as_raw_fd() as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG,
                )
            };
            if result != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::ECHILD) {
                return Err(io::Error::other(
                    "namespace rollback did not reap the exact child",
                ));
            }
            cgroup.finish()?;
            continue;
        }
        let expected = match action {
            7 => {
                child.release_probe(RELEASE)?;
                (libc::CLD_KILLED, libc::SIGSYS)
            }
            0 | 6 => {
                child.release_probe(RELEASE)?;
                (libc::CLD_EXITED, 0)
            }
            1 => {
                child.gate.take();
                (libc::CLD_EXITED, BARRIER_CLOSED)
            }
            2 => {
                cgroup
                    .group
                    .kill()
                    .map_err(|error| io::Error::other(format!("cgroup kill: {error}")))?;
                (libc::CLD_KILLED, libc::SIGKILL)
            }
            3 => {
                child.release_probe(0)?;
                (libc::CLD_EXITED, BARRIER_CLOSED)
            }
            _ => {
                child.release_probe(RELEASE)?;
                (libc::CLD_EXITED, 43)
            }
        };
        let actual = child.wait()?;
        if actual != expected {
            let mut diagnostic = [0; 4096];
            let size = child.diagnostic.read_at(&mut diagnostic, 0)?;
            return Err(io::Error::other(format!(
                "unexpected namespace child outcome {actual:?}, action {action}: {}",
                String::from_utf8_lossy(&diagnostic[..size])
            )));
        }
        cgroup.finish()?;
    }
    root.finish()?;
    Ok(())
}

fn wait_readable(fd: i32, timeout_ms: i32) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "bootstrap deadline exceeded",
            ));
        }
        let mut event = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: event points to one initialized pollfd and timeout is bounded.
        let result = unsafe { libc::poll(&mut event, 1, remaining.as_millis().max(1) as i32) };
        if result > 0 {
            if event.revents & (libc::POLLIN | libc::POLLHUP) != 0 {
                return Ok(());
            }
            return Err(io::Error::other("invalid bootstrap descriptor state"));
        }
        if result < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err(io::Error::last_os_error());
        }
    }
}

fn child_probe(
    gate: OwnedFd,
    root: Option<&QualificationRoot>,
    diagnostic: BorrowedFd<'_>,
    forbidden_syscall: bool,
) -> ! {
    let outcome = (|| -> io::Result<i32> {
        // Create both ordinary and high-numbered leaks; only the barrier may survive cleanup.
        // These are raw descriptors intentionally abandoned to close_range, not Rust owners.
        // SAFETY: a fixed label and valid flags create an anonymous descriptor.
        let leak = unsafe { libc::memfd_create(c"msb-fd-probe".as_ptr(), libc::MFD_CLOEXEC) };
        if leak < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the descriptor is live; F_DUPFD_CLOEXEC creates another owned raw descriptor.
        let high = unsafe { libc::fcntl(leak, libc::F_DUPFD_CLOEXEC, 4097) };
        if high < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut keep = vec![gate.as_fd(), diagnostic];
        if let Some(root) = root {
            keep.extend([root.bundle.immutable.as_fd(), root.bundle.writable.as_fd()]);
        }
        // SAFETY: this child only returns via _exit. Keep the explicit fixture grants until
        // projection; its second close_range removes those too. Parent copies are unaffected.
        unsafe { crate::close_unlisted_descriptors(&keep) }.map_err(io::Error::other)?;
        for fd in [0, 1, 2, leak, high] {
            // SAFETY: querying a closed number is defined to return EBADF; it does not access Rust
            // objects. No allocation or opening can reuse these descriptors before the check.
            if unsafe { libc::fcntl(fd, libc::F_GETFD) } != -1
                || io::Error::last_os_error().raw_os_error() != Some(libc::EBADF)
            {
                return Ok(45);
            }
        }
        // pids.max=1 must prevent even this trusted probe from forking a second task. A successful
        // fork fails the test and is immediately reaped; it is never used as a fallback path.
        // SAFETY: the qualification child is single-threaded, and the grandchild only _exit's.
        let extra = unsafe { libc::fork() };
        if extra == 0 {
            unsafe { libc::_exit(46) };
        }
        if extra > 0 {
            unsafe { libc::waitpid(extra, std::ptr::null_mut(), 0) };
            return Ok(46);
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::EAGAIN) {
            return Ok(47);
        }
        wait_readable(gate.as_raw_fd(), WAIT_MS)?;
        let mut byte = [0_u8];
        if File::from(gate).read(&mut byte)? != 1 || byte[0] != RELEASE {
            return Ok(BARRIER_CLOSED);
        }
        // SAFETY: identity queries have no arguments or side effects. PID 1 proves entry into the
        // newly created PID namespace; map verification on the parent proves host identity.
        if unsafe { libc::getpid() != 1 || libc::getuid() != 0 || libc::getgid() != 0 } {
            return Ok(43);
        }
        if let Some(root) = root {
            unsafe {
                crate::private_root::qualify(root.child_staging()?, diagnostic, &root.bundle)
            }?;
            // These are production restriction primitives, but the final filter below is an
            // intentionally tiny FIXTURE policy, not a claimed VMM syscall inventory.
            let limits = crate::LimitPlan {
                memory_bytes: 64 * 1024 * 1024,
                swap_bytes: 0,
                processes: 1,
                open_files: 64,
                user_processes: 64,
                locked_memory_bytes: 0,
            };
            if diagnostic.as_raw_fd() >= limits.open_files as i32 {
                return Err(io::Error::other(
                    "fixture diagnostic exceeds descriptor limit",
                ));
            }
            unsafe { crate::restrict_namespace_child(&limits) }?;
            // Regaining an ambient capability must fail even for namespace UID zero.
            if unsafe { libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_RAISE, 0, 0, 0) }
                != -1
            {
                return Err(io::Error::other("ambient privilege could be regained"));
            }
            let filter = crate::SeccompFilter::compile(&[
                crate::SyscallRule {
                    number: libc::SYS_exit_group as u32,
                    conditions: vec![],
                },
                crate::SyscallRule {
                    number: libc::SYS_pwrite64 as u32,
                    conditions: vec![crate::ArgumentCondition {
                        index: 0,
                        mask: u64::MAX,
                        value: diagnostic.as_raw_fd() as u64,
                    }],
                },
            ])?;
            filter.install_tsync()?;
            if forbidden_syscall {
                unsafe { libc::syscall(libc::SYS_getppid) };
                unsafe { libc::_exit(91) };
            }
            // Do not run allocator/destructor code after installing the exit-only fixture.
            unsafe { libc::_exit(0) };
        }
        Ok(0)
    })();
    if let Err(error) = &outcome {
        let message = error.to_string();
        unsafe {
            libc::pwrite(
                diagnostic.as_raw_fd(),
                message.as_ptr().cast(),
                message.len().min(4096),
                0,
            )
        };
    }
    // SAFETY: the namespace child must never unwind into or run destructors from the parent path.
    unsafe { libc::_exit(outcome.unwrap_or(44)) }
}
