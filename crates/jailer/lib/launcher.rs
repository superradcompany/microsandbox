//! PID-preserving, pidfd-owned production namespace launch.
//!
//! The fork-like child executes only precomputed syscalls until a verified static stage-one
//! executable replaces the inherited multithreaded address space. No Rust destructor, allocator,
//! logger, lock or mount helper runs in that interval.

use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::mem::{size_of, zeroed};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::ExitStatus;

use crate::launch_spec::{ERROR_FD, GATE_FD, SPEC_FD, STAGE1_FD, STAGING_FD, Stage1Spec};
use crate::{
    CapabilityAccess, CapabilityPurpose, DescriptorGrant, DescriptorIdentity, DescriptorKind,
    JailMountSource, JailPlan, PlannedDescriptor, PrivateRootLimits, RunCgroup, SealedPlan,
};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;
const COMMON_CLONE_FLAGS: u64 = (libc::CLONE_PIDFD
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWNS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUTS) as u64
    | CLONE_INTO_CGROUP;
const VMM_CLONE_FLAGS: u64 = COMMON_CLONE_FLAGS | libc::CLONE_NEWPID as u64;
const BROKER_CLONE_FLAGS: u64 = COMMON_CLONE_FLAGS | libc::CLONE_NEWNET as u64;
const RELEASE: u8 = 0xa5;
const SETUP_WAIT_MS: i32 = 30_000;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// One admitted object. Inherited destinations are explicit; mount sources never survive exec.
pub struct JailDescriptor {
    /// Logical slot present in the sealed plan.
    pub slot: u16,
    /// Retained close-on-exec source.
    pub file: File,
    /// Fixed runtime destination for inherited resources, otherwise absent.
    pub runtime_fd: Option<i32>,
}

/// Complete trusted input to a new jail. This does not grant paths beyond its pinned resources.
pub struct JailLaunchConfig {
    /// Validated resource, credential, bundle and policy contract.
    pub plan: JailPlan,
    /// Exact descriptor set, in plan order.
    pub descriptors: Vec<JailDescriptor>,
    /// Namespace-local locators for the exact pinned mount objects.
    pub mount_sources: Vec<JailMountSource>,
    /// Empty private host-created root staging directory, never a home or workspace root.
    pub staging_directory: File,
    /// Exact no-symlink locator for that staging inode in the cloned mount namespace.
    pub staging_path: PathBuf,
    /// Finite newly allocated filesystem bounds.
    pub root_limits: PrivateRootLimits,
    /// Arguments beginning with `machine`, including explicit prepared/jailed entry flags.
    pub runtime_arguments: Vec<String>,
    /// Require ABI-6 abstract Unix scoping for custom filesystem vsock routes.
    pub custom_vsock: bool,
}

/// Entire input pinned and checked before creating a namespace or process.
pub struct PreparedJailLaunch {
    spec: Stage1Spec,
    sealed: SealedPlan,
    descriptors: Vec<JailDescriptor>,
    staging: File,
    stage1: File,
}

/// One fixed-slot resource retained by the broker, never an ambient directory capability.
pub struct BrokerDescriptor {
    /// Owned close-on-exec input; trusted bootstrap rechecks the sealed recipe's exact identity.
    pub file: File,
    /// Destination from the broker's closed descriptor schema.
    pub destination: i32,
}

/// Inputs to the separate fixed-action broker bootstrap. The sealed recipe is decoded and
/// authorized by that bootstrap, not treated as authority merely because it is immutable.
pub struct BrokerCloneConfig {
    /// Exact ordinary invoking credentials, matching the VMM launch.
    pub credentials: crate::CredentialPlan,
    /// Exact configured limits of the already-admitted shared run cgroup.
    pub limits: crate::CgroupLimits,
    /// Bounded immutable mount/handle recipe for the fixed broker action.
    pub bootstrap: SealedPlan,
    /// Verified immutable static stage-one executable.
    pub stage1: File,
    /// SHA-256 of that executable from the admitted bundle.
    pub stage1_sha256: [u8; 32],
    /// Empty exclusive private-root staging directory for this broker, not the VMM staging inode.
    pub staging: File,
    /// Exact bootstrap inputs. Slot80 is inserted from the retained VMM pidfd, never caller input.
    pub descriptors: Vec<BrokerDescriptor>,
}

/// The actual future VMM process, not an intermediate wrapper. PID is stable across both execs.
pub struct JailedChild {
    pid: u32,
    pidfd: Option<OwnedFd>,
    gate: Option<File>,
    error: File,
    status: Option<ExitStatus>,
    kill_on_drop: bool,
    cgroup_identity: DescriptorIdentity,
}

struct SignalMask(libc::sigset_t);

pub(crate) enum ChildNamespaces {
    Vmm,
    Broker,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl PreparedJailLaunch {
    /// Verify a static, kernel-immutable launcher and every plan input. No child exists on error.
    pub fn prepare(
        config: JailLaunchConfig,
        stage1: File,
        stage1_sha256: [u8; 32],
    ) -> io::Result<Self> {
        config
            .plan
            .credentials
            .verify_current()
            .map_err(io::Error::other)?;
        if config.plan.credentials.uid() == 0 {
            return Err(io::Error::other("jailer requires an ordinary host user"));
        }
        verify_static_stage1(&stage1, stage1_sha256)?;
        if config.descriptors.len() != config.plan.descriptors.len() {
            return Err(io::Error::other("jail descriptor set differs"));
        }
        let mut mapped = Vec::with_capacity(config.descriptors.len());
        for (index, descriptor) in config.descriptors.iter().enumerate() {
            let planned = &config.plan.descriptors[index];
            if descriptor.slot != planned.grant.slot
                || descriptor.runtime_fd.is_some() != planned.inherit_into_runtime
            {
                return Err(io::Error::other("jail inheritance differs from plan"));
            }
            mapped.push((
                descriptor.slot,
                descriptor.runtime_fd.unwrap_or(256 + index as i32),
            ));
        }
        let received = config
            .descriptors
            .iter()
            .map(|value| (value.slot, value.file.as_fd()))
            .collect::<Vec<_>>();
        config
            .plan
            .validate_descriptors(&received)
            .map_err(io::Error::other)?;
        let staging = config.staging_directory.metadata()?;
        use std::os::unix::fs::MetadataExt;
        if !staging.is_dir()
            || staging.uid() != config.plan.credentials.uid()
            || staging.mode() & 0o077 != 0
        {
            return Err(io::Error::other("invalid exclusive jail staging directory"));
        }
        let spec = Stage1Spec {
            plan: config.plan,
            descriptors: mapped,
            sources: config.mount_sources,
            staging_path: config.staging_path,
            root_limits: config.root_limits,
            arguments: config.runtime_arguments,
            custom_vsock: config.custom_vsock,
        };
        let sealed = SealedPlan::create(&spec.encode()?).map_err(io::Error::other)?;
        Ok(Self {
            spec,
            sealed,
            descriptors: config.descriptors,
            staging: config.staging_directory,
            stage1,
        })
    }

    /// Create the exact namespace-init process atomically inside the configured run cgroup.
    /// It remains at a private barrier after UID/GID maps are verified. Persist its PID/birth and
    /// install startup cancellation ownership before calling `release_setup`.
    pub fn spawn(self, group: &RunCgroup) -> io::Result<JailedChild> {
        self.spec
            .plan
            .credentials
            .verify_current()
            .map_err(io::Error::other)?;
        let cgroup = self
            .spec
            .plan
            .descriptors
            .iter()
            .find(|entry| entry.purpose == CapabilityPurpose::Cgroup)
            .ok_or_else(|| io::Error::other("missing cgroup grant"))?;
        if DescriptorIdentity::capture(group.as_fd()).map_err(io::Error::other)?
            != cgroup.grant.identity
        {
            return Err(io::Error::other("launch cgroup differs from admitted run"));
        }
        group
            .verify_limits(crate::CgroupLimits {
                memory_bytes: self.spec.plan.limits.memory_bytes,
                swap_bytes: self.spec.plan.limits.swap_bytes,
                tasks: self.spec.plan.limits.processes,
            })
            .map_err(io::Error::other)?;
        if !group.is_empty().map_err(io::Error::other)? {
            return Err(io::Error::other("launch cgroup is no longer empty"));
        }
        let (gate_read, gate_write) = pipe()?;
        let (error_read, error_write) = pipe()?;
        let mut mappings = self
            .descriptors
            .iter()
            .zip(&self.spec.descriptors)
            .map(|(resource, (_, target))| (resource.file.as_raw_fd(), *target))
            .collect::<Vec<_>>();
        mappings.extend([
            (self.sealed.file().as_raw_fd(), SPEC_FD),
            (error_write.as_raw_fd(), ERROR_FD),
            (self.stage1.as_raw_fd(), STAGE1_FD),
            (gate_read.as_raw_fd(), GATE_FD),
            (self.staging.as_raw_fd(), STAGING_FD),
        ]);
        // All duplicates are above every destination. The child never overwrites a source that
        // a later remap still needs, even when the supervisor has thousands of open files.
        let floor = mappings.iter().map(|(_, target)| *target).max().unwrap() + 1;
        let mut retained = Vec::with_capacity(mappings.len());
        for (source, _) in &mut mappings {
            let fd = unsafe { libc::fcntl(*source, libc::F_DUPFD_CLOEXEC, floor) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            retained.push(unsafe { OwnedFd::from_raw_fd(fd) });
            *source = fd;
        }
        let mut keep = mappings
            .iter()
            .map(|(_, target)| *target)
            .collect::<Vec<_>>();
        keep.sort_unstable();
        if keep.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(io::Error::other("jail descriptor destination collision"));
        }
        // A SIGCHLD-ignore disposition would auto-reap the child and destroy exact wait ownership.
        let mut disposition: libc::sigaction = unsafe { zeroed() };
        if unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut disposition) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if disposition.sa_sigaction == libc::SIG_IGN
            || disposition.sa_flags & libc::SA_NOCLDWAIT != 0
        {
            return Err(io::Error::other(
                "jail launch requires waitable child ownership",
            ));
        }
        let mask = SignalMask::block()?;
        let mut pidfd = -1_i32;
        let mut args: libc::clone_args = unsafe { zeroed() };
        args.flags = VMM_CLONE_FLAGS;
        args.pidfd = (&mut pidfd as *mut i32) as u64;
        args.cgroup = group.as_fd().as_raw_fd() as u64;
        args.exit_signal = libc::SIGCHLD as u64;
        // No shared VM/stack/thread flags. The child never returns into ordinary Rust control.
        let pid = unsafe { libc::syscall(libc::SYS_clone3, &args, size_of::<libc::clone_args>()) };
        if pid == 0 {
            unsafe { exec_stage1(&mappings, &keep, false) };
        }
        let error = io::Error::last_os_error();
        drop(mask);
        if pid < 0 {
            return Err(error);
        }
        let child = JailedChild {
            pid: pid as u32,
            pidfd: Some(unsafe { OwnedFd::from_raw_fd(pidfd) }),
            gate: Some(File::from(gate_write)),
            error: File::from(error_read),
            status: None,
            kill_on_drop: true,
            cgroup_identity: cgroup.grant.identity,
        };
        JailedChild::map_identity(child.pid, &self.spec.plan.credentials, ChildNamespaces::Vmm)?;
        // Successful return transfers cancellation/reaping ownership, never release authority.
        Ok(child)
    }
}

impl JailedChild {
    /// Exact host-visible PID used by catalog, peer credentials, signals and recovery.
    pub fn id(&self) -> u32 {
        self.pid
    }
    /// Borrow the exact kernel process handle for reactor registration and independent polling.
    pub fn pidfd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.pidfd.as_ref().expect("live child handle").as_fd()
    }
    /// Allow trusted mount/privilege setup. This is distinct from the prepared runtime GO permit.
    pub fn release_setup(&mut self) -> io::Result<()> {
        self.gate
            .take()
            .ok_or_else(|| io::Error::other("jail setup already released"))?
            .write_all(&[RELEASE])
    }
    /// Read setup diagnostics after readiness/exit; use a caller-owned deadline for EOF waiting.
    pub fn error_reader(&self) -> io::Result<File> {
        self.error.try_clone()
    }
    /// Signal the exact process; never resolve or migrate a numeric PID.
    pub fn signal(&self, signal: i32) -> io::Result<()> {
        if unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.pidfd().as_raw_fd(),
                signal,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        } < 0
        {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
        Ok(())
    }
    /// Reap only this child when terminal; `None` is not permission to free its resources.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if self.status.is_none() {
            self.status = wait(self.pidfd().as_raw_fd(), true)?;
        }
        Ok(self.status)
    }
    /// Established supervisor-owned VMs survive coordinator handle loss. Reaping still continues.
    pub fn detach_on_drop(&mut self) {
        self.kill_on_drop = false;
    }

    fn map_identity(
        pid: u32,
        credentials: &crate::CredentialPlan,
        namespaces: ChildNamespaces,
    ) -> io::Result<()> {
        let path = CString::new(format!("/proc/{pid}")).unwrap();
        let fd = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let directory = unsafe { OwnedFd::from_raw_fd(fd) };
        let open = |name: &std::ffi::CStr, flags| -> io::Result<File> {
            let fd = unsafe {
                libc::openat(
                    directory.as_raw_fd(),
                    name.as_ptr(),
                    flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(unsafe { File::from_raw_fd(fd) })
            }
        };
        let write_map = |name: &std::ffi::CStr, value: &[u8]| {
            open(name, libc::O_WRONLY)
                .and_then(|mut f| f.write_all(value))
                .map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!("set namespace {}: {e}", name.to_string_lossy()),
                    )
                })
        };
        write_map(c"setgroups", b"deny\n")?;
        write_map(c"uid_map", credentials.uid_map().as_bytes())?;
        write_map(c"gid_map", credentials.gid_map().as_bytes())?;
        let read = |name| -> io::Result<Vec<u8>> {
            let mut bytes = Vec::new();
            open(name, libc::O_RDONLY)?
                .take(1024 * 1024 + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() > 1024 * 1024 {
                return Err(io::Error::other("oversized child observation"));
            }
            Ok(bytes)
        };
        credentials
            .verify_namespace_maps(&read(c"uid_map")?, &read(c"gid_map")?, &read(c"setgroups")?)
            .map_err(io::Error::other)?;
        credentials
            .verify_child_status(&read(c"status")?)
            .map_err(io::Error::other)?;
        for name in ["user", "mnt", "pid", "net", "ipc", "uts"] {
            let changed = std::fs::read_link(format!("/proc/self/ns/{name}"))?
                != std::fs::read_link(format!("/proc/{pid}/ns/{name}")).map_err(|e| {
                    io::Error::new(e.kind(), format!("verify child {name} namespace: {e}"))
                })?;
            let required = match namespaces {
                ChildNamespaces::Vmm => name != "net",
                ChildNamespaces::Broker => name != "pid",
            };
            if changed != required {
                return Err(io::Error::other("jail namespace identity did not change"));
            }
        }
        Ok(())
    }
}

impl BrokerCloneConfig {
    /// Add one independently confined broker while the exact VMM is still behind its setup
    /// barrier. This is deliberately not an option on ordinary VMM launch: VMM admission must
    /// continue requiring an empty cgroup. Both children stay unreleased on return.
    pub fn spawn(self, group: &RunCgroup, runtime: &JailedChild) -> io::Result<JailedChild> {
        self.credentials
            .verify_current()
            .map_err(io::Error::other)?;
        if self.credentials.uid() == 0 || runtime.gate.is_none() || runtime.status.is_some() {
            return Err(io::Error::other(
                "broker requires an unreleased rootless VMM",
            ));
        }
        verify_static_stage1(&self.stage1, self.stage1_sha256)?;
        let identity = DescriptorIdentity::capture(group.as_fd()).map_err(io::Error::other)?;
        if identity != runtime.cgroup_identity {
            return Err(io::Error::other(
                "broker cgroup differs from the admitted VMM",
            ));
        }
        group.verify_limits(self.limits).map_err(io::Error::other)?;
        verify_sole_gated_runtime(group, runtime)?;
        validate_broker_destinations(&self.descriptors)?;
        use std::os::unix::fs::MetadataExt;
        let staging = self.staging.metadata()?;
        if !staging.is_dir()
            || staging.uid() != self.credentials.uid()
            || staging.mode() & 0o077 != 0
        {
            return Err(io::Error::other("invalid broker staging directory"));
        }
        let (gate_read, gate_write) = pipe()?;
        let (error_read, error_write) = pipe()?;
        let mut mappings = self
            .descriptors
            .iter()
            .map(|resource| (resource.file.as_raw_fd(), resource.destination))
            .collect::<Vec<_>>();
        mappings.extend([
            (self.bootstrap.file().as_raw_fd(), SPEC_FD),
            (error_write.as_raw_fd(), ERROR_FD),
            (self.stage1.as_raw_fd(), STAGE1_FD),
            (gate_read.as_raw_fd(), GATE_FD),
            (self.staging.as_raw_fd(), STAGING_FD),
            (runtime.pidfd().as_raw_fd(), 80),
        ]);
        let floor = mappings.iter().map(|(_, target)| *target).max().unwrap() + 1;
        let mut retained = Vec::with_capacity(mappings.len());
        for (source, _) in &mut mappings {
            let fd = unsafe { libc::fcntl(*source, libc::F_DUPFD_CLOEXEC, floor) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            retained.push(unsafe { OwnedFd::from_raw_fd(fd) });
            *source = fd;
        }
        let mut keep = mappings
            .iter()
            .map(|(_, target)| *target)
            .collect::<Vec<_>>();
        keep.sort_unstable();
        if keep.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(io::Error::other("broker descriptor destination collision"));
        }
        let mut disposition: libc::sigaction = unsafe { zeroed() };
        if unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut disposition) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if disposition.sa_sigaction == libc::SIG_IGN
            || disposition.sa_flags & libc::SA_NOCLDWAIT != 0
        {
            return Err(io::Error::other("broker requires waitable child ownership"));
        }
        let mask = SignalMask::block()?;
        let mut pidfd = -1_i32;
        let mut args: libc::clone_args = unsafe { zeroed() };
        // Keep the host PID namespace for exact SO_PEERCRED authentication. The separate net
        // namespace removes ambient abstract Unix peers; no host procfs is mounted by bootstrap.
        args.flags = BROKER_CLONE_FLAGS;
        args.pidfd = (&mut pidfd as *mut i32) as u64;
        args.cgroup = group.as_fd().as_raw_fd() as u64;
        args.exit_signal = libc::SIGCHLD as u64;
        let pid = unsafe { libc::syscall(libc::SYS_clone3, &args, size_of::<libc::clone_args>()) };
        if pid == 0 {
            unsafe { exec_stage1(&mappings, &keep, true) };
        }
        let error = io::Error::last_os_error();
        drop(mask);
        if pid < 0 {
            return Err(error);
        }
        let child = JailedChild {
            pid: pid as u32,
            pidfd: Some(unsafe { OwnedFd::from_raw_fd(pidfd) }),
            gate: Some(File::from(gate_write)),
            error: File::from(error_read),
            status: None,
            kill_on_drop: true,
            cgroup_identity: identity,
        };
        JailedChild::map_identity(child.pid, &self.credentials, ChildNamespaces::Broker)?;
        verify_live_pidfd(runtime.pidfd())?;
        // The caller must durably bind BOTH process identities before either setup gate opens.
        Ok(child)
    }
}

impl SignalMask {
    fn block() -> io::Result<Self> {
        let mut all = unsafe { zeroed() };
        let mut old = unsafe { zeroed() };
        unsafe { libc::sigfillset(&mut all) };
        let error = unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &all, &mut old) };
        if error != 0 {
            return Err(io::Error::from_raw_os_error(error));
        }
        Ok(Self(old))
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for SignalMask {
    fn drop(&mut self) {
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &self.0, std::ptr::null_mut()) };
    }
}

impl Drop for JailedChild {
    fn drop(&mut self) {
        if self.status.is_some() {
            return;
        }
        self.gate.take();
        if self.kill_on_drop {
            let _ = self.signal(libc::SIGKILL);
        }
        if let Some(pidfd) = self.pidfd.take() {
            // Keep the kernel identity until reaping, even after asynchronous startup cancellation.
            let _ = std::thread::Builder::new()
                .name("msb-jail-reaper".into())
                .spawn(move || {
                    let _ = wait(pidfd.as_raw_fd(), false);
                });
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Verify namespace delegation and exact UID/GID mappings in the actual launcher domain.
/// Also exercise the pinned helper's exact exec mechanism: an LSM may allow namespace
/// creation and UID mapping while denying execution by descriptor in the mapped domain.
pub fn check_namespace_readiness(group: &RunCgroup, stage1: &File) -> io::Result<()> {
    let credentials = crate::CredentialPlan::capture_current().map_err(io::Error::other)?;
    for (flags, role) in [
        (VMM_CLONE_FLAGS, ChildNamespaces::Vmm),
        (BROKER_CLONE_FLAGS, ChildNamespaces::Broker),
    ] {
        let (reader, writer) = pipe()?;
        let mut pidfd = -1;
        let mut args: libc::clone_args = unsafe { zeroed() };
        args.flags = flags;
        args.exit_signal = libc::SIGCHLD as u64;
        args.cgroup = group.as_fd().as_raw_fd() as u64;
        args.pidfd = (&mut pidfd as *mut i32) as u64;
        let mask = SignalMask::block()?;
        // Do not run Rust destructors or allocate in the clone of a multithreaded process.
        let pid = unsafe { libc::syscall(libc::SYS_clone3, &args, size_of::<libc::clone_args>()) };
        if pid == 0 {
            unsafe {
                libc::close(writer.as_raw_fd());
                let mut poll = libc::pollfd {
                    fd: reader.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                let ready = libc::poll(&mut poll, 1, SETUP_WAIT_MS);
                let mut token = 0u8;
                if ready != 1
                    || libc::read(reader.as_raw_fd(), (&mut token as *mut u8).cast(), 1) != 1
                    || token != RELEASE
                {
                    libc::_exit(125);
                }
                let fd = stage1.as_raw_fd();
                if (fd != STAGE1_FD && libc::dup3(fd, STAGE1_FD, libc::O_CLOEXEC) < 0)
                    || libc::fcntl(STAGE1_FD, libc::F_SETFD, libc::FD_CLOEXEC) < 0
                    || libc::syscall(libc::SYS_close_range, 0u32, STAGE1_FD as u32 - 1, 0) < 0
                    || libc::syscall(libc::SYS_close_range, STAGE1_FD as u32 + 1, u32::MAX, 0) < 0
                    || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                {
                    libc::_exit(125);
                }
                let argv = [
                    c"msb-jailer".as_ptr(),
                    c"--probe-entry".as_ptr(),
                    std::ptr::null(),
                ];
                let env = [std::ptr::null::<libc::c_char>()];
                libc::syscall(
                    libc::SYS_execveat,
                    STAGE1_FD,
                    c"".as_ptr(),
                    argv.as_ptr(),
                    env.as_ptr(),
                    libc::AT_EMPTY_PATH,
                );
                libc::_exit(126);
            }
        }
        let error = io::Error::last_os_error();
        drop(mask);
        if pid < 0 {
            return Err(error);
        }
        let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd) };
        let mapped = JailedChild::map_identity(pid as u32, &credentials, role);
        let released = mapped.and_then(|()| File::from(writer.try_clone()?).write_all(&[RELEASE]));
        drop(writer);
        let status = wait(pidfd.as_raw_fd(), false)?;
        released?;
        if !status.is_some_and(|status| status.success()) {
            return Err(io::Error::other("jailer readiness child did not complete"));
        }
    }
    Ok(())
}

fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn validate_broker_destinations(resources: &[BrokerDescriptor]) -> io::Result<()> {
    if resources.len() > 104 {
        return Err(io::Error::other("broker descriptor budget exceeded"));
    }
    for (index, resource) in resources.iter().enumerate() {
        let fd = resource.destination;
        let flags = unsafe { libc::fcntl(resource.file.as_raw_fd(), libc::F_GETFD) };
        // Bootstrap-only pinned mount objects use256..319 and are never retained by the core.
        // No lifecycle lock, journal writer, directory, KVM or log producer slot is inherited.
        if !matches!(fd, 81 | 82 | 87 | 88 | 89 | 90 | 96 | 128..=159 | 256..=319)
            || resources[..index]
                .iter()
                .any(|prior| prior.destination == fd)
            || flags < 0
            || flags & libc::FD_CLOEXEC == 0
        {
            return Err(io::Error::other("invalid broker descriptor set"));
        }
    }
    for required in [81, 82, 89, 90, 96] {
        if !resources
            .iter()
            .any(|resource| resource.destination == required)
        {
            return Err(io::Error::other("missing required broker capability"));
        }
    }
    Ok(())
}

fn verify_live_pidfd(fd: std::os::fd::BorrowedFd<'_>) -> io::Result<()> {
    let mut entry = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    match unsafe { libc::poll(&mut entry, 1, 0) } {
        0 => Ok(()),
        -1 => Err(io::Error::last_os_error()),
        _ => Err(io::Error::other("broker VMM identity is no longer live")),
    }
}

fn verify_sole_gated_runtime(group: &RunCgroup, runtime: &JailedChild) -> io::Result<()> {
    verify_live_pidfd(runtime.pidfd())?;
    let fd = unsafe {
        libc::openat(
            group.as_fd().as_raw_fd(),
            c"cgroup.procs".as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut text = String::new();
    unsafe { File::from_raw_fd(fd) }
        .take(4097)
        .read_to_string(&mut text)?;
    if text.len() > 4096 || text.trim().parse::<u32>().ok() != Some(runtime.id()) {
        return Err(io::Error::other(
            "broker cgroup must contain only its gated VMM",
        ));
    }
    verify_live_pidfd(runtime.pidfd())
}

fn wait(pidfd: i32, nonblocking: bool) -> io::Result<Option<ExitStatus>> {
    let mut info: libc::siginfo_t = unsafe { zeroed() };
    loop {
        if unsafe {
            libc::waitid(
                libc::P_PIDFD,
                pidfd as libc::id_t,
                &mut info,
                libc::WEXITED | if nonblocking { libc::WNOHANG } else { 0 },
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
    if unsafe { info.si_pid() } == 0 {
        return Ok(None);
    }
    let status = unsafe { info.si_status() };
    Ok(Some(ExitStatus::from_raw(match info.si_code {
        libc::CLD_EXITED => status << 8,
        libc::CLD_KILLED => status,
        libc::CLD_DUMPED => status | 0x80,
        _ => return Err(io::Error::other("unexpected child exit class")),
    })))
}

unsafe fn exec_stage1(mappings: &[(i32, i32)], keep: &[i32], broker: bool) -> ! {
    for &(source, target) in mappings {
        if unsafe {
            libc::dup3(
                source,
                target,
                if target == STAGE1_FD {
                    libc::O_CLOEXEC
                } else {
                    0
                },
            )
        } < 0
        {
            unsafe { raw_failure() };
        }
    }
    let mut first = 0_u32;
    for &fd in keep {
        if first < fd as u32
            && unsafe { libc::syscall(libc::SYS_close_range, first, fd as u32 - 1, 0) } < 0
        {
            unsafe { raw_failure() };
        }
        first = fd as u32 + 1;
    }
    if unsafe { libc::syscall(libc::SYS_close_range, first, u32::MAX, 0) } < 0 {
        unsafe { raw_failure() };
    }
    let mut poll = libc::pollfd {
        fd: GATE_FD,
        events: libc::POLLIN,
        revents: 0,
    };
    if unsafe { libc::poll(&mut poll, 1, SETUP_WAIT_MS) } != 1 {
        unsafe { libc::_exit(125) };
    }
    let mut token = 0_u8;
    if unsafe { libc::read(GATE_FD, (&mut token as *mut u8).cast(), 1) } != 1 || token != RELEASE {
        unsafe { libc::_exit(125) };
    }
    unsafe { libc::close(GATE_FD) };
    // Namespace setup capabilities are already owned; exec must not gain anything from file
    // mode bits or capabilities on even a correctly pinned executable.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        unsafe { raw_failure() };
    }
    let argv = [
        c"msb-jailer".as_ptr(),
        if broker {
            c"--resource-broker".as_ptr()
        } else {
            std::ptr::null()
        },
        std::ptr::null(),
    ];
    let env = [std::ptr::null::<libc::c_char>()];
    unsafe {
        libc::syscall(
            libc::SYS_execveat,
            STAGE1_FD,
            c"".as_ptr(),
            argv.as_ptr(),
            env.as_ptr(),
            libc::AT_EMPTY_PATH,
        )
    };
    unsafe { raw_failure() }
}

unsafe fn raw_failure() -> ! {
    let error = unsafe { *libc::__errno_location() };
    unsafe { libc::write(ERROR_FD, (&error as *const i32).cast(), size_of::<i32>()) };
    unsafe { libc::_exit(126) }
}

/// Validate the exact immutable native static helper before even its read-only identity probe.
pub fn verify_static_stage1(file: &File, digest: [u8; 32]) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    if digest == [0; 32] {
        return Err(io::Error::other("missing static jailer digest"));
    }
    if file.metadata()?.mode() & 0o6000 != 0 {
        return Err(io::Error::other("set-ID jailer executable refused"));
    }
    let descriptor = PlannedDescriptor {
        grant: DescriptorGrant {
            slot: 0,
            identity: DescriptorIdentity::capture(file.as_fd()).map_err(io::Error::other)?,
            kind: DescriptorKind::RegularFile {
                min_bytes: 64,
                max_bytes: 64 * 1024 * 1024,
            },
            access: CapabilityAccess::ReadOnly,
        },
        purpose: CapabilityPurpose::BundleMember,
        inherit_into_runtime: false,
        digest: Some(digest),
    };
    crate::validate_descriptor_bundle(&[descriptor.grant], &[(0, file.as_fd())])
        .map_err(io::Error::other)?;
    crate::immutable::validate_immutable_contents(&[descriptor], &[(0, file.as_fd())])
        .map_err(io::Error::other)?;
    let mut elf = [0; 64];
    file.read_exact_at(&mut elf, 0)?;
    let machine = if cfg!(target_arch = "x86_64") {
        62
    } else {
        183
    };
    if &elf[..6] != b"\x7fELF\x02\x01"
        || u16::from_le_bytes(elf[18..20].try_into().unwrap()) != machine
        || ![2, 3].contains(&u16::from_le_bytes(elf[16..18].try_into().unwrap()))
    {
        return Err(io::Error::other(
            "jailer must be a native static ELF executable",
        ));
    }
    let offset = u64::from_le_bytes(elf[32..40].try_into().unwrap());
    let size = u16::from_le_bytes(elf[54..56].try_into().unwrap());
    let count = u16::from_le_bytes(elf[56..58].try_into().unwrap());
    if size != 56 || count == 0 || count > 512 {
        return Err(io::Error::other("invalid static jailer program headers"));
    }
    for index in 0..count {
        let mut header = [0; 56];
        file.read_exact_at(
            &mut header,
            offset
                .checked_add(u64::from(index) * 56)
                .ok_or_else(|| io::Error::other("jailer header overflow"))?,
        )?;
        if u32::from_le_bytes(header[..4].try_into().unwrap()) == 3 {
            return Err(io::Error::other(
                "jailer must not require a dynamic interpreter",
            ));
        }
    }
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;

    fn elf(interpreter: bool) -> Vec<u8> {
        let mut bytes = vec![0; 120];
        bytes[..6].copy_from_slice(b"\x7fELF\x02\x01");
        bytes[16..18].copy_from_slice(&2_u16.to_le_bytes());
        bytes[18..20].copy_from_slice(
            &(if cfg!(target_arch = "x86_64") {
                62_u16
            } else {
                183
            })
            .to_le_bytes(),
        );
        bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
        bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&1_u16.to_le_bytes());
        bytes[64..68].copy_from_slice(&(if interpreter { 3_u32 } else { 1 }).to_le_bytes());
        bytes
    }

    fn sealed_file(bytes: &[u8]) -> File {
        let sealed = SealedPlan::create(bytes).unwrap();
        File::open(format!("/proc/self/fd/{}", sealed.file().as_raw_fd())).unwrap()
    }

    #[test]
    fn stage1_requires_native_static_authenticated_immutable_elf() {
        let bytes = elf(false);
        verify_static_stage1(&sealed_file(&bytes), Sha256::digest(&bytes).into()).unwrap();
        assert!(verify_static_stage1(&sealed_file(&bytes), [9; 32]).is_err());
        let mut mutable = tempfile::tempfile().unwrap();
        mutable.write_all(&bytes).unwrap();
        let mutable_reader = File::open(format!("/proc/self/fd/{}", mutable.as_raw_fd())).unwrap();
        assert!(verify_static_stage1(&mutable_reader, Sha256::digest(&bytes).into()).is_err());
        let bytes = elf(true);
        assert!(verify_static_stage1(&sealed_file(&bytes), Sha256::digest(&bytes).into()).is_err());
        let mut bytes = elf(false);
        bytes[18..20].copy_from_slice(&0_u16.to_le_bytes());
        assert!(verify_static_stage1(&sealed_file(&bytes), Sha256::digest(&bytes).into()).is_err());
    }
}
