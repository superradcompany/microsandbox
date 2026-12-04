//! Single-threaded static jailer stage, entered only after host-verified namespace mapping.

use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;

use crate::launch_spec::{ERROR_FD, RUNTIME_EXEC_FD, SPEC_FD, STAGING_FD, Stage1Spec};
use crate::{NamespaceMountSource, PrivateRootPlan, SealedPlan};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Enter the fixed production stage-one action. Success replaces this same PID with `/bundle/msb`.
/// Errors must terminate the process, never resume an ordinary/direct runtime entry point.
///
/// # Safety
/// Call only at the beginning of the dedicated statically linked `msb-jailer` executable, before
/// starting any threads or installing signal handlers. Its input descriptors are fixed below.
pub unsafe fn enter_jailer_stage1() -> io::Result<std::convert::Infallible> {
    if std::env::args_os().len() != 1
        || unsafe { libc::getpid() } != 1
        || unsafe { libc::geteuid() } != 0
        || std::fs::read_dir("/proc/self/task")?.count() != 1
    {
        return Err(io::Error::other("invalid single-threaded jailer entry"));
    }
    cloexec(SPEC_FD)?;
    cloexec(ERROR_FD)?;
    cloexec(STAGING_FD)?;
    let sealed =
        SealedPlan::adopt(unsafe { File::from_raw_fd(SPEC_FD) }).map_err(io::Error::other)?;
    let mut spec = Stage1Spec::decode(&sealed.read().map_err(io::Error::other)?)?;
    if spec.plan.credentials.uid() == 0 {
        return Err(io::Error::other("host-root jail invocation refused"));
    }
    spec.plan
        .credentials
        .verify_namespace_maps(
            &bounded("/proc/self/uid_map")?,
            &bounded("/proc/self/gid_map")?,
            &bounded("/proc/self/setgroups")?,
        )
        .map_err(io::Error::other)?;
    let overflow = std::str::from_utf8(&bounded("/proc/sys/kernel/overflowuid")?)
        .map_err(io::Error::other)?
        .trim()
        .parse::<u32>()
        .map_err(io::Error::other)?;
    let mut descriptors = Vec::with_capacity(spec.descriptors.len());
    for (slot, fd) in &spec.descriptors {
        cloexec(*fd)?;
        descriptors.push((*slot, unsafe { File::from_raw_fd(*fd) }));
    }
    // Device/inode identity is stable across namespace entry; UIDs are viewed through the
    // already-verified single-ID map. Never compare an unmapped UID to a guessed host identity.
    for descriptor in &mut spec.plan.descriptors {
        descriptor.grant.identity.owner =
            if descriptor.grant.identity.owner == spec.plan.credentials.uid() {
                0
            } else {
                overflow
            };
    }
    let received = descriptors
        .iter()
        .map(|(slot, file)| (*slot, file.as_fd()))
        .collect::<Vec<_>>();
    let device = |purpose| -> io::Result<BorrowedFd<'_>> {
        spec.plan
            .descriptors
            .iter()
            .zip(&descriptors)
            .find(|(entry, _)| entry.purpose == purpose && entry.inherit_into_runtime)
            .map(|(_, (_, file))| file.as_fd())
            .ok_or_else(|| io::Error::other("missing production device capability"))
    };
    let kvm = device(crate::CapabilityPurpose::Kvm)?;
    let null = device(crate::CapabilityPurpose::NullDevice)?;
    let plan = PrivateRootPlan::prepare(&spec.plan, &received)?;
    let sources = spec
        .sources
        .iter()
        .map(|source| NamespaceMountSource {
            slot: source.slot,
            path: &source.path,
        })
        .collect::<Vec<_>>();
    let plan = plan.in_current_mount_namespace(&sources)?;
    let old_staging = unsafe { OwnedFd::from_raw_fd(STAGING_FD) };
    let staging = crate::private_root::rebind_staging(old_staging.as_fd(), &spec.staging_path)?;
    drop(old_staging);
    // Build all argv/environment allocation while setup is still trusted and unrestricted.
    let mut arguments = Vec::with_capacity(spec.arguments.len() + 1);
    arguments.push(c"/bundle/msb".to_owned());
    for argument in &spec.arguments {
        arguments.push(CString::new(argument.as_str()).map_err(io::Error::other)?);
    }
    let mut argv = arguments
        .iter()
        .map(|value| value.as_ptr())
        .collect::<Vec<_>>();
    argv.push(std::ptr::null());
    let environment = spec
        .plan
        .environment
        .iter()
        .map(|grant| {
            let (key, value) = grant.pair();
            CString::new(format!("{key}={value}")).unwrap()
        })
        .collect::<Vec<_>>();
    let mut envp = environment
        .iter()
        .map(|value| value.as_ptr())
        .collect::<Vec<_>>();
    envp.push(std::ptr::null());
    unsafe {
        plan.enter_with_devices(staging, spec.root_limits, Some((kvm, null)))?;
    }
    rebind_memory_capabilities(&spec.plan, &descriptors)?;
    let executable = File::open("/bundle/msb")?;
    let identity = executable.metadata()?;
    let expected = &spec
        .plan
        .descriptors
        .iter()
        .find(|entry| entry.purpose == crate::CapabilityPurpose::Runtime)
        .ok_or_else(|| io::Error::other("missing runtime capability"))?
        .grant
        .identity;
    if identity.dev() != expected.device || identity.ino() != expected.inode {
        return Err(io::Error::other("projected runtime identity changed"));
    }
    if executable.as_raw_fd() == RUNTIME_EXEC_FD {
        cloexec(RUNTIME_EXEC_FD)?;
    } else if unsafe { libc::dup3(executable.as_raw_fd(), RUNTIME_EXEC_FD, libc::O_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // Preserve deterministic non-interactive stdio across exec. The runtime writes guest logs
    // through its admitted bounded ring, not these descriptors or a host terminal.
    for fd in 0..3 {
        if unsafe { libc::dup3(null.as_raw_fd(), fd, 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let mut keep = vec![
        unsafe { BorrowedFd::borrow_raw(0) },
        unsafe { BorrowedFd::borrow_raw(1) },
        unsafe { BorrowedFd::borrow_raw(2) },
        unsafe { BorrowedFd::borrow_raw(RUNTIME_EXEC_FD) },
        unsafe { BorrowedFd::borrow_raw(ERROR_FD) },
    ];
    for ((_, file), entry) in descriptors.iter().zip(&spec.plan.descriptors) {
        if entry.inherit_into_runtime {
            if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, 0) } < 0 {
                return Err(io::Error::last_os_error());
            }
            keep.push(file.as_fd());
        }
    }
    // From here all Rust FD owners of removed handles are deliberately abandoned; every error
    // exits through the fixed binary action. No unwinding/destructor can close a recycled FD.
    unsafe {
        crate::close_unlisted_descriptors(&keep).map_err(io::Error::other)?;
    }
    std::mem::forget(descriptors);
    std::mem::forget(sealed);
    std::mem::forget(executable);
    unsafe {
        crate::restrict_namespace_child(&spec.plan.limits)?;
    }
    let scope = if spec.custom_vsock {
        Some(unsafe { crate::restrict_custom_vsock()? })
    } else {
        None
    };
    if let Some(scope) = &scope {
        scope.verify_current_thread()?;
    }
    let bootstrap = crate::vmm_policy::bootstrap_policy(spec.custom_vsock)?;
    if bootstrap.digest() != spec.plan.bootstrap_policy_digest {
        return Err(io::Error::other("bootstrap policy identity changed"));
    }
    // Exec resets caught handlers, but inherited ignored handlers survive. Normalize both before
    // unblocking signals so the runtime starts with ordinary dispositions in its new namespace.
    for signal in 1..65 {
        if matches!(signal, libc::SIGKILL | libc::SIGSTOP) {
            continue;
        }
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = libc::SIG_DFL;
        unsafe {
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaction(signal, &action, std::ptr::null_mut());
        }
    }
    let mut empty = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut empty);
    }
    let error = unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut()) };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error));
    }
    bootstrap.install_tsync()?;
    unsafe {
        libc::syscall(
            libc::SYS_execveat,
            RUNTIME_EXEC_FD,
            c"".as_ptr(),
            argv.as_ptr(),
            envp.as_ptr(),
            libc::AT_EMPTY_PATH,
        );
    }
    Err(io::Error::last_os_error())
}

/// Report only a bounded numeric setup error, never configuration or secret input bytes.
pub fn report_jailer_setup_error(error: &io::Error) {
    let code = error.raw_os_error().unwrap_or(libc::EINVAL).to_ne_bytes();
    unsafe {
        libc::write(ERROR_FD, code.as_ptr().cast(), code.len());
    }
}

fn cloexec(fd: i32) -> io::Result<()> {
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Replace original-mount RAM descriptors only after pivot. Merely setting O_RDONLY does not
/// prevent procfd reopening with O_RDWR; the replacement must belong to a read-only mount.
fn rebind_memory_capabilities(
    plan: &crate::JailPlan,
    descriptors: &[(u16, File)],
) -> io::Result<()> {
    use crate::CapabilityPurpose as P;
    const SEALS: i32 =
        libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    for ((_, file), entry) in descriptors.iter().zip(&plan.descriptors) {
        if entry.purpose != P::Memory {
            continue;
        }
        let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
        if seals >= 0 && seals & SEALS == SEALS {
            continue;
        }
        let projection = plan
            .descriptors
            .iter()
            .find(|candidate| {
                candidate.purpose == P::MemoryBacking
                    && candidate.grant.identity.device == entry.grant.identity.device
                    && candidate.grant.identity.inode == entry.grant.identity.inode
            })
            .ok_or_else(|| io::Error::other("disk RAM has no private read-only projection"))?;
        let mount = plan
            .mounts
            .iter()
            .find(|mount| mount.slot == projection.grant.slot && mount.read_only)
            .ok_or_else(|| io::Error::other("RAM projection is not read-only"))?;
        let path = CString::new(mount.target.as_str()).map_err(io::Error::other)?;
        let mut how: libc::open_how = unsafe { std::mem::zeroed() };
        how.flags = (libc::O_RDONLY | libc::O_CLOEXEC) as u64;
        how.resolve = 0x04; // RESOLVE_NO_SYMLINKS, including procfs magic links.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                libc::AT_FDCWD,
                path.as_ptr(),
                &how,
                std::mem::size_of::<libc::open_how>(),
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let replacement = unsafe { File::from_raw_fd(fd as i32) };
        let metadata = replacement.metadata()?;
        let mut filesystem: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatvfs(replacement.as_raw_fd(), &mut filesystem) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if (metadata.dev(), metadata.ino())
            != (entry.grant.identity.device, entry.grant.identity.inode)
            || metadata.len() != file.metadata()?.len()
            || filesystem.f_flag & libc::ST_RDONLY == 0
        {
            return Err(io::Error::other(
                "private RAM backing identity or mount access changed",
            ));
        }
        // dup3 atomically closes the original host-mount reference. The existing File owner
        // now denotes only this exact private mount and keeps its promised descriptor number.
        if unsafe { libc::dup3(replacement.as_raw_fd(), file.as_raw_fd(), libc::O_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn bounded(path: &str) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?.take(4097).read_to_end(&mut bytes)?;
    if bytes.len() > 4096 {
        return Err(io::Error::other("oversized namespace identity observation"));
    }
    Ok(bytes)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CapabilityPurpose as P, DescriptorIdentity};

    fn memory_plan(file: &File) -> crate::JailPlan {
        let mut plan = crate::plan_tests::fixture();
        plan.descriptors.truncate(1);
        plan.descriptors[0].purpose = P::Memory;
        plan.descriptors[0].grant.identity = DescriptorIdentity::capture(file.as_fd()).unwrap();
        plan.mounts.clear();
        plan
    }

    #[test]
    fn mutable_host_mount_cannot_masquerade_as_readonly_ram_projection() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("ram");
        std::fs::write(&path, b"memory").unwrap();
        let file = File::open(&path).unwrap();
        let mut plan = memory_plan(&file);
        assert!(rebind_memory_capabilities(&plan, &[(0, file.try_clone().unwrap())]).is_err());
        let mut backing = plan.descriptors[0].clone();
        backing.grant.slot = 1;
        backing.purpose = P::MemoryBacking;
        plan.descriptors.push(backing);
        plan.mounts.push(crate::CapabilityMount {
            slot: 1,
            target: path.to_str().unwrap().into(),
            read_only: true,
        });
        assert!(
            rebind_memory_capabilities(&plan, &[(0, file.try_clone().unwrap())]).is_err(),
            "a plan flag is not a kernel readonly mount"
        );
        assert!(
            std::fs::OpenOptions::new()
                .write(true)
                .open(format!("/proc/self/fd/{}", file.as_raw_fd()))
                .is_ok()
        );
    }

    #[test]
    fn fully_sealed_ram_needs_no_filesystem_projection() {
        let sealed = SealedPlan::create(b"memory").unwrap();
        let file = File::open(format!("/proc/self/fd/{}", sealed.file().as_raw_fd())).unwrap();
        let plan = memory_plan(&file);
        rebind_memory_capabilities(&plan, &[(0, file)]).unwrap();
    }
}
