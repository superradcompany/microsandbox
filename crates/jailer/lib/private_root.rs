//! Identity-bound Linux mount preparation and private-root projection.
//!
//! This is a one-way child setup step, not a launcher or a complete security boundary. The
//! caller must subsequently close unlisted descriptors, drop privileges, and install seccomp.

use std::ffi::{CStr, CString};
use std::io;
use std::mem::{MaybeUninit, size_of};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::{CapabilityPurpose, JailPlan};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

// Linux mount UAPI; declared locally because libc exposes different subsets across libc targets.
const FSOPEN_CLOEXEC: u32 = 1;
const FSCONFIG_SET_STRING: u32 = 1;
const FSCONFIG_CMD_CREATE: u32 = 6;
const FSMOUNT_CLOEXEC: u32 = 1;
const OPEN_TREE_CLONE: u32 = 1;
const MOVE_MOUNT_F_EMPTY_PATH: u32 = 4;
const MOVE_MOUNT_T_EMPTY_PATH: u32 = 64;
const ATTR_RDONLY: u64 = 1;
const ATTR_NOSUID: u64 = 2;
const ATTR_NODEV: u64 = 4;
const ATTR_NOEXEC: u64 = 8;
const RESTRICTED: u64 = ATTR_NOSUID | ATTR_NODEV | ATTR_NOEXEC;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Finite sizes of newly created private tmpfs mounts, independent of granted host data.
#[derive(Clone, Copy, Debug)]
pub struct PrivateRootLimits {
    /// Metadata-only root, sealed read-only after projection.
    pub root_bytes: u64,
    /// Per-run scratch space at `/tmp`.
    pub temporary_bytes: u64,
    /// Per-run scratch space at `/run`.
    pub run_bytes: u64,
    /// Maximum inodes in each of the three tmpfs mounts.
    pub inodes: u32,
}

/// Validated projections retaining their own close-on-exec source handles until child setup.
/// Successful construction does not attest bundle completeness or authorize VM activation.
pub struct PrivateRootPlan {
    projections: Vec<Projection>,
}

/// Host-only locator used once by trusted setup, never passed into the confined runtime.
/// A path cannot grant authority: it must resolve to the original retained descriptor's inode.
pub struct NamespaceMountSource<'a> {
    /// Logical descriptor slot, not an operating-system descriptor number.
    pub slot: u16,
    /// Compiler-resolved absolute path with no symlink or parent components.
    pub path: &'a Path,
}

struct Projection {
    slot: u16,
    source: OwnedFd,
    target: CString,
    directory: bool,
    read_only: bool,
    executable: bool,
    device: u64,
    inode: u64,
    /// Exact existing RAM file below an earlier execution mount, not a generic overlap.
    memory_overlay: bool,
}

#[repr(C)]
#[derive(Default)]
struct MountAttributes {
    set: u64,
    clear: u64,
    propagation: u64,
    user_namespace: u64,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl PrivateRootPlan {
    /// Validate the complete manifest, immutable bytes and target grammar before duplicating
    /// just the mount sources. Call in the invoking namespace before the child's UID mapping.
    pub fn prepare(plan: &JailPlan, received: &[(u16, BorrowedFd<'_>)]) -> io::Result<Self> {
        plan.validate_descriptors(received)
            .map_err(io::Error::other)?;
        let mut projections = Vec::with_capacity(plan.mounts.len());
        for mount in &plan.mounts {
            let descriptor = plan
                .descriptors
                .iter()
                .find(|entry| entry.grant.slot == mount.slot)
                .ok_or_else(|| io::Error::other("missing mount descriptor"))?;
            let source = received
                .iter()
                .find(|(slot, _)| *slot == mount.slot)
                .ok_or_else(|| io::Error::other("missing mount source"))?
                .1;
            let stat = stat(source)?;
            if !matches!(stat.st_mode & libc::S_IFMT, libc::S_IFREG | libc::S_IFDIR) {
                return Err(io::Error::other(
                    "mount source is not a regular file or directory",
                ));
            }
            projections.push(Projection {
                slot: mount.slot,
                source: source.try_clone_to_owned()?,
                target: CString::new(&mount.target[1..]).map_err(io::Error::other)?,
                directory: stat.st_mode & libc::S_IFMT == libc::S_IFDIR,
                read_only: mount.read_only,
                executable: matches!(
                    descriptor.purpose,
                    CapabilityPurpose::Runtime | CapabilityPurpose::BundleMember
                ),
                device: stat.st_dev,
                inode: stat.st_ino,
                memory_overlay: descriptor.purpose == CapabilityPurpose::MemoryBacking
                    && plan.mounts.iter().any(|parent| {
                        mount.target.starts_with(&format!("{}/", parent.target))
                            && plan.descriptors.iter().any(|entry| {
                                entry.grant.slot == parent.slot
                                    && entry.purpose == CapabilityPurpose::ExecutionStorage
                            })
                    }),
            });
        }
        Ok(Self { projections })
    }

    /// Acquire source references belonging to the current mount namespace before pivot.
    /// Call only in trusted one-shot setup after namespace creation. The original descriptors
    /// stay pinned until every candidate is validated, preventing inode-number reuse. Bundle
    /// content was authenticated by `prepare` and cannot change on its sealed/verity inode.
    /// All path components reject symlinks; substituted devices are never opened for I/O.
    /// Failure consumes the plan: callers must abort launch, never retry without confinement.
    pub fn in_current_mount_namespace(
        mut self,
        sources: &[NamespaceMountSource<'_>],
    ) -> io::Result<Self> {
        if sources.len() > crate::MAX_MOUNTS {
            return Err(io::Error::other("too many namespace mount sources"));
        }
        let mut paths = std::collections::BTreeMap::new();
        for source in sources {
            let bytes = source.path.as_os_str().as_bytes();
            if bytes.len() > crate::MAX_PLAN_STRING_BYTES
                || !bytes.starts_with(b"/")
                || bytes[1..]
                    .split(|b| *b == b'/')
                    .any(|p| p.is_empty() || p == b"." || p == b".." || p.contains(&0))
                || paths.insert(source.slot, source.path).is_some()
            {
                return Err(io::Error::other("invalid namespace mount source"));
            }
        }
        let slots: std::collections::BTreeSet<_> =
            self.projections.iter().map(|p| p.slot).collect();
        if slots.len() != paths.len() || slots.iter().any(|slot| !paths.contains_key(slot)) {
            return Err(io::Error::other(
                "namespace mount source set differs from plan",
            ));
        }
        let root = owned(
            unsafe {
                libc::open(
                    c"/".as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            } as i64,
            "open setup namespace root",
        )?;
        let mut candidates = Vec::with_capacity(self.projections.len());
        for projection in &self.projections {
            let relative = CString::new(&paths[&projection.slot].as_os_str().as_bytes()[1..])
                .map_err(io::Error::other)?;
            let candidate = open_beneath(root.as_fd(), &relative, projection.directory)?;
            let identity = stat(candidate.as_fd())?;
            let expected_kind = if projection.directory {
                libc::S_IFDIR
            } else {
                libc::S_IFREG
            };
            // UID changes under the verified user map; dev/inode and object kind do not.
            if identity.st_dev != projection.device
                || identity.st_ino != projection.inode
                || identity.st_mode & libc::S_IFMT != expected_kind
            {
                return Err(io::Error::other("namespace mount source identity changed"));
            }
            candidates.push(candidate);
        }
        // No partially rebound plan escapes if any candidate failed validation.
        for (projection, source) in self.projections.iter_mut().zip(candidates) {
            projection.source = source;
        }
        Ok(self)
    }

    /// Enter a new root projected over an empty, exclusive host-created staging directory.
    /// Consumes/closes mount-source and staging handles, including on failure. The only fallback
    /// uses generated descriptor links in the child's private procfs, never host source paths.
    ///
    /// # Safety
    /// Must run only in the dedicated single-threaded namespace child after verified user/PID/
    /// mount-namespace setup. The caller must terminate that child on any error, never resume
    /// ordinary parent code. The staging directory must belong exclusively to this launch.
    /// Other inherited descriptors remain the caller's responsibility; close them before exec.
    pub unsafe fn enter(self, staging: OwnedFd, limits: PrivateRootLimits) -> io::Result<()> {
        unsafe { self.enter_with_devices(staging, limits, None) }
    }

    /// Production-only aliases reopen precisely the inherited devices. These are not host
    /// pathname mounts, and no caller-controlled pathname or directory handle is introduced.
    pub(crate) unsafe fn enter_with_devices(
        self,
        staging: OwnedFd,
        limits: PrivateRootLimits,
        devices: Option<(BorrowedFd<'_>, BorrowedFd<'_>)>,
    ) -> io::Result<()> {
        unsafe { self.enter_role(staging, limits, devices, false) }
    }

    /// Unlike the VMM, the broker has no PID namespace, devices or writable host mounts.
    /// Permit only immutable, individually pinned bundle files. Never mount host procfs
    /// (even temporarily) and never use the VMM's procfd bind fallback in this role.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub(crate) fn broker_member_root(
        files: &[(&crate::BrokerMember, std::fs::File)],
    ) -> io::Result<Self> {
        let mut projections = Vec::with_capacity(files.len());
        for (index, (member, file)) in files.iter().enumerate() {
            let s = stat(file.as_fd())?;
            if s.st_mode & libc::S_IFMT != libc::S_IFREG
                || crate::measure_bundle_verity(file)? != member.verity
            {
                return Err(io::Error::other(
                    "broker bundle object differs from pinned verity identity",
                ));
            }
            projections.push(Projection {
                slot: index as u16,
                source: file.as_fd().try_clone_to_owned()?,
                target: CString::new(&member.target.as_os_str().as_bytes()[1..])
                    .map_err(io::Error::other)?,
                directory: false,
                read_only: true,
                executable: true,
                device: s.st_dev,
                inode: s.st_ino,
                memory_overlay: false,
            });
        }
        Ok(Self { projections })
    }

    pub(crate) unsafe fn enter_role(
        self,
        staging: OwnedFd,
        limits: PrivateRootLimits,
        devices: Option<(BorrowedFd<'_>, BorrowedFd<'_>)>,
        broker: bool,
    ) -> io::Result<()> {
        validate_limits(limits)?;
        let staging_stat = stat(staging.as_fd())?;
        if staging_stat.st_mode & libc::S_IFMT != libc::S_IFDIR
            || staging_stat.st_mode & 0o077 != 0
            || staging_stat.st_uid != unsafe { libc::geteuid() }
            || (unsafe { libc::getpid() } == 1) == broker
            || unsafe { libc::fcntl(staging.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC == 0
        {
            return Err(io::Error::other(
                "private-root staging or namespace identity is invalid",
            ));
        }
        require_empty(staging.as_fd())?;
        // No mount operation may propagate back to the host or another namespace.
        check(
            unsafe {
                libc::mount(
                    std::ptr::null(),
                    c"/".as_ptr(),
                    std::ptr::null(),
                    libc::MS_REC | libc::MS_PRIVATE,
                    std::ptr::null(),
                )
            } as i64,
            "private propagation",
        )?;
        let root = filesystem(
            c"tmpfs",
            Some((limits.root_bytes, limits.inodes)),
            RESTRICTED,
        )?;
        move_mount(root.as_fd(), staging.as_fd())?;
        for name in [
            c".oldroot",
            c"bundle",
            c"cap",
            c"dev",
            c"proc",
            c"run",
            c"tmp",
        ] {
            mkdir(root.as_fd(), name)?;
        }
        for (name, filesystem_type, size) in [
            (c"proc", c"proc", None),
            (c"run", c"tmpfs", Some((limits.run_bytes, limits.inodes))),
            (
                c"tmp",
                c"tmpfs",
                Some((limits.temporary_bytes, limits.inodes)),
            ),
        ] {
            if broker && name == c"proc" {
                continue;
            }
            let target = open_beneath(root.as_fd(), name, true)?;
            let mount = filesystem(filesystem_type, size, RESTRICTED)?;
            move_mount(mount.as_fd(), target.as_fd())?;
            let mounted = open_beneath(root.as_fd(), name, true)?;
            verify_attributes(mounted.as_fd(), RESTRICTED)?;
            if name == c"tmp" {
                // Verify the actual private mount, not the requested mount option.
                let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
                if unsafe { libc::fstatfs(mounted.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                let stat = unsafe { stat.assume_init() };
                #[allow(clippy::unnecessary_cast)]
                let matches_tmpfs = stat.f_type as u64 == libc::TMPFS_MAGIC as u64
                    && (stat.f_blocks as u64).checked_mul(stat.f_bsize as u64)
                        == Some(limits.temporary_bytes);
                if !matches_tmpfs {
                    return Err(io::Error::other(
                        "runtime scratch mount does not match its admitted size",
                    ));
                }
            }
        }
        let mut prepared = Vec::with_capacity(self.projections.len());
        for projection in self.projections {
            // Non-recursive clone intentionally excludes host submounts. A future request for
            // nested mounts must declare and authorize them; never inherit them accidentally.
            // Clone while the source mount still belongs to this namespace. Detaching the old
            // root first would invalidate that relationship, even for an ordinary verity file.
            let cloned = unsafe {
                libc::syscall(
                    libc::SYS_open_tree,
                    projection.source.as_raw_fd(),
                    c"".as_ptr(),
                    OPEN_TREE_CLONE | libc::O_CLOEXEC as u32 | libc::AT_EMPTY_PATH as u32,
                )
            };
            let cloned = if cloned >= 0 {
                owned(cloned, "clone capability mount")
            } else {
                Err(io::Error::last_os_error())
            };
            prepared.push((projection, cloned));
        }
        pivot(root.as_fd())?;
        drop(staging); // No old-root directory capability may survive projection or exec.
        for (projection, cloned) in prepared {
            let target = if projection.memory_overlay {
                let target = open_beneath(root.as_fd(), &projection.target, false)?;
                let metadata = stat(target.as_fd())?;
                if metadata.st_dev != projection.device
                    || metadata.st_ino != projection.inode
                    || metadata.st_mode & libc::S_IFMT != libc::S_IFREG
                    || metadata.st_nlink != 1
                {
                    return Err(io::Error::other(
                        "RAM overlay target changed or has unconfined aliases",
                    ));
                }
                target
            } else {
                make_target(root.as_fd(), &projection.target, projection.directory)?
            };
            let mut flags = ATTR_NOSUID | ATTR_NODEV;
            if projection.read_only {
                flags |= ATTR_RDONLY;
            }
            if !projection.executable {
                flags |= ATTR_NOEXEC;
            }
            let clear = if projection.executable {
                ATTR_NOEXEC
            } else {
                0
            };
            if let Ok(mount) = cloned {
                set_attributes(mount.as_fd(), flags, clear)?;
                move_mount(mount.as_fd(), target.as_fd())?;
            } else {
                let error = cloned.unwrap_err();
                if broker
                    || !matches!(
                        error.raw_os_error(),
                        Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP)
                    )
                {
                    return Err(error);
                }
                // The approved fallback is limited to this single-threaded child's own procfs.
                // Raw numbers come from owned duplicates, not a caller-supplied path fragment.
                let source =
                    CString::new(format!("/proc/self/fd/{}", projection.source.as_raw_fd()))
                        .map_err(io::Error::other)?;
                let destination = CString::new(format!("/{}", projection.target.to_string_lossy()))
                    .map_err(io::Error::other)?;
                // Prove that the private procfs link resolves to the still-pinned source before
                // the bind, then independently check the resulting mount below. A procfs or LSM
                // denial is not permission to reopen an ambient host pathname.
                let mut linked = MaybeUninit::<libc::stat>::uninit();
                check(
                    unsafe { libc::stat(source.as_ptr(), linked.as_mut_ptr()) } as i64,
                    "resolve private descriptor link",
                )?;
                let linked = unsafe { linked.assume_init() };
                if (linked.st_dev, linked.st_ino) != (projection.device, projection.inode) {
                    return Err(io::Error::other("private descriptor link identity changed"));
                }
                check(
                    unsafe {
                        libc::mount(
                            source.as_ptr(),
                            destination.as_ptr(),
                            std::ptr::null(),
                            libc::MS_BIND,
                            std::ptr::null(),
                        )
                    } as i64,
                    "bind pinned capability",
                )?;
                let mounted = open_beneath(root.as_fd(), &projection.target, projection.directory)?;
                set_attributes(mounted.as_fd(), flags, clear)?;
            }
            // Reopen only a compiler-owned destination below the newly created root. The host
            // source pathname is never followed again, even if its name has changed meanwhile.
            let projected = open_beneath(root.as_fd(), &projection.target, projection.directory)?;
            let actual = stat(projected.as_fd())?;
            if (actual.st_dev, actual.st_ino) != (projection.device, projection.inode) {
                return Err(io::Error::other("projected capability identity changed"));
            }
            verify_attributes(projected.as_fd(), flags)?;
        }
        if let Some((kvm, null)) = devices {
            for (name, fd, device) in [(c"dev/kvm", kvm, 2792), (c"dev/null", null, 259)] {
                let metadata = stat(fd)?;
                if metadata.st_mode & libc::S_IFMT != libc::S_IFCHR || metadata.st_rdev != device {
                    return Err(io::Error::other("unexpected private device capability"));
                }
                let source = CString::new(format!("/proc/self/fd/{}", fd.as_raw_fd()))
                    .map_err(io::Error::other)?;
                check(
                    unsafe { libc::symlinkat(source.as_ptr(), root.as_raw_fd(), name.as_ptr()) }
                        as i64,
                    "create fixed device alias",
                )?;
            }
        }
        // Read-only root does not change explicitly writable child mounts. In particular /run,
        // /tmp and granted writable objects remain usable without writable namespace metadata.
        set_attributes(root.as_fd(), RESTRICTED | ATTR_RDONLY, 0)?;
        verify_attributes(root.as_fd(), RESTRICTED | ATTR_RDONLY)?;
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(crate) fn rebind_staging(source: BorrowedFd<'_>, path: &Path) -> io::Result<OwnedFd> {
    let bytes = path.as_os_str().as_bytes();
    if !bytes.starts_with(b"/")
        || bytes[1..]
            .split(|byte| *byte == b'/')
            .any(|part| part.is_empty() || part == b"." || part == b".." || part.contains(&0))
    {
        return Err(io::Error::other("invalid jail staging locator"));
    }
    let root = owned(
        unsafe {
            libc::open(
                c"/".as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        } as i64,
        "open staging namespace root",
    )?;
    let path = CString::new(&bytes[1..]).map_err(io::Error::other)?;
    let current = open_beneath(root.as_fd(), &path, true)?;
    let expected = stat(source)?;
    let actual = stat(current.as_fd())?;
    if (actual.st_dev, actual.st_ino, actual.st_mode)
        != (expected.st_dev, expected.st_ino, expected.st_mode)
    {
        return Err(io::Error::other("jail staging inode changed"));
    }
    Ok(current)
}

fn pivot(root: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: invoked only by enter's namespace-child contract. All strings are fixed entries
    // in its fresh root; old-root detach is mandatory and any failure terminates the child.
    check(
        unsafe { libc::fchdir(root.as_raw_fd()) } as i64,
        "enter private root",
    )?;
    check(
        unsafe { libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".oldroot".as_ptr()) },
        "pivot root",
    )?;
    check(unsafe { libc::chdir(c"/".as_ptr()) } as i64, "reset cwd")?;
    check(
        unsafe { libc::umount2(c"/.oldroot".as_ptr(), libc::MNT_DETACH) } as i64,
        "detach old root",
    )?;
    check(
        unsafe { libc::rmdir(c"/.oldroot".as_ptr()) } as i64,
        "remove old-root entry",
    )?;
    check(
        unsafe { libc::chroot(c".".as_ptr()) } as i64,
        "defensive chroot",
    )?;
    check(unsafe { libc::chdir(c"/".as_ptr()) } as i64, "final cwd")
}

fn validate_limits(limits: PrivateRootLimits) -> io::Result<()> {
    if [limits.root_bytes, limits.temporary_bytes, limits.run_bytes]
        .iter()
        .any(|value| *value == 0 || *value > i64::MAX as u64)
        || limits.inodes < 16
        || limits.inodes == u32::MAX
    {
        return Err(io::Error::other(
            "private-root limits must be finite and nonzero",
        ));
    }
    Ok(())
}

fn require_empty(directory: BorrowedFd<'_>) -> io::Result<()> {
    // Reading through the pinned directory never traverses its former host path.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            c".".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fdopendir adopts the fresh descriptor only on success.
    let stream = unsafe { libc::fdopendir(fd) };
    if stream.is_null() {
        let error = io::Error::last_os_error();
        unsafe {
            libc::close(fd);
        }
        return Err(error);
    }
    let result = loop {
        unsafe {
            *libc::__errno_location() = 0;
        }
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            let error = io::Error::last_os_error();
            break if error.raw_os_error() == Some(0) {
                Ok(())
            } else {
                Err(error)
            };
        }
        // SAFETY: readdir supplies a NUL-terminated name, live until the next readdir call.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        if name != c"." && name != c".." {
            break Err(io::Error::other("private-root staging is not empty"));
        }
    };
    unsafe {
        libc::closedir(stream);
    }
    result
}

fn stat(fd: BorrowedFd<'_>) -> io::Result<libc::stat> {
    let mut value = MaybeUninit::uninit();
    // SAFETY: fd is live and value has the exact ABI output size.
    check(
        unsafe { libc::fstat(fd.as_raw_fd(), value.as_mut_ptr()) } as i64,
        "inspect mount object",
    )?;
    Ok(unsafe { value.assume_init() })
}

fn filesystem(kind: &CStr, size: Option<(u64, u32)>, flags: u64) -> io::Result<OwnedFd> {
    // SAFETY: all strings are terminated and live for each synchronous syscall.
    let context = owned(
        unsafe { libc::syscall(libc::SYS_fsopen, kind.as_ptr(), FSOPEN_CLOEXEC) },
        "create filesystem context",
    )?;
    if let Some((bytes, inodes)) = size {
        for (key, value) in [
            (c"size", bytes.to_string()),
            (c"nr_inodes", inodes.to_string()),
            (c"mode", "0700".into()),
        ] {
            let value = CString::new(value).map_err(io::Error::other)?;
            check(
                unsafe {
                    libc::syscall(
                        libc::SYS_fsconfig,
                        context.as_raw_fd(),
                        FSCONFIG_SET_STRING,
                        key.as_ptr(),
                        value.as_ptr(),
                        0,
                    )
                },
                "configure tmpfs",
            )?;
        }
    }
    check(
        unsafe {
            libc::syscall(
                libc::SYS_fsconfig,
                context.as_raw_fd(),
                FSCONFIG_CMD_CREATE,
                std::ptr::null::<libc::c_char>(),
                std::ptr::null::<libc::c_char>(),
                0,
            )
        },
        "create private filesystem",
    )?;
    owned(
        unsafe {
            libc::syscall(
                libc::SYS_fsmount,
                context.as_raw_fd(),
                FSMOUNT_CLOEXEC,
                flags as u32,
            )
        },
        "create private mount",
    )
}

fn move_mount(source: BorrowedFd<'_>, target: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: the owned source/target descriptors remain live; no pointer is retained.
    check(
        unsafe {
            libc::syscall(
                libc::SYS_move_mount,
                source.as_raw_fd(),
                c"".as_ptr(),
                target.as_raw_fd(),
                c"".as_ptr(),
                MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH,
            )
        },
        "attach private mount",
    )
}

fn set_attributes(fd: BorrowedFd<'_>, set: u64, clear: u64) -> io::Result<()> {
    let attributes = MountAttributes {
        set,
        clear,
        ..Default::default()
    };
    // SAFETY: attributes has the documented four-u64 mount_attr ABI and is fully initialized.
    check(
        unsafe {
            libc::syscall(
                libc::SYS_mount_setattr,
                fd.as_raw_fd(),
                c"".as_ptr(),
                libc::AT_EMPTY_PATH,
                &attributes,
                size_of::<MountAttributes>(),
            )
        },
        "restrict private mount",
    )
}

fn verify_attributes(fd: BorrowedFd<'_>, required: u64) -> io::Result<()> {
    let mut status = MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: status points to ABI-sized writable output storage.
    check(
        unsafe { libc::fstatvfs(fd.as_raw_fd(), status.as_mut_ptr()) } as i64,
        "inspect mount flags",
    )?;
    let actual = unsafe { status.assume_init() }.f_flag;
    for (attribute, flag) in [
        (ATTR_RDONLY, libc::ST_RDONLY),
        (ATTR_NOSUID, libc::ST_NOSUID),
        (ATTR_NODEV, libc::ST_NODEV),
        (ATTR_NOEXEC, libc::ST_NOEXEC),
    ] {
        if (required & attribute != 0) != (actual & flag != 0) {
            return Err(io::Error::other(
                "private mount flags differ from the requested access",
            ));
        }
    }
    Ok(())
}

fn mkdir(parent: BorrowedFd<'_>, name: &CStr) -> io::Result<()> {
    // SAFETY: name is a single fixed or validated compiler-created component.
    check(
        unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } as i64,
        "create private mount directory",
    )
}

fn open_beneath(root: BorrowedFd<'_>, path: &CStr, directory: bool) -> io::Result<OwnedFd> {
    // Zero leaves unknown future ABI extensions disabled.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags =
        (libc::O_PATH | libc::O_CLOEXEC | if directory { libc::O_DIRECTORY } else { 0 }) as u64;
    how.resolve = 0x08 | 0x04; // RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS (includes magic links).
    // SAFETY: how is initialized; path is a live NUL-terminated relative path.
    owned(
        unsafe {
            libc::syscall(
                libc::SYS_openat2,
                root.as_raw_fd(),
                path.as_ptr(),
                &how,
                size_of::<libc::open_how>(),
            )
        },
        "open private mount target",
    )
}

fn make_target(root: BorrowedFd<'_>, target: &CStr, directory: bool) -> io::Result<OwnedFd> {
    let path = target.to_str().map_err(io::Error::other)?;
    let parts: Vec<_> = path.split('/').collect();
    let mut parent = root.try_clone_to_owned()?;
    for (index, part) in parts.iter().enumerate() {
        let name = CString::new(*part).map_err(io::Error::other)?;
        let is_directory = index + 1 < parts.len() || directory;
        if is_directory {
            // Existing intermediate directories were made solely by this plan in an otherwise
            // empty root. A preexisting final target is forbidden (overlap must fail closed).
            if let Err(error) = mkdir(parent.as_fd(), &name)
                && (index + 1 == parts.len() || error.kind() != io::ErrorKind::AlreadyExists)
            {
                return Err(error);
            }
        } else {
            let placeholder = owned(
                unsafe {
                    libc::openat(
                        parent.as_raw_fd(),
                        name.as_ptr(),
                        libc::O_CREAT
                            | libc::O_EXCL
                            | libc::O_WRONLY
                            | libc::O_CLOEXEC
                            | libc::O_NOFOLLOW,
                        0o600,
                    )
                } as i64,
                "create private file mount target",
            )?;
            drop(placeholder);
        }
        parent = open_beneath(parent.as_fd(), &name, is_directory)?;
    }
    Ok(parent)
}

fn check(result: i64, operation: &'static str) -> io::Result<()> {
    if result < 0 {
        // Preserve errno for callers, while keeping paths/configuration out of diagnostics.
        let error = io::Error::last_os_error();
        return Err(io::Error::new(
            error.kind(),
            format!("{operation}: {error}"),
        ));
    }
    Ok(())
}

fn owned(result: i64, operation: &'static str) -> io::Result<OwnedFd> {
    check(result, operation)?;
    // SAFETY: successful fd-producing syscall transfers one freshly allocated descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(result as i32) })
}

/// Fixed qualification fixture only. It exercises projection, not a VMM bundle or launch plan.
#[cfg(feature = "qualification")]
pub(super) unsafe fn qualify(
    staging: OwnedFd,
    diagnostic: BorrowedFd<'_>,
    bundle: &crate::qualification_bundle::QualificationBundle,
) -> io::Result<()> {
    use std::fs;

    let mut projections = Vec::new();
    for (slot, fd, identity, path, read_only, executable) in [
        (
            1,
            bundle.immutable.as_fd(),
            bundle.immutable_identity,
            c"bundle/probe",
            true,
            true,
        ),
        (
            1,
            bundle.immutable.as_fd(),
            bundle.immutable_identity,
            c"cap/1",
            true,
            false,
        ),
        (
            2,
            bundle.writable.as_fd(),
            bundle.writable_identity,
            c"cap/2",
            false,
            false,
        ),
    ] {
        projections.push(Projection {
            slot,
            source: fd.try_clone_to_owned()?,
            target: path.to_owned(),
            directory: false,
            read_only,
            executable,
            device: identity.device,
            inode: identity.inode,
            memory_overlay: false,
        });
    }
    // Exercise production namespace-local identity binding, not a fixture-only reopen path.
    let immutable_path = bundle.path.join("bundle");
    let writable_path = bundle.path.join("disk");
    let plan = PrivateRootPlan { projections }.in_current_mount_namespace(&[
        NamespaceMountSource {
            slot: 1,
            path: &immutable_path,
        },
        NamespaceMountSource {
            slot: 2,
            path: &writable_path,
        },
    ])?;
    // SAFETY: the fixed namespace driver has verified maps and is executing only this child.
    unsafe {
        plan.enter(
            staging,
            PrivateRootLimits {
                root_bytes: 4 * 1024 * 1024,
                temporary_bytes: 4 * 1024 * 1024,
                run_bytes: 1024 * 1024,
                inodes: 128,
            },
        )
    }?;
    // A successful pivot is insufficient if a forgotten source/root handle remains usable.
    unsafe { crate::close_unlisted_descriptors(&[diagnostic]) }.map_err(io::Error::other)?;
    for path in [
        "/etc/passwd",
        "/sys",
        "/home",
        "/.oldroot",
        "/proc/2",
        "/proc/1/root/etc/passwd",
    ] {
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            // Permission denial is not proof the object is absent from the namespace.
            _ => {
                return Err(io::Error::other(
                    "forbidden host path absence was not established",
                ));
            }
        }
    }
    if fs::read("/cap/1")? != b"immutable-capability"
        || fs::read("/bundle/probe")? != b"immutable-capability"
    {
        return Err(io::Error::other("projected file contents changed"));
    }
    if fs::write("/cap/1", b"mutated").is_ok()
        || fs::write("/bundle/probe", b"mutated").is_ok()
        || fs::write("/unexpected", b"mutated").is_ok()
    {
        return Err(io::Error::other("read-only projection accepted a write"));
    }
    for path in ["/cap/2", "/tmp/scratch", "/run/scratch"] {
        fs::write(path, b"writable-capability")?;
        if fs::read(path)? != b"writable-capability" {
            return Err(io::Error::other("writable projection failed"));
        }
    }
    let status = fs::read_to_string("/proc/self/status")?;
    if !status.lines().any(|line| line == "NSpid:\t1") {
        return Err(io::Error::other(
            "procfs does not describe only the child PID namespace",
        ));
    }
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
#[path = "private_root_tests.rs"]
mod tests;
