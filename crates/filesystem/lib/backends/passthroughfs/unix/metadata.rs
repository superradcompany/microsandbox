//! Attribute operations: getattr, setattr, access.
//!
//! ## Stat Virtualization
//!
//! All stat results pass through `patched_stat` which applies the override xattr. The guest
//! sees virtualized uid/gid/mode/rdev, while size/timestamps/blocks come from the real host file.
//!
//! ## setattr
//!
//! UID/GID/mode changes are stored in the override xattr — never via real `fchown`/`fchmod`
//! (the host process lacks `CAP_CHOWN`). Size changes use real `ftruncate`, and timestamp
//! changes use real `futimens`.

#[cfg(target_os = "macos")]
use std::ffi::CStr;
use std::{
    fs::File,
    io,
    os::fd::{AsRawFd, FromRawFd},
    time::Duration,
};

use super::host_mode::{
    fchmod_raw, fchmod_with_owner_floor, host_strip_priv_bits, mirror_eligible_type,
};
use super::{PassthroughFs, inode};
#[cfg(target_os = "macos")]
use crate::backends::shared::inode_table::InodeAltKey;
use crate::{
    Context, SetattrValid,
    backends::shared::{init_binary, platform, stat_override},
    stat64,
};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Get attributes for an inode.
pub(crate) fn do_getattr(
    fs: &PassthroughFs,
    _ctx: Context,
    ino: u64,
    handle: Option<u64>,
) -> io::Result<(stat64, Duration)> {
    if fs.is_virtual_init_inode(ino) {
        return Ok((init_binary::init_stat(), fs.cfg.attr_timeout));
    }

    let st = match handle {
        Some(handle) => stat_handle(fs, handle)?,
        None => inode::stat_inode(fs, ino)?,
    };
    Ok((st, fs.cfg.attr_timeout))
}

/// Set attributes on an inode.
pub(crate) fn do_setattr(
    fs: &PassthroughFs,
    _ctx: Context,
    ino: u64,
    attr: stat64,
    handle: Option<u64>,
    valid: SetattrValid,
) -> io::Result<(stat64, Duration)> {
    if fs.is_virtual_init_inode(ino) {
        return Err(platform::eacces());
    }
    if fs.cfg.readonly() && setattr_mutates(valid) {
        return Err(platform::erofs());
    }

    // With xattr-overlay disabled, the only honest answer to a uid/gid change
    // is to reject it — the host process cannot chown(2) without CAP_CHOWN.
    if !fs.cfg.xattr_enabled() && valid.intersects(SetattrValid::UID | SetattrValid::GID) {
        return Err(platform::eperm());
    }

    #[cfg(target_os = "macos")]
    let guest_file_type = platform::mode_file_type(
        match handle {
            Some(handle) => stat_handle(fs, handle)?,
            None => inode::stat_inode(fs, ino)?,
        }
        .st_mode,
    );

    #[cfg(target_os = "macos")]
    if guest_file_type == platform::MODE_LNK && valid.contains(SetattrValid::SIZE) {
        return Err(platform::einval());
    }

    // Open with O_RDWR when truncation is needed, O_RDONLY otherwise.
    // ftruncate(2) requires write permission on the fd; opening O_RDONLY
    // would cause EINVAL on Linux when SIZE is in the valid mask.
    let open_flags = if valid.contains(SetattrValid::SIZE) {
        libc::O_RDWR
    } else {
        libc::O_RDONLY
    };

    let handle_data = handle
        .map(|handle| {
            let handles = fs.handles.read().unwrap();
            let data = handles.get(&handle).cloned().ok_or_else(platform::ebadf)?;
            if valid.contains(SetattrValid::SIZE)
                && data.flags as i32 & libc::O_ACCMODE == libc::O_RDONLY
            {
                return Err(platform::einval());
            }
            Ok(data)
        })
        .transpose()?;
    let borrowed_file = handle_data.as_ref().map(|data| data.file.read().unwrap());
    let file = match handle {
        // A supplied FUSE handle is the authoritative object. In particular,
        // it remains valid after an atomic host replacement detaches the inode
        // from the namespace, when reopening by inode can no longer succeed.
        Some(_) => None,
        None => {
            #[cfg(target_os = "linux")]
            let fd = inode::open_inode_fd(fs, ino, open_flags)?;

            #[cfg(target_os = "macos")]
            let fd = if guest_file_type == platform::MODE_LNK {
                open_symlink_inode_fd_macos(fs, ino)?
            } else {
                inode::open_inode_fd(fs, ino, open_flags | libc::O_NONBLOCK)?
            };

            // SAFETY: each open helper returns a newly owned descriptor.
            Some(unsafe { File::from_raw_fd(fd) })
        }
    };
    let fd = borrowed_file
        .as_deref()
        .or(file.as_ref())
        .unwrap()
        .as_raw_fd();

    // On a share without volfs, a change to the size, the metadata, or the
    // override xattr can renumber the file, and the change can already be on
    // the host when a later step fails. Read the number again however this
    // function leaves, while `fd` is still open.
    #[cfg(target_os = "macos")]
    let refresh_identity = scopeguard::guard((), |()| {
        let target = handle_data.as_ref().map_or(ino, |data| data.inode);
        if valid.contains(SetattrValid::SIZE) {
            inode::refresh_identity_macos(fs, target, fd);
        } else {
            inode::refresh_unstable_identity_macos(fs, target, fd);
        }
    });

    // FUSE expects setattr-triggered truncate/chown to clear suid/sgid when
    // requested. UID/GID changes always clear them; SIZE changes only do so
    // when the kernel sets KILL_SUIDGID.
    let kill_priv = valid.intersects(SetattrValid::UID | SetattrValid::GID)
        || (valid.contains(SetattrValid::SIZE) && valid.contains(SetattrValid::KILL_SUIDGID));

    // Mode-change handling depends on three orthogonal flags:
    //   - xattr_enabled        : whether the override overlay is in use
    //   - mirror_host_perms    : whether guest chmod mutates the host inode
    //   - kill_priv            : kernel asked us to clear setuid/setgid
    if valid.intersects(SetattrValid::UID | SetattrValid::GID | SetattrValid::MODE) || kill_priv {
        if fs.cfg.xattr_enabled() {
            let current =
                stat_override::get_override(fd, fs.cfg.xattr_enabled(), fs.cfg.strict_enabled())?;
            let (cur_uid, cur_gid, cur_mode, cur_rdev) = match current {
                Some(ovr) => (ovr.uid, ovr.gid, ovr.mode, ovr.rdev),
                None => {
                    let mut st = platform::fstat(fd)?;
                    stat_override::apply_bind_identity_map(
                        &mut st,
                        fs.cfg.bind_identity_map.as_ref(),
                    );
                    let mode = platform::mode_u32(st.st_mode);
                    (st.st_uid, st.st_gid, mode, 0)
                }
            };

            let new_uid = if valid.contains(SetattrValid::UID) {
                attr.st_uid
            } else {
                cur_uid
            };
            let new_gid = if valid.contains(SetattrValid::GID) {
                attr.st_gid
            } else {
                cur_gid
            };
            let new_mode = if valid.contains(SetattrValid::MODE) {
                let attr_mode = platform::mode_u32(attr.st_mode);
                (cur_mode & platform::MODE_TYPE_MASK) | (attr_mode & !platform::MODE_TYPE_MASK)
            } else {
                cur_mode
            };
            let new_mode = if kill_priv {
                new_mode & !(platform::MODE_SETUID | platform::MODE_SETGID)
            } else {
                new_mode
            };

            // Mirror perm bits to the host inode *first* — if fchmod fails we
            // must not advance the overlay past a state the host cannot back.
            if fs.cfg.mirror_host_permissions()
                && valid.contains(SetattrValid::MODE)
                && mirror_eligible_type(new_mode & platform::MODE_TYPE_MASK)
            {
                fchmod_with_owner_floor(fd, new_mode, new_mode & platform::MODE_TYPE_MASK)?;
            }

            stat_override::set_override(fd, new_uid, new_gid, new_mode, cur_rdev)?;
        } else if valid.contains(SetattrValid::MODE) {
            // xattr off: guest sees real host stat. Apply chmod directly.
            // For REG/DIR we keep the owner-access floor so the host process
            // doesn't lock itself out; for other types (notably macOS
            // symlinks) we pass the raw perms because clamping symlink mode
            // bits would silently corrupt link state.
            let attr_mode = platform::mode_u32(attr.st_mode);
            let host_st = platform::fstat(fd)?;
            let file_type = platform::mode_u32(host_st.st_mode) & platform::MODE_TYPE_MASK;
            let mut perms = attr_mode & 0o7777;
            if kill_priv {
                perms &= !(platform::MODE_SETUID | platform::MODE_SETGID);
            }
            if mirror_eligible_type(file_type) {
                fchmod_with_owner_floor(fd, perms, file_type)?;
            } else {
                fchmod_raw(fd, perms)?;
            }
        } else if kill_priv {
            // xattr off + kill_priv with no MODE bit (typical: SIZE truncate
            // of a setuid binary). Strip setuid/setgid on the host inode so
            // we honor HANDLE_KILLPRIV_V2 semantics for `Off` mounts too.
            host_strip_priv_bits(fd)?;
        }
    }

    // Handle size changes via ftruncate.
    if valid.contains(SetattrValid::SIZE) {
        // Snapshot the quota baseline before truncating — a path-based truncate
        // reaches here without a prior `open`, so this is the write-gating point
        // that guarantees the baseline predates the mutation.
        fs.quota_ensure_baseline();

        // Quota: an extending truncate grows the file. Charge the growth past
        // EOF before ftruncate (a shrinking truncate charges nothing).
        fs.quota_charge_to(fd, attr.st_size.max(0) as u64)?;

        let ret = unsafe { libc::ftruncate(fd, attr.st_size) };
        if ret < 0 {
            return Err(platform::linux_error(io::Error::last_os_error()));
        }
    }

    // Handle timestamp changes.
    if valid.intersects(SetattrValid::ATIME | SetattrValid::MTIME) {
        let times = platform::build_timespecs(attr, valid);

        #[cfg(target_os = "macos")]
        if guest_file_type == platform::MODE_LNK {
            // `fd` is the verified O_SYMLINK descriptor opened above. That
            // holds because a FUSE handle on a symlink cannot exist: opening a
            // symlink inode for I/O fails ELOOP, so `handle` is None here.
            debug_assert!(handle.is_none(), "symlink setattr cannot carry a handle");
            set_symlink_times_macos(fs, ino, fd, &times)?;
        } else {
            let ret = unsafe { libc::futimens(fd, times.as_ptr()) };
            if ret < 0 {
                return Err(platform::linux_error(io::Error::last_os_error()));
            }
        }

        #[cfg(target_os = "linux")]
        {
            let ret = unsafe { libc::futimens(fd, times.as_ptr()) };
            if ret < 0 {
                return Err(platform::linux_error(io::Error::last_os_error()));
            }
        }
    }

    #[cfg(target_os = "macos")]
    drop(refresh_identity);
    drop(borrowed_file);
    drop(file);

    // Return updated attributes.
    let st = match handle {
        Some(handle) => stat_handle(fs, handle)?,
        None => inode::stat_inode(fs, ino)?,
    };
    Ok((st, fs.cfg.attr_timeout))
}

fn setattr_mutates(valid: SetattrValid) -> bool {
    valid.intersects(
        SetattrValid::MODE
            | SetattrValid::UID
            | SetattrValid::GID
            | SetattrValid::SIZE
            | SetattrValid::ATIME
            | SetattrValid::MTIME
            | SetattrValid::ATIME_NOW
            | SetattrValid::MTIME_NOW
            | SetattrValid::CTIME,
    )
}

/// Check file access permissions using virtualized uid/gid/mode.
///
/// Uses `stat_inode` (which applies the override xattr) so permission checks honor
/// the guest-visible ownership and mode bits, not the real host file permissions.
/// Root (uid 0) bypasses read/write checks but still needs at least one execute bit.
pub(crate) fn do_access(fs: &PassthroughFs, ctx: Context, ino: u64, mask: u32) -> io::Result<()> {
    if fs.is_virtual_init_inode(ino) {
        // init.krun is always readable and executable.
        return Ok(());
    }

    let st = inode::stat_inode(fs, ino)?;

    // F_OK: just check existence.
    if mask == platform::ACCESS_F_OK {
        return Ok(());
    }

    let st_mode = platform::mode_u32(st.st_mode);

    // Root (uid 0) bypasses read/write checks.
    if ctx.uid == 0 {
        if mask & platform::ACCESS_X_OK != 0 && st_mode & 0o111 == 0 {
            return Err(platform::eacces());
        }
        return Ok(());
    }

    let bits = if st.st_uid == ctx.uid {
        (st_mode >> 6) & 0o7
    } else if st.st_gid == ctx.gid {
        (st_mode >> 3) & 0o7
    } else {
        st_mode & 0o7
    };

    if mask & platform::ACCESS_R_OK != 0 && bits & 0o4 == 0 {
        return Err(platform::eacces());
    }
    if mask & platform::ACCESS_W_OK != 0 && bits & 0o2 == 0 {
        return Err(platform::eacces());
    }
    if mask & platform::ACCESS_X_OK != 0 && bits & 0o1 == 0 {
        return Err(platform::eacces());
    }

    Ok(())
}

fn stat_handle(fs: &PassthroughFs, handle: u64) -> io::Result<stat64> {
    let handles = fs.handles.read().unwrap();
    let data = handles.get(&handle).ok_or_else(platform::ebadf)?;
    let file = data.file.read().unwrap();
    let fd = file.as_raw_fd();
    let st = platform::fstat(fd)?;

    stat_override::patched_stat(
        fd,
        st,
        fs.cfg.xattr_enabled(),
        fs.cfg.strict_enabled(),
        fs.cfg.bind_identity_map.as_ref(),
    )
}

/// Open `name` under `parent_fd` with `O_SYMLINK` and confirm the opened link
/// is the `expected` identity.
///
/// Split out of `open_symlink_inode_fd_macos` so this check can be exercised
/// on its own. The parent-and-name resolution already refuses a name that no
/// longer holds the tracked inode, so a test that replaces the entry before
/// that step never reaches the open and proves nothing about the check here.
/// This is the window the check covers: the entry is replaced after the name
/// was verified and before the open.
///
/// `O_NONBLOCK` keeps a replacement FIFO from parking the caller, and the
/// `fstat` comparison closes the substitution gap: on mismatch the fd is
/// closed and `ENOENT` is returned instead of operating on the wrong file.
#[cfg(target_os = "macos")]
pub(crate) fn open_verified_symlink_fd(
    parent_fd: i32,
    name: &CStr,
    expected: InodeAltKey,
) -> io::Result<i32> {
    let fd = unsafe {
        libc::openat(
            parent_fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_SYMLINK | libc::O_NONBLOCK,
        )
    };
    // Capture errno here, before any caller-owned fd drops: close(2) can
    // clobber the syscall's errno.
    if fd < 0 {
        let err = io::Error::last_os_error();
        return Err(platform::linux_error(err));
    }
    match platform::fstat(fd) {
        Ok(st)
            if platform::stat_ino(&st) == expected.ino
                && platform::stat_dev(&st) == expected.dev =>
        {
            Ok(fd)
        }
        Ok(_) => {
            unsafe { libc::close(fd) };
            Err(platform::enoent())
        }
        Err(err) => {
            unsafe { libc::close(fd) };
            Err(err)
        }
    }
}

/// Open an `O_SYMLINK` fd on the tracked symlink inode.
///
/// In anchor mode, the anchor's parent-plus-name pair is name-based, so a
/// host-side replacement of the entry between the anchor walk and the
/// `openat` could hand back a different file: a replacement regular file
/// would then take xattr/chmod operations meant for the symlink, and a
/// replacement FIFO would block the open. `O_NONBLOCK` prevents the FIFO
/// hang, and the post-open `fstat` identity check (against the inode's
/// tracked `(dev, ino)`, cloned out of the inode table before the anchor
/// walk so no read guard is held across it) closes the file-substitution
/// gap: on mismatch the fd is closed and `ENOENT` is returned instead of
/// operating on the wrong file.
#[cfg(target_os = "macos")]
pub(crate) fn open_symlink_inode_fd_macos(fs: &PassthroughFs, ino: u64) -> io::Result<i32> {
    if fs.anchor_mode() {
        let data = {
            let inodes = fs.inodes.read().unwrap();
            inodes.get(&ino).cloned().ok_or_else(platform::ebadf)?
        };
        let (dir, name) = inode::anchor_parent_and_name_macos(fs, ino)?;
        let expected = InodeAltKey::new(data.host_ino(), data.dev);
        return open_verified_symlink_fd(dir.raw(), &name, expected);
    }

    let inodes = fs.inodes.read().unwrap();
    let data = inodes.get(&ino).ok_or_else(platform::ebadf)?;
    let path = inode::vol_path(data.dev, data.host_ino());
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_SYMLINK,
        )
    };
    if fd < 0 {
        return Err(platform::linux_error(io::Error::last_os_error()));
    }

    Ok(fd)
}

/// Apply symlink timestamps on macOS.
///
/// In anchor mode `fd` is used directly: `do_setattr` already opened the
/// symlink through `open_symlink_inode_fd_macos`, which verified the fd's
/// identity, so `futimens` on it is bound to the tracked inode instead of the
/// name a `utimensat` would trust — and the anchor walk runs once instead of
/// twice. Volfs mode keeps the identity-path `utimensat`.
#[cfg(target_os = "macos")]
fn set_symlink_times_macos(
    fs: &PassthroughFs,
    ino: u64,
    fd: i32,
    times: &[libc::timespec; 2],
) -> io::Result<()> {
    if fs.anchor_mode() {
        let ret = unsafe { libc::futimens(fd, times.as_ptr()) };
        if ret < 0 {
            return Err(platform::linux_error(io::Error::last_os_error()));
        }
        return Ok(());
    }

    let inodes = fs.inodes.read().unwrap();
    let data = inodes.get(&ino).ok_or_else(platform::ebadf)?;
    let path = inode::vol_path(data.dev, data.host_ino());
    let ret = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            path.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if ret < 0 {
        return Err(platform::linux_error(io::Error::last_os_error()));
    }

    Ok(())
}
