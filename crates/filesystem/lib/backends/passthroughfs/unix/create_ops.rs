//! Creation operations: create, mkdir, mknod, symlink, link.
//!
//! ## Creation Pattern
//!
//! All create-type operations follow: validate name → host syscall → set override xattr →
//! do_lookup. On partial failure (xattr set fails after file creation), the backing file is
//! unlinked before returning the error to avoid dangling files that could be misinterpreted.
//!
//! ## Special File Virtualization
//!
//! `mknod` always creates a regular file on the host regardless of requested type. The actual
//! file type (S_IFBLK, S_IFCHR, S_IFIFO, S_IFSOCK) is stored in the override xattr and
//! reported to the guest via `patched_stat`. The host process lacks `CAP_MKNOD`.
//!
//! ## Symlinks
//!
//! On Linux, symlinks are stored as regular files with the target as content and S_IFLNK in
//! xattr mode (file-backed symlinks), because Linux `user.*` xattrs cannot be set on symlinks.
//! On macOS, real symlinks are used with `XATTR_NOFOLLOW` for xattr operations.

#[cfg(target_os = "macos")]
use std::os::fd::OwnedFd;
use std::{
    ffi::CStr,
    io,
    os::fd::{AsRawFd, FromRawFd},
    sync::{Arc, RwLock, atomic::Ordering},
};

use super::host_mode::{
    OWNER_FLOOR_DIR, OWNER_FLOOR_FILE, fchmod_at_with_owner_floor, fchmod_with_owner_floor,
};
#[cfg(target_os = "macos")]
use super::metadata;
use super::{PassthroughFs, inode};
#[cfg(target_os = "macos")]
use crate::backends::shared::inode_table::InodeAltKey;
use crate::{
    Context, Entry, Extensions, OpenOptions,
    backends::shared::{handle_table::HandleData, name_validation, platform, stat_override},
};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Create and open a regular file.
///
/// With xattr virtualization enabled, the host file is created with
/// `S_IRUSR | S_IWUSR` (0o600) and the guest-visible permissions live in the
/// override xattr. With `host_permissions = Mirror`, the host file's perm
/// bits are `fchmod`'d to match the guest's request (with an owner-access
/// floor). With xattr disabled, the host file simply uses the requested mode.
#[allow(clippy::too_many_arguments)]
pub(crate) fn do_create(
    fs: &PassthroughFs,
    ctx: Context,
    parent: u64,
    name: &CStr,
    mode: u32,
    kill_priv: bool,
    flags: u32,
    umask: u32,
    _extensions: Extensions,
) -> io::Result<(Entry, Option<u64>, OpenOptions)> {
    name_validation::validate_name(name)?;
    if fs.cfg.readonly() {
        return Err(platform::erofs());
    }

    if fs.is_reserved_init_name(parent, name.to_bytes()) {
        return Err(platform::eacces());
    }

    // Snapshot the quota baseline before creating the file, so the new file's
    // bytes are charged as guest growth rather than absorbed into the baseline.
    fs.quota_ensure_baseline();

    let parent_fd = inode::get_inode_fd(fs, parent)?;

    // Apply umask.
    let file_mode = mode & !umask & 0o7777;

    let mut open_flags = inode::translate_open_flags(flags as i32);
    open_flags |= libc::O_CREAT | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    let requested_exclusive = open_flags & libc::O_EXCL != 0;

    // Match OPEN's writeback descriptor policy before the first open.
    if fs.writeback.load(Ordering::Relaxed) {
        if open_flags & libc::O_ACCMODE == libc::O_WRONLY {
            open_flags = (open_flags & !libc::O_ACCMODE) | libc::O_RDWR;
        }
        open_flags &= !libc::O_APPEND;
    }

    // With overlay, default to conservative 0o600 and let `Mirror` widen via
    // `fchmod` after creation. Without overlay (`Off`), use the guest's request
    // OR'd with the owner-access floor so the host process can keep accessing
    // inodes even if the guest requested a restrictive mode like 0o000.
    let host_initial_mode = if fs.cfg.xattr_enabled() {
        (libc::S_IRUSR | libc::S_IWUSR) as libc::c_uint
    } else {
        (file_mode | OWNER_FLOOR_FILE) as libc::c_uint
    };

    // CREATE may race a guest request that publishes the same name. Try an
    // exclusive create first so a host umask cannot make an existing file look
    // like a newly created one that needs its mode repaired.
    let create_fd = unsafe {
        libc::openat(
            parent_fd.raw(),
            name.as_ptr(),
            open_flags | libc::O_EXCL,
            host_initial_mode,
        )
    };
    let (fd, created) = if create_fd >= 0 {
        (create_fd, true)
    } else {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::AlreadyExists || requested_exclusive {
            return Err(platform::linux_error(error));
        }

        let existing_flags = open_flags & !(libc::O_CREAT | libc::O_EXCL);
        let existing_fd = unsafe { libc::openat(parent_fd.raw(), name.as_ptr(), existing_flags) };
        if existing_fd < 0 {
            return Err(platform::linux_error(io::Error::last_os_error()));
        }
        (existing_fd, false)
    };

    if fs.cfg.xattr_enabled() {
        // Mirror perm bits to the host before writing the overlay so that a
        // failed `fchmod` leaves no half-state.
        let mode_update = if fs.cfg.mirror_host_permissions() {
            Some(file_mode)
        } else if created {
            Some(0)
        } else {
            None
        };
        if let Some(perms) = mode_update
            && let Err(e) = fchmod_with_owner_floor(fd, perms, platform::MODE_REG)
        {
            unsafe { libc::close(fd) };
            if created {
                unsafe { libc::unlinkat(parent_fd.raw(), name.as_ptr(), 0) };
            }
            return Err(e);
        }

        let full_mode = platform::MODE_REG | file_mode;
        if let Err(e) = stat_override::set_override(fd, ctx.uid, ctx.gid, full_mode, 0) {
            unsafe { libc::close(fd) };
            if created {
                unsafe { libc::unlinkat(parent_fd.raw(), name.as_ptr(), 0) };
            }
            return Err(e);
        }
    } else if created && let Err(error) = fchmod_with_owner_floor(fd, file_mode, platform::MODE_REG)
    {
        unsafe { libc::close(fd) };
        unsafe { libc::unlinkat(parent_fd.raw(), name.as_ptr(), 0) };
        return Err(error);
    }

    // Retain the original descriptor through registration and handle publication.
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let open_fd = file.as_raw_fd();

    // Clear SUID/SGID on create+truncate of existing file (HANDLE_KILLPRIV_V2).
    if kill_priv && (open_flags & libc::O_TRUNC != 0) {
        if fs.cfg.xattr_enabled() {
            if let Some(ovr) = stat_override::get_override(open_fd, true, fs.cfg.strict_enabled())?
            {
                let new_mode = ovr.mode & !(platform::MODE_SETUID | platform::MODE_SETGID);
                if new_mode != ovr.mode {
                    let _ =
                        stat_override::set_override(open_fd, ovr.uid, ovr.gid, new_mode, ovr.rdev);
                }
            }
        } else {
            // Off: strip setuid/setgid on the host inode directly.
            let _ = super::host_mode::host_strip_priv_bits(open_fd);
        }
    }

    #[cfg(test)]
    super::tests::BEFORE_CREATE_REGISTRATION.with(|hook| {
        let callback = hook.borrow_mut().take();
        if let Some(callback) = callback {
            callback();
        }
    });
    let entry = inode::register_created_fd(fs, parent, name, open_fd)?;

    let handle = fs.next_handle.fetch_add(1, Ordering::Relaxed);
    let data = Arc::new(HandleData {
        inode: entry.inode,
        flags,
        file: RwLock::new(file),
    });
    fs.handles.write().unwrap().insert(handle, data);

    Ok((entry, Some(handle), fs.cache_open_options()))
}

/// Create a directory.
pub(crate) fn do_mkdir(
    fs: &PassthroughFs,
    ctx: Context,
    parent: u64,
    name: &CStr,
    mode: u32,
    umask: u32,
    _extensions: Extensions,
) -> io::Result<Entry> {
    name_validation::validate_name(name)?;
    if fs.cfg.readonly() {
        return Err(platform::erofs());
    }

    if fs.is_reserved_init_name(parent, name.to_bytes()) {
        return Err(platform::eacces());
    }

    let parent_fd = inode::get_inode_fd(fs, parent)?;
    let dir_mode = mode & !umask & 0o7777;

    // With overlay, start conservative (owner rwx) and let `Mirror` widen via
    // `fchmod`. Without overlay (`Off`), use the guest's mode OR the owner
    // floor so the host process can still traverse the directory.
    let initial_dir_mode = if fs.cfg.xattr_enabled() {
        libc::S_IRWXU as libc::mode_t
    } else {
        (dir_mode | OWNER_FLOOR_DIR) as libc::mode_t
    };

    let ret = unsafe { libc::mkdirat(parent_fd.raw(), name.as_ptr(), initial_dir_mode) };
    if ret < 0 {
        return Err(platform::linux_error(io::Error::last_os_error()));
    }

    let host_mode_result = if fs.cfg.xattr_enabled() {
        let host_mode = if fs.cfg.mirror_host_permissions() {
            dir_mode
        } else {
            0
        };
        fchmod_at_with_owner_floor(parent_fd.raw(), name, host_mode, platform::MODE_DIR)
    } else {
        fchmod_at_with_owner_floor(parent_fd.raw(), name, dir_mode, platform::MODE_DIR)
    };
    if let Err(error) = host_mode_result {
        unsafe { libc::unlinkat(parent_fd.raw(), name.as_ptr(), libc::AT_REMOVEDIR) };
        return Err(error);
    }

    if fs.cfg.xattr_enabled() {
        let full_mode = platform::MODE_DIR | dir_mode;
        if let Err(e) =
            stat_override::set_override_at(parent_fd.raw(), name, ctx.uid, ctx.gid, full_mode, 0)
        {
            unsafe { libc::unlinkat(parent_fd.raw(), name.as_ptr(), libc::AT_REMOVEDIR) };
            return Err(e);
        }
    }

    inode::do_lookup(fs, parent, name)
}

/// Create a file node (regular file, device, fifo, socket).
///
/// On the host, always creates a regular file. The actual file type is stored
/// in the override xattr mode bits.
#[allow(clippy::too_many_arguments)]
pub(crate) fn do_mknod(
    fs: &PassthroughFs,
    ctx: Context,
    parent: u64,
    name: &CStr,
    mode: u32,
    rdev: u32,
    umask: u32,
    _extensions: Extensions,
) -> io::Result<Entry> {
    name_validation::validate_name(name)?;
    if fs.cfg.readonly() {
        return Err(platform::erofs());
    }

    if fs.is_reserved_init_name(parent, name.to_bytes()) {
        return Err(platform::eacces());
    }

    let parent_fd = inode::get_inode_fd(fs, parent)?;
    let perm_mode = mode & !umask & 0o7777;
    let file_type = mode & platform::MODE_TYPE_MASK;

    // Without xattr virtualization, the guest sees the real host stat —
    // a regular file masquerading as a device/fifo/socket would be a lie.
    // Allow only S_IFREG (which becomes a real host regular file).
    if !fs.cfg.xattr_enabled() && file_type != platform::MODE_REG && file_type != 0 {
        return Err(platform::eopnotsupp());
    }

    // Always create a regular file on host. With overlay, start at 0o600 and
    // let `Mirror` widen. Without overlay (`Off`), OR with the owner floor.
    let host_initial_mode = if fs.cfg.xattr_enabled() {
        (libc::S_IRUSR | libc::S_IWUSR) as libc::c_uint
    } else {
        (perm_mode | OWNER_FLOOR_FILE) as libc::c_uint
    };
    let fd = unsafe {
        libc::openat(
            parent_fd.raw(),
            name.as_ptr(),
            libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_CLOEXEC,
            host_initial_mode,
        )
    };
    if fd < 0 {
        return Err(platform::linux_error(io::Error::last_os_error()));
    }

    if fs.cfg.xattr_enabled() {
        // Mirror only for guest-regular files; special types live entirely
        // in the overlay and have no meaningful host perm bits.
        if fs.cfg.mirror_host_permissions()
            && file_type == platform::MODE_REG
            && let Err(e) = fchmod_with_owner_floor(fd, perm_mode, platform::MODE_REG)
        {
            unsafe { libc::close(fd) };
            unsafe { libc::unlinkat(parent_fd.raw(), name.as_ptr(), 0) };
            return Err(e);
        }

        if (!fs.cfg.mirror_host_permissions() || file_type != platform::MODE_REG)
            && let Err(error) = fchmod_with_owner_floor(fd, 0, platform::MODE_REG)
        {
            unsafe { libc::close(fd) };
            unsafe { libc::unlinkat(parent_fd.raw(), name.as_ptr(), 0) };
            return Err(error);
        }

        // Store the requested type and permissions in xattr.
        let full_mode = file_type | perm_mode;
        if let Err(e) = stat_override::set_override(fd, ctx.uid, ctx.gid, full_mode, rdev) {
            unsafe { libc::close(fd) };
            unsafe { libc::unlinkat(parent_fd.raw(), name.as_ptr(), 0) };
            return Err(e);
        }
    } else if let Err(error) = fchmod_with_owner_floor(fd, perm_mode, platform::MODE_REG) {
        unsafe { libc::close(fd) };
        unsafe { libc::unlinkat(parent_fd.raw(), name.as_ptr(), 0) };
        return Err(error);
    }
    unsafe { libc::close(fd) };

    inode::do_lookup(fs, parent, name)
}

/// Create a symbolic link.
///
/// Behavior depends on the mount policy:
///
/// - **`Strict` on Linux**: file-backed symlink (regular file with target as
///   content and `S_IFLNK` in xattr mode). Linux refuses `user.*` xattrs on
///   real symlinks, so this is the only way to carry the override overlay.
///   Host tools see a regular file with the target path as bytes — that is
///   the cost of uniform metadata virtualization.
/// - **`Relaxed` / `Off` on Linux**: real `symlinkat(2)`. The overlay is
///   skipped for symlinks; the guest sees the host's real uid/gid for the
///   link (which is what those policies already accept for other inodes).
///   Host tools see a real symlink, fixing host-side `git status`, `cp -a`,
///   `tar`, and similar workflows.
/// - **macOS** (any policy): real `symlinkat`. macOS allows xattrs on
///   symlinks via `XATTR_NOFOLLOW`, so under `Strict`/`Relaxed` the overlay
///   is written through that path.
///
/// The read side (`do_readlink`) already handles both file-backed and real
/// host symlinks — the latter branch existed for symlinks that ship inside
/// container images, so guest-created real symlinks ride that path for free.
pub(crate) fn do_symlink(
    fs: &PassthroughFs,
    ctx: Context,
    linkname: &CStr,
    parent: u64,
    name: &CStr,
    _extensions: Extensions,
) -> io::Result<Entry> {
    name_validation::validate_name(name)?;
    if fs.cfg.readonly() {
        return Err(platform::erofs());
    }

    if fs.is_reserved_init_name(parent, name.to_bytes()) {
        return Err(platform::eacces());
    }

    let parent_fd = inode::get_inode_fd(fs, parent)?;

    #[cfg(target_os = "linux")]
    {
        if fs.cfg.strict_enabled() {
            // Strict: file-backed symlink. The override xattr carries the
            // `S_IFLNK` type so the guest still sees a symlink even though
            // the host inode is a regular file. Required because Linux
            // refuses `user.*` xattrs on real symlinks.
            let fd = unsafe {
                libc::openat(
                    parent_fd.raw(),
                    name.as_ptr(),
                    libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_CLOEXEC,
                    (libc::S_IRUSR | libc::S_IWUSR) as libc::c_uint,
                )
            };
            if fd < 0 {
                return Err(platform::linux_error(io::Error::last_os_error()));
            }

            // Write the symlink target as file content.
            let target = linkname.to_bytes();
            let written =
                unsafe { libc::write(fd, target.as_ptr() as *const libc::c_void, target.len()) };
            if written < 0 {
                let err = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                unsafe { libc::unlinkat(parent_fd.raw(), name.as_ptr(), 0) };
                return Err(platform::linux_error(err));
            }
            if (written as usize) != target.len() {
                unsafe { libc::close(fd) };
                unsafe { libc::unlinkat(parent_fd.raw(), name.as_ptr(), 0) };
                return Err(platform::eio());
            }

            // Set override xattr with S_IFLNK.
            let mode = platform::MODE_LNK | 0o777;
            if let Err(e) = stat_override::set_override(fd, ctx.uid, ctx.gid, mode, 0) {
                unsafe { libc::close(fd) };
                unsafe { libc::unlinkat(parent_fd.raw(), name.as_ptr(), 0) };
                return Err(e);
            }
            unsafe { libc::close(fd) };
        } else {
            // Relaxed / Off: real `symlinkat`. No overlay xattr — the host
            // sees a real symlink and the existing `patched_stat` and
            // `do_readlink` short-circuits handle the read side. Per-symlink
            // overlay uid/gid is intentionally forfeited; the kernel's
            // 0o777-immutable symlink mode is unaffected.
            let ret = unsafe { libc::symlinkat(linkname.as_ptr(), parent_fd.raw(), name.as_ptr()) };
            if ret < 0 {
                return Err(platform::linux_error(io::Error::last_os_error()));
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        // Real symlink on macOS — works with or without the xattr overlay.
        let ret = unsafe { libc::symlinkat(linkname.as_ptr(), parent_fd.raw(), name.as_ptr()) };
        if ret < 0 {
            return Err(platform::linux_error(io::Error::last_os_error()));
        }

        if fs.cfg.xattr_enabled() {
            // Set override metadata on the symlink itself by opening it with
            // O_SYMLINK and writing the xattr through that fd.
            let mode = platform::MODE_LNK | 0o777;
            let fd = unsafe {
                libc::openat(
                    parent_fd.raw(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_CLOEXEC | libc::O_SYMLINK,
                )
            };
            if fd < 0 {
                unsafe { libc::unlinkat(parent_fd.raw(), name.as_ptr(), 0) };
                return Err(platform::linux_error(io::Error::last_os_error()));
            }

            let xattr_result = stat_override::set_override(fd, ctx.uid, ctx.gid, mode, 0);
            unsafe { libc::close(fd) };

            if let Err(err) = xattr_result {
                unsafe { libc::unlinkat(parent_fd.raw(), name.as_ptr(), 0) };
                return Err(err);
            }
        }
    }

    inode::do_lookup(fs, parent, name)
}

/// Create a hard link.
///
/// On Linux, uses `/proc/self/fd/N` with `AT_SYMLINK_FOLLOW` to link by fd reference.
/// On macOS, uses `/.vol/dev/ino` to reference the source inode by identity when
/// volfs is available; in anchor mode the source is resolved to a (dirfd, name)
/// pair by anchor walk.
pub(crate) fn do_link(
    fs: &PassthroughFs,
    _ctx: Context,
    inode: u64,
    newparent: u64,
    newname: &CStr,
) -> io::Result<Entry> {
    name_validation::validate_name(newname)?;
    if fs.cfg.readonly() {
        return Err(platform::erofs());
    }

    if fs.is_reserved_init_name(newparent, newname.to_bytes()) {
        return Err(platform::eacces());
    }

    if fs.is_virtual_init_inode(inode) {
        return Err(platform::eacces());
    }

    #[cfg(target_os = "linux")]
    {
        let inode_fd = inode::get_inode_fd(fs, inode)?;
        let newparent_fd = inode::get_inode_fd(fs, newparent)?;

        let path = format!("/proc/self/fd/{}\0", inode_fd.raw());
        let ret = unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                path.as_ptr() as *const libc::c_char,
                newparent_fd.raw(),
                newname.as_ptr(),
                libc::AT_SYMLINK_FOLLOW,
            )
        };
        if ret < 0 {
            return Err(platform::linux_error(io::Error::last_os_error()));
        }
    }

    #[cfg(target_os = "macos")]
    {
        // Both `get_inode_fd` and `anchor_parent_and_name_macos` may take the
        // inode-table write lock (the latter via `repair_anchor`), so neither
        // may run while a read guard on `fs.inodes` is held.
        let newparent_fd = inode::get_inode_fd(fs, newparent)?;
        if fs.anchor_mode() {
            let expected = {
                let inodes = fs.inodes.read().unwrap();
                let data = inodes.get(&inode).ok_or_else(platform::ebadf)?;
                (data.dev, data.host_ino())
            };
            let (src_dir, src_name) = inode::anchor_parent_and_name_macos(fs, inode)?;

            #[cfg(test)]
            fs.run_name_bound_hook();

            let ret = unsafe {
                libc::linkat(
                    src_dir.raw(),
                    src_name.as_ptr(),
                    newparent_fd.raw(),
                    newname.as_ptr(),
                    0,
                )
            };
            if ret < 0 {
                // Capture errno before `src_dir` drops: its Drop closes the
                // fd, and close(2) can clobber errno.
                let err = io::Error::last_os_error();
                return Err(platform::linux_error(err));
            }

            // macOS has no fd-relative `linkat` — linking `/dev/fd/N` answers
            // EPERM — so the source name is resolved twice: once by the anchor
            // verification, once by the syscall. Checking what the new entry
            // actually holds detects a source swapped between the two, and the
            // guest gets ENOENT instead of an entry for the replacement.
            //
            // The link `linkat` created is deliberately left in place. It is
            // the same on-disk outcome an unchecked `linkat` would have
            // produced, and removing it by name would be a second name-based
            // race that could delete an entry another writer had put there in
            // the meantime. Permissions therefore behave exactly as a plain
            // `linkat`: nothing here needs rights the caller did not already
            // have.
            let st = platform::fstatat_nofollow(newparent_fd.raw(), newname)?;
            if platform::stat_ino(&st) != expected.1 || platform::stat_dev(&st) != expected.0 {
                return Err(platform::enoent());
            }
        } else {
            let inodes = fs.inodes.read().unwrap();
            let data = inodes.get(&inode).ok_or_else(platform::ebadf)?;
            let src_path = format!("/.vol/{}/{}\0", data.dev, data.host_ino());
            let ret = unsafe {
                libc::linkat(
                    libc::AT_FDCWD,
                    src_path.as_ptr() as *const libc::c_char,
                    newparent_fd.raw(),
                    newname.as_ptr(),
                    0,
                )
            };
            if ret < 0 {
                return Err(platform::linux_error(io::Error::last_os_error()));
            }
        }
    }

    inode::do_lookup(fs, newparent, newname)
}

/// Read the target of a symbolic link.
///
/// On Linux, first checks if the inode is a real host symlink (rare — only if symlinks
/// preexist in the exported directory). For file-backed symlinks, verifies the override
/// xattr has S_IFLNK before reading file content. This type guard prevents a guest from
/// reading arbitrary file content via readlink on a regular file.
///
/// On macOS, verifies the inode is actually a symlink via `stat_inode` (which applies
/// xattr patching) before calling readlinkat. A share without volfs opens the link
/// with `O_SYMLINK`, checks the descriptor's identity, and reads the target from
/// that descriptor.
pub(crate) fn do_readlink(fs: &PassthroughFs, _ctx: Context, ino: u64) -> io::Result<Vec<u8>> {
    if fs.is_virtual_init_inode(ino) {
        return Err(platform::einval());
    }

    #[cfg(target_os = "linux")]
    {
        let inode_fd = inode::get_inode_fd(fs, ino)?;
        let st = platform::fstat(inode_fd.raw())?;

        // Real symlink on host — use readlinkat.
        if st.st_mode & libc::S_IFMT == libc::S_IFLNK {
            return platform::readlink_fd(inode_fd.raw());
        }

        // Verify override xattr says S_IFLNK before reading file content.
        // Without this check, a guest could read any regular file's content via readlink.
        match stat_override::get_override(
            inode_fd.raw(),
            fs.cfg.xattr_enabled(),
            fs.cfg.strict_enabled(),
        )? {
            Some(ovr) if ovr.mode & platform::MODE_TYPE_MASK == platform::MODE_LNK => {}
            _ => return Err(platform::einval()),
        }

        // File-backed symlink — read the file content.
        let fd = inode::open_inode_fd(fs, ino, libc::O_RDONLY)?;
        let mut buf = vec![0u8; libc::PATH_MAX as usize];
        let ret = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        let read_err = (ret < 0).then(io::Error::last_os_error);
        unsafe { libc::close(fd) };
        if ret < 0 {
            return Err(platform::linux_error(
                read_err.unwrap_or_else(io::Error::last_os_error),
            ));
        }
        buf.truncate(ret as usize);
        Ok(buf)
    }

    #[cfg(target_os = "macos")]
    {
        if fs.anchor_mode() {
            // The stat that verified the anchored name also says what the
            // entry is. Anything but a symlink is refused here, before any
            // open: `readlinkat` answered EINVAL for those, and opening a
            // FIFO to find that out would be a rendezvous with its writer.
            let (dir, name, st) = inode::anchor_parent_name_stat_macos(fs, ino)?;
            if st.st_mode & libc::S_IFMT != libc::S_IFLNK {
                return Err(platform::einval());
            }

            // Open the link itself and read the target from that descriptor.
            // The open names the entry again, so the descriptor's identity is
            // checked against the stat above; from there on nothing is
            // resolved by name, and a host that swaps the entry afterwards
            // cannot change what is read.
            let expected = InodeAltKey::new(platform::stat_ino(&st), platform::stat_dev(&st));
            let fd = metadata::open_verified_symlink_fd(dir.raw(), &name, expected)?;
            // SAFETY: the helper returns a newly owned descriptor.
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };

            #[cfg(test)]
            fs.run_name_bound_hook();

            return platform::readlink_fd(fd.as_raw_fd());
        }

        // On macOS we create real symlinks, so verify it's actually a symlink first.
        let st = inode::stat_inode(fs, ino)?;
        if platform::mode_file_type(st.st_mode) != platform::MODE_LNK {
            return Err(platform::einval());
        }

        let inodes = fs.inodes.read().unwrap();
        let data = inodes.get(&ino).ok_or_else(platform::ebadf)?;
        let path = format!("/.vol/{}/{}\0", data.dev, data.host_ino());

        let mut buf = vec![0u8; libc::PATH_MAX as usize];
        let ret = unsafe {
            libc::readlinkat(
                libc::AT_FDCWD,
                path.as_ptr() as *const libc::c_char,
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
            )
        };
        if ret < 0 {
            return Err(platform::linux_error(io::Error::last_os_error()));
        }
        buf.truncate(ret as usize);
        Ok(buf)
    }
}
