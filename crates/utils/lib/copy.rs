//! Sparse-aware fast copy with reflink fallback.
//!
//! Two-tier strategy that preserves sparseness on every supported
//! platform:
//!
//! 1. **Reflink** (zero-copy COW). Tries `clonefile(2)` on macOS and
//!    `ioctl(FICLONE)` on Linux via `reflink-copy`. Succeeds instantly
//!    on APFS, btrfs, XFS (with `reflink=1`), and bcachefs. Returns
//!    `EOPNOTSUPP` (or similar) on ext4 and other non-COW filesystems.
//!
//! 2. **Sparse-aware copy**. Walks the source's allocation map with
//!    POSIX `SEEK_DATA` / `SEEK_HOLE` or Windows
//!    `FSCTL_QUERY_ALLOCATED_RANGES`, then copies only allocated
//!    extents. The destination is extended to the source size up
//!    front so unallocated regions stay holes.
//!
//! Never falls back to a naive byte-for-byte copy — that would
//! densify a 4 GiB sparse file with a few MB of data into 4 GiB on
//! disk, which is the exact failure mode this module exists to
//! prevent.
//!
//! See `planning/microsandbox/implementation/snapshots.md` for the
//! full design and tradeoffs.

use std::fs::{File, OpenOptions};
use std::io;
#[cfg(windows)]
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, RawFd};
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
use std::path::Path;
#[cfg(windows)]
use std::ptr;

#[cfg(windows)]
use crate::extent::{mark_sparse, visit_allocated_ranges};
#[cfg(windows)]
use windows_sys::Win32::Foundation::HANDLE;
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationByHandleW;
#[cfg(windows)]
use windows_sys::Win32::System::IO::DeviceIoControl;
#[cfg(windows)]
use windows_sys::Win32::System::Ioctl::{
    DUPLICATE_EXTENTS_DATA, FSCTL_DUPLICATE_EXTENTS_TO_FILE, FSCTL_GET_INTEGRITY_INFORMATION,
    FSCTL_GET_INTEGRITY_INFORMATION_BUFFER, FSCTL_SET_INTEGRITY_INFORMATION,
    FSCTL_SET_INTEGRITY_INFORMATION_BUFFER,
};
#[cfg(windows)]
use windows_sys::Win32::System::SystemServices::FILE_SUPPORTS_BLOCK_REFCOUNTING;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// ReFS supports 4 KiB and 64 KiB clusters. Aligning to the larger unit is valid on both.
#[cfg(windows)]
const WINDOWS_CLONE_ALIGNMENT: u64 = 64 * 1024;

/// Windows requires each duplicate-extents request to be strictly smaller than 4 GiB.
#[cfg(windows)]
const WINDOWS_MAX_CLONE_CHUNK: u64 =
    (u32::MAX as u64 / WINDOWS_CLONE_ALIGNMENT) * WINDOWS_CLONE_ALIGNMENT;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Strategy that successfully created a destination in [`fast_copy_with_strategy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastCopyStrategy {
    /// The destination shares source extents through filesystem copy-on-write.
    Reflink,
    /// The destination is an independent sparse-aware copy.
    SparseCopy,
}

/// Windows strategy used to materialize the sparse destination's data.
#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WindowsSparseCopyStrategy {
    /// Copy the filesystem-allocated ranges reported by `FSCTL_QUERY_ALLOCATED_RANGES`.
    AllocatedRanges,
    /// Preserve holes by finding non-zero byte runs when allocation metadata is unavailable.
    NonzeroRuns,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Copy `src` to `dst`, preserving sparseness. Returns the apparent
/// size of the destination in bytes.
///
/// Tries reflink first (zero-copy COW); on filesystems without reflink
/// support, walks the source's allocation map and copies only its
/// data extents into a `ftruncate`-established sparse destination.
///
/// **Blocking.** Callers in async contexts should wrap in
/// `tokio::task::spawn_blocking`.
pub fn fast_copy(src: &Path, dst: &Path) -> io::Result<u64> {
    fast_copy_with_strategy(src, dst).map(|(len, _)| len)
}

/// Copy using the fastest safe strategy and report which strategy resolved.
pub fn fast_copy_with_strategy(src: &Path, dst: &Path) -> io::Result<(u64, FastCopyStrategy)> {
    fast_copy_impl(src, dst, true)
}

/// Copy an ephemeral backing without flushing the destination to stable storage.
///
/// Completed writes are visible to other processes, but are not crash-durable. Use only
/// for reconstructible/local handoffs whose contract does not require persistence across
/// host failure. This retains sparse-copy and reflink behavior and independent contents.
/// Existing snapshot callers must continue using [`fast_copy_with_strategy`].
pub fn fast_copy_without_sync(src: &Path, dst: &Path) -> io::Result<(u64, FastCopyStrategy)> {
    fast_copy_impl(src, dst, false)
}

fn fast_copy_impl(
    src: &Path,
    dst: &Path,
    sync_destination: bool,
) -> io::Result<(u64, FastCopyStrategy)> {
    // Stat the source up front. This makes the missing-source error
    // kind platform-consistent (`NotFound` everywhere); without it,
    // reflink-copy on Linux surfaces `InvalidInput` with no errno
    // for a non-existent path, which our `is_reflink_unsupported`
    // check can't recognize as a fall-through.
    let src_len = std::fs::metadata(src)?.len();

    // Tier 1: reflink. Errors on unsupported FSes; we fall through to
    // Tier 2. We do NOT use `reflink_or_copy`, which densifies on
    // fallback via `std::fs::copy`.
    match reflink_impl(src, dst) {
        Ok(()) => return Ok((src_len, FastCopyStrategy::Reflink)),
        Err(e) if is_reflink_unsupported(&e) => {
            // fall through to sparse copy
        }
        Err(e) => return Err(e),
    }

    sparse_copy_impl(src, dst, sync_destination).map(|len| (len, FastCopyStrategy::SparseCopy))
}

/// Require a filesystem copy-on-write clone with no fallback.
pub fn reflink(src: &Path, dst: &Path) -> io::Result<u64> {
    let src_len = std::fs::metadata(src)?.len();
    reflink_impl(src, dst)?;
    Ok(src_len)
}

/// Sparse-aware copy via platform allocation metadata and per-extent copy.
///
/// Public for callers that want to skip the reflink attempt — e.g.
/// when they already know the destination filesystem doesn't support
/// reflinks, or for tests that want to exercise the fallback path.
pub fn sparse_copy(src: &Path, dst: &Path) -> io::Result<u64> {
    sparse_copy_impl(src, dst, true)
}

#[cfg(unix)]
fn sparse_copy_impl(src: &Path, dst: &Path, sync_destination: bool) -> io::Result<u64> {
    let src_file = File::open(src)?;

    let dst_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(dst)?;
    sparse_copy_files(&src_file, &dst_file, sync_destination)
}

/// Copy between already acquired distinct regular files without reopening either pathname.
///
/// The caller owns an empty private destination and excludes source writers. The destination is
/// flushed before success. Linux and Windows try handle-based CoW cloning first; other Unix
/// systems use allocated-extent copying (callers may perform a handle-based clone beforehand).
pub fn copy_file_handles(src: &File, dst: &File) -> io::Result<(u64, FastCopyStrategy)> {
    copy_file_handles_impl(src, dst, true)
}

/// Copy an ephemeral Linux backing through its pinned handles, without a durability flush.
///
/// Retains the reflink-first, sparse-copy fallback of [`copy_file_handles`]. Use only for local
/// reconstructible generations, never durable snapshot publication. No procfs or source-path
/// reopening is involved, so an unlinked or renamed source remains the exact admitted object.
#[cfg(target_os = "linux")]
pub fn copy_file_handles_without_sync(
    src: &File,
    dst: &File,
) -> io::Result<(u64, FastCopyStrategy)> {
    copy_file_handles_impl(src, dst, false)
}

/// Copy only the already-admitted prefix through retained handles into a fresh inode.
///
/// Unlike whole-file reflinks, `FICLONERANGE` cannot include bytes appended by an untrusted
/// producer after admission. Unsupported range clones fall back to bounded sparse I/O.
/// The caller owns metadata/integrity validation and publication durability.
#[cfg(target_os = "linux")]
pub fn copy_exact_file_extent(src: &File, dst: &File, length: u64) -> io::Result<FastCopyStrategy> {
    use std::os::unix::fs::{FileExt, MetadataExt};

    let source = src.metadata()?;
    let target = dst.metadata()?;
    if !source.is_file()
        || !target.is_file()
        || target.len() != 0
        || source.len() < length
        || length > i64::MAX as u64
        || (source.dev(), source.ino()) == (target.dev(), target.ino())
    {
        return Err(io::Error::other("invalid bounded independent copy"));
    }
    #[repr(C)]
    struct CloneRange {
        source_fd: i64,
        source_offset: u64,
        length: u64,
        destination_offset: u64,
    }
    let range = CloneRange {
        source_fd: i64::from(src.as_raw_fd()),
        source_offset: 0,
        length,
        destination_offset: 0,
    };
    // A zero range means "through EOF" to FICLONERANGE, not an empty admitted extent.
    if length > 0 {
        if unsafe { libc::ioctl(dst.as_raw_fd(), 0x4020_940d_u64 as libc::c_ulong, &range) } == 0 {
            if dst.metadata()?.len() != length {
                return Err(io::Error::other(
                    "cloned extent differs from admitted length",
                ));
            }
            return Ok(FastCopyStrategy::Reflink);
        }
        let error = io::Error::last_os_error();
        if !matches!(
            error.raw_os_error(),
            Some(libc::EOPNOTSUPP | libc::EXDEV | libc::EINVAL | libc::ENOSYS | libc::ENOTTY)
        ) {
            return Err(error);
        }
    }
    dst.set_len(length)?;
    let mut buffer = vec![0; 128 * 1024];
    let mut offset = 0;
    while offset < length {
        let data = unsafe { libc::lseek(src.as_raw_fd(), offset as i64, libc::SEEK_DATA) };
        if data < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ENXIO) {
            break;
        }
        let start = if data < 0 {
            offset
        } else {
            (data as u64).min(length)
        };
        if start == length {
            break;
        }
        let hole = unsafe { libc::lseek(src.as_raw_fd(), start as i64, libc::SEEK_HOLE) };
        let end = if hole < 0 {
            length
        } else {
            (hole as u64).min(length)
        };
        if end <= start {
            return Err(io::Error::other("invalid sparse source extent"));
        }
        offset = start;
        while offset < end {
            let count = (end - offset).min(buffer.len() as u64) as usize;
            src.read_exact_at(&mut buffer[..count], offset)?;
            if buffer[..count].iter().any(|byte| *byte != 0) {
                dst.write_all_at(&buffer[..count], offset)?;
            }
            offset += count as u64;
        }
    }
    Ok(FastCopyStrategy::SparseCopy)
}

fn copy_file_handles_impl(
    src: &File,
    dst: &File,
    sync_destination: bool,
) -> io::Result<(u64, FastCopyStrategy)> {
    let source = src.metadata()?;
    let target = dst.metadata()?;
    if !source.is_file() || !target.is_file() || target.len() != 0 {
        return Err(io::Error::other(
            "capture requires regular source and empty private destination",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if source.dev() == target.dev() && source.ino() == target.ino() {
            return Err(io::Error::other(
                "capture source and destination are the same file",
            ));
        }
    }
    #[cfg(target_os = "linux")]
    {
        // FICLONE preserves independent inode identity and never consults a source pathname.
        if unsafe {
            libc::ioctl(
                dst.as_raw_fd(),
                0x4004_9409_u64 as libc::c_ulong,
                src.as_raw_fd(),
            )
        } == 0
        {
            if sync_destination {
                dst.sync_all()?;
            }
            return Ok((source.len(), FastCopyStrategy::Reflink));
        }
        let error = io::Error::last_os_error();
        if !is_reflink_unsupported(&error) {
            return Err(error);
        }
        dst.set_len(0)?;
    }
    #[cfg(windows)]
    {
        let mut source_file = src.try_clone()?;
        let mut target_file = dst.try_clone()?;
        match reflink_windows_files(&mut source_file, &mut target_file) {
            Ok(()) => {
                if sync_destination {
                    dst.sync_all()?;
                }
                return Ok((source.len(), FastCopyStrategy::Reflink));
            }
            Err(error) if is_reflink_unsupported(&error) => {}
            Err(error) => return Err(error),
        }
        dst.set_len(0)?;
        dst.set_len(source.len())?;
        mark_sparse(dst)?;
        source_file.seek(SeekFrom::Start(0))?;
        copy_windows_sparse_data(&mut source_file, &mut target_file, 1024 * 1024)?;
        if sync_destination {
            dst.sync_all()?;
        }
        Ok((source.len(), FastCopyStrategy::SparseCopy))
    }
    #[cfg(unix)]
    {
        sparse_copy_files(src, dst, sync_destination)
            .map(|bytes| (bytes, FastCopyStrategy::SparseCopy))
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "handle-based sparse capture is unavailable",
        ))
    }
}

/// Copy an ephemeral Linux memory generation between already-owned files, preserving holes.
/// The destination must be a distinct writable object. No durability flush is performed.
#[cfg(target_os = "linux")]
pub fn sparse_copy_file_without_sync(src: &File, dst: &File) -> io::Result<u64> {
    use std::os::unix::fs::MetadataExt;
    let source = src.metadata()?;
    let target = dst.metadata()?;
    if source.dev() == target.dev() && source.ino() == target.ino() {
        return Err(io::Error::other("cannot copy memory backing onto itself"));
    }
    dst.set_len(0)?;
    sparse_copy_files(src, dst, false)
}

#[cfg(unix)]
fn sparse_copy_files(src_file: &File, dst_file: &File, sync_destination: bool) -> io::Result<u64> {
    let len = src_file.metadata()?.len();
    // Establish destination as a fully-sparse hole of `len` bytes;
    // only data extents will materialize into allocated blocks below.
    dst_file.set_len(len)?;

    let src_fd = src_file.as_raw_fd();
    let dst_fd = dst_file.as_raw_fd();

    let mut off: i64 = 0;
    while (off as u64) < len {
        // Find next data extent.
        let data_start = unsafe { libc::lseek(src_fd, off, libc::SEEK_DATA) };
        if data_start < 0 {
            let err = io::Error::last_os_error();
            // ENXIO: no more data past this offset → done.
            if err.raw_os_error() == Some(libc::ENXIO) {
                break;
            }
            return Err(err);
        }
        // Find the end of that extent (start of next hole, or EOF).
        let data_end = unsafe { libc::lseek(src_fd, data_start, libc::SEEK_HOLE) };
        if data_end < 0 {
            return Err(io::Error::last_os_error());
        }
        let data_end = (data_end as u64).min(len);
        let data_start = data_start as u64;
        if data_end <= data_start {
            break;
        }

        #[cfg(target_os = "linux")]
        if !sync_destination {
            // Local handoffs require independent contents, not physically independent blocks.
            // Keep the explicit/durable copy backend unchanged, but avoid a userspace bounce
            // buffer when the kernel can transfer an ephemeral generation directly.
            copy_local_extent(src_fd, dst_fd, data_start, data_end - data_start)?;
        } else {
            copy_extent(src_fd, dst_fd, data_start, data_end - data_start)?;
        }
        #[cfg(not(target_os = "linux"))]
        copy_extent(src_fd, dst_fd, data_start, data_end - data_start)?;
        off = data_end as i64;
    }

    if sync_destination {
        dst_file.sync_all()?;
    }
    Ok(len)
}

/// Use the platform's native copy-on-write file-clone primitive.
#[cfg(unix)]
fn reflink_impl(src: &Path, dst: &Path) -> io::Result<()> {
    reflink_copy::reflink(src, dst)
}

/// Clone a file on a Windows volume that explicitly supports block refcounting.
#[cfg(windows)]
fn reflink_impl(src: &Path, dst: &Path) -> io::Result<()> {
    let mut src_file = File::open(src)?;
    let mut dst_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(dst)?;

    let result = reflink_windows_files(&mut src_file, &mut dst_file);
    drop(dst_file);
    drop(src_file);
    if result.is_err() {
        let _ = std::fs::remove_file(dst);
    }
    result
}

#[cfg(not(any(unix, windows)))]
fn reflink_impl(_src: &Path, _dst: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "filesystem reflinks are unsupported on this platform",
    ))
}

#[cfg(windows)]
fn sparse_copy_impl(src: &Path, dst: &Path, sync_destination: bool) -> io::Result<u64> {
    const BUF_SIZE: usize = 1024 * 1024;

    let mut src_file = File::open(src)?;
    let len = src_file.metadata()?.len();

    let mut dst_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(dst)?;
    dst_file.set_len(len)?;
    mark_sparse(&dst_file)?;

    copy_windows_sparse_data(&mut src_file, &mut dst_file, BUF_SIZE)?;

    if sync_destination {
        dst_file.sync_all()?;
    }
    Ok(len)
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

#[cfg(windows)]
fn reflink_windows_files(src: &mut File, dst: &mut File) -> io::Result<()> {
    let src_volume = windows_volume_identity(src)?;
    let dst_volume = windows_volume_identity(dst)?;
    if src_volume.0 != dst_volume.0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows block cloning requires source and destination on the same volume",
        ));
    }
    if src_volume.1 & FILE_SUPPORTS_BLOCK_REFCOUNTING == 0
        || dst_volume.1 & FILE_SUPPORTS_BLOCK_REFCOUNTING == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "destination volume does not advertise block-refcounting support",
        ));
    }

    mark_sparse(dst)?;
    match_windows_integrity(src, dst)?;

    let len = src.metadata()?.len();
    dst.set_len(len)?;
    let clone_len = len / WINDOWS_CLONE_ALIGNMENT * WINDOWS_CLONE_ALIGNMENT;
    let mut offset = 0u64;
    while offset < clone_len {
        let chunk = (clone_len - offset).min(WINDOWS_MAX_CLONE_CHUNK);
        duplicate_windows_extents(src, dst, offset, chunk)?;
        offset += chunk;
    }
    if clone_len < len {
        copy_windows_tail(src, dst, clone_len, len - clone_len)?;
    }
    Ok(())
}

#[cfg(windows)]
fn windows_volume_identity(file: &File) -> io::Result<(u32, u32)> {
    let mut serial = 0u32;
    let mut flags = 0u32;
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle() as HANDLE,
            ptr::null_mut(),
            0,
            &mut serial,
            ptr::null_mut(),
            &mut flags,
            ptr::null_mut(),
            0,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((serial, flags))
}

#[cfg(windows)]
fn match_windows_integrity(src: &File, dst: &File) -> io::Result<()> {
    let Some(src_info) = get_windows_integrity(src)? else {
        return Ok(());
    };
    let Some(dst_info) = get_windows_integrity(dst)? else {
        return Ok(());
    };
    if src_info.ChecksumAlgorithm == dst_info.ChecksumAlgorithm && src_info.Flags == dst_info.Flags
    {
        return Ok(());
    }

    let info = FSCTL_SET_INTEGRITY_INFORMATION_BUFFER {
        ChecksumAlgorithm: src_info.ChecksumAlgorithm,
        Reserved: 0,
        Flags: src_info.Flags,
    };
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            dst.as_raw_handle() as HANDLE,
            FSCTL_SET_INTEGRITY_INFORMATION,
            &info as *const _ as *const _,
            size_of::<FSCTL_SET_INTEGRITY_INFORMATION_BUFFER>() as u32,
            ptr::null_mut(),
            0,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn get_windows_integrity(
    file: &File,
) -> io::Result<Option<FSCTL_GET_INTEGRITY_INFORMATION_BUFFER>> {
    let mut info = FSCTL_GET_INTEGRITY_INFORMATION_BUFFER::default();
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle() as HANDLE,
            FSCTL_GET_INTEGRITY_INFORMATION,
            ptr::null(),
            0,
            &mut info as *mut _ as *mut _,
            size_of::<FSCTL_GET_INTEGRITY_INFORMATION_BUFFER>() as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok != 0 {
        return Ok(Some(info));
    }
    let error = io::Error::last_os_error();
    if is_reflink_unsupported(&error) {
        Ok(None)
    } else {
        Err(error)
    }
}

#[cfg(windows)]
fn duplicate_windows_extents(src: &File, dst: &File, offset: u64, len: u64) -> io::Result<()> {
    let request = DUPLICATE_EXTENTS_DATA {
        FileHandle: src.as_raw_handle() as HANDLE,
        SourceFileOffset: offset as i64,
        TargetFileOffset: offset as i64,
        ByteCount: len as i64,
    };
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            dst.as_raw_handle() as HANDLE,
            FSCTL_DUPLICATE_EXTENTS_TO_FILE,
            &request as *const _ as *const _,
            size_of::<DUPLICATE_EXTENTS_DATA>() as u32,
            ptr::null_mut(),
            0,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn copy_windows_tail(src: &mut File, dst: &mut File, offset: u64, len: u64) -> io::Result<()> {
    src.seek(SeekFrom::Start(offset))?;
    dst.seek(SeekFrom::Start(offset))?;
    let copied = io::copy(&mut src.take(len), dst)?;
    if copied != len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("Windows reflink tail copied {copied} of {len} bytes"),
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn copy_windows_range(
    src: &mut File,
    dst: &mut File,
    offset: u64,
    len: u64,
    buf: &mut [u8],
) -> io::Result<()> {
    src.seek(SeekFrom::Start(offset))?;
    dst.seek(SeekFrom::Start(offset))?;

    let mut remaining = len;
    while remaining != 0 {
        let chunk_len = remaining.min(buf.len() as u64) as usize;
        src.read_exact(&mut buf[..chunk_len])?;
        dst.write_all(&buf[..chunk_len])?;
        remaining -= chunk_len as u64;
    }
    Ok(())
}

#[cfg(windows)]
fn copy_windows_sparse_data(
    src: &mut File,
    dst: &mut File,
    buf_size: usize,
) -> io::Result<WindowsSparseCopyStrategy> {
    let source = src.try_clone()?;
    let mut buf = vec![0u8; buf_size];
    if visit_allocated_ranges(&source, |offset, length| {
        copy_windows_range(src, dst, offset, length, &mut buf)
    })? {
        // NTFS can enumerate the ranges that actually occupy filesystem blocks. Copy those ranges
        // wholesale: inspecting zero/non-zero byte runs inside an allocated extent turns raw disk
        // images into millions of tiny seeks and writes.
        Ok(WindowsSparseCopyStrategy::AllocatedRanges)
    } else {
        // Filesystems without FSCTL_QUERY_ALLOCATED_RANGES cannot expose their allocation map.
        // Preserve sparseness there with the slower byte-run fallback instead of densifying the
        // destination with a naive full-file copy.
        copy_windows_nonzero_runs(src, dst, buf_size)?;
        Ok(WindowsSparseCopyStrategy::NonzeroRuns)
    }
}

#[cfg(windows)]
fn copy_windows_nonzero_runs(src: &mut File, dst: &mut File, buf_size: usize) -> io::Result<()> {
    src.seek(SeekFrom::Start(0))?;
    let mut offset = 0u64;
    let mut buf = vec![0u8; buf_size];
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }

        write_nonzero_runs(dst, offset, &buf[..n])?;
        offset += n as u64;
    }
    Ok(())
}

/// Reflink can fail with several different errnos depending on the
/// filesystem and platform. Treat them all as "fall through to Tier 2"
/// rather than propagating to the caller.
///
/// On Linux `ENOTSUP == EOPNOTSUPP`, so a single arm covers both;
/// macOS / BSDs assign them distinct values and need both arms.
fn is_reflink_unsupported(e: &io::Error) -> bool {
    if matches!(e.kind(), io::ErrorKind::Unsupported) {
        return true;
    }

    let Some(code) = e.raw_os_error() else {
        return false;
    };

    #[cfg(target_os = "linux")]
    let aliases: &[i32] = &[libc::ENOTSUP, libc::EXDEV, libc::EINVAL];
    #[cfg(all(unix, not(target_os = "linux")))]
    let aliases: &[i32] = &[libc::ENOTSUP, libc::EOPNOTSUPP, libc::EXDEV, libc::EINVAL];
    #[cfg(windows)]
    let aliases: &[i32] = &[
        1,   // ERROR_INVALID_FUNCTION
        17,  // ERROR_NOT_SAME_DEVICE
        50,  // ERROR_NOT_SUPPORTED
        87,  // ERROR_INVALID_PARAMETER
        124, // ERROR_INVALID_LEVEL
        775, // ERROR_NOT_CAPABLE
    ];

    #[cfg(windows)]
    {
        let win32_code = (code as u32 & 0xffff) as i32;
        aliases.contains(&code) || aliases.contains(&win32_code)
    }

    #[cfg(unix)]
    aliases.contains(&code)
}

#[cfg(unix)]
fn copy_extent(src_fd: RawFd, dst_fd: RawFd, off: u64, len: u64) -> io::Result<()> {
    // Explicit copy must never ask the filesystem to satisfy the transfer with shared COW extents.
    read_write_extent(src_fd, dst_fd, off, len)
}

/// Preserve holes by transferring only the caller's allocated extent. A kernel copy may
/// internally clone blocks; that is safe for immutable local generations and private children.
#[cfg(target_os = "linux")]
fn copy_local_extent(src_fd: RawFd, dst_fd: RawFd, off: u64, len: u64) -> io::Result<()> {
    let mut copied = 0u64;
    while copied < len {
        let mut source_offset = (off + copied) as libc::loff_t;
        let mut destination_offset = source_offset;
        let count = (len - copied).min(32 * 1024 * 1024) as usize;
        let result = unsafe {
            libc::copy_file_range(
                src_fd,
                &mut source_offset,
                dst_fd,
                &mut destination_offset,
                count,
                0,
            )
        };
        if result > 0 {
            copied += result as u64;
            continue;
        }
        if result == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "kernel copy reached EOF mid-extent",
            ));
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if matches!(
            error.raw_os_error(),
            Some(libc::EXDEV | libc::ENOSYS | libc::EOPNOTSUPP | libc::EINVAL)
        ) {
            // A transfer can succeed partially before discovering an unsupported extent.
            // Continue at the exact next byte, never restart or densify the whole file.
            return read_write_extent(src_fd, dst_fd, off + copied, len - copied);
        }
        return Err(error);
    }
    Ok(())
}

/// Copy `len` bytes from `src_fd` at `off` to `dst_fd` at `off` with
/// `pread`/`pwrite`.
///
/// This is the explicit-copy backend for `copy_extent`; avoiding clone and
/// `copy_file_range` operations prevents the destination from sharing COW
/// extents with the source.
#[cfg(unix)]
fn read_write_extent(src_fd: RawFd, dst_fd: RawFd, off: u64, len: u64) -> io::Result<()> {
    const BUF_SIZE: usize = 1024 * 1024;
    let mut buf = vec![0u8; BUF_SIZE];
    let mut copied: u64 = 0;

    while copied < len {
        let to_read = (len - copied).min(BUF_SIZE as u64) as usize;
        let read_off = (off + copied) as i64;
        let n = unsafe {
            libc::pread(
                src_fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                to_read,
                read_off,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF mid-extent",
            ));
        }
        let n = n as usize;

        let mut written: usize = 0;
        while written < n {
            let w_off = (off + copied + written as u64) as i64;
            let w = unsafe {
                libc::pwrite(
                    dst_fd,
                    buf[written..n].as_ptr() as *const libc::c_void,
                    n - written,
                    w_off,
                )
            };
            if w < 0 {
                return Err(io::Error::last_os_error());
            }
            if w == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "pwrite returned 0",
                ));
            }
            written += w as usize;
        }
        copied += n as u64;
    }
    Ok(())
}

#[cfg(windows)]
fn write_nonzero_runs(dst: &mut File, base_offset: u64, bytes: &[u8]) -> io::Result<()> {
    let mut cursor = 0;
    while cursor < bytes.len() {
        while cursor < bytes.len() && bytes[cursor] == 0 {
            cursor += 1;
        }
        if cursor == bytes.len() {
            break;
        }

        let start = cursor;
        while cursor < bytes.len() && bytes[cursor] != 0 {
            cursor += 1;
        }

        dst.seek(SeekFrom::Start(base_offset + start as u64))?;
        dst.write_all(&bytes[start..cursor])?;
    }

    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom, Write};
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;

    /// Build a sparse source file: total apparent size `len`, with
    /// 64 KiB of data written at each of the given offsets.
    fn make_sparse(path: &Path, len: u64, data_offsets: &[u64]) -> io::Result<()> {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        #[cfg(windows)]
        mark_sparse(&f)?;
        f.set_len(len)?;
        for &off in data_offsets {
            let buf = vec![0xAB_u8; 64 * 1024];
            f.seek(SeekFrom::Start(off))?;
            f.write_all(&buf)?;
        }
        f.sync_all()?;
        Ok(())
    }

    #[test]
    fn round_trip_small() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.bin");
        let dst = dir.path().join("dst.bin");

        std::fs::write(&src, b"hello world").unwrap();
        let n = fast_copy(&src, &dst).unwrap();
        assert_eq!(n, 11);
        assert_eq!(std::fs::read(&dst).unwrap(), b"hello world");
    }

    #[test]
    fn sparse_copy_preserves_holes_and_data() {
        // 16 MiB sparse file with 4 data extents at known offsets.
        // Use sparse_copy directly to exercise Tier 2 regardless of
        // the test-host filesystem.
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.bin");
        let dst = dir.path().join("dst.bin");

        let len: u64 = 16 * 1024 * 1024;
        let offsets = [0u64, 4 * 1024 * 1024, 8 * 1024 * 1024, 12 * 1024 * 1024];
        make_sparse(&src, len, &offsets).unwrap();

        let n = sparse_copy(&src, &dst).unwrap();
        assert_eq!(n, len);

        // Apparent size matches.
        let dst_meta = std::fs::metadata(&dst).unwrap();
        assert_eq!(dst_meta.len(), len);

        // Each data extent's bytes round-trip.
        let mut buf = [0u8; 64 * 1024];
        let mut dst_file = File::open(&dst).unwrap();
        for &off in &offsets {
            dst_file.seek(SeekFrom::Start(off)).unwrap();
            dst_file.read_exact(&mut buf).unwrap();
            assert!(buf.iter().all(|&b| b == 0xAB));
        }

        // Sparseness preservation: only meaningful if the source
        // itself is sparse on this filesystem. Some test hosts (FAT,
        // certain APFS configurations under tempfile mounts) don't
        // produce a sparse source from `ftruncate + pwrite` — in that
        // case sparseness is unachievable and we just confirm the
        // destination didn't blow up beyond the source's footprint.
        #[cfg(unix)]
        {
            let src_bytes_on_disk = std::fs::metadata(&src).unwrap().blocks() * 512;
            let dst_bytes_on_disk = dst_meta.blocks() * 512;
            if src_bytes_on_disk < len / 2 {
                // Source IS sparse. Destination must also be sparse —
                // this is the load-bearing regression test for the whole
                // module.
                assert!(
                    dst_bytes_on_disk < len / 2,
                    "source is sparse ({src_bytes_on_disk} bytes on disk) but destination densified to {dst_bytes_on_disk} bytes for an apparent size of {len}",
                );
                assert!(
                    dst_bytes_on_disk <= src_bytes_on_disk * 4 + 1024 * 1024,
                    "destination allocated significantly more than source: src={src_bytes_on_disk} dst={dst_bytes_on_disk}",
                );
            } else {
                eprintln!(
                    "filesystem did not sparsify the source (src_bytes_on_disk={src_bytes_on_disk}, apparent={len}); sparseness preservation not exercised in this run",
                );
                // Without source sparseness we can't exceed source's
                // footprint by much — guard against gross regressions.
                assert!(
                    dst_bytes_on_disk <= src_bytes_on_disk + 1024 * 1024,
                    "destination grew beyond source footprint: src={src_bytes_on_disk} dst={dst_bytes_on_disk}",
                );
            }
        }
    }

    #[test]
    fn unsynced_sparse_copy_is_complete_and_independent() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("source");
        let dst = dir.path().join("local-backing");
        let length = 8 * 1024 * 1024;
        make_sparse(&src, length, &[0, 4 * 1024 * 1024]).unwrap();

        // Force the fallback even on a reflink-capable test host. Omitting a flush
        // must not omit bytes, fill holes, or alias writable contents with the source.
        assert_eq!(sparse_copy_impl(&src, &dst, false).unwrap(), length);
        assert_eq!(std::fs::read(&src).unwrap(), std::fs::read(&dst).unwrap());
        #[cfg(unix)]
        {
            let source = std::fs::metadata(&src).unwrap();
            let copied = std::fs::metadata(&dst).unwrap();
            if source.blocks() * 512 < length / 2 {
                assert!(copied.blocks() * 512 < length / 2);
            }
        }
        let mut copied = OpenOptions::new().write(true).open(&dst).unwrap();
        copied.write_all(b"child").unwrap();
        let original = std::fs::read(&src).unwrap();
        assert_eq!(&original[..5], &[0xAB; 5]);
        std::fs::remove_file(&src).unwrap();
        assert_eq!(&std::fs::read(&dst).unwrap()[..5], b"child");
    }

    #[test]
    fn unsynced_fast_copy_preserves_contents() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("source");
        let dst = dir.path().join("local-backing");
        std::fs::write(&src, b"local generation").unwrap();
        let (length, _) = fast_copy_without_sync(&src, &dst).unwrap();
        assert_eq!(length, 16);
        assert_eq!(std::fs::read(&dst).unwrap(), b"local generation");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn descriptor_copy_rejects_alias_before_truncating() {
        let mut source = tempfile::tempfile().unwrap();
        source.write_all(b"keep this generation").unwrap();
        let alias = source.try_clone().unwrap();
        assert!(sparse_copy_file_without_sync(&source, &alias).is_err());
        assert_eq!(source.metadata().unwrap().len(), 20);
        source.rewind().unwrap();
        let mut bytes = Vec::new();
        source.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"keep this generation");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn descriptor_copy_clears_old_contents_and_preserves_holes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source");
        let length = 8 * 1024 * 1024;
        make_sparse(&path, length, &[0, 4 * 1024 * 1024]).unwrap();
        let source = File::open(&path).unwrap();
        let mut target = tempfile::tempfile().unwrap();
        target
            .write_all(&vec![0xEE; length as usize + 4096])
            .unwrap();
        assert_eq!(
            sparse_copy_file_without_sync(&source, &target).unwrap(),
            length
        );
        target.rewind().unwrap();
        let mut bytes = Vec::new();
        target.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, std::fs::read(path).unwrap());
        if source.metadata().unwrap().blocks() * 512 < length / 2 {
            assert!(target.metadata().unwrap().blocks() * 512 < length / 2);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn local_kernel_copy_reports_truncated_extent() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("source");
        let dst = dir.path().join("destination");
        std::fs::write(&src, b"short").unwrap();
        let source = File::open(src).unwrap();
        let destination = File::create(dst).unwrap();
        let error =
            copy_local_extent(source.as_raw_fd(), destination.as_raw_fd(), 0, 4096).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[cfg(windows)]
    #[test]
    fn windows_sparse_copy_uses_allocated_ranges_when_available() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.bin");
        let dst = dir.path().join("dst.bin");
        let len = 8 * 1024 * 1024;

        make_sparse(&src, len, &[0, 4 * 1024 * 1024]).unwrap();
        let mut src_file = File::open(&src).unwrap();
        if crate::extent::ExtentMap::scan_file(&src_file)
            .unwrap()
            .is_none()
        {
            eprintln!("filesystem cannot enumerate allocated ranges; strategy not exercised");
            return;
        }

        let mut dst_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&dst)
            .unwrap();
        dst_file.set_len(len).unwrap();
        mark_sparse(&dst_file).unwrap();

        let strategy = copy_windows_sparse_data(&mut src_file, &mut dst_file, 1024 * 1024).unwrap();
        assert_eq!(strategy, WindowsSparseCopyStrategy::AllocatedRanges);
    }

    #[test]
    fn fast_copy_matches_source_size() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.bin");
        let dst = dir.path().join("dst.bin");

        let len: u64 = 4 * 1024 * 1024;
        make_sparse(&src, len, &[0, 2 * 1024 * 1024]).unwrap();

        let n = fast_copy(&src, &dst).unwrap();
        assert_eq!(n, len);
        assert_eq!(std::fs::metadata(&dst).unwrap().len(), len);
    }

    #[test]
    fn missing_source_errors() {
        let dir = tempfile::tempdir().unwrap();
        let err = fast_copy(&dir.path().join("nope.bin"), &dir.path().join("dst.bin")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }
}
