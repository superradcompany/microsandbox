//! File operations: open, read, write, readlink, flush, release.
//!
//! File data lives in `Vec<u8>` buffers in memory. Read and write use a
//! striped staging pool (memfd/tmpfile) with reusable scratch buffers to bridge
//! the ZeroCopy traits without global lock contention or per-write allocations.

use std::{
    cmp, io,
    os::fd::AsRawFd,
    sync::{Arc, atomic::Ordering},
};

use super::{
    MemFs, inode,
    types::{FileHandle, InodeContent},
};
use crate::{
    Context, OpenOptions, ZeroCopyReader, ZeroCopyWriter,
    backends::shared::{init_binary, platform},
};

/// Maximum scratch buffer capacity retained per staging stripe after large writes (1 MiB).
const MAX_RETAINED_SCRATCH_CAP: usize = 1024 * 1024;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Open a file and return a handle.
pub(crate) fn do_open(
    fs: &MemFs,
    _ctx: Context,
    ino: u64,
    kill_priv: bool,
    flags: u32,
) -> io::Result<(Option<u64>, OpenOptions)> {
    if ino == init_binary::INIT_INODE {
        return Ok((Some(init_binary::INIT_HANDLE), OpenOptions::KEEP_CACHE));
    }

    let node = inode::get_node(fs, ino)?;

    if node.kind == platform::MODE_DIR {
        return Err(platform::eisdir());
    }

    let open_flags = super::normalize_handle_flags(fs.writeback.load(Ordering::Relaxed), flags);

    // Handle O_TRUNC: truncate file data.
    if open_flags & super::GUEST_O_TRUNC != 0
        && let InodeContent::RegularFile { ref data } = node.content
    {
        let mut data = data.write().unwrap();
        let old_len = data.len() as u64;
        data.clear();
        if old_len > 0 {
            inode::release_bytes(fs, old_len);
        }
        let mut meta = node.meta.write().unwrap();
        meta.size = 0;
        let now = inode::current_time();
        meta.mtime = now;
        meta.ctime = now;
    }

    // Handle kill_priv: clear SUID/SGID on truncate.
    if kill_priv && (open_flags & super::GUEST_O_TRUNC != 0) {
        let mut meta = node.meta.write().unwrap();
        if meta.mode & (platform::MODE_SETUID | platform::MODE_SETGID) != 0 {
            meta.mode &= !(platform::MODE_SETUID | platform::MODE_SETGID);
            meta.ctime = inode::current_time();
        }
    }

    let handle = fs.next_handle.fetch_add(1, Ordering::Relaxed);
    let fh = Arc::new(FileHandle {
        node,
        flags: open_flags,
    });

    fs.file_handles.insert(handle, fh);
    Ok((Some(handle), fs.cache_open_options()))
}

/// Read data from a file.
///
/// Uses a striped staging file to bridge in-memory data to the ZeroCopyWriter,
/// releasing both the handle table lock and file data read lock as early as possible.
pub(crate) fn do_read(
    fs: &MemFs,
    _ctx: Context,
    ino: u64,
    handle: u64,
    w: &mut dyn ZeroCopyWriter,
    size: u32,
    offset: u64,
) -> io::Result<usize> {
    if ino == init_binary::INIT_INODE {
        return init_binary::read_init(w, &fs.init_file, size, offset);
    }

    let fh = inode::get_file_handle(fs, handle)?;

    if !matches!(fh.node.content, InodeContent::RegularFile { .. }) {
        return Err(platform::eisdir());
    }

    let slot = fs.staging_pool.acquire();
    let count = {
        let InodeContent::RegularFile { ref data } = fh.node.content else {
            return Err(platform::eisdir());
        };
        let data = data.read().unwrap();

        if offset >= data.len() as u64 {
            return Ok(0);
        }

        let start = offset as usize;
        let end = cmp::min(start.saturating_add(size as usize), data.len());
        let slice = &data[start..end];
        let count = slice.len();

        if count == 0 {
            return Ok(0);
        }

        // Write data into the stripe's private staging file, then release `data.read()`
        // before `write_from` so writers are not blocked during kernel-to-guest transfer.
        pwrite_all(slot.file(), slice)?;
        count
    };

    w.write_from(slot.file(), count, 0)
}

/// Write data to a file.
///
/// Uses a striped staging file and its reusable scratch buffer to avoid global
/// serialization and per-write zeroed heap allocations.
#[allow(clippy::too_many_arguments)]
pub(crate) fn do_write(
    fs: &MemFs,
    _ctx: Context,
    ino: u64,
    handle: u64,
    r: &mut dyn ZeroCopyReader,
    size: u32,
    offset: u64,
    kill_priv: bool,
) -> io::Result<usize> {
    if ino == init_binary::INIT_INODE {
        return Err(platform::eacces());
    }

    let fh = inode::get_file_handle(fs, handle)?;

    if !matches!(fh.node.content, InodeContent::RegularFile { .. }) {
        return Err(platform::eisdir());
    }

    let append_mode = fh.flags & super::GUEST_O_APPEND != 0;

    // Validate that the write won't exceed stat64 representable size.
    if !append_mode {
        let requested_end = offset
            .checked_add(size as u64)
            .ok_or_else(platform::einval)?;
        if requested_end > i64::MAX as u64 {
            return Err(platform::efbig());
        }
    }

    // Read from guest into a private staging file and its reusable scratch buffer.
    // Lock order matches `do_read`: `staging_pool` -> `data` -> `meta`.
    let mut slot = fs.staging_pool.acquire();
    let count = r.read_to(slot.file(), size as usize, 0)?;
    if count == 0 {
        return Ok(0);
    }

    let (file, scratch) = slot.file_and_scratch_mut();
    let read_back = pread_into_scratch(file, scratch, count)?;
    if read_back == 0 {
        return Ok(0);
    }

    // Write to in-memory data. Append mode must observe the current EOF under
    // the write lock so concurrent appenders serialize correctly.
    {
        let InodeContent::RegularFile { ref data } = fh.node.content else {
            return Err(platform::eisdir());
        };
        let mut data = data.write().unwrap();
        let start = if append_mode {
            data.len()
        } else {
            usize::try_from(offset).map_err(|_| platform::efbig())?
        };
        let new_end = start.checked_add(read_back).ok_or_else(platform::efbig)?;

        if (new_end as u64) > i64::MAX as u64 {
            return Err(platform::efbig());
        }

        if new_end > data.len() {
            let delta = (new_end - data.len()) as u64;
            inode::reserve_bytes(fs, delta)?;
            data.resize(new_end, 0);
        }

        data[start..new_end].copy_from_slice(&scratch[..read_back]);

        // Update metadata.
        let mut meta = fh.node.meta.write().unwrap();
        meta.size = data.len() as u64;
        let now = inode::current_time();
        meta.mtime = now;
        meta.ctime = now;

        // kill_priv: clear SUID/SGID on data write.
        if kill_priv {
            meta.mode &= !(platform::MODE_SETUID | platform::MODE_SETGID);
        }
    }

    if scratch.capacity() > MAX_RETAINED_SCRATCH_CAP {
        *scratch = Vec::new();
    }

    Ok(read_back)
}

/// Read the target of a symbolic link.
pub(crate) fn do_readlink(fs: &MemFs, _ctx: Context, ino: u64) -> io::Result<Vec<u8>> {
    if ino == init_binary::INIT_INODE {
        return Err(platform::einval());
    }

    let node = inode::get_node(fs, ino)?;
    match &node.content {
        InodeContent::Symlink { target } => Ok(target.clone()),
        _ => Err(platform::einval()),
    }
}

/// Flush pending data for a file handle.
pub(crate) fn do_flush(_fs: &MemFs, _ctx: Context, ino: u64, _handle: u64) -> io::Result<()> {
    if ino == init_binary::INIT_INODE {
        return Ok(());
    }
    // No-op for MemFs — data is already in memory.
    Ok(())
}

/// Release an open file handle.
pub(crate) fn do_release(fs: &MemFs, _ctx: Context, ino: u64, handle: u64) -> io::Result<()> {
    if ino == init_binary::INIT_INODE {
        return Ok(());
    }

    if let Some(fh) = fs.file_handles.remove(handle) {
        // If this was the last reference to a regular file already evicted
        // from the nodes table, release the capacity.
        if fh.node.kind == platform::MODE_REG
            && Arc::strong_count(&fh.node) == 1
            && let InodeContent::RegularFile { ref data } = fh.node.content
        {
            let size = data.read().unwrap().len() as u64;
            if size > 0 {
                inode::release_bytes(fs, size);
            }
        }
    }

    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

/// Write the full buffer to `fd` at offset 0, retrying on `EINTR` and partial writes.
fn pwrite_all(fd: &std::fs::File, mut buf: &[u8]) -> io::Result<()> {
    let mut off = 0i64;
    while !buf.is_empty() {
        let n = unsafe {
            libc::pwrite(
                fd.as_raw_fd(),
                buf.as_ptr() as *const libc::c_void,
                buf.len(),
                off,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(platform::linux_error(err));
        }
        let n = n as usize;
        if n == 0 {
            return Err(platform::linux_error(io::Error::new(
                io::ErrorKind::WriteZero,
                "staging pwrite returned 0",
            )));
        }
        buf = &buf[n..];
        off += n as i64;
    }
    Ok(())
}

/// Read up to `count` bytes from `fd` at offset 0 into `scratch` without zero-filling,
/// setting `scratch.len()` to the exact number of bytes read.
fn pread_into_scratch(
    fd: &std::fs::File,
    scratch: &mut Vec<u8>,
    count: usize,
) -> io::Result<usize> {
    scratch.clear();
    if scratch.capacity() < count {
        scratch.reserve(count);
    }
    let mut total = 0usize;
    while total < count {
        let n = unsafe {
            libc::pread(
                fd.as_raw_fd(),
                scratch.as_mut_ptr().add(total) as *mut libc::c_void,
                count - total,
                total as i64,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(platform::linux_error(err));
        }
        if n == 0 {
            break;
        }
        total += n as usize;
    }
    // SAFETY: `pread` just initialized `total` bytes starting at `scratch.as_mut_ptr()`.
    unsafe { scratch.set_len(total) };
    Ok(total)
}
