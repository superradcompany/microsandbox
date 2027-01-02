//! Directory operations: opendir, readdir, readdirplus, releasedir.
//!
//! Readdir builds a point-in-time snapshot on first call. The snapshot is
//! immutable for the handle's lifetime and stores all entry names in a single
//! contiguous arena behind a `OnceLock` for lock-free concurrent reads. Names
//! use the bounded-leak technique for `DirEntry<'static>` lifetime requirements.

use std::{
    io,
    sync::{Arc, OnceLock, atomic::Ordering},
};

use super::{
    MemFs, inode,
    types::{DirHandle, DirSnapshot, InodeContent, MemDirEntry, MemNode, ROOT_INODE},
};
use crate::{
    AddDirEntry, AddDirEntryPlus, Context, DirEntry, Entry, OpenOptions,
    backends::shared::{init_binary, platform},
};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Open a directory and return a handle.
pub(crate) fn do_opendir(
    fs: &MemFs,
    _ctx: Context,
    ino: u64,
    _flags: u32,
) -> io::Result<(Option<u64>, OpenOptions)> {
    let node = inode::get_node(fs, ino)?;

    if node.kind != platform::MODE_DIR {
        return Err(platform::enotdir());
    }

    let handle = fs.next_handle.fetch_add(1, Ordering::Relaxed);
    let dh = Arc::new(DirHandle {
        node,
        snapshot: OnceLock::new(),
    });

    fs.dir_handles.insert(handle, dh);
    Ok((Some(handle), fs.cache_dir_options()))
}

/// Read directory entries from a snapshot.
pub(crate) fn do_readdir(
    fs: &MemFs,
    _ctx: Context,
    ino: u64,
    handle: u64,
    _size: u32,
    offset: u64,
) -> io::Result<Vec<DirEntry<'static>>> {
    serve_snapshot_entries(fs, ino, handle, offset)
}

/// Stream directory entries from a snapshot.
pub(crate) fn do_readdir_for_each(
    fs: &MemFs,
    _ctx: Context,
    ino: u64,
    handle: u64,
    _size: u32,
    offset: u64,
    add_entry: &mut AddDirEntry<'_>,
) -> io::Result<()> {
    stream_snapshot_entries(fs, ino, handle, offset, add_entry)
}

/// Read directory entries with attributes (readdirplus).
pub(crate) fn do_readdirplus(
    fs: &MemFs,
    _ctx: Context,
    ino: u64,
    handle: u64,
    _size: u32,
    offset: u64,
) -> io::Result<Vec<(DirEntry<'static>, Entry)>> {
    let dh = dir_handle(fs, handle)?;
    let snapshot = get_or_build_snapshot(fs, ino, &dh)?;
    let slice = snapshot.entries_after(offset);
    if slice.is_empty() {
        return Ok(Vec::new());
    }

    // Pack all candidate names into a single exact-sized leaked buffer so we can
    // populate the final `Vec<(DirEntry<'static>, Entry)>` directly under one
    // `fs.nodes.read()` critical section without an intermediate Vec allocation.
    let total_name_bytes: usize = slice
        .iter()
        .filter(|e| {
            let b = snapshot.entry_name(e);
            b != b"." && b != b".."
        })
        .map(|e| e.name_len as usize)
        .sum();

    let mut names_buf = Vec::with_capacity(total_name_bytes);
    let mut name_ranges: Vec<Option<(usize, usize)>> = Vec::with_capacity(slice.len());
    for entry in slice {
        let name_bytes = snapshot.entry_name(entry);
        if name_bytes == b"." || name_bytes == b".." {
            name_ranges.push(None);
        } else {
            let start = names_buf.len();
            names_buf.extend_from_slice(name_bytes);
            name_ranges.push(Some((start, name_bytes.len())));
        }
    }

    let leaked: &'static [u8] = Box::leak(names_buf.into_boxed_slice());
    let mut result = Vec::with_capacity(slice.len());

    // Hold `fs.nodes.read()` once across the entire batch to avoid N lock
    // acquisitions and Arc refcount churn.
    let nodes = fs.nodes.read().unwrap();

    for (snap_entry, range) in slice.iter().zip(name_ranges) {
        let Some((name_start, name_len)) = range else {
            continue;
        };
        let name_bytes = &leaked[name_start..name_start + name_len];

        let entry = if name_bytes == init_binary::INIT_FILENAME {
            init_binary::init_entry(fs.cfg.entry_timeout, fs.cfg.attr_timeout)
        } else if let Some(node) = nodes.get(&snap_entry.inode) {
            inode::inc_lookup(node);
            inode::build_entry(fs, node)
        } else {
            continue;
        };

        result.push((
            DirEntry {
                ino: snap_entry.inode,
                offset: snap_entry.offset,
                type_: snap_entry.file_type,
                name: name_bytes,
            },
            entry,
        ));
    }

    Ok(result)
}

/// Stream directory entries with attributes.
pub(crate) fn do_readdirplus_for_each(
    fs: &MemFs,
    _ctx: Context,
    ino: u64,
    handle: u64,
    _size: u32,
    offset: u64,
    add_entry: &mut AddDirEntryPlus<'_>,
) -> io::Result<()> {
    let dh = dir_handle(fs, handle)?;
    let snapshot = get_or_build_snapshot(fs, ino, &dh)?;
    let slice = snapshot.entries_after(offset);
    if slice.is_empty() {
        return Ok(());
    }

    // Track the exact emitted range inside `slice` so rollback on buffer-full
    // or callback error needs zero heap allocations and runs after dropping `nodes`.
    let start_idx = snapshot.entries.len() - slice.len();
    let mut emitted_end = start_idx;
    let mut unemitted_ino: Option<u64> = None;
    let mut stream_result: io::Result<()> = Ok(());

    {
        let nodes = fs.nodes.read().unwrap();

        for (rel_idx, snapshot_entry) in slice.iter().enumerate() {
            let name_bytes = snapshot.entry_name(snapshot_entry);
            if name_bytes == b"." || name_bytes == b".." {
                continue;
            }

            let dir_entry = DirEntry {
                ino: snapshot_entry.inode,
                offset: snapshot_entry.offset,
                type_: snapshot_entry.file_type,
                name: name_bytes,
            };

            if name_bytes == init_binary::INIT_FILENAME {
                let entry = init_binary::init_entry(fs.cfg.entry_timeout, fs.cfg.attr_timeout);
                match add_entry(dir_entry, entry) {
                    Ok(0) => break,
                    Ok(_) => {
                        emitted_end = start_idx + rel_idx + 1;
                        continue;
                    }
                    Err(err) => {
                        stream_result = Err(err);
                        break;
                    }
                }
            }

            let Some(node) = nodes.get(&snapshot_entry.inode) else {
                continue;
            };
            inode::inc_lookup(node);
            let entry = inode::build_entry(fs, node);
            let looked_up_inode = entry.inode;

            match add_entry(dir_entry, entry) {
                Ok(0) => {
                    unemitted_ino = Some(looked_up_inode);
                    break;
                }
                Ok(_) => {
                    emitted_end = start_idx + rel_idx + 1;
                }
                Err(err) => {
                    unemitted_ino = Some(looked_up_inode);
                    stream_result = Err(err);
                    break;
                }
            }
        }
    }

    if let Some(ino_to_forget) = unemitted_ino {
        inode::forget_one(fs, ino_to_forget, 1);
    }

    if stream_result.is_err() {
        for emitted in &snapshot.entries[start_idx..emitted_end] {
            let name_bytes = snapshot.entry_name(emitted);
            if name_bytes == b"." || name_bytes == b".." || name_bytes == init_binary::INIT_FILENAME
            {
                continue;
            }
            inode::forget_one(fs, emitted.inode, 1);
        }
    }

    stream_result
}

/// Release an open directory handle.
pub(crate) fn do_releasedir(
    fs: &MemFs,
    _ctx: Context,
    _ino: u64,
    _flags: u32,
    handle: u64,
) -> io::Result<()> {
    fs.dir_handles.remove(handle);
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

/// Build or retrieve the snapshot and serve entries from the given offset.
fn serve_snapshot_entries(
    fs: &MemFs,
    ino: u64,
    handle: u64,
    offset: u64,
) -> io::Result<Vec<DirEntry<'static>>> {
    let dh = dir_handle(fs, handle)?;
    let snapshot = get_or_build_snapshot(fs, ino, &dh)?;
    let slice = snapshot.entries_after(offset);
    if slice.is_empty() {
        return Ok(Vec::new());
    }

    let total_name_bytes: usize = slice.iter().map(|e| e.name_len as usize).sum();
    let mut names_buf = Vec::with_capacity(total_name_bytes);
    let mut name_ranges: Vec<(usize, usize)> = Vec::with_capacity(slice.len());
    for entry in slice {
        let name_bytes = snapshot.entry_name(entry);
        let start = names_buf.len();
        names_buf.extend_from_slice(name_bytes);
        name_ranges.push((start, name_bytes.len()));
    }

    let leaked: &'static [u8] = Box::leak(names_buf.into_boxed_slice());
    let mut out = Vec::with_capacity(slice.len());
    for (entry, &(start, len)) in slice.iter().zip(&name_ranges) {
        out.push(DirEntry {
            ino: entry.inode,
            offset: entry.offset,
            type_: entry.file_type,
            name: &leaked[start..start + len],
        });
    }
    Ok(out)
}

/// Build or retrieve the snapshot and stream entries from the given offset.
fn stream_snapshot_entries(
    fs: &MemFs,
    ino: u64,
    handle: u64,
    offset: u64,
    add_entry: &mut AddDirEntry<'_>,
) -> io::Result<()> {
    let dh = dir_handle(fs, handle)?;
    let snapshot = get_or_build_snapshot(fs, ino, &dh)?;

    for snapshot_entry in snapshot.entries_after(offset) {
        let dir_entry = DirEntry {
            ino: snapshot_entry.inode,
            offset: snapshot_entry.offset,
            type_: snapshot_entry.file_type,
            name: snapshot.entry_name(snapshot_entry),
        };

        if add_entry(dir_entry)? == 0 {
            break;
        }
    }

    Ok(())
}

/// Get a directory handle by handle ID.
fn dir_handle(fs: &MemFs, handle: u64) -> io::Result<Arc<DirHandle>> {
    let handles = fs.dir_handles.shard(handle).read().unwrap();
    handles.get(&handle).cloned().ok_or_else(platform::ebadf)
}

/// Retrieve an existing immutable directory snapshot or build it once.
fn get_or_build_snapshot<'a>(
    fs: &MemFs,
    ino: u64,
    dh: &'a DirHandle,
) -> io::Result<&'a DirSnapshot> {
    if let Some(snapshot) = dh.snapshot.get() {
        return Ok(snapshot);
    }

    let built = build_snapshot(fs, ino, &dh.node)?;
    let _ = dh.snapshot.set(built);
    Ok(dh.snapshot.get().expect("snapshot just initialized"))
}

/// Build a point-in-time snapshot of a directory's entries into a single name arena.
fn build_snapshot(fs: &MemFs, ino: u64, node: &MemNode) -> io::Result<DirSnapshot> {
    let InodeContent::Directory { children, parent } = &node.content else {
        return Err(platform::enotdir());
    };

    // Lock order matches `lookup`: `fs.nodes` -> `children`.
    let nodes = fs.nodes.read().unwrap();
    let children = children.read().unwrap();

    let extra = if ino == ROOT_INODE { 3usize } else { 2usize };
    let total_entries = children.len() + extra;
    let total_name_bytes: usize = 4
        + children.keys().map(Vec::len).sum::<usize>()
        + if ino == ROOT_INODE {
            init_binary::INIT_FILENAME.len()
        } else {
            0
        };

    let mut names = Vec::with_capacity(total_name_bytes);
    let mut entries = Vec::with_capacity(total_entries);

    let mut push_entry = |name: &[u8], child_ino: u64, file_type: u32, idx: usize| {
        let name_start = names.len() as u32;
        let name_len = name.len() as u32;
        names.extend_from_slice(name);
        entries.push(MemDirEntry {
            name_start,
            name_len,
            inode: child_ino,
            offset: (idx + 1) as u64,
            file_type,
        });
    };

    // "." entry.
    push_entry(b".", ino, platform::DIRENT_DIR, 0);

    // ".." entry.
    let parent_ino = parent.load(Ordering::Relaxed);
    push_entry(b"..", parent_ino, platform::DIRENT_DIR, 1);

    let mut idx = 2usize;

    // Inject init.krun for root directory.
    if ino == ROOT_INODE {
        push_entry(
            init_binary::INIT_FILENAME,
            init_binary::INIT_INODE,
            platform::DIRENT_REG,
            idx,
        );
        idx += 1;
    }

    // Child entries — single O(1) hash lookup per child under the held `nodes` guard.
    for (name, &child_ino) in children.iter() {
        let child_type = match nodes.get(&child_ino) {
            Some(child) => inode::mode_to_dtype(child.kind),
            None => libc::DT_UNKNOWN.into(),
        };
        push_entry(name, child_ino, child_type, idx);
        idx += 1;
    }

    Ok(DirSnapshot { entries, names })
}
