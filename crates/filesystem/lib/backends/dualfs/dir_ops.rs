//! Opendir, readdir, readdirplus, releasedir, and snapshot building.

use std::{
    io,
    sync::{Arc, atomic::Ordering},
};

use super::{
    DualFs,
    lookup::{auto_register_readdir, backend, do_forget, get_node},
    policy::{BackendChoice, DualDispatchPlan, DualNamespaceView, HintBag, OpKind, RequestCtx},
    types::{
        BackendId, DirSnapshot, DirWhiteouts, DualDirHandle, FastHashMap, FileKind, ROOT_INODE,
        fx_hash_bytes,
    },
};
use crate::{
    AddDirEntry, AddDirEntryPlus, Context, DirEntry, Entry, OpenOptions,
    backends::shared::{init_binary, platform},
};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Name of the hidden staging directory (filtered from readdir).
const STAGING_DIR_NAME: &[u8] = b".dualfs_staging";

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Handle opendir. Compute readdir plan and allocate handle.
pub(crate) fn do_opendir(
    fs: &DualFs,
    _ctx: Context,
    ino: u64,
    _flags: u32,
) -> io::Result<(Option<u64>, OpenOptions)> {
    let node = get_node(&fs.state, ino)?;
    if node.kind != FileKind::Directory {
        return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
    }

    // Determine readdir plan from policy.
    let node_state = node.snapshot_state();
    let req_ctx = RequestCtx {
        op: OpKind::Readdir,
        guest_inode: ino,
        node_state: node_state.clone(),
        file_kind: node.kind,
        flags: 0,
        name: Vec::new(),
        parent_inode: 0,
    };
    let view = DualNamespaceView { state: &fs.state };
    let hints = HintBag::new();

    let readdir_plan = fs.policy.plan(&req_ctx, &view, &hints)?;

    // Validate plan type.
    match &readdir_plan {
        DualDispatchPlan::MergeReaddir { .. }
        | DualDispatchPlan::UseBackendA { .. }
        | DualDispatchPlan::UseBackendB { .. } => {}
        _ => return Err(io::Error::from_raw_os_error(libc::EINVAL)),
    }

    // Extract child inode IDs for the handle lock-free.
    let backend_a_inode = node.backend_inode(BackendId::BackendA);
    let backend_b_inode = node.backend_inode(BackendId::BackendB);

    let handle = fs.state.next_handle.fetch_add(1, Ordering::Relaxed);

    fs.state.dir_handles.insert(
        handle,
        Arc::new(DualDirHandle {
            guest_inode: ino,
            backend_a_inode,
            backend_b_inode,
            readdir_plan,
            snapshot: std::sync::OnceLock::new(),
            init_lock: std::sync::Mutex::new(()),
        }),
    );

    Ok((Some(handle), OpenOptions::empty()))
}

/// Handle readdir. Build or serve from snapshot.
pub(crate) fn do_readdir(
    fs: &DualFs,
    ctx: Context,
    _ino: u64,
    handle: u64,
    _size: u32,
    offset: u64,
) -> io::Result<Vec<DirEntry<'static>>> {
    let dh = get_dir_handle(fs, handle)?;
    let snapshot = match dh.snapshot.get() {
        Some(s) => s,
        None => init_snapshot(&dh, fs, ctx)?,
    };
    serve_readdir(snapshot, offset)
}

/// Handle readdir by streaming entries from the snapshot.
pub(crate) fn do_readdir_for_each(
    fs: &DualFs,
    ctx: Context,
    _ino: u64,
    handle: u64,
    _size: u32,
    offset: u64,
    add_entry: &mut AddDirEntry<'_>,
) -> io::Result<()> {
    let dh = get_dir_handle(fs, handle)?;
    let snapshot = match dh.snapshot.get() {
        Some(s) => s,
        None => init_snapshot(&dh, fs, ctx)?,
    };

    for entry in snapshot.entries_after(offset) {
        let dir_entry = DirEntry {
            ino: entry.inode,
            offset: entry.offset,
            type_: entry.file_type,
            name: snapshot.entry_name(entry),
        };
        if add_entry(dir_entry)? == 0 {
            break;
        }
    }

    Ok(())
}

/// Handle readdirplus.
pub(crate) fn do_readdirplus(
    fs: &DualFs,
    ctx: Context,
    _ino: u64,
    handle: u64,
    _size: u32,
    offset: u64,
) -> io::Result<Vec<(DirEntry<'static>, Entry)>> {
    let dh = get_dir_handle(fs, handle)?;
    let snapshot = match dh.snapshot.get() {
        Some(s) => Arc::clone(s),
        None => Arc::clone(init_snapshot(&dh, fs, ctx)?),
    };
    let dir_entries = serve_readdir(&snapshot, offset)?;

    let mut result = Vec::with_capacity(dir_entries.len());
    for de in dir_entries {
        // Build entry with attrs.
        let entry = if de.ino == init_binary::INIT_INODE {
            init_binary::init_entry(fs.cfg.entry_timeout, fs.cfg.attr_timeout)
        } else {
            let node_opt = if de.ino == ROOT_INODE {
                fs.state.root_node.get().cloned()
            } else {
                fs.state.nodes.read().unwrap().get(&de.ino).cloned()
            };
            if let Some(node) = node_opt {
                node.lookup_refs.fetch_add(1, Ordering::Relaxed);
                let (backend_id, child_inode) = node.resolve_active_backend();
                match backend(fs, backend_id).getattr(ctx, child_inode, None) {
                    Ok((mut st, _)) => {
                        st.st_ino = de.ino;
                        Entry {
                            inode: de.ino,
                            generation: 0,
                            attr: st,
                            attr_flags: 0,
                            attr_timeout: fs.cfg.attr_timeout,
                            entry_timeout: fs.cfg.entry_timeout,
                        }
                    }
                    Err(_) => fallback_entry(fs, de.ino),
                }
            } else {
                fallback_entry(fs, de.ino)
            }
        };

        result.push((de, entry));
    }

    Ok(result)
}

/// Handle readdirplus by streaming entries with attributes.
pub(crate) fn do_readdirplus_for_each(
    fs: &DualFs,
    ctx: Context,
    _ino: u64,
    handle: u64,
    _size: u32,
    offset: u64,
    add_entry: &mut AddDirEntryPlus<'_>,
) -> io::Result<()> {
    let dh = get_dir_handle(fs, handle)?;
    let snapshot = match dh.snapshot.get() {
        Some(s) => Arc::clone(s),
        None => Arc::clone(init_snapshot(&dh, fs, ctx)?),
    };

    let start_idx = snapshot.entries_after_index(offset);

    for (rel_idx, snapshot_entry) in snapshot.entries[start_idx..].iter().enumerate() {
        let dir_entry = DirEntry {
            ino: snapshot_entry.inode,
            offset: snapshot_entry.offset,
            type_: snapshot_entry.file_type,
            name: snapshot.entry_name(snapshot_entry),
        };

        let (entry, lookup_ref) = if dir_entry.ino == init_binary::INIT_INODE {
            (
                init_binary::init_entry(fs.cfg.entry_timeout, fs.cfg.attr_timeout),
                None,
            )
        } else {
            let node_opt = if dir_entry.ino == ROOT_INODE {
                fs.state.root_node.get().cloned()
            } else {
                fs.state.nodes.read().unwrap().get(&dir_entry.ino).cloned()
            };
            if let Some(node) = node_opt {
                node.lookup_refs.fetch_add(1, Ordering::Relaxed);
                let (backend_id, child_inode) = node.resolve_active_backend();
                let entry = match backend(fs, backend_id).getattr(ctx, child_inode, None) {
                    Ok((mut st, _)) => {
                        st.st_ino = dir_entry.ino;
                        Entry {
                            inode: dir_entry.ino,
                            generation: 0,
                            attr: st,
                            attr_flags: 0,
                            attr_timeout: fs.cfg.attr_timeout,
                            entry_timeout: fs.cfg.entry_timeout,
                        }
                    }
                    Err(_) => fallback_entry(fs, dir_entry.ino),
                };
                (entry, Some(dir_entry.ino))
            } else {
                (fallback_entry(fs, dir_entry.ino), None)
            }
        };

        match add_entry(dir_entry, entry) {
            Ok(0) => {
                if let Some(inode) = lookup_ref {
                    do_forget(fs, ctx, inode, 1);
                }
                break;
            }
            Ok(_) => {}
            Err(err) => {
                if let Some(inode) = lookup_ref {
                    do_forget(fs, ctx, inode, 1);
                }
                for prev in &snapshot.entries[start_idx..start_idx + rel_idx] {
                    if prev.inode != init_binary::INIT_INODE {
                        do_forget(fs, ctx, prev.inode, 1);
                    }
                }
                return Err(err);
            }
        }
    }

    Ok(())
}

/// Handle releasedir.
pub(crate) fn do_releasedir(
    fs: &DualFs,
    _ctx: Context,
    _ino: u64,
    _flags: u32,
    handle: u64,
) -> io::Result<()> {
    fs.state.dir_handles.remove(&handle);
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

/// Collision-safe deduplication set referencing contiguous ranges `(offset, len)` in
/// [`DirSnapshot::names`], avoiding per-entry `Vec<u8>` heap allocations.
enum NameRanges {
    One((u32, u32)),
    Many(Vec<(u32, u32)>),
}

struct SeenNames {
    buckets: FastHashMap<u64, NameRanges>,
}

impl SeenNames {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buckets: FastHashMap::with_capacity_and_hasher(cap, Default::default()),
        }
    }

    #[inline]
    fn contains(&self, arena: &[u8], hash: u64, name: &[u8]) -> bool {
        let Some(ranges) = self.buckets.get(&hash) else {
            return false;
        };
        let matches = |&(start, len): &(u32, u32)| {
            let s = start as usize;
            &arena[s..s + len as usize] == name
        };
        match ranges {
            NameRanges::One(r) => matches(r),
            NameRanges::Many(v) => v.iter().any(matches),
        }
    }

    #[inline]
    fn insert(&mut self, hash: u64, range: (u32, u32)) {
        use std::collections::hash_map::Entry;
        match self.buckets.entry(hash) {
            Entry::Vacant(v) => {
                v.insert(NameRanges::One(range));
            }
            Entry::Occupied(mut o) => match o.get_mut() {
                NameRanges::One(first) => {
                    let prev = *first;
                    *o.get_mut() = NameRanges::Many(vec![prev, range]);
                }
                NameRanges::Many(v) => v.push(range),
            },
        }
    }
}

/// Cold path: build and install the directory snapshot once under `init_lock`.
#[cold]
fn init_snapshot<'a>(
    dh: &'a DualDirHandle,
    fs: &DualFs,
    ctx: Context,
) -> io::Result<&'a Arc<DirSnapshot>> {
    let _guard = dh.init_lock.lock().unwrap();
    if let Some(snap) = dh.snapshot.get() {
        return Ok(snap);
    }

    let built = Arc::new(build_readdir_snapshot(fs, ctx, dh.guest_inode, dh)?);
    let _ = dh.snapshot.set(built);
    Ok(dh.snapshot.get().unwrap())
}

/// Build a merged readdir snapshot.
fn build_readdir_snapshot(
    fs: &DualFs,
    ctx: Context,
    guest_inode: u64,
    dh: &DualDirHandle,
) -> io::Result<DirSnapshot> {
    let mut snapshot = DirSnapshot::with_capacity(16);
    let mut seen = SeenNames::with_capacity(16);
    let mut off = 1u64;

    // Standard "." and ".." entries.
    let h_dot = fx_hash_bytes(b".");
    let range = snapshot.push_entry(b".", guest_inode, off, platform::DIRENT_DIR);
    seen.insert(h_dot, range);
    off += 1;

    // ".." — use parent or self for root.
    let parent_inode = if guest_inode == ROOT_INODE {
        ROOT_INODE
    } else {
        fs.state
            .alias_index
            .read()
            .unwrap()
            .get(&guest_inode)
            .and_then(|s| s.first().map(|(p, _)| p))
            .unwrap_or(guest_inode)
    };
    let h_dotdot = fx_hash_bytes(b"..");
    let range = snapshot.push_entry(b"..", parent_inode, off, platform::DIRENT_DIR);
    seen.insert(h_dotdot, range);
    off += 1;

    // init.krun injection for root.
    if guest_inode == ROOT_INODE {
        let h_init = fx_hash_bytes(init_binary::INIT_FILENAME);
        let range = snapshot.push_entry(
            init_binary::INIT_FILENAME,
            init_binary::INIT_INODE,
            off,
            platform::DIRENT_REG,
        );
        seen.insert(h_init, range);
        off += 1;
    }

    // Snapshot per-directory whiteout/opaque state once before backend I/O.
    let dir_wh = fs.state.whiteouts.snapshot_dir(guest_inode);
    let opaque_a = dir_wh
        .as_deref()
        .is_some_and(|w| w.is_opaque(BackendId::BackendA));
    let opaque_b = dir_wh
        .as_deref()
        .is_some_and(|w| w.is_opaque(BackendId::BackendB));

    match &dh.readdir_plan {
        DualDispatchPlan::MergeReaddir {
            precedence: BackendChoice::BackendBFirst,
        } => {
            // Pass 1: backend_b via readdir.
            if !opaque_b && let Some(bb_inode) = dh.backend_b_inode {
                collect_backend_entries(
                    fs,
                    ctx,
                    BackendId::BackendB,
                    bb_inode,
                    guest_inode,
                    &mut seen,
                    &mut snapshot,
                    &mut off,
                    dir_wh.as_deref(),
                    BackendId::BackendB,
                )?;
            }

            // Pass 2: backend_a children from dentries.
            if !opaque_a {
                collect_dentry_entries(
                    fs,
                    guest_inode,
                    BackendId::BackendA,
                    &mut seen,
                    &mut snapshot,
                    &mut off,
                    dir_wh.as_deref(),
                );
            }
        }

        DualDispatchPlan::MergeReaddir {
            precedence: BackendChoice::BackendAFirst,
        } => {
            // Pass 1: backend_a via readdir.
            if !opaque_a && let Some(ba_inode) = dh.backend_a_inode {
                collect_backend_entries(
                    fs,
                    ctx,
                    BackendId::BackendA,
                    ba_inode,
                    guest_inode,
                    &mut seen,
                    &mut snapshot,
                    &mut off,
                    dir_wh.as_deref(),
                    BackendId::BackendA,
                )?;
            }

            // Pass 2: backend_b via readdir.
            if !opaque_b && let Some(bb_inode) = dh.backend_b_inode {
                collect_backend_entries(
                    fs,
                    ctx,
                    BackendId::BackendB,
                    bb_inode,
                    guest_inode,
                    &mut seen,
                    &mut snapshot,
                    &mut off,
                    dir_wh.as_deref(),
                    BackendId::BackendB,
                )?;
            }
        }

        DualDispatchPlan::UseBackendA { .. } => {
            if !opaque_a && let Some(ba_inode) = dh.backend_a_inode {
                collect_backend_entries(
                    fs,
                    ctx,
                    BackendId::BackendA,
                    ba_inode,
                    guest_inode,
                    &mut seen,
                    &mut snapshot,
                    &mut off,
                    dir_wh.as_deref(),
                    BackendId::BackendA,
                )?;
            }
        }

        DualDispatchPlan::UseBackendB { .. } => {
            if !opaque_b && let Some(bb_inode) = dh.backend_b_inode {
                collect_backend_entries(
                    fs,
                    ctx,
                    BackendId::BackendB,
                    bb_inode,
                    guest_inode,
                    &mut seen,
                    &mut snapshot,
                    &mut off,
                    dir_wh.as_deref(),
                    BackendId::BackendB,
                )?;
            }
        }

        _ => {} // Invalid plan — return what we have.
    }

    Ok(snapshot)
}

/// Collect entries from a backend via readdir, auto-registering unknown ones.
#[allow(clippy::too_many_arguments)]
fn collect_backend_entries(
    fs: &DualFs,
    ctx: Context,
    backend_id: BackendId,
    backend_inode: u64,
    guest_parent: u64,
    seen: &mut SeenNames,
    snapshot: &mut DirSnapshot,
    off: &mut u64,
    dir_wh: Option<&DirWhiteouts>,
    hidden_check_backend: BackendId,
) -> io::Result<()> {
    let (dir_handle, _) = backend(fs, backend_id).opendir(ctx, backend_inode, 0)?;
    let dir_handle_val = dir_handle.unwrap_or(0);

    let child_entries =
        backend(fs, backend_id).readdir(ctx, backend_inode, dir_handle_val, u32::MAX, 0)?;
    let _ = backend(fs, backend_id).releasedir(ctx, backend_inode, 0, dir_handle_val);

    let inode_map = fs.state.inode_map(backend_id);
    let mut map_guard = Some(inode_map.read().unwrap());

    for entry in child_entries {
        let name = entry.name;

        // Skip . and ..
        if name == b"." || name == b".." {
            continue;
        }

        // Skip staging dir.
        if guest_parent == ROOT_INODE && name == STAGING_DIR_NAME {
            continue;
        }

        let hash = fx_hash_bytes(name);

        // Already seen?
        if seen.contains(&snapshot.names, hash, name) {
            continue;
        }

        // Whited out?
        if dir_wh.is_some_and(|w| w.is_whited_out(name, hidden_check_backend)) {
            continue;
        }

        // Fast path: batch-check inode_map under a single read guard without cloning Arc.
        let fast_ino = map_guard
            .as_ref()
            .and_then(|g| g.get(&entry.ino).map(|t| t.ino));

        let guest_ino = if let Some(ino) = fast_ino {
            ino
        } else {
            // Drop read guard before calling auto_register_readdir (which may acquire write lock).
            drop(map_guard.take());
            let Some(target) = auto_register_readdir(
                fs,
                ctx,
                entry.ino,
                name,
                entry.type_,
                guest_parent,
                backend_inode,
                backend_id,
            ) else {
                map_guard = Some(inode_map.read().unwrap());
                continue;
            };
            map_guard = Some(inode_map.read().unwrap());
            target.ino
        };

        let range = snapshot.push_entry(name, guest_ino, *off, entry.type_);
        seen.insert(hash, range);
        *off += 1;
    }

    Ok(())
}

/// Collect entries from dentries for a specific backend side in O(D_dir) without locking `nodes`.
fn collect_dentry_entries(
    fs: &DualFs,
    guest_parent: u64,
    backend_filter: BackendId,
    seen: &mut SeenNames,
    snapshot: &mut DirSnapshot,
    off: &mut u64,
    dir_wh: Option<&DirWhiteouts>,
) {
    fs.state
        .dentries
        .for_each_in_dir(guest_parent, |name, target| {
            let hash = fx_hash_bytes(name);
            if seen.contains(&snapshot.names, hash, name) {
                return;
            }
            if dir_wh.is_some_and(|w| w.is_whited_out(name, backend_filter)) {
                return;
            }

            if target.node.is_present_on(backend_filter) {
                let range =
                    snapshot.push_entry(name, target.ino, *off, target.node.kind.to_dtype());
                seen.insert(hash, range);
                *off += 1;
            }
        });
}

/// Serve readdir results from a snapshot starting strictly after `offset`.
fn serve_readdir(snapshot: &DirSnapshot, offset: u64) -> io::Result<Vec<DirEntry<'static>>> {
    let slice = snapshot.entries_after(offset);
    if slice.is_empty() {
        return Ok(Vec::new());
    }

    let total_name_bytes: usize = slice.iter().map(|e| e.name_len as usize).sum();
    let mut names_buf = Vec::with_capacity(total_name_bytes);
    let mut result = Vec::with_capacity(slice.len());

    for entry in slice {
        let name_start = names_buf.len();
        names_buf.extend_from_slice(snapshot.entry_name(entry));
        let name_end = names_buf.len();
        result.push((
            entry.inode,
            entry.offset,
            entry.file_type,
            name_start,
            name_end,
        ));
    }

    let leaked: &'static [u8] = Box::leak(names_buf.into_boxed_slice());
    Ok(result
        .into_iter()
        .map(|(ino, off, typ, start, end)| DirEntry {
            ino,
            offset: off,
            type_: typ,
            name: &leaked[start..end],
        })
        .collect())
}

/// Build a minimal fallback entry when backend attributes cannot be read.
fn fallback_entry(fs: &DualFs, inode: u64) -> Entry {
    Entry {
        inode,
        generation: 0,
        attr: unsafe { std::mem::zeroed() },
        attr_flags: 0,
        attr_timeout: fs.cfg.attr_timeout,
        entry_timeout: fs.cfg.entry_timeout,
    }
}

/// Get a directory handle by guest handle ID.
fn get_dir_handle(fs: &DualFs, handle: u64) -> io::Result<Arc<DualDirHandle>> {
    fs.state
        .dir_handles
        .get(&handle)
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))
}
