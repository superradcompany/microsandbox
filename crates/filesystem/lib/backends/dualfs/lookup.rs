//! Lookup pipeline, REGISTER, whiteout/opaque checking, and backend pin management.

use std::{
    ffi::CStr,
    io,
    sync::{Arc, atomic::Ordering},
};

use super::{
    DualFs,
    hooks::{
        CommitEvent, DentryChange, DispatchStep, HookCtx, StepResult, decode_entry,
        handle_hook_decision, notify_observers, run_decision_hooks,
    },
    policy::{BackendChoice, DualDispatchPlan, DualNamespaceView, HintBag, OpKind, RequestCtx},
    types::{BackendId, DentryTarget, DualState, FileKind, GuestNode, NodeState, ROOT_INODE},
};
use crate::{
    Context, Entry,
    backends::shared::{init_binary, name_validation, platform},
};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Name of the hidden staging directory.
const STAGING_DIR_NAME: &[u8] = b".dualfs_staging";

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Execute the full lookup pipeline.
pub(crate) fn do_lookup(fs: &DualFs, ctx: Context, parent: u64, name: &CStr) -> io::Result<Entry> {
    let name_bytes = name.to_bytes();

    // Handle reserved names at root.
    if parent == ROOT_INODE {
        if init_binary::is_init_name(name_bytes) {
            return Ok(init_binary::init_entry(
                fs.cfg.entry_timeout,
                fs.cfg.attr_timeout,
            ));
        }
        if name_bytes == STAGING_DIR_NAME {
            return Err(platform::enoent());
        }
    }

    // Validate name.
    name_validation::validate_name(name)?;

    // Fast path: check sharded dentry cache first without locking `nodes`.
    // Only directories ever appear as parents in `dentries`.
    if let Some(entry) = dentry_lookup(fs, parent, name_bytes)? {
        return Ok(entry);
    }

    // Get parent node for the miss / policy path.
    let parent_node = get_node(&fs.state, parent)?;
    if parent_node.kind != FileKind::Directory {
        return Err(platform::enotdir());
    }

    // Build hook context.
    let node_state = parent_node.snapshot_state();
    let mut hook_ctx = HookCtx {
        req: RequestCtx {
            op: OpKind::Lookup,
            guest_inode: parent,
            node_state: node_state.clone(),
            file_kind: parent_node.kind,
            flags: 0,
            name: name_bytes.to_vec(),
            parent_inode: parent,
        },
        hints: HintBag::new(),
        metadata: Default::default(),
    };

    // hooks.before_resolve (already resolved dentry above)
    if let std::ops::ControlFlow::Break(r) = handle_hook_decision(
        run_decision_hooks(&fs.hooks, &mut hook_ctx, |h, ctx| h.before_resolve(ctx)),
        decode_entry,
    ) {
        return r;
    }

    // hooks.after_resolve
    let view = DualNamespaceView { state: &fs.state };
    if let std::ops::ControlFlow::Break(r) = handle_hook_decision(
        run_decision_hooks(&fs.hooks, &mut hook_ctx, |h, ctx| {
            h.after_resolve(ctx, &view)
        }),
        decode_entry,
    ) {
        return r;
    }

    // hooks.before_plan
    if let std::ops::ControlFlow::Break(r) = handle_hook_decision(
        run_decision_hooks(&fs.hooks, &mut hook_ctx, |h, ctx| h.before_plan(ctx)),
        decode_entry,
    ) {
        return r;
    }

    // Plan.
    let plan = fs.policy.plan(&hook_ctx.req, &view, &hook_ctx.hints)?;

    // hooks.after_plan
    if let std::ops::ControlFlow::Break(r) = handle_hook_decision(
        run_decision_hooks(&fs.hooks, &mut hook_ctx, |h, ctx| h.after_plan(ctx, &plan)),
        decode_entry,
    ) {
        return r;
    }

    // Dispatch.
    let result = match plan {
        DualDispatchPlan::MergeLookup { precedence } => execute_merge_lookup(
            fs,
            ctx,
            &parent_node,
            parent,
            name,
            precedence,
            &mut hook_ctx,
        ),
        DualDispatchPlan::UseBackendA { .. } => {
            // Single-backend lookup (e.g., BackendAOnly policy).
            execute_single_backend_lookup(fs, ctx, parent, name, BackendId::BackendA, &mut hook_ctx)
        }
        DualDispatchPlan::UseBackendB { .. } => {
            execute_single_backend_lookup(fs, ctx, parent, name, BackendId::BackendB, &mut hook_ctx)
        }
        DualDispatchPlan::Deny { errno } => Err(io::Error::from_raw_os_error(errno)),
        _ => Err(platform::einval()),
    };

    // hooks.after_response
    notify_observers(&fs.hooks, |h| {
        h.after_response(&super::hooks::ResponseEvent {
            op: OpKind::Lookup,
            guest_inode: parent,
            result: result
                .as_ref()
                .map(|_| ())
                .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO)),
            latency: std::time::Duration::ZERO,
        });
    });

    result
}

/// Handle forget for a single inode.
pub(crate) fn do_forget(fs: &DualFs, _ctx: Context, ino: u64, count: u64) {
    if ino == init_binary::INIT_INODE {
        return;
    }
    forget_one(fs, ino, count);
}

/// Handle batch forget.
pub(crate) fn do_batch_forget(fs: &DualFs, _ctx: Context, requests: Vec<(u64, u64)>) {
    for (ino, count) in requests {
        if ino == init_binary::INIT_INODE {
            continue;
        }
        forget_one(fs, ino, count);
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

/// Get a GuestNode by guest inode.
#[inline]
pub(crate) fn get_node(state: &DualState, ino: u64) -> io::Result<Arc<GuestNode>> {
    if ino == ROOT_INODE {
        return state
            .root_node
            .get()
            .cloned()
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT));
    }
    state
        .nodes
        .read()
        .unwrap()
        .get(&ino)
        .cloned()
        .ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))
}

/// Get a file handle by guest handle ID.
#[inline]
pub(crate) fn get_file_handle(
    state: &DualState,
    handle: u64,
) -> io::Result<Arc<super::types::DualHandle>> {
    state
        .file_handles
        .get(&handle)
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))
}

/// Resolve a child backend inode for a given backend.
#[inline]
pub(crate) fn resolve_backend_inode(
    state: &DualState,
    guest_inode: u64,
    backend: BackendId,
) -> Option<u64> {
    if guest_inode == ROOT_INODE {
        return Some(ROOT_INODE);
    }
    let nodes = state.nodes.read().unwrap();
    let node = nodes.get(&guest_inode)?;
    node.backend_inode(backend)
}

/// Resolve the active backend inode for read-only direct-dispatch ops.
#[inline]
pub(crate) fn resolve_active_backend_inode(node: &GuestNode) -> (BackendId, u64) {
    node.resolve_active_backend()
}

/// Get the backend reference from DualFs by BackendId.
pub(crate) fn backend(fs: &DualFs, id: BackendId) -> &dyn DynFileSystem {
    match id {
        BackendId::BackendA => fs.backend_a.as_ref(),
        BackendId::BackendB => fs.backend_b.as_ref(),
    }
}

/// Check if a directory is opaque against a specific backend.
pub(crate) fn is_opaque_against(
    state: &DualState,
    dir_inode: u64,
    hidden_backend: BackendId,
) -> bool {
    state.is_opaque(dir_inode, hidden_backend)
}

/// Ensure a directory has presence on the target backend (promote if needed).
pub(crate) fn ensure_backend_presence(
    fs: &DualFs,
    ctx: Context,
    dir_guest_inode: u64,
    target: BackendId,
) -> io::Result<()> {
    if dir_guest_inode == ROOT_INODE {
        return Ok(()); // Root always has both.
    }

    let node = get_node(&fs.state, dir_guest_inode)?;
    match node.snapshot_state() {
        NodeState::Root { .. } | NodeState::MergedDir { .. } => Ok(()),
        NodeState::BackendA { .. } if target == BackendId::BackendA => Ok(()),
        NodeState::BackendB { .. } if target == BackendId::BackendB => Ok(()),
        NodeState::BackendA { .. } | NodeState::BackendB { .. } => {
            super::materialize::promote_directory_to_merged(fs, ctx, dir_guest_inode, target)
        }
        NodeState::Init => Err(platform::enotdir()),
    }
}

/// Ensure a node's deferred alias linkage is consistent before target-side mutation.
///
/// Readdir auto-registration creates dentry/alias entries lazily. Before performing
/// a target-side unlink or rename, confirm that the alias index includes the
/// (parent, name) link so anchor repair and eviction logic have accurate data.
pub(crate) fn ensure_alias_linked(
    state: &DualState,
    guest_inode: u64,
    parent: u64,
    name: &[u8],
) -> io::Result<()> {
    // Verify the dentry exists without allocating.
    if !state.dentries.contains(parent, name) {
        return Err(io::Error::from_raw_os_error(libc::ENOENT));
    }

    // Ensure alias_index includes this link (may have been deferred).
    state.add_alias(guest_inode, parent, name);

    Ok(())
}

/// Mark metadata authority on a node.
pub(crate) fn mark_metadata_authority(state: &DualState, guest_inode: u64, target: BackendId) {
    if let Some(node) = state.nodes.read().unwrap().get(&guest_inode) {
        node.metadata_backend.store(target, Ordering::Release);
    }
}

/// Dentry lookup — returns an Entry if the name is already registered.
fn dentry_lookup(fs: &DualFs, parent: u64, name: &[u8]) -> io::Result<Option<Entry>> {
    let Some(target) = fs.state.dentries.get(parent, name) else {
        return Ok(None);
    };

    target.node.lookup_refs.fetch_add(1, Ordering::Relaxed);

    // Get attrs from active backend without acquiring `nodes` or per-node locks.
    let st = get_child_attrs(fs, &target.node, target.ino)?;

    Ok(Some(Entry {
        inode: target.ino,
        generation: 0,
        attr: st,
        attr_flags: 0,
        attr_timeout: fs.cfg.attr_timeout,
        entry_timeout: fs.cfg.entry_timeout,
    }))
}

/// Get attributes of a child node from its active backend.
fn get_child_attrs(fs: &DualFs, node: &GuestNode, guest_inode: u64) -> io::Result<crate::stat64> {
    if guest_inode == init_binary::INIT_INODE {
        return Ok(init_binary::init_stat());
    }

    let (backend_id, child_inode) = node.resolve_active_backend();
    let ctx = Context {
        uid: 0,
        gid: 0,
        pid: 0,
    };
    let (mut st, _) = backend(fs, backend_id).getattr(ctx, child_inode, None)?;
    st.st_ino = guest_inode;
    Ok(st)
}

/// Execute merge lookup with precedence order.
fn execute_merge_lookup(
    fs: &DualFs,
    ctx: Context,
    parent_node: &GuestNode,
    parent: u64,
    name: &CStr,
    precedence: BackendChoice,
    hook_ctx: &mut HookCtx,
) -> io::Result<Entry> {
    let name_bytes = name.to_bytes();

    let (first_id, second_id) = match precedence {
        BackendChoice::BackendBFirst => (BackendId::BackendB, BackendId::BackendA),
        BackendChoice::BackendAFirst => (BackendId::BackendA, BackendId::BackendB),
    };

    // Check whiteouts/opaque flags under one shard read guard without cloning Arc,
    // and read both backend parent inodes lock-free from `parent_node`.
    let (first_hidden, second_hidden) = fs
        .state
        .whiteouts
        .dir_hidden_flags(parent, name_bytes, first_id, second_id);
    let first_parent = parent_node.backend_inode(first_id);
    let second_parent = parent_node.backend_inode(second_id);

    // Try preferred backend.
    if !first_hidden && let Some(first_parent) = first_parent {
        let step = DispatchStep {
            backend: first_id,
            op: OpKind::Lookup,
            inode: first_parent,
            handle: None,
        };

        if let std::ops::ControlFlow::Break(r) = handle_hook_decision(
            run_decision_hooks(&fs.hooks, hook_ctx, |h, ctx| h.before_dispatch(ctx, &step)),
            decode_entry,
        ) {
            return r;
        }

        match backend(fs, first_id).lookup(ctx, first_parent, name) {
            Ok(entry) => {
                notify_observers(&fs.hooks, |h| {
                    h.after_dispatch(
                        hook_ctx,
                        &step,
                        &StepResult::Entry(super::hooks::copy_entry(&entry)),
                    );
                });
                return register(fs, ctx, entry, parent, name_bytes, first_id);
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                notify_observers(&fs.hooks, |h| {
                    h.after_dispatch(
                        hook_ctx,
                        &step,
                        &StepResult::Err(io::Error::from_raw_os_error(libc::ENOENT)),
                    );
                });
                // Fall through to second backend.
            }
            Err(e) => {
                notify_observers(&fs.hooks, |h| {
                    h.after_dispatch(
                        hook_ctx,
                        &step,
                        &StepResult::Err(io::Error::from_raw_os_error(
                            e.raw_os_error().unwrap_or(libc::EIO),
                        )),
                    );
                });
                return Err(e);
            }
        }
    }

    // Try other backend.
    if second_hidden {
        return Err(platform::enoent());
    }

    if let Some(second_parent) = second_parent {
        let step = DispatchStep {
            backend: second_id,
            op: OpKind::Lookup,
            inode: second_parent,
            handle: None,
        };

        if let std::ops::ControlFlow::Break(r) = handle_hook_decision(
            run_decision_hooks(&fs.hooks, hook_ctx, |h, ctx| h.before_dispatch(ctx, &step)),
            decode_entry,
        ) {
            return r;
        }

        match backend(fs, second_id).lookup(ctx, second_parent, name) {
            Ok(entry) => {
                notify_observers(&fs.hooks, |h| {
                    h.after_dispatch(
                        hook_ctx,
                        &step,
                        &StepResult::Entry(super::hooks::copy_entry(&entry)),
                    );
                });
                return register(fs, ctx, entry, parent, name_bytes, second_id);
            }
            Err(e) => {
                notify_observers(&fs.hooks, |h| {
                    h.after_dispatch(
                        hook_ctx,
                        &step,
                        &StepResult::Err(io::Error::from_raw_os_error(
                            e.raw_os_error().unwrap_or(libc::EIO),
                        )),
                    );
                });
                return Err(e);
            }
        }
    }

    Err(platform::enoent())
}

/// Execute single-backend lookup (for BackendAOnly-style policies).
fn execute_single_backend_lookup(
    fs: &DualFs,
    ctx: Context,
    parent: u64,
    name: &CStr,
    backend_id: BackendId,
    hook_ctx: &mut HookCtx,
) -> io::Result<Entry> {
    let name_bytes = name.to_bytes();

    let parent_inode =
        resolve_backend_inode(&fs.state, parent, backend_id).ok_or_else(platform::enoent)?;

    let step = DispatchStep {
        backend: backend_id,
        op: OpKind::Lookup,
        inode: parent_inode,
        handle: None,
    };

    if let std::ops::ControlFlow::Break(r) = handle_hook_decision(
        run_decision_hooks(&fs.hooks, hook_ctx, |h, ctx| h.before_dispatch(ctx, &step)),
        decode_entry,
    ) {
        return r;
    }

    match backend(fs, backend_id).lookup(ctx, parent_inode, name) {
        Ok(entry) => {
            notify_observers(&fs.hooks, |h| {
                h.after_dispatch(
                    hook_ctx,
                    &step,
                    &StepResult::Entry(super::hooks::copy_entry(&entry)),
                );
            });
            register(fs, ctx, entry, parent, name_bytes, backend_id)
        }
        Err(e) => {
            notify_observers(&fs.hooks, |h| {
                h.after_dispatch(
                    hook_ctx,
                    &step,
                    &StepResult::Err(io::Error::from_raw_os_error(
                        e.raw_os_error().unwrap_or(libc::EIO),
                    )),
                );
            });
            Err(e)
        }
    }
}

/// REGISTER: assign a guest inode for a discovered child backend entry.
pub(crate) fn register(
    fs: &DualFs,
    _ctx: Context,
    child_entry: Entry,
    parent: u64,
    name: &[u8],
    source: BackendId,
) -> io::Result<Entry> {
    let inode_map = fs.state.inode_map(source);

    // Check hardlink dedup.
    {
        let map = inode_map.read().unwrap();
        if let Some(existing) = map.get(&child_entry.inode) {
            let guest_inode = existing.ino;
            let existing_node = Arc::clone(&existing.node);
            drop(map);

            existing_node.lookup_refs.fetch_add(1, Ordering::Relaxed);

            // Record dentry and alias.
            fs.state.dentries.insert(
                parent,
                name,
                DentryTarget {
                    ino: guest_inode,
                    node: existing_node,
                },
            );
            fs.state.add_alias(guest_inode, parent, name);

            // Immediately forget the transient lookup ref.
            backend(fs, source).forget(
                Context {
                    uid: 0,
                    gid: 0,
                    pid: 0,
                },
                child_entry.inode,
                1,
            );

            let mut st = child_entry.attr;
            st.st_ino = guest_inode;

            return Ok(Entry {
                inode: guest_inode,
                generation: 0,
                attr: st,
                attr_flags: 0,
                attr_timeout: fs.cfg.attr_timeout,
                entry_timeout: fs.cfg.entry_timeout,
            });
        }
    }

    // New entry — assign a guest inode.
    let guest_inode = fs.state.next_inode.fetch_add(1, Ordering::Relaxed);
    let kind = FileKind::from_mode(platform::mode_u32(child_entry.attr.st_mode));

    let node = Arc::new(GuestNode::new_single_backend(
        guest_inode,
        kind,
        1,
        parent,
        name.to_vec(),
        source,
        child_entry.inode,
    ));
    let target = DentryTarget {
        ino: guest_inode,
        node: Arc::clone(&node),
    };

    fs.state.nodes.write().unwrap().insert(guest_inode, node);
    inode_map
        .write()
        .unwrap()
        .insert(child_entry.inode, target.clone());
    fs.state.dentries.insert(parent, name, target);
    fs.state.add_alias(guest_inode, parent, name);

    // hooks.after_commit
    notify_observers(&fs.hooks, |h| {
        h.after_commit(&CommitEvent {
            op: OpKind::Lookup,
            guest_inode,
            transition: None,
            dentry_changes: vec![DentryChange::Added {
                parent,
                name: name.to_vec(),
                child: guest_inode,
            }],
        });
    });

    let mut st = child_entry.attr;
    st.st_ino = guest_inode;

    Ok(Entry {
        inode: guest_inode,
        generation: 0,
        attr: st,
        attr_flags: 0,
        attr_timeout: fs.cfg.attr_timeout,
        entry_timeout: fs.cfg.entry_timeout,
    })
}

/// Auto-register a backend entry discovered via readdir.
#[allow(clippy::too_many_arguments)]
pub(crate) fn auto_register_readdir(
    fs: &DualFs,
    ctx: Context,
    backend_inode: u64,
    name: &[u8],
    dtype: u32,
    guest_parent: u64,
    anchor_parent_inode: u64,
    source: BackendId,
) -> Option<DentryTarget> {
    // Skip internal staging directory.
    if guest_parent == ROOT_INODE && name == STAGING_DIR_NAME {
        return None;
    }

    let inode_map = fs.state.inode_map(source);

    // Already known?
    {
        let map = inode_map.read().unwrap();
        if let Some(existing) = map.get(&backend_inode) {
            return Some(existing.clone());
        }
    }

    // Acquire retained child pin via explicit lookup.
    let cname = match std::ffi::CString::new(name) {
        Ok(c) => c,
        Err(_) => return None,
    };
    let _pin_entry = match backend(fs, source).lookup(ctx, anchor_parent_inode, &cname) {
        Ok(e) => e,
        Err(_) => return None,
    };

    let guest_ino = fs.state.next_inode.fetch_add(1, Ordering::Relaxed);
    let kind = FileKind::from_dtype(dtype);

    let node = Arc::new(GuestNode::new_single_backend(
        guest_ino,
        kind,
        0,
        guest_parent,
        name.to_vec(),
        source,
        backend_inode,
    ));
    let target = DentryTarget {
        ino: guest_ino,
        node: Arc::clone(&node),
    };

    fs.state.nodes.write().unwrap().insert(guest_ino, node);
    inode_map
        .write()
        .unwrap()
        .insert(backend_inode, target.clone());
    fs.state.dentries.insert(guest_parent, name, target.clone());
    fs.state.add_alias(guest_ino, guest_parent, name);

    Some(target)
}

/// Forget one guest inode ref-count, evicting if appropriate.
fn forget_one(fs: &DualFs, ino: u64, count: u64) {
    if ino == ROOT_INODE {
        return;
    }

    let node = match fs.state.nodes.read().unwrap().get(&ino).cloned() {
        Some(n) => n,
        None => return,
    };

    // CAS loop to prevent wrapping underflow.
    let new = loop {
        let old = node.lookup_refs.load(Ordering::Relaxed);
        let new = old.saturating_sub(count);
        match node
            .lookup_refs
            .compare_exchange(old, new, Ordering::Release, Ordering::Relaxed)
        {
            Ok(_) => break new,
            Err(_) => continue,
        }
    };

    if new == 0 {
        // Check if no aliases remain.
        let aliases_empty = fs
            .state
            .alias_index
            .read()
            .unwrap()
            .get(&ino)
            .is_none_or(|s| s.is_empty());

        if aliases_empty {
            // Evict: release retained child pins.
            match node.snapshot_state() {
                NodeState::BackendA {
                    backend_a_inode,
                    former_backend_b_inode,
                } => {
                    fs.backend_a.forget(
                        Context {
                            uid: 0,
                            gid: 0,
                            pid: 0,
                        },
                        backend_a_inode,
                        1,
                    );
                    fs.state
                        .backend_a_inode_map
                        .write()
                        .unwrap()
                        .remove(&backend_a_inode);
                    if let Some(sec_ino) = former_backend_b_inode {
                        fs.state
                            .backend_b_inode_map
                            .write()
                            .unwrap()
                            .remove(&sec_ino);
                    }
                }
                NodeState::BackendB {
                    backend_b_inode,
                    former_backend_a_inode,
                } => {
                    fs.backend_b.forget(
                        Context {
                            uid: 0,
                            gid: 0,
                            pid: 0,
                        },
                        backend_b_inode,
                        1,
                    );
                    fs.state
                        .backend_b_inode_map
                        .write()
                        .unwrap()
                        .remove(&backend_b_inode);
                    if let Some(pri_ino) = former_backend_a_inode {
                        fs.state
                            .backend_a_inode_map
                            .write()
                            .unwrap()
                            .remove(&pri_ino);
                    }
                }
                NodeState::MergedDir {
                    backend_a_inode,
                    backend_b_inode,
                } => {
                    fs.backend_a.forget(
                        Context {
                            uid: 0,
                            gid: 0,
                            pid: 0,
                        },
                        backend_a_inode,
                        1,
                    );
                    fs.state
                        .backend_a_inode_map
                        .write()
                        .unwrap()
                        .remove(&backend_a_inode);
                    fs.backend_b.forget(
                        Context {
                            uid: 0,
                            gid: 0,
                            pid: 0,
                        },
                        backend_b_inode,
                        1,
                    );
                    fs.state
                        .backend_b_inode_map
                        .write()
                        .unwrap()
                        .remove(&backend_b_inode);
                }
                NodeState::Root { .. } | NodeState::Init => {
                    // Root and Init are never evicted.
                    return;
                }
            }

            fs.state.nodes.write().unwrap().remove(&ino);
            fs.state.alias_index.write().unwrap().remove(&ino);
        }
    }
}

use crate::DynFileSystem;
