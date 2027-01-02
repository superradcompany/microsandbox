//! Core type definitions for the DualFs backend.
//!
//! Defines guest-visible inode state, handle types, namespace tables,
//! and configuration. DualFs owns no storage — all data lives in child backends.

use std::{
    collections::BTreeMap,
    hash::{BuildHasherDefault, Hasher},
    sync::{
        Arc, Mutex, OnceLock, RwLock,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
    time::Duration,
};

use super::policy::DualDispatchPlan;
use crate::backends::shared::platform;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Root inode number (FUSE convention).
pub(crate) const ROOT_INODE: u64 = 1;

/// Default materialization chunk size (1 MiB).
const DEFAULT_COPY_CHUNK_SIZE: usize = 1024 * 1024;

/// Number of lock stripes for sharded handle, dentry, and whiteout tables (power of two).
const SHARD_COUNT: usize = 64;
const SHARD_MASK: usize = SHARD_COUNT - 1;

/// Multiplicative constant for fast non-cryptographic integer/slice hashing.
const FX_HASH_K: u64 = 0x517cc1b727220a95;

//--------------------------------------------------------------------------------------------------
// Fast Hashing and Sharded Tables
//--------------------------------------------------------------------------------------------------

/// Fast non-cryptographic hasher for internal keys (inodes, handles, filenames).
#[derive(Default)]
pub(crate) struct FxHasher {
    hash: u64,
}

impl FxHasher {
    #[inline]
    fn add_to_hash(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(FX_HASH_K);
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(8);
        for chunk in &mut chunks {
            let word = u64::from_ne_bytes(chunk.try_into().unwrap());
            self.add_to_hash(word);
        }
        let rem = chunks.remainder();
        if rem.len() >= 4 {
            let word = u32::from_ne_bytes(rem[..4].try_into().unwrap());
            self.add_to_hash(word as u64);
            for &b in &rem[4..] {
                self.add_to_hash(b as u64);
            }
        } else {
            for &b in rem {
                self.add_to_hash(b as u64);
            }
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add_to_hash(i as u64);
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add_to_hash(i as u64);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add_to_hash(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add_to_hash(i as u64);
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }
}

/// Fast non-cryptographic `BuildHasher` using [`FxHasher`].
pub(crate) type FxBuildHasher = BuildHasherDefault<FxHasher>;

/// `HashMap` keyed with [`FxHasher`].
pub(crate) type FastHashMap<K, V> = std::collections::HashMap<K, V, FxBuildHasher>;

/// `HashSet` keyed with [`FxHasher`].
pub(crate) type FastHashSet<T> = std::collections::HashSet<T, FxBuildHasher>;

/// Compute a 64-bit hash of a byte slice using [`FxHasher`].
#[inline]
pub(crate) fn fx_hash_bytes(bytes: &[u8]) -> u64 {
    let mut h = FxHasher::default();
    h.write(bytes);
    h.finish()
}

/// Cache-line-aligned map shard to prevent false sharing across cores.
#[repr(align(64))]
struct MapShard<V> {
    map: RwLock<FastHashMap<u64, V>>,
}

/// Sharded concurrent map keyed by `u64` (handles).
pub(crate) struct ShardedMap<V> {
    shards: Box<[MapShard<V>]>,
}

impl<V> ShardedMap<V> {
    /// Create a new empty sharded map with 64 cache-line-aligned shards.
    pub(crate) fn new() -> Self {
        let mut vec = Vec::with_capacity(SHARD_COUNT);
        for _ in 0..SHARD_COUNT {
            vec.push(MapShard {
                map: RwLock::new(FastHashMap::default()),
            });
        }
        Self {
            shards: vec.into_boxed_slice(),
        }
    }

    #[inline]
    fn shard(&self, key: u64) -> &MapShard<V> {
        &self.shards[(key as usize) & SHARD_MASK]
    }

    /// Look up and clone a value by key.
    #[inline]
    pub(crate) fn get(&self, key: &u64) -> Option<V>
    where
        V: Clone,
    {
        self.shard(*key).map.read().unwrap().get(key).cloned()
    }

    /// Insert a key-value pair.
    #[inline]
    pub(crate) fn insert(&self, key: u64, value: V) {
        self.shard(key).map.write().unwrap().insert(key, value);
    }

    /// Remove a key and return its value, if present.
    #[inline]
    pub(crate) fn remove(&self, key: &u64) -> Option<V> {
        self.shard(*key).map.write().unwrap().remove(key)
    }

    /// Remove all entries across all shards.
    pub(crate) fn clear(&self) {
        for shard in &self.shards {
            shard.map.write().unwrap().clear();
        }
    }
}

/// Cached dentry target pairing guest inode with its [`GuestNode`] handle.
///
/// Because a node is only evicted on `forget` once both `lookup_refs == 0` and
/// `alias_index` has no remaining links (i.e. all dentries have been removed),
/// storing `Arc<GuestNode>` here lets `lookup` hits and `readdir` avoid locking the
/// global `nodes` table without extending node lifetime past eviction.
#[derive(Clone)]
pub(crate) struct DentryTarget {
    pub ino: u64,
    pub node: Arc<GuestNode>,
}

/// Cache-line-aligned shard mapping `parent_inode -> (name -> DentryTarget)`.
#[repr(align(64))]
struct DentryShard {
    dirs: RwLock<FastHashMap<u64, FastHashMap<Vec<u8>, DentryTarget>>>,
}

/// Sharded per-directory dentry table.
///
/// Sharding by `parent_inode & (SHARD_COUNT - 1)` gives:
/// - O(1) zero-allocation `(parent, name)` lookups with per-directory stripe isolation
/// - O(1) `has_children(parent)` checks for `rmdir` emptiness validation
/// - O(D_dir) per-directory iteration for merged `readdir`
/// - Deadlock-free atomic cross-directory `RENAME_EXCHANGE` via canonical shard ordering
pub(crate) struct DentryTable {
    shards: Box<[DentryShard]>,
}

impl DentryTable {
    /// Create a new empty sharded dentry table.
    pub(crate) fn new() -> Self {
        let mut vec = Vec::with_capacity(SHARD_COUNT);
        for _ in 0..SHARD_COUNT {
            vec.push(DentryShard {
                dirs: RwLock::new(FastHashMap::default()),
            });
        }
        Self {
            shards: vec.into_boxed_slice(),
        }
    }

    #[inline]
    fn shard_idx(parent: u64) -> usize {
        (parent as usize) & SHARD_MASK
    }

    /// Look up a dentry target by `(parent, name)` without allocating.
    #[inline]
    pub(crate) fn get(&self, parent: u64, name: &[u8]) -> Option<DentryTarget> {
        self.shards[Self::shard_idx(parent)]
            .dirs
            .read()
            .unwrap()
            .get(&parent)
            .and_then(|d| d.get(name).cloned())
    }

    /// Check whether `(parent, name)` is registered without allocating.
    #[inline]
    pub(crate) fn contains(&self, parent: u64, name: &[u8]) -> bool {
        self.shards[Self::shard_idx(parent)]
            .dirs
            .read()
            .unwrap()
            .get(&parent)
            .is_some_and(|d| d.contains_key(name))
    }

    /// Check whether `parent` has any registered dentries in O(1).
    #[inline]
    pub(crate) fn has_children(&self, parent: u64) -> bool {
        self.shards[Self::shard_idx(parent)]
            .dirs
            .read()
            .unwrap()
            .get(&parent)
            .is_some_and(|d| !d.is_empty())
    }

    /// Insert `(parent, name) -> target`.
    #[inline]
    pub(crate) fn insert(&self, parent: u64, name: &[u8], target: DentryTarget) {
        self.shards[Self::shard_idx(parent)]
            .dirs
            .write()
            .unwrap()
            .entry(parent)
            .or_default()
            .insert(name.to_vec(), target);
    }

    /// Remove `(parent, name)`, pruning the parent entry if empty.
    #[inline]
    pub(crate) fn remove(&self, parent: u64, name: &[u8]) -> Option<DentryTarget> {
        let mut dirs = self.shards[Self::shard_idx(parent)].dirs.write().unwrap();
        let removed = dirs.get_mut(&parent).and_then(|d| d.remove(name));
        if removed.is_some() && dirs.get(&parent).is_some_and(|d| d.is_empty()) {
            dirs.remove(&parent);
        }
        removed
    }

    /// Visit every registered dentry under `parent` in O(D_dir).
    pub(crate) fn for_each_in_dir(&self, parent: u64, mut f: impl FnMut(&[u8], &DentryTarget)) {
        let dirs = self.shards[Self::shard_idx(parent)].dirs.read().unwrap();
        if let Some(d) = dirs.get(&parent) {
            for (name, target) in d {
                f(name, target);
            }
        }
    }

    /// Atomically swap `(olddir, oldname)` and `(newdir, newname)` for `RENAME_EXCHANGE`.
    ///
    /// Acquires shard write locks in canonical index order so concurrent cross-directory
    /// exchanges cannot deadlock.
    pub(crate) fn exchange(
        &self,
        olddir: u64,
        oldname: &[u8],
        newdir: u64,
        newname: &[u8],
        source_target: DentryTarget,
        dest_target: DentryTarget,
    ) {
        let s1 = Self::shard_idx(olddir);
        let s2 = Self::shard_idx(newdir);
        if s1 == s2 {
            let mut dirs = self.shards[s1].dirs.write().unwrap();
            dirs.entry(olddir)
                .or_default()
                .insert(oldname.to_vec(), dest_target);
            dirs.entry(newdir)
                .or_default()
                .insert(newname.to_vec(), source_target);
            return;
        }

        let (first_idx, second_idx) = if s1 < s2 { (s1, s2) } else { (s2, s1) };
        let mut first_guard = self.shards[first_idx].dirs.write().unwrap();
        let mut second_guard = self.shards[second_idx].dirs.write().unwrap();
        let (old_dirs, new_dirs) = if s1 < s2 {
            (&mut *first_guard, &mut *second_guard)
        } else {
            (&mut *second_guard, &mut *first_guard)
        };
        old_dirs
            .entry(olddir)
            .or_default()
            .insert(oldname.to_vec(), dest_target);
        new_dirs
            .entry(newdir)
            .or_default()
            .insert(newname.to_vec(), source_target);
    }
}

/// Per-directory whiteout and opaque state for both child backends.
#[derive(Debug, Clone, Default)]
pub(crate) struct DirWhiteouts {
    by_backend: [FastHashSet<Vec<u8>>; 2],
    opaque: [bool; 2],
}

impl DirWhiteouts {
    /// Check whether `name` is hidden for `backend` without allocating.
    #[inline]
    pub(crate) fn is_whited_out(&self, name: &[u8], backend: BackendId) -> bool {
        let set = &self.by_backend[backend.index()];
        !set.is_empty() && set.contains(name)
    }

    /// Check whether this directory is opaque against `backend`.
    #[inline]
    pub(crate) fn is_opaque(&self, backend: BackendId) -> bool {
        self.opaque[backend.index()]
    }

    /// Return true if no whiteouts or opaque flags remain.
    #[inline]
    fn is_empty(&self) -> bool {
        self.by_backend[0].is_empty()
            && self.by_backend[1].is_empty()
            && !self.opaque[0]
            && !self.opaque[1]
    }
}

/// Cache-line-aligned shard for per-directory whiteout and opaque state.
#[repr(align(64))]
struct WhiteoutShard {
    dirs: RwLock<FastHashMap<u64, Arc<DirWhiteouts>>>,
}

/// Sharded per-directory whiteout and opaque directory table.
pub(crate) struct WhiteoutTable {
    shards: Box<[WhiteoutShard]>,
}

impl WhiteoutTable {
    /// Create a new empty sharded whiteout table.
    pub(crate) fn new() -> Self {
        let mut vec = Vec::with_capacity(SHARD_COUNT);
        for _ in 0..SHARD_COUNT {
            vec.push(WhiteoutShard {
                dirs: RwLock::new(FastHashMap::default()),
            });
        }
        Self {
            shards: vec.into_boxed_slice(),
        }
    }

    #[inline]
    fn shard_idx(parent: u64) -> usize {
        (parent as usize) & SHARD_MASK
    }

    /// Check whether `(parent, name)` is whited out on `backend` without allocating.
    #[inline]
    pub(crate) fn is_whited_out(&self, parent: u64, name: &[u8], backend: BackendId) -> bool {
        self.shards[Self::shard_idx(parent)]
            .dirs
            .read()
            .unwrap()
            .get(&parent)
            .is_some_and(|d| d.is_whited_out(name, backend))
    }

    /// Check whether `dir_inode` is opaque against `backend`.
    #[inline]
    pub(crate) fn is_opaque(&self, dir_inode: u64, backend: BackendId) -> bool {
        self.shards[Self::shard_idx(dir_inode)]
            .dirs
            .read()
            .unwrap()
            .get(&dir_inode)
            .is_some_and(|d| d.is_opaque(backend))
    }

    /// Return `(first_hidden, second_hidden)` under a single shard read guard without
    /// cloning an `Arc`.
    #[inline]
    pub(crate) fn dir_hidden_flags(
        &self,
        parent: u64,
        name: &[u8],
        first_id: BackendId,
        second_id: BackendId,
    ) -> (bool, bool) {
        let dirs = self.shards[Self::shard_idx(parent)].dirs.read().unwrap();
        match dirs.get(&parent) {
            Some(d) => (
                d.is_whited_out(name, first_id) || d.is_opaque(first_id),
                d.is_whited_out(name, second_id) || d.is_opaque(second_id),
            ),
            None => (false, false),
        }
    }

    /// Snapshot the whiteout/opaque state for `parent` so callers can release
    /// the table lock before performing child backend I/O.
    #[inline]
    pub(crate) fn snapshot_dir(&self, parent: u64) -> Option<Arc<DirWhiteouts>> {
        self.shards[Self::shard_idx(parent)]
            .dirs
            .read()
            .unwrap()
            .get(&parent)
            .cloned()
    }

    /// Record a whiteout for `(parent, name, hidden_backend)`.
    pub(crate) fn insert(&self, parent: u64, name: &[u8], hidden_backend: BackendId) {
        let mut dirs = self.shards[Self::shard_idx(parent)].dirs.write().unwrap();
        let entry = dirs
            .entry(parent)
            .or_insert_with(|| Arc::new(DirWhiteouts::default()));
        Arc::make_mut(entry).by_backend[hidden_backend.index()].insert(name.to_vec());
    }

    /// Clear a whiteout for `(parent, name, hidden_backend)`, pruning empty directory state.
    pub(crate) fn remove(&self, parent: u64, name: &[u8], hidden_backend: BackendId) {
        let mut dirs = self.shards[Self::shard_idx(parent)].dirs.write().unwrap();
        let mut now_empty = false;
        if let Some(entry) = dirs.get_mut(&parent) {
            let state = Arc::make_mut(entry);
            state.by_backend[hidden_backend.index()].remove(name);
            now_empty = state.is_empty();
        }
        if now_empty {
            dirs.remove(&parent);
        }
    }

    /// Mark `dir_inode` opaque against `hidden_backend`.
    pub(crate) fn set_opaque(&self, dir_inode: u64, hidden_backend: BackendId) {
        let mut dirs = self.shards[Self::shard_idx(dir_inode)]
            .dirs
            .write()
            .unwrap();
        let entry = dirs
            .entry(dir_inode)
            .or_insert_with(|| Arc::new(DirWhiteouts::default()));
        Arc::make_mut(entry).opaque[hidden_backend.index()] = true;
    }
}

/// Compact alias set for a guest inode.
///
/// Most guest inodes have a single `(parent, name)` link; storing that inline avoids
/// allocating a nested `BTreeSet` per inode while seamlessly promoting to a `Vec`
/// for hardlinks.
#[derive(Debug, Clone)]
pub(crate) enum AliasSet {
    One(u64, Vec<u8>),
    Many(Vec<(u64, Vec<u8>)>),
}

impl AliasSet {
    #[inline]
    pub(crate) fn new(parent: u64, name: Vec<u8>) -> Self {
        AliasSet::One(parent, name)
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        matches!(self, AliasSet::Many(v) if v.is_empty())
    }

    #[inline]
    pub(crate) fn first(&self) -> Option<(u64, &[u8])> {
        match self {
            AliasSet::One(p, n) => Some((*p, n.as_slice())),
            AliasSet::Many(v) => v.first().map(|(p, n)| (*p, n.as_slice())),
        }
    }

    #[inline]
    pub(crate) fn first_cloned(&self) -> Option<(u64, Vec<u8>)> {
        match self {
            AliasSet::One(p, n) => Some((*p, n.clone())),
            AliasSet::Many(v) => v.first().cloned(),
        }
    }

    pub(crate) fn insert(&mut self, parent: u64, name: &[u8]) {
        match self {
            AliasSet::One(p, n) => {
                if *p == parent && n.as_slice() == name {
                    return;
                }
                let first = (*p, std::mem::take(n));
                *self = AliasSet::Many(vec![first, (parent, name.to_vec())]);
            }
            AliasSet::Many(v) => {
                if !v.iter().any(|(p, n)| *p == parent && n.as_slice() == name) {
                    v.push((parent, name.to_vec()));
                }
            }
        }
    }

    /// Remove `(parent, name)`. Returns `true` if the set is now empty.
    pub(crate) fn remove(&mut self, parent: u64, name: &[u8]) -> bool {
        match self {
            AliasSet::One(p, n) => *p == parent && n.as_slice() == name,
            AliasSet::Many(v) => {
                if let Some(pos) = v
                    .iter()
                    .position(|(p, n)| *p == parent && n.as_slice() == name)
                {
                    v.swap_remove(pos);
                    v.is_empty()
                } else {
                    false
                }
            }
        }
    }

    /// Replace `(old_parent, old_name)` with `(new_parent, new_name)` in place.
    pub(crate) fn replace(
        &mut self,
        old_parent: u64,
        old_name: &[u8],
        new_parent: u64,
        new_name: &[u8],
    ) {
        match self {
            AliasSet::One(p, n) => {
                if *p == old_parent && n.as_slice() == old_name {
                    *p = new_parent;
                    n.clear();
                    n.extend_from_slice(new_name);
                } else {
                    self.insert(new_parent, new_name);
                }
            }
            AliasSet::Many(v) => {
                if let Some(pos) = v
                    .iter()
                    .position(|(p, n)| *p == old_parent && n.as_slice() == old_name)
                {
                    if let Some(dup_pos) = v
                        .iter()
                        .position(|(p, n)| *p == new_parent && n.as_slice() == new_name)
                    {
                        if dup_pos != pos {
                            v.swap_remove(pos);
                        }
                    } else {
                        v[pos].0 = new_parent;
                        v[pos].1.clear();
                        v[pos].1.extend_from_slice(new_name);
                    }
                } else {
                    self.insert(new_parent, new_name);
                }
            }
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Identifies one of the two child backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BackendId {
    /// The first backend slot.
    BackendA,
    /// The second backend slot.
    BackendB,
}

/// Atomic storage for a `BackendId` value.
pub(crate) struct AtomicBackendId(AtomicU8);

/// File type cached from child stat on first discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum FileKind {
    RegularFile,
    Directory,
    Symlink,
    /// FIFO, socket, block device, char device.
    Special,
}

/// Node state discriminant values stored in [`GuestNode::state_kind`].
const STATE_INIT: u8 = 0;
const STATE_ROOT: u8 = 1;
const STATE_BACKEND_A: u8 = 2;
const STATE_BACKEND_B: u8 = 3;
const STATE_MERGED_DIR: u8 = 4;

/// A guest-visible filesystem object tracked by DualFs.
///
/// The core owns the guest identity; child backends own the storage.
/// Hot backend-mapping fields are stored as atomics so `lookup`, `getattr`,
/// `readdir`, and `readdirplus` can inspect node placement without acquiring
/// a per-node `RwLock`. State transitions are serialized by `copy_up_lock`.
#[repr(C)]
#[allow(dead_code)]
pub(crate) struct GuestNode {
    /// Synthetic FUSE inode number.
    pub guest_inode: u64,

    /// FUSE lookup reference count.
    pub lookup_refs: AtomicU64,

    /// Stable guest alias for reverse lookup (used by materialization).
    pub anchor_parent: AtomicU64,

    /// Child inode on backend_a (`0` if absent).
    backend_a: AtomicU64,

    /// Child inode on backend_b (`0` if absent).
    backend_b: AtomicU64,

    /// File type (cached from child stat on first discovery).
    pub kind: FileKind,

    /// Discriminant matching [`NodeState`].
    state_kind: AtomicU8,

    /// Which backend currently supplies authoritative metadata.
    pub metadata_backend: AtomicBackendId,

    /// Former backend_b inode retained for hardlink dedup after materialization to A.
    former_backend_b: AtomicU64,

    /// Former backend_a inode retained for hardlink dedup after materialization to B.
    former_backend_a: AtomicU64,

    /// Stable name for the anchor alias.
    pub anchor_name: RwLock<Vec<u8>>,

    /// Serializes materialization and state transitions of this node.
    pub copy_up_lock: Mutex<()>,
}

impl GuestNode {
    /// Construct the synthetic root node.
    pub(crate) fn new_root(backend_a_root: u64, backend_b_root: u64) -> Self {
        Self {
            guest_inode: ROOT_INODE,
            lookup_refs: AtomicU64::new(u64::MAX / 2),
            anchor_parent: AtomicU64::new(ROOT_INODE),
            backend_a: AtomicU64::new(backend_a_root),
            backend_b: AtomicU64::new(backend_b_root),
            kind: FileKind::Directory,
            state_kind: AtomicU8::new(STATE_ROOT),
            metadata_backend: AtomicBackendId::new(BackendId::BackendA),
            former_backend_b: AtomicU64::new(0),
            former_backend_a: AtomicU64::new(0),
            anchor_name: RwLock::new(Vec::new()),
            copy_up_lock: Mutex::new(()),
        }
    }

    /// Construct the virtual `init.krun` node.
    pub(crate) fn new_init(name: Vec<u8>) -> Self {
        Self {
            guest_inode: crate::backends::shared::init_binary::INIT_INODE,
            lookup_refs: AtomicU64::new(u64::MAX / 2),
            anchor_parent: AtomicU64::new(ROOT_INODE),
            backend_a: AtomicU64::new(0),
            backend_b: AtomicU64::new(0),
            kind: FileKind::RegularFile,
            state_kind: AtomicU8::new(STATE_INIT),
            metadata_backend: AtomicBackendId::new(BackendId::BackendA),
            former_backend_b: AtomicU64::new(0),
            former_backend_a: AtomicU64::new(0),
            anchor_name: RwLock::new(name),
            copy_up_lock: Mutex::new(()),
        }
    }

    /// Construct a single-backend guest node.
    pub(crate) fn new_single_backend(
        guest_inode: u64,
        kind: FileKind,
        lookup_refs: u64,
        parent: u64,
        name: Vec<u8>,
        backend: BackendId,
        child_inode: u64,
    ) -> Self {
        let (backend_a, backend_b, state_kind) = match backend {
            BackendId::BackendA => (child_inode, 0, STATE_BACKEND_A),
            BackendId::BackendB => (0, child_inode, STATE_BACKEND_B),
        };
        Self {
            guest_inode,
            lookup_refs: AtomicU64::new(lookup_refs),
            anchor_parent: AtomicU64::new(parent),
            backend_a: AtomicU64::new(backend_a),
            backend_b: AtomicU64::new(backend_b),
            kind,
            state_kind: AtomicU8::new(state_kind),
            metadata_backend: AtomicBackendId::new(backend),
            former_backend_b: AtomicU64::new(0),
            former_backend_a: AtomicU64::new(0),
            anchor_name: RwLock::new(name),
            copy_up_lock: Mutex::new(()),
        }
    }

    /// Resolve the child backend inode for a given backend without locking.
    #[inline]
    pub(crate) fn backend_inode(&self, backend: BackendId) -> Option<u64> {
        let val = match backend {
            BackendId::BackendA => self.backend_a.load(Ordering::Acquire),
            BackendId::BackendB => self.backend_b.load(Ordering::Acquire),
        };
        (val != 0).then_some(val)
    }

    /// Resolve the active backend and child inode for read-only dispatch without locking.
    #[inline]
    pub(crate) fn resolve_active_backend(&self) -> (BackendId, u64) {
        let (backend, inode) = match self.state_kind.load(Ordering::Acquire) {
            STATE_BACKEND_A => (BackendId::BackendA, self.backend_a.load(Ordering::Acquire)),
            STATE_BACKEND_B => (BackendId::BackendB, self.backend_b.load(Ordering::Acquire)),
            STATE_ROOT | STATE_MERGED_DIR => {
                if self.metadata_backend.load(Ordering::Acquire) == BackendId::BackendB {
                    (BackendId::BackendB, self.backend_b.load(Ordering::Acquire))
                } else {
                    (BackendId::BackendA, self.backend_a.load(Ordering::Acquire))
                }
            }
            _ => unreachable!("INIT_INODE handled by caller"),
        };
        if inode != 0 {
            return (backend, inode);
        }
        self.resolve_active_backend_slow()
    }

    #[cold]
    fn resolve_active_backend_slow(&self) -> (BackendId, u64) {
        let _lock = self.copy_up_lock.lock().unwrap();
        match self.state_kind.load(Ordering::Acquire) {
            STATE_BACKEND_A => (BackendId::BackendA, self.backend_a.load(Ordering::Relaxed)),
            STATE_BACKEND_B => (BackendId::BackendB, self.backend_b.load(Ordering::Relaxed)),
            STATE_ROOT | STATE_MERGED_DIR => {
                if self.metadata_backend.load(Ordering::Acquire) == BackendId::BackendB {
                    (BackendId::BackendB, self.backend_b.load(Ordering::Relaxed))
                } else {
                    (BackendId::BackendA, self.backend_a.load(Ordering::Relaxed))
                }
            }
            _ => unreachable!("INIT_INODE handled by caller"),
        }
    }

    /// Return the single active backend for a single-backed node without locking.
    #[inline]
    pub(crate) fn current_backend(&self) -> Option<BackendId> {
        match self.state_kind.load(Ordering::Acquire) {
            STATE_BACKEND_A => Some(BackendId::BackendA),
            STATE_BACKEND_B => Some(BackendId::BackendB),
            _ => None,
        }
    }

    /// Check if this node is a pure single-backed directory on `backend`.
    #[inline]
    pub(crate) fn is_pure_on(&self, backend: BackendId) -> bool {
        matches!(
            (self.state_kind.load(Ordering::Acquire), backend),
            (STATE_BACKEND_A, BackendId::BackendA) | (STATE_BACKEND_B, BackendId::BackendB)
        )
    }

    /// Check if this node is present on `backend` or merged (for dentry readdir filtering).
    #[inline]
    pub(crate) fn is_present_on(&self, backend: BackendId) -> bool {
        matches!(
            (self.state_kind.load(Ordering::Acquire), backend),
            (STATE_BACKEND_A, BackendId::BackendA)
                | (STATE_BACKEND_B, BackendId::BackendB)
                | (STATE_MERGED_DIR, _)
        )
    }

    /// Reconstruct a [`NodeState`] snapshot without locking.
    #[inline]
    pub(crate) fn snapshot_state(&self) -> NodeState {
        match self.state_kind.load(Ordering::Acquire) {
            STATE_ROOT => NodeState::Root {
                backend_a_root: self.backend_a.load(Ordering::Acquire),
                backend_b_root: self.backend_b.load(Ordering::Acquire),
            },
            STATE_BACKEND_A => {
                let backend_a_inode = self.backend_a.load(Ordering::Acquire);
                if backend_a_inode == 0 {
                    return self.snapshot_state_slow();
                }
                NodeState::BackendA {
                    backend_a_inode,
                    former_backend_b_inode: {
                        let v = self.former_backend_b.load(Ordering::Relaxed);
                        (v != 0).then_some(v)
                    },
                }
            }
            STATE_BACKEND_B => {
                let backend_b_inode = self.backend_b.load(Ordering::Acquire);
                if backend_b_inode == 0 {
                    return self.snapshot_state_slow();
                }
                NodeState::BackendB {
                    backend_b_inode,
                    former_backend_a_inode: {
                        let v = self.former_backend_a.load(Ordering::Relaxed);
                        (v != 0).then_some(v)
                    },
                }
            }
            STATE_MERGED_DIR => {
                let backend_a_inode = self.backend_a.load(Ordering::Acquire);
                let backend_b_inode = self.backend_b.load(Ordering::Acquire);
                if backend_a_inode == 0 || backend_b_inode == 0 {
                    return self.snapshot_state_slow();
                }
                NodeState::MergedDir {
                    backend_a_inode,
                    backend_b_inode,
                }
            }
            _ => NodeState::Init,
        }
    }

    #[cold]
    fn snapshot_state_slow(&self) -> NodeState {
        let _lock = self.copy_up_lock.lock().unwrap();
        match self.state_kind.load(Ordering::Acquire) {
            STATE_ROOT => NodeState::Root {
                backend_a_root: self.backend_a.load(Ordering::Relaxed),
                backend_b_root: self.backend_b.load(Ordering::Relaxed),
            },
            STATE_BACKEND_A => NodeState::BackendA {
                backend_a_inode: self.backend_a.load(Ordering::Relaxed),
                former_backend_b_inode: {
                    let v = self.former_backend_b.load(Ordering::Relaxed);
                    (v != 0).then_some(v)
                },
            },
            STATE_BACKEND_B => NodeState::BackendB {
                backend_b_inode: self.backend_b.load(Ordering::Relaxed),
                former_backend_a_inode: {
                    let v = self.former_backend_a.load(Ordering::Relaxed);
                    (v != 0).then_some(v)
                },
            },
            STATE_MERGED_DIR => NodeState::MergedDir {
                backend_a_inode: self.backend_a.load(Ordering::Relaxed),
                backend_b_inode: self.backend_b.load(Ordering::Relaxed),
            },
            _ => NodeState::Init,
        }
    }

    /// Transition a materialized non-directory node from `source` to `target` (caller holds `copy_up_lock`).
    pub(crate) fn transition_to_backend(
        &self,
        source: BackendId,
        source_inode: u64,
        target: BackendId,
        target_inode: u64,
    ) {
        // Publish the new backend slot and metadata authority before exposing the new
        // `state_kind`, and clear the old backend slot last. Concurrent readers that
        // observed the previous `state_kind` and then read `0` from the cleared slot
        // fall back to `copy_up_lock` and observe the published target state.
        match (source, target) {
            (BackendId::BackendB, BackendId::BackendA) => {
                self.former_backend_b.store(source_inode, Ordering::Relaxed);
                self.backend_a.store(target_inode, Ordering::Release);
                self.metadata_backend.store(target, Ordering::Release);
                self.state_kind.store(STATE_BACKEND_A, Ordering::Release);
                self.backend_b.store(0, Ordering::Release);
            }
            (BackendId::BackendA, BackendId::BackendB) => {
                self.former_backend_a.store(source_inode, Ordering::Relaxed);
                self.backend_b.store(target_inode, Ordering::Release);
                self.metadata_backend.store(target, Ordering::Release);
                self.state_kind.store(STATE_BACKEND_B, Ordering::Release);
                self.backend_a.store(0, Ordering::Release);
            }
            _ => unreachable!("materialization requires opposite backends"),
        }
    }

    /// Promote a single-backend directory to a merged directory (caller holds `copy_up_lock`).
    pub(crate) fn promote_to_merged(
        &self,
        source_backend: BackendId,
        source_inode: u64,
        target: BackendId,
        target_inode: u64,
    ) {
        match (target, source_backend) {
            (BackendId::BackendA, BackendId::BackendB) => {
                self.backend_a.store(target_inode, Ordering::Release);
                self.backend_b.store(source_inode, Ordering::Relaxed);
            }
            (BackendId::BackendB, BackendId::BackendA) => {
                self.backend_a.store(source_inode, Ordering::Relaxed);
                self.backend_b.store(target_inode, Ordering::Release);
            }
            _ => unreachable!("promotion requires opposite backends"),
        }
        self.metadata_backend.store(target, Ordering::Release);
        self.state_kind.store(STATE_MERGED_DIR, Ordering::Release);
    }
}

/// Tracks which child backend(s) back a guest-visible object.
#[derive(Debug, Clone)]
#[allow(missing_docs)]
pub enum NodeState {
    /// The synthetic DualFs root directory.
    Root {
        backend_a_root: u64,
        backend_b_root: u64,
    },

    /// Entry lives exclusively in backend_a.
    BackendA {
        backend_a_inode: u64,
        /// If materialized from backend_b, the original backend_b inode.
        former_backend_b_inode: Option<u64>,
    },

    /// Entry lives exclusively in backend_b.
    BackendB {
        backend_b_inode: u64,
        /// If materialized from backend_a, the original backend_a inode.
        former_backend_a_inode: Option<u64>,
    },

    /// Directory exists in both backends (for readdir merging).
    MergedDir {
        backend_a_inode: u64,
        backend_b_inode: u64,
    },

    /// The virtual init.krun binary.
    Init,
}

/// File handle for regular files.
#[derive(Debug)]
#[allow(dead_code)]
pub(crate) enum DualHandle {
    /// Handle to a backend_a file.
    BackendA {
        guest_inode: u64,
        backend_a_inode: u64,
        backend_a_handle: u64,
    },
    /// Handle to a backend_b file.
    BackendB {
        guest_inode: u64,
        backend_b_inode: u64,
        backend_b_handle: u64,
    },
}

/// Directory handle.
///
/// Cache-line aligned so `Arc<DualDirHandle>` refcount updates (`strong`/`weak`)
/// never false-share with `snapshot` reads across concurrently allocated handles.
#[repr(C, align(64))]
pub(crate) struct DualDirHandle {
    /// Guest inode this handle refers to.
    pub guest_inode: u64,
    /// Backend_a inode (if dir has backend_a presence).
    pub backend_a_inode: Option<u64>,
    /// Backend_b inode (if dir has backend_b presence).
    pub backend_b_inode: Option<u64>,
    /// Readdir plan chosen at opendir time.
    pub readdir_plan: DualDispatchPlan,
    /// Merged snapshot, initialized once under `init_lock` and read lock-free thereafter.
    pub snapshot: OnceLock<Arc<DirSnapshot>>,
    /// Serializes cold snapshot initialization without penalizing warm concurrent reads.
    pub init_lock: Mutex<()>,
}

/// Point-in-time snapshot of a directory's merged entries.
pub(crate) struct DirSnapshot {
    pub entries: Vec<MergedDirEntry>,
    pub names: Vec<u8>,
}

impl DirSnapshot {
    /// Create an empty snapshot with pre-allocated capacity.
    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self {
            entries: Vec::with_capacity(cap),
            names: Vec::with_capacity(cap.saturating_mul(16)),
        }
    }

    /// Append an entry name to the contiguous arena and push a [`MergedDirEntry`].
    /// Returns the `(name_offset, name_len)` range into `self.names`.
    #[inline]
    pub(crate) fn push_entry(
        &mut self,
        name: &[u8],
        inode: u64,
        offset: u64,
        file_type: u32,
    ) -> (u32, u32) {
        let name_offset = self.names.len() as u32;
        self.names.extend_from_slice(name);
        let name_len = name.len() as u32;
        self.entries.push(MergedDirEntry {
            inode,
            offset,
            file_type,
            name_offset,
            name_len,
        });
        (name_offset, name_len)
    }

    /// Return the starting slice index for entries strictly after `offset` in O(1).
    #[inline]
    pub(crate) fn entries_after_index(&self, offset: u64) -> usize {
        if offset == 0 {
            0
        } else {
            (offset as usize).min(self.entries.len())
        }
    }

    /// Return the subslice of entries strictly after `offset`.
    #[inline]
    pub(crate) fn entries_after(&self, offset: u64) -> &[MergedDirEntry] {
        &self.entries[self.entries_after_index(offset)..]
    }

    /// Return the name bytes for an entry.
    #[inline]
    pub(crate) fn entry_name(&self, entry: &MergedDirEntry) -> &[u8] {
        let start = entry.name_offset as usize;
        &self.names[start..start + entry.name_len as usize]
    }
}

/// A single entry in a merged directory snapshot.
pub(crate) struct MergedDirEntry {
    /// Offset into [`DirSnapshot::names`].
    pub name_offset: u32,
    /// Length in [`DirSnapshot::names`].
    pub name_len: u32,
    /// d_type value.
    pub file_type: u32,
    /// Stable guest inode.
    pub inode: u64,
    /// 1-based monotonically increasing offset.
    pub offset: u64,
}

/// All mutable namespace state for DualFs.
pub(crate) struct DualState {
    /// Pinned root node for lock-free root-directory checks.
    pub root_node: OnceLock<Arc<GuestNode>>,

    /// Node table: guest inode -> GuestNode.
    pub nodes: RwLock<FastHashMap<u64, Arc<GuestNode>>>,

    /// Sharded per-directory dentry table: `(parent_inode, name) -> DentryTarget`.
    pub dentries: DentryTable,

    /// Reverse dentry index: `guest_inode -> AliasSet`.
    pub alias_index: RwLock<FastHashMap<u64, AliasSet>>,

    /// Backend_a inode -> guest target dedup map.
    pub backend_a_inode_map: RwLock<FastHashMap<u64, DentryTarget>>,

    /// Backend_b inode -> guest target dedup map.
    pub backend_b_inode_map: RwLock<FastHashMap<u64, DentryTarget>>,

    /// Sharded per-directory whiteout and opaque directory state.
    pub whiteouts: WhiteoutTable,

    /// Next guest inode number.
    pub next_inode: AtomicU64,

    /// Sharded file handle table.
    pub file_handles: ShardedMap<Arc<DualHandle>>,

    /// Sharded directory handle table.
    pub dir_handles: ShardedMap<Arc<DualDirHandle>>,

    /// Hidden per-backend staging directories for materialization.
    pub staging_dirs: RwLock<BTreeMap<BackendId, u64>>,

    /// Next handle number.
    pub next_handle: AtomicU64,

    /// Whether writeback caching is negotiated.
    pub writeback: AtomicBool,
}

/// Cache policy for FUSE caching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CachePolicy {
    /// Never cache.
    Never,
    /// Cache based on FUSE defaults.
    #[default]
    Auto,
    /// Always cache.
    Always,
}

/// Configuration for DualFs.
pub struct DualFsConfig {
    /// FUSE entry cache timeout.
    pub entry_timeout: Duration,
    /// FUSE attribute cache timeout.
    pub attr_timeout: Duration,
    /// Cache policy.
    pub cache_policy: CachePolicy,
    /// Enable writeback caching.
    pub writeback: bool,
    /// Chunk size for materialization data streaming.
    pub copy_chunk_size: usize,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl AtomicBackendId {
    pub(crate) fn new(id: BackendId) -> Self {
        AtomicBackendId(AtomicU8::new(id.to_u8()))
    }

    pub(crate) fn load(&self, ordering: Ordering) -> BackendId {
        BackendId::from_u8(self.0.load(ordering))
    }

    pub(crate) fn store(&self, id: BackendId, ordering: Ordering) {
        self.0.store(id.to_u8(), ordering);
    }
}

impl BackendId {
    fn to_u8(self) -> u8 {
        match self {
            BackendId::BackendA => 0,
            BackendId::BackendB => 1,
        }
    }

    fn from_u8(v: u8) -> Self {
        match v {
            0 => BackendId::BackendA,
            _ => BackendId::BackendB,
        }
    }

    /// Return the array index for this backend (`0` for A, `1` for B).
    #[inline]
    pub(crate) fn index(self) -> usize {
        self.to_u8() as usize
    }

    /// Return the other backend.
    pub(crate) fn other(self) -> Self {
        match self {
            BackendId::BackendA => BackendId::BackendB,
            BackendId::BackendB => BackendId::BackendA,
        }
    }
}

impl DualHandle {
    /// Return which backend this handle is bound to.
    pub(crate) fn backend_id(&self) -> BackendId {
        match self {
            DualHandle::BackendA { .. } => BackendId::BackendA,
            DualHandle::BackendB { .. } => BackendId::BackendB,
        }
    }

    /// Return the guest inode for this handle.
    #[allow(dead_code)]
    pub(crate) fn guest_inode(&self) -> u64 {
        match self {
            DualHandle::BackendA { guest_inode, .. } | DualHandle::BackendB { guest_inode, .. } => {
                *guest_inode
            }
        }
    }

    /// Return the child backend inode for this handle.
    pub(crate) fn child_inode(&self) -> u64 {
        match self {
            DualHandle::BackendA {
                backend_a_inode, ..
            } => *backend_a_inode,
            DualHandle::BackendB {
                backend_b_inode, ..
            } => *backend_b_inode,
        }
    }

    /// Return the child backend handle for this handle.
    pub(crate) fn child_handle(&self) -> u64 {
        match self {
            DualHandle::BackendA {
                backend_a_handle, ..
            } => *backend_a_handle,
            DualHandle::BackendB {
                backend_b_handle, ..
            } => *backend_b_handle,
        }
    }
}

impl DualState {
    /// Create a new empty DualState.
    pub(crate) fn new() -> Self {
        DualState {
            root_node: OnceLock::new(),
            nodes: RwLock::new(FastHashMap::default()),
            dentries: DentryTable::new(),
            alias_index: RwLock::new(FastHashMap::default()),
            backend_a_inode_map: RwLock::new(FastHashMap::default()),
            backend_b_inode_map: RwLock::new(FastHashMap::default()),
            whiteouts: WhiteoutTable::new(),
            next_inode: AtomicU64::new(3), // 1=root, 2=init
            file_handles: ShardedMap::new(),
            dir_handles: ShardedMap::new(),
            staging_dirs: RwLock::new(BTreeMap::new()),
            next_handle: AtomicU64::new(1), // 0=init handle
            writeback: AtomicBool::new(false),
        }
    }

    /// Get the inode map for a given backend.
    pub(crate) fn inode_map(&self, backend: BackendId) -> &RwLock<FastHashMap<u64, DentryTarget>> {
        match backend {
            BackendId::BackendA => &self.backend_a_inode_map,
            BackendId::BackendB => &self.backend_b_inode_map,
        }
    }

    /// Check if a name is hidden for a specific backend.
    #[inline]
    pub(crate) fn is_whited_out(
        &self,
        parent: u64,
        name: &[u8],
        hidden_backend: BackendId,
    ) -> bool {
        self.whiteouts.is_whited_out(parent, name, hidden_backend)
    }

    /// Check if a directory is opaque against a specific backend.
    #[inline]
    pub(crate) fn is_opaque(&self, dir_inode: u64, hidden_backend: BackendId) -> bool {
        self.whiteouts.is_opaque(dir_inode, hidden_backend)
    }

    /// Record an alias `(parent, name)` for `guest_inode`.
    #[inline]
    pub(crate) fn add_alias(&self, guest_inode: u64, parent: u64, name: &[u8]) {
        let mut alias = self.alias_index.write().unwrap();
        match alias.get_mut(&guest_inode) {
            Some(set) => set.insert(parent, name),
            None => {
                alias.insert(guest_inode, AliasSet::new(parent, name.to_vec()));
            }
        }
    }

    /// Remove an alias `(parent, name)` for `guest_inode`, pruning the entry if empty.
    #[inline]
    pub(crate) fn remove_alias(&self, guest_inode: u64, parent: u64, name: &[u8]) {
        let mut alias = self.alias_index.write().unwrap();
        let empty = if let Some(set) = alias.get_mut(&guest_inode) {
            set.remove(parent, name)
        } else {
            false
        };
        if empty {
            alias.remove(&guest_inode);
        }
    }
}

impl FileKind {
    /// Convert from stat st_mode to FileKind.
    pub(crate) fn from_mode(mode: u32) -> Self {
        let fmt = mode & platform::MODE_TYPE_MASK;
        if fmt == platform::MODE_REG {
            FileKind::RegularFile
        } else if fmt == platform::MODE_DIR {
            FileKind::Directory
        } else if fmt == platform::MODE_LNK {
            FileKind::Symlink
        } else {
            FileKind::Special
        }
    }

    /// Convert to d_type value.
    pub(crate) fn to_dtype(self) -> u32 {
        match self {
            FileKind::RegularFile => platform::DIRENT_REG,
            FileKind::Directory => platform::DIRENT_DIR,
            FileKind::Symlink => platform::DIRENT_LNK,
            FileKind::Special => libc::DT_UNKNOWN.into(),
        }
    }

    /// Convert from d_type to FileKind.
    pub(crate) fn from_dtype(dtype: u32) -> Self {
        if dtype == platform::DIRENT_REG {
            FileKind::RegularFile
        } else if dtype == platform::DIRENT_DIR {
            FileKind::Directory
        } else if dtype == platform::DIRENT_LNK {
            FileKind::Symlink
        } else {
            FileKind::Special
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Default for DualFsConfig {
    fn default() -> Self {
        DualFsConfig {
            entry_timeout: Duration::from_secs(5),
            attr_timeout: Duration::from_secs(5),
            cache_policy: CachePolicy::default(),
            writeback: false,
            copy_chunk_size: DEFAULT_COPY_CHUNK_SIZE,
        }
    }
}
