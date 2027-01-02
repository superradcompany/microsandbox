//! Type definitions for the in-memory filesystem backend.

use std::{
    collections::{BTreeMap, HashMap},
    fs::File,
    hash::{BuildHasherDefault, Hasher},
    sync::{Arc, Mutex, OnceLock, RwLock, atomic::AtomicU64},
    time::Duration,
};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Root inode number (FUSE convention).
pub(crate) const ROOT_INODE: u64 = 1;

/// Number of striped staging slots for concurrent ZeroCopy I/O.
pub(crate) const NUM_STAGING_STRIPES: usize = 32;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Fast non-cryptographic hasher for internal FUSE inode, handle, and dentry keys.
#[derive(Default)]
pub(crate) struct FxHasher {
    hash: u64,
}

impl FxHasher {
    const K: u64 = 0x517c_c1b7_2722_0a95;

    #[inline]
    fn add_to_hash(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(Self::K);
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let word = u64::from_ne_bytes(bytes[..8].try_into().unwrap());
            self.add_to_hash(word);
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let word = u32::from_ne_bytes(bytes[..4].try_into().unwrap());
            self.add_to_hash(u64::from(word));
            bytes = &bytes[4..];
        }
        if bytes.len() >= 2 {
            let word = u16::from_ne_bytes(bytes[..2].try_into().unwrap());
            self.add_to_hash(u64::from(word));
            bytes = &bytes[2..];
        }
        if let Some(&byte) = bytes.first() {
            self.add_to_hash(u64::from(byte));
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add_to_hash(u64::from(i));
    }

    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.add_to_hash(u64::from(i));
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add_to_hash(u64::from(i));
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

/// Fast `HashMap` using [`FxHasher`] for internal integer and byte-slice maps.
pub(crate) type FastHashMap<K, V> = HashMap<K, V, BuildHasherDefault<FxHasher>>;

/// Number of cache-line-aligned shards for FUSE inode and handle tables.
pub(crate) const NUM_TABLE_SHARDS: usize = 64;

/// Cache-line-aligned shard wrapping a `FastHashMap<u64, V>` behind an `RwLock`.
#[repr(align(64))]
pub(crate) struct MapShard<V> {
    pub(crate) map: RwLock<FastHashMap<u64, V>>,
}

/// Sharded `u64 -> V` map eliminating cross-core `RwLock` cache-line bouncing on
/// concurrent lookups, opens, reads, and writes while keeping O(1) access.
pub(crate) struct ShardedMap<V> {
    pub(crate) shards: [MapShard<V>; NUM_TABLE_SHARDS],
}

impl<V> ShardedMap<V> {
    pub(crate) fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| MapShard {
                map: RwLock::new(FastHashMap::default()),
            }),
        }
    }

    #[inline]
    fn shard_idx(key: u64) -> usize {
        (key as usize) & (NUM_TABLE_SHARDS - 1)
    }

    #[inline]
    pub(crate) fn shard(&self, key: u64) -> &RwLock<FastHashMap<u64, V>> {
        &self.shards[Self::shard_idx(key)].map
    }

    #[inline]
    pub(crate) fn insert(&self, key: u64, value: V) {
        self.shards[Self::shard_idx(key)]
            .map
            .write()
            .unwrap()
            .insert(key, value);
    }

    #[inline]
    pub(crate) fn remove(&self, key: u64) -> Option<V> {
        self.shards[Self::shard_idx(key)]
            .map
            .write()
            .unwrap()
            .remove(&key)
    }

    #[inline]
    pub(crate) fn clear(&self) {
        for shard in &self.shards {
            shard.map.write().unwrap().clear();
        }
    }
}

/// Cache-line-aligned staging slot holding a private memfd/tmpfile and reusable write buffer.
#[repr(align(64))]
pub(crate) struct StagingSlot {
    pub(crate) file: File,
    pub(crate) scratch: Vec<u8>,
}

/// Striped staging pool to eliminate global lock serialization during ZeroCopy I/O.
pub(crate) struct StagingPool {
    pub(crate) stripes: [Mutex<Option<StagingSlot>>; NUM_STAGING_STRIPES],
}

impl StagingPool {
    /// Acquire an uncontended staging slot near this thread's affinity hint,
    /// lazily initializing its backing file on first use.
    pub(crate) fn acquire(&self) -> StagingGuard<'_> {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);
        thread_local! {
            static STRIPE_HINT: usize = NEXT_STRIPE.fetch_add(1, Ordering::Relaxed);
        }

        let start = STRIPE_HINT.with(|&h| h) & (NUM_STAGING_STRIPES - 1);

        // Probe a few neighboring stripes before falling back to blocking on `start`.
        for offset in 0..4 {
            let idx = (start + offset) & (NUM_STAGING_STRIPES - 1);
            if let Ok(guard) = self.stripes[idx].try_lock() {
                return StagingGuard::from_guard(guard);
            }
        }

        let guard = self.stripes[start].lock().unwrap();
        StagingGuard::from_guard(guard)
    }
}

/// Locked handle to one initialized staging stripe.
pub(crate) struct StagingGuard<'a> {
    guard: std::sync::MutexGuard<'a, Option<StagingSlot>>,
}

impl<'a> StagingGuard<'a> {
    #[inline]
    fn from_guard(mut guard: std::sync::MutexGuard<'a, Option<StagingSlot>>) -> Self {
        if guard.is_none() {
            *guard = Some(StagingSlot {
                file: super::builder::create_staging_file()
                    .expect("failed to create memfs staging file"),
                scratch: Vec::new(),
            });
        }
        Self { guard }
    }

    #[inline]
    pub(crate) fn file(&self) -> &File {
        &self.guard.as_ref().unwrap().file
    }

    #[inline]
    pub(crate) fn file_and_scratch_mut(&mut self) -> (&File, &mut Vec<u8>) {
        let slot = self.guard.as_mut().unwrap();
        (&slot.file, &mut slot.scratch)
    }
}

/// Configuration for the in-memory filesystem.
pub struct MemFsConfig {
    /// Maximum total bytes for file data (None = unlimited).
    pub capacity: Option<u64>,

    /// Maximum number of inodes (None = unlimited).
    pub max_inodes: Option<u64>,

    /// FUSE entry cache timeout (default: 5s).
    pub entry_timeout: Duration,

    /// FUSE attribute cache timeout (default: 5s).
    pub attr_timeout: Duration,

    /// Cache policy (default: Auto).
    pub cache_policy: CachePolicy,

    /// Enable writeback caching (default: false).
    pub writeback: bool,
}

/// Cache policy for FUSE open options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CachePolicy {
    /// No caching — sets DIRECT_IO.
    Never,
    /// Let the kernel decide.
    Auto,
    /// Aggressive caching — sets KEEP_CACHE.
    Always,
}

/// Map of extended attribute names to raw values.
pub(crate) type XattrMap = BTreeMap<Vec<u8>, Vec<u8>>;

/// A filesystem node in the in-memory filesystem.
///
/// Field order packs `lookup_refs`, `meta`, `inode`, and `kind` into the leading
/// cache lines, and `xattrs` is lazily boxed so the common no-xattr node stays
/// compact (3 cache lines including the `Arc` header) and fits cleanly in L2.
#[repr(C)]
pub(crate) struct MemNode {
    /// FUSE lookup reference count.
    pub lookup_refs: AtomicU64,

    /// Metadata (uid, gid, mode, timestamps, etc).
    pub meta: RwLock<InodeMeta>,

    /// FUSE inode number.
    pub inode: u64,

    /// File type (S_IFREG, S_IFDIR, S_IFLNK, etc).
    pub kind: u32,

    /// Content data.
    pub content: InodeContent,

    /// Extended attributes (lazily allocated when first xattr is set).
    pub xattrs: RwLock<Option<Box<XattrMap>>>,
}

/// Metadata for an in-memory inode.
pub(crate) struct InodeMeta {
    /// Owner user ID.
    pub uid: u32,

    /// Owner group ID.
    pub gid: u32,

    /// File mode (includes type bits).
    pub mode: u32,

    /// Device number (for special files).
    pub rdev: u32,

    /// Number of hard links.
    pub nlink: u64,

    /// File size in bytes.
    pub size: u64,

    /// Last access time.
    pub atime: Timespec,

    /// Last modification time.
    pub mtime: Timespec,

    /// Last status change time.
    pub ctime: Timespec,
}

/// Content stored in an inode.
pub(crate) enum InodeContent {
    /// Regular file with in-memory data.
    RegularFile {
        /// File data bytes.
        data: RwLock<Vec<u8>>,
    },

    /// Directory with child entries.
    Directory {
        /// Map from child name to child inode number.
        children: RwLock<FastHashMap<Vec<u8>, u64>>,

        /// Parent inode number.
        parent: AtomicU64,
    },

    /// Symbolic link.
    Symlink {
        /// Link target path.
        target: Vec<u8>,
    },

    /// Special file (socket, char device, block device, fifo).
    Special,
}

/// Open file handle.
pub(crate) struct FileHandle {
    /// Reference to the node (keeps it alive after unlink).
    pub node: Arc<MemNode>,

    /// Open flags. MemFs uses these to honor handle-bound semantics like append mode.
    pub flags: u32,
}

/// Open directory handle.
pub(crate) struct DirHandle {
    /// Reference to the node (keeps it alive after rmdir).
    pub node: Arc<MemNode>,

    /// Merged entry snapshot, built once on first readdir call for lock-free subsequent reads.
    pub snapshot: OnceLock<DirSnapshot>,
}

/// A point-in-time snapshot of a directory's entries.
pub(crate) struct DirSnapshot {
    /// Directory entries with 1-based monotonic offsets.
    pub entries: Vec<MemDirEntry>,

    /// Contiguous backing arena storing all entry names.
    pub names: Vec<u8>,
}

impl DirSnapshot {
    /// Borrow the name bytes of a snapshot entry.
    #[inline]
    pub(crate) fn entry_name(&self, entry: &MemDirEntry) -> &[u8] {
        let start = entry.name_start as usize;
        &self.names[start..start + entry.name_len as usize]
    }

    /// Return the slice of snapshot entries strictly after the given 1-based offset.
    #[inline]
    pub(crate) fn entries_after(&self, offset: u64) -> &[MemDirEntry] {
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(self.entries.len());
        &self.entries[start..]
    }
}

/// A single entry in a directory snapshot.
pub(crate) struct MemDirEntry {
    /// Start offset of entry name in [`DirSnapshot::names`].
    pub name_start: u32,

    /// Byte length of entry name in [`DirSnapshot::names`].
    pub name_len: u32,

    /// Inode number.
    pub inode: u64,

    /// Stable offset cookie (1-based).
    pub offset: u64,

    /// File type (d_type).
    pub file_type: u32,
}

/// Timestamp with second and nanosecond precision.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Timespec {
    /// Seconds since epoch.
    pub sec: i64,

    /// Nanoseconds.
    pub nsec: i64,
}
