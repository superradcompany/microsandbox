//! Inode, handle, and lookup helpers for the Windows passthrough backend.

use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;

use super::*;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Default)]
pub(super) struct InodeTable {
    pub(super) by_inode: BTreeMap<u64, Arc<InodeData>>,
    pub(super) by_path: BTreeMap<PathBuf, Arc<InodeData>>,
    pub(super) by_identity: BTreeMap<(u32, u64), Arc<InodeData>>,
}

pub(super) struct InodeData {
    pub(super) inode: u64,
    pub(super) path: RwLock<PathBuf>,
    pub(super) identity: Option<(u32, u64)>,
    pub(super) virtual_meta: RwLock<VirtualMetadata>,
    /// Owned-only pin after the tracked namespace link disappears.
    pub(super) retained: Mutex<Option<File>>,
    /// A pinned ADS preserves shared guest metadata even after namespace unlink.
    pub(super) retained_stat: Mutex<Option<File>>,
    /// Guest lookup references, used for owned detached-object reclamation.
    pub(super) lookups: AtomicU64,
}

#[derive(Clone, Debug, Default)]
pub(super) struct VirtualMetadata {
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) mode: Option<u32>,
    pub(super) rdev: u64,
}

pub(super) struct HandleData {
    pub(super) inode: u64,
    pub(super) flags: u32,
    pub(super) file: Mutex<File>,
}

pub(super) struct DirHandle {
    pub(super) inode: u64,
    pub(super) flags: u32,
    pub(super) snapshot: Mutex<Option<Vec<DirSnapshotEntry>>>,
}

#[derive(Clone)]
pub(super) struct DirSnapshotEntry {
    pub(super) inode: u64,
    pub(super) name: Vec<u8>,
    pub(super) offset: u64,
    pub(super) file_type: u32,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl InodeData {
    pub(super) fn path(&self) -> PathBuf {
        self.path.read().unwrap().clone()
    }
}

impl PassthroughFs {
    pub(super) fn path_identity(&self, path: &Path) -> io::Result<Option<(u32, u64)>> {
        let file = StdOpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .map_err(host_error)?;
        reject_reparse_metadata(&file.metadata().map_err(host_error)?)?;
        mobility::file_identity(&file).map(Some)
    }

    pub(super) fn record_owned_entry(&self, entry: Entry) -> Entry {
        self.record_owned_lookup(entry.inode);
        entry
    }

    pub(super) fn record_owned_lookup(&self, inode: u64) {
        if self.cfg.owned_checkpoint.is_some()
            && let Ok(data) = self.inode(inode)
        {
            // Renamed `try_update` in Rust 1.99; keep older toolchains building.
            #[allow(deprecated)]
            let _ = data
                .lookups
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                    Some(count.saturating_add(1))
                });
        }
    }

    pub(super) fn forget_owned(&self, inode: u64, count: u64) {
        if self.cfg.owned_checkpoint.is_none() {
            return;
        }
        if let Ok(data) = self.inode(inode) {
            // Renamed `try_update` in Rust 1.99; keep older toolchains building.
            #[allow(deprecated)]
            let _ = data
                .lookups
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                    Some(current.saturating_sub(count))
                });
        }
        self.reap_owned_inode(inode);
    }

    pub(super) fn reap_owned_inode(&self, inode: u64) {
        if self.cfg.owned_checkpoint.is_none() || inode <= INIT_INODE {
            return;
        }
        // Directory enumeration holds its snapshot lock while interning names. Do not
        // acquire that lock under the inode-table write lock in the opposite order.
        if self.dir_handles.read().unwrap().values().any(|handle| {
            handle
                .snapshot
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|entries| entries.iter().any(|entry| entry.inode == inode))
        }) {
            return;
        }
        let mut inodes = self.inodes.write().unwrap();
        let Some(data) = inodes.by_inode.get(&inode) else {
            return;
        };
        if data.retained.lock().unwrap().is_none()
            || data.lookups.load(Ordering::Acquire) != 0
            || self
                .handles
                .read()
                .unwrap()
                .values()
                .any(|handle| handle.inode == inode)
        {
            return;
        }
        // No guest inode, open file, or cached directory entry can reference this pin now.
        let identity = data.identity;
        inodes.by_inode.remove(&inode);
        if let Some(identity) = identity {
            inodes.by_identity.remove(&identity);
        }
    }

    pub(super) fn insert_root(&self) -> io::Result<Entry> {
        let metadata = self.safe_metadata(&self.root)?;
        let data = Arc::new(InodeData {
            inode: ROOT_INODE,
            path: RwLock::new(self.root.clone()),
            identity: self.path_identity(&self.root)?,
            virtual_meta: RwLock::new(VirtualMetadata::default()),
            retained: Mutex::new(None),
            retained_stat: Mutex::new(None),
            lookups: AtomicU64::new(0),
        });

        let mut inodes = self.inodes.write().unwrap();
        inodes.by_inode.clear();
        inodes.by_path.clear();
        inodes.by_identity.clear();
        inodes.by_inode.insert(ROOT_INODE, data.clone());
        inodes.by_path.insert(self.root.clone(), data.clone());
        if let Some(identity) = data.identity {
            inodes.by_identity.insert(identity, data.clone());
        }

        self.entry_from_metadata(&metadata, data.as_ref())
    }

    pub(super) fn inode(&self, inode: u64) -> io::Result<Arc<InodeData>> {
        self.inodes
            .read()
            .unwrap()
            .by_inode
            .get(&inode)
            .cloned()
            .ok_or_else(|| linux_error(LINUX_EBADF))
    }

    pub(super) fn intern_path(&self, path: PathBuf) -> io::Result<Arc<InodeData>> {
        let identity = self.path_identity(&path)?;
        let mut inodes = self.inodes.write().unwrap();
        if let Some(data) = inodes.by_path.get(&path).cloned() {
            // A cached alias (hard link) can outlive the canonical name.
            if identity.is_some() && data.identity == identity {
                Self::follow_host_rename(&mut inodes, &data, &path, |p| self.path_identity(p));
            }
            return Ok(data);
        }
        // The root never takes another name: after the Host replaced it, its
        // old directory may come back under the mount as an ordinary one.
        if let Some(identity) = identity
            && let Some(data) = inodes.by_identity.get(&identity).cloned()
            && data.inode != ROOT_INODE
        {
            // FUSE aliases must share one logical inode, not just equal st_ino values:
            // otherwise the guest can cache conflicting file contents and attributes.
            inodes.by_path.insert(path.clone(), data.clone());
            if data.retained.lock().unwrap().is_some() {
                *data.path.write().unwrap() = path;
                *data.retained.lock().unwrap() = None;
                *data.retained_stat.lock().unwrap() = None;
            } else {
                Self::follow_host_rename(&mut inodes, &data, &path, |p| self.path_identity(p));
            }
            return Ok(data);
        }

        let inode = self.next_inode.fetch_add(1, Ordering::Relaxed);
        let data = Arc::new(InodeData {
            inode,
            path: RwLock::new(path.clone()),
            identity,
            virtual_meta: RwLock::new(VirtualMetadata::default()),
            retained: Mutex::new(None),
            retained_stat: Mutex::new(None),
            lookups: AtomicU64::new(0),
        });
        inodes.by_inode.insert(inode, data.clone());
        inodes.by_path.insert(path, data.clone());
        if let Some(identity) = identity {
            inodes.by_identity.insert(identity, data.clone());
        }
        Ok(data)
    }

    /// Renamed or moved on the host (same file identity, new name): if the
    /// canonical path no longer resolves to this object, re-point it to
    /// `path` (a live name of the same object) and drop the stale alias.
    /// Otherwise every operation through the inode (stat, open, and the
    /// readdir of its directory) fails until the sandbox restarts. A live
    /// hard link keeps its canonical path.
    fn follow_host_rename(
        inodes: &mut InodeTable,
        data: &Arc<InodeData>,
        path: &Path,
        identity_of: impl Fn(&Path) -> io::Result<Option<(u32, u64)>>,
    ) {
        if data.retained.lock().unwrap().is_some() {
            return;
        }
        let canonical = data.path();
        if canonical == path || identity_of(&canonical).ok().flatten() == data.identity {
            return;
        }
        if inodes
            .by_path
            .get(&canonical)
            .is_some_and(|alias| Arc::ptr_eq(alias, data))
        {
            inodes.by_path.remove(&canonical);
        }
        *data.path.write().unwrap() = path.to_path_buf();
        Self::follow_host_rename_descendants(inodes, data, &canonical, path, &identity_of);
    }

    /// A directory renamed on the host takes its cached descendants along:
    /// each alias and canonical path under `old` is rewritten under `new`, as
    /// `rename_inode_path` does for guest-side renames, but only when the host
    /// confirms the same object now lives at the rewritten path. Entries that
    /// fail the check stay put: they belong to whatever now occupies `old`
    /// (cached through the stale directory inode before this repair), or the
    /// object is gone. The repaired directory and its new alias are skipped.
    /// Identity checks run only for entries under `old`, on this rare path.
    fn follow_host_rename_descendants(
        inodes: &mut InodeTable,
        repaired: &Arc<InodeData>,
        old: &Path,
        new: &Path,
        identity_of: &impl Fn(&Path) -> io::Result<Option<(u32, u64)>>,
    ) {
        let rewritten = |p: &Path| -> Option<PathBuf> {
            if p == old {
                return None;
            }
            p.strip_prefix(old).ok().map(|rest| new.join(rest))
        };
        // Without a file identity there is nothing to check: follow the move.
        let live_at = |data: &InodeData, target: &Path| match data.identity {
            Some(id) => identity_of(target).ok().flatten() == Some(id),
            None => true,
        };
        let moved = inodes
            .by_path
            .range(old.to_path_buf()..)
            .take_while(|(p, _)| p.starts_with(old))
            .filter(|(_, d)| !Arc::ptr_eq(d, repaired))
            .filter_map(|(p, d)| {
                let target = rewritten(p)?;
                live_at(d, &target).then(|| (p.clone(), target, d.clone()))
            })
            .collect::<Vec<_>>();
        // All sources out before any insert: on an upward move a target can be
        // another source's key (`p/c/c/f` -> `p/c/f`). A target held by a
        // non-source entry is stale, since the host now has this object there.
        for (source, _, _) in &moved {
            inodes.by_path.remove(source);
        }
        for (_, target, data) in moved {
            inodes.by_path.insert(target, data);
        }
        for data in inodes.by_inode.values() {
            if Arc::ptr_eq(data, repaired) {
                continue;
            }
            if let Some(target) = rewritten(&data.path())
                && live_at(data, &target)
            {
                *data.path.write().unwrap() = target;
            }
        }
    }

    /// Re-apply the directory-only hide-path rule to an inode's live path.
    ///
    /// Windows inodes cache a path and are not revalidated against the live
    /// filesystem. A host writer could replace an allowed file at a
    /// directory-only-denied name with a directory after lookup vouched for it;
    /// an inode-scoped mutation must not then act on the hidden replacement.
    /// The synthetic mount root and init inode, and pinned (`retained`) objects,
    /// are exempt. Fails closed: an unreadable live path is treated as a
    /// directory.
    pub(super) fn reject_dir_only_denied_live_path(&self, inode: u64) -> io::Result<()> {
        // The synthetic inodes (`ROOT_INODE`, `INIT_INODE`) are never path-backed
        // namespace entries. Exempting them keeps an unknown-inode `EBADF` from
        // shadowing `do_setattr`'s own handling (e.g. `EACCES` for `INIT_INODE`).
        if inode <= INIT_INODE || !self.hide_path.has_dir_only_patterns() {
            return Ok(());
        }
        let data = self.inode(inode)?;
        if data.retained.lock().unwrap().is_some() {
            return Ok(());
        }
        let path = data.path();
        let is_dir = self
            .safe_metadata(&path)
            .map(|metadata| metadata.file_type().is_dir())
            .unwrap_or(true);
        if self.hide_path_matches_path(&path, is_dir) {
            return Err(linux_error(LINUX_ENOENT));
        }
        Ok(())
    }

    pub(super) fn child_path(&self, parent: u64, name: &CStr) -> io::Result<PathBuf> {
        let name = validate_component(name)?;
        let data = self.inode(parent)?;
        // Windows inodes cache a path and are never revalidated against the live
        // filesystem. A host writer can replace an allowed file with a directory
        // at a directory-only-denied name after lookup vouched for it; re-apply
        // the rule to the parent's live path so the stale inode cannot anchor a
        // read or write inside the now-hidden directory. The mount root is never
        // denied.
        if parent != ROOT_INODE
            && self.hide_path.has_dir_only_patterns()
            && self.hide_path_matches_path(&data.path(), true)
        {
            return Err(linux_error(LINUX_ENOENT));
        }
        Ok(data.path().join(name))
    }

    pub(super) fn entry_for_path(&self, path: PathBuf) -> io::Result<Entry> {
        let metadata = self.safe_metadata(&path)?;
        let data = self.intern_path(path.clone())?;
        self.entry_from_metadata(&metadata, data.as_ref())
    }

    pub(super) fn do_lookup(&self, parent: u64, name: &CStr) -> io::Result<Entry> {
        if self.cfg.inject_init && parent == ROOT_INODE && name.to_bytes() == INIT_NAME {
            return Ok(init_entry(self.cfg.entry_timeout, self.cfg.attr_timeout));
        }

        let path = self.child_path(parent, name)?;

        // A dir-only hide-path pattern (`node_modules/`) needs the child's type.
        // Resolve it from the same metadata used to build the returned entry, so
        // a concurrent file-to-directory replacement cannot skip the rule. If the
        // child cannot be stat'ed, treat it as a directory so a dir-only rule
        // still hides it rather than being skipped on a transient stat failure.
        if self.hide_path.has_dir_only_patterns() {
            let metadata = self.safe_metadata(&path);
            let is_dir = metadata
                .as_ref()
                .map(|m| m.file_type().is_dir())
                .unwrap_or(true);
            if self.hide_path_matches_name(parent, name, is_dir) {
                return Err(linux_error(LINUX_ENOENT));
            }
            let metadata = metadata?;
            let data = self.intern_path(path)?;
            return self.entry_from_metadata(&metadata, data.as_ref());
        }

        // Name-only and path-only patterns do not depend on the entry type, so
        // they are decided before the path is interned.
        if self.hide_path_matches_name(parent, name, false) {
            return Err(linux_error(LINUX_ENOENT));
        }

        self.entry_for_path(path)
    }

    pub(super) fn handle(&self, inode: u64, handle: u64) -> io::Result<Arc<HandleData>> {
        if self.cfg.inject_init && inode == INIT_INODE && handle == INIT_HANDLE {
            return Err(linux_error(LINUX_EBADF));
        }

        self.handles
            .read()
            .unwrap()
            .get(&handle)
            .filter(|data| data.inode == inode)
            .cloned()
            .ok_or_else(|| linux_error(LINUX_EBADF))
    }
}
