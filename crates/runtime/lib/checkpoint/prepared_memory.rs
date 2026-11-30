//! Exact read-only restore backing prepared by the host, without cache pathname authority.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use microsandbox_image::checkpoint::{CheckpointClosure, MemoryManifest, ObjectId};
use serde::{Deserialize, Serialize};

use super::memory_cache::memory_regions;
use super::{CachedMemory, CachedMemoryRegion, MemoryCache};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const MAX_MEMORY_OBJECT_BYTES: u64 = 32 * 1024 * 1024;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Private launch binding for one immutable cache inode and its complete memory manifest.
/// This is not a pathname, a portable snapshot format, or a kernel immutability attestation.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedMemoryDescriptor {
    /// Identity of the complete canonical memory manifest in the admitted checkpoint.
    pub memory_identity: ObjectId,
    /// Exact native mapping spans, including guest-address holes.
    pub regions: Vec<CachedMemoryRegion>,
    /// Device containing the pinned host cache entry.
    pub device: u64,
    /// Pinned entry identity; inherited ownership prevents inode reuse.
    pub inode: u64,
    /// Exact file length required by the mapping spans.
    pub length: u64,
}

/// Owned inherited cache backing. Cloning its file retains the existing eviction pin.
#[derive(Debug)]
pub struct PreparedRestoreMemory {
    descriptor: PreparedMemoryDescriptor,
    file: File,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl PreparedRestoreMemory {
    /// Materialize using the established cache publication and per-content locking rules.
    /// The blocking caller must own the closure and callback until this work finishes.
    pub fn prepare(
        closure: CheckpointClosure,
        cache_root: PathBuf,
        progress: crate::startup_progress::StartupProgressCallback,
    ) -> io::Result<Self> {
        let identity = closure.checkpoint().memory.clone();
        let cached = MemoryCache::open(cache_root)?
            .with_progress(progress)
            .materialize_parallel(closure.memory(), &identity, |id, bytes| {
                closure
                    .read_object_into(id, MAX_MEMORY_OBJECT_BYTES, bytes)
                    .map_err(io::Error::other)
            })?;
        let result = Self::from_cached(identity, cached)?;
        result.validate_manifest(closure.memory(), &closure.checkpoint().memory)?;
        Ok(result)
    }

    /// Adopt the exact inherited object without reopening a cache path or changing its locks.
    pub fn adopt(descriptor: PreparedMemoryDescriptor, file: File) -> io::Result<Self> {
        let result = Self { descriptor, file };
        result.validate_file()?;
        Ok(result)
    }

    /// Read-only metadata encoded alongside the explicitly inherited descriptor.
    pub fn descriptor(&self) -> &PreparedMemoryDescriptor {
        &self.descriptor
    }

    /// Backing retained through spawn and independently owned by the runtime afterward.
    pub fn file(&self) -> &File {
        &self.file
    }

    /// Bind the inherited mapping to the runtime's independently admitted checkpoint closure.
    pub fn validate_manifest(
        &self,
        manifest: &MemoryManifest,
        identity: &ObjectId,
    ) -> io::Result<()> {
        let canonical = manifest.to_canonical_bytes().map_err(io::Error::other)?;
        if self.descriptor.memory_identity != *identity
            || ObjectId::from_bytes(&canonical).map_err(io::Error::other)? != *identity
            || self.descriptor.regions != memory_regions(manifest, native_page_size()?)?
        {
            return Err(io::Error::other(
                "prepared restore memory differs from checkpoint",
            ));
        }
        self.validate_file()
    }

    /// Transfer the retained mapping ownership after all checkpoint bindings were checked.
    #[cfg(any(feature = "runner", test))]
    pub(crate) fn into_parts(self) -> (File, Vec<CachedMemoryRegion>) {
        (self.file, self.descriptor.regions)
    }

    fn from_cached(identity: ObjectId, cached: CachedMemory) -> io::Result<Self> {
        let metadata = cached.file.metadata()?;
        Self::adopt(
            PreparedMemoryDescriptor {
                memory_identity: identity,
                regions: cached.regions,
                device: metadata.dev(),
                inode: metadata.ino(),
                length: metadata.len(),
            },
            cached.file,
        )
    }

    fn validate_file(&self) -> io::Result<()> {
        let metadata = self.file.metadata()?;
        let flags = unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_GETFL) };
        let page = native_page_size()?;
        let mut length = 0_u64;
        let mut guest_end = 0_u64;
        for region in &self.descriptor.regions {
            if region.length == 0
                || region.file_offset != length
                || region.guest_address < guest_end
                || !region.guest_address.is_multiple_of(page)
                || !region.length.is_multiple_of(page)
            {
                return Err(io::Error::other("invalid prepared restore memory geometry"));
            }
            length = length
                .checked_add(region.length)
                .ok_or_else(|| io::Error::other("prepared memory length overflow"))?;
            guest_end = region
                .guest_address
                .checked_add(region.length)
                .ok_or_else(|| io::Error::other("prepared guest memory overflow"))?;
        }
        if !metadata.is_file()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o277 != 0
            || flags < 0
            || flags & libc::O_ACCMODE != libc::O_RDONLY
            || flags & libc::O_PATH != 0
            || length == 0
            || length != self.descriptor.length
            || metadata.len() != length
            || metadata.dev() != self.descriptor.device
            || metadata.ino() != self.descriptor.inode
        {
            return Err(io::Error::other(
                "invalid prepared restore memory capability",
            ));
        }
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn native_page_size() -> io::Result<u64> {
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page <= 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(page as u64)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::os::unix::fs::FileExt;

    use microsandbox_image::checkpoint::{MemoryCaptureMode, MemoryExtent, MemoryExtentContent};

    use super::*;

    fn fixture(root: &std::path::Path) -> (MemoryCache, MemoryManifest, PreparedRestoreMemory) {
        let page = native_page_size().unwrap();
        let manifest = MemoryManifest {
            schema: "microsandbox.memory/1".into(),
            architecture: std::env::consts::ARCH.into(),
            guest_page_size: 4096,
            topology_generation: 1,
            generation: 1,
            capture_mode: MemoryCaptureMode::Full,
            pause_generation: 1,
            extents: vec![MemoryExtent {
                start: page * 4,
                length: page,
                content: MemoryExtentContent::Zero,
            }],
        };
        let identity = ObjectId::from_bytes(&manifest.to_canonical_bytes().unwrap()).unwrap();
        let cache = MemoryCache::open(root).unwrap();
        let cached = cache
            .materialize(&manifest, &identity, |_| unreachable!())
            .unwrap();
        let prepared = PreparedRestoreMemory::from_cached(identity, cached).unwrap();
        (cache, manifest, prepared)
    }

    #[test]
    fn inherited_backing_retains_pin_without_cache_path_access() {
        let root = tempfile::tempdir().unwrap();
        let (cache, manifest, prepared) = fixture(root.path());
        let identity = prepared.descriptor().memory_identity.clone();
        let inherited = PreparedRestoreMemory::adopt(
            prepared.descriptor().clone(),
            prepared.file().try_clone().unwrap(),
        )
        .unwrap();
        drop(prepared);
        assert!(!cache.evict(&identity).unwrap());
        // The runtime's validation and mapping do not reopen even a renamed cache namespace.
        std::fs::rename(root.path().join("snapshots"), root.path().join("hidden")).unwrap();
        inherited.validate_manifest(&manifest, &identity).unwrap();
        let (file, regions) = inherited.into_parts();
        assert_eq!(regions.len(), 1);
        let mut bytes = [1_u8; 16];
        file.read_exact_at(&mut bytes, 0).unwrap();
        assert_eq!(bytes, [0; 16]);
        drop(file);
        std::fs::rename(root.path().join("hidden"), root.path().join("snapshots")).unwrap();
        assert!(cache.evict(&identity).unwrap());
    }

    #[test]
    fn rejects_substituted_geometry_identity_and_backing() {
        let root = tempfile::tempdir().unwrap();
        let (_, manifest, prepared) = fixture(root.path());
        let identity = prepared.descriptor().memory_identity.clone();
        let mut other = manifest.clone();
        other.extents[0].start += native_page_size().unwrap();
        assert!(prepared.validate_manifest(&other, &identity).is_err());
        assert!(
            prepared
                .validate_manifest(&manifest, &ObjectId::from_bytes(b"wrong").unwrap())
                .is_err()
        );
        for invalid in [
            PreparedMemoryDescriptor {
                inode: 0,
                ..prepared.descriptor().clone()
            },
            PreparedMemoryDescriptor {
                length: 0,
                ..prepared.descriptor().clone()
            },
            PreparedMemoryDescriptor {
                regions: vec![],
                ..prepared.descriptor().clone()
            },
        ] {
            assert!(
                PreparedRestoreMemory::adopt(invalid, prepared.file().try_clone().unwrap())
                    .is_err()
            );
        }
        let writable = tempfile::tempfile().unwrap();
        writable.set_len(prepared.descriptor().length).unwrap();
        assert!(PreparedRestoreMemory::adopt(prepared.descriptor().clone(), writable).is_err());
        assert!(
            PreparedRestoreMemory::adopt(
                prepared.descriptor().clone(),
                File::open(root.path()).unwrap()
            )
            .is_err()
        );
    }
}
