//! Host-owned optional acceleration for successive immutable full captures.

use std::io;
use std::path::PathBuf;

use microsandbox_image::checkpoint::{CheckpointClosure, MemoryManifest, ObjectId};

use super::{CachedMemory, MemoryCache};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const MAX_MEMORY_OBJECT_BYTES: u64 = 32 * 1024 * 1024;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// One capture producer's bounded incremental baseline. The caller must bind its lifetime to
/// one verified runtime boot, not to a reusable sandbox name. At most one cache inode is pinned.
pub struct MemoryCacheWarmer {
    cache: MemoryCache,
    baseline: Option<(MemoryManifest, CachedMemory)>,
}

/// Non-semantic timing information for a successfully warmed immutable memory image.
#[derive(Clone, Copy, Debug)]
pub struct MemoryCacheWarmResult {
    /// Whether an already-published entry was reused.
    pub cache_hit: bool,
    /// Whether unchanged bytes were cloned from the previous pinned baseline.
    pub reflink: bool,
    /// Time spent resolving or materializing the entry, in microseconds.
    pub prepare_us: u128,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl MemoryCacheWarmer {
    /// Open the host cache without allocating a guest-sized buffer or eagerly reading RAM.
    pub fn open(root: impl Into<PathBuf>) -> io::Result<Self> {
        Ok(Self {
            cache: MemoryCache::open(root)?,
            baseline: None,
        })
    }

    /// Warm a completed, independently validated capture using the existing cache algorithm.
    /// Each object is bounded and identity-checked again when consumed. Callers must retain
    /// their source/publication lease through this blocking work, including cancellation.
    pub fn warm(&mut self, closure: &CheckpointClosure) -> io::Result<MemoryCacheWarmResult> {
        self.warm_manifest(closure.memory(), &closure.checkpoint().memory, |id| {
            closure
                .read_object(id, MAX_MEMORY_OBJECT_BYTES)
                .map_err(io::Error::other)
        })
    }

    fn warm_manifest(
        &mut self,
        manifest: &MemoryManifest,
        identity: &ObjectId,
        read_object: impl FnMut(&ObjectId) -> io::Result<Vec<u8>>,
    ) -> io::Result<MemoryCacheWarmResult> {
        let cached = self.cache.materialize_with_baseline(
            manifest,
            identity,
            self.baseline
                .as_ref()
                .map(|(manifest, cached)| (manifest, cached)),
            read_object,
        )?;
        let result = MemoryCacheWarmResult {
            cache_hit: cached.cache_hit,
            reflink: cached.reflink,
            prepare_us: cached.prepare_us,
        };
        // Retain the previous successful pin on every failed build. Replacing it only after
        // publication also prevents eviction in the handoff to a new incremental baseline.
        self.baseline = Some((manifest.clone(), cached));
        Ok(result)
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::FileExt;

    use microsandbox_image::checkpoint::{
        ContentRef, MemoryCaptureMode, MemoryExtent, MemoryExtentContent,
    };

    use super::*;

    fn fixture(page: u64) -> (MemoryManifest, ObjectId, Vec<u8>) {
        let bytes = vec![0x5a; page as usize];
        let object = ObjectId::from_bytes(&bytes).unwrap();
        let manifest = MemoryManifest {
            schema: "microsandbox.memory/1".into(),
            architecture: std::env::consts::ARCH.into(),
            guest_page_size: 4096,
            topology_generation: 1,
            generation: 1,
            capture_mode: MemoryCaptureMode::Full,
            pause_generation: 1,
            extents: (0..3)
                .map(|index| MemoryExtent {
                    start: index * page,
                    length: page,
                    content: MemoryExtentContent::Object(ContentRef {
                        object: object.clone(),
                        object_offset: 0,
                    }),
                })
                .collect(),
        };
        let identity = ObjectId::from_bytes(&manifest.to_canonical_bytes().unwrap()).unwrap();
        (manifest, identity, bytes)
    }

    #[test]
    fn retains_one_successful_baseline_and_reuses_only_unchanged_bytes() {
        let directory = tempfile::tempdir().unwrap();
        let mut warmer = MemoryCacheWarmer::open(directory.path()).unwrap();
        let page = warmer.cache.page_size;
        let (manifest, identity, bytes) = fixture(page);
        assert!(
            !warmer
                .warm_manifest(&manifest, &identity, |_| Ok(bytes.clone()))
                .unwrap()
                .cache_hit
        );
        assert!(
            !warmer.cache.evict(&identity).unwrap(),
            "baseline must remain pinned"
        );
        let mut next = manifest.clone();
        next.generation += 1;
        next.extents[0].content = MemoryExtentContent::Zero;
        let changed = vec![0x7c; page as usize];
        let changed_id = ObjectId::from_bytes(&changed).unwrap();
        next.extents[1].content = MemoryExtentContent::Object(ContentRef {
            object: changed_id.clone(),
            object_offset: 0,
        });
        let next_id = ObjectId::from_bytes(&next.to_canonical_bytes().unwrap()).unwrap();
        assert!(
            warmer
                .warm_manifest(&next, &next_id, |_| Err(io::Error::other("injected")))
                .is_err()
        );
        assert!(
            !warmer.cache.evict(&identity).unwrap(),
            "failure lost the prior pin"
        );
        let mut reads = 0;
        warmer
            .warm_manifest(&next, &next_id, |object| {
                assert_eq!(object, &changed_id, "unchanged object must not be reread");
                reads += 1;
                Ok(changed.clone())
            })
            .unwrap();
        assert_eq!(reads, 1);
        let mut result = vec![0; page as usize * 3];
        warmer
            .baseline
            .as_ref()
            .unwrap()
            .1
            .file
            .read_exact_at(&mut result, 0)
            .unwrap();
        assert!(result[..page as usize].iter().all(|byte| *byte == 0));
        assert_eq!(&result[page as usize..2 * page as usize], &changed);
        assert_eq!(&result[2 * page as usize..], &bytes);
        assert!(
            warmer.cache.evict(&identity).unwrap(),
            "old baseline pin leaked"
        );
        assert!(!warmer.cache.evict(&next_id).unwrap());
        assert!(
            warmer
                .warm_manifest(&next, &next_id, |_| panic!("warm hit reread objects"))
                .unwrap()
                .cache_hit
        );
        drop(warmer);
        assert!(
            MemoryCache::open(directory.path())
                .unwrap()
                .evict(&next_id)
                .unwrap()
        );
    }
}
