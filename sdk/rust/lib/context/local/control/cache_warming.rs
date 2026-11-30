//! Optional host cache acceleration bound to one verified runtime connection and boot.

use std::io;
use std::path::Path;

use microsandbox_runtime::checkpoint::MemoryCacheWarmer;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// One slot in the bounded control-session registry, never a process-global name-keyed cache.
/// Its pinned baseline is released with the entry, or after its last blocking worker exits.
pub(super) struct BootMemoryCacheWarmer {
    boot: [u8; 16],
    warmer: MemoryCacheWarmer,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl BootMemoryCacheWarmer {
    fn get<'a>(
        slot: &'a mut Option<Self>,
        boot: [u8; 16],
        root: &Path,
    ) -> io::Result<&'a mut MemoryCacheWarmer> {
        if boot == [0; 16] || slot.as_ref().is_some_and(|cached| cached.boot != boot) {
            return Err(io::Error::other("memory cache runtime boot changed"));
        }
        if slot.is_none() {
            *slot = Some(Self {
                boot,
                warmer: MemoryCacheWarmer::open(root)?,
            });
        }
        Ok(&mut slot.as_mut().expect("initialized warm cache").warmer)
    }
}

#[cfg(target_os = "linux")]
impl super::ControlSession {
    /// Warm only originally CoW-restored prepared boots, after validated capture. Failures are
    /// optional acceleration failures; the caller must not erase or reject the captured result.
    pub(crate) async fn warm_captured_memory(
        &self,
        local: &crate::LocalContext,
        name: &str,
        closure: microsandbox_image::checkpoint::CheckpointClosure,
        source_guard: super::super::snapshot::lineage::CaptureLineage,
    ) -> crate::MicrosandboxResult<()> {
        use microsandbox_runtime::supervised_host::HostRunWitness;

        use crate::{MicrosandboxError, MicrosandboxResult};

        let Some(lineage) = crate::supervisor::current_effect_lineage() else {
            return Ok(());
        };
        let witness = HostRunWitness::select(
            local.db().await?.write(),
            self.entry.key.sandbox_id,
            name,
            lineage,
        )
        .await
        .map_err(|error| MicrosandboxError::Runtime(error.to_string()))?;
        if !witness.warms_memory_cache() {
            return Ok(());
        }
        if witness.run_id() != self.entry.key.run_id
            || witness.pid() != self.entry.key.pid as u32
            || source_guard.sandbox_id() != self.entry.key.sandbox_id
        {
            return Err(MicrosandboxError::Runtime(
                "memory cache source runtime changed".into(),
            ));
        }
        let boot = witness.boot();
        let state = self
            .runtime_state()
            .await
            .map_err(|error| MicrosandboxError::Runtime(error.to_string()))?;
        if state.runtime_boot_id != format!("boot_{}", hex::encode(boot)) {
            return Err(MicrosandboxError::Runtime(
                "memory cache control boot differs from host owner".into(),
            ));
        }
        let entry = self.entry.clone();
        let root = local.cache_dir().join("memory");
        let result = tokio::task::spawn_blocking(move || -> MicrosandboxResult<_> {
            // Cancellation of the async waiter must not release source retention while this
            // worker is still consuming its immutable checkpoint objects. No VM pause or
            // database transaction is held through the RAM-sized work.
            let _source_guard = source_guard;
            let mut slot = entry.cache_warmer.lock().map_err(|_| {
                MicrosandboxError::Runtime("memory cache owner lock poisoned".into())
            })?;
            if entry.invalidated.is_cancelled() {
                return Err(MicrosandboxError::Runtime(
                    "memory cache runtime session closed".into(),
                ));
            }
            Ok(BootMemoryCacheWarmer::get(&mut slot, boot, &root)?.warm(&closure)?)
        })
        .await
        .map_err(|error| MicrosandboxError::Runtime(format!("memory cache worker: {error}")))??;
        tracing::info!(target: "microsandbox_checkpoint_timing", operation = "memory_cache", owner = "supervisor", prepare_us = result.prepare_us, cache_hit = result.cache_hit, reflink = result.reflink, "prepared immutable capture cache");
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warm_slot_is_bound_to_one_nonzero_boot_and_opens_lazily() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("cache");
        let mut slot = None;
        assert!(BootMemoryCacheWarmer::get(&mut slot, [0; 16], &root).is_err());
        assert!(!root.exists());
        BootMemoryCacheWarmer::get(&mut slot, [1; 16], &root).unwrap();
        assert!(root.join("snapshots").is_dir());
        BootMemoryCacheWarmer::get(&mut slot, [1; 16], &root).unwrap();
        assert!(BootMemoryCacheWarmer::get(&mut slot, [2; 16], &root).is_err());
        assert_eq!(slot.as_ref().unwrap().boot, [1; 16]);
    }
}
