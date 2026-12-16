//! Runtime-owned composite checkpoint production.

#[cfg(feature = "runner")]
mod additional_disk;
mod cache_storage;
#[cfg(feature = "runner")]
mod capture_pipeline;
mod compaction;
mod compat;
#[cfg(feature = "runner")]
mod coordinator;
mod disk;
mod execution;
mod external_mounts;
#[cfg(feature = "client")]
#[doc(hidden)]
pub mod launch_staging;
pub mod layout;
mod local;
#[cfg(feature = "runner")]
mod local_disk;
mod local_memory;
#[cfg(target_os = "linux")]
mod local_memory_budget;
mod memory_cache;
pub mod migration;
mod network;
mod object_pipeline;
mod owned_disk;
#[cfg(feature = "runner")]
mod restore;
#[cfg(feature = "net")]
#[doc(hidden)]
pub mod tls_identity;
#[cfg(feature = "net")]
pub mod tls_receipt;
mod tls_storage;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

#[doc(hidden)]
pub use tls_storage::remove_sandbox_identity;

#[cfg(feature = "runner")]
pub(crate) use additional_disk::RuntimeOwnedAdditionalDisk;
pub use cache_storage::{
    MemoryCacheEntry, MemoryCacheKind, MemoryCacheReport, MemoryCacheState, MemoryPruneOptions,
    MemoryPruneSession, inspect_memory_cache, prune_memory_cache,
};
#[cfg(feature = "runner")]
pub(crate) use compaction::WorkerCompaction;
pub use compaction::compact_stopped_disks;
#[cfg(feature = "runner")]
pub(crate) use coordinator::{
    CheckpointCoordinator, CheckpointDeviceBindings, CheckpointResult, UserPause,
};
pub use disk::{
    DiskCompactionResult, RuntimeOwnedRootChain, RuntimeOwnedRootLayer, compact_stopped_root,
    grow_stopped_root, load_runtime_owned_root_chain, recover_stopped_root_growth,
};
#[cfg(feature = "runner")]
pub(crate) use disk::{
    RootDiskRolloverError, persist_runtime_owned_root_chain, recover_runtime_owned_root,
    root_disk_generation,
};
pub use execution::captured_nested_virt;
pub use external_mounts::ExternalMountAuthorization;
#[cfg(feature = "runner")]
pub(crate) use external_mounts::bindings as external_mount_bindings;
pub use local::LocalBranchState;
pub use local_memory::{LocalMemory, LocalMemoryPin, LocalMemoryReservation};
pub use memory_cache::{CachedMemory, CachedMemoryRegion, MemoryCache};
pub use network::captured_gateway_mac;
#[cfg(feature = "runner")]
pub(crate) use owned_disk::prepare_owned_disk_capture;
pub use owned_disk::{
    capture_stopped_owned_disk, load_runtime_owned_disk_chain, seed_runtime_owned_disk_chain,
};
#[cfg(feature = "runner")]
pub(crate) use restore::{
    ExternalMountReport, PreparedCheckpointRestore, RestoredAgentState, publish_mount_warnings,
};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Atomically replace one runtime-owned file after its temporary contents have been synced.
pub(crate) fn replace_file(
    temporary: &std::path::Path,
    target: &std::path::Path,
) -> std::io::Result<()> {
    #[cfg(not(windows))]
    {
        std::fs::rename(temporary, target)
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt as _;

        use windows_sys::Win32::Storage::FileSystem::{
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        };

        let temporary = temporary
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let target = target
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let moved = unsafe {
            MoveFileExW(
                temporary.as_ptr(),
                target.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if moved == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}
