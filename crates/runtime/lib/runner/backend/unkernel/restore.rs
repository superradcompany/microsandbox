//! Restore manifest resolution and memory image verification for `unkernel` checkpoints.

use std::env;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read as _};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(windows)]
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use microsandbox_image::checkpoint::{
    CheckpointClosure, LocalObjectStore, MemoryExtentContent, ObjectId,
};
use microsandbox_protocol::AGENT_BACKEND_WASM;
use sha2::{Digest, Sha256};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

use super::spec::{
    UNKERNEL_CHECKPOINT_MANIFEST, UNKERNEL_CHECKPOINT_MEMORY, UnkernelCheckpointManifest,
};
use super::worker_client::verify_snapshot_attempt_id;
use crate::checkpoint::LocalBranchState;
use crate::launch::CheckpointRestoreConfig;
use crate::vm::Config;
use crate::{RuntimeError, RuntimeResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Environment override pointing to a wasm checkpoint directory or
/// `unkernel-memory.bin` snapshot file to restore instead of cold-booting.
pub const ENV_UNKERNEL_RESTORE: &str = "MSB_WASM_RESTORE";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Admitted execution state shared by worker launch, disk translation and reconnect.
pub(crate) struct UnkernelRestore {
    pub(crate) manifest: Option<UnkernelCheckpointManifest>,
    pub(crate) memory: PathBuf,
    pub(crate) memory_sha256: Option<String>,
    pub(crate) frozen_attempt: Option<String>,
    pub(crate) live_cpus: Option<u8>,
    pub(crate) live_memory_mib: Option<u32>,
    pub(crate) actual_cpus: Option<u8>,
    pub(crate) actual_memory_mib: Option<u32>,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Resolve memory and its freeze owner together from the same execution state.
pub(crate) fn resolve_restore(config: &Config) -> RuntimeResult<Option<UnkernelRestore>> {
    if let Some(restore) = &config.vm.checkpoint_restore {
        return resolve_unkernel_checkpoint_dir(
            &restore.closure,
            Some(restore),
            config.vm.memory_cache_dir.as_deref(),
            config.vm.fs_state_limit(),
        )
        .map(Some);
    }
    if let Ok(raw) = env::var(ENV_UNKERNEL_RESTORE)
        && !raw.trim().is_empty()
    {
        let path = PathBuf::from(raw.trim());
        if path.is_dir() {
            return resolve_unkernel_checkpoint_dir(
                &path,
                None,
                config.vm.memory_cache_dir.as_deref(),
                config.vm.fs_state_limit(),
            )
            .map(Some);
        }
        if path.is_file() {
            return Ok(Some(UnkernelRestore {
                manifest: None,
                memory: path,
                memory_sha256: None,
                frozen_attempt: None,
                live_cpus: None,
                live_memory_mib: None,
                actual_cpus: None,
                actual_memory_mib: None,
            }));
        }
        return Err(RuntimeError::Custom(format!(
            "{ENV_UNKERNEL_RESTORE} does not point to an existing snapshot or checkpoint directory: {}",
            path.display()
        )));
    }
    Ok(None)
}

pub(crate) fn resolve_unkernel_checkpoint_dir(
    dir: &Path,
    request: Option<&CheckpointRestoreConfig>,
    memory_cache: Option<&Path>,
    fs_state_limit: usize,
) -> RuntimeResult<UnkernelRestore> {
    let manifest = read_unkernel_manifest(dir, request, memory_cache, fs_state_limit)?;
    if manifest.backend != AGENT_BACKEND_WASM || manifest.version != 1 {
        return Err(RuntimeError::Custom(format!(
            "unsupported wasm checkpoint manifest (backend={}, version={})",
            manifest.backend, manifest.version
        )));
    }
    match (manifest.workload_frozen, manifest.freeze_attempt.as_deref()) {
        (true, Some(owner)) => verify_snapshot_attempt_id(owner).map_err(RuntimeError::Custom)?,
        (false, None) => {}
        _ => {
            return Err(RuntimeError::Custom(
                "wasm checkpoint freeze_attempt disagrees with workload_frozen".into(),
            ));
        }
    }
    let (memory, memory_sha256) = resolve_unkernel_manifest_memory(dir, &manifest)?;
    Ok(UnkernelRestore {
        memory,
        memory_sha256: Some(memory_sha256),
        frozen_attempt: manifest.freeze_attempt.clone(),
        live_cpus: manifest.live_cpus.filter(|&n| n > 0),
        live_memory_mib: manifest.live_memory_mib.filter(|&m| m > 0),
        actual_cpus: manifest.actual_cpus.filter(|&n| n > 0),
        actual_memory_mib: manifest.actual_memory_mib.filter(|&m| m > 0),
        manifest: Some(manifest),
    })
}

fn read_unkernel_manifest(
    dir: &Path,
    request: Option<&CheckpointRestoreConfig>,
    memory_cache: Option<&Path>,
    fs_state_limit: usize,
) -> RuntimeResult<UnkernelCheckpointManifest> {
    let decode = |bytes: &[u8]| {
        serde_json::from_slice::<UnkernelCheckpointManifest>(bytes).map_err(|err| {
            RuntimeError::Custom(format!(
                "invalid wasm execution state; select the vm runtime for vm checkpoints: {err}"
            ))
        })
    };
    let sidecar = || {
        fs::read(dir.join(UNKERNEL_CHECKPOINT_MANIFEST))
            .map_err(|err| RuntimeError::Custom(format!("read wasm checkpoint manifest: {err}")))
    };

    // Only explicit development restores may discover the format from directory contents.
    if request.map_or_else(|| dir.join("checkpoint.json").exists(), |r| !r.local_branch) {
        let expected = request
            .map(|r| ObjectId::new(&r.checkpoint_root))
            .transpose()
            .map_err(|err| RuntimeError::Custom(format!("invalid checkpoint root: {err}")))?;
        let closure =
            CheckpointClosure::open(dir, expected.as_ref(), fs_state_limit).map_err(|err| {
                RuntimeError::Custom(format!("validate wasm checkpoint closure: {err}"))
            })?;
        let checkpoint = closure.checkpoint();
        let bytes = closure
            .read_object(&checkpoint.execution_state, 16 * 1024 * 1024)
            .map_err(|err| RuntimeError::Custom(format!("read wasm execution state: {err}")))?;
        let manifest = decode(&bytes)?;
        if request.is_some_and(|r| r.checkpoint_id != checkpoint.checkpoint_id)
            || manifest.checkpoint_id != checkpoint.checkpoint_id
        {
            return Err(RuntimeError::Custom("wasm checkpoint ID mismatch".into()));
        }
        let [extent] = closure.memory().extents.as_slice() else {
            return Err(RuntimeError::Custom(
                "expected one wasm memory extent".into(),
            ));
        };
        if !matches!(&extent.content, MemoryExtentContent::Object(content)
            if content.object_offset == 0 && content.object.as_str() == manifest.memory_file)
            || extent.start != 0
            || extent.length != manifest.memory_bytes
        {
            return Err(RuntimeError::Custom(
                "wasm memory object disagrees with checkpoint".into(),
            ));
        }
        closure
            .verify_memory_objects()
            .map_err(|err| RuntimeError::Custom(format!("verify wasm memory: {err}")))?;
        return Ok(manifest);
    }

    if request.is_some() || dir.join("branch.json").exists() {
        let branch = LocalBranchState::open(dir)
            .map_err(|err| RuntimeError::Custom(format!("validate wasm branch: {err}")))?;
        let bytes = sidecar()?;
        let digest = ObjectId::from_bytes(&bytes)
            .map_err(|err| RuntimeError::Custom(format!("hash wasm branch manifest: {err}")))?;
        if digest != branch.execution_state {
            return Err(RuntimeError::Custom(
                "wasm branch execution state digest mismatch".into(),
            ));
        }
        let manifest = decode(&bytes)?;
        if request.is_some_and(|r| r.checkpoint_id != branch.id)
            || manifest.checkpoint_id != branch.id
        {
            return Err(RuntimeError::Custom("wasm branch ID mismatch".into()));
        }
        if manifest.memory_file != UNKERNEL_CHECKPOINT_MEMORY {
            return Err(RuntimeError::Custom(
                "invalid wasm branch memory filename".into(),
            ));
        }
        // The cache backing may have been copied into the closure. Never open a
        // path supplied by branch.json or assume the two files share an inode.
        let memory = &branch.memory;
        let cache_name = memory
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".ram"))
            .and_then(|name| name.rsplit_once('-'));
        let cache_path = memory.path.parent().is_some_and(|parent| {
            parent.ends_with("branches")
                && memory_cache.is_none_or(|root| parent == root.join("branches"))
        }) && matches!(cache_name, Some((id, page)) if id == branch.id
            && page.parse::<u64>().is_ok_and(u64::is_power_of_two));
        if (memory.path != dir.join(UNKERNEL_CHECKPOINT_MEMORY) && !cache_path)
            || request.is_some_and(|r| r.memory_descriptor)
            || memory.memfd_lease.is_some()
            || memory.generation != branch.pause_generation
            || memory.topology != 1
            || !matches!(memory.regions.as_slice(), [region] if region.guest_address == 0
                && region.file_offset == 0 && region.length == manifest.memory_bytes)
        {
            return Err(RuntimeError::Custom(
                "wasm branch memory handoff mismatch".into(),
            ));
        }
        return Ok(manifest);
    }
    decode(&sidecar()?)
}

fn resolve_unkernel_manifest_memory(
    dir: &Path,
    manifest: &UnkernelCheckpointManifest,
) -> RuntimeResult<(PathBuf, String)> {
    if manifest.memory_file.starts_with("sha256:") {
        let id = ObjectId::new(&manifest.memory_file)
            .map_err(|err| RuntimeError::Custom(format!("invalid wasm memory object id: {err}")))?;
        let store = LocalObjectStore::open(dir)
            .map_err(|err| RuntimeError::Custom(format!("open checkpoint object store: {err}")))?;
        let object_path = store.object_path(&id);
        if !object_path.is_file() {
            return Err(RuntimeError::Custom(format!(
                "wasm checkpoint is missing memory object {}",
                object_path.display()
            )));
        }
        return Ok((object_path, id.hex().to_owned()));
    }
    if manifest.memory_file.contains('/')
        || manifest.memory_file.contains('\\')
        || manifest.memory_file.contains("..")
    {
        return Err(RuntimeError::Custom(format!(
            "invalid wasm checkpoint memory filename: {}",
            manifest.memory_file
        )));
    }
    let memory_path = dir.join(&manifest.memory_file);
    let digest = hash_restore_memory(&memory_path, manifest.memory_bytes)
        .map_err(|err| RuntimeError::Custom(format!("verify wasm restore memory: {err}")))?;
    Ok((memory_path, digest))
}

fn hash_restore_memory(path: &Path, expected: u64) -> io::Result<String> {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    #[cfg(windows)]
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    #[cfg(windows)]
    if metadata.file_attributes() & 0x400 != 0 {
        return Err(io::Error::other("unexpected memory reparse point"));
    }
    if !metadata.is_file() || metadata.len() != expected || expected == 0 {
        return Err(io::Error::other("memory file type or length mismatch"));
    }

    let mut hash = Sha256::new();
    let mut reader = BufReader::with_capacity(128 * 1024, file.take(expected.saturating_add(1)));
    let mut length = 0;
    loop {
        let bytes = reader.fill_buf()?;
        if bytes.is_empty() {
            break;
        }
        let count = bytes.len();
        hash.update(bytes);
        length += count as u64;
        reader.consume(count);
    }
    if length != expected {
        return Err(io::Error::other("memory length changed during admission"));
    }
    Ok(hex::encode(hash.finalize()))
}
