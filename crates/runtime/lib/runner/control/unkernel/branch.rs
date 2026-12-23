//! Direct local branch handoff creation for `unkernel` sandboxes.

use std::env;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::Ordering;

use microsandbox_image::checkpoint::ObjectId;
use microsandbox_protocol::AGENT_BACKEND_WASM;
use microsandbox_protocol::control::{
    BranchCreate, BranchResult, ControlError, JsonControlResponse,
};
use microsandbox_utils::copy::fast_copy;
use microsandbox_utils::private_file;

use super::checkpoint::CapturedSnapshotState;
use super::handler::UnkernelControlHandler;
use crate::backend::{
    MAX_SNAPSHOT_ATTEMPT_ID_BYTES, UNKERNEL_CHECKPOINT_MANIFEST, UNKERNEL_CHECKPOINT_MEMORY,
    UnkernelCheckpointManifest,
};
use crate::checkpoint::{CachedMemoryRegion, LocalBranchState, LocalMemory, write_private_file};
use crate::runner::control::handler::{Reply, Response};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl UnkernelControlHandler {
    pub(super) fn handle_branch_create(&self, request: BranchCreate) -> Response {
        let (Some(worker), Some(disk_auth)) = (&self.worker_client, &self.disk_authority) else {
            return Response::error(
                ControlError::rejected(
                    "unsupported_operation",
                    "wasm runtime: worker control and disk authority are required for branching",
                ),
                "wasm runtime: worker control and disk authority are required for branching",
            );
        };
        if let Err(msg) = Self::validate_safe_id(&request.branch_id, "branch id") {
            return Response::error(ControlError::rejected("invalid_request", &msg), msg);
        }
        if let Err(err) = microsandbox_types::validate_sandbox_name(&request.child_name) {
            let msg = err.to_string();
            return Response::error(ControlError::rejected("invalid_request", &msg), msg);
        }

        // Validate the SDK-reserved child directory and `.branch-reservation` token,
        // matching `CheckpointCoordinator::branch` (`<sandboxes_dir>/<child>/.branch-restore`).
        let source_dir = disk_auth.sandboxes_dir.join(&disk_auth.source_name);
        let child_dir = disk_auth.sandboxes_dir.join(&request.child_name);
        if child_dir == source_dir
            || !fs::symlink_metadata(&child_dir).is_ok_and(|m| m.file_type().is_dir())
        {
            let msg = "branch requires a reserved child directory".to_string();
            return Response::error(ControlError::rejected("branch_failed", &msg), msg);
        }
        let reservation = child_dir.join(".branch-reservation");
        let reservation_ok = fs::symlink_metadata(&reservation).is_ok_and(|m| {
            m.file_type().is_file() && m.len() <= MAX_SNAPSHOT_ATTEMPT_ID_BYTES as u64
        }) && fs::read_to_string(&reservation)
            .map(|contents| contents == request.branch_id)
            .unwrap_or(false);
        if !reservation_ok {
            let msg = "child reservation does not match branch attempt".to_string();
            return Response::error(ControlError::rejected("branch_failed", &msg), msg);
        }
        let destination = child_dir.join(".branch-restore");
        if fs::symlink_metadata(&destination).is_ok() {
            let msg = "child already has a branch handoff".to_string();
            return Response::error(ControlError::rejected("branch_failed", &msg), msg);
        }

        let branches_cache_dir = request.memory_cache_dir.join("branches");
        if let Err(err) = private_file::create_private_dir_all(&branches_cache_dir) {
            let msg = format!(
                "create branch memory cache dir {}: {err}",
                branches_cache_dir.display()
            );
            return Response::error(ControlError::rejected("branch_failed", &msg), msg);
        }
        #[cfg(unix)]
        let page_size: u64 = {
            if let Err(err) =
                fs::set_permissions(&branches_cache_dir, fs::Permissions::from_mode(0o700))
            {
                let msg = format!(
                    "set permissions on branch memory cache dir {}: {err}",
                    branches_cache_dir.display()
                );
                return Response::error(ControlError::rejected("branch_failed", &msg), msg);
            }
            // SAFETY: Standard POSIX sysconf query for native page size.
            let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            if ps > 0 { ps as u64 } else { 4096 }
        };
        #[cfg(not(unix))]
        let page_size: u64 = 4096;

        let staging = child_dir.join(format!(
            ".branch-restore.staging.{}.{}",
            std::process::id(),
            disk_auth.generation.load(Ordering::Acquire)
        ));
        if let Err(err) = private_file::create_private_dir_all(&staging) {
            let msg = format!("create branch staging dir {}: {err}", staging.display());
            return Response::error(ControlError::rejected("branch_failed", &msg), msg);
        }

        let ram_path = branches_cache_dir.join(format!("{}-{page_size}.ram", request.branch_id));
        let ram_tmp = branches_cache_dir.join(format!(
            "{}-{page_size}.ram.tmp.{}",
            request.branch_id,
            std::process::id()
        ));

        let capture_result = self.capture_live(
            worker,
            &request.branch_id,
            &staging,
            Some(&ram_tmp),
            request.guest_flush,
            request.record_integrity,
        );

        let CapturedSnapshotState {
            freeze_attempt,
            bytes,
            disks,
            owned_volumes,
            disk_topology,
            pause_generation,
            available_mounts_synced,
        } = match capture_result {
            Ok(v) => v,
            Err(msg) => {
                let _ = fs::remove_file(&ram_tmp);
                let _ = fs::remove_dir_all(&staging);
                return Response::error(ControlError::rejected("branch_failed", &msg), msg);
            }
        };

        #[cfg(unix)]
        if let Err(err) = fs::set_permissions(&ram_tmp, fs::Permissions::from_mode(0o400)) {
            let _ = fs::remove_file(&ram_tmp);
            let _ = fs::remove_dir_all(&staging);
            let msg = format!(
                "set read-only permissions on branch memory {}: {err}",
                ram_tmp.display()
            );
            return Response::error(ControlError::rejected("branch_failed", &msg), msg);
        }
        if let Err(err) = fs::rename(&ram_tmp, &ram_path) {
            let _ = fs::remove_file(&ram_tmp);
            let _ = fs::remove_dir_all(&staging);
            let msg = format!("publish branch memory {}: {err}", ram_path.display());
            return Response::error(ControlError::rejected("branch_failed", &msg), msg);
        }

        // Link/copy the encoded unkernel memory snapshot inside `<staging>/unkernel-memory.bin`
        // so `UnkernelBackend::resolve_restore_snapshot` discovers it directly in `restore.closure`.
        let closure_memory = staging.join(UNKERNEL_CHECKPOINT_MEMORY);
        if let Err(link_err) = fs::hard_link(&ram_path, &closure_memory)
            && let Err(copy_err) = fast_copy(&ram_path, &closure_memory)
        {
            let _ = fs::remove_dir_all(&staging);
            let msg = format!(
                "stage wasm branch memory {} -> {}: link={link_err}, copy={copy_err}",
                ram_path.display(),
                closure_memory.display()
            );
            return Response::error(ControlError::rejected("branch_failed", &msg), msg);
        }

        let live_cpus = self.current_vcpus();
        let live_memory_mib = self.current_memory_mib();
        let actual_cpus = self.actual_vcpus_u8();
        let actual_memory_mib = self.actual_memory_mib_u32();
        let manifest = UnkernelCheckpointManifest {
            backend: AGENT_BACKEND_WASM.to_owned(),
            version: 1,
            workload_frozen: freeze_attempt.is_some(),
            freeze_attempt,
            checkpoint_id: request.branch_id.clone(),
            memory_file: UNKERNEL_CHECKPOINT_MEMORY.to_owned(),
            memory_bytes: bytes,
            cpus: live_cpus,
            memory_mib: live_memory_mib,
            live_cpus: Some(live_cpus),
            live_memory_mib: Some(live_memory_mib),
            actual_cpus: Some(actual_cpus),
            actual_memory_mib: Some(actual_memory_mib),
            disks: disk_topology,
        };
        let manifest_bytes = match serde_json::to_vec_pretty(&manifest) {
            Ok(b) => b,
            Err(err) => {
                let _ = fs::remove_dir_all(&staging);
                let msg = format!("serialize wasm branch manifest: {err}");
                return Response::error(ControlError::rejected("branch_failed", &msg), msg);
            }
        };
        if let Err(err) =
            write_private_file(&staging.join(UNKERNEL_CHECKPOINT_MANIFEST), &manifest_bytes)
        {
            let _ = fs::remove_dir_all(&staging);
            let msg = format!("write wasm branch manifest: {err}");
            return Response::error(ControlError::rejected("branch_failed", &msg), msg);
        }

        let execution_state = match ObjectId::from_bytes(&manifest_bytes) {
            Ok(id) => id,
            Err(err) => {
                let _ = fs::remove_dir_all(&staging);
                let msg = format!("compute branch execution state digest: {err}");
                return Response::error(ControlError::rejected("branch_failed", &msg), msg);
            }
        };
        let branch_state = LocalBranchState {
            id: request.branch_id,
            architecture: env::consts::ARCH.to_string(),
            pause_generation,
            execution_state,
            devices: Vec::new(),
            resources: self.captured_resources(available_mounts_synced),
            disks,
            owned_volumes,
            memory: LocalMemory {
                path: ram_path,
                memfd_lease: None,
                regions: vec![CachedMemoryRegion {
                    guest_address: 0,
                    file_offset: 0,
                    length: bytes,
                }],
                generation: pause_generation,
                topology: 1,
            },
            vcpus: self.boot_vcpus,
            max_cpus: self.max_vcpus,
            memory_mib: self.boot_memory_mib,
            max_memory_mib: self.max_memory_mib,
        };
        let branch_json_res = serde_json::to_vec_pretty(&branch_state)
            .map_err(|e| e.to_string())
            .and_then(|json| {
                write_private_file(&staging.join("branch.json"), &json).map_err(|e| e.to_string())
            });
        if let Err(err) = branch_json_res {
            let _ = fs::remove_dir_all(&staging);
            let msg = format!("write branch.json: {err}");
            return Response::error(ControlError::rejected("branch_failed", &msg), msg);
        }

        if let Err(err) = fs::rename(&staging, &destination) {
            let _ = fs::remove_dir_all(&staging);
            let msg = format!("publish branch handoff {}: {err}", destination.display());
            return Response::error(ControlError::rejected("branch_failed", &msg), msg);
        }

        Response {
            json: JsonControlResponse {
                ok: true,
                ..Default::default()
            },
            framed: Reply::Branch(BranchResult { path: destination }),
        }
    }
}
