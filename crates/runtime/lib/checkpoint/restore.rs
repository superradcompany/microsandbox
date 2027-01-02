//! Eager construction-only reconstruction from a validated checkpoint closure.

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::time::Instant;

use microsandbox_image::checkpoint::{
    CheckpointClosure, CheckpointGeometry, MemoryExtent, MemoryExtentContent, ObjectId,
    ResourceDescriptor, ResourceTreatment,
};
use microsandbox_protocol::core::{
    WORKLOAD_TRANSPORT_BARRIER_VERSION, WorkloadTransportCredit, WorkloadTransportPosition,
};
use microsandbox_protocol::message::{MessageType, PROTOCOL_VERSION};
use microsandbox_protocol::restore_transport::GuestReady;

use super::MAX_MEMORY_OBJECT_BYTES;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const MAX_EXECUTION_STATE_BYTES: u64 = 512 * 1024 * 1024;
const CACHED_COPY_CHUNK_BYTES: u64 = 4 * 1024 * 1024;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Fully admitted checkpoint state ready to install during [`msb_krun::Vm::enter`].
pub(crate) struct PreparedCheckpointRestore {
    geometry: CheckpointGeometry,
    required_intercept_ca: Option<String>,
    execution: msb_krun::ExecutionState,
    devices: Vec<PreparedDeviceRestore>,
    memory: Option<CheckpointMemoryRestore>,
    local_memory: Option<msb_krun::PrivateMemoryBacking>,
    local_disks: Option<super::local_disk::LocalDiskAdmissions>,
    agent: RestoredAgentState,
}

/// Agent identity and latch attempt restored with the guest memory image.
pub(crate) struct RestoredAgentState {
    /// Exact inherited RAM pin, handed once to the child's capture coordinator.
    pub(crate) inherited_memory: Option<super::local_memory::LocalMemoryPin>,
    /// Host-only backend reconstruction diagnostics, populated before activation.
    pub(crate) external_mount_reports: Vec<ExternalMountReport>,
    /// Protocol generation spoken by the captured agent.
    pub(crate) protocol_generation: u8,
    /// Cached ready payload used for post-activation client handshakes.
    pub(crate) ready: GuestReady,
    /// Checkpoint attempt that owns the captured workload freeze.
    pub(crate) attempt_id: String,
    /// Complete host input admitted before the captured freeze acknowledgement.
    pub(crate) host_input: WorkloadTransportPosition,
    /// Absolute guest grants, including debt retained by inherited stdin.
    pub(crate) input_credit: WorkloadTransportCredit,
    /// Complete dedicated guest bulk output observed before capture.
    pub(crate) guest_bulk_bytes_target: u64,
}

/// One external backend's reconstruction report, shared only within the destination runtime.
pub(crate) struct ExternalMountReport {
    pub(crate) guest_path: String,
    pub(crate) unavailable: Option<String>,
    pub(crate) stale_inodes: std::sync::Arc<std::sync::Mutex<Vec<u64>>>,
}

enum PreparedDeviceRestore {
    Block {
        device_id: String,
        state: msb_krun::BlockDeviceState,
    },
    Virtio(msb_krun::VirtioDeviceState),
}

struct CheckpointMemoryRestore {
    closure: CheckpointClosure,
    progress: Option<crate::startup_progress::StartupProgressCallback>,
}

/// Memory source for a durable full restore. Local branches always use their inherited backing.
pub(crate) enum DurableMemoryRestore {
    /// Read and verify closure objects into private anonymous guest RAM.
    Eager,
    /// Copy the verified memory cache into private anonymous guest RAM. No cache page stays
    /// mapped into the guest, so tenants restored from one snapshot never share RAM.
    CachedCopy(PathBuf),
    /// Map the verified memory cache copy-on-write; children share clean pages.
    CopyOnWrite(PathBuf),
}

impl DurableMemoryRestore {
    /// Decode the wire `(forked, memory_mode)` pair into a single validated restore mode.
    pub(crate) fn from_wire(
        restore: &crate::launch::CheckpointRestoreConfig,
        cache_dir: Option<PathBuf>,
    ) -> Result<Self, String> {
        let require_cache = || {
            cache_dir.ok_or_else(|| {
                "cached restore memory requires its backend-resolved cache directory".to_string()
            })
        };
        match (restore.forked, restore.memory_mode) {
            (false, None) => Ok(Self::Eager),
            (false, Some(crate::launch::WireRestoreMemoryMode::CachedCopy)) => {
                Ok(Self::CachedCopy(require_cache()?))
            }
            (true, None) => Ok(Self::CopyOnWrite(require_cache()?)),
            (true, Some(_)) => {
                Err("restore memory_mode cannot be combined with copy-on-write memory".into())
            }
        }
    }
}

/// Eager restore whose object bytes come from an immutable, already verified cache entry.
struct CachedCopyMemoryRestore {
    closure: CheckpointClosure,
    cached: super::CachedMemory,
    cache_prepare_us: u128,
}

/// Per-restore copy statistics, reported with the uncached eager restore's field names.
#[derive(Debug, Default, PartialEq, Eq)]
struct CachedCopyStats {
    guest_write_us: u128,
    zero_write_us: u128,
    guest_object_bytes: u64,
    zero_bytes: u64,
    object_extent_count: usize,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl PreparedCheckpointRestore {
    /// Captured additional block devices in transport order, including unmapped ones.
    pub(crate) fn additional_blocks(&self) -> Vec<(&str, &msb_krun::BlockDeviceState)> {
        let mut blocks: Vec<_> = self
            .devices
            .iter()
            .filter_map(|device| match device {
                PreparedDeviceRestore::Block { device_id, state }
                    if !matches!(device_id.as_str(), "vda" | "vdb") =>
                {
                    Some((device_id.as_str(), state))
                }
                _ => None,
            })
            .collect();
        blocks.sort_by_key(|(_, state)| state.transport.irq_line);
        blocks
    }

    /// Seed the journal while this runtime retains the exact admitted immutable files.
    pub(crate) fn seed_root_disk(
        &self,
        runtime_dir: &std::path::Path,
        vm: &crate::vm::VmConfig,
    ) -> Result<(), String> {
        if let Some(memory) = &self.memory {
            super::disk::seed_restored_root_disk(runtime_dir, vm, &memory.closure)?;
        } else if let Some(admitted) = &self.local_disks {
            super::disk::seed_local_root_disk(runtime_dir, vm, admitted)?;
        }
        Ok(())
    }

    /// Decode a local handoff and pin its RAM before constructing any guest mappings.
    pub(crate) fn open_local(
        root: PathBuf,
        expected_id: &str,
        memory_descriptor: bool,
        fs_state_limit: usize,
    ) -> Result<Self, String> {
        let state = super::LocalBranchState::open(&root).map_err(|e| e.to_string())?;
        if state.id != expected_id {
            return Err("local branch identity differs".into());
        }
        let local_disks = super::local_disk::LocalDiskAdmissions::open(&root, &state.disks)
            .map_err(|e| e.to_string())?;
        let read = |id: &ObjectId, limit| {
            super::LocalBranchState::read_object(&root, id, limit).map_err(|e| e.to_string())
        };
        let execution = msb_krun::ExecutionState::decode(&read(
            &state.execution_state,
            MAX_EXECUTION_STATE_BYTES,
        )?)
        .map_err(|e| e.to_string())?;
        if execution.pause_generation() != state.pause_generation {
            return Err("branch execution epoch differs".into());
        }
        let devices = decode_devices(
            &state.devices,
            state.pause_generation,
            fs_state_limit,
            |id| super::LocalBranchState::object_len(&root, id).map_err(|e| e.to_string()),
            read,
        )?;
        let resource = state
            .resources
            .iter()
            .find(|r| r.id == "guest:agentd")
            .ok_or("branch has no captured agent identity")?;
        let mut agent = parse_restored_agent_resource(resource, &state.id)?;
        if memory_descriptor != state.memory.memfd_lease.is_some() {
            return Err("branch memory descriptor differs from handoff".into());
        }
        #[cfg(target_os = "linux")]
        let transferred = if memory_descriptor {
            use std::os::fd::FromRawFd;
            // The strict launcher contract reserves this descriptor; consume it exactly once.
            // Check existence before constructing an owned File, including manual invocations.
            if unsafe { libc::fcntl(crate::launch::BRANCH_MEMORY_FD, libc::F_GETFD) } < 0 {
                return Err("missing inherited branch memory".into());
            }
            Some(unsafe { std::fs::File::from_raw_fd(crate::launch::BRANCH_MEMORY_FD) })
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        let transferred = None;
        let pin = state
            .memory
            .pin_backing(transferred.as_ref())
            .map_err(|e| e.to_string())?;
        let file = pin.file().try_clone().map_err(|e| e.to_string())?;
        agent.inherited_memory = Some(pin);
        let regions = state
            .memory
            .regions
            .into_iter()
            .map(|region| msb_krun::PrivateMemoryRegion {
                guest_address: region.guest_address,
                length: region.length,
                file_offset: region.file_offset,
            })
            .collect();
        let backing = msb_krun::PrivateMemoryBacking::new(file, regions)
            .map_err(|e| e.to_string())?
            .with_capture_baseline();
        Ok(Self {
            required_intercept_ca: super::network::intercept_ca_requirement(&state.resources)?,
            geometry: CheckpointGeometry {
                vcpus: state.vcpus,
                max_vcpus: state.max_cpus.max(state.vcpus),
                memory_mib: state.memory_mib,
                max_memory_mib: state.max_memory_mib.max(state.memory_mib),
            },
            execution,
            devices,
            memory: None,
            local_memory: Some(backing),
            local_disks,
            agent,
        })
    }

    /// Resolve and decode every construction-time state envelope before building the VM.
    pub(crate) fn open(
        root: PathBuf,
        expected_root: &str,
        fs_state_limit: usize,
    ) -> Result<Self, String> {
        let total_started = Instant::now();
        let expected = ObjectId::new(expected_root).map_err(|error| error.to_string())?;
        let closure_started = Instant::now();
        let closure = CheckpointClosure::open(root, Some(&expected), fs_state_limit)
            .map_err(|error| format!("validate checkpoint closure: {error}"))?;
        let closure_open_us = closure_started.elapsed().as_micros();
        let pause_generation = closure.checkpoint().pause_generation;
        let agent_started = Instant::now();
        let agent = parse_restored_agent(&closure)?;
        let agent_parse_us = agent_started.elapsed().as_micros();

        let execution_started = Instant::now();
        let execution_bytes = closure
            .read_object(
                &closure.checkpoint().execution_state,
                MAX_EXECUTION_STATE_BYTES,
            )
            .map_err(|error| format!("read checkpoint execution state: {error}"))?;
        let execution = msb_krun::ExecutionState::decode(&execution_bytes)
            .map_err(|error| format!("decode checkpoint execution state: {error}"))?;
        if execution.pause_generation() != pause_generation {
            return Err("execution state does not belong to the checkpoint epoch".into());
        }
        let execution_us = execution_started.elapsed().as_micros();

        let devices_started = Instant::now();
        let devices = decode_devices(
            &closure.checkpoint().devices,
            pause_generation,
            fs_state_limit,
            |id| closure.object_len(id).map_err(|e| e.to_string()),
            |id, limit| closure.read_object(id, limit).map_err(|e| e.to_string()),
        )?;
        let devices_us = devices_started.elapsed().as_micros();
        tracing::info!(
            target: "microsandbox_checkpoint_timing",
            operation = "restore_prepare",
            checkpoint_id = closure.checkpoint().checkpoint_id,
            total_us = total_started.elapsed().as_micros(),
            closure_open_us,
            agent_parse_us,
            execution_us,
            devices_us,
            device_count = devices.len(),
            memory_extent_count = closure.memory().extents.len(),
            "checkpoint restore preparation timing"
        );

        Ok(Self {
            required_intercept_ca: super::network::intercept_ca_requirement(
                &closure.checkpoint().resources,
            )?,
            geometry: closure.checkpoint().geometry,
            execution,
            devices,
            memory: Some(CheckpointMemoryRestore {
                closure,
                progress: None,
            }),
            local_memory: None,
            local_disks: None,
            agent,
        })
    }

    /// A captured guest trusts the CA used when it booted. Compare the actual
    /// destination proxy identity before restoring devices or resuming guest code.
    pub(crate) fn validate_intercept_ca(&self, destination: Option<&str>) -> Result<(), String> {
        super::network::validate_intercept_ca(self.required_intercept_ca.as_deref(), destination)
    }

    /// Validate the launcher configuration before preparing RAM backing or entering the VM.
    pub(crate) fn validate_geometry(&self, config: &crate::vm::VmConfig) -> Result<(), String> {
        let requested = CheckpointGeometry {
            vcpus: config.vcpus,
            max_vcpus: config.max_cpus.max(config.vcpus),
            memory_mib: config.memory_mib,
            max_memory_mib: config.max_memory_mib.max(config.memory_mib),
        };
        if requested != self.geometry {
            return Err("restore VM construction geometry differs from captured geometry".into());
        }
        Ok(())
    }

    /// Install all restore sources and leave the VM at an explicit activation gate.
    pub(crate) fn install(
        self,
        vm: &mut msb_krun::Vm,
        memory: DurableMemoryRestore,
        progress: crate::startup_progress::StartupProgressCallback,
    ) -> Result<RestoredAgentState, String> {
        vm.set_execution_restore(self.execution);
        if let Some(backing) = self.local_memory {
            vm.set_private_memory_backing(backing);
        } else {
            let mut durable = self
                .memory
                .ok_or("durable restore has no checkpoint memory closure")?;
            match memory {
                DurableMemoryRestore::Eager => {
                    durable.progress = Some(progress);
                    vm.set_memory_restore(durable);
                }
                DurableMemoryRestore::CachedCopy(root) => {
                    let started = Instant::now();
                    let cached = materialize_cached_memory(&durable.closure, root, progress)?;
                    vm.set_memory_restore(CachedCopyMemoryRestore {
                        closure: durable.closure,
                        cached,
                        cache_prepare_us: started.elapsed().as_micros(),
                    });
                }
                DurableMemoryRestore::CopyOnWrite(root) => {
                    let cached = materialize_cached_memory(&durable.closure, root, progress)?;
                    tracing::info!(
                        cache_hit = cached.cache_hit,
                        prepare_us = cached.prepare_us,
                        "prepared private memory backing"
                    );
                    let regions = cached
                        .regions
                        .into_iter()
                        .map(|region| msb_krun::PrivateMemoryRegion {
                            guest_address: region.guest_address,
                            length: region.length,
                            file_offset: region.file_offset,
                        })
                        .collect();
                    let backing = msb_krun::PrivateMemoryBacking::new(cached.file, regions)
                        .map_err(|e| e.to_string())?;
                    vm.set_private_memory_backing(backing);
                }
            }
        }
        for device in self.devices {
            match device {
                PreparedDeviceRestore::Block { device_id, state } => {
                    vm.add_block_device_restore(device_id, state);
                }
                PreparedDeviceRestore::Virtio(state) => vm.add_virtio_device_restore(state),
            }
        }
        vm.set_start_paused(true);
        Ok(self.agent)
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl msb_krun::VmMemoryRestoreSource for CheckpointMemoryRestore {
    fn restore(&mut self, target: &mut dyn msb_krun::VmMemoryRestoreTarget) -> io::Result<()> {
        let total_started = Instant::now();
        let mut zero_write_us = 0u128;
        let mut zero_bytes = 0u64;
        let mut guest_write_us = 0u128;
        let mut guest_object_bytes = 0u64;
        let mut object_extent_count = 0usize;
        let mut objects: BTreeMap<ObjectId, Vec<(msb_krun::GuestMemoryRange, u64)>> =
            BTreeMap::new();
        for extent in &self.closure.memory().extents {
            let range = msb_krun::GuestMemoryRange::new(extent.start, extent.length)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
            match &extent.content {
                MemoryExtentContent::Zero => {
                    let write_started = Instant::now();
                    target.write_zero(range)?;
                    zero_write_us += write_started.elapsed().as_micros();
                    zero_bytes = zero_bytes.saturating_add(range.length());
                }
                MemoryExtentContent::Object(content) => {
                    object_extent_count += 1;
                    objects
                        .entry(content.object.clone())
                        .or_default()
                        .push((range, content.object_offset));
                }
            }
        }

        // Read and identity-check each packed object exactly once with bounded read-ahead.
        // Guest ranges are disjoint and only this construction thread writes them; workers
        // never obtain guest-memory access or permit activation before verification completes.
        // Count required object-backed slices, not untouched capacity or bytes verified
        // speculatively by reader threads. The existing observer coalesces these updates.
        let total_bytes = objects
            .values()
            .flatten()
            .map(|(range, _)| range.length())
            .sum();
        let report_progress = |completed_bytes| {
            if let Some(progress) = &self.progress {
                progress(crate::startup_progress::StartupProgress {
                    phase: crate::startup_progress::StartupPhase::PreparingSnapshot,
                    completed_bytes,
                    total_bytes: Some(total_bytes),
                });
            }
        };
        report_progress(0);
        let object_count = objects.len();
        let pipeline = super::object_pipeline::consume_verified_objects(
            objects,
            |id, bytes| {
                self.closure
                    .read_object_into(id, MAX_MEMORY_OBJECT_BYTES, bytes)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))
            },
            |extents, bytes| {
                for (range, offset) in extents {
                    let start = usize::try_from(offset).map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "memory object offset is too large",
                        )
                    })?;
                    let length = usize::try_from(range.length()).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "memory extent is too large")
                    })?;
                    let end = start.checked_add(length).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "memory object slice overflows")
                    })?;
                    let slice = bytes.get(start..end).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "memory object slice exceeds verified bytes",
                        )
                    })?;
                    let write_started = Instant::now();
                    target.write_bytes(range, slice)?;
                    guest_write_us += write_started.elapsed().as_micros();
                    guest_object_bytes = guest_object_bytes.saturating_add(range.length());
                }
                report_progress(guest_object_bytes);
                Ok(())
            },
        )?;
        tracing::info!(
            target: "microsandbox_checkpoint_timing",
            operation = "restore_memory",
            total_us = total_started.elapsed().as_micros(),
            object_read_us = pipeline.read_us + pipeline.hash_us,
            object_io_worker_us = pipeline.read_us,
            object_hash_worker_us = pipeline.hash_us,
            object_pipeline_us = pipeline.elapsed_us,
            guest_write_us,
            zero_write_us,
            object_count,
            object_extent_count,
            object_bytes = pipeline.object_bytes,
            guest_object_bytes,
            zero_bytes,
            "checkpoint memory restore timing"
        );
        Ok(())
    }
}

impl msb_krun::VmMemoryRestoreSource for CachedCopyMemoryRestore {
    fn restore(&mut self, target: &mut dyn msb_krun::VmMemoryRestoreTarget) -> io::Result<()> {
        let copy_started = Instant::now();
        let copy = restore_cached_extents(&self.closure.memory().extents, &self.cached, target)?;
        let copy_us = copy_started.elapsed().as_micros();
        tracing::info!(
            target: "microsandbox_checkpoint_timing",
            operation = "restore_memory",
            cached_copy = true,
            cache_hit = self.cached.cache_hit,
            cache_prepare_us = self.cache_prepare_us,
            total_us = self.cache_prepare_us + copy_us,
            copy_us,
            guest_write_us = copy.guest_write_us,
            zero_write_us = copy.zero_write_us,
            object_extent_count = copy.object_extent_count,
            guest_object_bytes = copy.guest_object_bytes,
            zero_bytes = copy.zero_bytes,
            "checkpoint memory restore timing"
        );
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Methods: Restore diagnostics
//--------------------------------------------------------------------------------------------------

impl RestoredAgentState {
    /// Atomically publish health after backend reconstruction and before public activation.
    pub(crate) fn publish_mount_warnings(
        &self,
        runtime_dir: &std::path::Path,
    ) -> Result<(), String> {
        use std::io::Write;
        let warnings = self.external_mount_reports.iter().filter_map(|report| {
            let stale_inodes = report.stale_inodes.lock().unwrap().clone();
            let reason = match &report.unavailable {
                Some(reason) => reason.clone(),
                None if !stale_inodes.is_empty() => "captured objects are missing, replaced, or changed; backend requests for their retained handles return ESTALE (clean cached reads may still succeed)".into(),
                None => return None,
            };
            Some(microsandbox_types::ExternalMountWarning { guest_path: report.guest_path.clone(), reason, stale_inodes })
        }).collect::<Vec<_>>();
        // The guest can write /.msb (runtime_dir); these host-authored diagnostics
        // must live outside that share so resumed code cannot erase the warning.
        let sandbox_dir = runtime_dir
            .parent()
            .ok_or("runtime has no host-only parent")?;
        let mut file = tempfile::NamedTempFile::new_in(sandbox_dir).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        microsandbox_utils::private_file::harden(file.as_file(), false)
            .map_err(|error| error.to_string())?;
        file.write_all(&serde_json::to_vec(&warnings).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        // These warnings are diagnostics, not recovery state. Readers need a complete atomic
        // replacement, but a disk flush must not delay guest activation. Closing the handle
        // before replacement also permits renaming on Windows; TempPath cleans up on failure.
        let path = file.into_temp_path();
        super::replace_file(&path, &sandbox_dir.join("restore-mount-warnings.json"))
            .map_err(|e| e.to_string())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Verify closure objects once into the host cache, or reuse an already verified entry.
fn materialize_cached_memory(
    closure: &CheckpointClosure,
    root: PathBuf,
    progress: crate::startup_progress::StartupProgressCallback,
) -> Result<super::CachedMemory, String> {
    super::MemoryCache::open(root)
        .map_err(|e| e.to_string())?
        .with_progress(progress)
        .materialize_parallel(
            closure.memory(),
            &closure.checkpoint().memory,
            |id, bytes| {
                closure
                    .read_object_into(id, MAX_MEMORY_OBJECT_BYTES, bytes)
                    .map_err(io::Error::other)
            },
        )
        .map_err(|e| e.to_string())
}

/// Copy every object extent from a cache entry into guest RAM and zero the rest.
fn restore_cached_extents(
    extents: &[MemoryExtent],
    cached: &super::CachedMemory,
    target: &mut dyn msb_krun::VmMemoryRestoreTarget,
) -> io::Result<CachedCopyStats> {
    let expected = cached
        .regions
        .last()
        .and_then(|region| region.file_offset.checked_add(region.length))
        .ok_or_else(|| invalid_data("cached memory has an empty or overflowing topology"))?;
    if cached.file.metadata()?.len() != expected {
        return Err(invalid_data(
            "cached memory entry length differs from its topology",
        ));
    }
    copy_cached_extents_chunked(
        extents,
        &cached.regions,
        &cached.file,
        expected,
        CACHED_COPY_CHUNK_BYTES,
        target,
    )
}

fn copy_cached_extents_chunked(
    extents: &[MemoryExtent],
    regions: &[super::CachedMemoryRegion],
    file: &std::fs::File,
    file_length: u64,
    chunk_bytes: u64,
    target: &mut dyn msb_krun::VmMemoryRestoreTarget,
) -> io::Result<CachedCopyStats> {
    let mut plan = Vec::with_capacity(extents.len());
    for extent in extents {
        let range = msb_krun::GuestMemoryRange::new(extent.start, extent.length)
            .map_err(|error| invalid_data(&error.to_string()))?;
        let offset = match &extent.content {
            MemoryExtentContent::Zero => None,
            MemoryExtentContent::Object(_) => {
                let offset = cached_file_offset(regions, range.start(), range.length())?;
                if offset
                    .checked_add(range.length())
                    .is_none_or(|end| end > file_length)
                {
                    return Err(invalid_data("cached memory extent exceeds its cache entry"));
                }
                Some(offset)
            }
        };
        plan.push((range, offset));
    }

    let mut copy = CachedCopyStats::default();
    let mut buffer = Vec::new();
    let chunk_limit = chunk_bytes.max(1);
    for (range, offset) in plan {
        match offset {
            None => {
                let started = Instant::now();
                target.write_zero(range)?;
                copy.zero_write_us += started.elapsed().as_micros();
                copy.zero_bytes = copy.zero_bytes.saturating_add(range.length());
            }
            Some(offset) => {
                let started = Instant::now();
                let mut remaining = range.length();
                let mut guest_addr = range.start();
                let mut file_offset = offset;
                while remaining > 0 {
                    let count_u64 = remaining.min(chunk_limit);
                    let count = count_u64 as usize;
                    if buffer.len() < count {
                        buffer.resize(count, 0);
                    }
                    read_exact_at(file, &mut buffer[..count], file_offset)?;
                    let chunk_range = msb_krun::GuestMemoryRange::new(guest_addr, count_u64)
                        .map_err(|error| invalid_data(&error.to_string()))?;
                    target.write_bytes(chunk_range, &buffer[..count])?;
                    guest_addr += count_u64;
                    file_offset += count_u64;
                    remaining -= count_u64;
                }
                copy.guest_write_us += started.elapsed().as_micros();
                copy.guest_object_bytes = copy.guest_object_bytes.saturating_add(range.length());
                copy.object_extent_count += 1;
            }
        }
    }
    Ok(copy)
}

/// Offset of a guest span inside the flat cache entry. The span must lie in one region.
fn cached_file_offset(
    regions: &[super::CachedMemoryRegion],
    start: u64,
    length: u64,
) -> io::Result<u64> {
    let index = regions
        .partition_point(|region| region.guest_address.saturating_add(region.length) <= start);
    let region = regions
        .get(index)
        .filter(|region| region.guest_address <= start)
        .ok_or_else(|| invalid_data("memory extent lies outside the cached topology"))?;
    let end = start
        .checked_add(length)
        .ok_or_else(|| invalid_data("memory extent overflows"))?;
    if region
        .guest_address
        .checked_add(region.length)
        .is_none_or(|region_end| end > region_end)
    {
        return Err(invalid_data(
            "memory extent crosses a cached region boundary",
        ));
    }
    region
        .file_offset
        .checked_add(start - region.guest_address)
        .ok_or_else(|| invalid_data("cached memory offset overflows"))
}

#[cfg(unix)]
fn read_exact_at(file: &std::fs::File, buffer: &mut [u8], offset: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(file, buffer, offset)
}

#[cfg(windows)]
fn read_exact_at(file: &std::fs::File, mut buffer: &mut [u8], mut offset: u64) -> io::Result<()> {
    while !buffer.is_empty() {
        match std::os::windows::fs::FileExt::seek_read(file, buffer, offset)? {
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            read => {
                buffer = &mut buffer[read..];
                offset += read as u64;
            }
        }
    }
    Ok(())
}

fn invalid_data(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

fn decode_devices(
    references: &[microsandbox_image::checkpoint::DeviceStateRef],
    pause_generation: u64,
    fs_state_limit: usize,
    object_len: impl Fn(&ObjectId) -> Result<u64, String>,
    mut read: impl FnMut(&ObjectId, u64) -> Result<Vec<u8>, String>,
) -> Result<Vec<PreparedDeviceRestore>, String> {
    let mut devices = Vec::with_capacity(references.len());
    for device in references {
        let max_state_bytes = device.max_state_bytes(fs_state_limit);
        if device.is_virtio_fs()
            && object_len(&device.state)
                .map_err(|error| format!("read checkpoint device {}: {error}", device.device_id))?
                > max_state_bytes
        {
            return Err(format!(
                "read checkpoint device {}: {}",
                device.device_id,
                microsandbox_image::checkpoint::fs_state_budget_error(fs_state_limit)
            ));
        }
        let bytes = read(&device.state, max_state_bytes)
            .map_err(|error| format!("read checkpoint device {}: {error}", device.device_id))?;
        if device.device_type == 2 {
            let state = msb_krun::BlockDeviceState::decode(&bytes).map_err(|error| {
                format!(
                    "decode checkpoint block device {}: {error}",
                    device.device_id
                )
            })?;
            if state.pause_generation != pause_generation {
                return Err(format!(
                    "block device {} does not belong to the checkpoint epoch",
                    device.device_id
                ));
            }
            devices.push(PreparedDeviceRestore::Block {
                device_id: device.device_id.clone(),
                state,
            });
        } else {
            let state = device
                .decode_virtio_state(&bytes, fs_state_limit)
                .map_err(|error| {
                    format!(
                        "decode checkpoint virtio device {}: {error}",
                        device.device_id
                    )
                })?;
            if state.pause_generation != pause_generation || state.device_id != device.device_id {
                return Err(format!(
                    "virtio device {} does not belong to the checkpoint binding/epoch",
                    device.device_id
                ));
            }
            devices.push(PreparedDeviceRestore::Virtio(state));
        }
    }
    Ok(devices)
}

fn parse_restored_agent(closure: &CheckpointClosure) -> Result<RestoredAgentState, String> {
    let resource = closure
        .checkpoint()
        .resources
        .iter()
        .find(|resource| resource.id == "guest:agentd")
        .ok_or_else(|| "checkpoint has no serialized guest agent identity".to_string())?;
    parse_restored_agent_resource(resource, &closure.checkpoint().checkpoint_id)
}

fn parse_restored_agent_resource(
    resource: &ResourceDescriptor,
    checkpoint_id: &str,
) -> Result<RestoredAgentState, String> {
    if resource.kind != "agent" || resource.treatment != ResourceTreatment::Serialize {
        return Err("checkpoint guest agent has an incompatible resource treatment".into());
    }
    let value = |key: &str| {
        resource
            .binding
            .get(key)
            .ok_or_else(|| format!("checkpoint guest agent is missing {key}"))
    };
    let protocol_generation = value("protocol_generation")?
        .parse::<u8>()
        .map_err(|error| {
            format!("checkpoint guest agent has invalid protocol generation: {error}")
        })?;
    if protocol_generation > PROTOCOL_VERSION
        || !MessageType::WorkloadThaw.is_available_at(protocol_generation)
    {
        return Err(format!(
            "checkpoint guest agent protocol generation {protocol_generation} is unsupported"
        ));
    }

    let ready: GuestReady = serde_json::from_str(value("ready")?)
        .map_err(|error| format!("checkpoint guest readiness is invalid: {error}"))?;
    if ready.public.workload_transport_barrier_version != Some(WORKLOAD_TRANSPORT_BARRIER_VERSION) {
        return Err("checkpoint guest has an unsupported development transport-credit contract; recreate the full snapshot with a matching build".into());
    }
    let host_input: WorkloadTransportPosition =
        serde_json::from_str(value("transport_host_input")?)
            .map_err(|error| format!("checkpoint host input position is invalid: {error}"))?;
    let input_credit: WorkloadTransportCredit =
        serde_json::from_str(value("transport_input_credit")?)
            .map_err(|error| format!("checkpoint input credit is invalid: {error}"))?;
    if host_input.control_bytes > input_credit.control_bytes
        || host_input.control_frames > input_credit.control_frames
        || host_input.bulk_bytes > input_credit.bulk_bytes
        || host_input.bulk_frames > input_credit.bulk_frames
    {
        return Err("checkpoint transport input exceeds captured credit".into());
    }
    let guest_bulk_bytes_target = value("transport_guest_bulk_bytes")?
        .parse::<u64>()
        .map_err(|error| format!("checkpoint guest bulk position is invalid: {error}"))?;
    if ready.public.bulk_transport.is_none() && guest_bulk_bytes_target != 0 {
        return Err("combined checkpoint has a dedicated guest bulk counter".into());
    }
    Ok(RestoredAgentState {
        inherited_memory: None,
        external_mount_reports: Vec::new(),
        protocol_generation,
        ready,
        host_input,
        input_credit,
        guest_bulk_bytes_target,
        attempt_id: resource
            .binding
            .get("attempt_id")
            .cloned()
            .unwrap_or_else(|| checkpoint_id.into()),
    })
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use microsandbox_image::checkpoint::DeviceStateRef;
    use microsandbox_protocol::core::Ready;

    use super::*;

    fn agent_resource(protocol_generation: u8) -> ResourceDescriptor {
        ResourceDescriptor {
            id: "guest:agentd".into(),
            kind: "agent".into(),
            treatment: ResourceTreatment::Serialize,
            binding: BTreeMap::from([
                (
                    "protocol_generation".into(),
                    protocol_generation.to_string(),
                ),
                ("agent_version".into(), "0.6.16-test".into()),
                ("boot_time_ns".into(), "10".into()),
                ("init_time_ns".into(), "20".into()),
                ("ready_time_ns".into(), "30".into()),
                (
                    "transport_host_input".into(),
                    serde_json::to_string(&WorkloadTransportPosition::default()).unwrap(),
                ),
                (
                    "transport_input_credit".into(),
                    serde_json::to_string(&WorkloadTransportCredit::default()).unwrap(),
                ),
                ("transport_guest_bulk_bytes".into(), "0".into()),
                (
                    "ready".into(),
                    serde_json::to_string(&Ready {
                        agent_version: "0.6.16-test".into(),
                        boot_time_ns: 10,
                        init_time_ns: 20,
                        ready_time_ns: 30,
                        workload_transport_barrier_version: Some(
                            WORKLOAD_TRANSPORT_BARRIER_VERSION,
                        ),
                        ..Default::default()
                    })
                    .unwrap(),
                ),
            ]),
        }
    }

    #[test]
    fn missing_tcp_reset_capability_keeps_historical_restores_admissible() {
        for version in [None, Some(0), Some(2)] {
            let mut resource = agent_resource(PROTOCOL_VERSION);
            let mut ready: GuestReady = serde_json::from_str(&resource.binding["ready"]).unwrap();
            ready.restore_tcp_reset_version = version;
            resource
                .binding
                .insert("ready".into(), serde_json::to_string(&ready).unwrap());
            let restored = parse_restored_agent_resource(&resource, "attempt").unwrap();
            assert_eq!(restored.ready.restore_tcp_reset_version, version);
        }
    }

    #[test]
    fn oversized_virtio_fs_state_names_the_budget_setting() {
        const MIB: u64 = 1024 * 1024;
        let references = [DeviceStateRef {
            device_type: 26,
            device_id: "fs".into(),
            state: ObjectId::from_bytes(b"state").unwrap(),
        }];
        let object_len = |_: &ObjectId| Ok(5 * MIB + 23);

        let error = decode_devices(&references, 1, 4 * MIB as usize, object_len, |_, _| {
            panic!("an oversized state must be refused before it is read")
        })
        .err()
        .unwrap();
        assert!(
            error.contains("snapshots.max_filesystem_state_mib"),
            "{error}"
        );

        let error = decode_devices(&references, 1, 64 * MIB as usize, object_len, |_, _| {
            Err("read reached".into())
        })
        .err()
        .unwrap();
        assert!(error.contains("read reached"), "{error}");
    }

    #[test]
    fn virtio_fs_backend_state_over_the_budget_names_the_setting() {
        const MIB: usize = 1024 * 1024;
        let references = [DeviceStateRef {
            device_type: 26,
            device_id: "fs".into(),
            state: ObjectId::from_bytes(b"state").unwrap(),
        }];
        let state = virtio_fs_state(4 * MIB + 1);
        let object_len = |_: &ObjectId| Ok(state.len() as u64);

        let error = decode_devices(
            &references,
            1,
            4 * MIB,
            object_len,
            |_, _| Ok(state.clone()),
        )
        .err()
        .unwrap();
        assert!(
            error.contains("snapshots.max_filesystem_state_mib"),
            "{error}"
        );

        assert!(
            decode_devices(&references, 1, 64 * MIB, object_len, |_, _| {
                Ok(state.clone())
            })
            .is_ok()
        );
    }

    /// Encode a generic virtio state for a virtio-fs device with `backend_len` bytes of backend
    /// state, in the msb_krun device-state format.
    fn virtio_fs_state(backend_len: usize) -> Vec<u8> {
        let mut device_state = b"MSBKFS\0\0".to_vec();
        device_state.extend_from_slice(&1u16.to_le_bytes());
        device_state.extend_from_slice(&0u64.to_le_bytes());
        device_state.extend_from_slice(&u32::try_from(backend_len).unwrap().to_le_bytes());
        device_state.resize(device_state.len() + backend_len, 7);

        let mut bytes = b"MSBKVIO\0\0".to_vec();
        bytes.extend_from_slice(&2u16.to_le_bytes());
        bytes.extend_from_slice(&1u64.to_le_bytes());
        bytes.extend_from_slice(&2u32.to_le_bytes());
        bytes.extend_from_slice(b"fs");
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&26u32.to_le_bytes());
        // Feature, queue and shm selectors, status, config generation, interrupt status, no IRQ
        // line, acked features and an empty queue list.
        bytes.extend_from_slice(&[0; 6 * 4 + 8 + 1 + 8 + 4]);
        bytes.extend_from_slice(&u32::try_from(device_state.len()).unwrap().to_le_bytes());
        bytes.extend_from_slice(&device_state);
        bytes
    }

    #[test]
    fn parses_attempt_scoped_agent_restore_identity() {
        let restored =
            parse_restored_agent_resource(&agent_resource(PROTOCOL_VERSION), "checkpoint-attempt")
                .unwrap();

        assert_eq!(restored.protocol_generation, PROTOCOL_VERSION);
        assert_eq!(restored.attempt_id, "checkpoint-attempt");
        assert_eq!(restored.ready.public.agent_version, "0.6.16-test");
        assert_eq!(restored.ready.public.boot_time_ns, 10);
        assert_eq!(restored.ready.public.init_time_ns, 20);
        assert_eq!(restored.ready.public.ready_time_ns, 30);
    }

    #[test]
    fn restores_optional_init_selection_without_inventing_legacy_evidence() {
        use microsandbox_protocol::init_observation::InitObservation;

        let mut resource = agent_resource(PROTOCOL_VERSION);
        let legacy = parse_restored_agent_resource(&resource, "checkpoint-attempt").unwrap();
        assert!(legacy.ready.init_observation.is_none());
        let mut ready = legacy.ready;
        ready.init_observation = Some(InitObservation::Builtin);
        resource
            .binding
            .insert("ready".into(), serde_json::to_string(&ready).unwrap());
        let restored = parse_restored_agent_resource(&resource, "checkpoint-attempt").unwrap();
        assert_eq!(
            restored.ready.init_observation,
            Some(InitObservation::Builtin)
        );
        // Older parsers consume exactly this same nested Ready document, not a new binding key.
        let legacy: Ready = serde_json::from_str(&resource.binding["ready"]).unwrap();
        assert_eq!(legacy.agent_version, "0.6.16-test");
    }

    #[test]
    fn mount_warnings_are_published_outside_the_guest_runtime_share() {
        let sandbox = tempfile::tempdir().unwrap();
        let runtime = sandbox.path().join("runtime");
        std::fs::create_dir(&runtime).unwrap();
        let mut restored =
            parse_restored_agent_resource(&agent_resource(PROTOCOL_VERSION), "attempt").unwrap();
        restored
            .external_mount_reports
            .push(super::ExternalMountReport {
                guest_path: "/external".into(),
                unavailable: Some("export unavailable".into()),
                stale_inodes: Default::default(),
            });
        restored.publish_mount_warnings(&runtime).unwrap();
        assert!(!runtime.join("restore-mount-warnings.json").exists());
        let warnings: Vec<microsandbox_types::ExternalMountWarning> = serde_json::from_slice(
            &std::fs::read(sandbox.path().join("restore-mount-warnings.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].guest_path, "/external");
        // Writing the guest-visible lookalike cannot replace the host's record.
        std::fs::write(runtime.join("restore-mount-warnings.json"), b"[]").unwrap();
        let retained: Vec<microsandbox_types::ExternalMountWarning> = serde_json::from_slice(
            &std::fs::read(sandbox.path().join("restore-mount-warnings.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(retained, warnings);
        // A later healthy activation replaces old warnings, including an empty result.
        restored.external_mount_reports.clear();
        restored.publish_mount_warnings(&runtime).unwrap();
        let bytes = std::fs::read(sandbox.path().join("restore-mount-warnings.json")).unwrap();
        assert_eq!(bytes, b"[]");
        assert_eq!(std::fs::read_dir(sandbox.path()).unwrap().count(), 2);
    }

    #[test]
    fn rejects_agent_generation_without_workload_thaw() {
        let error = parse_restored_agent_resource(&agent_resource(8), "checkpoint-attempt")
            .err()
            .unwrap();

        assert!(error.contains("protocol generation 8 is unsupported"));
    }

    #[test]
    fn rejects_development_snapshot_with_stdin_charged_to_control() {
        let mut resource = agent_resource(PROTOCOL_VERSION);
        let mut ready: GuestReady = serde_json::from_str(&resource.binding["ready"]).unwrap();
        ready.public.workload_transport_barrier_version = Some(1);
        resource
            .binding
            .insert("ready".into(), serde_json::to_string(&ready).unwrap());
        let error = parse_restored_agent_resource(&resource, "old-development-cut")
            .err()
            .unwrap();
        assert!(error.contains("unsupported development transport-credit contract"));
    }

    #[test]
    fn rejects_reconstructed_agent_resource() {
        let mut resource = agent_resource(PROTOCOL_VERSION);
        resource.treatment = ResourceTreatment::Reconnect;

        let error = parse_restored_agent_resource(&resource, "checkpoint-attempt")
            .err()
            .unwrap();

        assert!(error.contains("incompatible resource treatment"));
    }

    #[test]
    fn rejects_development_capture_without_proven_transport_position() {
        let mut resource = agent_resource(PROTOCOL_VERSION);
        resource.binding.remove("transport_host_input");
        assert!(
            parse_restored_agent_resource(&resource, "attempt")
                .err()
                .unwrap()
                .contains("transport_host_input")
        );
    }

    #[test]
    fn rejects_transport_debt_beyond_captured_grants() {
        let mut resource = agent_resource(PROTOCOL_VERSION);
        resource.binding.insert(
            "transport_host_input".into(),
            serde_json::to_string(&WorkloadTransportPosition {
                control_bytes: 1,
                ..Default::default()
            })
            .unwrap(),
        );
        assert!(
            parse_restored_agent_resource(&resource, "attempt")
                .err()
                .unwrap()
                .contains("exceeds captured credit")
        );
    }

    #[test]
    fn combined_transport_accepts_input_bulk_counter_but_not_dedicated_output_cut() {
        let mut resource = agent_resource(PROTOCOL_VERSION);
        resource.binding.insert(
            "transport_host_input".into(),
            serde_json::to_string(&WorkloadTransportPosition {
                bulk_bytes: 32,
                bulk_frames: 1,
                ..Default::default()
            })
            .unwrap(),
        );
        resource.binding.insert(
            "transport_input_credit".into(),
            serde_json::to_string(&WorkloadTransportCredit {
                bulk_bytes: 64,
                bulk_frames: 2,
                ..Default::default()
            })
            .unwrap(),
        );
        assert_eq!(
            parse_restored_agent_resource(&resource, "attempt")
                .unwrap()
                .host_input
                .bulk_bytes,
            32
        );
        resource
            .binding
            .insert("transport_guest_bulk_bytes".into(), "1".into());
        assert!(
            parse_restored_agent_resource(&resource, "attempt")
                .err()
                .unwrap()
                .contains("dedicated guest bulk counter")
        );
    }

    //----------------------------------------------------------------------------------------------
    // Cached copy memory
    //----------------------------------------------------------------------------------------------

    /// Records guest writes exactly as the VMM target would receive them.
    #[derive(Default)]
    struct RecordingTarget {
        bytes: Vec<(u64, Vec<u8>)>,
        zeros: Vec<(u64, u64)>,
    }

    impl msb_krun::VmMemoryRestoreTarget for RecordingTarget {
        fn write_bytes(
            &mut self,
            range: msb_krun::GuestMemoryRange,
            bytes: &[u8],
        ) -> io::Result<()> {
            assert_eq!(range.length(), bytes.len() as u64);
            self.bytes.push((range.start(), bytes.to_vec()));
            Ok(())
        }

        fn write_zero(&mut self, range: msb_krun::GuestMemoryRange) -> io::Result<()> {
            self.zeros.push((range.start(), range.length()));
            Ok(())
        }
    }

    struct CachedFixture {
        _directory: tempfile::TempDir,
        cache: super::super::MemoryCache,
        manifest: microsandbox_image::checkpoint::MemoryManifest,
        identity: ObjectId,
        objects: BTreeMap<ObjectId, Vec<u8>>,
        page: u64,
    }

    /// Two distinct objects across two guest regions separated by an address hole:
    /// `[A0][zero][B0]` at pages 0..3, a hole at pages 3..5, then `[A1]` at page 5.
    fn cached_fixture() -> CachedFixture {
        use microsandbox_image::checkpoint::{ContentRef, MemoryCaptureMode, MemoryManifest};

        let directory = tempfile::tempdir().unwrap();
        let cache = super::super::MemoryCache::open(directory.path()).unwrap();
        let page = cache.page_size;
        let a: Vec<u8> = (0..2 * page).map(|index| (index % 251) as u8).collect();
        let b = vec![0xb7; page as usize];
        let a_id = ObjectId::from_bytes(&a).unwrap();
        let b_id = ObjectId::from_bytes(&b).unwrap();
        let object = |object: &ObjectId, object_offset| {
            MemoryExtentContent::Object(ContentRef {
                object: object.clone(),
                object_offset,
            })
        };
        let manifest = MemoryManifest {
            schema: "microsandbox.memory/1".into(),
            architecture: std::env::consts::ARCH.into(),
            guest_page_size: 4096,
            topology_generation: 1,
            generation: 1,
            capture_mode: MemoryCaptureMode::Full,
            pause_generation: 1,
            extents: vec![
                MemoryExtent {
                    start: 0,
                    length: page,
                    content: object(&a_id, 0),
                },
                MemoryExtent {
                    start: page,
                    length: page,
                    content: MemoryExtentContent::Zero,
                },
                MemoryExtent {
                    start: 2 * page,
                    length: page,
                    content: object(&b_id, 0),
                },
                MemoryExtent {
                    start: 5 * page,
                    length: page,
                    content: object(&a_id, page),
                },
            ],
        };
        let identity = ObjectId::from_bytes(&manifest.to_canonical_bytes().unwrap()).unwrap();
        CachedFixture {
            _directory: directory,
            cache,
            manifest,
            identity,
            objects: BTreeMap::from([(a_id, a), (b_id, b)]),
            page,
        }
    }

    impl CachedFixture {
        fn materialize(&self) -> super::super::CachedMemory {
            self.cache
                .materialize(&self.manifest, &self.identity, |id| {
                    Ok(self.objects[id].clone())
                })
                .unwrap()
        }

        fn expected_bytes(&self) -> Vec<(u64, Vec<u8>)> {
            let page = self.page as usize;
            let content = |extent: &MemoryExtent| match &extent.content {
                MemoryExtentContent::Object(content) => {
                    let start = content.object_offset as usize;
                    self.objects[&content.object][start..start + page].to_vec()
                }
                MemoryExtentContent::Zero => unreachable!(),
            };
            self.manifest
                .extents
                .iter()
                .filter(|extent| matches!(extent.content, MemoryExtentContent::Object(_)))
                .map(|extent| (extent.start, content(extent)))
                .collect()
        }
    }

    #[test]
    fn cached_copy_copies_each_object_extent_from_its_region_offset() {
        let fixture = cached_fixture();
        let cached = fixture.materialize();
        assert!(!cached.cache_hit);
        assert_eq!(cached.regions.len(), 2, "address hole splits the regions");
        assert_eq!(cached.regions[1].file_offset, 3 * fixture.page);

        let mut target = RecordingTarget::default();
        let copy = restore_cached_extents(&fixture.manifest.extents, &cached, &mut target).unwrap();
        assert_eq!(target.bytes, fixture.expected_bytes());
        assert_ne!(
            target.bytes[0].1, target.bytes[2].1,
            "object offsets are honored"
        );
        assert!(target.bytes[1].1.iter().all(|byte| *byte == 0xb7));
        assert_eq!(target.zeros, vec![(fixture.page, fixture.page)]);
        assert_eq!(copy.object_extent_count, 3);
        assert_eq!(copy.guest_object_bytes, 3 * fixture.page);
        assert_eq!(copy.zero_bytes, fixture.page);
    }

    #[test]
    fn cached_copy_hit_reuses_the_entry_without_reading_objects() {
        let fixture = cached_fixture();
        let _cold = fixture.materialize();
        let warm = fixture
            .cache
            .materialize_parallel(&fixture.manifest, &fixture.identity, |_, _| {
                panic!("a warm cached restore reread a portable object")
            })
            .unwrap();
        assert!(warm.cache_hit);
        let mut target = RecordingTarget::default();
        restore_cached_extents(&fixture.manifest.extents, &warm, &mut target).unwrap();
        assert_eq!(target.bytes, fixture.expected_bytes());
    }

    #[test]
    fn cached_copy_streams_extents_across_multiple_chunks() {
        let fixture = cached_fixture();
        let cached = fixture.materialize();
        let length = cached.file.metadata().unwrap().len();
        let small_chunk = (fixture.page / 3).max(1);
        let mut target = RecordingTarget::default();
        let copy = copy_cached_extents_chunked(
            &fixture.manifest.extents,
            &cached.regions,
            &cached.file,
            length,
            small_chunk,
            &mut target,
        )
        .unwrap();
        assert_eq!(copy.object_extent_count, 3);
        assert_eq!(copy.guest_object_bytes, 3 * fixture.page);
        assert_eq!(target.zeros, vec![(fixture.page, fixture.page)]);

        let mut reassembled: BTreeMap<u64, u8> = BTreeMap::new();
        for (start, bytes) in &target.bytes {
            for (offset, &byte) in bytes.iter().enumerate() {
                assert!(reassembled.insert(start + offset as u64, byte).is_none());
            }
        }
        for (start, expected) in fixture.expected_bytes() {
            let actual: Vec<u8> = (0..expected.len())
                .map(|i| reassembled[&(start + i as u64)])
                .collect();
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn cached_copy_rejects_truncated_or_mismatched_entries_before_writing() {
        let fixture = cached_fixture();
        let page = fixture.page;

        let mut truncated = fixture.materialize();
        let short = tempfile::tempfile().unwrap();
        short.set_len(3 * page).unwrap();
        truncated.file = short;
        let mut target = RecordingTarget::default();
        let error =
            restore_cached_extents(&fixture.manifest.extents, &truncated, &mut target).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(target.bytes.is_empty() && target.zeros.is_empty());

        for (label, mutate) in [
            (
                "extent outside the topology",
                (|regions: &mut Vec<super::super::CachedMemoryRegion>| {
                    regions.pop();
                }) as fn(&mut Vec<super::super::CachedMemoryRegion>),
            ),
            ("extent across a region boundary", |regions| {
                regions[0].length -= regions[0].length / 6;
            }),
            ("offset past the entry", |regions| {
                regions[1].file_offset = u64::MAX - 1;
            }),
        ] {
            let cached = fixture.materialize();
            let mut regions = cached.regions.clone();
            mutate(&mut regions);
            let length = cached.file.metadata().unwrap().len();
            let mut target = RecordingTarget::default();
            let error = copy_cached_extents_chunked(
                &fixture.manifest.extents,
                &regions,
                &cached.file,
                length,
                CACHED_COPY_CHUNK_BYTES,
                &mut target,
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{label}");
            assert!(
                target.bytes.is_empty() && target.zeros.is_empty(),
                "{label} wrote guest memory before rejecting"
            );
        }
    }

    #[test]
    fn cached_copy_file_offsets_are_exact_and_bounded() {
        let regions = [
            super::super::CachedMemoryRegion {
                guest_address: 0,
                length: 3 * 4096,
                file_offset: 0,
            },
            super::super::CachedMemoryRegion {
                guest_address: 5 * 4096,
                length: 2 * 4096,
                file_offset: 3 * 4096,
            },
        ];
        assert_eq!(cached_file_offset(&regions, 4096, 4096).unwrap(), 4096);
        assert_eq!(
            cached_file_offset(&regions, 6 * 4096, 4096).unwrap(),
            4 * 4096
        );
        for (start, length) in [
            (3 * 4096, 4096),
            (2 * 4096, 2 * 4096),
            (6 * 4096, 2 * 4096),
            (7 * 4096, 1),
            (u64::MAX, 2),
        ] {
            assert!(
                cached_file_offset(&regions, start, length).is_err(),
                "{start}+{length}"
            );
        }
    }
}
