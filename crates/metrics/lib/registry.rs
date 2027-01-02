//! POSIX shared-memory registry: open/create, slot reservation, sample writes,
//! and snapshot reads.
//!
//! All cross-process synchronization happens through atomics inside the
//! mapped region. The seqlock pattern protects per-sample bytes against
//! torn reads without requiring a kernel mutex.

use std::ffi::CString;
use std::fmt;
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::mem::{offset_of, size_of};
#[cfg(unix)]
use std::os::unix::fs::FileExt;
#[cfg(unix)]
use std::ptr;
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU16, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use chrono::{DateTime, TimeZone, Utc};

use crate::layout::{
    DEFAULT_CAPACITY, HEADER_SIZE, HEADER_STATE_INITIALIZING, HEADER_STATE_READY,
    HEADER_STATE_UNINIT, Header, NAME_BYTES, REGISTRY_MAGIC, REGISTRY_VERSION, SAMPLE_FLAG_CPU,
    SAMPLE_FLAG_GUEST_MEMORY_LIFECYCLE, SAMPLE_FLAG_GUEST_MEMORY_OBSERVATION,
    SAMPLE_FLAG_GUEST_MEMORY_VALID, SAMPLE_FLAG_INBOUND_TCP_REJECTED, SAMPLE_FLAG_MEMORY_AVAILABLE,
    SAMPLE_FLAG_MEMORY_HOST_RESIDENT, SAMPLE_FLAG_MEMORY_LIMIT_LIVE, SAMPLE_FLAG_MEMORY_USED,
    SAMPLE_FLAG_OUTBOUND_TCP_REJECTED, SAMPLE_FLAG_OUTBOUND_UDP_EVICTED, SAMPLE_FLAG_UPPER_FREE,
    SAMPLE_FLAG_UPPER_HOST_ALLOCATED, SAMPLE_FLAG_UPPER_USED, SLOT_ACTIVE, SLOT_FREE,
    SLOT_RESERVED, SLOT_SIZE, SLOT_STALE, Slot, registry_size,
};
use crate::snapshot::{LiveMetric, LiveMetricState};
use crate::{GuestMemoryObservation, MetricsError, MetricsResult, guest_memory_clock};
#[cfg(target_os = "windows")]
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, GetLastError,
    HANDLE, INVALID_HANDLE_VALUE, STILL_ACTIVE,
};
#[cfg(target_os = "windows")]
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_ALL_ACCESS, FILE_MAP_READ, MEMORY_MAPPED_VIEW_ADDRESS,
    MapViewOfFile, OpenFileMappingW, PAGE_READWRITE, UnmapViewOfFile,
};
#[cfg(target_os = "windows")]
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};

#[cfg(target_os = "linux")]
#[path = "isolated.rs"]
mod isolated;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const INIT_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const INIT_POLL_INTERVAL: Duration = Duration::from_millis(5);
const QUIESCE_WAIT_TIMEOUT: Duration = Duration::from_millis(100);
const SEQLOCK_READ_ATTEMPTS: usize = 4096;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Caller-supplied data used to reserve a slot.
#[derive(Clone, Debug)]
pub struct ReserveSlot<'a> {
    /// Catalog sandbox id.
    pub sandbox_id: i32,
    /// Sandbox name. Must fit in the slot's fixed inline name buffer.
    pub name: &'a str,
    /// Guest memory limit in bytes at boot; the runtime sampler may refresh it.
    pub memory_limit_bytes: u64,
}

/// Caller-supplied data used to transition a reservation to active.
#[derive(Clone, Debug)]
pub struct ActivateSlot {
    /// Slot index returned by [`MetricsRegistry::reserve`].
    pub slot: u32,
    /// Generation returned by [`MetricsRegistry::reserve`].
    pub generation: u64,
    /// Catalog run id of the running sandbox.
    pub run_id: i32,
    /// PID of the runtime process.
    pub pid: i32,
    /// Wall-clock time at which the sandbox started.
    pub started_at: DateTime<Utc>,
}

/// Mode passed to [`MetricsRegistry::release`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseMode {
    /// Mark the slot stale so its last sample stays visible until reuse.
    Stale,
    /// Mark the slot immediately free.
    Free,
}

/// Sample bytes to write into a slot.
#[derive(Clone, Copy, Debug)]
pub struct SampleWrite {
    /// Wall-clock time the sample was captured.
    pub sampled_at: DateTime<Utc>,
    /// Guest vCPU usage as a percentage when sourced by the VMM.
    pub cpu_percent: Option<f32>,
    /// Cumulative guest vCPU execution time across all vCPUs when sourced by the VMM.
    pub vcpu_time_ns: Option<u64>,
    /// Guest-used memory in bytes when sourced by the guest.
    pub memory_bytes: Option<u64>,
    /// Guest-available memory in bytes when reported by the guest.
    pub memory_available_bytes: Option<u64>,
    /// Host-resident guest memory in bytes for capacity diagnostics.
    pub memory_host_resident_bytes: Option<u64>,
    /// Effective guest memory limit in bytes; `None` keeps the value stamped at reservation.
    pub memory_limit_bytes: Option<u64>,
    /// Cumulative disk bytes read.
    pub disk_read_bytes: u64,
    /// Cumulative disk bytes written.
    pub disk_write_bytes: u64,
    /// Cumulative network bytes received.
    pub net_rx_bytes: u64,
    /// Cumulative network bytes transmitted.
    pub net_tx_bytes: u64,
    /// Published TCP admission rejections; absent on older runtimes.
    pub net_inbound_tcp_rejected: Option<u64>,
    /// Outbound TCP cap rejections; absent on older runtimes.
    pub net_outbound_tcp_rejected: Option<u64>,
    /// Outbound UDP session-cap evictions; absent on older runtimes.
    pub net_outbound_udp_evicted: Option<u64>,
    /// Guest-visible OCI upper filesystem used bytes when available.
    pub upper_used_bytes: Option<u64>,
    /// Guest-visible OCI upper filesystem free bytes when available.
    pub upper_free_bytes: Option<u64>,
    /// Host-allocated bytes for the writable upper image when available.
    pub upper_host_allocated_bytes: Option<u64>,
}

/// Distinguish a producer without observation support from a capable producer
/// explicitly invalidating its current report.
#[derive(Clone, Copy)]
enum GuestMemoryInput {
    Legacy,
    Observed(Option<GuestMemoryObservation>),
}

/// Shared-memory registry.
///
/// Cloneable handle (`Arc`-backed). Dropping the last clone unmaps the region
/// but never `shm_unlink`s — the registry outlives every process.
#[derive(Clone)]
pub struct MetricsRegistry {
    inner: Arc<RegistryInner>,
}

/// A coherent sample with allocation identity for reader-side cache validation.
/// This exposes existing header/slot fields; it does not change the shared-memory ABI.
#[derive(Clone, Debug)]
pub struct IdentifiedMetric {
    /// Latest coherent metric.
    pub metric: LiveMetric,
    /// Slot containing this sample.
    pub slot: u32,
    /// Allocation generation observed with the sample.
    pub generation: u64,
    /// Registry creation timestamp, read from its immutable header.
    pub registry_created_at_ms: i64,
    /// Runtime metrics activation timestamp, read under the slot seqlock.
    pub started_at_ms: i64,
}

/// Reservation token returned by [`MetricsRegistry::reserve`].
#[derive(Clone, Copy, Debug)]
pub struct SlotReservation {
    /// Slot index assigned to the reservation.
    pub slot: u32,
    /// Generation stamp paired with this allocation. Carries through every
    /// subsequent state transition to prevent stale writers from corrupting
    /// a reused slot.
    pub generation: u64,
}

/// Per-slot writer handle held by the runtime process.
#[derive(Clone)]
pub struct MetricsSlotWriter {
    registry: MetricsRegistry,
    slot: u32,
    generation: u64,
}

/// Live allocation/lifecycle identity carried by a buffered guest-memory sample.
///
/// Retains only the shared mapping, never the runtime or a writer lock. This
/// token cannot be persisted or transported to another host.
#[derive(Clone)]
pub struct GuestMemoryValidity {
    registry: MetricsRegistry,
    slot: u32,
    generation: u64,
    epoch: u64,
}

struct RegistryInner {
    // A runtime retains its one-run descriptor for authenticated supervisor reconnection.
    // Named/global registries never expose a descriptor through this capability API.
    #[cfg(target_os = "linux")]
    capability: Option<File>,
    // Kept alive so a future explicit `unlink` API has the resolved name.
    // Currently only used for the open path; suppress the dead-code warning.
    #[allow(dead_code)]
    name: CString,
    mapping: MappedRegion,
    capacity: u32,
}

pub(crate) struct MappedRegion {
    ptr: NonNull<u8>,
    #[cfg(unix)]
    len: usize,
    #[cfg(target_os = "windows")]
    handle: HANDLE,
}

impl MappedRegion {
    /// Return the base address of the mapped shared-memory region.
    pub(crate) fn as_ptr(&self) -> *const u8 {
        self.ptr.as_ptr().cast_const()
    }

    #[cfg(test)]
    pub(crate) fn as_mut_ptr(&self) -> *mut u8 {
        self.ptr.as_ptr()
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

// Safety: the pointer aliases the same shared-memory region across all
// clones, and every read/write goes through atomics or the seqlock helpers.
unsafe impl Send for RegistryInner {}
unsafe impl Sync for RegistryInner {}

impl fmt::Debug for GuestMemoryValidity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuestMemoryValidity")
            .field("slot", &self.slot)
            .field("generation", &self.generation)
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

impl PartialEq for GuestMemoryValidity {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.registry.inner, &other.registry.inner)
            && self.slot == other.slot
            && self.generation == other.generation
            && self.epoch == other.epoch
    }
}

impl Eq for GuestMemoryValidity {}

impl Drop for MappedRegion {
    fn drop(&mut self) {
        // Unmap only. The named backing object is managed separately: POSIX
        // registries intentionally outlive individual mappings, while Windows
        // pagefile mappings live as long as at least one process has a handle
        // or mapped view open.
        #[cfg(unix)]
        unsafe {
            libc::munmap(self.ptr.as_ptr().cast(), self.len);
        }

        #[cfg(target_os = "windows")]
        unsafe {
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.ptr.as_ptr().cast(),
            });
            CloseHandle(self.handle);
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl GuestMemoryValidity {
    /// Whether this allocation still holds a valid report from the same lifecycle.
    /// New reports in that lifecycle do not invalidate an unexpired older sample.
    /// Retries briefly across concurrent seqlock writes, then fails closed if the
    /// slot remains busy, stopped, reused, or unsupported.
    pub fn is_current(&self) -> bool {
        let slot = self.registry.slot(self.slot);
        let required = SAMPLE_FLAG_GUEST_MEMORY_LIFECYCLE
            | SAMPLE_FLAG_GUEST_MEMORY_OBSERVATION
            | SAMPLE_FLAG_GUEST_MEMORY_VALID;

        for _ in 0..SEQLOCK_READ_ATTEMPTS {
            let before = slot.seq.load(Ordering::Acquire);
            if before & 1 != 0 {
                std::hint::spin_loop();
                continue;
            }
            let generation = slot.generation.load(Ordering::Relaxed);
            let state = slot.state.load(Ordering::Relaxed);
            let flags = slot.sample_flags.load(Ordering::Relaxed);
            let epoch = slot.memory_epoch.load(Ordering::Relaxed);
            let pid = slot.pid.load(Ordering::Relaxed);
            let after = slot.seq.load(Ordering::Acquire);
            if before != after || after & 1 != 0 {
                std::hint::spin_loop();
                continue;
            }

            return generation == self.generation
                && slot.generation.load(Ordering::Acquire) == self.generation
                && state == SLOT_ACTIVE
                && slot.state.load(Ordering::Acquire) == SLOT_ACTIVE
                && flags & required == required
                && epoch == self.epoch
                && pid_is_alive(pid);
        }

        false
    }
}

impl MetricsRegistry {
    /// Open the registry by name, creating it if it does not exist.
    pub fn open_or_create(name: &str, capacity: u32) -> MetricsResult<Self> {
        if capacity == 0 {
            return Err(MetricsError::Custom(
                "registry capacity must be non-zero".into(),
            ));
        }
        let cname = CString::new(name)
            .map_err(|_| MetricsError::Custom("registry name contains NUL byte".into()))?;
        let map_len = registry_size(capacity);

        // Loop around the create/open race: if another process wins creation
        // between our open attempt and `O_EXCL`, retry the open path. Bound
        // the loop so a pathological environment cannot spin forever.
        const MAX_ATTEMPTS: u32 = 4;
        for _ in 0..MAX_ATTEMPTS {
            if let Some(reg) = try_open_existing(&cname, capacity, map_len)? {
                return Ok(reg);
            }
            match create_and_init(&cname, capacity, map_len) {
                Ok(reg) => return Ok(reg),
                Err(MetricsError::AlreadyExists) => continue,
                Err(other) => return Err(other),
            }
        }
        Err(MetricsError::Custom(
            "failed to open or create metrics registry after multiple attempts".into(),
        ))
    }

    /// Open an existing registry. Errors if it has not yet been created.
    pub fn open(name: &str) -> MetricsResult<Self> {
        let cname = CString::new(name)
            .map_err(|_| MetricsError::Custom("registry name contains NUL byte".into()))?;

        // Two-pass: first map with the header-only length to discover the
        // capacity, then remap with the full length.
        let header_only_len = HEADER_SIZE;
        let header_mapping = open_existing_region(&cname, header_only_len)?.ok_or_else(|| {
            MetricsError::from(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "metrics registry does not exist",
            ))
        })?;
        let header = unsafe { &*(header_mapping.ptr.as_ptr() as *const Header) };
        let ready_result = wait_for_ready(header);
        let capacity = match ready_result {
            Ok(()) => match validate_header(header, None) {
                Ok(()) => header.capacity,
                Err(err) => return Err(err),
            },
            Err(WaitForReadyError::Stuck) => {
                return Err(MetricsError::Custom(
                    "metrics registry is still initializing".into(),
                ));
            }
            Err(WaitForReadyError::Invalid(state)) => {
                return Err(MetricsError::Custom(format!(
                    "invalid registry header state: {state}"
                )));
            }
        };
        drop(header_mapping);

        let map_len = registry_size(capacity);
        let reg = try_open_existing(&cname, capacity, map_len)?
            .ok_or_else(|| MetricsError::Custom("registry disappeared during open".into()))?;
        Ok(reg)
    }

    /// Open an existing single-slot registry file for in-place shared-memory updates.
    ///
    /// Rejects symlinks, non-regular files, and files whose length does not match
    /// a single-slot registry.
    #[cfg(target_os = "linux")]
    pub fn open_file(path: &std::path::Path) -> MetricsResult<Self> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;

        let map_len = registry_size(1);
        let file = File::options()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() != map_len as u64 {
            return Err(MetricsError::Custom("invalid file registry size".into()));
        }
        if std::os::unix::fs::MetadataExt::uid(&metadata) != unsafe { libc::geteuid() } {
            return Err(MetricsError::Custom(
                "private metrics registry file is not owned by the current user".into(),
            ));
        }

        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                map_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        drop(file);
        if ptr == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error().into());
        }

        let mapping = MappedRegion {
            ptr: NonNull::new(ptr as *mut u8).expect("mmap returned non-null"),
            len: map_len,
        };
        let header = unsafe { &*(mapping.ptr.as_ptr() as *const Header) };
        match wait_for_ready(header) {
            Ok(()) => validate_header(header, Some(1))?,
            Err(WaitForReadyError::Stuck) => {
                return Err(MetricsError::Custom(
                    "metrics registry is still initializing".into(),
                ));
            }
            Err(WaitForReadyError::Invalid(state)) => {
                return Err(MetricsError::Custom(format!(
                    "invalid registry header state: {state}"
                )));
            }
        }

        let cname = CString::new(path.to_string_lossy().as_bytes())
            .unwrap_or_else(|_| CString::new("/private-metrics").expect("static cstring"));
        Ok(Self {
            inner: Arc::new(RegistryInner {
                name: cname,
                mapping,
                capacity: 1,
                capability: None,
            }),
        })
    }

    /// Read a one-slot registry file into an independent in-memory snapshot.
    ///
    /// The source file is never memory-mapped. Truncating or replacing it after
    /// this call cannot invalidate the returned snapshot. Invalid sizes and
    /// layouts are rejected; a busy writer is retried at most four times.
    /// Only the current registry ABI is accepted. Existing named-registry readers
    /// keep their compatibility behavior; this adds no writer format.
    ///
    /// Producer and reader must share a PID namespace: subsequent snapshot reads
    /// use the recorded PID for the usual dead-owner checks. Mutating the returned
    /// registry changes only this private copy, never the source file.
    #[cfg(unix)]
    pub fn read_file_snapshot(file: &File) -> MetricsResult<Self> {
        const SEQ_OFFSET: usize = offset_of!(Slot, seq);
        const PREFIX_LEN: usize = SEQ_OFFSET + size_of::<AtomicU64>();

        let length = registry_size(1);

        for _ in 0..4 {
            if file.metadata()?.len() != length as u64 {
                return Err(MetricsError::Custom("invalid file registry size".into()));
            }

            let mut before = [0u8; PREFIX_LEN];
            file.read_exact_at(&mut before, HEADER_SIZE as u64)?;
            let seq = u64::from_ne_bytes(before[SEQ_OFFSET..PREFIX_LEN].try_into().unwrap());
            if seq & 1 != 0 {
                continue;
            }

            let mut bytes = vec![0u8; length];
            file.read_exact_at(&mut bytes, 0)?;

            let mut after = [0u8; PREFIX_LEN];
            file.read_exact_at(&mut after, HEADER_SIZE as u64)?;
            if before != after || before != bytes[HEADER_SIZE..HEADER_SIZE + PREFIX_LEN] {
                continue;
            }

            // The mapping is anonymous and private. Only the bounded byte copy is
            // untrusted; subsequent reads cannot SIGBUS after a source file resize.
            let ptr = unsafe {
                libc::mmap(
                    ptr::null_mut(),
                    length,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if ptr == libc::MAP_FAILED {
                return Err(io::Error::last_os_error().into());
            }

            let mapping = MappedRegion {
                ptr: NonNull::new(ptr.cast()).unwrap(),
                len: length,
            };
            unsafe {
                ptr::copy_nonoverlapping(bytes.as_ptr(), mapping.ptr.as_ptr(), length);
            }

            let header = unsafe { &*mapping.ptr.as_ptr().cast::<Header>() };
            validate_header(header, Some(1))?;
            if header.state.load(Ordering::Acquire) != HEADER_STATE_READY {
                return Err(MetricsError::Custom("file registry is not ready".into()));
            }

            return Ok(Self {
                inner: Arc::new(RegistryInner {
                    name: CString::new("file-snapshot").unwrap(),
                    mapping,
                    capacity: 1,
                    #[cfg(target_os = "linux")]
                    capability: None,
                }),
            });
        }

        Err(MetricsError::Custom("file registry writer is busy".into()))
    }

    /// Reserve a slot for an upcoming sandbox spawn.
    pub fn reserve(&self, spec: ReserveSlot<'_>) -> MetricsResult<SlotReservation> {
        if spec.name.len() > NAME_BYTES {
            return Err(MetricsError::Custom(format!(
                "sandbox name is too long for metrics slot: {} bytes (max {NAME_BYTES})",
                spec.name.len()
            )));
        }

        let capacity = self.inner.capacity;
        // Scan slots once for a Free entry; fall back to a second pass that
        // also reclaims Stale entries. Only when the registry is otherwise
        // full do we reclaim Active slots whose owner PID is gone.
        for pass in 0..3 {
            for idx in 0..capacity {
                let slot = self.slot(idx);
                let mut current = slot.state.load(Ordering::Acquire);
                let claimable = match (pass, current) {
                    (_, SLOT_FREE) | (1, SLOT_STALE) => true,
                    (2, SLOT_ACTIVE) => {
                        let pid = slot.pid.load(Ordering::Acquire);
                        if pid <= 0 || pid_is_alive(pid) {
                            false
                        } else {
                            let generation = slot.generation.load(Ordering::Acquire);
                            if self
                                .release_inner(idx, generation, ReleaseMode::Free, true)
                                .is_ok()
                            {
                                current = slot.state.load(Ordering::Acquire);
                                current == SLOT_FREE
                            } else {
                                false
                            }
                        }
                    }
                    _ => false,
                };
                if !claimable {
                    continue;
                }
                if slot
                    .state
                    .compare_exchange(current, SLOT_RESERVED, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    let generation = self.next_generation();
                    write_reservation_fields(slot, &spec, generation);
                    return Ok(SlotReservation {
                        slot: idx,
                        generation,
                    });
                }
            }
        }
        Err(MetricsError::Full)
    }

    /// Promote a reservation to an active writer.
    pub fn activate_writer(&self, spec: ActivateSlot) -> MetricsResult<MetricsSlotWriter> {
        let slot = self.try_slot(spec.slot)?;
        let observed = slot.generation.load(Ordering::Acquire);
        if observed != spec.generation {
            return Err(MetricsError::GenerationMismatch {
                expected: spec.generation,
                actual: observed,
            });
        }

        // Seq starts even; bump odd, write metadata, bump even again. We
        // write inside the seqlock window so a reader that observes Active
        // sees a coherent run_id/pid/started_at snapshot.
        let begin = begin_write(slot);
        // Re-check generation under the seqlock so a stale activator cannot
        // resurrect a slot that was reused while we were preparing.
        let observed_inside = slot.generation.load(Ordering::Acquire);
        if observed_inside != spec.generation {
            end_write(slot, begin);
            return Err(MetricsError::GenerationMismatch {
                expected: spec.generation,
                actual: observed_inside,
            });
        }
        slot.run_id.store(spec.run_id, Ordering::Relaxed);
        slot.pid.store(spec.pid, Ordering::Relaxed);
        slot.started_at_unix_ms
            .store(spec.started_at.timestamp_millis(), Ordering::Relaxed);
        end_write(slot, begin);

        // Atomic Reserved → Active transition. Reject if anything moved the
        // slot out of Reserved (an external release, a stale activator, or a
        // reaper) between our generation check and now.
        slot.state
            .compare_exchange(
                SLOT_RESERVED,
                SLOT_ACTIVE,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map_err(|actual| {
                MetricsError::Custom(format!(
                    "cannot activate slot {}: state moved out of Reserved ({actual})",
                    spec.slot
                ))
            })?;

        Ok(MetricsSlotWriter {
            registry: self.clone(),
            slot: spec.slot,
            generation: spec.generation,
        })
    }

    /// Activate or resume the host's aggregation writer after exclusive supervisor replacement.
    /// The caller must exclude the former writer. Active identity must match exactly; stale or
    /// reused slots are never revived. All later writes retain the original generation fence.
    pub fn resume_writer(&self, spec: ActivateSlot) -> MetricsResult<MetricsSlotWriter> {
        let slot = self.try_slot(spec.slot)?;
        let state = slot.state.load(Ordering::Acquire);
        if slot.generation.load(Ordering::Acquire) != spec.generation
            || !matches!(state, SLOT_RESERVED | SLOT_ACTIVE)
            || (state == SLOT_ACTIVE
                && (slot.run_id.load(Ordering::Acquire) != spec.run_id
                    || slot.pid.load(Ordering::Acquire) != spec.pid))
        {
            return Err(MetricsError::Custom(
                "metrics aggregation identity changed".into(),
            ));
        }
        let sequence = slot.seq.load(Ordering::Acquire);
        if sequence & 1 != 0 {
            // The singleton's old publisher is already excluded by the caller. A killed
            // publisher can leave odd parity even while its VM remains alive. Discard its
            // partial sample before restoring parity; do not present torn data as a sample.
            slot.sampled_at_unix_ms.store(0, Ordering::Relaxed);
            slot.sample_flags.store(0, Ordering::Relaxed);
            slot.seq
                .compare_exchange(
                    sequence,
                    sequence.wrapping_add(1),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .map_err(|_| {
                    MetricsError::Custom(
                        "aggregation publication changed during exclusive recovery".into(),
                    )
                })?;
        }
        if state == SLOT_RESERVED {
            return self.activate_writer(spec);
        }
        Ok(MetricsSlotWriter {
            registry: self.clone(),
            slot: spec.slot,
            generation: spec.generation,
        })
    }

    /// Release a slot. Used both by the runtime exit observer and the host
    /// reaper. Generation-checked so a stale caller cannot clear a reused slot.
    ///
    /// The release does three things, in order:
    ///
    /// 1. Bump the slot's generation so any writer that starts after release
    ///    begins fails either its outer or inner generation check.
    /// 2. Wait briefly for any already in-flight writer to finish its seqlock cycle.
    ///    If `seq` stays odd past the wait budget, release fails and leaves
    ///    the slot owned by the current generation; forced recovery is only
    ///    used by dead-owner reclaim.
    /// 3. Publish the new state. Readers observing `Free`/`Stale` either
    ///    skip the slot or see a coherent terminal sample.
    pub fn release(&self, slot_idx: u32, generation: u64, mode: ReleaseMode) -> MetricsResult<()> {
        self.release_inner(slot_idx, generation, mode, false)
    }

    /// Release a reserved slot if it has not been activated yet.
    ///
    /// Returns `Ok(true)` when the reservation was cleared, `Ok(false)` when
    /// the slot had already moved out of `Reserved`, and
    /// [`MetricsError::GenerationMismatch`] when the reservation token is
    /// stale.
    pub fn release_reserved(&self, slot_idx: u32, generation: u64) -> MetricsResult<bool> {
        let slot = self.try_slot(slot_idx)?;
        let observed = slot.generation.load(Ordering::Acquire);
        if observed != generation {
            return Err(MetricsError::GenerationMismatch {
                expected: generation,
                actual: observed,
            });
        }

        if slot
            .state
            .compare_exchange(
                SLOT_RESERVED,
                SLOT_FREE,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return Ok(false);
        }

        let new_gen = self.next_generation();
        let _ = slot.generation.compare_exchange(
            generation,
            new_gen,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        Ok(true)
    }

    fn release_inner(
        &self,
        slot_idx: u32,
        generation: u64,
        mode: ReleaseMode,
        force_if_busy: bool,
    ) -> MetricsResult<()> {
        let slot = self.try_slot(slot_idx)?;
        let observed = slot.generation.load(Ordering::Acquire);
        if observed != generation {
            return Err(MetricsError::GenerationMismatch {
                expected: generation,
                actual: observed,
            });
        }

        // Invalidate any writer that might still be holding `self.generation`
        // before we wait. A writer already inside the seqlock can finish; a
        // writer starting after this store cannot enter a valid write cycle.
        let new_gen = self.next_generation();
        slot.generation.store(new_gen, Ordering::Release);

        quiesce_seq(slot, force_if_busy)?;

        let new_state = match mode {
            ReleaseMode::Stale => SLOT_STALE,
            ReleaseMode::Free => SLOT_FREE,
        };
        slot.state.store(new_state, Ordering::Release);
        Ok(())
    }

    /// Snapshot every active or stale slot.
    pub fn snapshot(&self) -> MetricsResult<Vec<LiveMetric>> {
        self.snapshot_slots(true)
    }

    /// Snapshot every active slot that has written at least one sample.
    pub fn active_snapshot(&self) -> MetricsResult<Vec<LiveMetric>> {
        self.snapshot_slots(false)
    }

    fn snapshot_slots(&self, include_stale: bool) -> MetricsResult<Vec<LiveMetric>> {
        let mut out = Vec::new();
        for idx in 0..self.inner.capacity {
            if let Some(metric) = self.read_slot_demoting(idx, include_stale) {
                out.push(metric);
            }
        }
        Ok(out)
    }

    /// Read a slot, demoting it to `Stale` first when its owner PID is dead.
    ///
    /// A runtime that crashes (or is SIGKILLed) never runs its exit observer,
    /// leaving the slot `Active` forever with a frozen sample. Reserve-time
    /// reclaim only fires under capacity pressure, so without this readers
    /// keep reporting the dead sandbox as running. The demotion is
    /// generation-checked: if the slot was reused between the read and the
    /// release, the release fails and the (now unrelated) slot is skipped.
    fn read_slot_demoting(&self, idx: u32, include_stale: bool) -> Option<LiveMetric> {
        let (mut metric, generation, _) = self.read_slot(idx, true)?;
        if metric.state == LiveMetricState::Active && metric.pid > 0 && !pid_is_alive(metric.pid) {
            if self
                .release_inner(idx, generation, ReleaseMode::Stale, true)
                .is_err()
            {
                return None;
            }
            metric.state = LiveMetricState::Stale;
        }
        if metric.state == LiveMetricState::Stale && !include_stale {
            return None;
        }
        Some(metric)
    }

    /// Read one slot with its allocation identity, preserving existing dead-owner handling.
    pub fn identified_at(&self, slot: u32, include_stale: bool) -> Option<IdentifiedMetric> {
        if slot >= self.capacity() {
            return None;
        }
        self.read_slot_demoting(slot, include_stale)?;
        // Demotion can change generation. Read the final identity coherently again.
        let (metric, generation, started_at_ms) = self.read_slot(slot, include_stale)?;
        Some(IdentifiedMetric {
            metric,
            slot,
            generation,
            started_at_ms,
            registry_created_at_ms: self.header().created_at_unix_ms,
        })
    }

    /// Snapshot slots together with their allocation identities.
    pub fn identified_snapshot(&self, include_stale: bool) -> Vec<IdentifiedMetric> {
        (0..self.capacity())
            .filter_map(|slot| self.identified_at(slot, include_stale))
            .collect()
    }

    /// Lookup the active or stale slot for a sandbox id, if any.
    pub fn get_by_sandbox_id(&self, sandbox_id: i32) -> MetricsResult<Option<LiveMetric>> {
        self.get_by_sandbox_identity(sandbox_id, None)
    }

    /// Lookup the active or stale slot for a sandbox id, requiring the slot's
    /// inline name to match when one is given.
    ///
    /// Prefers an `Active` slot over a `Stale` one: a sandbox that failed a
    /// boot or restarted can briefly own two slots with the same id, and the
    /// current run's slot must win over the preserved terminal sample.
    ///
    /// The name check guards against catalog id recycling: a removed
    /// sandbox's stale slot can survive while its row id is reassigned to a
    /// newly created sandbox, and id alone would then resolve to the ghost.
    pub fn get_by_sandbox_identity(
        &self,
        sandbox_id: i32,
        name: Option<&str>,
    ) -> MetricsResult<Option<LiveMetric>> {
        for want in [SLOT_ACTIVE, SLOT_STALE] {
            for idx in 0..self.inner.capacity {
                let slot = self.slot(idx);
                if slot.state.load(Ordering::Acquire) != want {
                    continue;
                }
                if slot.sandbox_id.load(Ordering::Acquire) != sandbox_id {
                    continue;
                }
                // Re-verify identity from the coherent snapshot: the slot
                // could have been released and reused for a different sandbox
                // between the outer filter and the seqlock-protected read.
                if let Some(metric) = self.read_slot_demoting(idx, true)
                    && metric.sandbox_id == sandbox_id
                    && name.is_none_or(|name| metric.name == name)
                {
                    return Ok(Some(metric));
                }
            }
        }
        Ok(None)
    }

    /// Lookup the active slot for a run id, if any.
    pub fn get_by_run_id(&self, run_id: i32) -> MetricsResult<Option<LiveMetric>> {
        for idx in 0..self.inner.capacity {
            let slot = self.slot(idx);
            let state = slot.state.load(Ordering::Acquire);
            if state != SLOT_ACTIVE && state != SLOT_STALE {
                continue;
            }
            if slot.run_id.load(Ordering::Acquire) != run_id {
                continue;
            }
            if let Some(metric) = self.read_slot_demoting(idx, true)
                && metric.run_id == run_id
            {
                return Ok(Some(metric));
            }
        }
        Ok(None)
    }

    /// Number of slots in this registry.
    pub fn capacity(&self) -> u32 {
        self.inner.capacity
    }

    /// Release the slot owned by the given catalog identity, if any.
    ///
    /// Matches by run id first (most precise), falling back to sandbox id
    /// when `run_id` is `None`. Returns the slot index that was released, or
    /// `None` if no matching slot was found. The current slot generation is
    /// looked up internally — callers do not have to track it across
    /// catalog reads.
    pub fn release_by_identity(
        &self,
        sandbox_id: i32,
        run_id: Option<i32>,
        mode: ReleaseMode,
    ) -> MetricsResult<Option<u32>> {
        for idx in 0..self.inner.capacity {
            let slot = self.slot(idx);
            let state = slot.state.load(Ordering::Acquire);
            if state != SLOT_ACTIVE && state != SLOT_STALE {
                continue;
            }
            let matches = match run_id {
                Some(rid) => slot.run_id.load(Ordering::Acquire) == rid,
                None => slot.sandbox_id.load(Ordering::Acquire) == sandbox_id,
            };
            if !matches {
                continue;
            }
            let generation = slot.generation.load(Ordering::Acquire);
            let force_if_busy = state == SLOT_ACTIVE && {
                let pid = slot.pid.load(Ordering::Acquire);
                pid > 0 && !pid_is_alive(pid)
            };
            self.release_inner(idx, generation, mode, force_if_busy)?;
            return Ok(Some(idx));
        }
        Ok(None)
    }

    fn next_generation(&self) -> u64 {
        let header = self.header();
        // Generations start at 1 so the value `0` always means "unset".
        header.global_generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    fn header(&self) -> &Header {
        unsafe { &*(self.inner.mapping.ptr.as_ptr() as *const Header) }
    }

    fn slot(&self, idx: u32) -> &Slot {
        debug_assert!(idx < self.inner.capacity);
        let base = self.inner.mapping.ptr.as_ptr();
        let offset = HEADER_SIZE + (idx as usize) * SLOT_SIZE;
        unsafe { &*(base.add(offset) as *const Slot) }
    }

    fn try_slot(&self, idx: u32) -> MetricsResult<&Slot> {
        if idx >= self.inner.capacity {
            return Err(MetricsError::Custom(format!(
                "slot index {idx} out of range (capacity={})",
                self.inner.capacity
            )));
        }
        Ok(self.slot(idx))
    }

    /// Read one coherent (metric, generation) pair from a slot. The
    /// generation is the value observed stable across the seqlock window,
    /// letting callers perform generation-checked follow-up transitions.
    fn read_slot(&self, idx: u32, include_stale: bool) -> Option<(LiveMetric, u64, i64)> {
        let slot = self.slot(idx);
        // Try many times to obtain a coherent snapshot. A tight-loop writer
        // can complete a full cycle in <100 ns, so we need a generous budget
        // before giving up. 4096 attempts is still cheap (<1 ms in the worst
        // case) and effectively unbounded in practice.
        for _ in 0..SEQLOCK_READ_ATTEMPTS {
            let state = slot.state.load(Ordering::Acquire);
            if !slot_visible(state, include_stale) {
                return None;
            }
            // Capture generation before reading fields so we can confirm the
            // slot's identity stayed stable across the entire read.
            let gen_before = slot.generation.load(Ordering::Acquire);

            let s1 = slot.seq.load(Ordering::Acquire);
            if s1 & 1 == 1 {
                std::hint::spin_loop();
                continue;
            }

            let sandbox_id = slot.sandbox_id.load(Ordering::Relaxed);
            let run_id = slot.run_id.load(Ordering::Relaxed);
            let pid = slot.pid.load(Ordering::Relaxed);
            let started_at_ms = slot.started_at_unix_ms.load(Ordering::Relaxed);
            let sampled_at_ms = slot.sampled_at_unix_ms.load(Ordering::Relaxed);
            let sample_flags = slot.sample_flags.load(Ordering::Relaxed);
            let memory_limit = slot.memory_limit_bytes.load(Ordering::Relaxed);
            let vcpu_time_ns = slot.vcpu_time_ns.load(Ordering::Relaxed);
            let cpu_bits = slot.cpu_percent_bits.load(Ordering::Relaxed);
            let memory = slot.memory_bytes.load(Ordering::Relaxed);
            let memory_available = slot.memory_available_bytes.load(Ordering::Relaxed);
            // Old writers can leave dirty tail bytes on slot reuse. Flags, not
            // apparent values, establish whether these bytes have meaning.
            let guest_memory = flag_set(sample_flags, SAMPLE_FLAG_GUEST_MEMORY_VALID).then(|| {
                GuestMemoryObservation {
                    total_bytes: slot.memory_guest_total_bytes.load(Ordering::Relaxed),
                    available_bytes: memory_available,
                    received_at: Duration::from_nanos(
                        slot.memory_received_ns.load(Ordering::Relaxed),
                    ),
                    reporting_interval: Duration::from_nanos(
                        slot.memory_interval_ns.load(Ordering::Relaxed),
                    ),
                }
            });
            let memory_epoch = slot.memory_epoch.load(Ordering::Relaxed);
            let memory_host_resident = slot.memory_host_resident_bytes.load(Ordering::Relaxed);
            let disk_r = slot.disk_read_bytes.load(Ordering::Relaxed);
            let disk_w = slot.disk_write_bytes.load(Ordering::Relaxed);
            let net_rx = slot.net_rx_bytes.load(Ordering::Relaxed);
            let inbound_rejected = slot.net_inbound_tcp_rejected.load(Ordering::Relaxed);
            let outbound_rejected = slot.net_outbound_tcp_rejected.load(Ordering::Relaxed);
            let outbound_evicted = slot.net_outbound_udp_evicted.load(Ordering::Relaxed);
            let net_tx = slot.net_tx_bytes.load(Ordering::Relaxed);
            let upper_used = slot.upper_used_bytes.load(Ordering::Relaxed);
            let upper_free = slot.upper_free_bytes.load(Ordering::Relaxed);
            let upper_host_allocated = slot.upper_host_allocated_bytes.load(Ordering::Relaxed);
            let name = read_name(slot);

            let s2 = slot.seq.load(Ordering::Acquire);
            // Reject torn reads (s1 != s2), reads that landed mid-write
            // (s2 odd), reads where the slot was reused under us
            // (generation changed), or reads where state moved outside the
            // caller's accepted state set.
            let gen_after = slot.generation.load(Ordering::Acquire);
            let state_after = slot.state.load(Ordering::Acquire);
            let state_stable = slot_visible(state_after, include_stale);
            if s1 != s2 || s2 & 1 == 1 || gen_before != gen_after || !state_stable {
                std::hint::spin_loop();
                continue;
            }

            // Skip slots whose owner has activated but not yet written a
            // first sample — `sampled_at_unix_ms` is 0 from reservation
            // zeroing, which would surface as a 1970-stamped metric.
            if sampled_at_ms <= 0 {
                return None;
            }

            let timestamp = ms_to_datetime(sampled_at_ms);
            let started_at = ms_to_datetime(started_at_ms);
            let uptime = timestamp
                .signed_duration_since(started_at)
                .to_std()
                .unwrap_or_default();
            let state = if state_after == SLOT_STALE {
                LiveMetricState::Stale
            } else {
                LiveMetricState::Active
            };

            let capable = flag_set(sample_flags, SAMPLE_FLAG_GUEST_MEMORY_OBSERVATION);
            let fresh = capable
                && state == LiveMetricState::Active
                && guest_memory
                    .zip(guest_memory_clock())
                    .is_some_and(|(observation, now)| observation.is_fresh_at(now));
            let memory_valid = !capable || fresh;
            let metric = LiveMetric {
                state,
                sandbox_id,
                run_id,
                pid,
                name,
                timestamp,
                uptime,
                cpu_percent: f32::from_bits(cpu_bits),
                vcpu_time_ns,
                memory_bytes: if memory_valid { memory } else { 0 },
                guest_memory_observation: guest_memory.filter(|_| capable),
                guest_memory_validity: (capable
                    && flag_set(sample_flags, SAMPLE_FLAG_GUEST_MEMORY_LIFECYCLE))
                .then(|| GuestMemoryValidity {
                    registry: self.clone(),
                    slot: idx,
                    generation: gen_after,
                    epoch: memory_epoch,
                }),
                memory_total_bytes: guest_memory
                    .filter(|_| fresh)
                    .map(|report| report.total_bytes),
                memory_bytes_reported: memory_valid
                    && flag_set(sample_flags, SAMPLE_FLAG_MEMORY_USED),
                memory_available_bytes: flag_value(
                    sample_flags,
                    SAMPLE_FLAG_MEMORY_AVAILABLE,
                    memory_available,
                )
                .filter(|_| memory_valid),
                memory_host_resident_bytes: flag_value(
                    sample_flags,
                    SAMPLE_FLAG_MEMORY_HOST_RESIDENT,
                    memory_host_resident,
                ),
                memory_limit_bytes: memory_limit,
                memory_limit_live: flag_set(sample_flags, SAMPLE_FLAG_MEMORY_LIMIT_LIVE),
                disk_read_bytes: disk_r,
                disk_write_bytes: disk_w,
                net_rx_bytes: net_rx,
                net_tx_bytes: net_tx,
                net_inbound_tcp_rejected: flag_value(
                    sample_flags,
                    SAMPLE_FLAG_INBOUND_TCP_REJECTED,
                    inbound_rejected,
                ),
                net_outbound_tcp_rejected: flag_value(
                    sample_flags,
                    SAMPLE_FLAG_OUTBOUND_TCP_REJECTED,
                    outbound_rejected,
                ),
                net_outbound_udp_evicted: flag_value(
                    sample_flags,
                    SAMPLE_FLAG_OUTBOUND_UDP_EVICTED,
                    outbound_evicted,
                ),
                upper_used_bytes: flag_value(sample_flags, SAMPLE_FLAG_UPPER_USED, upper_used),
                upper_free_bytes: flag_value(sample_flags, SAMPLE_FLAG_UPPER_FREE, upper_free),
                upper_host_allocated_bytes: flag_value(
                    sample_flags,
                    SAMPLE_FLAG_UPPER_HOST_ALLOCATED,
                    upper_host_allocated,
                ),
            };
            return Some((metric, gen_after, started_at_ms));
        }
        None
    }
}

impl MetricsSlotWriter {
    /// Write a new sample into the owned slot.
    ///
    /// Returns [`MetricsError::GenerationMismatch`] if the slot was reclaimed
    /// out from under this writer. Callers (the sampler) should stop on
    /// mismatch instead of forcing the write.
    pub fn write_sample(&self, sample: SampleWrite) -> MetricsResult<()> {
        self.write_sample_inner(sample, GuestMemoryInput::Legacy)
    }

    /// Publish a sample from a runtime supporting coherent guest memory reports.
    ///
    /// `None` invalidates guest memory (for example on pause). Reports must be
    /// captured in this run; resume/restore must wait for a new report. Repeated
    /// publications preserve the receipt time, so they cannot prolong freshness.
    /// Usage retains the configured-limit-minus-available formula, not total
    /// minus available. Host residency and CPU/disk samples remain independent.
    pub fn write_sample_with_guest_memory(
        &self,
        sample: SampleWrite,
        observation: Option<GuestMemoryObservation>,
    ) -> MetricsResult<()> {
        self.write_sample_inner(sample, GuestMemoryInput::Observed(observation))
    }

    /// Invalidate guest-dependent observations without renewing other samples.
    ///
    /// A capable producer uses this synchronously at lifecycle boundaries and
    /// serializes it with publication at its observation source. The slot seqlock
    /// alone prevents torn writes, not publication of a previously captured report.
    /// Independent counters, the limit, host residency and sample time are preserved.
    pub fn invalidate_guest_memory(&self) -> MetricsResult<()> {
        let slot = self.registry.try_slot(self.slot)?;
        let observed = slot.generation.load(Ordering::Acquire);
        if observed != self.generation {
            return Err(MetricsError::GenerationMismatch {
                expected: self.generation,
                actual: observed,
            });
        }
        let begin = begin_write(slot);
        // A release/reuse may occur while waiting for the seqlock. Never clear
        // the replacement runtime's observations with a previous writer handle.
        let observed = slot.generation.load(Ordering::Acquire);
        if observed != self.generation {
            end_write(slot, begin);
            return Err(MetricsError::GenerationMismatch {
                expected: self.generation,
                actual: observed,
            });
        }
        let flags = slot.sample_flags.load(Ordering::Relaxed);
        advance_guest_memory_epoch(slot, flags);
        slot.sample_flags.store(
            (flags
                & !(SAMPLE_FLAG_GUEST_MEMORY_VALID
                    | SAMPLE_FLAG_MEMORY_USED
                    | SAMPLE_FLAG_MEMORY_AVAILABLE))
                | SAMPLE_FLAG_GUEST_MEMORY_OBSERVATION
                | SAMPLE_FLAG_GUEST_MEMORY_LIFECYCLE,
            Ordering::Relaxed,
        );
        slot.memory_bytes.store(0, Ordering::Relaxed);
        slot.memory_available_bytes.store(0, Ordering::Relaxed);
        slot.memory_guest_total_bytes.store(0, Ordering::Relaxed);
        slot.memory_received_ns.store(0, Ordering::Relaxed);
        slot.memory_interval_ns.store(0, Ordering::Relaxed);
        end_write(slot, begin);
        Ok(())
    }

    fn write_sample_inner(
        &self,
        mut sample: SampleWrite,
        guest_memory: GuestMemoryInput,
    ) -> MetricsResult<()> {
        let slot = self.registry.try_slot(self.slot)?;
        let observed = slot.generation.load(Ordering::Acquire);
        if observed != self.generation {
            return Err(MetricsError::GenerationMismatch {
                expected: self.generation,
                actual: observed,
            });
        }

        let begin = begin_write(slot);

        // Re-check generation while inside the seqlock window. Between the
        // outer load and `begin_write`, an external caller can release the
        // slot and a new reservation can claim it, bumping `generation`. If
        // that happened, our stores would corrupt the new owner's freshly
        // initialized fields. Close the seqlock without writing.
        let observed_inside = slot.generation.load(Ordering::Acquire);
        if observed_inside != self.generation {
            end_write(slot, begin);
            return Err(MetricsError::GenerationMismatch {
                expected: self.generation,
                actual: observed_inside,
            });
        }

        let previous_flags = slot.sample_flags.load(Ordering::Relaxed);
        // Keep the lifecycle stamp across use of the legacy sample API. Dropping
        // and later reinitializing it could revive a buffered earlier lifecycle.
        if !flag_set(previous_flags, SAMPLE_FLAG_GUEST_MEMORY_LIFECYCLE) {
            slot.memory_epoch.store(0, Ordering::Relaxed);
        } else if matches!(guest_memory, GuestMemoryInput::Legacy)
            && flag_set(previous_flags, SAMPLE_FLAG_GUEST_MEMORY_OBSERVATION)
        {
            advance_guest_memory_epoch(slot, previous_flags);
        }
        let mut sample_flags = SAMPLE_FLAG_GUEST_MEMORY_LIFECYCLE;
        let observation = match guest_memory {
            GuestMemoryInput::Legacy => None,
            GuestMemoryInput::Observed(report) => report,
        };
        let observation = observation.filter(|report| {
            guest_memory_clock().is_some_and(|now| report.is_fresh_at(now))
                && u64::try_from(report.received_at.as_nanos()).is_ok()
                && u64::try_from(report.reporting_interval.as_nanos()).is_ok()
        });
        if matches!(guest_memory, GuestMemoryInput::Observed(_)) {
            if observation.is_none() {
                advance_guest_memory_epoch(slot, previous_flags);
            }
            sample_flags |=
                SAMPLE_FLAG_GUEST_MEMORY_OBSERVATION | SAMPLE_FLAG_GUEST_MEMORY_LIFECYCLE;
            sample.memory_available_bytes = observation.map(|report| report.available_bytes);
            let limit = sample
                .memory_limit_bytes
                .unwrap_or_else(|| slot.memory_limit_bytes.load(Ordering::Relaxed));
            sample.memory_bytes = sample
                .memory_available_bytes
                .and_then(|available| limit.checked_sub(available));
        }
        if let Some(report) = observation {
            sample_flags |= SAMPLE_FLAG_GUEST_MEMORY_VALID;
            slot.memory_guest_total_bytes
                .store(report.total_bytes, Ordering::Relaxed);
            slot.memory_received_ns
                .store(report.received_at.as_nanos() as u64, Ordering::Relaxed);
            slot.memory_interval_ns.store(
                report.reporting_interval.as_nanos() as u64,
                Ordering::Relaxed,
            );
        } else {
            slot.memory_guest_total_bytes.store(0, Ordering::Relaxed);
            slot.memory_received_ns.store(0, Ordering::Relaxed);
            slot.memory_interval_ns.store(0, Ordering::Relaxed);
        }
        slot.sampled_at_unix_ms
            .store(sample.sampled_at.timestamp_millis(), Ordering::Relaxed);
        if sample.cpu_percent.is_some() && sample.vcpu_time_ns.is_some() {
            sample_flags |= SAMPLE_FLAG_CPU;
        }
        if sample.memory_bytes.is_some() {
            sample_flags |= SAMPLE_FLAG_MEMORY_USED;
        }
        if sample.memory_available_bytes.is_some() {
            sample_flags |= SAMPLE_FLAG_MEMORY_AVAILABLE;
        }
        if sample.memory_host_resident_bytes.is_some() {
            sample_flags |= SAMPLE_FLAG_MEMORY_HOST_RESIDENT;
        }
        if sample.upper_used_bytes.is_some() {
            sample_flags |= SAMPLE_FLAG_UPPER_USED;
        }
        if sample.upper_free_bytes.is_some() {
            sample_flags |= SAMPLE_FLAG_UPPER_FREE;
        }
        if sample.upper_host_allocated_bytes.is_some() {
            sample_flags |= SAMPLE_FLAG_UPPER_HOST_ALLOCATED;
        }
        if sample.memory_limit_bytes.is_some() {
            sample_flags |= SAMPLE_FLAG_MEMORY_LIMIT_LIVE;
        }
        if sample.net_inbound_tcp_rejected.is_some() {
            sample_flags |= SAMPLE_FLAG_INBOUND_TCP_REJECTED;
        }
        if sample.net_outbound_tcp_rejected.is_some() {
            sample_flags |= SAMPLE_FLAG_OUTBOUND_TCP_REJECTED;
        }
        if sample.net_outbound_udp_evicted.is_some() {
            sample_flags |= SAMPLE_FLAG_OUTBOUND_UDP_EVICTED;
        }
        slot.sample_flags.store(sample_flags, Ordering::Relaxed);
        if let Some(limit) = sample.memory_limit_bytes {
            slot.memory_limit_bytes.store(limit, Ordering::Relaxed);
        }
        slot.vcpu_time_ns
            .store(sample.vcpu_time_ns.unwrap_or(0), Ordering::Relaxed);
        slot.cpu_percent_bits.store(
            sample.cpu_percent.unwrap_or(0.0).to_bits(),
            Ordering::Relaxed,
        );
        slot.memory_bytes
            .store(sample.memory_bytes.unwrap_or(0), Ordering::Relaxed);
        slot.memory_available_bytes.store(
            sample.memory_available_bytes.unwrap_or(0),
            Ordering::Relaxed,
        );
        slot.memory_host_resident_bytes.store(
            sample.memory_host_resident_bytes.unwrap_or(0),
            Ordering::Relaxed,
        );
        slot.disk_read_bytes
            .store(sample.disk_read_bytes, Ordering::Relaxed);
        slot.disk_write_bytes
            .store(sample.disk_write_bytes, Ordering::Relaxed);
        slot.net_rx_bytes
            .store(sample.net_rx_bytes, Ordering::Relaxed);
        slot.net_tx_bytes
            .store(sample.net_tx_bytes, Ordering::Relaxed);
        slot.net_inbound_tcp_rejected.store(
            sample.net_inbound_tcp_rejected.unwrap_or(0),
            Ordering::Relaxed,
        );
        slot.net_outbound_tcp_rejected.store(
            sample.net_outbound_tcp_rejected.unwrap_or(0),
            Ordering::Relaxed,
        );
        slot.net_outbound_udp_evicted.store(
            sample.net_outbound_udp_evicted.unwrap_or(0),
            Ordering::Relaxed,
        );
        slot.upper_used_bytes
            .store(sample.upper_used_bytes.unwrap_or(0), Ordering::Relaxed);
        slot.upper_free_bytes
            .store(sample.upper_free_bytes.unwrap_or(0), Ordering::Relaxed);
        slot.upper_host_allocated_bytes.store(
            sample.upper_host_allocated_bytes.unwrap_or(0),
            Ordering::Relaxed,
        );
        end_write(slot, begin);
        Ok(())
    }

    /// Slot index owned by this writer.
    pub fn slot(&self) -> u32 {
        self.slot
    }

    /// Generation paired with this writer's slot reservation.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Convenience method for releasing the owned slot.
    pub fn release(self, mode: ReleaseMode) -> MetricsResult<()> {
        self.registry.release(self.slot, self.generation, mode)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

// Called only inside the slot's writer seqlock. An invalidation is a boundary
// even when the next publication repeats the same values and receipt (ABA).
fn advance_guest_memory_epoch(slot: &Slot, previous_flags: u32) {
    let next = if flag_set(previous_flags, SAMPLE_FLAG_GUEST_MEMORY_LIFECYCLE) {
        slot.memory_epoch.load(Ordering::Relaxed).wrapping_add(1)
    } else {
        1
    };
    slot.memory_epoch.store(next, Ordering::Relaxed);
}

/// Default capacity used by the host launcher when creating a registry.
pub const fn default_capacity() -> u32 {
    DEFAULT_CAPACITY
}

fn try_open_existing(
    name: &std::ffi::CStr,
    expected_capacity: u32,
    map_len: usize,
) -> MetricsResult<Option<MetricsRegistry>> {
    let Some(header_mapping) = open_existing_region(name, HEADER_SIZE)? else {
        return Ok(None);
    };

    let header_ref = unsafe { &*(header_mapping.ptr.as_ptr() as *const Header) };
    match wait_for_ready(header_ref) {
        Ok(()) => {}
        Err(WaitForReadyError::Stuck) => {
            return Err(MetricsError::Custom(
                "metrics registry is still initializing".into(),
            ));
        }
        Err(WaitForReadyError::Invalid(state)) => {
            return Err(MetricsError::Custom(format!(
                "invalid registry header state: {state}"
            )));
        }
    }
    validate_header(header_ref, Some(expected_capacity))?;
    drop(header_mapping);

    let Some(mapping) = open_existing_region(name, map_len)? else {
        return Ok(None);
    };

    let header_ref = unsafe { &*(mapping.ptr.as_ptr() as *const Header) };
    validate_header(header_ref, Some(expected_capacity))?;

    let inner = RegistryInner {
        #[cfg(target_os = "linux")]
        capability: None,
        name: name.to_owned(),
        mapping,
        capacity: header_ref.capacity,
    };
    Ok(Some(MetricsRegistry {
        inner: Arc::new(inner),
    }))
}

#[cfg(unix)]
fn wait_for_size(fd: libc::c_int, min_size: usize) -> MetricsResult<()> {
    let deadline = Instant::now() + INIT_WAIT_TIMEOUT;
    loop {
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let stat = unsafe { stat.assume_init() };
        let size = stat.st_size as i128;
        let wanted = min_size as i128;
        if size >= wanted {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(MetricsError::Custom(format!(
                "metrics registry size stayed below {min_size} bytes (size={})",
                stat.st_size
            )));
        }
        std::thread::sleep(INIT_POLL_INTERVAL);
    }
}

fn create_and_init(
    name: &std::ffi::CStr,
    capacity: u32,
    map_len: usize,
) -> MetricsResult<MetricsRegistry> {
    let mapping = create_region(name, map_len)?;

    initialize_region(name, mapping, capacity)
}

/// Initialize newly allocated, exclusively owned zero-filled storage. Never call on a mapping
/// already handed to another process; ordinary named registries and isolated grants share the ABI.
fn initialize_region(
    name: &std::ffi::CStr,
    mapping: MappedRegion,
    capacity: u32,
) -> MetricsResult<MetricsRegistry> {
    // Initialize header and slots while the state is still UNINIT/INITIALIZING.
    let header = unsafe { &mut *(mapping.ptr.as_ptr() as *mut Header) };
    // SAFETY: just-truncated memory is zero-filled. We're the exclusive
    // initializer: O_EXCL for named objects, or an unpublished fresh memfd for isolated storage.
    header
        .state
        .store(HEADER_STATE_INITIALIZING, Ordering::Release);
    header.magic = REGISTRY_MAGIC;
    header.version = REGISTRY_VERSION;
    header.header_len = HEADER_SIZE as u32;
    header.slot_len = SLOT_SIZE as u32;
    header.capacity = capacity;
    header.created_at_unix_ms = chrono::Utc::now().timestamp_millis();
    header.global_generation.store(0, Ordering::Release);
    // Slots are already zero-filled by ftruncate; SLOT_FREE == 0 and
    // seq == 0 (even), so they are already in a valid initial state.
    header.state.store(HEADER_STATE_READY, Ordering::Release);

    let inner = RegistryInner {
        #[cfg(target_os = "linux")]
        capability: None,
        name: name.to_owned(),
        mapping,
        capacity,
    };
    Ok(MetricsRegistry {
        inner: Arc::new(inner),
    })
}

#[cfg(unix)]
fn open_existing_region(
    name: &std::ffi::CStr,
    map_len: usize,
) -> MetricsResult<Option<MappedRegion>> {
    open_existing_unix_region(
        name,
        map_len,
        libc::O_RDWR,
        libc::PROT_READ | libc::PROT_WRITE,
    )
}

#[cfg(unix)]
pub(crate) fn open_existing_read_only_region(
    name: &std::ffi::CStr,
    map_len: usize,
) -> MetricsResult<Option<MappedRegion>> {
    open_existing_unix_region(name, map_len, libc::O_RDONLY, libc::PROT_READ)
}

#[cfg(unix)]
fn open_existing_unix_region(
    name: &std::ffi::CStr,
    map_len: usize,
    open_flags: libc::c_int,
    protection: libc::c_int,
) -> MetricsResult<Option<MappedRegion>> {
    let fd = unsafe { libc::shm_open(name.as_ptr(), open_flags, 0) };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        return Err(err.into());
    }

    if let Err(err) = wait_for_size(fd, map_len) {
        unsafe { libc::close(fd) };
        return Err(err);
    }

    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            map_len,
            protection,
            libc::MAP_SHARED,
            fd,
            0,
        )
    };
    unsafe { libc::close(fd) };
    if ptr == libc::MAP_FAILED {
        return Err(std::io::Error::last_os_error().into());
    }

    Ok(Some(MappedRegion {
        ptr: NonNull::new(ptr as *mut u8).expect("mmap returned non-null"),
        len: map_len,
    }))
}

#[cfg(target_os = "windows")]
fn open_existing_region(
    name: &std::ffi::CStr,
    map_len: usize,
) -> MetricsResult<Option<MappedRegion>> {
    open_existing_windows_region(name, map_len, FILE_MAP_ALL_ACCESS)
}

#[cfg(target_os = "windows")]
pub(crate) fn open_existing_read_only_region(
    name: &std::ffi::CStr,
    map_len: usize,
) -> MetricsResult<Option<MappedRegion>> {
    open_existing_windows_region(name, map_len, FILE_MAP_READ)
}

#[cfg(target_os = "windows")]
fn open_existing_windows_region(
    name: &std::ffi::CStr,
    map_len: usize,
    desired_access: u32,
) -> MetricsResult<Option<MappedRegion>> {
    let name = windows_mapping_name(name)?;
    let handle = unsafe { OpenFileMappingW(desired_access, 0, name.as_ptr()) };
    if handle.is_null() {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) {
            return Ok(None);
        }
        return Err(err.into());
    }

    map_windows_region(handle, map_len, desired_access).map(Some)
}

#[cfg(unix)]
pub(crate) fn create_region(name: &std::ffi::CStr, map_len: usize) -> MetricsResult<MappedRegion> {
    let fd = unsafe {
        libc::shm_open(
            name.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
            0o600,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::EEXIST) => Err(MetricsError::AlreadyExists),
            _ => Err(err.into()),
        };
    }

    if unsafe { libc::ftruncate(fd, map_len as libc::off_t) } != 0 {
        let e = std::io::Error::last_os_error();
        unsafe {
            libc::close(fd);
            libc::shm_unlink(name.as_ptr());
        }
        return Err(e.into());
    }

    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            map_len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd,
            0,
        )
    };
    unsafe { libc::close(fd) };
    if ptr == libc::MAP_FAILED {
        let e = std::io::Error::last_os_error();
        unsafe {
            libc::shm_unlink(name.as_ptr());
        }
        return Err(e.into());
    }

    Ok(MappedRegion {
        ptr: NonNull::new(ptr as *mut u8).expect("mmap returned non-null"),
        len: map_len,
    })
}

#[cfg(target_os = "windows")]
pub(crate) fn create_region(name: &std::ffi::CStr, map_len: usize) -> MetricsResult<MappedRegion> {
    let name = windows_mapping_name(name)?;
    let max_size = map_len as u64;
    let handle = unsafe {
        CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            std::ptr::null(),
            PAGE_READWRITE,
            (max_size >> 32) as u32,
            max_size as u32,
            name.as_ptr(),
        )
    };
    if handle.is_null() {
        return Err(std::io::Error::last_os_error().into());
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe { CloseHandle(handle) };
        return Err(MetricsError::AlreadyExists);
    }

    map_windows_region(handle, map_len, FILE_MAP_ALL_ACCESS)
}

#[cfg(all(unix, test))]
pub(crate) fn unlink_region(name: &std::ffi::CStr) {
    unsafe {
        libc::shm_unlink(name.as_ptr());
    }
}

#[cfg(target_os = "windows")]
#[cfg(test)]
pub(crate) fn unlink_region(_name: &std::ffi::CStr) {}

#[cfg(target_os = "windows")]
fn map_windows_region(
    handle: HANDLE,
    map_len: usize,
    desired_access: u32,
) -> MetricsResult<MappedRegion> {
    let ptr = unsafe { MapViewOfFile(handle, desired_access, 0, 0, map_len) };
    if ptr.Value.is_null() {
        let err = std::io::Error::last_os_error();
        unsafe { CloseHandle(handle) };
        return Err(err.into());
    }

    Ok(MappedRegion {
        ptr: NonNull::new(ptr.Value.cast()).expect("MapViewOfFile returned non-null"),
        handle,
    })
}

#[cfg(target_os = "windows")]
fn windows_mapping_name(name: &std::ffi::CStr) -> MetricsResult<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;

    let name = name
        .to_str()
        .map_err(|_| MetricsError::Custom("metrics registry name is not UTF-8".into()))?;
    let suffix: String = name
        .trim_start_matches('/')
        .chars()
        .map(|ch| match ch {
            '/' | '\\' => '_',
            other => other,
        })
        .collect();
    let object_name = format!("Local\\{suffix}");

    Ok(std::ffi::OsStr::new(&object_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect())
}

/// Outcome of `wait_for_ready`.
pub(crate) enum WaitForReadyError {
    /// The header was still `UNINIT`/`INITIALIZING` when the wait expired.
    Stuck,
    /// The header carried an unrecognised state value.
    Invalid(u32),
}

pub(crate) fn wait_for_ready(header: &Header) -> Result<(), WaitForReadyError> {
    let deadline = Instant::now() + INIT_WAIT_TIMEOUT;
    loop {
        let state = header.state.load(Ordering::Acquire);
        if state == HEADER_STATE_READY {
            return Ok(());
        }
        if state != HEADER_STATE_UNINIT && state != HEADER_STATE_INITIALIZING {
            return Err(WaitForReadyError::Invalid(state));
        }
        if Instant::now() >= deadline {
            return Err(WaitForReadyError::Stuck);
        }
        std::thread::sleep(INIT_POLL_INTERVAL);
    }
}

fn validate_header(header: &Header, expected_capacity: Option<u32>) -> MetricsResult<()> {
    validate_header_version(header, REGISTRY_VERSION, expected_capacity)
}

pub(crate) fn validate_header_version(
    header: &Header,
    expected_version: u32,
    expected_capacity: Option<u32>,
) -> MetricsResult<()> {
    if header.magic != REGISTRY_MAGIC {
        return Err(MetricsError::Custom(format!(
            "invalid registry magic: 0x{:x}",
            header.magic
        )));
    }
    if header.version != expected_version {
        return Err(MetricsError::Custom(format!(
            "incompatible registry version: {} (expected {expected_version})",
            header.version,
        )));
    }
    if header.header_len as usize != HEADER_SIZE {
        return Err(MetricsError::Custom(format!(
            "unexpected header length: {}",
            header.header_len
        )));
    }
    if header.slot_len as usize != SLOT_SIZE {
        return Err(MetricsError::Custom(format!(
            "unexpected slot length: {}",
            header.slot_len
        )));
    }
    if let Some(expected) = expected_capacity
        && header.capacity != expected
    {
        return Err(MetricsError::Custom(format!(
            "registry capacity mismatch: opened={}, expected={expected}",
            header.capacity
        )));
    }
    Ok(())
}

fn write_reservation_fields(slot: &Slot, spec: &ReserveSlot<'_>, generation: u64) {
    // Reset the per-sample fields first so a reader seeing the slot before
    // activation doesn't observe stale counters from a prior owner.
    let begin = begin_write(slot);
    slot.sandbox_id.store(spec.sandbox_id, Ordering::Relaxed);
    slot.run_id.store(0, Ordering::Relaxed);
    slot.pid.store(0, Ordering::Relaxed);
    slot.started_at_unix_ms.store(0, Ordering::Relaxed);
    slot.sampled_at_unix_ms.store(0, Ordering::Relaxed);
    slot.sample_flags.store(0, Ordering::Relaxed);
    slot.memory_limit_bytes
        .store(spec.memory_limit_bytes, Ordering::Relaxed);
    slot.vcpu_time_ns.store(0, Ordering::Relaxed);
    slot.cpu_percent_bits.store(0, Ordering::Relaxed);
    slot.memory_bytes.store(0, Ordering::Relaxed);
    slot.memory_available_bytes.store(0, Ordering::Relaxed);
    slot.memory_guest_total_bytes.store(0, Ordering::Relaxed);
    slot.memory_received_ns.store(0, Ordering::Relaxed);
    slot.memory_interval_ns.store(0, Ordering::Relaxed);
    slot.memory_epoch.store(0, Ordering::Relaxed);
    slot.memory_host_resident_bytes.store(0, Ordering::Relaxed);
    slot.disk_read_bytes.store(0, Ordering::Relaxed);
    slot.disk_write_bytes.store(0, Ordering::Relaxed);
    slot.net_rx_bytes.store(0, Ordering::Relaxed);
    slot.net_tx_bytes.store(0, Ordering::Relaxed);
    slot.net_inbound_tcp_rejected.store(0, Ordering::Relaxed);
    slot.net_outbound_tcp_rejected.store(0, Ordering::Relaxed);
    slot.net_outbound_udp_evicted.store(0, Ordering::Relaxed);
    slot.upper_used_bytes.store(0, Ordering::Relaxed);
    slot.upper_free_bytes.store(0, Ordering::Relaxed);
    slot.upper_host_allocated_bytes.store(0, Ordering::Relaxed);
    write_name(slot, spec.name);
    end_write(slot, begin);

    // Publishing the generation last makes the activator's compare succeed
    // only after every reservation byte is visible.
    slot.generation.store(generation, Ordering::Release);
}

fn write_name(slot: &Slot, name: &str) {
    let bytes = name.as_bytes();
    let len = bytes.len().min(NAME_BYTES);
    for (i, byte) in bytes.iter().take(len).enumerate() {
        slot.name_bytes[i].store(*byte, Ordering::Relaxed);
    }
    for byte in &slot.name_bytes[len..] {
        byte.store(0, Ordering::Relaxed);
    }
    slot.name_len.store(len as u16, Ordering::Relaxed);
}

fn read_name(slot: &Slot) -> String {
    let len = (slot.name_len.load(Ordering::Relaxed) as usize).min(NAME_BYTES);
    let mut bytes = [0u8; NAME_BYTES];
    for (i, byte) in bytes.iter_mut().enumerate().take(len) {
        *byte = slot.name_bytes[i].load(Ordering::Relaxed);
    }
    String::from_utf8_lossy(&bytes[..len]).into_owned()
}

pub(crate) fn flag_value(flags: u32, flag: u32, value: u64) -> Option<u64> {
    if flag_set(flags, flag) {
        Some(value)
    } else {
        None
    }
}

pub(crate) fn flag_set(flags: u32, flag: u32) -> bool {
    flags & flag == flag
}

fn begin_write(slot: &Slot) -> u64 {
    loop {
        let seq = slot.seq.load(Ordering::Acquire);
        if seq & 1 == 1 {
            std::hint::spin_loop();
            continue;
        }
        let begin = seq.wrapping_add(1);
        if slot
            .seq
            .compare_exchange(seq, begin, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return begin;
        }
        std::hint::spin_loop();
    }
}

fn end_write(slot: &Slot, begin: u64) {
    let prev = slot.seq.fetch_add(1, Ordering::AcqRel);
    debug_assert_eq!(prev, begin, "seqlock end did not pair with begin");
}

/// Wait for any in-flight writer to leave the seqlock window before
/// surrendering the slot.
///
/// Normal release is conservative: if `seq` remains odd until the deadline,
/// the caller gets an error and the slot stays non-Free. Dead-owner reclaim
/// passes `force_if_busy = true` only after checking that the owner PID no
/// longer exists, which makes restoring even parity safe enough for reuse.
fn quiesce_seq(slot: &Slot, force_if_busy: bool) -> MetricsResult<()> {
    const SPIN_BEFORE_YIELD: u32 = 4096;
    let deadline = Instant::now() + QUIESCE_WAIT_TIMEOUT;
    let mut spins = 0u32;
    loop {
        let s = slot.seq.load(Ordering::Acquire);
        if s & 1 == 0 {
            return Ok(());
        }
        if Instant::now() >= deadline {
            if !force_if_busy {
                return Err(MetricsError::Custom(
                    "metrics slot writer still in progress".into(),
                ));
            }
            let _ = slot.seq.compare_exchange(
                s,
                s.wrapping_add(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            continue;
        }
        if spins < SPIN_BEFORE_YIELD {
            spins += 1;
            std::hint::spin_loop();
        } else {
            thread::yield_now();
        }
    }
}

#[cfg(unix)]
fn pid_is_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    matches!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    )
}

#[cfg(target_os = "windows")]
fn pid_is_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid as u32) };
    if handle.is_null() {
        return matches!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(code) if code == ERROR_ACCESS_DENIED as i32
        );
    }

    let mut exit_code = 0;
    let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
    unsafe { CloseHandle(handle) };
    ok != 0 && exit_code == STILL_ACTIVE as u32
}

pub(crate) fn ms_to_datetime(ms: i64) -> DateTime<Utc> {
    if ms <= 0 {
        return DateTime::<Utc>::UNIX_EPOCH;
    }
    Utc.timestamp_millis_opt(ms)
        .single()
        .unwrap_or_else(|| Utc.timestamp_opt(0, 0).unwrap())
}

fn slot_visible(state: u32, include_stale: bool) -> bool {
    state == SLOT_ACTIVE || (include_stale && state == SLOT_STALE)
}

// `AtomicU8`, `AtomicU16`, and `AtomicU64` are referenced to keep the
// reservation/write helpers self-contained.
fn _assert_atomic_traits() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<AtomicU8>();
    assert_send_sync::<AtomicU16>();
    assert_send_sync::<AtomicU64>();
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::sync::{Barrier, mpsc};
    use std::thread;

    use super::*;

    fn unique_name(tag: &str) -> String {
        // macOS shm_open names are capped at ~31 bytes; keep the test name
        // short enough to fit while remaining unique per test invocation.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        format!("/msb-mtt-{tag}-{}", nanos & 0xffff_ffff)
    }

    fn cleanup(name: &str) {
        let cname = CString::new(name).unwrap();
        unlink_region(&cname);
    }

    /// A PID that is guaranteed alive for the duration of the test, so
    /// readers don't demote the slot as dead-owner.
    fn alive_pid() -> i32 {
        std::process::id() as i32
    }

    fn guest_memory_fixture(
        tag: &str,
    ) -> (String, MetricsRegistry, MetricsSlotWriter, SampleWrite) {
        let name = unique_name(tag);
        let registry = MetricsRegistry::open_or_create(&name, 1).unwrap();
        let reservation = registry
            .reserve(ReserveSlot {
                sandbox_id: 1,
                name: "guest",
                memory_limit_bytes: 4096,
            })
            .unwrap();
        let writer = registry
            .activate_writer(ActivateSlot {
                slot: reservation.slot,
                generation: reservation.generation,
                run_id: 1,
                pid: alive_pid(),
                started_at: Utc::now(),
            })
            .unwrap();
        let sample = SampleWrite {
            sampled_at: Utc::now(),
            cpu_percent: Some(12.0),
            vcpu_time_ns: Some(100),
            memory_bytes: Some(999),
            memory_available_bytes: Some(999),
            memory_host_resident_bytes: Some(123),
            memory_limit_bytes: None,
            disk_read_bytes: 17,
            disk_write_bytes: 0,
            net_rx_bytes: 0,
            net_tx_bytes: 0,
            net_inbound_tcp_rejected: None,
            net_outbound_tcp_rejected: None,
            net_outbound_udp_evicted: None,
            upper_used_bytes: None,
            upper_free_bytes: None,
            upper_host_allocated_bytes: None,
        };
        (name, registry, writer, sample)
    }

    fn guest_report() -> GuestMemoryObservation {
        GuestMemoryObservation {
            total_bytes: 3000,
            available_bytes: 1000,
            received_at: guest_memory_clock().unwrap(),
            reporting_interval: Duration::from_secs(1),
        }
    }

    #[test]
    fn buffered_guest_sample_cannot_revive_after_invalidation_or_slot_reuse() {
        let (name, registry, writer, sample) = guest_memory_fixture("buffered");
        let report = guest_report();
        writer
            .write_sample_with_guest_memory(sample, Some(report))
            .unwrap();
        // Read through a separately opened mapping, as a collector process does.
        let reader = MetricsRegistry::open_or_create(&name, 1).unwrap();
        let buffered = crate::SandboxMetricSnapshot::from(reader.snapshot().unwrap().remove(0));
        assert!(
            buffered
                .metrics
                .guest_memory_is_fresh_at(Some(report.received_at))
        );
        let mut later = report;
        later.available_bytes = 500;
        writer
            .write_sample_with_guest_memory(sample, Some(later))
            .unwrap();
        assert!(
            buffered
                .metrics
                .guest_memory_is_fresh_at(Some(report.received_at))
        );

        writer.invalidate_guest_memory().unwrap();
        assert!(
            !buffered
                .metrics
                .guest_memory_is_fresh_at(Some(report.received_at))
        );
        // Repeating identical bytes cannot make a pre-pause batch current again.
        writer
            .write_sample_with_guest_memory(sample, Some(report))
            .unwrap();
        assert!(
            !buffered
                .metrics
                .guest_memory_is_fresh_at(Some(report.received_at))
        );
        let resumed = crate::SandboxMetricSnapshot::from(reader.snapshot().unwrap().remove(0));
        assert!(
            resumed
                .metrics
                .guest_memory_is_fresh_at(Some(report.received_at))
        );
        let mut retry = buffered.clone();
        retry
            .metrics
            .expire_guest_memory_at(Some(report.received_at));
        assert!(!retry.metrics.memory_bytes_reported);
        assert_eq!(retry.metrics.memory_total_bytes, None);
        assert_eq!(retry.metrics.memory_available_bytes, None);
        assert_eq!(retry.metrics.cpu_percent, buffered.metrics.cpu_percent);
        assert_eq!(
            retry.metrics.memory_limit_bytes,
            buffered.metrics.memory_limit_bytes
        );
        assert_eq!(retry.metrics.guest_memory_observation, Some(report));

        writer.release(ReleaseMode::Stale).unwrap();
        assert!(
            !resumed
                .metrics
                .guest_memory_is_fresh_at(Some(report.received_at))
        );
        let replacement = reserve_limit_writer(&registry, "replacement");
        replacement
            .write_sample_with_guest_memory(sample, Some(report))
            .unwrap();
        assert!(
            !resumed
                .metrics
                .guest_memory_is_fresh_at(Some(report.received_at))
        );
        cleanup(&name);
    }

    #[test]
    fn lifecycle_stamp_is_capability_gated_and_busy_or_invalid_reports_fail_closed() {
        let (name, registry, writer, sample) = guest_memory_fixture("stamp");
        let slot = registry.slot(writer.slot());
        slot.memory_epoch.store(u64::MAX, Ordering::Relaxed);
        writer.write_sample(sample).unwrap();
        assert!(
            registry.snapshot().unwrap()[0]
                .guest_memory_validity
                .is_none()
        );
        writer
            .write_sample_with_guest_memory(sample, Some(guest_report()))
            .unwrap();
        assert_eq!(slot.memory_epoch.load(Ordering::Relaxed), 0);
        let cached = crate::SandboxMetricSnapshot::from(registry.snapshot().unwrap().remove(0));
        let guard = cached.metrics.guest_memory_validity.as_ref().unwrap();
        assert!(guard.is_current());
        let begin = begin_write(slot);
        assert!(!guard.is_current());
        end_write(slot, begin);
        assert!(guard.is_current());
        writer.write_sample_with_guest_memory(sample, None).unwrap();
        writer
            .write_sample_with_guest_memory(sample, Some(guest_report()))
            .unwrap();
        assert!(!guard.is_current());
        let cached = crate::SandboxMetricSnapshot::from(registry.snapshot().unwrap().remove(0));
        writer.write_sample(sample).unwrap();
        assert!(
            !cached
                .metrics
                .guest_memory_is_fresh_at(guest_memory_clock())
        );
        writer
            .write_sample_with_guest_memory(sample, Some(guest_report()))
            .unwrap();
        assert!(
            !cached
                .metrics
                .guest_memory_is_fresh_at(guest_memory_clock())
        );
        // Simulate a receipt-aware older writer without the new stamp contract.
        writer
            .write_sample_with_guest_memory(sample, Some(guest_report()))
            .unwrap();
        let begin = begin_write(slot);
        slot.sample_flags
            .fetch_and(!SAMPLE_FLAG_GUEST_MEMORY_LIFECYCLE, Ordering::Relaxed);
        slot.memory_epoch.store(u64::MAX, Ordering::Relaxed);
        end_write(slot, begin);
        let older = crate::SandboxMetricSnapshot::from(registry.snapshot().unwrap().remove(0));
        assert!(older.metrics.guest_memory_validity.is_none());
        assert!(older.metrics.guest_memory_is_fresh_at(guest_memory_clock()));
        cleanup(&name);
    }

    #[test]
    fn guest_invalidation_preserves_independent_samples_and_cannot_clear_a_reused_slot() {
        let (name, registry, writer, sample) = guest_memory_fixture("invalidate");
        writer
            .write_sample_with_guest_memory(sample, Some(guest_report()))
            .unwrap();
        let before = registry.snapshot().unwrap().remove(0);
        writer.invalidate_guest_memory().unwrap();
        let after = registry.snapshot().unwrap().remove(0);
        assert_eq!(after.memory_total_bytes, None);
        assert_eq!(after.memory_available_bytes, None);
        assert!(!after.memory_bytes_reported);
        assert_eq!(after.guest_memory_observation, None);
        assert_eq!(after.timestamp, before.timestamp);
        assert_eq!(after.memory_limit_bytes, before.memory_limit_bytes);
        assert_eq!(
            after.memory_host_resident_bytes,
            before.memory_host_resident_bytes
        );
        assert_eq!(after.cpu_percent, before.cpu_percent);
        assert_eq!(after.vcpu_time_ns, before.vcpu_time_ns);
        assert_eq!(after.disk_read_bytes, before.disk_read_bytes);
        assert_eq!(after.run_id, before.run_id);
        writer.clone().release(ReleaseMode::Stale).unwrap();
        let replacement = reserve_limit_writer(&registry, "replacement");
        replacement
            .write_sample_with_guest_memory(sample, Some(guest_report()))
            .unwrap();
        assert!(matches!(
            writer.invalidate_guest_memory(),
            Err(MetricsError::GenerationMismatch { .. })
        ));
        let row = registry.snapshot().unwrap().remove(0);
        assert_eq!(row.name, "replacement");
        assert_eq!(row.memory_total_bytes, Some(3000));
        assert_eq!(row.memory_available_bytes, Some(1000));
        assert!(row.memory_bytes_reported);
        cleanup(&name);
    }

    #[test]
    fn coherent_guest_memory_preserves_usage_formula_and_independent_sources() {
        let (name, registry, writer, sample) = guest_memory_fixture("gm");
        let report = guest_report();
        writer
            .write_sample_with_guest_memory(sample, Some(report))
            .unwrap();
        let item = registry.snapshot().unwrap().remove(0);
        assert_eq!(item.memory_total_bytes, Some(3000));
        assert_eq!(item.memory_available_bytes, Some(1000));
        // Legacy accounting is configured capacity minus available, NOT guest total minus available.
        assert_eq!(item.memory_bytes, 3096);
        assert!(item.memory_bytes_reported);
        assert_eq!(item.memory_limit_bytes, 4096);
        let collected = crate::SandboxMetricSnapshot::from(item);
        assert_eq!(collected.metrics.guest_memory_observation, Some(report));
        assert_eq!(
            collected.clone().metrics.guest_memory_observation,
            Some(report)
        );
        writer.write_sample_with_guest_memory(sample, None).unwrap();
        let item = registry.snapshot().unwrap().remove(0);
        assert_eq!(item.memory_total_bytes, None);
        assert_eq!(item.memory_available_bytes, None);
        assert!(!item.memory_bytes_reported);
        assert_eq!(item.memory_host_resident_bytes, Some(123));
        assert_eq!(item.cpu_percent, 12.0);
        assert_eq!(item.disk_read_bytes, 17);
        assert_eq!(item.memory_limit_bytes, 4096);
        cleanup(&name);
    }

    #[test]
    fn guest_memory_pair_remains_coherent_under_concurrent_publication() {
        let (name, registry, writer, sample) = guest_memory_fixture("pair");
        let report = guest_report();
        writer
            .write_sample_with_guest_memory(sample, Some(report))
            .unwrap();
        let publisher = thread::spawn(move || {
            for available in 1..=10_000 {
                let report = GuestMemoryObservation {
                    total_bytes: available + 2000,
                    available_bytes: available,
                    received_at: guest_memory_clock().unwrap(),
                    ..report
                };
                writer
                    .write_sample_with_guest_memory(sample, Some(report))
                    .unwrap();
            }
        });
        let mut reads = 0;
        let deadline = Instant::now() + Duration::from_secs(10);
        while !publisher.is_finished() || reads < 100 {
            assert!(
                Instant::now() < deadline,
                "guest observations did not remain readable"
            );
            for item in registry.snapshot().unwrap() {
                if let Some(total) = item.memory_total_bytes {
                    assert_eq!(total, item.memory_available_bytes.unwrap() + 2000);
                    assert_eq!(
                        item.memory_bytes_reported,
                        item.memory_available_bytes.unwrap() <= 4096
                    );
                    if item.memory_bytes_reported {
                        assert_eq!(
                            item.memory_bytes + item.memory_available_bytes.unwrap(),
                            4096
                        );
                    }
                    reads += 1;
                }
            }
        }
        publisher.join().unwrap();
        cleanup(&name);
    }

    #[test]
    fn old_writer_dirty_tail_is_ignored_and_new_reservation_clears_it() {
        let (name, registry, writer, sample) = guest_memory_fixture("old");
        writer.write_sample(sample).unwrap();
        let slot = registry.try_slot(writer.slot()).unwrap();
        // Simulate an actual old writer: it clears unknown flags but knows nothing about the tail.
        let report = guest_report();
        slot.memory_guest_total_bytes
            .store(report.total_bytes, Ordering::Relaxed);
        slot.memory_received_ns
            .store(report.received_at.as_nanos() as u64, Ordering::Relaxed);
        slot.memory_interval_ns
            .store(1_000_000_000, Ordering::Relaxed);
        let item = registry.snapshot().unwrap().remove(0);
        assert_eq!(item.memory_total_bytes, None);
        assert_eq!(item.memory_bytes, 999);
        assert_eq!(item.memory_available_bytes, Some(999));
        writer.release(ReleaseMode::Free).unwrap();
        let reservation = registry
            .reserve(ReserveSlot {
                sandbox_id: 2,
                name: "replacement",
                memory_limit_bytes: 1024,
            })
            .unwrap();
        let slot = registry.try_slot(reservation.slot).unwrap();
        assert_eq!(slot.memory_guest_total_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(slot.memory_received_ns.load(Ordering::Relaxed), 0);
        assert_eq!(slot.memory_interval_ns.load(Ordering::Relaxed), 0);
        cleanup(&name);
    }

    #[test]
    fn guest_memory_expires_at_read_time_without_another_write() {
        let (name, registry, writer, sample) = guest_memory_fixture("age");
        let report = guest_report();
        writer
            .write_sample_with_guest_memory(sample, Some(report))
            .unwrap();
        let slot = registry.try_slot(writer.slot()).unwrap();
        // Age the original receipt, while leaving the host publication time fresh.
        // This avoids a timing-sensitive multi-second sleep in the regression test.
        let old = report
            .received_at
            .checked_sub(Duration::from_secs(4))
            .unwrap();
        slot.memory_received_ns
            .store(old.as_nanos() as u64, Ordering::Relaxed);
        let item = registry.snapshot().unwrap().remove(0);
        assert_eq!(item.memory_total_bytes, None);
        assert_eq!(item.memory_available_bytes, None);
        assert!(!item.memory_bytes_reported);
        assert_eq!(item.memory_limit_bytes, 4096);
        assert_eq!(item.memory_host_resident_bytes, Some(123));
        let stale = GuestMemoryObservation {
            received_at: old,
            ..report
        };
        writer
            .write_sample_with_guest_memory(sample, Some(stale))
            .unwrap();
        assert_eq!(registry.snapshot().unwrap()[0].memory_total_bytes, None);
        cleanup(&name);
    }

    #[test]
    fn invalid_guest_report_drops_the_whole_pair_and_stale_lifecycle_invalidates() {
        let (name, registry, writer, sample) = guest_memory_fixture("bad");
        let mut report = guest_report();
        report.available_bytes = report.total_bytes + 1;
        writer
            .write_sample_with_guest_memory(sample, Some(report))
            .unwrap();
        let item = registry.snapshot().unwrap().remove(0);
        assert_eq!(item.memory_total_bytes, None);
        assert_eq!(item.memory_available_bytes, None);
        writer
            .write_sample_with_guest_memory(sample, Some(guest_report()))
            .unwrap();
        writer.release(ReleaseMode::Stale).unwrap();
        let item = registry.snapshot_slots(true).unwrap().remove(0);
        assert_eq!(item.memory_total_bytes, None);
        assert_eq!(item.memory_available_bytes, None);
        cleanup(&name);
    }

    #[cfg(unix)]
    #[test]
    fn file_snapshot_survives_source_changes_and_rejects_invalid_input() {
        use std::io::Write;
        use std::slice;

        let name = unique_name("file");
        let registry = MetricsRegistry::open_or_create(&name, 1).unwrap();
        let reservation = registry
            .reserve(ReserveSlot {
                sandbox_id: 7,
                name: "alpine",
                memory_limit_bytes: 1024,
            })
            .unwrap();
        let writer = registry
            .activate_writer(ActivateSlot {
                slot: reservation.slot,
                generation: reservation.generation,
                run_id: 19,
                pid: alive_pid(),
                started_at: Utc::now(),
            })
            .unwrap();
        write_minimal_sample(&writer, 123);

        // Save bytes emitted by the actual registry writer, not a fabricated receipt.
        let bytes =
            unsafe { slice::from_raw_parts(registry.inner.mapping.ptr.as_ptr(), registry_size(1)) }
                .to_vec();
        cleanup(&name);

        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&bytes).unwrap();

        let snapshot = MetricsRegistry::read_file_snapshot(&file).unwrap();
        file.set_len(0).unwrap();

        let sample = snapshot.identified_at(0, true).unwrap();
        assert_eq!(sample.metric.sandbox_id, 7);
        assert_eq!(sample.metric.run_id, 19);
        assert_eq!(sample.metric.memory_bytes, 123);
        assert!(MetricsRegistry::read_file_snapshot(&file).is_err());

        file.write_all_at(&bytes, 0).unwrap();
        file.write_all_at(
            &1_u64.to_ne_bytes(),
            (HEADER_SIZE + offset_of!(Slot, seq)) as u64,
        )
        .unwrap();
        assert!(
            MetricsRegistry::read_file_snapshot(&file).is_err(),
            "busy source was accepted"
        );

        file.write_all_at(&bytes, 0).unwrap();
        file.write_all_at(
            &HEADER_STATE_INITIALIZING.to_ne_bytes(),
            offset_of!(Header, state) as u64,
        )
        .unwrap();
        assert!(
            MetricsRegistry::read_file_snapshot(&file).is_err(),
            "initializing header was accepted"
        );

        file.write_all_at(&bytes, 0).unwrap();
        file.write_all_at(&0_u64.to_ne_bytes(), 0).unwrap();
        assert!(
            MetricsRegistry::read_file_snapshot(&file).is_err(),
            "bad header was accepted"
        );
    }

    #[cfg(unix)]
    #[test]
    fn file_snapshots_remain_coherent_while_a_mapped_producer_writes() {
        use std::io::Write;
        use std::os::fd::AsRawFd;
        use std::slice;
        use std::sync::atomic::AtomicBool;

        let name = unique_name("fp");
        let template = MetricsRegistry::open_or_create(&name, 1).unwrap();
        let length = registry_size(1);
        let bytes = unsafe { slice::from_raw_parts(template.inner.mapping.ptr.as_ptr(), length) };

        let mut file = tempfile::tempfile().unwrap();
        file.write_all(bytes).unwrap();
        cleanup(&name);
        drop(template);

        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                length,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        assert_ne!(ptr, libc::MAP_FAILED);

        let producer = MetricsRegistry {
            inner: Arc::new(RegistryInner {
                #[cfg(target_os = "linux")]
                capability: None,
                name: CString::new("mapped-file-producer").unwrap(),
                mapping: MappedRegion {
                    ptr: NonNull::new(ptr.cast()).unwrap(),
                    len: length,
                },
                capacity: 1,
            }),
        };
        let reservation = producer
            .reserve(ReserveSlot {
                sandbox_id: 1,
                name: "file-pressure",
                memory_limit_bytes: 1024,
            })
            .unwrap();
        let writer = producer
            .activate_writer(ActivateSlot {
                slot: reservation.slot,
                generation: reservation.generation,
                run_id: 1,
                pid: alive_pid(),
                started_at: Utc::now(),
            })
            .unwrap();
        write_minimal_sample(&writer, 0);

        let stop = Arc::new(AtomicBool::new(false));
        let writer_stop = stop.clone();
        let writing = thread::spawn(move || {
            let slot = writer.registry.slot(writer.slot);
            let mut count = 0;

            while !writer_stop.load(Ordering::Acquire) {
                count += 1;
                // Use the published seqlock, with a deliberate long partial update
                // so a file read must distinguish completed and incomplete samples.
                slot.seq.fetch_add(1, Ordering::AcqRel);
                slot.memory_bytes.store(count, Ordering::Relaxed);
                thread::yield_now();
                slot.disk_read_bytes.store(count, Ordering::Relaxed);
                slot.disk_write_bytes.store(count, Ordering::Relaxed);
                slot.net_rx_bytes.store(count, Ordering::Relaxed);
                slot.net_tx_bytes.store(count, Ordering::Relaxed);
                slot.seq.fetch_add(1, Ordering::Release);
                thread::yield_now();
            }
        });

        let mut accepted = 0;
        let mut inconsistent = None;

        for _ in 0..30_000 {
            let Ok(snapshot) = MetricsRegistry::read_file_snapshot(&file) else {
                continue;
            };

            let sample = snapshot.identified_at(0, false).unwrap().metric;
            accepted += 1;

            if [
                sample.disk_read_bytes,
                sample.disk_write_bytes,
                sample.net_rx_bytes,
                sample.net_tx_bytes,
            ]
            .iter()
            .any(|value| *value != sample.memory_bytes)
            {
                inconsistent = Some(sample);
                break;
            }
        }

        stop.store(true, Ordering::Release);
        writing.join().unwrap();

        assert!(
            inconsistent.is_none(),
            "accepted a torn sample: {inconsistent:?}"
        );
        assert!(accepted > 0, "no complete samples were observed");
    }

    #[test]
    fn resumed_aggregation_never_relabels_another_active_owner() {
        let name = unique_name("resume");
        let registry = MetricsRegistry::open_or_create(&name, 1).unwrap();
        let slot = registry
            .reserve(ReserveSlot {
                sandbox_id: 7,
                name: "owned",
                memory_limit_bytes: 1024,
            })
            .unwrap();
        let spec = ActivateSlot {
            slot: slot.slot,
            generation: slot.generation,
            run_id: 11,
            pid: alive_pid(),
            started_at: Utc::now(),
        };
        let original = registry.resume_writer(spec.clone()).unwrap();
        assert!(
            registry
                .resume_writer(ActivateSlot {
                    run_id: 12,
                    ..spec.clone()
                })
                .is_err()
        );
        assert_eq!(registry.slot(slot.slot).run_id.load(Ordering::Acquire), 11);
        assert!(registry.resume_writer(spec.clone()).is_ok());
        registry.slot(slot.slot).seq.store(7, Ordering::Release);
        registry
            .slot(slot.slot)
            .sampled_at_unix_ms
            .store(123, Ordering::Release);
        assert!(registry.resume_writer(spec.clone()).is_ok());
        assert_eq!(registry.slot(slot.slot).seq.load(Ordering::Acquire), 8);
        assert_eq!(
            registry
                .slot(slot.slot)
                .sampled_at_unix_ms
                .load(Ordering::Acquire),
            0
        );
        original.release(ReleaseMode::Stale).unwrap();
        assert!(registry.resume_writer(spec).is_err());
        cleanup(&name);
    }

    #[test]
    fn reserve_activate_write_and_snapshot_roundtrip() {
        let name = unique_name("rt");
        let reg = MetricsRegistry::open_or_create(&name, 16).unwrap();

        let res = reg
            .reserve(ReserveSlot {
                sandbox_id: 7,
                name: "alpine",
                memory_limit_bytes: 256 * 1024 * 1024,
            })
            .unwrap();
        let started_at = Utc::now() - chrono::Duration::seconds(2);
        let writer = reg
            .activate_writer(ActivateSlot {
                slot: res.slot,
                generation: res.generation,
                run_id: 99,
                pid: alive_pid(),
                started_at,
            })
            .unwrap();

        let sample = SampleWrite {
            sampled_at: Utc::now(),
            cpu_percent: Some(12.5),
            vcpu_time_ns: Some(123_456),
            memory_bytes: Some(1024 * 1024),
            memory_available_bytes: Some(255 * 1024 * 1024),
            memory_host_resident_bytes: Some(2 * 1024 * 1024),
            memory_limit_bytes: None,
            disk_read_bytes: 4096,
            disk_write_bytes: 8192,
            net_rx_bytes: 100,
            net_tx_bytes: 200,
            net_inbound_tcp_rejected: Some(37),
            net_outbound_tcp_rejected: Some(41),
            net_outbound_udp_evicted: Some(43),
            upper_used_bytes: Some(64 * 1024),
            upper_free_bytes: Some(128 * 1024),
            upper_host_allocated_bytes: Some(16 * 1024),
        };
        writer.write_sample(sample).unwrap();

        let snap = reg.snapshot().unwrap();
        assert_eq!(snap.len(), 1);
        let item = &snap[0];
        assert_eq!(item.sandbox_id, 7);
        assert_eq!(item.run_id, 99);
        assert_eq!(item.pid, alive_pid());
        assert_eq!(item.name, "alpine");
        assert!((item.cpu_percent - 12.5).abs() < 1e-6);
        assert_eq!(item.vcpu_time_ns, 123_456);
        assert_eq!(item.memory_bytes, 1024 * 1024);
        assert_eq!(item.memory_available_bytes, Some(255 * 1024 * 1024));
        assert_eq!(item.memory_host_resident_bytes, Some(2 * 1024 * 1024));
        assert_eq!(item.memory_limit_bytes, 256 * 1024 * 1024);
        assert_eq!(item.disk_read_bytes, 4096);
        assert_eq!(item.disk_write_bytes, 8192);
        assert_eq!(item.net_rx_bytes, 100);
        assert_eq!(item.net_tx_bytes, 200);
        assert_eq!(item.net_inbound_tcp_rejected, Some(37));
        assert_eq!(item.net_outbound_tcp_rejected, Some(41));
        assert_eq!(item.net_outbound_udp_evicted, Some(43));
        assert_eq!(item.upper_used_bytes, Some(64 * 1024));
        assert_eq!(item.upper_free_bytes, Some(128 * 1024));
        assert_eq!(item.upper_host_allocated_bytes, Some(16 * 1024));

        // Lookup by sandbox + run id.
        assert_eq!(
            reg.get_by_sandbox_id(7).unwrap().map(|m| m.run_id),
            Some(99)
        );
        assert_eq!(
            reg.get_by_run_id(99).unwrap().map(|m| m.sandbox_id),
            Some(7)
        );

        writer.release(ReleaseMode::Free).unwrap();
        assert!(reg.snapshot().unwrap().is_empty());
        cleanup(&name);
    }

    fn limit_sample(memory_limit_bytes: Option<u64>) -> SampleWrite {
        SampleWrite {
            sampled_at: Utc::now(),
            cpu_percent: None,
            vcpu_time_ns: None,
            memory_bytes: Some(1024 * 1024),
            memory_available_bytes: None,
            memory_host_resident_bytes: None,
            memory_limit_bytes,
            disk_read_bytes: 0,
            disk_write_bytes: 0,
            net_rx_bytes: 0,
            net_tx_bytes: 0,
            net_inbound_tcp_rejected: None,
            net_outbound_tcp_rejected: None,
            net_outbound_udp_evicted: None,
            upper_used_bytes: None,
            upper_free_bytes: None,
            upper_host_allocated_bytes: None,
        }
    }

    fn reserve_limit_writer(reg: &MetricsRegistry, tag: &str) -> MetricsSlotWriter {
        let res = reg
            .reserve(ReserveSlot {
                sandbox_id: 11,
                name: tag,
                memory_limit_bytes: 256 * 1024 * 1024,
            })
            .unwrap();
        reg.activate_writer(ActivateSlot {
            slot: res.slot,
            generation: res.generation,
            run_id: 12,
            pid: alive_pid(),
            started_at: Utc::now(),
        })
        .unwrap()
    }

    #[test]
    fn write_sample_refreshes_memory_limit_when_provided() {
        let name = unique_name("lim");
        let reg = MetricsRegistry::open_or_create(&name, 4).unwrap();
        let writer = reserve_limit_writer(&reg, "limit");

        writer
            .write_sample(limit_sample(Some(1024 * 1024 * 1024)))
            .unwrap();
        let live = &reg.snapshot().unwrap()[0];
        assert_eq!(live.memory_limit_bytes, 1024 * 1024 * 1024);
        assert!(live.memory_limit_live);

        writer.write_sample(limit_sample(None)).unwrap();
        let live = &reg.snapshot().unwrap()[0];
        assert_eq!(live.memory_limit_bytes, 1024 * 1024 * 1024);
        assert!(!live.memory_limit_live);
        cleanup(&name);
    }

    #[test]
    fn write_sample_keeps_reserved_limit_when_none() {
        let name = unique_name("limn");
        let reg = MetricsRegistry::open_or_create(&name, 4).unwrap();
        let writer = reserve_limit_writer(&reg, "limit");

        writer.write_sample(limit_sample(None)).unwrap();
        let live = &reg.snapshot().unwrap()[0];
        assert_eq!(live.memory_limit_bytes, 256 * 1024 * 1024);
        assert!(!live.memory_limit_live);
        cleanup(&name);
    }

    #[test]
    fn reserve_rejects_name_that_exceeds_inline_slot_capacity() {
        let name = unique_name("long");
        let reg = MetricsRegistry::open_or_create(&name, 16).unwrap();

        let err = reg
            .reserve(ReserveSlot {
                sandbox_id: 7,
                name: &"x".repeat(NAME_BYTES + 1),
                memory_limit_bytes: 1,
            })
            .unwrap_err();

        assert_eq!(
            err.to_string(),
            "sandbox name is too long for metrics slot: 129 bytes (max 128)"
        );
        cleanup(&name);
    }

    #[test]
    fn active_snapshot_excludes_stale_slots() {
        let name = unique_name("act");
        let reg = MetricsRegistry::open_or_create(&name, 2).unwrap();

        let res = reg
            .reserve(ReserveSlot {
                sandbox_id: 7,
                name: "alpine",
                memory_limit_bytes: 256 * 1024 * 1024,
            })
            .unwrap();
        let writer = reg
            .activate_writer(ActivateSlot {
                slot: res.slot,
                generation: res.generation,
                run_id: 99,
                pid: alive_pid(),
                started_at: Utc::now(),
            })
            .unwrap();
        writer
            .write_sample(SampleWrite {
                sampled_at: Utc::now(),
                cpu_percent: Some(12.5),
                vcpu_time_ns: Some(0),
                memory_bytes: Some(1024 * 1024),
                memory_available_bytes: None,
                memory_host_resident_bytes: None,
                memory_limit_bytes: None,
                disk_read_bytes: 4096,
                disk_write_bytes: 8192,
                net_rx_bytes: 100,
                net_tx_bytes: 200,
                net_inbound_tcp_rejected: None,
                net_outbound_tcp_rejected: None,
                net_outbound_udp_evicted: None,
                upper_used_bytes: None,
                upper_free_bytes: None,
                upper_host_allocated_bytes: None,
            })
            .unwrap();

        assert_eq!(reg.active_snapshot().unwrap().len(), 1);
        writer.release(ReleaseMode::Stale).unwrap();
        assert_eq!(reg.snapshot().unwrap().len(), 1);
        assert!(reg.active_snapshot().unwrap().is_empty());

        cleanup(&name);
    }

    #[test]
    fn coherent_reads_under_writer_pressure() {
        let name = unique_name("coh");
        let reg = MetricsRegistry::open_or_create(&name, 8).unwrap();

        let res = reg
            .reserve(ReserveSlot {
                sandbox_id: 1,
                name: "x",
                memory_limit_bytes: 1,
            })
            .unwrap();
        let writer = reg
            .activate_writer(ActivateSlot {
                slot: res.slot,
                generation: res.generation,
                run_id: 1,
                pid: alive_pid(),
                started_at: Utc::now(),
            })
            .unwrap();

        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_w = Arc::clone(&stop);
        let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ready_w = Arc::clone(&ready);
        let writer_clone = writer.clone();
        let writer_thread = thread::spawn(move || {
            let mut counter: u64 = 0;
            while !stop_w.load(Ordering::Relaxed) {
                counter = counter.wrapping_add(1);
                let sample = SampleWrite {
                    sampled_at: Utc::now(),
                    cpu_percent: Some((counter % 100) as f32),
                    vcpu_time_ns: Some(counter),
                    memory_bytes: Some(counter),
                    memory_available_bytes: Some(counter),
                    memory_host_resident_bytes: Some(counter),
                    memory_limit_bytes: None,
                    disk_read_bytes: counter,
                    disk_write_bytes: counter,
                    net_rx_bytes: counter,
                    net_tx_bytes: counter,
                    net_inbound_tcp_rejected: None,
                    net_outbound_tcp_rejected: None,
                    net_outbound_udp_evicted: None,
                    upper_used_bytes: None,
                    upper_free_bytes: None,
                    upper_host_allocated_bytes: None,
                };
                writer_clone.write_sample(sample).unwrap();
                ready_w.store(true, Ordering::Release);
                // Pause briefly so the reader has a quiescent window across
                // cores (yield_now alone starves readers on multi-core ARM64);
                // production writers sample at ~1 Hz, not in a tight loop.
                thread::sleep(Duration::from_micros(50));
            }
        });

        // Wait for the writer thread to publish its first sample so the
        // reader loop cannot finish all 1,000 snapshots before thread startup.
        while !ready.load(Ordering::Acquire) {
            thread::yield_now();
        }

        // Coherence check: any snapshot we manage to read must have all five
        // counter fields equal. The seqlock retries internally; on extreme
        // contention we may briefly observe `None`, which is acceptable.
        let mut successful_reads = 0;
        for _ in 0..1_000 {
            let snap = reg.snapshot().unwrap();
            if let Some(item) = snap.first() {
                assert_eq!(item.memory_bytes, item.disk_read_bytes);
                assert_eq!(item.memory_bytes, item.disk_write_bytes);
                assert_eq!(item.memory_bytes, item.net_rx_bytes);
                assert_eq!(item.memory_bytes, item.net_tx_bytes);
                assert_eq!(item.memory_available_bytes, Some(item.memory_bytes));
                assert_eq!(item.memory_host_resident_bytes, Some(item.memory_bytes));
                successful_reads += 1;
            }
        }
        stop.store(true, Ordering::Relaxed);
        writer_thread.join().unwrap();

        assert!(
            successful_reads > 100,
            "expected non-trivial number of successful reads under contention, got {successful_reads}"
        );
        cleanup(&name);
    }

    #[test]
    fn cloned_writers_serialize_sample_updates() {
        let name = unique_name("cw");
        let reg = MetricsRegistry::open_or_create(&name, 1).unwrap();

        let res = reg
            .reserve(ReserveSlot {
                sandbox_id: 1,
                name: "x",
                memory_limit_bytes: 1,
            })
            .unwrap();
        let writer = reg
            .activate_writer(ActivateSlot {
                slot: res.slot,
                generation: res.generation,
                run_id: 1,
                pid: alive_pid(),
                started_at: Utc::now(),
            })
            .unwrap();

        const WRITERS: usize = 4;
        const ITERATIONS: u64 = 500;
        let barrier = Arc::new(Barrier::new(WRITERS + 1));
        let mut handles = Vec::new();
        let mut stop_senders = Vec::new();
        for worker in 0..WRITERS {
            let writer = writer.clone();
            let barrier = Arc::clone(&barrier);
            let (stop_sender, stop_receiver) = mpsc::channel::<()>();
            stop_senders.push(stop_sender);
            handles.push(thread::spawn(move || {
                for n in 0_u64.. {
                    let counter = ((worker as u64) << 48) | n | 1;
                    let result = writer.write_sample(SampleWrite {
                        sampled_at: Utc::now(),
                        cpu_percent: Some((counter % 100) as f32),
                        vcpu_time_ns: Some(counter),
                        memory_bytes: Some(counter),
                        memory_available_bytes: Some(counter),
                        memory_host_resident_bytes: Some(counter),
                        memory_limit_bytes: None,
                        disk_read_bytes: counter,
                        disk_write_bytes: counter,
                        net_rx_bytes: counter,
                        net_tx_bytes: counter,
                        net_inbound_tcp_rejected: None,
                        net_outbound_tcp_rejected: None,
                        net_outbound_udp_evicted: None,
                        upper_used_bytes: None,
                        upper_free_bytes: None,
                        upper_host_allocated_bytes: None,
                    });
                    if n == 0 {
                        // Publish before releasing the reader, even on a single CPU.
                        // Keep Result checking after the barrier so an ordinary
                        // write error cannot strand the reader at the barrier.
                        barrier.wait();
                    }
                    result.unwrap();
                    // Writers remain active until reading finishes. Dropping
                    // senders also releases them if a reader assertion panics.
                    if n + 1 >= ITERATIONS
                        && matches!(
                            stop_receiver.try_recv(),
                            Err(mpsc::TryRecvError::Disconnected)
                        )
                    {
                        break;
                    }
                    if n % 64 == 0 {
                        thread::yield_now();
                    }
                }
            }));
        }

        barrier.wait();
        let mut successful_reads = 0;
        for _ in 0..1_000 {
            let snap = reg.snapshot().unwrap();
            if let Some(item) = snap.first() {
                assert_eq!(item.memory_bytes, item.disk_read_bytes);
                assert_eq!(item.memory_bytes, item.disk_write_bytes);
                assert_eq!(item.memory_bytes, item.net_rx_bytes);
                assert_eq!(item.memory_bytes, item.net_tx_bytes);
                assert_eq!(item.memory_available_bytes, Some(item.memory_bytes));
                assert_eq!(item.memory_host_resident_bytes, Some(item.memory_bytes));
                successful_reads += 1;
            }
            thread::yield_now();
        }
        drop(stop_senders);
        for handle in handles {
            handle.join().unwrap();
        }

        assert!(
            successful_reads > 0,
            "expected live reads while cloned writers were active, got {successful_reads}"
        );
        cleanup(&name);
    }

    #[test]
    fn concurrent_reservations_do_not_collide() {
        let name = unique_name("res");
        let reg = MetricsRegistry::open_or_create(&name, 64).unwrap();

        const WORKERS: usize = 8;
        const PER_WORKER: usize = 6;
        let barrier = Arc::new(Barrier::new(WORKERS));
        let mut handles = Vec::new();
        for w in 0..WORKERS {
            let reg = reg.clone();
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                let mut claimed = Vec::new();
                for n in 0..PER_WORKER {
                    let res = reg
                        .reserve(ReserveSlot {
                            sandbox_id: (w * PER_WORKER + n) as i32 + 1,
                            name: "concur",
                            memory_limit_bytes: 1,
                        })
                        .unwrap();
                    claimed.push((res.slot, res.generation));
                }
                claimed
            }));
        }

        let mut all = Vec::new();
        for h in handles {
            all.extend(h.join().unwrap());
        }
        assert_eq!(all.len(), WORKERS * PER_WORKER);
        let mut slot_indices: Vec<u32> = all.iter().map(|(s, _)| *s).collect();
        slot_indices.sort();
        slot_indices.dedup();
        assert_eq!(slot_indices.len(), WORKERS * PER_WORKER);
        cleanup(&name);
    }

    #[test]
    fn generation_mismatch_blocks_stale_writes() {
        let name = unique_name("gen");
        // Capacity 1 forces the second reservation to reuse the stale slot.
        let reg = MetricsRegistry::open_or_create(&name, 1).unwrap();
        let res = reg
            .reserve(ReserveSlot {
                sandbox_id: 1,
                name: "x",
                memory_limit_bytes: 1,
            })
            .unwrap();
        let writer = reg
            .activate_writer(ActivateSlot {
                slot: res.slot,
                generation: res.generation,
                run_id: 1,
                pid: alive_pid(),
                started_at: Utc::now(),
            })
            .unwrap();
        // Stale-release the slot, then reuse it for a different sandbox.
        writer.clone().release(ReleaseMode::Stale).unwrap();
        let res2 = reg
            .reserve(ReserveSlot {
                sandbox_id: 2,
                name: "y",
                memory_limit_bytes: 1,
            })
            .unwrap();
        assert_eq!(res2.slot, res.slot);
        assert_ne!(res2.generation, res.generation);

        let err = writer
            .write_sample(SampleWrite {
                sampled_at: Utc::now(),
                cpu_percent: Some(0.0),
                vcpu_time_ns: Some(0),
                memory_bytes: Some(0),
                memory_available_bytes: None,
                memory_host_resident_bytes: None,
                memory_limit_bytes: None,
                disk_read_bytes: 0,
                disk_write_bytes: 0,
                net_rx_bytes: 0,
                net_tx_bytes: 0,
                net_inbound_tcp_rejected: None,
                net_outbound_tcp_rejected: None,
                net_outbound_udp_evicted: None,
                upper_used_bytes: None,
                upper_free_bytes: None,
                upper_host_allocated_bytes: None,
            })
            .unwrap_err();
        assert!(matches!(err, MetricsError::GenerationMismatch { .. }));
        cleanup(&name);
    }

    #[test]
    fn release_by_identity_does_not_clear_new_reservation() {
        let name = unique_name("rid");
        let reg = MetricsRegistry::open_or_create(&name, 1).unwrap();
        let res = reg
            .reserve(ReserveSlot {
                sandbox_id: 1,
                name: "x",
                memory_limit_bytes: 1,
            })
            .unwrap();
        let writer = reg
            .activate_writer(ActivateSlot {
                slot: res.slot,
                generation: res.generation,
                run_id: 10,
                pid: alive_pid(),
                started_at: Utc::now(),
            })
            .unwrap();
        writer
            .write_sample(SampleWrite {
                sampled_at: Utc::now(),
                cpu_percent: Some(0.0),
                vcpu_time_ns: Some(0),
                memory_bytes: Some(1),
                memory_available_bytes: None,
                memory_host_resident_bytes: None,
                memory_limit_bytes: None,
                disk_read_bytes: 0,
                disk_write_bytes: 0,
                net_rx_bytes: 0,
                net_tx_bytes: 0,
                net_inbound_tcp_rejected: None,
                net_outbound_tcp_rejected: None,
                net_outbound_udp_evicted: None,
                upper_used_bytes: None,
                upper_free_bytes: None,
                upper_host_allocated_bytes: None,
            })
            .unwrap();
        writer.release(ReleaseMode::Stale).unwrap();

        let next = reg
            .reserve(ReserveSlot {
                sandbox_id: 1,
                name: "x",
                memory_limit_bytes: 1,
            })
            .unwrap();
        assert_eq!(
            reg.release_by_identity(1, None, ReleaseMode::Free).unwrap(),
            None
        );

        reg.activate_writer(ActivateSlot {
            slot: next.slot,
            generation: next.generation,
            run_id: 11,
            pid: alive_pid(),
            started_at: Utc::now(),
        })
        .unwrap();
        cleanup(&name);
    }

    #[test]
    fn release_reserved_only_clears_unactivated_slot() {
        let name = unique_name("rr");
        let reg = MetricsRegistry::open_or_create(&name, 1).unwrap();
        let res = reg
            .reserve(ReserveSlot {
                sandbox_id: 1,
                name: "x",
                memory_limit_bytes: 1,
            })
            .unwrap();

        assert!(reg.release_reserved(res.slot, res.generation).unwrap());
        let next = reg
            .reserve(ReserveSlot {
                sandbox_id: 2,
                name: "y",
                memory_limit_bytes: 1,
            })
            .unwrap();
        assert_eq!(next.slot, res.slot);
        assert_ne!(next.generation, res.generation);

        let writer = reg
            .activate_writer(ActivateSlot {
                slot: next.slot,
                generation: next.generation,
                run_id: 20,
                pid: alive_pid(),
                started_at: Utc::now(),
            })
            .unwrap();
        assert!(!reg.release_reserved(next.slot, next.generation).unwrap());
        writer
            .write_sample(SampleWrite {
                sampled_at: Utc::now(),
                cpu_percent: Some(0.0),
                vcpu_time_ns: Some(0),
                memory_bytes: Some(1),
                memory_available_bytes: None,
                memory_host_resident_bytes: None,
                memory_limit_bytes: None,
                disk_read_bytes: 0,
                disk_write_bytes: 0,
                net_rx_bytes: 0,
                net_tx_bytes: 0,
                net_inbound_tcp_rejected: None,
                net_outbound_tcp_rejected: None,
                net_outbound_udp_evicted: None,
                upper_used_bytes: None,
                upper_free_bytes: None,
                upper_host_allocated_bytes: None,
            })
            .unwrap();
        assert_eq!(reg.snapshot().unwrap().len(), 1);
        writer.release(ReleaseMode::Free).unwrap();
        cleanup(&name);
    }

    #[test]
    fn full_registry_returns_full_error() {
        let name = unique_name("full");
        let reg = MetricsRegistry::open_or_create(&name, 2).unwrap();
        let _ = reg
            .reserve(ReserveSlot {
                sandbox_id: 1,
                name: "a",
                memory_limit_bytes: 1,
            })
            .unwrap();
        let _ = reg
            .reserve(ReserveSlot {
                sandbox_id: 2,
                name: "b",
                memory_limit_bytes: 1,
            })
            .unwrap();
        let err = reg
            .reserve(ReserveSlot {
                sandbox_id: 3,
                name: "c",
                memory_limit_bytes: 1,
            })
            .unwrap_err();
        assert!(matches!(err, MetricsError::Full));
        cleanup(&name);
    }

    #[test]
    fn reserve_reclaims_dead_active_slot_under_pressure() {
        let name = unique_name("dead");
        let reg = MetricsRegistry::open_or_create(&name, 1).unwrap();
        let res = reg
            .reserve(ReserveSlot {
                sandbox_id: 1,
                name: "x",
                memory_limit_bytes: 1,
            })
            .unwrap();
        let writer = reg
            .activate_writer(ActivateSlot {
                slot: res.slot,
                generation: res.generation,
                run_id: 10,
                pid: i32::MAX,
                started_at: Utc::now(),
            })
            .unwrap();
        writer
            .write_sample(SampleWrite {
                sampled_at: Utc::now(),
                cpu_percent: Some(0.0),
                vcpu_time_ns: Some(0),
                memory_bytes: Some(1),
                memory_available_bytes: None,
                memory_host_resident_bytes: None,
                memory_limit_bytes: None,
                disk_read_bytes: 0,
                disk_write_bytes: 0,
                net_rx_bytes: 0,
                net_tx_bytes: 0,
                net_inbound_tcp_rejected: None,
                net_outbound_tcp_rejected: None,
                net_outbound_udp_evicted: None,
                upper_used_bytes: None,
                upper_free_bytes: None,
                upper_host_allocated_bytes: None,
            })
            .unwrap();

        let next = reg
            .reserve(ReserveSlot {
                sandbox_id: 2,
                name: "y",
                memory_limit_bytes: 1,
            })
            .unwrap();
        assert_eq!(next.slot, res.slot);
        assert_ne!(next.generation, res.generation);

        let err = writer
            .write_sample(SampleWrite {
                sampled_at: Utc::now(),
                cpu_percent: Some(0.0),
                vcpu_time_ns: Some(0),
                memory_bytes: Some(999),
                memory_available_bytes: None,
                memory_host_resident_bytes: None,
                memory_limit_bytes: None,
                disk_read_bytes: 0,
                disk_write_bytes: 0,
                net_rx_bytes: 0,
                net_tx_bytes: 0,
                net_inbound_tcp_rejected: None,
                net_outbound_tcp_rejected: None,
                net_outbound_udp_evicted: None,
                upper_used_bytes: None,
                upper_free_bytes: None,
                upper_host_allocated_bytes: None,
            })
            .unwrap_err();
        assert!(matches!(err, MetricsError::GenerationMismatch { .. }));
        cleanup(&name);
    }

    #[test]
    fn activated_but_unsampled_slot_is_not_visible() {
        // Until a sampler writes its first sample, readers should not see a
        // freshly-activated slot — otherwise consumers observe a 1970-stamped
        // metric for a sandbox that hasn't reported yet.
        let name = unique_name("pre");
        let reg = MetricsRegistry::open_or_create(&name, 2).unwrap();
        let res = reg
            .reserve(ReserveSlot {
                sandbox_id: 1,
                name: "x",
                memory_limit_bytes: 1,
            })
            .unwrap();
        let _writer = reg
            .activate_writer(ActivateSlot {
                slot: res.slot,
                generation: res.generation,
                run_id: 1,
                pid: alive_pid(),
                started_at: Utc::now(),
            })
            .unwrap();
        assert!(reg.snapshot().unwrap().is_empty());
        assert!(reg.get_by_sandbox_id(1).unwrap().is_none());
        assert!(reg.get_by_run_id(1).unwrap().is_none());
        cleanup(&name);
    }

    #[test]
    fn sample_without_guest_source_flags_uses_default_values() {
        let name = unique_name("inv");
        let reg = MetricsRegistry::open_or_create(&name, 2).unwrap();
        let res = reg
            .reserve(ReserveSlot {
                sandbox_id: 1,
                name: "x",
                memory_limit_bytes: 1,
            })
            .unwrap();
        let writer = reg
            .activate_writer(ActivateSlot {
                slot: res.slot,
                generation: res.generation,
                run_id: 1,
                pid: alive_pid(),
                started_at: Utc::now(),
            })
            .unwrap();

        writer
            .write_sample(SampleWrite {
                sampled_at: Utc::now(),
                cpu_percent: None,
                vcpu_time_ns: None,
                memory_bytes: None,
                memory_available_bytes: Some(1),
                memory_host_resident_bytes: Some(1),
                memory_limit_bytes: None,
                disk_read_bytes: 1,
                disk_write_bytes: 1,
                net_rx_bytes: 1,
                net_tx_bytes: 1,
                net_inbound_tcp_rejected: None,
                net_outbound_tcp_rejected: None,
                net_outbound_udp_evicted: None,
                upper_used_bytes: None,
                upper_free_bytes: None,
                upper_host_allocated_bytes: None,
            })
            .unwrap();

        // Older v3 writers never initialized this reserved tail field. Its
        // presence flag, not the bytes left by a previous owner, is authoritative.
        reg.slot(res.slot)
            .net_inbound_tcp_rejected
            .store(999, Ordering::Relaxed);
        reg.slot(res.slot)
            .net_outbound_tcp_rejected
            .store(777, Ordering::Relaxed);
        reg.slot(res.slot)
            .net_outbound_udp_evicted
            .store(555, Ordering::Relaxed);
        let live = reg.get_by_run_id(1).unwrap().unwrap();
        assert_eq!(live.cpu_percent, 0.0);
        assert_eq!(live.vcpu_time_ns, 0);
        assert_eq!(live.memory_bytes, 0);
        assert!(!live.memory_bytes_reported);
        assert_eq!(live.memory_available_bytes, Some(1));
        assert_eq!(live.memory_host_resident_bytes, Some(1));
        assert_eq!(live.disk_read_bytes, 1);
        assert_eq!(live.disk_write_bytes, 1);
        assert_eq!(live.net_rx_bytes, 1);
        assert_eq!(live.net_tx_bytes, 1);
        assert_eq!(live.net_inbound_tcp_rejected, None);
        assert_eq!(live.net_outbound_tcp_rejected, None);
        assert_eq!(live.net_outbound_udp_evicted, None);
        assert!(reg.get_by_sandbox_id(1).unwrap().is_some());

        writer
            .write_sample(SampleWrite {
                sampled_at: Utc::now(),
                cpu_percent: Some(0.0),
                vcpu_time_ns: Some(0),
                memory_bytes: Some(0),
                memory_available_bytes: Some(1),
                memory_host_resident_bytes: Some(1),
                memory_limit_bytes: None,
                disk_read_bytes: 1,
                disk_write_bytes: 1,
                net_rx_bytes: 1,
                net_tx_bytes: 1,
                net_inbound_tcp_rejected: None,
                net_outbound_tcp_rejected: None,
                net_outbound_udp_evicted: None,
                upper_used_bytes: None,
                upper_free_bytes: None,
                upper_host_allocated_bytes: None,
            })
            .unwrap();

        assert!(reg.get_by_run_id(1).unwrap().is_some());
        cleanup(&name);
    }

    #[test]
    fn write_sample_inner_generation_recheck_rejects_stale_writer() {
        // Force a release+reserve race between the outer generation check
        // and the seqlock window: do the release+reserve manually, then call
        // write_sample on the original writer and confirm it errors out.
        let name = unique_name("igen");
        let reg = MetricsRegistry::open_or_create(&name, 1).unwrap();
        let res = reg
            .reserve(ReserveSlot {
                sandbox_id: 1,
                name: "x",
                memory_limit_bytes: 1,
            })
            .unwrap();
        let writer = reg
            .activate_writer(ActivateSlot {
                slot: res.slot,
                generation: res.generation,
                run_id: 10,
                pid: alive_pid(),
                started_at: Utc::now(),
            })
            .unwrap();
        // Stale-release and re-reserve the slot for a different sandbox.
        reg.release(res.slot, res.generation, ReleaseMode::Stale)
            .unwrap();
        let res2 = reg
            .reserve(ReserveSlot {
                sandbox_id: 2,
                name: "y",
                memory_limit_bytes: 1,
            })
            .unwrap();
        assert_eq!(res2.slot, res.slot);
        assert_ne!(res2.generation, res.generation);
        // The original writer must refuse to write a sample.
        let err = writer
            .write_sample(SampleWrite {
                sampled_at: Utc::now(),
                cpu_percent: Some(0.0),
                vcpu_time_ns: Some(0),
                memory_bytes: Some(999_999),
                memory_available_bytes: None,
                memory_host_resident_bytes: None,
                memory_limit_bytes: None,
                disk_read_bytes: 0,
                disk_write_bytes: 0,
                net_rx_bytes: 0,
                net_tx_bytes: 0,
                net_inbound_tcp_rejected: None,
                net_outbound_tcp_rejected: None,
                net_outbound_udp_evicted: None,
                upper_used_bytes: None,
                upper_free_bytes: None,
                upper_host_allocated_bytes: None,
            })
            .unwrap_err();
        assert!(matches!(err, MetricsError::GenerationMismatch { .. }));
        cleanup(&name);
    }

    #[test]
    fn release_by_identity_recovers_dead_owner_odd_seq() {
        let name = unique_name("rdead");
        let reg = MetricsRegistry::open_or_create(&name, 1).unwrap();
        let res = reg
            .reserve(ReserveSlot {
                sandbox_id: 1,
                name: "x",
                memory_limit_bytes: 1,
            })
            .unwrap();
        let writer = reg
            .activate_writer(ActivateSlot {
                slot: res.slot,
                generation: res.generation,
                run_id: 10,
                pid: i32::MAX,
                started_at: Utc::now(),
            })
            .unwrap();
        writer
            .write_sample(SampleWrite {
                sampled_at: Utc::now(),
                cpu_percent: Some(0.0),
                vcpu_time_ns: Some(0),
                memory_bytes: Some(1),
                memory_available_bytes: None,
                memory_host_resident_bytes: None,
                memory_limit_bytes: None,
                disk_read_bytes: 0,
                disk_write_bytes: 0,
                net_rx_bytes: 0,
                net_tx_bytes: 0,
                net_inbound_tcp_rejected: None,
                net_outbound_tcp_rejected: None,
                net_outbound_udp_evicted: None,
                upper_used_bytes: None,
                upper_free_bytes: None,
                upper_host_allocated_bytes: None,
            })
            .unwrap();

        let slot_ref = reg.slot(res.slot);
        let prev = slot_ref.seq.fetch_add(1, Ordering::AcqRel);
        assert_eq!(prev & 1, 0);

        assert_eq!(
            reg.release_by_identity(1, Some(10), ReleaseMode::Free)
                .unwrap(),
            Some(res.slot)
        );
        assert_eq!(
            slot_ref.seq.load(Ordering::Acquire) & 1,
            0,
            "dead-owner identity release must leave seq even"
        );
        assert!(reg.snapshot().unwrap().is_empty());
        cleanup(&name);
    }

    #[test]
    fn clean_release_refuses_odd_seq_until_dead_owner_reclaim() {
        // Simulate a writer SIGKILL'd between `begin_write` and `end_write`:
        // seq is left odd. Clean release must not force recovery because a
        // preempted writer could still resume. Under reservation pressure,
        // the dead-owner reclaim path may force seq even after proving the
        // owner PID is gone.
        let name = unique_name("sigk");
        let reg = MetricsRegistry::open_or_create(&name, 1).unwrap();
        let res = reg
            .reserve(ReserveSlot {
                sandbox_id: 1,
                name: "x",
                memory_limit_bytes: 1,
            })
            .unwrap();
        let writer = reg
            .activate_writer(ActivateSlot {
                slot: res.slot,
                generation: res.generation,
                run_id: 10,
                pid: i32::MAX,
                started_at: Utc::now(),
            })
            .unwrap();
        writer
            .write_sample(SampleWrite {
                sampled_at: Utc::now(),
                cpu_percent: Some(0.0),
                vcpu_time_ns: Some(0),
                memory_bytes: Some(1),
                memory_available_bytes: None,
                memory_host_resident_bytes: None,
                memory_limit_bytes: None,
                disk_read_bytes: 0,
                disk_write_bytes: 0,
                net_rx_bytes: 0,
                net_tx_bytes: 0,
                net_inbound_tcp_rejected: None,
                net_outbound_tcp_rejected: None,
                net_outbound_udp_evicted: None,
                upper_used_bytes: None,
                upper_free_bytes: None,
                upper_host_allocated_bytes: None,
            })
            .unwrap();

        // Inject the SIGKILL-mid-write state: bump seq once to leave it odd.
        let slot_ref = reg.slot(res.slot);
        let prev = slot_ref.seq.fetch_add(1, Ordering::AcqRel);
        assert_eq!(prev & 1, 0, "seq should have been even before injection");
        assert_eq!(
            slot_ref.seq.load(Ordering::Acquire) & 1,
            1,
            "seq is now odd, simulating a writer killed mid-write"
        );

        // Clean release invalidates the generation but refuses to force the
        // seqlock back to even while the owner might still be alive.
        let gen_before_release = slot_ref.generation.load(Ordering::Acquire);
        let err = reg
            .release(res.slot, gen_before_release, ReleaseMode::Free)
            .unwrap_err();
        assert_eq!(err.to_string(), "metrics slot writer still in progress");
        assert_eq!(
            slot_ref.seq.load(Ordering::Acquire) & 1,
            1,
            "clean release must leave seq odd when it cannot prove owner death"
        );
        let gen_after_release = slot_ref.generation.load(Ordering::Acquire);
        assert_ne!(
            gen_after_release, gen_before_release,
            "failed release still bumps generation to invalidate stranded writers"
        );

        // The stranded writer must now fail on its next write_sample.
        let err = writer
            .write_sample(SampleWrite {
                sampled_at: Utc::now(),
                cpu_percent: Some(0.0),
                vcpu_time_ns: Some(0),
                memory_bytes: Some(999),
                memory_available_bytes: None,
                memory_host_resident_bytes: None,
                memory_limit_bytes: None,
                disk_read_bytes: 0,
                disk_write_bytes: 0,
                net_rx_bytes: 0,
                net_tx_bytes: 0,
                net_inbound_tcp_rejected: None,
                net_outbound_tcp_rejected: None,
                net_outbound_udp_evicted: None,
                upper_used_bytes: None,
                upper_free_bytes: None,
                upper_host_allocated_bytes: None,
            })
            .unwrap_err();
        assert!(matches!(err, MetricsError::GenerationMismatch { .. }));

        // The registry is full, so the next reservation must reclaim the dead
        // active slot, restore even seq, and make the slot reusable.
        let res2 = reg
            .reserve(ReserveSlot {
                sandbox_id: 2,
                name: "y",
                memory_limit_bytes: 1,
            })
            .unwrap();
        assert_eq!(res2.slot, res.slot);
        assert_eq!(
            slot_ref.seq.load(Ordering::Acquire) & 1,
            0,
            "dead-owner reclaim must leave seq even"
        );
        let writer2 = reg
            .activate_writer(ActivateSlot {
                slot: res2.slot,
                generation: res2.generation,
                run_id: 20,
                pid: alive_pid(),
                started_at: Utc::now(),
            })
            .unwrap();
        writer2
            .write_sample(SampleWrite {
                sampled_at: Utc::now(),
                cpu_percent: Some(1.0),
                vcpu_time_ns: Some(0),
                memory_bytes: Some(42),
                memory_available_bytes: None,
                memory_host_resident_bytes: None,
                memory_limit_bytes: None,
                disk_read_bytes: 0,
                disk_write_bytes: 0,
                net_rx_bytes: 0,
                net_tx_bytes: 0,
                net_inbound_tcp_rejected: None,
                net_outbound_tcp_rejected: None,
                net_outbound_udp_evicted: None,
                upper_used_bytes: None,
                upper_free_bytes: None,
                upper_host_allocated_bytes: None,
            })
            .unwrap();
        let live = reg
            .get_by_sandbox_id(2)
            .unwrap()
            .expect("recovered slot must produce a coherent live sample");
        assert_eq!(live.run_id, 20);
        assert_eq!(live.memory_bytes, 42);
        cleanup(&name);
    }

    #[test]
    fn reopen_existing_registry_reuses_slots() {
        let name = unique_name("reopen");
        let reg = MetricsRegistry::open_or_create(&name, 4).unwrap();
        let res = reg
            .reserve(ReserveSlot {
                sandbox_id: 11,
                name: "alpine",
                memory_limit_bytes: 1,
            })
            .unwrap();
        let writer = reg
            .activate_writer(ActivateSlot {
                slot: res.slot,
                generation: res.generation,
                run_id: 22,
                pid: alive_pid(),
                started_at: Utc::now(),
            })
            .unwrap();
        // Write a sample so the slot is visible to readers (readers skip
        // freshly-activated slots whose `sampled_at_unix_ms` is still 0).
        writer
            .write_sample(SampleWrite {
                sampled_at: Utc::now(),
                cpu_percent: Some(1.0),
                vcpu_time_ns: Some(0),
                memory_bytes: Some(0),
                memory_available_bytes: None,
                memory_host_resident_bytes: None,
                memory_limit_bytes: None,
                disk_read_bytes: 0,
                disk_write_bytes: 0,
                net_rx_bytes: 0,
                net_tx_bytes: 0,
                net_inbound_tcp_rejected: None,
                net_outbound_tcp_rejected: None,
                net_outbound_udp_evicted: None,
                upper_used_bytes: None,
                upper_free_bytes: None,
                upper_host_allocated_bytes: None,
            })
            .unwrap();

        let reopened = MetricsRegistry::open(&name).unwrap();
        let found = reopened
            .get_by_sandbox_id(11)
            .unwrap()
            .expect("slot is visible after reopen");
        assert_eq!(found.run_id, 22);
        assert_eq!(found.name, "alpine");
        cleanup(&name);
    }

    fn write_minimal_sample(writer: &MetricsSlotWriter, memory_bytes: u64) {
        writer
            .write_sample(SampleWrite {
                sampled_at: Utc::now(),
                cpu_percent: Some(1.0),
                vcpu_time_ns: Some(0),
                memory_bytes: Some(memory_bytes),
                memory_available_bytes: None,
                memory_host_resident_bytes: None,
                memory_limit_bytes: None,
                disk_read_bytes: 0,
                disk_write_bytes: 0,
                net_rx_bytes: 0,
                net_tx_bytes: 0,
                net_inbound_tcp_rejected: None,
                net_outbound_tcp_rejected: None,
                net_outbound_udp_evicted: None,
                upper_used_bytes: None,
                upper_free_bytes: None,
                upper_host_allocated_bytes: None,
            })
            .unwrap();
    }

    #[test]
    fn snapshot_demotes_dead_owner_to_stale() {
        let name = unique_name("demote");
        let reg = MetricsRegistry::open_or_create(&name, 1).unwrap();
        let res = reg
            .reserve(ReserveSlot {
                sandbox_id: 1,
                name: "x",
                memory_limit_bytes: 1,
            })
            .unwrap();
        let writer = reg
            .activate_writer(ActivateSlot {
                slot: res.slot,
                generation: res.generation,
                run_id: 10,
                pid: i32::MAX,
                started_at: Utc::now(),
            })
            .unwrap();
        write_minimal_sample(&writer, 7);

        // The owner PID is dead, so the active view must not report it —
        // and the read itself demotes the slot to Stale.
        assert!(reg.active_snapshot().unwrap().is_empty());

        let snap = reg.snapshot().unwrap();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].state, LiveMetricState::Stale);
        assert_eq!(snap[0].memory_bytes, 7, "terminal sample is preserved");

        // The demoted slot is reclaimable without capacity pressure.
        let next = reg
            .reserve(ReserveSlot {
                sandbox_id: 2,
                name: "y",
                memory_limit_bytes: 1,
            })
            .unwrap();
        assert_eq!(next.slot, res.slot);
        cleanup(&name);
    }

    #[test]
    fn get_by_sandbox_id_prefers_active_over_stale_slot() {
        // A failed boot or restart can leave a stale slot with the same
        // sandbox id at a lower index than the current run's active slot;
        // the active one must win.
        let name = unique_name("pref");
        let reg = MetricsRegistry::open_or_create(&name, 2).unwrap();

        let old = reg
            .reserve(ReserveSlot {
                sandbox_id: 9,
                name: "x",
                memory_limit_bytes: 1,
            })
            .unwrap();
        let old_writer = reg
            .activate_writer(ActivateSlot {
                slot: old.slot,
                generation: old.generation,
                run_id: 90,
                pid: alive_pid(),
                started_at: Utc::now(),
            })
            .unwrap();
        write_minimal_sample(&old_writer, 1);
        old_writer.release(ReleaseMode::Stale).unwrap();

        let new = reg
            .reserve(ReserveSlot {
                sandbox_id: 9,
                name: "x",
                memory_limit_bytes: 1,
            })
            .unwrap();
        assert!(new.slot > old.slot, "stale slot must sit at a lower index");
        let new_writer = reg
            .activate_writer(ActivateSlot {
                slot: new.slot,
                generation: new.generation,
                run_id: 91,
                pid: alive_pid(),
                started_at: Utc::now(),
            })
            .unwrap();
        write_minimal_sample(&new_writer, 2);

        let found = reg.get_by_sandbox_id(9).unwrap().unwrap();
        assert_eq!(found.state, LiveMetricState::Active);
        assert_eq!(found.run_id, 91);
        cleanup(&name);
    }

    #[test]
    fn get_by_sandbox_identity_skips_ghost_slot_with_recycled_id() {
        // Catalog row ids are recycled after removal: a deleted sandbox's
        // stale slot can share an id with a newly created sandbox. The
        // name-qualified lookup must skip the ghost.
        let name = unique_name("ghost");
        let reg = MetricsRegistry::open_or_create(&name, 2).unwrap();

        let ghost = reg
            .reserve(ReserveSlot {
                sandbox_id: 4,
                name: "old-removed",
                memory_limit_bytes: 1,
            })
            .unwrap();
        let ghost_writer = reg
            .activate_writer(ActivateSlot {
                slot: ghost.slot,
                generation: ghost.generation,
                run_id: 40,
                pid: alive_pid(),
                started_at: Utc::now(),
            })
            .unwrap();
        write_minimal_sample(&ghost_writer, 1);
        ghost_writer.release(ReleaseMode::Stale).unwrap();

        let real = reg
            .reserve(ReserveSlot {
                sandbox_id: 4,
                name: "fresh",
                memory_limit_bytes: 1,
            })
            .unwrap();
        let real_writer = reg
            .activate_writer(ActivateSlot {
                slot: real.slot,
                generation: real.generation,
                run_id: 41,
                pid: alive_pid(),
                started_at: Utc::now(),
            })
            .unwrap();
        write_minimal_sample(&real_writer, 2);
        real_writer.release(ReleaseMode::Stale).unwrap();

        let found = reg
            .get_by_sandbox_identity(4, Some("fresh"))
            .unwrap()
            .unwrap();
        assert_eq!(found.name, "fresh");
        assert_eq!(found.run_id, 41);

        // Unqualified lookup still answers (first match), and a name with no
        // slot returns none.
        assert!(reg.get_by_sandbox_id(4).unwrap().is_some());
        assert!(
            reg.get_by_sandbox_identity(4, Some("never-existed"))
                .unwrap()
                .is_none()
        );
        cleanup(&name);
    }

    #[test]
    fn live_metric_reports_slot_state() {
        let name = unique_name("state");
        let reg = MetricsRegistry::open_or_create(&name, 2).unwrap();
        let res = reg
            .reserve(ReserveSlot {
                sandbox_id: 5,
                name: "x",
                memory_limit_bytes: 1,
            })
            .unwrap();
        let writer = reg
            .activate_writer(ActivateSlot {
                slot: res.slot,
                generation: res.generation,
                run_id: 50,
                pid: alive_pid(),
                started_at: Utc::now(),
            })
            .unwrap();
        write_minimal_sample(&writer, 1);

        let live = reg.get_by_sandbox_id(5).unwrap().unwrap();
        assert_eq!(live.state, LiveMetricState::Active);

        writer.release(ReleaseMode::Stale).unwrap();
        let stale = reg.get_by_sandbox_id(5).unwrap().unwrap();
        assert_eq!(stale.state, LiveMetricState::Stale);
        assert!(reg.active_snapshot().unwrap().is_empty());
        cleanup(&name);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn open_file_updates_in_place_and_rejects_symlinks_and_bad_sizes() {
        let dir = tempfile::tempdir().unwrap();
        let tmp_shm = unique_name("open-file-src");
        let seed = MetricsRegistry::open_or_create(&tmp_shm, 1).unwrap();
        let res = seed
            .reserve(ReserveSlot {
                sandbox_id: 7,
                name: "priv",
                memory_limit_bytes: 2048,
            })
            .unwrap();
        let bytes =
            std::fs::read(std::path::Path::new("/dev/shm").join(tmp_shm.trim_start_matches('/')))
                .unwrap();
        drop(seed);
        cleanup(&tmp_shm);

        let file_path = dir.path().join("priv");
        std::fs::write(&file_path, &bytes).unwrap();

        let reg = MetricsRegistry::open_file(&file_path).unwrap();
        let writer = reg
            .activate_writer(ActivateSlot {
                slot: res.slot,
                generation: res.generation,
                run_id: 77,
                pid: alive_pid(),
                started_at: Utc::now(),
            })
            .unwrap();
        write_minimal_sample(&writer, 4096);
        drop(writer);
        drop(reg);

        let snapshot = MetricsRegistry::read_file_snapshot(&File::open(&file_path).unwrap())
            .unwrap()
            .identified_snapshot(false);
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].metric.run_id, 77);
        assert_eq!(snapshot[0].metric.memory_bytes, 4096);

        let link_path = dir.path().join("priv-link");
        std::os::unix::fs::symlink(&file_path, &link_path).unwrap();
        assert!(MetricsRegistry::open_file(&link_path).is_err());

        let short_path = dir.path().join("short");
        std::fs::write(&short_path, b"too short").unwrap();
        assert!(MetricsRegistry::open_file(&short_path).is_err());
    }
}
