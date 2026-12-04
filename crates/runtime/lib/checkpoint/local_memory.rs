//! Direct local RAM generations. The source's live mappings are never replaced.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
#[cfg(feature = "runner")]
use std::time::Instant;

#[cfg(feature = "runner")]
use std::{
    fs::OpenOptions,
    io::{Seek, SeekFrom, Write},
};

#[cfg(feature = "runner")]
use msb_krun::{GuestMemoryRange, MemoryCaptureSink};
use serde::{Deserialize, Serialize};

use super::memory_cache::open_pinned;
use super::{CachedMemoryRegion, MemoryCache};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Complete local memory geometry; this is not a portable memory manifest.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalMemory {
    /// Immutable backend-owned file, independent of the source sandbox directory.
    pub path: PathBuf,
    /// Accounting lease for anonymous Linux backing; bytes arrive through an owned descriptor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memfd_lease: Option<PathBuf>,
    /// Host-owned supervised RAM grant. This carries identity, never a global lease pathname.
    /// Only the private scoped branch protocol may introduce it; direct encodings omit it.
    #[cfg(target_os = "linux")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supervised_reservation: Option<super::MemoryReservationIdentity>,
    /// Native mapping geometry in guest-physical order.
    pub regions: Vec<CachedMemoryRegion>,
    /// Retained memory generation used only for incremental capture continuity.
    pub generation: u64,
    /// Memory topology to which the generation belongs.
    pub topology: u64,
}

/// Pending local handoff ownership. The original backend lock remains held even when a
/// Linux RAM-side reservation is available, so either storage strategy has the same lifetime.
pub struct LocalMemoryReservation {
    _backend: File,
    #[cfg(target_os = "linux")]
    _ram: Option<File>,
    // Fields drop in declaration order: eviction must run after reservation ownership ends.
    _reclaim: ReclaimLocalMemory,
}

/// Independent ownership of local RAM and, when applicable, its cross-process accounting lease.
#[derive(Debug)]
pub struct LocalMemoryPin {
    pub(crate) memory: LocalMemory,
    pub(crate) _file: File,
    _lease: Option<File>,
    // Never explicitly unlock `_file`: the VMM may own a duplicate of that open description.
    // Closing this handle first leaves those duplicates pinned while reclamation rechecks them.
    _reclaim: ReclaimLocalMemory,
}

/// Best-effort named-backing cleanup after the preceding ownership fields have closed.
#[derive(Debug)]
struct ReclaimLocalMemory {
    path: Option<PathBuf>,
}

#[cfg(feature = "runner")]
pub(super) struct LocalMemoryCapture {
    staging: tempfile::TempDir,
    file: File,
    path: PathBuf,
    regions: Vec<CachedMemoryRegion>,
    length: u64,
    incremental: bool,
    page_size: u64,
    capacity: Option<u64>,
    baseline: Option<(u64, u64)>,
    pub(super) reflink: bool,
    pub(super) baseline_bytes: u64,
    pub(super) prepare_us: u128,
    pub(super) ram_backed: bool,
    #[cfg(target_os = "linux")]
    ram_publication: Option<super::local_memory_budget::Reservation>,
    #[cfg(target_os = "linux")]
    supervised_reservation: Option<super::MemoryReservationIdentity>,
    // Retain the directory behind every procfs staging alias until TempDir has been dropped.
    #[cfg(target_os = "linux")]
    _scoped_output: Option<File>,
    // Scoped disk generations belong to the host operation, not a runtime cache eviction scan.
    scoped: bool,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LocalMemory {
    /// Whether the released local-restore flag must select a transferred anonymous backing.
    /// Prepared named disk handoffs use their separate private descriptor identity.
    pub fn has_descriptor_backing(&self) -> bool {
        #[cfg(target_os = "linux")]
        if self.supervised_reservation.is_some() {
            return true;
        }
        self.memfd_lease.is_some()
    }

    /// Reserve publication-to-pin ownership before asking the source to capture RAM.
    /// Stable lock inodes are never unlinked, so eviction cannot race a replacement lock.
    pub fn reserve(root: &Path, id: &str) -> io::Result<LocalMemoryReservation> {
        if id.is_empty()
            || id.len() > 128
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(io::Error::other("invalid local generation identity"));
        }
        let cache = MemoryCache::open_namespace(root.into(), "branches")?;
        let path = cache
            .root
            .join(format!("{id}-{}.handoff-lock", cache.page_size));
        let file = microsandbox_utils::process_lock::open_lock_file(&path)?;
        microsandbox_utils::process_lock::lock_exclusive(&file)?;
        Ok(LocalMemoryReservation {
            _backend: file,
            #[cfg(target_os = "linux")]
            _ram: super::local_memory_budget::handoff(root, id, cache.page_size).ok(),
            _reclaim: ReclaimLocalMemory {
                path: Some(path.with_extension("ram")),
            },
        })
    }

    /// Reclaim only after pending handoff, retained-baseline and VM pins have been released.
    pub fn evict(&self) -> io::Result<bool> {
        #[cfg(target_os = "linux")]
        if self.supervised_reservation.is_some() {
            return Ok(false);
        }
        if self.memfd_lease.is_some() {
            // Anonymous bytes are released by the kernel after the last descriptor/mapping.
            // The next allocation reclaims the tiny unlocked accounting record.
            return Ok(false);
        }
        evict_local_memory(&self.path)
    }

    /// Acquire independent backing ownership before launching or mapping a child.
    pub fn pin(&self) -> io::Result<File> {
        #[cfg(target_os = "linux")]
        if self.supervised_reservation.is_some() {
            return Err(io::Error::other(
                "supervised RAM requires its granted descriptor",
            ));
        }
        if self.memfd_lease.is_some() {
            return Err(io::Error::other(
                "anonymous branch memory requires its transferred descriptor",
            ));
        }
        let file_end = self.length()?;
        open_pinned(&self.path, file_end)?
            .ok_or_else(|| io::Error::other("local memory backing is missing"))
    }

    pub(super) fn length(&self) -> io::Result<u64> {
        let mut file_end = 0;
        let mut guest_end = 0;
        for region in &self.regions {
            if region.length == 0
                || region.file_offset != file_end
                || region.guest_address < guest_end
            {
                return Err(io::Error::other("invalid local memory geometry"));
            }
            file_end = region
                .file_offset
                .checked_add(region.length)
                .ok_or_else(|| io::Error::other("memory size overflow"))?;
            guest_end = region
                .guest_address
                .checked_add(region.length)
                .ok_or_else(|| io::Error::other("guest range overflow"))?;
        }
        if file_end == 0 {
            return Err(io::Error::other("empty local memory"));
        }
        Ok(file_end)
    }

    /// Admit either named disk backing or an explicitly transferred, sealed anonymous object.
    pub fn pin_backing(&self, transferred: Option<&File>) -> io::Result<LocalMemoryPin> {
        #[cfg(target_os = "linux")]
        if let Some(reservation) = self.supervised_reservation {
            validate_supervised_identity(reservation)?;
            if self.memfd_lease.is_some() || !self.path.as_os_str().is_empty() {
                return Err(io::Error::other("ambiguous supervised memory backing"));
            }
            let file = transferred
                .ok_or_else(|| io::Error::other("missing supervised memory descriptor"))?;
            validate_sealed_memory(file, self.length()?)?;
            // The host enrolled this exact child before exporting its inherited handle.
            // The runtime validates immutable bytes/geometry but never opens the host ledger.
            return Ok(LocalMemoryPin {
                memory: self.clone(),
                _file: file.try_clone()?,
                _lease: None,
                _reclaim: ReclaimLocalMemory { path: None },
            });
        }
        if let Some(lease) = &self.memfd_lease {
            #[cfg(target_os = "linux")]
            {
                if !self.path.as_os_str().is_empty() {
                    return Err(io::Error::other("ambiguous memory backing"));
                }
                let file = transferred
                    .ok_or_else(|| io::Error::other("missing branch memory descriptor"))?;
                let pin = super::local_memory_budget::pin(lease)?;
                let file = crate::memory_handoff::readonly(file, self.length()?)?;
                return Ok(LocalMemoryPin {
                    memory: self.clone(),
                    _file: file,
                    _lease: Some(pin),
                    _reclaim: ReclaimLocalMemory { path: None },
                });
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (lease, transferred);
                return Err(io::Error::other(
                    "anonymous branch memory is only supported on Linux",
                ));
            }
        }
        Ok(LocalMemoryPin {
            memory: self.clone(),
            _file: self.pin()?,
            _lease: None,
            _reclaim: ReclaimLocalMemory {
                path: Some(self.path.clone()),
            },
        })
    }

    /// Only the exact private prepared-memory validator constructs this no-path runtime pin.
    #[cfg(all(target_os = "linux", any(feature = "runner", test)))]
    pub(super) fn pin_prepared(&self, file: File) -> LocalMemoryPin {
        LocalMemoryPin {
            memory: self.clone(),
            _file: file,
            _lease: None,
            _reclaim: ReclaimLocalMemory { path: None },
        }
    }
}

impl LocalMemoryPin {
    /// Exact generation metadata belonging to this owned backing.
    pub fn memory(&self) -> &LocalMemory {
        &self.memory
    }
    /// Descriptor retained until the new runtime owns its independent backing and accounting pin.
    pub fn file(&self) -> &File {
        &self._file
    }

    /// Exact capture geometry includes kernel/device mappings and reserved hotplug ranges,
    /// not just the user-facing guest RAM size. The retained immutable file is authoritative.
    #[cfg(feature = "runner")]
    pub(crate) fn capacity(&self) -> io::Result<u64> {
        let length = self
            .memory
            .regions
            .iter()
            .try_fold(0u64, |length, region| {
                if region.length == 0 || region.file_offset != length {
                    return Err(io::Error::other("invalid retained memory geometry"));
                }
                length
                    .checked_add(region.length)
                    .ok_or_else(|| io::Error::other("retained memory size overflow"))
            })?;
        if length == 0 || self._file.metadata()?.len() != length {
            return Err(io::Error::other(
                "retained memory size differs from geometry",
            ));
        }
        Ok(length)
    }
}

#[cfg(feature = "runner")]
impl LocalMemoryCapture {
    #[cfg(test)]
    pub(super) fn new(
        root: &Path,
        id: &str,
        baseline: Option<&LocalMemoryPin>,
    ) -> io::Result<Self> {
        Self::prepare(
            root,
            id,
            baseline,
            baseline.map(LocalMemoryPin::capacity).transpose()?,
        )
    }

    /// Prepare immutable baseline bytes while the source can still run. The caller must
    /// revalidate the baseline token after quiescing before using this sink for a delta.
    /// Unknown capture geometry retains ordinary disk backing; it must never be guessed from
    /// guest-visible RAM sizing to admit a bounded anonymous allocation.
    pub(super) fn prepare(
        root: &Path,
        id: &str,
        baseline: Option<&LocalMemoryPin>,
        capacity: Option<u64>,
    ) -> io::Result<Self> {
        Self::prepare_with_copy(root, id, baseline, capacity, &mut copy_local_baseline)
    }

    /// Only a descriptor-aware caller can select anonymous backing. An old request remains
    /// disk-backed; no serialized pathname can silently stand in for descriptor ownership.
    #[cfg(target_os = "linux")]
    pub(super) fn prepare_with_backing(
        root: &Path,
        id: &str,
        baseline: Option<&LocalMemoryPin>,
        capacity: Option<u64>,
        backing: Option<&File>,
    ) -> io::Result<Self> {
        Self::prepare_memfd_with_copy(
            root,
            id,
            baseline,
            capacity,
            backing,
            &mut microsandbox_utils::copy::sparse_copy_file_without_sync,
        )
    }

    /// Capture into the source-local directory admitted for this exact host operation.
    /// No global memory cache, accounting lease or sibling directory is opened here.
    #[cfg(target_os = "linux")]
    pub(super) fn prepare_scoped(
        output: &File,
        id: &str,
        baseline: Option<&LocalMemoryPin>,
        backing: Option<&File>,
        reservation: Option<super::MemoryReservationIdentity>,
    ) -> io::Result<Self> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;

        let started = Instant::now();
        let directory = output.metadata()?;
        if !directory.is_dir()
            || directory.uid() != unsafe { libc::geteuid() }
            || directory.mode() & 0o022 != 0
            || id.is_empty()
            || id.len() > 128
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            return Err(io::Error::other("invalid scoped memory output capability"));
        }
        // This alias resolves a retained directory capability in the runtime's private procfs;
        // it is not a host-supplied pathname or an ambient source of filesystem authority.
        let output_handle = output.try_clone()?;
        let output = PathBuf::from(format!("/proc/self/fd/{}", output_handle.as_raw_fd()));
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if page <= 0 {
            return Err(io::Error::last_os_error());
        }
        let capacity = baseline.map(LocalMemoryPin::capacity).transpose()?;
        let (backing, reservation) = match (backing, reservation) {
            (None, None) => {
                let mut capture = Self::prepare_disk_in(
                    &output,
                    page as u64,
                    id,
                    baseline,
                    capacity,
                    true,
                    &mut copy_local_baseline,
                )?;
                capture._scoped_output = Some(output_handle);
                return Ok(capture);
            }
            (Some(backing), Some(reservation)) => (backing, reservation),
            _ => return Err(io::Error::other("incomplete supervised memory grant")),
        };
        validate_supervised_identity(reservation)?;
        let capacity = capacity.ok_or_else(|| {
            io::Error::other("supervised RAM grant requires exact retained geometry")
        })?;
        crate::memory_handoff::validate_bounded(backing, capacity)?;
        if backing.metadata()?.blocks() != 0 {
            return Err(io::Error::other("supervised RAM grant is not fresh"));
        }
        let baseline = baseline.expect("capacity came from retained baseline");
        copy_bounded_baseline(baseline.file(), backing, capacity)?;
        Ok(Self {
            staging: private_capture_staging(&output)?,
            file: backing.try_clone()?,
            path: PathBuf::new(),
            regions: baseline.memory.regions.clone(),
            length: capacity,
            incremental: true,
            page_size: page as u64,
            capacity: Some(capacity),
            baseline: Some((baseline.memory.generation, baseline.memory.topology)),
            reflink: false,
            baseline_bytes: baseline.file().metadata()?.blocks().saturating_mul(512),
            prepare_us: started.elapsed().as_micros(),
            ram_backed: true,
            ram_publication: None,
            supervised_reservation: Some(reservation),
            _scoped_output: Some(output_handle),
            scoped: true,
        })
    }

    #[cfg(target_os = "linux")]
    fn prepare_memfd_with_copy(
        root: &Path,
        id: &str,
        baseline: Option<&LocalMemoryPin>,
        capacity: Option<u64>,
        backing: Option<&File>,
        copy: &mut impl FnMut(&File, &File) -> io::Result<u64>,
    ) -> io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let started = Instant::now();
        let (Some(backing), Some(capacity)) = (backing, capacity) else {
            return Self::prepare(root, id, baseline, capacity);
        };
        crate::memory_handoff::validate_empty(backing)?;
        let cache = MemoryCache::open_namespace(root.into(), "branches")?;
        let reservation = match super::local_memory_budget::reserve(
            root,
            &cache.root,
            id,
            cache.page_size,
            capacity,
        ) {
            Ok(reservation) => reservation,
            Err(error) => {
                tracing::debug!(%error, "anonymous memory accounting unavailable; retain disk backing");
                None
            }
        };
        let Some(reservation) = reservation else {
            return Self::prepare(root, id, baseline, Some(capacity));
        };
        let baseline_bytes = baseline
            .map(|b| b._file.metadata().map(|m| m.blocks().saturating_mul(512)))
            .transpose()?
            .unwrap_or(0);
        if let Some(base) = baseline {
            if base._file.metadata()?.len() > capacity {
                return Err(io::Error::other("local baseline exceeds memory capacity"));
            }
            if let Err(error) = copy(&base._file, backing) {
                // A capacity check is advisory: host pressure can change during allocation.
                // Release partially populated RAM before one disk attempt, still before freeze.
                if !matches!(
                    error.raw_os_error(),
                    Some(libc::ENOSPC | libc::EDQUOT | libc::ENOMEM)
                ) {
                    return Err(error);
                }
                tracing::warn!(target: "microsandbox_checkpoint_timing", operation = "local_memory_ram_fallback", %error, "anonymous backing allocation failed; prepare on disk");
                backing.set_len(0)?;
                drop(reservation);
                let mut disk = Self::prepare(root, id, baseline, Some(capacity))?;
                disk.prepare_us = started.elapsed().as_micros();
                return Ok(disk);
            }
        }
        let staging = private_capture_staging(&cache.root)?;

        Ok(Self {
            staging,
            file: backing.try_clone()?,
            path: PathBuf::new(),
            regions: baseline
                .map(|b| b.memory.regions.clone())
                .unwrap_or_default(),
            length: backing.metadata()?.len(),
            incremental: baseline.is_some(),
            page_size: cache.page_size,
            capacity: Some(capacity),
            baseline: baseline.map(|b| (b.memory.generation, b.memory.topology)),
            reflink: false,
            baseline_bytes,
            prepare_us: started.elapsed().as_micros(),
            ram_backed: true,
            ram_publication: Some(reservation),
            supervised_reservation: None,
            _scoped_output: None,
            scoped: false,
        })
    }

    fn prepare_with_copy(
        root: &Path,
        id: &str,
        baseline: Option<&LocalMemoryPin>,
        capacity: Option<u64>,
        copy: &mut impl FnMut(
            &LocalMemoryPin,
            &Path,
        ) -> io::Result<(u64, microsandbox_utils::copy::FastCopyStrategy)>,
    ) -> io::Result<Self> {
        let cache = MemoryCache::open_namespace(root.into(), "branches")?;
        Self::prepare_disk_in(
            &cache.root,
            cache.page_size,
            id,
            baseline,
            capacity,
            false,
            copy,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_disk_in(
        directory: &Path,
        page_size: u64,
        id: &str,
        baseline: Option<&LocalMemoryPin>,
        capacity: Option<u64>,
        scoped: bool,
        copy: &mut impl FnMut(
            &LocalMemoryPin,
            &Path,
        ) -> io::Result<(u64, microsandbox_utils::copy::FastCopyStrategy)>,
    ) -> io::Result<Self> {
        let started = Instant::now();
        if capacity == Some(0) {
            return Err(io::Error::other("local memory capacity is empty"));
        }
        if let (Some(base), Some(capacity)) = (baseline, capacity)
            && base._file.metadata()?.len() > capacity
        {
            return Err(io::Error::other("local baseline exceeds memory capacity"));
        }
        let staging = private_capture_staging(directory)?;
        let path = directory.join(format!("{id}-{page_size}.ram"));
        let temporary = staging.path().join("memory");
        let mut reflink = false;
        let mut baseline_bytes = 0;
        if let Some(base) = baseline {
            let metadata = base._file.metadata()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                baseline_bytes = metadata.blocks().saturating_mul(512);
            }
            #[cfg(not(unix))]
            {
                baseline_bytes = metadata.len();
            }
            // This is a process-local handoff, not durable snapshot publication. On
            // non-reflink filesystems the ordinary copy helper flushes the entire RAM
            // backing, unnecessarily extending the source pause by seconds.
            // Linux consumes the retained inode, including memfd generations, without procfs.
            // Reopening the diagnostic pathname could select a replacement after admission.
            let copied = copy(base, &temporary);
            let (_, strategy) = copied?;
            reflink = strategy == microsandbox_utils::copy::FastCopyStrategy::Reflink;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600))?;
                microsandbox_utils::private_file::harden_existing_file(&temporary)?;
            }
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&temporary)?;
        #[cfg(unix)]
        microsandbox_utils::private_file::harden(&file, false)?;
        let length = file.metadata()?.len();
        // A cancelled initiating SDK can release its handoff guard while capture is still
        // running. The source keeps the staging inode pinned until a readonly successor owns
        // it, so cooperative RAM reclamation cannot race an in-progress write/publication.
        #[cfg(target_os = "linux")]
        microsandbox_utils::process_lock::lock_shared(&file)?;
        Ok(Self {
            staging,
            file,
            length,
            reflink,
            path,
            regions: baseline
                .map(|base| base.memory.regions.clone())
                .unwrap_or_default(),
            incremental: baseline.is_some(),
            page_size,
            capacity,
            baseline: baseline.map(|base| (base.memory.generation, base.memory.topology)),
            baseline_bytes,
            prepare_us: started.elapsed().as_micros(),
            ram_backed: false,
            #[cfg(target_os = "linux")]
            ram_publication: None,
            #[cfg(target_os = "linux")]
            supervised_reservation: None,
            #[cfg(target_os = "linux")]
            _scoped_output: None,
            scoped,
        })
    }

    pub(super) fn baseline(&self) -> Option<(u64, u64)> {
        self.baseline
    }

    #[cfg(target_os = "linux")]
    pub(super) fn is_scoped(&self) -> bool {
        self.scoped
    }

    /// Changed geometry may restart a scoped disk sink inside the same admitted directory.
    /// A RAM aperture is immutable and charged for its original geometry; changing it needs
    /// a new host admission rather than a silent global-cache or unaccounted-RAM fallback.
    #[cfg(target_os = "linux")]
    pub(super) fn reprepare_scoped_full(&self, id: &str) -> io::Result<Self> {
        if self.supervised_reservation.is_some() {
            return Err(io::Error::other(
                "memory topology changed after supervised RAM admission",
            ));
        }
        let output = self
            ._scoped_output
            .as_ref()
            .ok_or_else(|| io::Error::other("capture has no scoped output capability"))?;
        Self::prepare_scoped(output, id, None, None, None)
    }

    /// A same-topology non-beneficial delta requires a complete image. Discard prepared bytes
    /// without touching the old generation or resuming a paused user VM. For changed/unknown
    /// topology, the caller must replace this sink with unknown-capacity disk preparation.
    pub(super) fn reset_to_full(&mut self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if self.supervised_reservation.is_some() {
            use std::os::fd::AsRawFd;
            // A bounded grant cannot truncate; clear all previous extents without changing
            // its kernel-enforced aperture. Host accounting remains charged at full capacity.
            if unsafe {
                libc::fallocate(
                    self.file.as_raw_fd(),
                    libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                    0,
                    self.capacity.expect("bounded grant capacity") as i64,
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }
        } else {
            self.file.set_len(0)?;
        }
        #[cfg(not(target_os = "linux"))]
        self.file.set_len(0)?;
        self.regions.clear();
        self.length = 0;
        self.incremental = false;
        self.reflink = false;
        self.baseline = None;
        Ok(())
    }

    fn offset(&mut self, range: GuestMemoryRange) -> io::Result<u64> {
        let end = range
            .start()
            .checked_add(range.length())
            .ok_or_else(|| io::Error::other("range overflow"))?;
        if self.incremental {
            let region = self
                .regions
                .iter()
                .find(|region| {
                    range.start() >= region.guest_address
                        && end <= region.guest_address + region.length
                })
                .ok_or_else(|| io::Error::other("delta falls outside retained memory topology"))?;
            return Ok(region.file_offset + range.start() - region.guest_address);
        }
        let offset = self.length;
        let length = self
            .length
            .checked_add(range.length())
            .filter(|length| self.capacity.is_none_or(|capacity| *length <= capacity))
            .ok_or_else(|| io::Error::other("capture exceeds reserved memory capacity"))?;
        if let Some(last) = self.regions.last_mut() {
            let previous_end = last.guest_address + last.length;
            if range.start() < previous_end {
                return Err(io::Error::other("unordered full memory capture"));
            }
            if range.start() == previous_end {
                last.length += range.length();
            } else {
                self.regions.push(CachedMemoryRegion {
                    guest_address: range.start(),
                    length: range.length(),
                    file_offset: offset,
                });
            }
        } else {
            self.regions.push(CachedMemoryRegion {
                guest_address: range.start(),
                length: range.length(),
                file_offset: offset,
            });
        }
        self.length = length;
        Ok(offset)
    }

    pub(super) fn finish(self, generation: u64, topology: u64) -> io::Result<LocalMemoryPin> {
        for region in &self.regions {
            if !region.guest_address.is_multiple_of(self.page_size)
                || !region.length.is_multiple_of(self.page_size)
                || !region.file_offset.is_multiple_of(self.page_size)
            {
                return Err(io::Error::other(
                    "local memory geometry is not native-page aligned",
                ));
            }
        }
        self.file.set_len(self.length)?;
        #[cfg(target_os = "linux")]
        if let Some(reservation) = self.supervised_reservation {
            use std::os::fd::AsRawFd;
            if self.capacity != Some(self.length) {
                return Err(io::Error::other(
                    "captured geometry differs from supervised RAM grant",
                ));
            }
            if unsafe {
                libc::fcntl(
                    self.file.as_raw_fd(),
                    libc::F_ADD_SEALS,
                    crate::memory_handoff::MEMORY_SEALS,
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }
            validate_sealed_memory(&self.file, self.length)?;
            // F_SEAL_WRITE revokes mutation even through this original O_RDWR description.
            // Keeping it avoids reopening procfs just to acquire a read-only alias in a jail.
            return Ok(LocalMemoryPin {
                memory: LocalMemory {
                    path: PathBuf::new(),
                    memfd_lease: None,
                    supervised_reservation: Some(reservation),
                    regions: self.regions,
                    generation,
                    topology,
                },
                _file: self.file,
                _lease: None,
                _reclaim: ReclaimLocalMemory { path: None },
            });
        }
        #[cfg(target_os = "linux")]
        if let Some(publication) = self.ram_publication {
            use std::os::unix::fs::MetadataExt;
            let file = crate::memory_handoff::seal(&self.file)?;
            let (lease, pin) =
                publication.publish(file.metadata()?.blocks().saturating_mul(512))?;
            return Ok(LocalMemoryPin {
                memory: LocalMemory {
                    path: PathBuf::new(),
                    memfd_lease: Some(lease),
                    supervised_reservation: None,
                    regions: self.regions,
                    generation,
                    topology,
                },
                _file: file,
                _lease: Some(pin),
                _reclaim: ReclaimLocalMemory { path: None },
            });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            self.file
                .set_permissions(std::fs::Permissions::from_mode(0o400))?;
        }
        // Local branching promises process-independent ownership, not crash recovery. Closing
        // the writer and publishing the completed inode suffices; no RAM-sized fsync/hash pass.
        #[cfg(target_os = "linux")]
        let file = open_pinned(&self.staging.path().join("memory"), self.length)?
            .ok_or_else(|| io::Error::other("capture staging disappeared"))?;
        drop(self.file);
        let published_path = self.path;
        let memory = LocalMemory {
            path: if self.scoped {
                // A /proc/self/fd alias belongs to this source process only. The host resolves
                // this declared member under the admitted output directory and copies it into
                // independently owned child storage before constructing a child launch path.
                published_path
                    .file_name()
                    .ok_or_else(|| io::Error::other("scoped RAM has no member name"))?
                    .into()
            } else {
                published_path.clone()
            },
            memfd_lease: None,
            #[cfg(target_os = "linux")]
            supervised_reservation: None,
            regions: self.regions,
            generation,
            topology,
        };
        #[cfg(not(target_os = "linux"))]
        let file = open_pinned(&self.staging.path().join("memory"), self.length)?
            .ok_or_else(|| io::Error::other("capture staging disappeared"))?;
        std::fs::hard_link(self.staging.path().join("memory"), &published_path)?;
        let reclaim = ReclaimLocalMemory {
            path: (!self.scoped).then(|| memory.path.clone()),
        };
        Ok(LocalMemoryPin {
            memory,
            _file: file,
            _lease: None,
            _reclaim: reclaim,
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for ReclaimLocalMemory {
    fn drop(&mut self) {
        if let Some(path) = &self.path
            && let Err(error) = evict_local_memory(path)
        {
            // Reclamation must never turn successful capture/stop into a lifecycle failure.
            // A later bounded sweep retries leftovers, including abrupt process exits.
            tracing::debug!(%error, path = %path.display(), "deferred local memory cleanup");
        }
    }
}

#[cfg(feature = "runner")]
impl MemoryCaptureSink for LocalMemoryCapture {
    fn write_bytes(&mut self, range: GuestMemoryRange, bytes: &[u8]) -> io::Result<()> {
        if range.length() != bytes.len() as u64 {
            return Err(io::Error::other("capture length mismatch"));
        }
        let offset = self.offset(range)?;
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(bytes)
    }

    fn write_zero(&mut self, range: GuestMemoryRange) -> io::Result<()> {
        let offset = self.offset(range)?;
        if self.incremental {
            // A zero/discard delta must replace old bytes, not leave stale private content.
            self.file.seek(SeekFrom::Start(offset))?;
            let zeroes = [0u8; 65536];
            let mut remaining = range.length();
            while remaining != 0 {
                let count = remaining.min(zeroes.len() as u64) as usize;
                self.file.write_all(&zeroes[..count])?;
                remaining -= count as u64;
            }
        }
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

// Both disk and RAM captures create filesystem staging, even when the final RAM backing
// is anonymous. Apply the same private directory policy before exposing either capture.
#[cfg(feature = "runner")]
fn private_capture_staging(directory: &Path) -> io::Result<tempfile::TempDir> {
    let staging = tempfile::Builder::new()
        .prefix(".capture-")
        .tempdir_in(directory)?;
    #[cfg(unix)]
    microsandbox_utils::private_file::harden_existing_directory(staging.path())?;
    Ok(staging)
}

#[cfg(target_os = "linux")]
fn validate_supervised_identity(identity: super::MemoryReservationIdentity) -> io::Result<()> {
    if [identity.lineage, identity.boot, identity.grant].contains(&[0; 16]) {
        return Err(io::Error::other(
            "invalid supervised memory reservation identity",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_sealed_memory(file: &File, length: u64) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || length == 0
        || metadata.len() != length
        || flags < 0
        || flags & libc::O_ACCMODE == libc::O_WRONLY
        || flags & libc::O_PATH != 0
        || seals < 0
        || seals & crate::memory_handoff::MEMORY_SEALS != crate::memory_handoff::MEMORY_SEALS
    {
        return Err(io::Error::other(
            "invalid immutable supervised memory capability",
        ));
    }
    Ok(())
}

/// Copy only populated source extents into a fresh fixed-size grant. The ordinary sparse
/// copier truncates first, which is deliberately impossible after the host installs size seals.
#[cfg(all(feature = "runner", target_os = "linux"))]
fn copy_bounded_baseline(source: &File, target: &File, length: u64) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{FileExt, MetadataExt};

    let source_stat = source.metadata()?;
    let target_stat = target.metadata()?;
    if source_stat.len() != length
        || target_stat.len() != length
        || (source_stat.dev(), source_stat.ino()) == (target_stat.dev(), target_stat.ino())
    {
        return Err(io::Error::other(
            "bounded memory copy has mismatched backing",
        ));
    }
    let mut offset = 0_u64;
    let mut buffer = vec![0_u8; 256 * 1024];
    while offset < length {
        let start = unsafe { libc::lseek(source.as_raw_fd(), offset as i64, libc::SEEK_DATA) };
        if start < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENXIO) {
                break;
            }
            return Err(error);
        }
        let end = unsafe { libc::lseek(source.as_raw_fd(), start, libc::SEEK_HOLE) };
        if end < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut current = start as u64;
        let end = (end as u64).min(length);
        if current < offset || current >= end {
            return Err(io::Error::other("invalid bounded memory source extents"));
        }
        while current < end {
            let count = (end - current).min(buffer.len() as u64) as usize;
            source.read_exact_at(&mut buffer[..count], current)?;
            target.write_all_at(&buffer[..count], current)?;
            current += count as u64;
        }
        offset = end;
    }
    Ok(())
}

#[cfg(feature = "runner")]
fn copy_local_baseline(
    baseline: &LocalMemoryPin,
    destination: &Path,
) -> io::Result<(u64, microsandbox_utils::copy::FastCopyStrategy)> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // The destination is new staging owned by this capture. Never truncate a pre-existing
        // entry or resolve a source path after its inode has already been pinned.
        let destination = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(destination)?;
        microsandbox_utils::copy::copy_file_handles_without_sync(&baseline._file, &destination)
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Preserve the released platform clone strategy (notably APFS clonefile) outside Linux.
        microsandbox_utils::copy::fast_copy_without_sync(&baseline.memory.path, destination)
    }
}

/// Recheck pending handoff ownership before the shared backing-file eviction checks.
pub(super) fn evict_local_memory(path: &Path) -> io::Result<bool> {
    // Direct captures can have ownership handles without an SDK handoff reservation.
    // Read-only scans never create missing lock files; this explicit owner may do so.
    drop(microsandbox_utils::process_lock::open_lock_file(
        &path.with_extension("handoff-lock"),
    )?);
    super::cache_storage::reclaim_branch_file(
        path,
        true,
        std::time::Duration::ZERO,
        std::time::SystemTime::now(),
    )
    .map(|entry| entry.state == super::MemoryCacheState::Removed)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, feature = "runner"))]
mod tests {
    use std::io::Read;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn range(start: u64, length: u64) -> GuestMemoryRange {
        GuestMemoryRange::new(start, length).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn capture_staging_is_private_and_removed_on_drop() {
        let parent = tempfile::tempdir().unwrap();
        let staging = private_capture_staging(parent.path()).unwrap();
        let path = staging.path().to_owned();
        assert_eq!(path.parent(), Some(parent.path()));
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o700);
        drop(staging);
        assert!(!path.exists());
    }

    #[cfg(target_os = "linux")]
    fn scoped_identity() -> super::super::MemoryReservationIdentity {
        super::super::MemoryReservationIdentity {
            lineage: [1; 16],
            boot: [2; 16],
            grant: [3; 16],
        }
    }

    #[cfg(target_os = "linux")]
    fn scoped_output() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        // The production host explicitly creates private grant directories. tempfile's
        // default permissions depend on the launching shell and are not that admission.
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        directory
    }

    #[cfg(target_os = "linux")]
    fn scoped_baseline(directory: &File, page: u64) -> LocalMemoryPin {
        let mut capture =
            LocalMemoryCapture::prepare_scoped(directory, "base", None, None, None).unwrap();
        capture
            .write_bytes(range(0, page), &vec![7; page as usize])
            .unwrap();
        capture.write_zero(range(page, page)).unwrap();
        capture
            .write_bytes(range(2 * page, page), &vec![9; page as usize])
            .unwrap();
        capture.finish(1, 1).unwrap()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn scoped_disk_capture_retains_directory_and_publishes_only_relative_member() {
        let dir = scoped_output();
        let output = File::open(dir.path()).unwrap();
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
        let mut capture =
            LocalMemoryCapture::prepare_scoped(&output, "source-local", None, None, None).unwrap();
        drop(output);
        capture
            .write_bytes(range(0, page), &vec![7; page as usize])
            .unwrap();
        let captured = capture.finish(1, 1).unwrap();
        assert_eq!(
            captured.memory.path,
            PathBuf::from(format!("source-local-{page}.ram"))
        );
        assert_eq!(
            std::fs::read(dir.path().join(&captured.memory.path)).unwrap(),
            vec![7; page as usize]
        );
        let encoded = serde_json::to_value(&captured.memory).unwrap();
        assert!(encoded.get("supervised_reservation").is_none());
        let member = dir.path().join(&captured.memory.path);
        drop(captured);
        assert!(member.exists(), "host operation owns scoped output cleanup");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn scoped_ram_capture_never_opens_global_lease_and_preserves_baseline() {
        use std::os::unix::fs::FileExt;

        let dir = scoped_output();
        let output = File::open(dir.path()).unwrap();
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
        let baseline = scoped_baseline(&output, page);
        let backing = crate::memory_handoff::create_bounded(3 * page).unwrap();
        let identity = scoped_identity();
        let mut capture = LocalMemoryCapture::prepare_scoped(
            &output,
            "delta",
            Some(&baseline),
            Some(&backing),
            Some(identity),
        )
        .unwrap();
        capture.write_zero(range(0, page)).unwrap();
        capture
            .write_bytes(range(2 * page, page), &vec![5; page as usize])
            .unwrap();
        let captured = capture.finish(2, 1).unwrap();
        assert!(captured.memory.path.as_os_str().is_empty());
        assert!(captured.memory.memfd_lease.is_none());
        assert_eq!(captured.memory.supervised_reservation, Some(identity));
        assert!(captured.memory.pin().is_err());
        assert!(!captured.memory.evict().unwrap());
        assert!(
            backing.write_all_at(&[1], 0).is_err(),
            "write seal revokes retained writable aliases"
        );
        let child = captured.memory.pin_backing(Some(&backing)).unwrap();
        let mut bytes = vec![0; (3 * page) as usize];
        child.file().read_exact_at(&mut bytes, 0).unwrap();
        assert!(bytes[..(2 * page) as usize].iter().all(|byte| *byte == 0));
        assert!(bytes[(2 * page) as usize..].iter().all(|byte| *byte == 5));
        baseline.file().read_exact_at(&mut bytes, 0).unwrap();
        assert!(bytes[..page as usize].iter().all(|byte| *byte == 7));
        assert!(bytes[(2 * page) as usize..].iter().all(|byte| *byte == 9));
        let mut ambiguous = captured.memory.clone();
        ambiguous.memfd_lease = Some(dir.path().join("must-not-open.lease"));
        assert!(ambiguous.pin_backing(Some(&backing)).is_err());
        assert!(!dir.path().join("must-not-open.lease").exists());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn scoped_full_reset_keeps_size_bound_and_erases_inherited_data() {
        use std::os::unix::fs::FileExt;

        let dir = scoped_output();
        let output = File::open(dir.path()).unwrap();
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
        let baseline = scoped_baseline(&output, page);
        let backing = crate::memory_handoff::create_bounded(3 * page).unwrap();
        let mut capture = LocalMemoryCapture::prepare_scoped(
            &output,
            "full",
            Some(&baseline),
            Some(&backing),
            Some(scoped_identity()),
        )
        .unwrap();
        capture.reset_to_full().unwrap();
        assert_eq!(backing.metadata().unwrap().len(), 3 * page);
        assert!(backing.set_len(0).is_err());
        assert!(backing.set_len(4 * page).is_err());
        assert!(capture.write_zero(range(0, 4 * page)).is_err());
        capture.write_zero(range(0, 3 * page)).unwrap();
        let captured = capture.finish(2, 1).unwrap();
        let mut bytes = vec![1; (3 * page) as usize];
        captured.file().read_exact_at(&mut bytes, 0).unwrap();
        assert!(bytes.iter().all(|byte| *byte == 0));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn scoped_ram_rejects_unknown_geometry_incomplete_grants_and_unsealed_adoption() {
        let dir = scoped_output();
        let output = File::open(dir.path()).unwrap();
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
        let backing = crate::memory_handoff::create_bounded(3 * page).unwrap();
        let identity = scoped_identity();
        assert!(
            LocalMemoryCapture::prepare_scoped(
                &output,
                "unknown",
                None,
                Some(&backing),
                Some(identity)
            )
            .is_err()
        );
        let baseline = scoped_baseline(&output, page);
        assert!(
            LocalMemoryCapture::prepare_scoped(
                &output,
                "missing",
                Some(&baseline),
                Some(&backing),
                None
            )
            .is_err()
        );
        assert!(
            LocalMemoryCapture::prepare_scoped(
                &output,
                "missing",
                Some(&baseline),
                None,
                Some(identity)
            )
            .is_err()
        );
        let mut metadata = baseline.memory.clone();
        metadata.path = PathBuf::new();
        metadata.supervised_reservation = Some(identity);
        assert!(metadata.pin_backing(Some(&backing)).is_err());
        assert!(metadata.pin_backing(None).is_err());
        let wrong = crate::memory_handoff::create_bounded(page).unwrap();
        assert!(
            LocalMemoryCapture::prepare_scoped(
                &output,
                "wrong",
                Some(&baseline),
                Some(&wrong),
                Some(identity)
            )
            .is_err()
        );
        let regular = File::create(dir.path().join("regular")).unwrap();
        assert!(LocalMemoryCapture::prepare_scoped(&regular, "regular", None, None, None).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn baseline_copy_uses_the_pinned_inode_after_path_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let page = MemoryCache::open(dir.path()).unwrap().page_size;
        let mut capture = LocalMemoryCapture::new(dir.path(), "pinned-base", None).unwrap();
        capture
            .write_bytes(range(0, page), &vec![7; page as usize])
            .unwrap();
        let baseline = capture.finish(1, 1).unwrap();
        std::fs::remove_file(&baseline.memory.path).unwrap();
        std::fs::write(&baseline.memory.path, vec![9; page as usize]).unwrap();

        let child = LocalMemoryCapture::new(dir.path(), "pinned-child", Some(&baseline))
            .unwrap()
            .finish(2, 1)
            .unwrap();
        assert_eq!(
            std::fs::read(&child.memory.path).unwrap(),
            vec![7; page as usize]
        );
        assert_eq!(
            std::fs::read(&baseline.memory.path).unwrap(),
            vec![9; page as usize]
        );
    }

    #[test]
    fn direct_generation_is_sparse_complete_and_independently_pinned() {
        let dir = tempfile::tempdir().unwrap();
        let page = MemoryCache::open(dir.path()).unwrap().page_size;
        let mut sink = LocalMemoryCapture::new(dir.path(), "first", None).unwrap();
        sink.write_bytes(range(0, page), &vec![7; page as usize])
            .unwrap();
        sink.write_zero(range(page, page)).unwrap();
        sink.write_bytes(range(4 * page, page), &vec![9; page as usize])
            .unwrap();
        let captured = sink.finish(1, 1).unwrap();
        assert_eq!(captured.memory.regions.len(), 2);
        assert_eq!(captured.memory.regions[1].file_offset, 2 * page);
        #[cfg(unix)]
        assert_eq!(
            captured._file.metadata().unwrap().permissions().mode() & 0o777,
            0o400
        );
        let mut child = captured.memory.pin().unwrap();
        std::fs::remove_file(&captured.memory.path).unwrap();
        drop(captured);
        let mut bytes = Vec::new();
        child.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes.len(), (3 * page) as usize);
        assert!(
            bytes[page as usize..(2 * page) as usize]
                .iter()
                .all(|byte| *byte == 0)
        );
    }

    #[test]
    fn incremental_zero_and_write_do_not_mutate_the_baseline() {
        let dir = tempfile::tempdir().unwrap();
        let page = MemoryCache::open(dir.path()).unwrap().page_size;
        let mut full = LocalMemoryCapture::new(dir.path(), "base", None).unwrap();
        full.write_bytes(range(0, 2 * page), &vec![7; (2 * page) as usize])
            .unwrap();
        let base = full.finish(1, 1).unwrap();
        let mut delta = LocalMemoryCapture::new(dir.path(), "delta", Some(&base)).unwrap();
        delta.write_zero(range(0, page)).unwrap();
        delta
            .write_bytes(range(page, page), &vec![9; page as usize])
            .unwrap();
        let child = delta.finish(2, 1).unwrap();
        assert!(
            std::fs::read(&base.memory.path)
                .unwrap()
                .iter()
                .all(|b| *b == 7)
        );
        let bytes = std::fs::read(&child.memory.path).unwrap();
        assert!(bytes[..page as usize].iter().all(|b| *b == 0));
        assert!(bytes[page as usize..].iter().all(|b| *b == 9));
    }

    #[test]
    fn capture_rejects_overlap_unaligned_geometry_and_identity_collision() {
        let dir = tempfile::tempdir().unwrap();
        let page = MemoryCache::open(dir.path()).unwrap().page_size;
        let mut sink = LocalMemoryCapture::new(dir.path(), "same", None).unwrap();
        sink.write_zero(range(0, page)).unwrap();
        assert!(sink.write_zero(range(0, page)).is_err());
        let _pin = sink.finish(1, 1).unwrap();
        let mut collision = LocalMemoryCapture::new(dir.path(), "same", None).unwrap();
        collision.write_zero(range(0, page)).unwrap();
        assert!(collision.finish(2, 1).is_err());
        let mut unaligned = LocalMemoryCapture::new(dir.path(), "unaligned", None).unwrap();
        unaligned.write_zero(range(0, 4096)).unwrap();
        if page > 4096 {
            assert!(unaligned.finish(3, 1).is_err());
        }
    }

    #[test]
    fn pending_handoff_survives_source_pin_loss_and_eviction() {
        let dir = tempfile::tempdir().unwrap();
        let page = MemoryCache::open(dir.path()).unwrap().page_size;
        let reservation = LocalMemory::reserve(dir.path(), "handoff").unwrap();
        let mut sink = LocalMemoryCapture::new(dir.path(), "handoff", None).unwrap();
        sink.write_zero(range(0, page)).unwrap();
        let source = sink.finish(1, 1).unwrap();
        let memory = source.memory.clone();
        drop(source); // source exits before the SDK receives the response
        assert!(!memory.evict().unwrap());
        let child = memory.pin().unwrap();
        drop(reservation);
        assert!(!memory.evict().unwrap());
        drop(child);
        assert!(memory.evict().unwrap());
        assert!(memory.pin().is_err());
    }

    #[test]
    fn last_independent_owner_reclaims_backing_but_keeps_the_stable_lock() {
        let dir = tempfile::tempdir().unwrap();
        let page = MemoryCache::open(dir.path()).unwrap().page_size;
        let mut capture = LocalMemoryCapture::new(dir.path(), "owners", None).unwrap();
        capture.write_zero(range(0, page)).unwrap();
        let source = capture.finish(1, 1).unwrap();
        let memory = source.memory().clone();
        let child = memory.pin_backing(None).unwrap();

        drop(source);
        assert!(memory.path.exists(), "the child still owns this generation");
        drop(child);
        assert!(!memory.path.exists());
        assert!(memory.path.with_extension("handoff-lock").exists());
    }

    #[test]
    fn pin_release_does_not_unlock_a_descriptor_retained_by_the_vm() {
        let dir = tempfile::tempdir().unwrap();
        let page = MemoryCache::open(dir.path()).unwrap().page_size;
        let mut capture = LocalMemoryCapture::new(dir.path(), "mapped", None).unwrap();
        capture.write_zero(range(0, page)).unwrap();
        let source = capture.finish(1, 1).unwrap();
        let memory = source.memory().clone();
        let mapping_owner = source.file().try_clone().unwrap();

        drop(source);
        assert!(memory.path.exists());
        assert!(!memory.evict().unwrap());
        drop(mapping_owner);
        // Raw File owners retain the established public contract; the next sweep handles exit.
        assert!(memory.evict().unwrap());
    }

    #[test]
    fn cancelled_handoff_reclaims_after_both_source_and_reservation_release() {
        let dir = tempfile::tempdir().unwrap();
        let page = MemoryCache::open(dir.path()).unwrap().page_size;
        let reservation = LocalMemory::reserve(dir.path(), "cancelled").unwrap();
        let mut capture = LocalMemoryCapture::new(dir.path(), "cancelled", None).unwrap();
        capture.write_zero(range(0, page)).unwrap();
        let source = capture.finish(1, 1).unwrap();
        let memory = source.memory().clone();

        drop(source);
        assert!(
            memory.path.exists(),
            "the unreceived handoff remains reserved"
        );
        drop(reservation);
        assert!(!memory.path.exists());
        assert!(memory.path.with_extension("handoff-lock").exists());
    }

    #[test]
    fn cancelled_disk_capture_keeps_its_published_pin() {
        let dir = tempfile::tempdir().unwrap();
        let page = MemoryCache::open(dir.path()).unwrap().page_size;
        let reservation = LocalMemory::reserve(dir.path(), "still-capturing").unwrap();
        let mut capture = LocalMemoryCapture::new(dir.path(), "still-capturing", None).unwrap();
        drop(reservation);
        capture
            .write_bytes(range(0, page), &vec![9; page as usize])
            .unwrap();
        let source = capture.finish(1, 1).unwrap();
        let memory = source.memory().clone();
        assert!(!memory.evict().unwrap());
        assert_eq!(std::fs::read(&memory.path).unwrap(), vec![9; page as usize]);
        drop(source);
        assert!(!memory.path.exists());
    }

    #[test]
    fn releasing_replaced_baseline_preserves_the_next_generation() {
        let dir = tempfile::tempdir().unwrap();
        let page = MemoryCache::open(dir.path()).unwrap().page_size;
        let mut full = LocalMemoryCapture::new(dir.path(), "old-baseline", None).unwrap();
        full.write_bytes(range(0, page), &vec![7; page as usize])
            .unwrap();
        let baseline = full.finish(1, 1).unwrap();
        let old = baseline.memory().path.clone();
        let mut delta =
            LocalMemoryCapture::new(dir.path(), "next-baseline", Some(&baseline)).unwrap();
        delta.write_zero(range(0, page)).unwrap();
        let next = delta.finish(2, 1).unwrap();

        drop(baseline);
        assert!(!old.exists());
        assert_eq!(
            std::fs::read(&next.memory().path).unwrap(),
            vec![0; page as usize]
        );
    }

    #[test]
    fn prepared_delta_can_fall_back_to_full_without_old_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let page = MemoryCache::open(dir.path()).unwrap().page_size;
        let mut full =
            LocalMemoryCapture::prepare(dir.path(), "base", None, Some(2 * page)).unwrap();
        full.write_bytes(range(0, 2 * page), &vec![7; (2 * page) as usize])
            .unwrap();
        let base = full.finish(7, 9).unwrap();
        let mut prepared =
            LocalMemoryCapture::prepare(dir.path(), "next", Some(&base), Some(2 * page)).unwrap();
        assert_eq!(prepared.baseline(), Some((7, 9)));
        prepared.reset_to_full().unwrap();
        assert_eq!(prepared.baseline(), None);
        prepared.write_zero(range(0, page)).unwrap();
        prepared
            .write_bytes(range(page, page), &vec![3; page as usize])
            .unwrap();
        let child = prepared.finish(8, 9).unwrap();
        let bytes = std::fs::read(&child.memory.path).unwrap();
        assert!(bytes[..page as usize].iter().all(|byte| *byte == 0));
        assert!(bytes[page as usize..].iter().all(|byte| *byte == 3));
        assert!(
            std::fs::read(&base.memory.path)
                .unwrap()
                .iter()
                .all(|byte| *byte == 7)
        );
    }

    #[test]
    fn capture_cannot_outgrow_its_prepared_capacity() {
        let dir = tempfile::tempdir().unwrap();
        let page = MemoryCache::open(dir.path()).unwrap().page_size;
        assert!(LocalMemoryCapture::prepare(dir.path(), "zero", None, Some(0)).is_err());
        let mut full = LocalMemoryCapture::prepare(dir.path(), "small", None, Some(page)).unwrap();
        assert!(full.write_zero(range(0, 2 * page)).is_err());
        // Rejection precedes geometry mutation, so a correctly sized full cut still works.
        full.write_zero(range(0, page)).unwrap();
        let base = full.finish(1, 1).unwrap();
        assert!(
            LocalMemoryCapture::prepare(dir.path(), "too-small", Some(&base), Some(page / 2))
                .is_err()
        );
    }

    #[test]
    fn unknown_geometry_keeps_disk_backing_and_records_actual_capacity() {
        let dir = tempfile::tempdir().unwrap();
        let page = MemoryCache::open(dir.path()).unwrap().page_size;
        let _reservation = LocalMemory::reserve(dir.path(), "geometry").unwrap();
        let mut full = LocalMemoryCapture::prepare(dir.path(), "geometry", None, None).unwrap();
        assert!(!full.ram_backed);
        // The capture contains boot RAM, a separate firmware range and reserved hotplug RAM.
        // Its file length is their sum, not guest-visible RAM or the highest physical address.
        full.write_bytes(range(0, 2 * page), &vec![7; (2 * page) as usize])
            .unwrap();
        full.write_zero(range(4 * page, page)).unwrap();
        full.write_zero(range(8 * page, 3 * page)).unwrap();
        let mut retained = full.finish(1, 1).unwrap();
        assert_eq!(retained.capacity().unwrap(), 6 * page);
        retained.memory.regions[1].file_offset += page;
        assert!(retained.capacity().is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn changed_topology_replaces_bounded_ram_sink_with_unknown_disk_sink() {
        let dir = tempfile::tempdir().unwrap();
        let page = MemoryCache::open(dir.path()).unwrap().page_size;
        let mut full = LocalMemoryCapture::prepare(dir.path(), "base", None, None).unwrap();
        full.write_bytes(range(0, page), &vec![7; page as usize])
            .unwrap();
        let base = full.finish(1, 1).unwrap();
        let _reservation = LocalMemory::reserve(dir.path(), "changed").unwrap();
        let backing = crate::memory_handoff::create().unwrap();
        let prepared = LocalMemoryCapture::prepare_with_backing(
            dir.path(),
            "changed",
            Some(&base),
            Some(base.capacity().unwrap()),
            Some(&backing),
        )
        .unwrap();
        assert!(prepared.ram_backed);
        // The coordinator observes a different paused topology and drops, rather than grows,
        // the reserved anonymous capture. No unknown-size generation can exceed RAM admission.
        drop(prepared);
        let mut replacement =
            LocalMemoryCapture::prepare(dir.path(), "changed", None, None).unwrap();
        assert!(!replacement.ram_backed);
        replacement.write_zero(range(0, 3 * page)).unwrap();
        let changed = replacement.finish(2, 2).unwrap();
        assert_eq!(changed.capacity().unwrap(), 3 * page);
        assert_eq!(
            std::fs::read(&base.memory.path).unwrap(),
            vec![7; page as usize]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ram_copy_quota_and_space_failures_retry_once_on_disk() {
        for errno in [libc::EDQUOT, libc::ENOSPC, libc::ENOMEM] {
            let dir = tempfile::tempdir().unwrap();
            let page = MemoryCache::open(dir.path()).unwrap().page_size;
            let mut full = LocalMemoryCapture::prepare(dir.path(), "base", None, None).unwrap();
            full.write_bytes(range(0, page), &vec![7; page as usize])
                .unwrap();
            let base = full.finish(1, 1).unwrap();
            let _reservation = LocalMemory::reserve(dir.path(), "child").unwrap();
            let mut attempts = 0;
            let backing = crate::memory_handoff::create().unwrap();
            let mut prepared = LocalMemoryCapture::prepare_memfd_with_copy(
                dir.path(),
                "child",
                Some(&base),
                Some(page),
                Some(&backing),
                &mut |_, mut destination| {
                    attempts += 1;
                    destination.write_all(&[0xde, 0xad])?;
                    Err(io::Error::from_raw_os_error(errno))
                },
            )
            .unwrap();
            assert_eq!(attempts, 1);
            assert_eq!(
                backing.metadata().unwrap().len(),
                0,
                "partial RAM survived fallback"
            );
            assert!(!prepared.ram_backed);
            assert_eq!(prepared.baseline(), Some((1, 1)));
            prepared
                .write_bytes(range(0, page), &vec![9; page as usize])
                .unwrap();
            let child = prepared.finish(2, 1).unwrap();
            assert_eq!(
                std::fs::read(&child.memory.path).unwrap(),
                vec![9; page as usize]
            );
            assert_eq!(
                std::fs::read(&base.memory.path).unwrap(),
                vec![7; page as usize]
            );

            let mut disk_attempts = 0;
            let result = LocalMemoryCapture::prepare_with_copy(
                dir.path(),
                "both-full",
                Some(&base),
                Some(page),
                &mut |_, _| {
                    disk_attempts += 1;
                    Err(io::Error::from_raw_os_error(errno))
                },
            );
            assert_eq!(result.err().unwrap().raw_os_error(), Some(errno));
            assert_eq!(disk_attempts, 1, "disk failure must not loop");
        }
    }

    #[test]
    fn local_memory_handoff_keeps_its_existing_serialized_shape() {
        let dir = tempfile::tempdir().unwrap();
        let page = MemoryCache::open(dir.path()).unwrap().page_size;
        let mut capture =
            LocalMemoryCapture::prepare(dir.path(), "shape", None, Some(page)).unwrap();
        capture.write_zero(range(0, page)).unwrap();
        let captured = capture.finish(1, 2).unwrap();
        let value = serde_json::to_value(&captured.memory).unwrap();
        let mut keys = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>();
        keys.sort_unstable();
        assert_eq!(keys, ["generation", "path", "regions", "topology"]);
        let decoded: LocalMemory = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.path, captured.memory.path);
        assert_eq!(decoded.generation, 1);
        assert_eq!(decoded.topology, 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn memfd_storage_requires_reservation_and_survives_source_exit() {
        let dir = tempfile::tempdir().unwrap();
        let page = MemoryCache::open(dir.path()).unwrap().page_size;
        let backing = crate::memory_handoff::create().unwrap();
        let unreserved = LocalMemoryCapture::prepare_with_backing(
            dir.path(),
            "unreserved",
            None,
            Some(page),
            Some(&backing),
        )
        .unwrap();
        assert!(!unreserved.ram_backed);
        let reservation = LocalMemory::reserve(dir.path(), "reserved").unwrap();
        assert!(reservation._ram.is_some());
        let mut capture = LocalMemoryCapture::prepare_with_backing(
            dir.path(),
            "reserved",
            None,
            Some(page),
            Some(&backing),
        )
        .unwrap();
        assert!(capture.ram_backed);
        capture
            .write_bytes(range(0, page), &vec![7; page as usize])
            .unwrap();
        let source = capture.finish(1, 1).unwrap();
        let memory = source.memory.clone();
        assert!(memory.path.as_os_str().is_empty());
        assert!(memory.memfd_lease.is_some());
        drop(source);
        assert!(
            memory.pin().is_err(),
            "path-only consumers must reject anonymous backing"
        );
        let child = memory.pin_backing(Some(&backing)).unwrap();
        drop(reservation);
        drop(backing);
        assert!(!memory.evict().unwrap());
        let mut bytes = Vec::new();
        child.file().read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, vec![7; page as usize]);
        drop(child);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cancelled_handoff_does_not_reclaim_a_generation_still_being_written() {
        let dir = tempfile::tempdir().unwrap();
        let page = MemoryCache::open(dir.path()).unwrap().page_size;
        let reservation = LocalMemory::reserve(dir.path(), "writing").unwrap();
        let backing = crate::memory_handoff::create().unwrap();
        let mut capture = LocalMemoryCapture::prepare_with_backing(
            dir.path(),
            "writing",
            None,
            Some(page),
            Some(&backing),
        )
        .unwrap();
        assert!(capture.ram_backed);
        drop(reservation);
        // A new capture triggers reclamation after the cancelled caller releases its guard.
        let next = LocalMemory::reserve(dir.path(), "next").unwrap();
        let second = crate::memory_handoff::create().unwrap();
        let _other = LocalMemoryCapture::prepare_with_backing(
            dir.path(),
            "next",
            None,
            Some(page),
            Some(&second),
        )
        .unwrap();
        capture
            .write_bytes(range(0, page), &vec![9; page as usize])
            .unwrap();
        let captured = capture.finish(1, 1).unwrap();
        let mut bytes = Vec::new();
        captured.file().read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, vec![9; page as usize]);
        drop(next);
    }
}
