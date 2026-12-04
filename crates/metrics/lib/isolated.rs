//! One-run metrics backing. No global registry descriptor or name crosses this boundary.

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::{MappedRegion, MetricsRegistry, RegistryInner, initialize_region, validate_header};
use crate::layout::{HEADER_STATE_READY, Header, registry_size};
use crate::{MetricsError, MetricsResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const SEALS: libc::c_int = libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl MetricsRegistry {
    /// Allocate anonymous, size-sealed backing containing exactly one run's metrics slot.
    ///
    /// The host retains the file for recovery and passes a duplicate only to the corresponding
    /// runtime. It reserves the slot before handoff. A child may corrupt its own samples, never
    /// siblings' slots; collectors must bind reported data to host-owned run/boot identity rather
    /// than trusting identity fields writable by the child. This does not publish to the global
    /// registry or change its ABI. The host owns aggregation and terminal slot retirement.
    pub fn create_isolated() -> MetricsResult<(Self, File)> {
        // SAFETY: the fixed label contains no credentials or caller-controlled path.
        let raw = unsafe {
            libc::memfd_create(
                c"msb-run-metrics".as_ptr(),
                libc::MFD_ALLOW_SEALING | libc::MFD_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: memfd_create returned a new descriptor, adopted exactly once.
        let file = unsafe { File::from_raw_fd(raw) };
        file.set_len(registry_size(1) as u64)?;
        // Seal size before any consumer maps: a malicious shrink must never SIGBUS the collector.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, SEALS) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mapping = map_isolated(&file)?;
        let mut registry = initialize_region(c"", mapping, 1)?;
        // No clones exist before this function returns. Keep a descriptor as well as the mapping
        // so a surviving runtime can return the exact capability after supervisor replacement.
        Arc::get_mut(&mut registry.inner)
            .expect("new isolated registry is unique")
            .capability = Some(file.try_clone()?);
        Ok((registry, file))
    }

    /// Adopt an exact single-slot capability without opening a global shared-memory name.
    ///
    /// The trusted launcher must authorize its identity before handoff. This checks protection,
    /// size, access and layout and always caches capacity as one, never a child-writable value.
    /// No pathname fallback, waiting for initialization, or implicit object creation is allowed.
    pub fn from_isolated(file: File) -> MetricsResult<Self> {
        let mapping = map_isolated(&file)?;
        // SAFETY: sealed length covers the header and one complete slot, and mmap is aligned.
        let header = unsafe { &*mapping.ptr.as_ptr().cast::<Header>() };
        if header.state.load(Ordering::Acquire) != HEADER_STATE_READY {
            return Err(MetricsError::Custom(
                "isolated metrics is not initialized".into(),
            ));
        }
        validate_header(header, Some(1))?;
        Ok(Self {
            inner: Arc::new(RegistryInner {
                capability: Some(file),
                name: c"".to_owned(),
                mapping,
                capacity: 1,
            }),
        })
    }

    /// Duplicate only an isolated one-run grant for authenticated recovery/handoff.
    /// Does not authorize its recipient or replace host-side boot identity validation.
    pub fn duplicate_isolated_capability(&self) -> MetricsResult<File> {
        let file = self.inner.capability.as_ref().ok_or_else(|| {
            MetricsError::Custom("named metrics registry is not an isolated capability".into())
        })?;
        Ok(file.try_clone()?)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn map_isolated(file: &File) -> MetricsResult<MappedRegion> {
    let raw = file.as_raw_fd();
    // SAFETY: all three fcntl commands inspect the live descriptor without pointer arguments.
    let (seals, flags, fd_flags) = unsafe {
        (
            libc::fcntl(raw, libc::F_GET_SEALS),
            libc::fcntl(raw, libc::F_GETFL),
            libc::fcntl(raw, libc::F_GETFD),
        )
    };
    if seals < 0
        || seals & SEALS != SEALS
        || flags < 0
        || flags & libc::O_ACCMODE != libc::O_RDWR
        || flags & (libc::O_APPEND | libc::O_PATH) != 0
        || fd_flags < 0
        || fd_flags & libc::FD_CLOEXEC == 0
    {
        return Err(MetricsError::Custom(
            "isolated metrics capability has invalid access or size seals".into(),
        ));
    }
    let metadata = file.metadata()?;
    let len = registry_size(1);
    if !metadata.is_file() || metadata.len() != len as u64 {
        return Err(MetricsError::Custom(
            "isolated metrics must contain exactly one slot".into(),
        ));
    }
    // SAFETY: the exact sealed extent cannot shrink; the object remains alive through the mapping.
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            raw,
            0,
        )
    };
    if ptr == libc::MAP_FAILED {
        return Err(io::Error::last_os_error().into());
    }
    Ok(MappedRegion {
        ptr: NonNull::new(ptr.cast()).expect("successful mmap is nonnull"),
        len,
    })
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use std::os::unix::fs::FileExt;

    use super::*;
    use crate::{ActivateSlot, ReserveSlot, SampleWrite};

    #[test]
    fn isolated_handoff_has_one_slot_and_no_sibling_authority() {
        let (host, file) = MetricsRegistry::create_isolated().unwrap();
        let (sibling, _sibling_file) = MetricsRegistry::create_isolated().unwrap();
        let reservation = host
            .reserve(ReserveSlot {
                sandbox_id: 1,
                name: "one",
                memory_limit_bytes: 1024,
            })
            .unwrap();
        let child = MetricsRegistry::from_isolated(file.try_clone().unwrap()).unwrap();
        let writer = child
            .activate_writer(ActivateSlot {
                slot: reservation.slot,
                generation: reservation.generation,
                run_id: 9,
                pid: std::process::id() as i32,
                started_at: Utc::now(),
            })
            .unwrap();
        writer
            .write_sample(SampleWrite {
                sampled_at: Utc::now(),
                cpu_percent: None,
                vcpu_time_ns: None,
                memory_bytes: None,
                memory_available_bytes: None,
                memory_host_resident_bytes: None,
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
            })
            .unwrap();
        assert_eq!(host.snapshot().unwrap()[0].disk_read_bytes, 17);
        assert!(sibling.snapshot().unwrap().is_empty());
        let recovered =
            MetricsRegistry::from_isolated(child.duplicate_isolated_capability().unwrap()).unwrap();
        assert_eq!(recovered.snapshot().unwrap()[0].disk_read_bytes, 17);
        assert!(file.set_len(0).is_err());
        assert!(file.set_len(registry_size(2) as u64).is_err());
        assert!(file.write_all_at(&[1], registry_size(1) as u64).is_err());
        // Corrupting the shared capacity cannot make the host index beyond its fixed extent.
        file.write_all_at(&u32::MAX.to_ne_bytes(), 0x14).unwrap();
        assert_eq!(host.snapshot().unwrap().len(), 1);
        assert!(MetricsRegistry::from_isolated(file.try_clone().unwrap()).is_err());
        assert!(sibling.snapshot().unwrap().is_empty());
    }

    #[test]
    fn isolated_handoff_rejects_ordinary_files_and_uninitialized_backing() {
        let ordinary = tempfile::tempfile().unwrap();
        ordinary.set_len(registry_size(1) as u64).unwrap();
        assert!(MetricsRegistry::from_isolated(ordinary).is_err());
        let (host, file) = MetricsRegistry::create_isolated().unwrap();
        drop(host);
        file.write_all_at(&[0; 4], 0x18).unwrap();
        assert!(MetricsRegistry::from_isolated(file).is_err());
    }

    #[test]
    fn isolated_capability_api_never_exports_a_named_registry() {
        let name = format!("/msb-metrics-capability-test-{}", std::process::id());
        let global = MetricsRegistry::open_or_create(&name, 2).unwrap();
        assert!(global.duplicate_isolated_capability().is_err());
        drop(global);
        let name = std::ffi::CString::new(name).unwrap();
        assert_eq!(unsafe { libc::shm_unlink(name.as_ptr()) }, 0);
    }
}
