//! One-boot pressure updates without catalog access in the VM process.
//!
//! The host owns the only writable capability. The runtime receives a read-only descriptor
//! and must run without procfs or another way to reopen it with stronger access. Size seals
//! prevent truncation/SIGBUS; they do not replace that private-root/descriptor boundary.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use memmap2::{Mmap, MmapMut, MmapOptions};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const EXTENT: usize = 4096;
const SEALS: i32 = libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
const MAGIC: [u8; 8] = *b"MSBPRS01";
/// A missing coordinator reduces the target to one byte, never to the full configured window.
pub const PRESSURE_FRESHNESS: Duration = Duration::from_secs(3);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[repr(C)]
struct Page {
    magic: [u8; 8],
    boot: [u8; 16],
    maximum: u64,
    sequence: AtomicU64,
    timestamp: AtomicU64,
    target: AtomicU64,
}

/// Host-owned writer. Mutable access serializes publication; no runtime-writable fields exist.
pub struct PressurePublisher {
    mapping: MmapMut,
    backing: File,
}

/// Runtime reader for exactly one boot and an immutable admitted per-disk maximum.
pub struct PressureReader {
    mapping: Mmap,
    backing: File,
    maximum: u64,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl PressurePublisher {
    /// Prepare a fixed-size anonymous page and its weaker runtime handle before confinement.
    /// The returned reader descriptor must never be accompanied by the writable host handle.
    pub fn create(boot: [u8; 16], maximum: u64) -> io::Result<(Self, File)> {
        if boot == [0; 16] || maximum == 0 {
            return Err(invalid("invalid pressure boot or maximum"));
        }
        // SAFETY: fixed label, no pathname or secret interpolation.
        let fd = unsafe {
            libc::memfd_create(
                c"msb-pressure".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful memfd_create returned a new owned descriptor.
        let backing = unsafe { File::from_raw_fd(fd) };
        backing.set_len(EXTENT as u64)?;
        if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, SEALS) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: size-sealed backing cannot shrink. Only this unique publisher writes the page.
        let mut mapping = unsafe { MmapOptions::new().len(EXTENT).map_mut(&backing)? };
        let page = Page {
            magic: MAGIC,
            boot,
            maximum,
            sequence: AtomicU64::new(0),
            timestamp: AtomicU64::new(0),
            target: AtomicU64::new(1),
        };
        // SAFETY: mmap is page-aligned and the initialized header fits inside the sealed extent.
        unsafe { mapping.as_mut_ptr().cast::<Page>().write(page) };
        // Downgrade while still in trusted host preparation. The runtime never performs this
        // procfs reopen. Retaining backing pins the inode throughout both operations.
        let reader = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(format!("/proc/self/fd/{fd}"))?;
        Ok((Self { mapping, backing }, reader))
    }

    /// Reclaim publication after authenticated recovery under exclusive supervisor ownership.
    /// This is a trusted-host operation: the jailed runtime has neither procfs nor this writable
    /// descriptor. The recovered read handle pins the original inode throughout reopening.
    pub fn from_recovered(reader: File, boot: [u8; 16], maximum: u64) -> io::Result<Self> {
        let admitted = PressureReader::adopt(reader, boot, maximum)?;
        let original = admitted.backing.metadata()?;
        let backing = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(format!("/proc/self/fd/{}", admitted.backing.as_raw_fd()))?;
        let reopened = backing.metadata()?;
        if (original.dev(), original.ino(), original.len())
            != (reopened.dev(), reopened.ino(), reopened.len())
        {
            return Err(invalid("recovered pressure backing changed identity"));
        }
        // SAFETY: the admitted reader proved exact size seals and boot/maximum. Only the
        // singleton supervisor may call this after its previous writer has exited.
        let mapping = unsafe { MmapOptions::new().len(EXTENT).map_mut(&backing)? };
        let mut publisher = Self { mapping, backing };
        let page = publisher.page();
        let sequence = page.sequence.load(Ordering::SeqCst);
        if sequence > u64::MAX - 3 {
            return Err(invalid("recovered pressure sequence is exhausted"));
        }
        if sequence & 1 != 0 {
            // A crashed predecessor can leave an odd publication. Commit only a conservative
            // target before resuming; never expose its potentially half-written fair share.
            page.target.store(1, Ordering::SeqCst);
            page.timestamp.store(0, Ordering::SeqCst);
            page.sequence.store(sequence + 1, Ordering::SeqCst);
        }
        publisher.publish(1)?;
        Ok(publisher)
    }

    /// Publish a successfully computed fair share. Errors leave the prior bounded sample to
    /// expire; callers can publish one immediately after a catalog coordination failure.
    pub fn publish(&mut self, target: u64) -> io::Result<()> {
        let now = monotonic_ns()?;
        let page = self.page();
        if target == 0 || target > page.maximum {
            return Err(invalid("pressure target exceeds its admitted maximum"));
        }
        let sequence = page.sequence.load(Ordering::SeqCst);
        if sequence & 1 != 0 || sequence > u64::MAX - 2 {
            return Err(invalid(
                "pressure publication sequence is exhausted or interrupted",
            ));
        }
        // Every field is atomic; SeqCst keeps the odd marker before both data stores and the
        // even commit after them, including on AArch64. Readers never spin on a dead publisher.
        page.sequence.store(sequence + 1, Ordering::SeqCst);
        page.target.store(target, Ordering::SeqCst);
        page.timestamp.store(now, Ordering::SeqCst);
        page.sequence.store(sequence + 2, Ordering::SeqCst);
        Ok(())
    }

    /// Retain the exact host capability for an authenticated host-side recovery owner. This
    /// must never be sent to the runtime or exported through an untrusted recovery request.
    pub fn duplicate_host_capability(&self) -> io::Result<File> {
        self.backing.try_clone()
    }

    fn page(&self) -> &Page {
        // SAFETY: create initialized an aligned Page in a permanently size-sealed mapping.
        unsafe { &*self.mapping.as_ptr().cast::<Page>() }
    }
}

impl PressureReader {
    /// Adopt only the sealed, read-only one-run handle. Boot and maximum come from the trusted
    /// launch plan, not from the page. Invalid protection or identity aborts bootstrap.
    pub fn adopt(backing: File, boot: [u8; 16], maximum: u64) -> io::Result<Self> {
        let fd = backing.as_raw_fd();
        let seals = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        let metadata = backing.metadata()?;
        if boot == [0; 16]
            || maximum == 0
            || seals < 0
            || seals & SEALS != SEALS
            || flags < 0
            || flags & libc::O_ACCMODE != libc::O_RDONLY
            || flags & (libc::O_PATH | libc::O_APPEND) != 0
            || fd_flags < 0
            || fd_flags & libc::FD_CLOEXEC == 0
            || !metadata.is_file()
            || metadata.len() != EXTENT as u64
        {
            return Err(invalid("invalid pressure read capability"));
        }
        // SAFETY: required size seals prevent truncation; writer changes only atomic fields.
        let mapping = unsafe { MmapOptions::new().len(EXTENT).map(&backing)? };
        let result = Self {
            mapping,
            backing,
            maximum,
        };
        let page = result.page();
        if page.magic != MAGIC || page.boot != boot || page.maximum != maximum {
            return Err(invalid("pressure capability differs from admitted boot"));
        }
        Ok(result)
    }

    /// Read at most one publication. Stale, interrupted, future-dated, malformed or racing
    /// data returns the minimal forward-progress target instead of waiting or removing limits.
    pub fn target_bytes(&self) -> u64 {
        monotonic_ns().map_or(1, |now| self.target_at(now))
    }

    /// Read-only exact capability for authenticated host recovery; the recipient must also
    /// validate the original device/inode and boot before trusting it. No pathname is accepted.
    pub fn duplicate_read_capability(&self) -> io::Result<File> {
        self.backing.try_clone()
    }

    fn page(&self) -> &Page {
        // SAFETY: adopt validated the fixed sealed extent and mmap supplies Page alignment.
        unsafe { &*self.mapping.as_ptr().cast::<Page>() }
    }

    fn target_at(&self, now: u64) -> u64 {
        let page = self.page();
        let before = page.sequence.load(Ordering::SeqCst);
        if before == 0 || before & 1 != 0 {
            return 1;
        }
        let target = page.target.load(Ordering::SeqCst);
        let timestamp = page.timestamp.load(Ordering::SeqCst);
        let after = page.sequence.load(Ordering::SeqCst);
        if before != after
            || target == 0
            || target > self.maximum
            || timestamp > now
            || now - timestamp > PRESSURE_FRESHNESS.as_nanos() as u64
        {
            return 1;
        }
        target
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn monotonic_ns() -> io::Result<u64> {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // CLOCK_MONOTONIC is common to both host and runtime; no wall-clock adjustment can extend
    // an update's freshness. Jailed launch must not create a different time namespace.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let seconds = u64::try_from(time.tv_sec).map_err(|_| invalid("negative monotonic clock"))?;
    seconds
        .checked_mul(1_000_000_000)
        .and_then(|value| value.checked_add(time.tv_nsec as u64))
        .ok_or_else(|| invalid("monotonic clock exceeds pressure format"))
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::os::unix::fs::FileExt;

    use super::*;

    #[test]
    fn reader_is_bounded_read_only_and_bound_to_boot() {
        let (mut publisher, reader) = PressurePublisher::create([1; 16], 4096).unwrap();
        assert!(reader.write_all_at(b"corruption", 0).is_err());
        assert!(reader.set_len(0).is_err());
        assert!(unsafe { MmapOptions::new().map_mut(&reader) }.is_err());
        assert!(PressureReader::adopt(reader.try_clone().unwrap(), [2; 16], 4096).is_err());
        assert!(PressureReader::adopt(reader.try_clone().unwrap(), [1; 16], 8192).is_err());
        assert!(
            PressureReader::adopt(publisher.backing.try_clone().unwrap(), [1; 16], 4096).is_err()
        );
        let reader = PressureReader::adopt(reader, [1; 16], 4096).unwrap();
        assert_eq!(reader.target_bytes(), 1);
        publisher.publish(512).unwrap();
        assert_eq!(reader.target_bytes(), 512);
        assert!(publisher.publish(0).is_err());
        assert!(publisher.publish(4097).is_err());
        assert_eq!(reader.target_bytes(), 512);
        assert!(publisher.backing.set_len(EXTENT as u64 + 1).is_err());
        assert!(publisher.backing.set_len(0).is_err());
    }

    #[test]
    fn host_loss_interrupted_update_and_invalid_targets_fail_closed() {
        let (mut publisher, reader) = PressurePublisher::create([3; 16], 4096).unwrap();
        let reader = PressureReader::adopt(reader, [3; 16], 4096).unwrap();
        publisher.publish(512).unwrap();
        let page = publisher.page();
        let now = page.timestamp.load(Ordering::SeqCst);
        assert_eq!(reader.target_at(now), 512);
        assert_eq!(
            reader.target_at(now + PRESSURE_FRESHNESS.as_nanos() as u64 + 1),
            1
        );
        assert_eq!(reader.target_at(now - 1), 1);
        page.sequence.store(3, Ordering::SeqCst);
        assert_eq!(reader.target_at(now), 1);
        page.sequence.store(4, Ordering::SeqCst);
        page.target.store(4097, Ordering::SeqCst);
        assert_eq!(reader.target_at(now), 1);
        page.target.store(0, Ordering::SeqCst);
        assert_eq!(reader.target_at(now), 1);
        drop(publisher);
        // The surviving reader retains storage, but no stale credit can become fresh again.
        assert_eq!(reader.target_at(now + 4_000_000_000), 1);
    }

    #[test]
    fn recovered_host_resumes_the_same_page_without_strengthening_runtime_access() {
        let (mut publisher, file) = PressurePublisher::create([4; 16], 4096).unwrap();
        let reader = PressureReader::adopt(file.try_clone().unwrap(), [4; 16], 4096).unwrap();
        publisher.publish(512).unwrap();
        publisher.page().sequence.store(3, Ordering::SeqCst);
        drop(publisher);
        assert_eq!(reader.target_bytes(), 1);

        assert!(
            PressurePublisher::from_recovered(file.try_clone().unwrap(), [5; 16], 4096).is_err()
        );
        assert!(
            PressurePublisher::from_recovered(file.try_clone().unwrap(), [4; 16], 4097).is_err()
        );
        let mut recovered =
            PressurePublisher::from_recovered(file.try_clone().unwrap(), [4; 16], 4096).unwrap();
        assert_eq!(reader.target_bytes(), 1);
        recovered.publish(128).unwrap();
        assert_eq!(reader.target_bytes(), 128);
        assert_eq!(
            file.metadata().unwrap().ino(),
            recovered.backing.metadata().unwrap().ino()
        );
        assert!(file.write_all_at(b"forbidden", 0).is_err());
        assert!(unsafe { MmapOptions::new().map_mut(&file) }.is_err());
    }
}
