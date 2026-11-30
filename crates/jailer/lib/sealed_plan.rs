use std::fs::File;

#[cfg(target_os = "linux")]
use std::io::Write;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd};
#[cfg(target_os = "linux")]
use std::os::unix::fs::FileExt;

use crate::AdmissionError;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Maximum encoded jail plan size, checked before allocating its read buffer.
pub const MAX_PLAN_BYTES: usize = 256 * 1024;

#[cfg(target_os = "linux")]
const REQUIRED_SEALS: libc::c_int =
    libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Immutable transport for encoded jail-plan bytes, not a decoded or authorized launch plan.
///
/// Semantic CBOR/schema, bundle, capability-purpose, and policy validation must follow transport
/// admission. Keeping these stages distinct prevents a sealed arbitrary byte string from being
/// mistaken for authority to launch. Debug output intentionally omits both bytes and descriptors.
pub struct SealedPlan {
    file: File,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SealedPlan {
    /// Copy a bounded encoded plan into an anonymous close-on-exec memfd and seal it completely.
    #[cfg(target_os = "linux")]
    pub fn create(bytes: &[u8]) -> Result<Self, AdmissionError> {
        check_size(bytes.len() as u64)?;
        // SAFETY: the name is a fixed NUL-terminated non-secret label; these flags create a new FD.
        let fd = unsafe {
            libc::memfd_create(
                c"msb-jail-plan".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        if fd < 0 {
            return Err(AdmissionError::Io);
        }
        // SAFETY: memfd_create returned a fresh descriptor with sole ownership transferred here.
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.write_all(bytes).map_err(|_| AdmissionError::Io)?;
        // F_SEAL_WRITE, unlike F_SEAL_FUTURE_WRITE, refuses outstanding writable shared mappings.
        // SAFETY: File retains ownership, and the third argument is the documented seal bitmask.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, REQUIRED_SEALS) } < 0 {
            return Err(AdmissionError::UnsealedPlan);
        }
        Self::adopt(file)
    }

    /// Refuse non-Linux hosts rather than replacing sealed anonymous transport with a pathname.
    #[cfg(not(target_os = "linux"))]
    pub fn create(_bytes: &[u8]) -> Result<Self, AdmissionError> {
        Err(AdmissionError::Unsupported)
    }

    /// Adopt a received file only after inspecting its type, inheritance, size, and complete seals.
    #[cfg(target_os = "linux")]
    pub fn adopt(file: File) -> Result<Self, AdmissionError> {
        inspect(&file)?;
        Ok(Self { file })
    }

    /// Reject transport unsupported by this host without inspecting or reading supplied contents.
    #[cfg(not(target_os = "linux"))]
    pub fn adopt(_file: File) -> Result<Self, AdmissionError> {
        Err(AdmissionError::Unsupported)
    }

    /// Borrow the transport handle for explicit descriptor transfer; never opens a pathname.
    pub fn file(&self) -> &File {
        &self.file
    }

    /// Read exact bounded bytes without changing a shared descriptor's file offset.
    #[cfg(target_os = "linux")]
    pub fn read(&self) -> Result<Vec<u8>, AdmissionError> {
        // Recheck close-on-exec and seals because a caller may have duplicated the handle.
        let size = inspect(&self.file)?;
        let mut bytes = vec![0; size];
        self.file
            .read_exact_at(&mut bytes, 0)
            .map_err(|_| AdmissionError::Io)?;
        Ok(bytes)
    }

    /// Reading a sealed plan is unsupported on non-Linux hosts.
    #[cfg(not(target_os = "linux"))]
    pub fn read(&self) -> Result<Vec<u8>, AdmissionError> {
        Err(AdmissionError::Unsupported)
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl std::fmt::Debug for SealedPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SealedPlan { .. }")
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

#[cfg(any(target_os = "linux", test))]
fn check_size(size: u64) -> Result<usize, AdmissionError> {
    if size == 0 || size > MAX_PLAN_BYTES as u64 {
        return Err(AdmissionError::PlanSize);
    }
    Ok(size as usize)
}

#[cfg(target_os = "linux")]
fn inspect(file: &File) -> Result<usize, AdmissionError> {
    // Check seals before size: after F_SEAL_SEAL and the content seals are verified, the observed
    // length and bytes cannot change between inspection and read, even via another open handle.
    let fd = file.as_raw_fd();
    // SAFETY: both queries operate on a live borrowed descriptor and require no pointer arguments.
    let (seals, flags) = unsafe {
        (
            libc::fcntl(fd, libc::F_GET_SEALS),
            libc::fcntl(fd, libc::F_GETFD),
        )
    };
    if seals < 0 || seals & REQUIRED_SEALS != REQUIRED_SEALS {
        return Err(AdmissionError::UnsealedPlan);
    }
    if flags < 0 {
        return Err(AdmissionError::Io);
    }
    if flags & libc::FD_CLOEXEC == 0 {
        return Err(AdmissionError::Inheritance);
    }
    let metadata = file.metadata().map_err(|_| AdmissionError::Io)?;
    if !metadata.is_file() {
        return Err(AdmissionError::DescriptorType);
    }
    check_size(metadata.len())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_are_checked_before_size_conversion_or_allocation() {
        assert_eq!(check_size(0), Err(AdmissionError::PlanSize));
        assert_eq!(check_size(1), Ok(1));
        assert_eq!(check_size(MAX_PLAN_BYTES as u64), Ok(MAX_PLAN_BYTES));
        assert_eq!(
            check_size(MAX_PLAN_BYTES as u64 + 1),
            Err(AdmissionError::PlanSize)
        );
        assert_eq!(check_size(u64::MAX), Err(AdmissionError::PlanSize));
    }

    #[test]
    #[cfg(not(target_os = "linux"))]
    fn unsupported_hosts_do_not_substitute_a_regular_file() {
        assert_eq!(
            SealedPlan::create(b"plan").unwrap_err(),
            AdmissionError::Unsupported
        );
        assert_eq!(
            SealedPlan::adopt(tempfile::tempfile().unwrap()).unwrap_err(),
            AdmissionError::Unsupported
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn sealed_roundtrip_preserves_offsets_and_rejects_mutation() {
        use std::io::{Seek, SeekFrom};
        let plan = SealedPlan::create(b"encoded plan").unwrap();
        let mut alias = plan.file().try_clone().unwrap();
        alias.seek(SeekFrom::Start(3)).unwrap();
        assert_eq!(plan.read().unwrap(), b"encoded plan");
        assert_eq!(alias.stream_position().unwrap(), 3);
        assert!(alias.write_all(b"tamper").is_err());
        assert!(alias.set_len(0).is_err());
        assert!(alias.set_len(100).is_err());
        assert_eq!(format!("{plan:?}"), "SealedPlan { .. }");
        assert_eq!(
            SealedPlan::adopt(alias).unwrap().read().unwrap(),
            b"encoded plan"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn every_required_seal_is_checked() {
        for missing in [
            libc::F_SEAL_WRITE,
            libc::F_SEAL_GROW,
            libc::F_SEAL_SHRINK,
            libc::F_SEAL_SEAL,
        ] {
            // SAFETY: fixed label and flags create a fresh, owned anonymous descriptor.
            let fd = unsafe {
                libc::memfd_create(
                    c"test-plan".as_ptr(),
                    libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
                )
            };
            assert!(fd >= 0);
            // SAFETY: fd is fresh and has not been adopted elsewhere.
            let mut file = unsafe { File::from_raw_fd(fd) };
            file.write_all(b"plan").unwrap();
            // SAFETY: file owns fd throughout the seal operation.
            assert_eq!(
                unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, REQUIRED_SEALS & !missing) },
                0
            );
            assert_eq!(
                SealedPlan::adopt(file).unwrap_err(),
                AdmissionError::UnsealedPlan
            );
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn regular_files_and_inheritable_handles_are_rejected() {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(b"plan").unwrap();
        assert_eq!(
            SealedPlan::adopt(file).unwrap_err(),
            AdmissionError::UnsealedPlan
        );
        let plan = SealedPlan::create(b"plan").unwrap();
        // SAFETY: this test exclusively owns the descriptor and never execs with it.
        assert_eq!(
            unsafe { libc::fcntl(plan.file().as_raw_fd(), libc::F_SETFD, 0) },
            0
        );
        assert_eq!(plan.read().unwrap_err(), AdmissionError::Inheritance);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn encoded_size_bounds_apply_at_creation_and_received_object_admission() {
        assert_eq!(
            SealedPlan::create(&[]).unwrap_err(),
            AdmissionError::PlanSize
        );
        let at_limit = vec![0xa0; MAX_PLAN_BYTES];
        assert_eq!(
            SealedPlan::create(&at_limit).unwrap().read().unwrap(),
            at_limit
        );
        assert_eq!(
            SealedPlan::create(&vec![0; MAX_PLAN_BYTES + 1]).unwrap_err(),
            AdmissionError::PlanSize
        );

        // A received producer may bypass our constructor. Seals alone must not admit an empty
        // or oversized object, even when it is a sparse file requiring no payload allocation.
        for size in [0, MAX_PLAN_BYTES as u64 + 1] {
            // SAFETY: fixed label and flags create a fresh anonymous descriptor.
            let fd = unsafe {
                libc::memfd_create(
                    c"test-plan-size".as_ptr(),
                    libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
                )
            };
            assert!(fd >= 0);
            // SAFETY: fd is fresh and uniquely owned.
            let file = unsafe { File::from_raw_fd(fd) };
            file.set_len(size).unwrap();
            // SAFETY: file owns fd and the bitmask is the documented complete seal set.
            assert_eq!(
                unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, REQUIRED_SEALS) },
                0
            );
            assert_eq!(
                SealedPlan::adopt(file).unwrap_err(),
                AdmissionError::PlanSize
            );
        }
    }
}
