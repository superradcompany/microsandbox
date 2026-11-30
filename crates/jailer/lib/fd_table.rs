//! Exhaustive child descriptor cleanup. There is deliberately no fixed-FD-limit fallback.

use std::os::fd::{AsRawFd, BorrowedFd};

use crate::{AdmissionError, MAX_DESCRIPTORS};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Close every descriptor except the supplied exact keep set, including standard I/O unless kept.
///
/// This is a pre-exec primitive, not manifest admission or permission to run a runtime. It does
/// not remap descriptors or clear CLOEXEC; those steps require the validated launch contract.
/// A missing close_range syscall is unsupported, never an invitation to scan only low numbers.
///
/// # Safety
/// Call only in the single-threaded child just before exec or `_exit`, with no signal handler that
/// can open/close descriptors. All Rust owners of closed descriptors must be abandoned without
/// running their destructors or otherwise using the descriptors. On any error after mutation,
/// terminate the child; never resume ordinary parent code or launch with a partially cleaned set.
pub unsafe fn close_unlisted_descriptors(keep: &[BorrowedFd<'_>]) -> Result<(), AdmissionError> {
    let mut sorted = [0_i32; MAX_DESCRIPTORS];
    let keep = validate_keep(keep, &mut sorted)?;
    // Probe support without touching any possible live descriptor. Linux descriptors fit a
    // nonnegative signed int; UINT_MAX cannot be one. Do not fall back if this is unavailable.
    close_range(u32::MAX, u32::MAX)?;
    let mut first = 0_u32;
    for &fd in keep {
        let fd = fd as u32;
        if first < fd {
            close_range(first, fd - 1)?;
        }
        first = fd + 1;
    }
    close_range(first, u32::MAX)
}

fn validate_keep<'a>(
    keep: &[BorrowedFd<'_>],
    sorted: &'a mut [i32; MAX_DESCRIPTORS],
) -> Result<&'a [i32], AdmissionError> {
    if keep.len() > MAX_DESCRIPTORS {
        return Err(AdmissionError::DescriptorCount);
    }
    let sorted = &mut sorted[..keep.len()];
    for (target, fd) in sorted.iter_mut().zip(keep) {
        *target = fd.as_raw_fd();
        // SAFETY: each fd is borrowed for this call; F_GETFD is a non-mutating integer query.
        if *target < 0 || unsafe { libc::fcntl(*target, libc::F_GETFD) } < 0 {
            return Err(AdmissionError::DescriptorSet);
        }
    }
    sorted.sort_unstable();
    if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(AdmissionError::DuplicateDescriptor);
    }
    Ok(sorted)
}

fn close_range(first: u32, last: u32) -> Result<(), AdmissionError> {
    // SAFETY: validated inclusive unsigned bounds, zero flags; the public caller owns the
    // single-threaded pre-exec descriptor table. No pointers or allocations cross this syscall.
    if unsafe { libc::syscall(libc::SYS_close_range, first, last, 0_u32) } < 0 {
        return Err(AdmissionError::Unsupported);
    }
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;

    use super::*;

    #[test]
    fn validates_the_entire_keep_set_without_closing_any_handles() {
        let first = tempfile::tempfile().unwrap();
        let second = tempfile::tempfile().unwrap();
        let mut sorted = [0; MAX_DESCRIPTORS];
        let actual = validate_keep(&[second.as_fd(), first.as_fd()], &mut sorted).unwrap();
        assert!(actual[0] < actual[1]);
        assert_eq!(
            validate_keep(&[first.as_fd(), first.as_fd()], &mut sorted),
            Err(AdmissionError::DuplicateDescriptor)
        );
        assert_eq!(
            validate_keep(&vec![first.as_fd(); MAX_DESCRIPTORS + 1], &mut sorted),
            Err(AdmissionError::DescriptorCount)
        );
        assert!(first.metadata().is_ok());
        assert!(second.metadata().is_ok());
    }
}
