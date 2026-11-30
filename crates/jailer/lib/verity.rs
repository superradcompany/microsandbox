//! Kernel-backed immutability for ordinary, mountable bundle files.
//!
//! A verity digest is not the plan's SHA-256 content digest. Successful measurement establishes
//! that contents cannot change; admission still hashes the pinned file against the trusted plan.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[repr(C)]
struct DigestHeader {
    algorithm: u16,
    size: u16,
}

#[repr(C)]
struct DigestBuffer {
    header: DigestHeader,
    bytes: [u8; 32],
}

#[repr(C)]
struct EnableArgument {
    version: u32,
    algorithm: u32,
    block_size: u32,
    salt_size: u32,
    salt: u64,
    signature_size: u32,
    reserved1: u32,
    signature: u64,
    reserved2: [u64; 11],
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(crate) fn measure(fd: BorrowedFd<'_>) -> io::Result<[u8; 32]> {
    let mut digest = DigestBuffer {
        header: DigestHeader {
            algorithm: 0,
            size: 32,
        },
        bytes: [0; 32],
    };
    // The ioctl encodes ONLY the four-byte header size; the trailing digest is a flexible array.
    // libc derives the native ioctl encoding rather than assuming one architecture's constants.
    let request = libc::_IOWR::<DigestHeader>(u32::from(b'f'), 134);
    // SAFETY: fd is borrowed and the aligned buffer has exactly the advertised writable capacity.
    if unsafe { libc::ioctl(fd.as_raw_fd(), request, &mut digest) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if digest.header.algorithm != 1 || digest.header.size != 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported verity digest",
        ));
    }
    Ok(digest.bytes)
}

/// Internal primitive. Production provisioning below separately verifies ownership and flags;
/// ordinary launch admission only measures existing protection and never changes inputs.
pub(crate) fn enable(fd: BorrowedFd<'_>) -> io::Result<()> {
    let argument = EnableArgument {
        version: 1,
        algorithm: 1,
        block_size: 4096,
        salt_size: 0,
        salt: 0,
        signature_size: 0,
        reserved1: 0,
        signature: 0,
        reserved2: [0; 11],
    };
    let request = libc::_IOW::<EnableArgument>(u32::from(b'f'), 133);
    // SAFETY: all reserved/pointer fields are zero, and the borrowed read descriptor stays live.
    if unsafe { libc::ioctl(fd.as_raw_fd(), request, &argument) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Freeze a newly provisioned, private ordinary bundle inode with fs-verity. All writable
/// handles must already be closed. Unsupported filesystems fail; no copy-per-run or seal bypass.
pub fn enable_bundle_verity(file: &std::fs::File) -> io::Result<[u8; 32]> {
    use std::os::fd::AsFd;
    use std::os::unix::fs::MetadataExt;
    let metadata = file.metadata()?;
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7022 != 0
        || metadata.nlink() != 1
        || flags < 0
        || flags & libc::O_ACCMODE != libc::O_RDONLY
        || flags & libc::O_PATH != 0
    {
        return Err(io::Error::other("invalid private bundle inode for verity"));
    }
    enable(file.as_fd())?;
    measure(file.as_fd())
}

/// Verify kernel immutability of an existing reusable bundle object. Content digest and exact
/// identity must still be compared by the caller; a measured verity digest is not a content hash.
pub fn measure_bundle_verity(file: &std::fs::File) -> io::Result<[u8; 32]> {
    use std::os::fd::AsFd;
    measure(file.as_fd())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;

    use super::*;

    #[test]
    fn abi_and_unprotected_objects() {
        assert_eq!(std::mem::size_of::<DigestHeader>(), 4);
        assert_eq!(std::mem::size_of::<DigestBuffer>(), 36);
        assert_eq!(std::mem::size_of::<EnableArgument>(), 128);
        let ordinary = tempfile::tempfile().unwrap();
        assert!(measure(ordinary.as_fd()).is_err());
        let (socket, _) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(measure(socket.as_fd()).is_err());
    }
}
