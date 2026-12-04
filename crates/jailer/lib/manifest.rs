use std::mem::MaybeUninit;
#[cfg(target_os = "linux")]
use std::mem::size_of;
use std::os::fd::{AsRawFd, BorrowedFd};

use crate::AdmissionError;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Maximum descriptor grants in one launch, before inspection or remapping.
pub const MAX_DESCRIPTORS: usize = 256;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Kernel object identity pinned by the trusted resource resolver.
///
/// Identity does not attest immutable contents, safe descendants, or permission to grant the
/// resource. Those are policy/compiler and filesystem-backend obligations, not fstat properties.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DescriptorIdentity {
    /// Filesystem/device identity from fstat.
    pub device: u64,
    /// Inode identity from fstat.
    pub inode: u64,
    /// Owning user as observed before entering the user namespace.
    pub owner: u32,
}

/// Object classes this admission layer can inspect without reopening paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DescriptorKind {
    /// A regular file with an admitted current size range.
    RegularFile {
        /// Inclusive lower length bound.
        min_bytes: u64,
        /// Inclusive upper length bound.
        max_bytes: u64,
    },
    /// A pinned directory, not authority to traverse unrestricted descendants.
    Directory,
    /// An already-listening AF_UNIX stream socket, not an arbitrary socket.
    UnixListener,
    /// A connected AF_UNIX stream endpoint for the private activation channel.
    UnixStream,
    /// Bound, non-listening stream socket; the runtime listens to establish its peer PID.
    UnixBoundStream,
    /// Connected Unix datagram endpoint for boot admission.
    UnixDatagram,
    /// Listening Unix sequenced-packet capability-recovery endpoint.
    UnixSeqpacketListener,
    /// Connected Unix sequenced-packet endpoint for authenticated host service calls.
    UnixSeqpacket,
    /// One end of a pipe, never a pathname opened by the runtime.
    Pipe,
    /// An exact character device, matched by its kernel device number as well as inode identity.
    CharacterDevice {
        /// Expected st_rdev (not the filesystem's st_dev).
        device: u64,
    },
}

/// Exact descriptor access, separate from future mount and backend access policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityAccess {
    /// O_RDONLY, without append or path-only access.
    ReadOnly,
    /// O_RDWR, without append or path-only access.
    ReadWrite,
    /// O_WRONLY with O_APPEND, intended for pre-opened log sinks.
    AppendOnly,
    /// O_WRONLY without O_APPEND, for bounded positional log-spool writes.
    WriteOnly,
    /// Accept connections on a pre-bound Unix stream listener.
    Accept,
}

/// One expected descriptor. Slots are logical manifest identifiers, not attacker-chosen FD numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DescriptorGrant {
    /// Logical slot to match against the received bundle.
    pub slot: u16,
    /// Exact expected kernel identity, recorded while the resource was pinned.
    pub identity: DescriptorIdentity,
    /// Expected object class and any size bounds.
    pub kind: DescriptorKind,
    /// Exact admitted access flags.
    pub access: CapabilityAccess,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl DescriptorIdentity {
    /// Inspect an open object in the trusted resolver, without resolving or reopening its path.
    pub fn capture(fd: BorrowedFd<'_>) -> Result<Self, AdmissionError> {
        let stat = inspect_stat(fd)?;
        Ok(identity(&stat))
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Check exact set equality, identity, kind, access, and CLOEXEC before any kernel mutation.
///
/// This neither remaps nor closes handles, reads file contents, accepts connections, or changes
/// offsets/flags. It deliberately does not authorize a launch: the typed plan must additionally
/// enforce required capability purposes, prohibited aliases, mount policy, and bundle integrity.
/// Distinct descriptors for the same inode are not automatically prohibited here because shared
/// read-only backing can be intentional; the plan's purpose policy decides which aliases are legal.
pub fn validate_descriptor_bundle(
    grants: &[DescriptorGrant],
    received: &[(u16, BorrowedFd<'_>)],
) -> Result<(), AdmissionError> {
    if grants.len() > MAX_DESCRIPTORS || received.len() > MAX_DESCRIPTORS {
        return Err(AdmissionError::DescriptorCount);
    }
    if grants.len() != received.len() {
        return Err(AdmissionError::DescriptorSet);
    }
    // Bounded quadratic comparisons avoid allocating a map from untrusted cardinalities. Check
    // the whole manifest first so malformed structure cannot trigger even partial FD inspection.
    for (index, grant) in grants.iter().enumerate() {
        if grants[..index].iter().any(|prior| prior.slot == grant.slot) {
            return Err(AdmissionError::DuplicateSlot);
        }
    }
    for (index, (slot, fd)) in received.iter().enumerate() {
        if received[..index].iter().any(|(prior, _)| prior == slot) {
            return Err(AdmissionError::DuplicateSlot);
        }
        if received[..index]
            .iter()
            .any(|(_, prior)| prior.as_raw_fd() == fd.as_raw_fd())
        {
            return Err(AdmissionError::DuplicateDescriptor);
        }
        if !grants.iter().any(|grant| grant.slot == *slot) {
            return Err(AdmissionError::DescriptorSet);
        }
    }
    for grant in grants {
        let (_, fd) = received
            .iter()
            .find(|(slot, _)| *slot == grant.slot)
            .ok_or(AdmissionError::DescriptorSet)?;
        validate_descriptor(grant, *fd)?;
    }
    Ok(())
}

fn inspect_stat(fd: BorrowedFd<'_>) -> Result<libc::stat, AdmissionError> {
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: the borrowed FD is live and stat points to enough writable, properly aligned storage.
    if unsafe { libc::fstat(fd.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(AdmissionError::Io);
    }
    // SAFETY: successful fstat initialized stat.
    Ok(unsafe { stat.assume_init() })
}

// Native dev_t/ino_t widths differ across Unix targets; the manifest uses fixed-width fields.
#[allow(clippy::unnecessary_cast)]
fn identity(stat: &libc::stat) -> DescriptorIdentity {
    DescriptorIdentity {
        // dev_t is signed on some hosts; preserving its bit pattern still gives exact equality.
        device: stat.st_dev as u64,
        inode: stat.st_ino as u64,
        owner: stat.st_uid,
    }
}

// dev_t is signed on Darwin and unsigned on Linux; preserve the native device-number bits.
#[allow(clippy::unnecessary_cast)]
fn device_number(stat: &libc::stat) -> u64 {
    stat.st_rdev as u64
}

fn validate_descriptor(grant: &DescriptorGrant, fd: BorrowedFd<'_>) -> Result<(), AdmissionError> {
    let stat = inspect_stat(fd)?;
    if identity(&stat) != grant.identity {
        return Err(AdmissionError::Identity);
    }
    let kind = stat.st_mode & libc::S_IFMT;
    match grant.kind {
        DescriptorKind::RegularFile {
            min_bytes,
            max_bytes,
        } => {
            if kind != libc::S_IFREG
                || min_bytes > max_bytes
                || stat.st_size < 0
                || !(min_bytes..=max_bytes).contains(&(stat.st_size as u64))
            {
                return Err(AdmissionError::DescriptorType);
            }
        }
        DescriptorKind::Directory if kind == libc::S_IFDIR => {}
        DescriptorKind::UnixListener if kind == libc::S_IFSOCK => validate_listener(fd)?,
        DescriptorKind::UnixStream if kind == libc::S_IFSOCK => validate_stream(fd)?,
        DescriptorKind::UnixBoundStream if kind == libc::S_IFSOCK => {
            validate_socket(fd, libc::SOCK_STREAM, false, false)?;
        }
        DescriptorKind::UnixDatagram if kind == libc::S_IFSOCK => {
            validate_socket(fd, libc::SOCK_DGRAM, false, true)?;
        }
        DescriptorKind::UnixSeqpacketListener if kind == libc::S_IFSOCK => {
            validate_socket(fd, libc::SOCK_SEQPACKET, true, false)?;
        }
        DescriptorKind::UnixSeqpacket if kind == libc::S_IFSOCK => {
            validate_socket(fd, libc::SOCK_SEQPACKET, false, true)?;
        }
        DescriptorKind::Pipe if kind == libc::S_IFIFO => {}
        DescriptorKind::CharacterDevice { device }
            if kind == libc::S_IFCHR && device == device_number(&stat) => {}
        _ => return Err(AdmissionError::DescriptorType),
    }
    // SAFETY: these queries inspect the live FD and take no pointer arguments.
    let (flags, fd_flags) = unsafe {
        (
            libc::fcntl(fd.as_raw_fd(), libc::F_GETFL),
            libc::fcntl(fd.as_raw_fd(), libc::F_GETFD),
        )
    };
    if flags < 0 || fd_flags < 0 {
        return Err(AdmissionError::Io);
    }
    if fd_flags & libc::FD_CLOEXEC == 0 {
        return Err(AdmissionError::Inheritance);
    }
    #[cfg(target_os = "linux")]
    if flags & libc::O_PATH != 0 {
        // O_PATH has zero access-mode bits just like O_RDONLY, but is not readable authority.
        return Err(AdmissionError::Access);
    }
    let mode = flags & libc::O_ACCMODE;
    let append = flags & libc::O_APPEND != 0;
    let valid = match (grant.kind, grant.access) {
        (
            DescriptorKind::UnixListener
            | DescriptorKind::UnixBoundStream
            | DescriptorKind::UnixSeqpacketListener,
            CapabilityAccess::Accept,
        ) => true,
        (DescriptorKind::UnixListener, _) | (_, CapabilityAccess::Accept) => false,
        (
            DescriptorKind::UnixStream
            | DescriptorKind::UnixDatagram
            | DescriptorKind::UnixSeqpacket,
            CapabilityAccess::ReadWrite,
        ) => mode == libc::O_RDWR && !append,
        (DescriptorKind::UnixStream, _) => false,
        (_, CapabilityAccess::ReadOnly) => mode == libc::O_RDONLY && !append,
        (
            DescriptorKind::RegularFile { .. } | DescriptorKind::CharacterDevice { .. },
            CapabilityAccess::ReadWrite,
        ) => mode == libc::O_RDWR && !append,
        (DescriptorKind::RegularFile { .. }, CapabilityAccess::AppendOnly) => {
            mode == libc::O_WRONLY && append
        }
        (
            DescriptorKind::RegularFile { .. } | DescriptorKind::Pipe,
            CapabilityAccess::WriteOnly,
        ) => mode == libc::O_WRONLY && !append,
        _ => false,
    };
    if !valid {
        return Err(AdmissionError::Access);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_socket(
    fd: BorrowedFd<'_>,
    kind: i32,
    listening: bool,
    connected: bool,
) -> Result<(), AdmissionError> {
    if socket_option(fd, libc::SO_DOMAIN)? != libc::AF_UNIX
        || socket_option(fd, libc::SO_TYPE)? != kind
        || (socket_option(fd, libc::SO_ACCEPTCONN)? != 0) != listening
    {
        return Err(AdmissionError::DescriptorType);
    }
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    let mut length = size_of::<libc::sockaddr_un>() as libc::socklen_t;
    let result = unsafe {
        if connected {
            libc::getpeername(
                fd.as_raw_fd(),
                (&mut address as *mut libc::sockaddr_un).cast(),
                &mut length,
            )
        } else {
            libc::getsockname(
                fd.as_raw_fd(),
                (&mut address as *mut libc::sockaddr_un).cast(),
                &mut length,
            )
        }
    };
    if result != 0
        || address.sun_family as i32 != libc::AF_UNIX
        || length as usize > size_of::<libc::sockaddr_un>()
        || (!connected && length as usize <= std::mem::offset_of!(libc::sockaddr_un, sun_path))
    {
        return Err(AdmissionError::DescriptorType);
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn validate_socket(
    _fd: BorrowedFd<'_>,
    _kind: i32,
    _listening: bool,
    _connected: bool,
) -> Result<(), AdmissionError> {
    Err(AdmissionError::Unsupported)
}

#[cfg(target_os = "linux")]
fn socket_option(fd: BorrowedFd<'_>, name: libc::c_int) -> Result<libc::c_int, AdmissionError> {
    let mut value: libc::c_int = 0;
    let mut length = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: getsockopt receives live writable buffers and their exact sizes.
    let result = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            name,
            (&mut value as *mut libc::c_int).cast(),
            &mut length,
        )
    };
    if result != 0 || length as usize != size_of::<libc::c_int>() {
        return Err(AdmissionError::DescriptorType);
    }
    Ok(value)
}

#[cfg(target_os = "linux")]
fn validate_listener(fd: BorrowedFd<'_>) -> Result<(), AdmissionError> {
    if socket_option(fd, libc::SO_TYPE)? != libc::SOCK_STREAM
        || socket_option(fd, libc::SO_ACCEPTCONN)? == 0
    {
        return Err(AdmissionError::DescriptorType);
    }
    // Zero initialization permits inspecting the family only after a successful bounded call.
    // SAFETY: sockaddr_storage is a plain C structure for which zero bytes are valid storage.
    let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut length = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: the storage buffer is aligned and large enough for any supported socket address.
    let result = unsafe {
        libc::getsockname(
            fd.as_raw_fd(),
            (&mut address as *mut libc::sockaddr_storage).cast(),
            &mut length,
        )
    };
    if result != 0
        || length as usize > size_of::<libc::sockaddr_storage>()
        || (length as usize) < size_of::<libc::sa_family_t>()
        || address.ss_family as libc::c_int != libc::AF_UNIX
    {
        return Err(AdmissionError::DescriptorType);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_stream(fd: BorrowedFd<'_>) -> Result<(), AdmissionError> {
    if socket_option(fd, libc::SO_TYPE)? != libc::SOCK_STREAM
        || socket_option(fd, libc::SO_ACCEPTCONN)? != 0
    {
        return Err(AdmissionError::DescriptorType);
    }
    // A peer address both proves connected state and excludes unconnected/bound sockets.
    // SAFETY: sockaddr_storage supports zero initialization and is large enough for this call.
    let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut length = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: the borrowed descriptor and the aligned, correctly sized output buffers are live.
    if unsafe {
        libc::getpeername(
            fd.as_raw_fd(),
            (&mut address as *mut libc::sockaddr_storage).cast(),
            &mut length,
        )
    } != 0
        || length as usize > size_of::<libc::sockaddr_storage>()
        || (length as usize) < size_of::<libc::sa_family_t>()
        || address.ss_family as libc::c_int != libc::AF_UNIX
    {
        return Err(AdmissionError::DescriptorType);
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn validate_stream(_fd: BorrowedFd<'_>) -> Result<(), AdmissionError> {
    Err(AdmissionError::Unsupported)
}

#[cfg(not(target_os = "linux"))]
fn validate_listener(_fd: BorrowedFd<'_>) -> Result<(), AdmissionError> {
    // Linux's listener-state query is not portable to all Unix AF_UNIX implementations. Do not
    // replace it with type/name checks that would also admit a connected stream.
    Err(AdmissionError::Unsupported)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::fs::{File, OpenOptions};
    use std::io::{Seek, SeekFrom, Write};
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixListener;
    #[cfg(target_os = "linux")]
    use std::os::unix::net::UnixStream;

    use super::*;

    fn grant(fd: BorrowedFd<'_>, slot: u16) -> DescriptorGrant {
        DescriptorGrant {
            slot,
            identity: DescriptorIdentity::capture(fd).unwrap(),
            kind: DescriptorKind::RegularFile {
                min_bytes: 0,
                max_bytes: u64::MAX,
            },
            access: CapabilityAccess::ReadWrite,
        }
    }

    #[test]
    fn exact_sets_are_order_independent_and_inspection_preserves_offsets() {
        let mut a = tempfile::tempfile().unwrap();
        let b = tempfile::tempfile().unwrap();
        a.write_all(b"evidence").unwrap();
        a.seek(SeekFrom::Start(3)).unwrap();
        let grants = [grant(a.as_fd(), 7), grant(b.as_fd(), 91)];
        validate_descriptor_bundle(&grants, &[(91, b.as_fd()), (7, a.as_fd())]).unwrap();
        assert_eq!(a.stream_position().unwrap(), 3);
        assert_eq!(a.metadata().unwrap().len(), 8);
    }

    #[test]
    fn missing_extra_duplicate_and_unlisted_slots_are_rejected() {
        let a = tempfile::tempfile().unwrap();
        let b = tempfile::tempfile().unwrap();
        let grants = [grant(a.as_fd(), 1), grant(b.as_fd(), 2)];
        assert_eq!(
            validate_descriptor_bundle(&grants, &[(1, a.as_fd())]),
            Err(AdmissionError::DescriptorSet)
        );
        assert_eq!(
            validate_descriptor_bundle(&grants[..1], &[(1, a.as_fd()), (2, b.as_fd())]),
            Err(AdmissionError::DescriptorSet)
        );
        assert_eq!(
            validate_descriptor_bundle(&grants, &[(1, a.as_fd()), (9, b.as_fd())]),
            Err(AdmissionError::DescriptorSet)
        );
        assert_eq!(
            validate_descriptor_bundle(&grants, &[(1, a.as_fd()), (1, b.as_fd())]),
            Err(AdmissionError::DuplicateSlot)
        );
        assert_eq!(
            validate_descriptor_bundle(&[grants[0], grants[0]], &[(1, a.as_fd()), (2, b.as_fd())]),
            Err(AdmissionError::DuplicateSlot)
        );
        assert_eq!(
            validate_descriptor_bundle(&grants, &[(1, a.as_fd()), (2, a.as_fd())]),
            Err(AdmissionError::DuplicateDescriptor)
        );
    }

    #[test]
    fn oversized_sets_are_refused_before_inspection() {
        let file = tempfile::tempfile().unwrap();
        let grants = vec![grant(file.as_fd(), 1); MAX_DESCRIPTORS + 1];
        assert_eq!(
            validate_descriptor_bundle(&grants, &[]),
            Err(AdmissionError::DescriptorCount)
        );
        let received = vec![(1, file.as_fd()); MAX_DESCRIPTORS + 1];
        assert_eq!(
            validate_descriptor_bundle(&[], &received),
            Err(AdmissionError::DescriptorCount)
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn high_descriptor_numbers_are_admitted_by_slot_not_a_fixed_fd_ceiling() {
        use std::os::fd::{FromRawFd, OwnedFd};

        let file = tempfile::tempfile().unwrap();
        let expected = grant(file.as_fd(), 7);
        // SAFETY: fcntl duplicates a live FD; a successful return gives sole ownership of a new FD.
        let raw = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 4096) };
        assert!(raw >= 4096, "test requires an FD limit above 4096");
        // SAFETY: raw was freshly allocated by fcntl and has not been adopted elsewhere.
        let high = unsafe { OwnedFd::from_raw_fd(raw) };
        validate_descriptor_bundle(&[expected], &[(7, high.as_fd())]).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn path_only_file_handles_are_not_read_capabilities() {
        use std::ffi::CString;
        use std::os::fd::{FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;

        let file = tempfile::NamedTempFile::new().unwrap();
        let path = CString::new(file.path().as_os_str().as_bytes()).unwrap();
        // SAFETY: path is NUL-terminated and points to the test-owned object for the entire call.
        let raw = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        assert!(raw >= 0);
        // SAFETY: open returned a fresh descriptor with sole ownership.
        let path_only = unsafe { OwnedFd::from_raw_fd(raw) };
        let expected = DescriptorGrant {
            access: CapabilityAccess::ReadOnly,
            ..grant(file.as_file().as_fd(), 1)
        };
        assert_eq!(
            validate_descriptor_bundle(&[expected], &[(1, path_only.as_fd())]),
            Err(AdmissionError::Access)
        );
    }

    #[test]
    fn substituted_objects_and_invalid_sizes_are_rejected() {
        let a = tempfile::tempfile().unwrap();
        let b = tempfile::tempfile().unwrap();
        let mut expected = grant(a.as_fd(), 1);
        assert_eq!(
            validate_descriptor_bundle(&[expected], &[(1, b.as_fd())]),
            Err(AdmissionError::Identity)
        );
        expected.kind = DescriptorKind::RegularFile {
            min_bytes: 1,
            max_bytes: 4,
        };
        assert_eq!(
            validate_descriptor_bundle(&[expected], &[(1, a.as_fd())]),
            Err(AdmissionError::DescriptorType)
        );
    }

    #[test]
    fn file_access_is_exact_and_append_logs_cannot_be_read() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let readonly = File::open(file.path()).unwrap();
        let append = OpenOptions::new().append(true).open(file.path()).unwrap();
        let expected = grant(file.as_file().as_fd(), 1);
        assert_eq!(
            validate_descriptor_bundle(&[expected], &[(1, readonly.as_fd())]),
            Err(AdmissionError::Access)
        );
        let read_grant = DescriptorGrant {
            access: CapabilityAccess::ReadOnly,
            ..expected
        };
        validate_descriptor_bundle(&[read_grant], &[(1, readonly.as_fd())]).unwrap();
        assert_eq!(
            validate_descriptor_bundle(&[read_grant], &[(1, file.as_file().as_fd())]),
            Err(AdmissionError::Access)
        );
        let log_grant = DescriptorGrant {
            access: CapabilityAccess::AppendOnly,
            ..expected
        };
        validate_descriptor_bundle(&[log_grant], &[(1, append.as_fd())]).unwrap();
        let positional = OpenOptions::new().write(true).open(file.path()).unwrap();
        let spool_grant = DescriptorGrant {
            access: CapabilityAccess::WriteOnly,
            ..expected
        };
        validate_descriptor_bundle(&[spool_grant], &[(1, positional.as_fd())]).unwrap();
        assert_eq!(
            validate_descriptor_bundle(&[spool_grant], &[(1, append.as_fd())]),
            Err(AdmissionError::Access)
        );
        assert_eq!(
            validate_descriptor_bundle(&[spool_grant], &[(1, file.as_file().as_fd())]),
            Err(AdmissionError::Access)
        );
        assert_eq!(
            validate_descriptor_bundle(&[expected], &[(1, append.as_fd())]),
            Err(AdmissionError::Access)
        );
    }

    #[test]
    fn inheritable_descriptors_are_rejected_without_changing_them() {
        let file = tempfile::tempfile().unwrap();
        let expected = grant(file.as_fd(), 1);
        // SAFETY: this test exclusively owns the descriptor and never execs with it.
        assert_eq!(
            unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, 0) },
            0
        );
        assert_eq!(
            validate_descriptor_bundle(&[expected], &[(1, file.as_fd())]),
            Err(AdmissionError::Inheritance)
        );
        // SAFETY: the file remains open; this is an inspection-only query.
        assert_eq!(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) }, 0);
    }

    #[test]
    fn directories_do_not_pass_as_files() {
        let dir = tempfile::tempdir().unwrap();
        let file = File::open(dir.path()).unwrap();
        let expected = grant(file.as_fd(), 1);
        assert_eq!(
            validate_descriptor_bundle(&[expected], &[(1, file.as_fd())]),
            Err(AdmissionError::DescriptorType)
        );
        let directory = DescriptorGrant {
            kind: DescriptorKind::Directory,
            access: CapabilityAccess::ReadOnly,
            ..expected
        };
        validate_descriptor_bundle(&[directory], &[(1, file.as_fd())]).unwrap();
    }

    #[test]
    fn listeners_require_supported_exact_state_inspection() {
        let dir = tempfile::tempdir().unwrap();
        let listener = UnixListener::bind(dir.path().join("control.sock")).unwrap();
        let expected = DescriptorGrant {
            kind: DescriptorKind::UnixListener,
            access: CapabilityAccess::Accept,
            ..grant(listener.as_fd(), 2)
        };
        #[cfg(not(target_os = "linux"))]
        assert_eq!(
            validate_descriptor_bundle(&[expected], &[(2, listener.as_fd())]),
            Err(AdmissionError::Unsupported)
        );
        #[cfg(target_os = "linux")]
        validate_descriptor_bundle(&[expected], &[(2, listener.as_fd())]).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn connected_streams_and_tcp_listeners_do_not_pass_as_unix_listeners() {
        let (stream, _peer) = UnixStream::pair().unwrap();
        let not_listener = DescriptorGrant {
            kind: DescriptorKind::UnixListener,
            access: CapabilityAccess::Accept,
            ..grant(stream.as_fd(), 2)
        };
        assert_eq!(
            validate_descriptor_bundle(&[not_listener], &[(2, stream.as_fd())]),
            Err(AdmissionError::DescriptorType)
        );
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let not_unix = DescriptorGrant {
            identity: DescriptorIdentity::capture(tcp.as_fd()).unwrap(),
            ..not_listener
        };
        assert_eq!(
            validate_descriptor_bundle(&[not_unix], &[(2, tcp.as_fd())]),
            Err(AdmissionError::DescriptorType)
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn bootstrap_stream_requires_connected_unix_and_read_write_access() {
        let (stream, _peer) = UnixStream::pair().unwrap();
        let expected = DescriptorGrant {
            kind: DescriptorKind::UnixStream,
            access: CapabilityAccess::ReadWrite,
            ..grant(stream.as_fd(), 1)
        };
        validate_descriptor_bundle(&[expected], &[(1, stream.as_fd())]).unwrap();
        let bad = DescriptorGrant {
            access: CapabilityAccess::ReadOnly,
            ..expected
        };
        assert_eq!(
            validate_descriptor_bundle(&[bad], &[(1, stream.as_fd())]),
            Err(AdmissionError::Access)
        );
        let dir = tempfile::tempdir().unwrap();
        let listener = UnixListener::bind(dir.path().join("listener")).unwrap();
        let bad = DescriptorGrant {
            identity: DescriptorIdentity::capture(listener.as_fd()).unwrap(),
            ..expected
        };
        assert_eq!(
            validate_descriptor_bundle(&[bad], &[(1, listener.as_fd())]),
            Err(AdmissionError::DescriptorType)
        );
        let tcp_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = std::net::TcpStream::connect(tcp_listener.local_addr().unwrap()).unwrap();
        let bad = DescriptorGrant {
            identity: DescriptorIdentity::capture(tcp.as_fd()).unwrap(),
            ..expected
        };
        assert_eq!(
            validate_descriptor_bundle(&[bad], &[(1, tcp.as_fd())]),
            Err(AdmissionError::DescriptorType)
        );
    }

    #[test]
    fn device_admission_checks_rdev_and_does_not_accept_regular_files() {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/null")
            .unwrap();
        let stat = inspect_stat(file.as_fd()).unwrap();
        let expected = DescriptorGrant {
            kind: DescriptorKind::CharacterDevice {
                device: device_number(&stat),
            },
            access: CapabilityAccess::ReadWrite,
            ..grant(file.as_fd(), 1)
        };
        validate_descriptor_bundle(&[expected], &[(1, file.as_fd())]).unwrap();
        let bad = DescriptorGrant {
            kind: DescriptorKind::CharacterDevice {
                device: device_number(&stat) ^ 1,
            },
            ..expected
        };
        assert_eq!(
            validate_descriptor_bundle(&[bad], &[(1, file.as_fd())]),
            Err(AdmissionError::DescriptorType)
        );
        let regular = tempfile::tempfile().unwrap();
        let bad = DescriptorGrant {
            identity: DescriptorIdentity::capture(regular.as_fd()).unwrap(),
            ..expected
        };
        assert_eq!(
            validate_descriptor_bundle(&[bad], &[(1, regular.as_fd())]),
            Err(AdmissionError::DescriptorType)
        );
    }
}
