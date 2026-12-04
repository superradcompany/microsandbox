//! Bounded, run-private log transport. Only the host collector opens output paths.
//!
//! The producer never waits for a collector. Fixed slots overwrite the oldest records;
//! sequence numbers and digests let a restarted collector report loss explicitly.

use std::io;
#[cfg(unix)]
use std::os::unix::{
    fs::{FileExt, MetadataExt, OpenOptionsExt},
    io::AsRawFd,
};
#[cfg(unix)]
use std::{
    fs::{File, OpenOptions},
    path::Path,
};
#[cfg(unix)]
type Backing = File;
#[cfg(windows)]
use super::windows_log_mapping::View as Backing;
#[cfg(windows)]
pub use super::windows_log_mapping::{PreparedLogMapping, SpoolIdentity};

use sha2::{Digest, Sha256};

#[cfg(target_os = "linux")]
use std::os::fd::FromRawFd;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Exact descriptor inherited by a supervised runtime (not a containing directory).
pub const LOG_SPOOL_FD: i32 = 91;
/// Private per-boot spool filename. Never exported to the guest.
pub const LOG_SPOOL_FILE: &str = "logs.spool";
/// Maximum encoded record payload, checked before allocation by readers.
pub const MAX_PAYLOAD: usize = 32 * 1024;
/// Number of retained records. Together with MAX_PAYLOAD this bounds disk usage.
pub const SLOT_COUNT: u64 = 256;
const HEADER: u64 = 64;
const RECORD_HEADER: usize = 48;
const SLOT_SIZE: u64 = RECORD_HEADER as u64 + MAX_PAYLOAD as u64;
/// Fixed spool extent; normal writes never extend it.
pub const SPOOL_BYTES: u64 = HEADER + SLOT_COUNT * SLOT_SIZE;
const MAGIC: &[u8; 8] = b"MSBLOG01";
#[cfg(target_os = "linux")]
const SIZE_SEALS: i32 = libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
static WRITER: std::sync::OnceLock<std::sync::Mutex<LogSpoolWriter>> = std::sync::OnceLock::new();

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Log destination, selected by code rather than a caller-supplied path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogStream {
    /// Structured primary-session stdout/stderr.
    Exec = 1,
    /// Host runtime diagnostics.
    Runtime = 2,
    /// Guest kernel console.
    Kernel = 3,
}

/// One validated retained record or an explicit missing sequence range.
#[derive(Debug)]
pub enum LogEntry {
    /// Complete output bytes, including JSON-line boundaries for exec records.
    Data {
        /// Monotonically increasing per-boot record identity.
        sequence: u64,
        /// Fixed destination, never a path from the runtime.
        stream: LogStream,
        /// Digest-verified record contents.
        bytes: Vec<u8>,
    },
    /// Inclusive missing range across this boot's combined streams.
    Gap {
        /// First missing record, inclusive.
        first: u64,
        /// Last missing record, inclusive.
        last: u64,
    },
}

/// A single producer, serialized by its caller. Holds no ambient path or read authority.
pub struct LogSpoolWriter {
    file: Backing,
    next: u64,
}

/// Host-side read capability tied to one boot. A cursor is persisted outside the runtime.
pub struct LogSpoolReader {
    file: Backing,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LogSpoolWriter {
    /// Consume the section (not its backing file) at trusted Windows startup.
    #[cfg(windows)]
    pub fn from_section(
        section: std::os::windows::io::OwnedHandle,
        boot: &[u8; 16],
    ) -> io::Result<Self> {
        let file = Backing::from_writer(section)?;
        validate_identity(&file, boot)?;
        let mut publication = [0; 32];
        file.read_exact_at(&mut publication, 32)?;
        if publication != [0; 32] {
            return Err(invalid("cannot reuse a published log spool"));
        }
        Ok(Self { file, next: 1 })
    }

    /// Install exactly once, before starting guest workers.
    #[cfg(windows)]
    pub fn install(self) -> io::Result<()> {
        WRITER
            .set(std::sync::Mutex::new(self))
            .map_err(|_| invalid("log spool already installed"))
    }
    /// Adopt a freshly prepared, write-only regular file. No reads or path reopening.
    #[cfg(unix)]
    pub fn adopt(file: File) -> io::Result<Self> {
        validate(&file, libc::O_WRONLY)?;
        Ok(Self { file, next: 1 })
    }

    /// Adopt the Linux jail's anonymous, size-sealed producer capability.
    /// This deliberately does not accept the ordinary file-backed transport:
    /// bounds checked by cooperative writers are not a confinement boundary.
    #[cfg(target_os = "linux")]
    pub fn adopt_sealed(file: File) -> io::Result<Self> {
        validate_sealed(&file, libc::O_WRONLY)?;
        Ok(Self { file, next: 1 })
    }

    /// Append one bounded record. The returned sequence is local to this boot.
    pub fn write(&mut self, stream: LogStream, bytes: &[u8]) -> io::Result<u64> {
        if bytes.len() > MAX_PAYLOAD || self.next == u64::MAX {
            return Err(invalid("log record exceeds its bound"));
        }
        let sequence = self.next;
        let offset = slot_offset(sequence);
        // Publish an attempted sequence before modifying its slot. If the
        // producer dies mid-write, a retained reader must not mistake an empty
        // retry result for a completely collected terminal ring. These reserved
        // header bytes were zero in the earlier private file-backed transport.
        let mut publication = [0_u8; 16];
        publication[..8].copy_from_slice(&sequence.to_le_bytes());
        publication[8..].copy_from_slice(&(!sequence).to_le_bytes());
        self.file.write_all_at(&publication, 48)?;
        // Invalidate the old occupant before touching its bytes. Readers verify the
        // header twice plus the digest; an overwrite can never become mixed output.
        self.file.write_all_at(&[0; 8], offset)?;
        self.file
            .write_all_at(bytes, offset + RECORD_HEADER as u64)?;
        let mut header = [0_u8; RECORD_HEADER];
        header[..8].copy_from_slice(&sequence.to_le_bytes());
        header[8] = stream as u8;
        header[12..16].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
        header[16..].copy_from_slice(&record_digest(sequence, stream as u8, bytes));
        self.file.write_all_at(&header, offset)?;
        self.file.write_all_at(&publication, 32)?;
        self.next += 1;
        Ok(sequence)
    }
}

impl LogSpoolReader {
    /// Reopen a boot selected by the host. Do not trust an identity from the ring itself.
    #[cfg(windows)]
    pub fn recover_windows(
        directory: &std::path::Path,
        boot: &[u8; 16],
        identity: SpoolIdentity,
    ) -> io::Result<Self> {
        let file = Backing::recover(directory, identity)?;
        validate_identity(&file, boot)?;
        Ok(Self { file })
    }
    /// Adopt a retained or descriptor-transferred collector capability. No host
    /// path is needed; the boot identity still has to match the expected run.
    #[cfg(target_os = "linux")]
    pub fn adopt_sealed(file: File, boot: &[u8; 16]) -> io::Result<Self> {
        validate_sealed(&file, libc::O_RDONLY)?;
        validate_identity(&file, boot)?;
        Ok(Self { file })
    }

    /// Open only the prepared regular file, rejecting links and wrong boot identities.
    #[cfg(unix)]
    pub fn open(path: &Path, boot: &[u8; 16]) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)?;
        validate(&file, libc::O_RDONLY)?;
        validate_identity(&file, boot)?;
        Ok(Self { file })
    }

    /// Retain the same backing across collector replacement. Duplicating this
    /// read-only descriptor never creates a second producer or resets a cursor.
    #[cfg(unix)]
    pub fn try_clone_file(&self) -> io::Result<File> {
        self.file.try_clone()
    }

    /// Check publication completeness only after the host independently proves
    /// producer death. This is not a liveness check: an active write can appear
    /// incomplete. Zero attempted bytes retain the earlier private format's
    /// behavior, while a torn commit is never considered complete.
    #[cfg(target_os = "linux")]
    pub fn terminal_publication_complete(&self) -> io::Result<bool> {
        let mut header = [0; 32];
        self.file.read_exact_at(&mut header, 32)?;
        let committed = &header[..16];
        let attempted = &header[16..];
        let consistent = |bytes: &[u8]| {
            bytes == [0; 16]
                || u64::from_le_bytes(bytes[..8].try_into().unwrap())
                    == !u64::from_le_bytes(bytes[8..].try_into().unwrap())
        };
        Ok(consistent(committed)
            && consistent(attempted)
            && (attempted == [0; 16] || attempted == committed))
    }

    /// Read at most one ring's worth of records. `after` is the last collected sequence.
    pub fn read_after(&self, after: u64) -> io::Result<Vec<LogEntry>> {
        let mut committed = [0; 16];
        self.file.read_exact_at(&mut committed, 32)?;
        if committed == [0; 16] {
            return Ok(Vec::new());
        }
        let latest = u64::from_le_bytes(committed[..8].try_into().unwrap());
        let inverse = u64::from_le_bytes(committed[8..].try_into().unwrap());
        // A concurrent/torn publication is retried, never interpreted as a huge cursor.
        if latest != !inverse || latest <= after {
            return Ok(Vec::new());
        }
        let oldest = latest.saturating_sub(SLOT_COUNT - 1).max(1);
        let mut entries = Vec::new();
        let first = after.saturating_add(1);
        if first < oldest {
            entries.push(LogEntry::Gap {
                first,
                last: oldest - 1,
            });
        }
        for sequence in first.max(oldest)..=latest {
            let offset = slot_offset(sequence);
            let mut header = [0; RECORD_HEADER];
            self.file.read_exact_at(&mut header, offset)?;
            let len = u32::from_le_bytes(header[12..16].try_into().unwrap()) as usize;
            let stream = match header[8] {
                1 => Some(LogStream::Exec),
                2 => Some(LogStream::Runtime),
                3 => Some(LogStream::Kernel),
                _ => None,
            };
            if header[..8] != sequence.to_le_bytes() || len > MAX_PAYLOAD || stream.is_none() {
                entries.push(LogEntry::Gap {
                    first: sequence,
                    last: sequence,
                });
                continue;
            }
            let mut bytes = vec![0; len];
            self.file
                .read_exact_at(&mut bytes, offset + RECORD_HEADER as u64)?;
            let mut verify = [0; RECORD_HEADER];
            self.file.read_exact_at(&mut verify, offset)?;
            if header != verify || header[16..] != record_digest(sequence, header[8], &bytes) {
                entries.push(LogEntry::Gap {
                    first: sequence,
                    last: sequence,
                });
            } else {
                entries.push(LogEntry::Data {
                    sequence,
                    stream: stream.unwrap(),
                    bytes,
                });
            }
        }
        Ok(entries)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Prepare a kernel-bounded Linux log ring and return distinct write-only and
/// read-only capabilities. The trusted launcher retains the collector handle;
/// only explicitly inherited per-run handles may reach the runtime.
///
/// There is no disk fallback. The backing survives while either side retains a
/// handle, but is lost when all holders exit. Host recovery must report that loss
/// explicitly rather than treating it as an empty, successfully collected ring.
#[cfg(target_os = "linux")]
pub fn prepare_sealed(boot: &[u8; 16]) -> io::Result<(File, LogSpoolReader)> {
    // Execution confinement belongs to the final seccomp policy and private
    // filesystem. These seals enforce size, not a new executable-memory promise.
    let fd = unsafe {
        libc::memfd_create(
            c"msb-log-ring".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful call returned a fresh descriptor, adopted once.
    let backing = unsafe { File::from_raw_fd(fd) };
    if unsafe { libc::fchmod(fd, 0o600) } != 0 {
        return Err(io::Error::last_os_error());
    }
    backing.set_len(SPOOL_BYTES)?;
    let mut header = [0; 32];
    header[..8].copy_from_slice(MAGIC);
    header[8..24].copy_from_slice(boot);
    backing.write_all_at(&header, 0)?;
    if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, SIZE_SEALS) } != 0 {
        return Err(io::Error::last_os_error());
    }

    // This path is generated solely from a retained trusted descriptor, before
    // entering the jail. dup() would retain O_RDWR; reopening attenuates access.
    let locator = format!("/proc/self/fd/{fd}");
    let producer = OpenOptions::new().write(true).open(&locator)?;
    let collector = OpenOptions::new().read(true).open(&locator)?;
    validate_sealed(&producer, libc::O_WRONLY)?;
    let collector = LogSpoolReader::adopt_sealed(collector, boot)?;
    Ok((producer, collector))
}

/// Prepare the fixed-size spool on the host and return only write authority to the runtime.
#[cfg(unix)]
pub fn prepare(path: &Path, boot: &[u8; 16]) -> io::Result<File> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    file.set_len(SPOOL_BYTES)?;
    let mut header = [0; 32];
    header[..8].copy_from_slice(MAGIC);
    header[8..24].copy_from_slice(boot);
    file.write_all_at(&header, 0)?;
    validate(&file, libc::O_WRONLY)?;
    Ok(file)
}

/// Install the one boot-scoped write capability before runtime workers start.
#[cfg(unix)]
pub fn install(file: File) -> io::Result<()> {
    install_writer(LogSpoolWriter::adopt(file)?)
}

/// Install a jail's size-sealed capability. Rejects ordinary file-backed logs;
/// the caller must not retry using `install` when this admission fails.
#[cfg(target_os = "linux")]
pub fn install_sealed(file: File) -> io::Result<()> {
    install_writer(LogSpoolWriter::adopt_sealed(file)?)
}

#[cfg(unix)]
fn install_writer(writer: LogSpoolWriter) -> io::Result<()> {
    // Inheritance is only for the launcher-to-runtime exec. Host-side children
    // must not retain another producer's log capability or lifetime.
    let flags = unsafe { libc::fcntl(writer.file.as_raw_fd(), libc::F_GETFD) };
    if flags < 0
        || unsafe {
            libc::fcntl(
                writer.file.as_raw_fd(),
                libc::F_SETFD,
                flags | libc::FD_CLOEXEC,
            )
        } < 0
    {
        return Err(io::Error::last_os_error());
    }
    WRITER
        .set(std::sync::Mutex::new(writer))
        .map_err(|_| invalid("log spool already installed"))
}

/// Whether this process was explicitly launched with the supervised log capability.
pub fn is_installed() -> bool {
    WRITER.get().is_some()
}

/// Whether the installed producer has kernel-enforced fixed size. Prepared Linux runtimes
/// must not accept the legacy ordinary-file spool as a substitute for this protection.
#[cfg(target_os = "linux")]
pub fn is_sealed_installed() -> bool {
    let Some(writer) = WRITER.get() else {
        return false;
    };
    let Ok(writer) = writer.lock() else {
        return false;
    };
    validate_sealed(&writer.file, libc::O_WRONLY).is_ok()
}

/// Write through the installed capability without consulting paths or the supervisor.
pub fn write(stream: LogStream, bytes: &[u8]) -> io::Result<()> {
    let writer = WRITER
        .get()
        .ok_or_else(|| invalid("log spool not installed"))?;
    let mut writer = writer
        .lock()
        .map_err(|_| invalid("log spool writer poisoned"))?;
    for chunk in bytes.chunks(MAX_PAYLOAD) {
        writer.write(stream, chunk)?;
    }
    Ok(())
}

#[cfg(unix)]
fn validate(file: &File, access: i32) -> io::Result<()> {
    let metadata = file.metadata()?;
    // SAFETY: borrowed File owns the descriptor; geteuid has no preconditions.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    let owner = unsafe { libc::geteuid() };
    if !metadata.is_file()
        || metadata.len() != SPOOL_BYTES
        || metadata.uid() != owner
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
        || flags < 0
        || flags & libc::O_ACCMODE != access
        || flags & libc::O_APPEND != 0
    {
        return Err(invalid("invalid log spool capability"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_sealed(file: &File, access: i32) -> io::Result<()> {
    let metadata = file.metadata()?;
    // F_GET_SEALS fails on ordinary files. F_SEAL_SEAL makes the set immutable:
    // neither side can later add F_SEAL_WRITE and stall a healthy producer.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
    if !metadata.is_file()
        || metadata.len() != SPOOL_BYTES
        || metadata.nlink() != 0
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o177 != 0
        || flags < 0
        || flags & libc::O_ACCMODE != access
        || flags & libc::O_APPEND != 0
        // Newer host policy may add F_SEAL_EXEC automatically. Accept that
        // strengthening without requiring a newer kernel for the ring itself.
        || (seals != SIZE_SEALS && seals != SIZE_SEALS | 0x0020)
    {
        return Err(invalid("invalid sealed log ring capability"));
    }
    Ok(())
}

fn validate_identity(file: &Backing, boot: &[u8; 16]) -> io::Result<()> {
    let mut header = [0; 32];
    file.read_exact_at(&mut header, 0)?;
    if &header[..8] != MAGIC || &header[8..24] != boot || header[24..] != [0; 8] {
        return Err(invalid("invalid log spool identity"));
    }
    Ok(())
}

fn slot_offset(sequence: u64) -> u64 {
    HEADER + ((sequence - 1) % SLOT_COUNT) * SLOT_SIZE
}

fn record_digest(sequence: u64, stream: u8, bytes: &[u8]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(sequence.to_le_bytes());
    digest.update([stream]);
    digest.update(bytes);
    digest.finalize().into()
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn sealed_ring_rejects_growth_shrink_and_added_seals() {
        let (file, reader) = prepare_sealed(&[9; 16]).unwrap();
        let fd = file.as_raw_fd();
        assert_eq!(
            file.set_len(SPOOL_BYTES + 1).unwrap_err().raw_os_error(),
            Some(libc::EPERM)
        );
        assert_eq!(
            file.set_len(0).unwrap_err().raw_os_error(),
            Some(libc::EPERM)
        );
        assert_eq!(
            file.write_at(b"x", SPOOL_BYTES).unwrap_err().raw_os_error(),
            Some(libc::EPERM)
        );
        // KEEP_SIZE must not permit allocating invisible storage beyond EOF.
        assert_eq!(
            unsafe { libc::fallocate(fd, libc::FALLOC_FL_KEEP_SIZE, SPOOL_BYTES as i64, 4096) },
            -1
        );
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
        assert_eq!(
            unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, libc::F_SEAL_WRITE) },
            -1
        );
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
        assert!(file.read_at(&mut [0; 1], 0).is_err());
        assert!(reader.file.write_at(b"x", 0).is_err());
        assert_eq!(file.metadata().unwrap().len(), SPOOL_BYTES);
        let mut writer = LogSpoolWriter::adopt_sealed(file).unwrap();
        writer.write(LogStream::Exec, b"still writable\n").unwrap();
        assert!(
            matches!(&reader.read_after(0).unwrap()[0], LogEntry::Data { bytes, .. } if bytes == b"still writable\n")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sealed_ring_rejects_regular_backing_wrong_boot_and_wrong_access() {
        let dir = tempfile::tempdir().unwrap();
        let ordinary = prepare(&dir.path().join(LOG_SPOOL_FILE), &[9; 16]).unwrap();
        assert!(LogSpoolWriter::adopt_sealed(ordinary).is_err());
        let (producer, reader) = prepare_sealed(&[9; 16]).unwrap();
        assert!(LogSpoolReader::adopt_sealed(reader.try_clone_file().unwrap(), &[8; 16]).is_err());
        assert!(LogSpoolWriter::adopt_sealed(reader.try_clone_file().unwrap()).is_err());
        assert!(LogSpoolReader::adopt_sealed(producer.try_clone().unwrap(), &[9; 16]).is_err());
        assert!(LogSpoolWriter::adopt(producer).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sealed_ring_requires_every_size_seal_and_refuses_write_disabling_seals() {
        for seals in [
            SIZE_SEALS & !libc::F_SEAL_GROW,
            SIZE_SEALS & !libc::F_SEAL_SHRINK,
            SIZE_SEALS & !libc::F_SEAL_SEAL,
            SIZE_SEALS | libc::F_SEAL_WRITE,
            SIZE_SEALS | libc::F_SEAL_FUTURE_WRITE,
        ] {
            let fd = unsafe {
                libc::memfd_create(
                    c"invalid-log-ring".as_ptr(),
                    libc::MFD_ALLOW_SEALING | libc::MFD_CLOEXEC,
                )
            };
            assert!(fd >= 0);
            let file = unsafe { File::from_raw_fd(fd) };
            assert_eq!(unsafe { libc::fchmod(fd, 0o600) }, 0);
            file.set_len(SPOOL_BYTES).unwrap();
            assert_eq!(unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) }, 0);
            let writer = OpenOptions::new()
                .write(true)
                .open(format!("/proc/self/fd/{fd}"))
                .unwrap();
            assert!(
                LogSpoolWriter::adopt_sealed(writer).is_err(),
                "seals {seals}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sealed_ring_retained_handle_survives_producer_exit_and_collector_replacement() {
        use std::os::unix::process::CommandExt;
        use std::process::Command;

        let (producer, reader) = prepare_sealed(&[9; 16]).unwrap();
        let retained = reader.try_clone_file().unwrap();
        drop(reader);
        let fd = producer.as_raw_fd();
        let mut child = Command::new(std::env::current_exe().unwrap());
        child.args([
            "--exact",
            "client::log_spool::tests::sealed_ring_producer_process",
            "--ignored",
        ]);
        child.env("MSB_TEST_SEALED_LOG_PRODUCER", "1");
        // Only async-signal-safe descriptor operations run between fork and exec.
        unsafe {
            child.pre_exec(move || {
                if libc::dup2(fd, LOG_SPOOL_FD) < 0
                    || libc::fcntl(LOG_SPOOL_FD, libc::F_SETFD, 0) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = child.spawn().unwrap();
        drop(producer);
        assert!(child.wait().unwrap().success());
        let replacement = LogSpoolReader::adopt_sealed(retained, &[9; 16]).unwrap();
        let entries = replacement.read_after(0).unwrap();
        assert!(matches!(entries[0], LogEntry::Gap { first: 1, last: 19 }));
        assert_eq!(entries.len(), SLOT_COUNT as usize + 1);
        assert!(
            matches!(entries.last().unwrap(), LogEntry::Data { sequence, .. } if *sequence == SLOT_COUNT + 19)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "launched by the descriptor inheritance test"]
    fn sealed_ring_producer_process() {
        assert_eq!(std::env::var("MSB_TEST_SEALED_LOG_PRODUCER").unwrap(), "1");
        // SAFETY: this isolated test child is explicitly given sole ownership of FD 91.
        let file = unsafe { File::from_raw_fd(LOG_SPOOL_FD) };
        let mut writer = LogSpoolWriter::adopt_sealed(file).unwrap();
        for _ in 0..SLOT_COUNT + 19 {
            writer.write(LogStream::Runtime, b"child record\n").unwrap();
        }
    }

    #[test]
    fn outage_overwrites_oldest_and_recovery_reports_exact_gap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LOG_SPOOL_FILE);
        let mut writer = LogSpoolWriter::adopt(prepare(&path, &[7; 16]).unwrap()).unwrap();
        for _ in 0..SLOT_COUNT + 19 {
            writer.write(LogStream::Exec, b"complete record\n").unwrap();
        }
        assert_eq!(path.metadata().unwrap().len(), SPOOL_BYTES);
        let reader = LogSpoolReader::open(&path, &[7; 16]).unwrap();
        let entries = reader.read_after(0).unwrap();
        assert!(matches!(entries[0], LogEntry::Gap { first: 1, last: 19 }));
        assert_eq!(entries.len(), SLOT_COUNT as usize + 1);
        assert!(reader.read_after(SLOT_COUNT + 19).unwrap().is_empty());
        writer.write(LogStream::Kernel, b"resumed\n").unwrap();
        assert!(
            matches!(&reader.read_after(SLOT_COUNT + 19).unwrap()[0], LogEntry::Data { bytes, .. } if bytes == b"resumed\n")
        );
    }

    #[test]
    fn wrong_identity_and_read_write_capabilities_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LOG_SPOOL_FILE);
        drop(prepare(&path, &[7; 16]).unwrap());
        assert!(LogSpoolReader::open(&path, &[8; 16]).is_err());
        assert!(
            LogSpoolWriter::adopt(
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(path)
                    .unwrap()
            )
            .is_err()
        );
    }

    #[test]
    fn corruption_is_a_gap_not_unbounded_allocation_or_mixed_output() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LOG_SPOOL_FILE);
        let mut writer = LogSpoolWriter::adopt(prepare(&path, &[7; 16]).unwrap()).unwrap();
        writer.write(LogStream::Runtime, b"original").unwrap();
        writer
            .file
            .write_all_at(&u32::MAX.to_le_bytes(), slot_offset(1) + 12)
            .unwrap();
        let entries = LogSpoolReader::open(&path, &[7; 16])
            .unwrap()
            .read_after(0)
            .unwrap();
        assert!(matches!(entries[0], LogEntry::Gap { first: 1, last: 1 }));
        assert!(
            writer
                .write(LogStream::Runtime, &vec![0; MAX_PAYLOAD + 1])
                .is_err()
        );
        assert_eq!(path.metadata().unwrap().len(), SPOOL_BYTES);
    }

    #[test]
    fn producer_cannot_read_and_reader_rejects_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LOG_SPOOL_FILE);
        let file = prepare(&path, &[7; 16]).unwrap();
        assert!(file.read_exact_at(&mut [0; 8], 0).is_err());
        let link = dir.path().join("alias");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(LogSpoolReader::open(&link, &[7; 16]).is_err());
    }

    #[test]
    fn torn_publication_is_retried_without_advancing_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LOG_SPOOL_FILE);
        let mut writer = LogSpoolWriter::adopt(prepare(&path, &[7; 16]).unwrap()).unwrap();
        writer.write(LogStream::Runtime, b"one").unwrap();
        writer.file.write_all_at(&2_u64.to_le_bytes(), 32).unwrap();
        let reader = LogSpoolReader::open(&path, &[7; 16]).unwrap();
        assert!(reader.read_after(0).unwrap().is_empty());
        writer.write(LogStream::Runtime, b"two").unwrap();
        assert_eq!(reader.read_after(0).unwrap().len(), 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn terminal_ring_detects_interrupted_attempt_and_commit() {
        let (producer, reader) = prepare_sealed(&[5; 16]).unwrap();
        let mut writer = LogSpoolWriter::adopt_sealed(producer).unwrap();
        assert!(reader.terminal_publication_complete().unwrap());
        writer.write(LogStream::Runtime, b"complete").unwrap();
        assert!(reader.terminal_publication_complete().unwrap());
        // Death while publishing the attempted sequence, before touching data.
        writer.file.write_all_at(&2_u64.to_le_bytes(), 48).unwrap();
        assert!(!reader.terminal_publication_complete().unwrap());
        writer
            .file
            .write_all_at(&(!2_u64).to_le_bytes(), 56)
            .unwrap();
        assert!(!reader.terminal_publication_complete().unwrap());
        // Death during commit must not turn read_after's retry into silent EOF.
        writer.file.write_all_at(&2_u64.to_le_bytes(), 32).unwrap();
        assert!(reader.read_after(0).unwrap().is_empty());
        assert!(!reader.terminal_publication_complete().unwrap());
        writer
            .write(LogStream::Runtime, b"completed second attempt")
            .unwrap();
        assert!(reader.terminal_publication_complete().unwrap());
    }

    #[test]
    fn concurrent_overwrite_never_returns_mixed_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LOG_SPOOL_FILE);
        let mut writer = LogSpoolWriter::adopt(prepare(&path, &[7; 16]).unwrap()).unwrap();
        let reader = LogSpoolReader::open(&path, &[7; 16]).unwrap();
        let producer = std::thread::spawn(move || {
            for sequence in 1..=4096_u64 {
                writer
                    .write(LogStream::Runtime, &sequence.to_le_bytes().repeat(128))
                    .unwrap();
            }
        });
        let mut cursor = 0;
        while !producer.is_finished() || cursor < 4096 {
            for entry in reader.read_after(cursor).unwrap() {
                match entry {
                    LogEntry::Data {
                        sequence, bytes, ..
                    } => {
                        assert_eq!(bytes, sequence.to_le_bytes().repeat(128));
                        cursor = sequence;
                    }
                    LogEntry::Gap { last, .. } => cursor = last,
                }
            }
            std::thread::yield_now();
        }
        producer.join().unwrap();
        assert_eq!(path.metadata().unwrap().len(), SPOOL_BYTES);
    }
}
