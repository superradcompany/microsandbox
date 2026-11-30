//! Fixed-extent persistent state. Linux writers retain a mapping, never a file
//! descriptor. The eventual jail must also exclude backing paths/map-files
//! reopening; using this container outside that boundary is not confinement.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};

use sha2::{Digest, Sha256};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

pub(crate) const PREFIX: usize = 4096;
const MAGIC: &[u8; 8] = b"MSBMAP01";
const SLOT_SIZE: usize = 48;
const ATTEMPT: usize = 128;
const DOMAIN: &[u8] = b"msb-bounded-state-cursor-v1\0";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[cfg(all(target_os = "linux", feature = "runner"))]
pub(crate) struct MappedState {
    mapping: memmap2::MmapMut,
    capacity: usize,
    length: usize,
    generation: u64,
    poisoned: bool,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

#[cfg(all(target_os = "linux", feature = "runner"))]
impl MappedState {
    /// Adopt host-preallocated storage in trusted bootstrap, then close the backing handle.
    /// Empty or previously written files are refused, never initialized or truncated here.
    pub(crate) fn new(file: File, capacity: usize) -> io::Result<Self> {
        validate_prepared(&file, capacity)?;
        let length = PREFIX.checked_add(capacity).ok_or_else(invalid)?;
        // SAFETY: trusted host preparation fixed the admitted extent. The host must not
        // truncate/reuse it while this runtime survives; confinement removes reopen paths.
        let mapping = unsafe { memmap2::MmapOptions::new().len(length).map_mut(&file)? };
        drop(file);
        Ok(Self {
            mapping,
            capacity,
            length: 0,
            generation: 1,
            poisoned: false,
        })
    }

    /// Persist the data before committing its logical extent. Alternating
    /// checksummed cursors preserve the previous prefix after a torn commit.
    /// The attempted-generation marker makes an interrupted write explicit.
    pub(crate) fn write_record(&mut self, offset: usize, parts: &[&[u8]]) -> io::Result<()> {
        if self.poisoned || offset > self.length {
            return Err(invalid());
        }
        let length = parts
            .iter()
            .try_fold(offset, |n, part| n.checked_add(part.len()))
            .ok_or_else(invalid)?;
        if length > self.capacity {
            return Err(invalid());
        }
        let generation = self.generation.checked_add(1).ok_or_else(invalid)?;
        // Once any persistence step fails, do not reuse the cursor generation
        // or append beyond uncertain evidence. Recovery remains host-owned.
        self.poisoned = true;
        self.mapping[ATTEMPT..ATTEMPT + 8].copy_from_slice(&generation.to_be_bytes());
        self.mapping[ATTEMPT + 8..ATTEMPT + 16].copy_from_slice(&(!generation).to_be_bytes());
        self.mapping.flush_range(0, PREFIX)?;
        let mut position = PREFIX + offset;
        for part in parts {
            self.mapping[position..position + part.len()].copy_from_slice(part);
            position += part.len();
        }
        if length > offset {
            self.mapping.flush_range(PREFIX + offset, length - offset)?;
        }
        let slot = 32 + generation as usize % 2 * SLOT_SIZE;
        self.mapping[slot..slot + SLOT_SIZE].copy_from_slice(&cursor(generation, length));
        self.mapping.flush_range(0, PREFIX)?;
        self.length = length;
        self.generation = generation;
        self.poisoned = false;
        Ok(())
    }

    pub(crate) fn read_exact_at(&self, offset: usize, bytes: &mut [u8]) -> io::Result<()> {
        let end = offset.checked_add(bytes.len()).ok_or_else(invalid)?;
        if end > self.length {
            return Err(invalid());
        }
        bytes.copy_from_slice(&self.mapping[PREFIX + offset..PREFIX + end]);
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Host-only allocation. Never called by the runtime's state writer. Every failure leaves
/// this boot unlaunchable; do not retry against the partially initialized file.
#[cfg(target_os = "linux")]
pub(crate) fn prepare(file: &File, capacity: usize) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::FileExt;

    if file.metadata()?.len() != 0 || capacity == 0 {
        return Err(invalid());
    }
    let size: libc::off_t = PREFIX
        .checked_add(capacity)
        .ok_or_else(invalid)?
        .try_into()
        .map_err(|_| invalid())?;
    if unsafe { libc::fallocate(file.as_raw_fd(), 0, 0, size) } != 0 {
        return Err(io::Error::last_os_error());
    }
    file.set_len(size as u64)?;
    file.write_all_at(&initial_header(capacity), 0)?;
    file.sync_all()
}

/// Strict empty-generation admission. Existing receipts, partial initialization and extent
/// changes are not a new boot, even if some other committed cursor could be recovered.
#[cfg(target_os = "linux")]
pub(crate) fn validate_prepared(file: &File, capacity: usize) -> io::Result<()> {
    use std::os::unix::fs::FileExt;

    if capacity == 0 || file.metadata()?.len() != (PREFIX + capacity) as u64 {
        return Err(invalid());
    }
    let mut header = [0; PREFIX];
    file.read_exact_at(&mut header, 0)?;
    if header != initial_header(capacity) {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn initial_header(capacity: usize) -> [u8; PREFIX] {
    let mut header = [0; PREFIX];
    header[..8].copy_from_slice(MAGIC);
    header[8..16].copy_from_slice(&(capacity as u64).to_be_bytes());
    header[32 + SLOT_SIZE..32 + 2 * SLOT_SIZE].copy_from_slice(&cursor(1, 0));
    header
}

fn cursor(generation: u64, length: usize) -> [u8; SLOT_SIZE] {
    let mut bytes = [0; SLOT_SIZE];
    bytes[..8].copy_from_slice(&generation.to_be_bytes());
    bytes[8..16].copy_from_slice(&(length as u64).to_be_bytes());
    let mut digest = Sha256::new();
    digest.update(DOMAIN);
    digest.update(&bytes[..16]);
    bytes[16..].copy_from_slice(&digest.finalize());
    bytes
}

/// Read only the committed logical prefix, never the entire reserved extent.
/// `None` means the legacy non-container format; malformed containers are errors,
/// not permission to retry parsing them as legacy state.
pub(crate) fn read_committed(
    file: &mut File,
    capacity: usize,
) -> io::Result<Option<(Vec<u8>, bool)>> {
    let size = file.metadata()?.len();
    file.seek(SeekFrom::Start(0))?;
    if size < 8 {
        return Ok(None);
    }
    let mut magic = [0; 8];
    file.read_exact(&mut magic)?;
    // The worker uses direct I/O. Its physical extent has sector padding, but the header
    // and both cursors are still bounded by exactly the original logical capacity.
    let logical = PREFIX.checked_add(capacity).ok_or_else(invalid)?;
    let extent = match &magic {
        b"MSBDIO01" => logical
            .checked_next_multiple_of(PREFIX)
            .ok_or_else(invalid)?,
        m if m == MAGIC => logical,
        _ => return Ok(None),
    };
    if size != extent as u64 {
        return Err(invalid());
    }
    let mut header = [0; PREFIX];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut header)?;
    if u64::from_be_bytes(header[8..16].try_into().unwrap()) != capacity as u64
        || header[16..32] != [0; 16]
        || header[144..].iter().any(|byte| *byte != 0)
    {
        return Err(invalid());
    }
    let mut selected = None;
    for slot in 0..2 {
        let bytes = &header[32 + slot * SLOT_SIZE..32 + (slot + 1) * SLOT_SIZE];
        let generation = u64::from_be_bytes(bytes[..8].try_into().unwrap());
        let length = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
        if generation != 0
            && generation % 2 == slot as u64
            && length <= capacity as u64
            && bytes == cursor(generation, length as usize)
            && selected.is_none_or(|(prior, _)| generation > prior)
        {
            selected = Some((generation, length as usize));
        }
    }
    let (generation, length) = selected.ok_or_else(invalid)?;
    let attempt = u64::from_be_bytes(header[ATTEMPT..ATTEMPT + 8].try_into().unwrap());
    let inverse = u64::from_be_bytes(header[ATTEMPT + 8..ATTEMPT + 16].try_into().unwrap());
    let incomplete = if attempt == 0 && inverse == 0 {
        generation != 1
    } else {
        attempt != !inverse || attempt != generation
    };
    let mut bytes = vec![0; length];
    file.seek(SeekFrom::Start(PREFIX as u64))?;
    file.read_exact(&mut bytes)?;
    Ok(Some((bytes, incomplete)))
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid bounded runtime state")
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, target_os = "linux", feature = "runner"))]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    use std::time::{Duration, Instant};

    #[test]
    fn mapping_closes_the_backing_handle_and_never_expands_the_extent() {
        let file = tempfile::tempfile().unwrap();
        let mut host_reader = file.try_clone().unwrap();
        let fd = file.as_raw_fd();
        prepare(&file, 16).unwrap();
        let mut state = MappedState::new(file, 16).unwrap();
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFD) }, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EBADF));
        state.write_record(0, &[b"accepted"]).unwrap();
        state.write_record(8, &[b"result"]).unwrap();
        assert!(state.write_record(14, &[b"too big"]).is_err());
        assert_eq!(host_reader.metadata().unwrap().len(), (PREFIX + 16) as u64);
        assert_eq!(
            read_committed(&mut host_reader, 16).unwrap().unwrap(),
            (b"acceptedresult".to_vec(), false)
        );
    }

    #[test]
    fn torn_cursor_keeps_the_previous_journal_prefix_and_marks_the_attempt() {
        let file = tempfile::tempfile().unwrap();
        let mut reader = file.try_clone().unwrap();
        prepare(&file, 128).unwrap();
        let mut state = MappedState::new(file, 128).unwrap();
        state.write_record(0, &[b"accepted"]).unwrap();
        state.mapping[ATTEMPT..ATTEMPT + 8].copy_from_slice(&3_u64.to_be_bytes());
        state.mapping[ATTEMPT + 8..ATTEMPT + 16].copy_from_slice(&(!3_u64).to_be_bytes());
        state.mapping[PREFIX + 8..PREFIX + 14].copy_from_slice(b"result");
        // The next slot's checksum never becomes valid. The previous immutable
        // prefix remains recoverable, but no response is invented for the tail.
        state.mapping[80..88].copy_from_slice(&3_u64.to_be_bytes());
        state.mapping.flush().unwrap();
        assert_eq!(
            read_committed(&mut reader, 128).unwrap().unwrap(),
            (b"accepted".to_vec(), true)
        );
        state.mapping[32] ^= 1;
        state.mapping.flush().unwrap();
        assert!(read_committed(&mut reader, 128).is_err());
    }

    #[test]
    fn committed_bytes_survive_writer_sigkill_without_a_retained_file_handle() {
        const CHILD: &str = "MSB_TEST_MAPPED_STATE_CRASH_DIRECTORY";
        if let Some(directory) = std::env::var_os(CHILD) {
            let directory = std::path::PathBuf::from(directory);
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(directory.join("journal"))
                .unwrap();
            prepare(&file, 128).unwrap();
            let mut state = MappedState::new(file, 128).unwrap();
            state.write_record(0, &[b"durable-receipt"]).unwrap();
            std::fs::write(directory.join("ready"), b"ready").unwrap();
            loop {
                std::thread::park();
            }
        }
        let directory = tempfile::tempdir().unwrap();
        let name = format!(
            "{}::committed_bytes_survive_writer_sigkill_without_a_retained_file_handle",
            module_path!().split_once("::").unwrap().1
        );
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name])
            .env(CHILD, directory.path())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let ready = loop {
            if directory.path().join("ready").exists() {
                break true;
            }
            if child.try_wait().unwrap().is_some() || Instant::now() >= deadline {
                break false;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        // Always reap the exact child before assertions, including timeout.
        let _ = child.kill();
        child.wait().unwrap();
        assert!(ready, "writer did not acknowledge persistence");
        let mut file = File::open(directory.path().join("journal")).unwrap();
        assert_eq!(
            read_committed(&mut file, 128).unwrap().unwrap(),
            (b"durable-receipt".to_vec(), false)
        );
    }
}
