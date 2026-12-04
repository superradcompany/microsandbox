//! Per-boot, unnamed file mapping. Only the host opens paths. A producer gets a
//! section with map rights, not a file handle, section-extension rights or a path.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU8, Ordering, fence};

use windows_sys::Win32::Foundation::DuplicateHandle;
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    GetFileInformationByHandle, WRITE_DAC,
};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_READ, FILE_MAP_WRITE, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile,
    PAGE_READONLY, PAGE_READWRITE, SECTION_MAP_READ, SECTION_MAP_WRITE, UnmapViewOfFile,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use super::log_spool::{LOG_SPOOL_FILE, SPOOL_BYTES};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Host-recorded identity, independent of the producer-writable spool contents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SpoolIdentity {
    volume: u32,
    index: u64,
}

/// Launcher's reduced-rights section and the identity to retain for recovery.
pub struct PreparedLogMapping {
    /// The only spool handle intended to be duplicated into the new VM process.
    pub section: OwnedHandle,
    /// Host-side identity; never infer it from a currently writable mapping.
    pub identity: SpoolIdentity,
}

pub(super) struct View {
    base: NonNull<AtomicU8>,
    writable: bool,
}

// SAFETY: the address stays mapped until Drop, and accesses to possibly
// concurrently changing bytes use atomic operations, never Rust slice references.
unsafe impl Send for View {}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl PreparedLogMapping {
    /// Create exclusively in an already-private boot directory. Never repair,
    /// reset or adopt an existing file, even when a previous launch failed.
    pub fn create(directory: &Path, boot: &[u8; 16]) -> io::Result<Self> {
        if *boot == [0; 16] || directory.file_name() != Some(hex::encode(boot).as_ref()) {
            return Err(io::Error::other("invalid Windows log boot directory"));
        }
        let _parent = crate::checkpoint::migration::pin_spool_parent(directory)?;
        let mut file = OpenOptions::new()
            .write(true)
            .access_mode(FILE_GENERIC_READ | FILE_GENERIC_WRITE | WRITE_DAC)
            .create_new(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(directory.join(LOG_SPOOL_FILE))?;
        microsandbox_utils::private_file::harden(&file, false)?;
        let identity = inspect(&file, 0)?;
        file.set_len(SPOOL_BYTES)?;
        let mut header = [0; 64];
        header[..8].copy_from_slice(b"MSBLOG01");
        header[8..24].copy_from_slice(boot);
        file.write_all(&header)?;
        file.sync_all()?;
        let full = section(&file, true)?;
        // Separate, host-only evidence. A producer controls every byte in its
        // mapping, so an in-band boot ID alone cannot authenticate a recovery path.
        let evidence = directory.join("logs.identity");
        let mut manifest = OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(FILE_GENERIC_READ | FILE_GENERIC_WRITE | WRITE_DAC)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&evidence)?;
        microsandbox_utils::private_file::harden(&manifest, false)?;
        inspect(&manifest, 0)?;
        manifest.write_all(b"MSBLGID1")?;
        manifest.write_all(boot)?;
        manifest.write_all(&identity.volume.to_le_bytes())?;
        manifest.write_all(&identity.index.to_le_bytes())?;
        manifest.sync_all()?;
        let mut limited = std::ptr::null_mut();
        // Remove SECTION_EXTEND_SIZE before handing the section to the launcher.
        let process = unsafe { GetCurrentProcess() };
        if unsafe {
            DuplicateHandle(
                process,
                full.as_raw_handle(),
                process,
                &mut limited,
                SECTION_MAP_READ | SECTION_MAP_WRITE,
                0,
                0,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            section: unsafe { OwnedHandle::from_raw_handle(limited) },
            identity,
        })
    }
}

impl SpoolIdentity {
    /// Read only the independently recorded identity of the catalog-selected boot.
    pub fn load(directory: &Path, boot: &[u8; 16]) -> io::Result<Self> {
        let _parent = crate::checkpoint::migration::pin_spool_parent(directory)?;
        let mut evidence = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(directory.join("logs.identity"))?;
        microsandbox_utils::private_file::verify(&evidence)?;
        inspect(&evidence, 36)?;
        let mut record = [0u8; 36];
        evidence.read_exact(&mut record)?;
        if &record[..8] != b"MSBLGID1" || &record[8..24] != boot {
            return Err(io::Error::other("invalid Windows spool identity record"));
        }
        Ok(Self {
            volume: u32::from_le_bytes(record[24..28].try_into().unwrap()),
            index: u64::from_le_bytes(record[28..36].try_into().unwrap()),
        })
    }
}

impl View {
    pub(super) fn from_writer(handle: OwnedHandle) -> io::Result<Self> {
        Self::map(&handle, true)
    }

    pub(super) fn recover(directory: &Path, expected: SpoolIdentity) -> io::Result<Self> {
        let _parent = crate::checkpoint::migration::pin_spool_parent(directory)?;
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(directory.join(LOG_SPOOL_FILE))?;
        microsandbox_utils::private_file::verify(&file)?;
        if inspect(&file, SPOOL_BYTES)? != expected {
            return Err(io::Error::other("Windows log spool file identity changed"));
        }
        Self::map(&section(&file, false)?, false)
    }

    fn map(handle: &OwnedHandle, writable: bool) -> io::Result<Self> {
        let address = unsafe {
            MapViewOfFile(
                handle.as_raw_handle(),
                if writable {
                    FILE_MAP_WRITE
                } else {
                    FILE_MAP_READ
                },
                0,
                0,
                SPOOL_BYTES as usize,
            )
        };
        let base = NonNull::new(address.Value.cast()).ok_or_else(io::Error::last_os_error)?;
        Ok(Self { base, writable })
    }

    fn range(&self, offset: u64, length: usize) -> io::Result<usize> {
        let offset = usize::try_from(offset).map_err(io::Error::other)?;
        if offset
            .checked_add(length)
            .is_none_or(|end| end > SPOOL_BYTES as usize)
        {
            return Err(io::Error::other("log access exceeds the fixed spool"));
        }
        Ok(offset)
    }

    pub(super) fn write_all_at(&self, bytes: &[u8], offset: u64) -> io::Result<()> {
        if !self.writable {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let start = self.range(offset, bytes.len())?;
        // Keep invalidation, payload, checksum and publication ordered, while
        // avoiding a locked instruction or a kernel transition per payload byte.
        fence(Ordering::SeqCst);
        for (i, &byte) in bytes.iter().enumerate() {
            unsafe { self.base.as_ptr().add(start + i).as_ref().unwrap() }
                .store(byte, Ordering::Relaxed);
        }
        fence(Ordering::SeqCst);
        Ok(())
    }

    pub(super) fn read_exact_at(&self, bytes: &mut [u8], offset: u64) -> io::Result<()> {
        let start = self.range(offset, bytes.len())?;
        fence(Ordering::SeqCst);
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = unsafe { self.base.as_ptr().add(start + i).as_ref().unwrap() }
                .load(Ordering::Relaxed);
        }
        fence(Ordering::SeqCst);
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for View {
    fn drop(&mut self) {
        unsafe {
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.base.as_ptr().cast(),
            })
        };
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(super) fn verify_leaf(file: &File) -> io::Result<()> {
    microsandbox_utils::private_file::verify(file)?;
    inspect(file, file.metadata()?.len()).map(|_| ())
}

fn inspect(file: &File, size: u64) -> io::Result<SpoolIdentity> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    if !file.metadata()?.is_file()
        || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || info.nNumberOfLinks != 1
        || index == 0
        || file.metadata()?.len() != size
    {
        return Err(io::Error::other("invalid or aliased Windows log spool"));
    }
    Ok(SpoolIdentity {
        volume: info.dwVolumeSerialNumber,
        index,
    })
}

fn section(file: &File, writable: bool) -> io::Result<OwnedHandle> {
    // Zero length uses the existing EOF; a name is deliberately never supplied.
    let raw = unsafe {
        CreateFileMappingW(
            file.as_raw_handle(),
            std::ptr::null(),
            if writable {
                PAGE_READWRITE
            } else {
                PAGE_READONLY
            },
            0,
            0,
            std::ptr::null(),
        )
    };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log_spool::{LogEntry, LogSpoolReader, LogSpoolWriter, LogStream};
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;

    #[test]
    fn windows_log_mapping_reopens_after_last_handle_closes() {
        let boot = [0x51; 16];
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join(hex::encode(boot));
        std::fs::create_dir(&dir).unwrap();
        let parent = OpenOptions::new()
            .access_mode(FILE_GENERIC_READ | WRITE_DAC)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&dir)
            .unwrap();
        microsandbox_utils::private_file::harden(&parent, true).unwrap();
        drop(parent);
        let PreparedLogMapping { section, identity } =
            PreparedLogMapping::create(&dir, &boot).unwrap();
        let mut producer = LogSpoolWriter::from_section(section, &boot).unwrap();
        producer.write(LogStream::Exec, b"before restart").unwrap();
        let reader = LogSpoolReader::recover_windows(&dir, &boot, identity).unwrap();
        assert!(
            matches!(&reader.read_after(0).unwrap()[..], [LogEntry::Data { sequence: 1, bytes, .. }] if bytes == b"before restart")
        );
        drop(reader);
        producer.write(LogStream::Exec, b"during restart").unwrap();
        drop(producer);
        let reader = LogSpoolReader::recover_windows(&dir, &boot, identity).unwrap();
        assert!(
            matches!(&reader.read_after(1).unwrap()[..], [LogEntry::Data { sequence: 2, bytes, .. }] if bytes == b"during restart")
        );
        assert!(LogSpoolReader::recover_windows(&dir, &[2; 16], identity).is_err());
        assert!(
            LogSpoolReader::recover_windows(
                &dir,
                &boot,
                SpoolIdentity {
                    index: identity.index ^ 1,
                    ..identity
                }
            )
            .is_err()
        );
        assert!(PreparedLogMapping::create(&dir, &boot).is_err());
        assert_eq!(
            std::fs::metadata(dir.join(LOG_SPOOL_FILE)).unwrap().len(),
            SPOOL_BYTES
        );
    }
}
