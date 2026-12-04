//! Private local-branch backing identity; no cache path is opened by the receiving runtime.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{LocalMemory, LocalMemoryPin};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// The enforcing launcher must rebind disk handles through a read-only private mount.
/// A read-only descriptor on the original host mount alone does not make that inode immutable.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreparedBranchMemoryKind {
    /// Independent host-owned named backing, with an inherited eviction pin.
    Disk,
    /// Size- and write-sealed anonymous backing with durable host-owned accounting.
    Sealed,
}

/// Exact, host-selected descriptor95 identity in the private prepared launch contract.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedBranchMemoryDescriptor {
    /// Complete branch metadata binding, including geometry, generation and reservation.
    pub memory_digest: [u8; 32],
    /// Backing strategy; confinement requirements differ for disk and anonymous memory.
    pub kind: PreparedBranchMemoryKind,
    /// Exact filesystem device of the pinned backing.
    pub device: u64,
    /// Exact inode, retained by the inherited descriptor across admission.
    pub inode: u64,
    /// Exact native memory mapping aperture in bytes.
    pub length: u64,
}

/// A retained backing, not permission to reopen its metadata pathname.
#[derive(Debug)]
pub struct PreparedBranchMemory {
    descriptor: PreparedBranchMemoryDescriptor,
    file: File,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl PreparedBranchMemory {
    /// Preserve the host's existing pin rather than reacquiring a runtime-global cache lock.
    pub fn from_pin(pin: &LocalMemoryPin) -> io::Result<Self> {
        let memory = pin.memory();
        if memory.memfd_lease.is_some() {
            return Err(invalid(
                "legacy anonymous RAM needs its direct accounting contract",
            ));
        }
        let metadata = pin.file().metadata()?;
        let kind = if memory.supervised_reservation.is_some() {
            PreparedBranchMemoryKind::Sealed
        } else {
            PreparedBranchMemoryKind::Disk
        };
        let value = Self::adopt(
            PreparedBranchMemoryDescriptor {
                memory_digest: memory_digest(memory)?,
                kind,
                device: metadata.dev(),
                inode: metadata.ino(),
                length: memory.length()?,
            },
            match kind {
                PreparedBranchMemoryKind::Disk => pin.file().try_clone()?,
                PreparedBranchMemoryKind::Sealed => {
                    crate::memory_handoff::readonly(pin.file(), metadata.len())?
                }
            },
        )?;
        value.validate_memory(memory)?;
        Ok(value)
    }

    /// Adopt only an exact read-only inherited object. This does not attest a jail's mounts.
    pub fn adopt(descriptor: PreparedBranchMemoryDescriptor, file: File) -> io::Result<Self> {
        let value = Self { descriptor, file };
        value.validate_file()?;
        Ok(value)
    }

    /// Non-secret private launch metadata.
    pub fn descriptor(&self) -> &PreparedBranchMemoryDescriptor {
        &self.descriptor
    }

    /// Read-only backing retained through launch and independently by the receiving runtime.
    pub fn file(&self) -> &File {
        &self.file
    }

    /// Bind to the independently decoded child closure without reading a cache or lease path.
    #[cfg(any(feature = "runner", test))]
    pub(crate) fn into_pin(self, memory: &LocalMemory) -> io::Result<LocalMemoryPin> {
        self.validate_memory(memory)?;
        Ok(memory.pin_prepared(self.file))
    }

    fn validate_memory(&self, memory: &LocalMemory) -> io::Result<()> {
        if memory.memfd_lease.is_some()
            || memory_digest(memory)? != self.descriptor.memory_digest
            || memory.length()? != self.descriptor.length
            || (memory.supervised_reservation.is_some()
                != (self.descriptor.kind == PreparedBranchMemoryKind::Sealed))
            || (memory.supervised_reservation.is_some() && !memory.path.as_os_str().is_empty())
        {
            return Err(invalid(
                "prepared branch memory differs from its captured metadata",
            ));
        }
        self.validate_file()
    }

    fn validate_file(&self) -> io::Result<()> {
        let metadata = self.file.metadata()?;
        let flags = unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_GETFL) };
        if !metadata.is_file()
            || self.descriptor.length == 0
            || self.descriptor.memory_digest == [0; 32]
            || (metadata.dev(), metadata.ino(), metadata.len())
                != (
                    self.descriptor.device,
                    self.descriptor.inode,
                    self.descriptor.length,
                )
            || flags < 0
            || flags & libc::O_ACCMODE != libc::O_RDONLY
            || flags & libc::O_PATH != 0
        {
            return Err(invalid("invalid prepared branch memory capability"));
        }
        match self.descriptor.kind {
            PreparedBranchMemoryKind::Sealed => {
                let required = libc::F_SEAL_WRITE
                    | libc::F_SEAL_GROW
                    | libc::F_SEAL_SHRINK
                    | libc::F_SEAL_SEAL;
                let seals = unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_GET_SEALS) };
                if seals < 0 || seals & required != required {
                    return Err(invalid("prepared anonymous branch memory is not immutable"));
                }
            }
            PreparedBranchMemoryKind::Disk => {
                if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o277 != 0 {
                    return Err(invalid(
                        "prepared named branch memory is not private read-only backing",
                    ));
                }
            }
        }
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn memory_digest(memory: &LocalMemory) -> io::Result<[u8; 32]> {
    let bytes = microsandbox_protocol::wire::encode(memory).map_err(io::Error::other)?;
    let mut digest = Sha256::new();
    digest.update(b"msb-prepared-branch-memory-v1\0");
    digest.update(bytes);
    Ok(digest.finalize().into())
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::super::CachedMemoryRegion;
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn memory(path: std::path::PathBuf) -> LocalMemory {
        LocalMemory {
            path,
            memfd_lease: None,
            supervised_reservation: None,
            regions: vec![CachedMemoryRegion {
                guest_address: 0,
                file_offset: 0,
                length: 4096,
            }],
            generation: 1,
            topology: 2,
        }
    }

    #[test]
    fn named_backing_survives_unavailable_host_cache_path_without_reopening() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("captured.ram");
        std::fs::write(&path, vec![17; 4096]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let memory = memory(path.clone());
        let pin = memory.pin_prepared(File::open(&path).unwrap());
        let prepared = PreparedBranchMemory::from_pin(&pin).unwrap();
        let descriptor = prepared.descriptor().clone();
        let file = prepared.file().try_clone().unwrap();
        std::fs::remove_file(path).unwrap();
        let pin = PreparedBranchMemory::adopt(descriptor, file)
            .unwrap()
            .into_pin(&memory)
            .unwrap();
        let mut bytes = [0; 8];
        std::os::unix::fs::FileExt::read_exact_at(pin.file(), &mut bytes, 0).unwrap();
        assert_eq!(bytes, [17; 8]);
    }

    #[test]
    fn descriptor_substitution_and_changed_geometry_fail_closed() {
        let file = tempfile::NamedTempFile::new().unwrap();
        file.as_file().set_len(4096).unwrap();
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o400))
            .unwrap();
        let metadata = memory(file.path().into());
        let pin = metadata.pin_prepared(File::open(file.path()).unwrap());
        let prepared = PreparedBranchMemory::from_pin(&pin).unwrap();
        let mut descriptor = prepared.descriptor().clone();
        descriptor.inode += 1;
        assert!(
            PreparedBranchMemory::adopt(descriptor, prepared.file().try_clone().unwrap()).is_err()
        );
        assert!(
            PreparedBranchMemory::adopt(
                prepared.descriptor().clone(),
                file.as_file().try_clone().unwrap()
            )
            .is_err()
        );
        let mut changed = metadata.clone();
        changed.regions[0].guest_address = 4096;
        assert!(prepared.into_pin(&changed).is_err());
    }

    #[test]
    fn supervised_sealed_backing_uses_descriptor_flag_without_a_legacy_lease() {
        let writable = crate::memory_handoff::create_bounded(4096).unwrap();
        let file = crate::memory_handoff::seal(&writable).unwrap();
        let mut metadata = memory(std::path::PathBuf::new());
        assert!(!metadata.has_descriptor_backing());
        metadata.supervised_reservation = Some(super::super::MemoryReservationIdentity {
            lineage: [1; 16],
            boot: [2; 16],
            grant: [3; 16],
        });
        assert!(metadata.has_descriptor_backing());
        let pin = metadata.pin_backing(Some(&file)).unwrap();
        let prepared = PreparedBranchMemory::from_pin(&pin).unwrap();
        assert_eq!(prepared.descriptor().kind, PreparedBranchMemoryKind::Sealed);
        assert!(prepared.into_pin(&metadata).is_ok());
        let mut legacy = metadata;
        legacy.supervised_reservation = None;
        legacy.memfd_lease = Some("/not-runtime-authority/legacy.lease".into());
        assert!(legacy.has_descriptor_backing());
    }
}
