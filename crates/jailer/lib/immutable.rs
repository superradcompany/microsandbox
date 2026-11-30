//! Byte-level admission for immutable launch inputs, after exact descriptor-set validation.
//!
//! Read-only handles and mounts do not prevent writes through another alias. Require complete
//! kernel seals or (for runtime bundle members only) fs-verity before observing lengths or hashing.

use std::os::fd::BorrowedFd;

#[cfg(target_os = "linux")]
use std::fs::File;
#[cfg(target_os = "linux")]
use std::os::fd::{AsFd, AsRawFd};
#[cfg(target_os = "linux")]
use std::os::unix::fs::FileExt;

#[cfg(target_os = "linux")]
use sha2::{Digest, Sha256};

use crate::{AdmissionError, PlannedDescriptor};
#[cfg(target_os = "linux")]
use crate::{CapabilityPurpose, DescriptorKind};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Aggregate byte-verification budget for immutable inputs in one launch (4 GiB).
///
/// This bounds hashing work, not an allocation: verification uses one fixed 64 KiB buffer. The
/// supervisor must additionally bound simultaneous preparations and pinned bundle storage.
pub const MAX_IMMUTABLE_BYTES: u64 = 4 * 1024 * 1024 * 1024;

#[cfg(target_os = "linux")]
const REQUIRED_SEALS: libc::c_int =
    libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Only called after the plan and exact descriptor set/type/access/identity checks succeed.
#[cfg(target_os = "linux")]
pub(crate) fn validate_immutable_contents(
    descriptors: &[PlannedDescriptor],
    received: &[(u16, BorrowedFd<'_>)],
) -> Result<(), AdmissionError> {
    let mut total = 0_u64;
    let mut inputs = Vec::new();
    // Check every immutable object's kernel protection and aggregate length before reading content.
    // Otherwise an oversized or mutable later member could force expensive, pointless hashing.
    for entry in descriptors {
        let Some(digest) = entry.digest else {
            continue;
        };
        let (_, fd) = received
            .iter()
            .find(|(slot, _)| *slot == entry.grant.slot)
            .ok_or(AdmissionError::DescriptorSet)?;
        let file = File::from(fd.try_clone_to_owned().map_err(|_| AdmissionError::Io)?);
        let length = immutable_length(&file, entry.purpose)?;
        // A producer could resize and then seal between the initial descriptor inspection and
        // this stage. Recheck the per-object bound only after the length is kernel-stable.
        match entry.grant.kind {
            DescriptorKind::RegularFile {
                min_bytes,
                max_bytes,
            } if (min_bytes..=max_bytes).contains(&length) => {}
            _ => return Err(AdmissionError::DescriptorType),
        }
        total = total
            .checked_add(length)
            .ok_or(AdmissionError::ContentSize)?;
        if total > MAX_IMMUTABLE_BYTES {
            return Err(AdmissionError::ContentSize);
        }
        inputs.push((file, length, digest));
    }

    let mut buffer = [0_u8; 64 * 1024];
    for (file, length, digest) in inputs {
        let mut hasher = Sha256::new();
        let mut offset = 0_u64;
        while offset < length {
            let count = (length - offset).min(buffer.len() as u64) as usize;
            // Positional reads must not disturb the open-file description's shared offset, which
            // the receiver or the trusted preparation side may also use.
            file.read_exact_at(&mut buffer[..count], offset)
                .map_err(|_| AdmissionError::Io)?;
            hasher.update(&buffer[..count]);
            offset += count as u64;
        }
        let actual: [u8; 32] = hasher.finalize().into();
        if actual != digest {
            return Err(AdmissionError::ContentDigest);
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn validate_immutable_contents(
    _descriptors: &[PlannedDescriptor],
    _received: &[(u16, BorrowedFd<'_>)],
) -> Result<(), AdmissionError> {
    Err(AdmissionError::Unsupported)
}

#[cfg(target_os = "linux")]
fn immutable_length(file: &File, purpose: CapabilityPurpose) -> Result<u64, AdmissionError> {
    // F_SEAL_FUTURE_WRITE is insufficient: an already-existing shared writable mapping would
    // survive it. F_SEAL_WRITE refuses that case, and the other seals prohibit resizing/changes.
    // SAFETY: file owns a live descriptor; F_GET_SEALS takes no pointer or third argument.
    let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
    if seals < 0 || seals & REQUIRED_SEALS != REQUIRED_SEALS {
        // Only reusable executable/dependency objects use verity. Plans and transient config
        // keep anonymous sealed transport; no ordinary read-only file is accepted as a fallback.
        if !matches!(
            purpose,
            CapabilityPurpose::Runtime | CapabilityPurpose::BundleMember
        ) || crate::verity::measure(file.as_fd()).is_err()
        {
            return Err(AdmissionError::MutableContent);
        }
    }
    let metadata = file.metadata().map_err(|_| AdmissionError::Io)?;
    if !metadata.is_file() {
        return Err(AdmissionError::DescriptorType);
    }
    Ok(metadata.len())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::io::{Seek, SeekFrom, Write};
    use std::os::fd::{AsFd, FromRawFd};

    use crate::{
        CapabilityAccess, CapabilityPurpose, DescriptorGrant, DescriptorIdentity, DescriptorKind,
    };

    use super::*;

    fn anonymous(bytes: &[u8], seals: libc::c_int) -> File {
        // SAFETY: a constant non-secret name and valid flags create a new, owned descriptor.
        let fd = unsafe {
            libc::memfd_create(
                c"msb-immutable-test".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        assert!(fd >= 0);
        // SAFETY: the successful call above created fd and nobody else owns it.
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.write_all(bytes).unwrap();
        // SAFETY: file keeps fd live; seals is the bitmask under test.
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) }, 0);
        file
    }

    fn descriptor(file: &File, slot: u16, bytes: &[u8]) -> PlannedDescriptor {
        PlannedDescriptor {
            grant: DescriptorGrant {
                slot,
                identity: DescriptorIdentity::capture(file.as_fd()).unwrap(),
                kind: DescriptorKind::RegularFile {
                    min_bytes: 0,
                    max_bytes: MAX_IMMUTABLE_BYTES,
                },
                access: CapabilityAccess::ReadOnly,
            },
            purpose: CapabilityPurpose::BundleMember,
            inherit_into_runtime: false,
            digest: Some(Sha256::digest(bytes).into()),
        }
    }

    #[test]
    fn verifies_empty_and_chunked_inputs_without_changing_shared_offsets() {
        for bytes in [
            Vec::new(),
            b"immutable".to_vec(),
            vec![0xa5; 3 * 64 * 1024 + 19],
        ] {
            let file = anonymous(&bytes, REQUIRED_SEALS);
            let mut alias = file.try_clone().unwrap();
            alias.seek(SeekFrom::Start(7)).unwrap();
            let grant = descriptor(&file, 4, &bytes);
            assert_eq!(
                validate_immutable_contents(&[grant], &[(4, file.as_fd())]),
                Ok(())
            );
            assert_eq!(alias.stream_position().unwrap(), 7);
            assert!(alias.write_all(b"changed").is_err());
            assert!(alias.set_len(1).is_err());
        }
    }

    /// Explicit live qualification: absence of the requested filesystem is a failure, not a skip.
    #[test]
    #[ignore = "requires a mounted fs-verity fixture at MSB_VERITY_TEST_ROOT"]
    fn verity_bundle_admission_and_alias_attacks() {
        use std::fs::{self, OpenOptions};
        use std::os::unix::fs::MetadataExt;

        let root = std::env::var_os("MSB_VERITY_TEST_ROOT").expect("verity fixture root");
        let dir = tempfile::tempdir_in(root).unwrap();
        for bytes in [
            Vec::new(),
            b"small bundle".to_vec(),
            vec![0xa5; 1024 * 1024 + 19],
        ] {
            let path = dir.path().join("bundle");
            let alias = dir.path().join("alias");
            let mut writer = File::create(&path).unwrap();
            writer.write_all(&bytes).unwrap();
            writer.sync_all().unwrap();
            let file = File::open(&path).unwrap();
            // Enabling protection while a writable alias exists must fail, even if idle.
            assert!(crate::verity::enable(file.as_fd()).is_err());
            drop(writer);
            crate::verity::enable(file.as_fd()).expect("filesystem must support fs-verity");
            let measured = crate::verity::measure(file.as_fd()).unwrap();
            let digest: [u8; 32] = Sha256::digest(&bytes).into();
            assert_ne!(
                measured, digest,
                "Merkle identity is not a raw content hash"
            );
            let grant = descriptor(&file, 4, &bytes);
            validate_immutable_contents(std::slice::from_ref(&grant), &[(4, file.as_fd())])
                .unwrap();
            let mut wrong = grant.clone();
            wrong.digest.as_mut().unwrap()[0] ^= 1;
            assert_eq!(
                validate_immutable_contents(&[wrong], &[(4, file.as_fd())]),
                Err(AdmissionError::ContentDigest)
            );
            let mut config = grant.clone();
            config.purpose = CapabilityPurpose::RuntimeConfig;
            assert_eq!(
                validate_immutable_contents(&[config], &[(4, file.as_fd())]),
                Err(AdmissionError::MutableContent)
            );

            fs::hard_link(&path, &alias).unwrap();
            assert!(OpenOptions::new().write(true).open(&path).is_err());
            assert!(
                OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(&alias)
                    .is_err()
            );
            let alias_file = File::open(&alias).unwrap();
            assert_eq!(
                alias_file.metadata().unwrap().ino(),
                file.metadata().unwrap().ino()
            );
            if !bytes.is_empty() {
                // Both sandboxes can map one backing inode read-only; neither gets shared writes.
                let mapping = unsafe {
                    libc::mmap(
                        std::ptr::null_mut(),
                        bytes.len(),
                        libc::PROT_READ,
                        libc::MAP_SHARED,
                        file.as_raw_fd(),
                        0,
                    )
                };
                assert_ne!(mapping, libc::MAP_FAILED);
                assert_eq!(
                    unsafe { std::slice::from_raw_parts(mapping.cast::<u8>(), bytes.len()) },
                    bytes
                );
                assert_eq!(
                    unsafe {
                        libc::mprotect(mapping, bytes.len(), libc::PROT_READ | libc::PROT_WRITE)
                    },
                    -1
                );
                assert_eq!(unsafe { libc::munmap(mapping, bytes.len()) }, 0);
            }
            fs::remove_file(&path).unwrap();
            fs::write(&path, b"substitution").unwrap();
            let replacement = File::open(&path).unwrap();
            assert_eq!(
                crate::validate_descriptor_bundle(&[grant.grant], &[(4, replacement.as_fd())]),
                Err(AdmissionError::Identity)
            );
            // Namespace replacement cannot change either the pinned descriptor or its contents.
            validate_immutable_contents(&[grant], &[(4, file.as_fd())]).unwrap();
            fs::remove_file(path).unwrap();
            fs::remove_file(alias).unwrap();
        }
    }

    #[test]
    fn rejects_wrong_digest_and_missing_descriptor() {
        let file = anonymous(b"actual bytes", REQUIRED_SEALS);
        let grant = descriptor(&file, 4, b"different bytes");
        assert_eq!(
            validate_immutable_contents(std::slice::from_ref(&grant), &[(4, file.as_fd())]),
            Err(AdmissionError::ContentDigest)
        );
        assert_eq!(
            validate_immutable_contents(&[grant], &[]),
            Err(AdmissionError::DescriptorSet)
        );
    }

    #[test]
    fn rechecks_per_object_bounds_after_sealing() {
        let file = anonymous(b"sealed bytes", REQUIRED_SEALS);
        for (min_bytes, max_bytes) in [(0, 3), (100, 200), (10, 1)] {
            let mut grant = descriptor(&file, 0, b"sealed bytes");
            grant.grant.kind = DescriptorKind::RegularFile {
                min_bytes,
                max_bytes,
            };
            assert_eq!(
                validate_immutable_contents(&[grant], &[(0, file.as_fd())]),
                Err(AdmissionError::DescriptorType)
            );
        }
    }

    #[test]
    fn read_only_regular_file_is_not_immutable() {
        let mut source = tempfile::NamedTempFile::new().unwrap();
        source.write_all(b"source").unwrap();
        let read_only = File::open(source.path()).unwrap();
        let grant = descriptor(&read_only, 1, b"source");
        assert_eq!(
            validate_immutable_contents(&[grant], &[(1, read_only.as_fd())]),
            Err(AdmissionError::MutableContent)
        );
    }

    #[test]
    fn each_seal_is_required_and_future_write_is_not_a_substitute() {
        for missing in [
            libc::F_SEAL_WRITE,
            libc::F_SEAL_GROW,
            libc::F_SEAL_SHRINK,
            libc::F_SEAL_SEAL,
        ] {
            let file = anonymous(b"member", REQUIRED_SEALS & !missing);
            let grant = descriptor(&file, 0, b"member");
            assert_eq!(
                validate_immutable_contents(&[grant], &[(0, file.as_fd())]),
                Err(AdmissionError::MutableContent)
            );
        }
        let file = anonymous(
            b"member",
            (REQUIRED_SEALS & !libc::F_SEAL_WRITE) | libc::F_SEAL_FUTURE_WRITE,
        );
        let grant = descriptor(&file, 0, b"member");
        assert_eq!(
            validate_immutable_contents(&[grant], &[(0, file.as_fd())]),
            Err(AdmissionError::MutableContent)
        );
    }

    #[test]
    fn rejects_aggregate_size_before_hashing_any_member() {
        let mut files = Vec::new();
        for _ in 0..2 {
            let file = anonymous(b"", 0);
            // Sparse sealed objects need no multi-gigabyte buffer or backing allocation to test
            // the aggregate bound. The deliberately wrong digest must never be examined first.
            file.set_len(MAX_IMMUTABLE_BYTES / 2 + 1).unwrap();
            // SAFETY: file owns the descriptor and the seal bitmask is valid.
            assert_eq!(
                unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, REQUIRED_SEALS) },
                0
            );
            files.push(file);
        }
        let descriptors = files
            .iter()
            .enumerate()
            .map(|(i, file)| descriptor(file, i as u16, b"not the digest"))
            .collect::<Vec<_>>();
        let received = files
            .iter()
            .enumerate()
            .map(|(i, file)| (i as u16, file.as_fd()))
            .collect::<Vec<_>>();
        assert_eq!(
            validate_immutable_contents(&descriptors, &received),
            Err(AdmissionError::ContentSize)
        );
    }

    #[test]
    fn all_members_must_be_sealed_before_any_hash_is_checked() {
        let first = anonymous(b"first", REQUIRED_SEALS);
        let second = anonymous(b"second", 0);
        let descriptors = [
            descriptor(&first, 0, b"wrong digest"),
            descriptor(&second, 1, b"second"),
        ];
        assert_eq!(
            validate_immutable_contents(&descriptors, &[(0, first.as_fd()), (1, second.as_fd())]),
            Err(AdmissionError::MutableContent)
        );
    }
}
