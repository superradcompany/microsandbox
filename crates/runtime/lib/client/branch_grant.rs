//! Authenticated, bounded, one-use source-local branch output grants.
//!
//! No host directory descriptor crosses the namespace boundary. The runtime opens its own
//! fixed execution-storage location and compares its identity with authenticated host metadata.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::PathBuf;
use std::sync::Mutex;

use microsandbox_protocol::control::BranchCaptureScoped;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Fixed source-private directory below the runtime's execution storage.
pub const OUTPUT_ROOT: &str = "scoped-branches";
/// Bound replay tombstones independently of socket peers and received handles.
const MAX_GRANTS_PER_BOOT: usize = 16_384;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Exact authenticated object identity; a path is never accepted from the peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BranchGrantObject {
    /// Kernel filesystem device identity.
    pub device: u64,
    /// Pinned inode identity.
    pub inode: u64,
    /// Fixed RAM extent; zero for an output directory.
    pub length: u64,
}

/// Private authenticated grant metadata. Its typed request is the complete mutation fence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BranchGrantDescriptor {
    /// Exact request that may consume the grant.
    pub request: BranchCaptureScoped,
    /// Source-local output directory created and retained by the host.
    pub output: BranchGrantObject,
    /// Optional anonymous RAM capability already charged by the host ledger.
    pub memory: Option<BranchGrantObject>,
    /// Host-owned durable charge, conveyed as identities rather than a global lease pathname.
    pub reservation: Option<crate::checkpoint::MemoryReservationIdentity>,
}

/// Capabilities owned exclusively by the one admitted mutation.
pub struct BranchGrant {
    /// Authenticated metadata retained for result binding and bounded capture.
    pub descriptor: BranchGrantDescriptor,
    /// Opened in this runtime's namespace, never inherited from the host's mount namespace.
    pub output: File,
    /// Optional bounded writable memfd; it must be sealed before publishing a result.
    pub memory: Option<File>,
}

/// One pending grant per source. Consumed identities never reinstall capability authority.
pub struct BranchGrantStore {
    boot: String,
    runtime: PathBuf,
    state: Mutex<GrantState>,
}

#[derive(Default)]
struct GrantState {
    pending: Option<BranchGrant>,
    consumed: BTreeMap<String, BranchGrantDescriptor>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl BranchGrantObject {
    /// Capture exact object identity from a host-retained handle.
    pub fn from_file(file: &File) -> io::Result<Self> {
        let stat = file.metadata()?;
        Ok(Self {
            device: stat.dev(),
            inode: stat.ino(),
            length: if stat.is_dir() { 0 } else { stat.len() },
        })
    }

    fn matches(&self, file: &File) -> io::Result<bool> {
        Ok(*self == Self::from_file(file)?)
    }
}

impl BranchGrantDescriptor {
    /// Bind the granted operation to the exact nonzero runtime boot and bounded identifiers.
    pub fn validate(&self, boot: &str) -> io::Result<()> {
        let request = &self.request;
        let boot_hex = boot.strip_prefix("boot_").ok_or_else(invalid)?;
        if boot_hex.len() != 32
            || !lower_hex(boot_hex)
            || boot_hex.bytes().all(|byte| byte == b'0')
            || request.runtime_boot_id != boot
            || !control_id(&request.request_id)
            || !control_id(&request.operation_id)
            || !grant_id(&request.grant_id)
            || !request
                .branch_id
                .strip_prefix("branch_")
                .is_some_and(grant_id)
            || self.output.length != 0
            || self
                .memory
                .as_ref()
                .is_some_and(|memory| memory.length == 0)
            || self.memory.is_some() != self.reservation.is_some()
            || self.reservation.is_some_and(|reservation| {
                reservation.lineage == [0; 16]
                    || hex::encode(reservation.boot) != boot_hex
                    || hex::encode(reservation.grant) != request.grant_id
            })
        {
            return Err(invalid());
        }
        Ok(())
    }

    /// Canonical typed request digest; the same value is returned in the fenced response.
    pub fn digest(&self) -> io::Result<[u8; 32]> {
        request_digest(&self.request)
    }
}

impl BranchGrantStore {
    /// No filesystem access or worker creation occurs until authenticated grant admission.
    pub fn new(boot: [u8; 16], runtime: PathBuf) -> io::Result<Self> {
        if boot == [0; 16] || !runtime.is_absolute() {
            return Err(invalid());
        }
        Ok(Self {
            boot: format!("boot_{}", hex::encode(boot)),
            runtime,
            state: Mutex::new(GrantState::default()),
        })
    }

    /// Install only after the transport authenticates the complete metadata and descriptor.
    /// Repeated exact grants acknowledge success without duplicating authority or capacity.
    pub(crate) fn install(
        &self,
        descriptor: BranchGrantDescriptor,
        memory: Option<File>,
    ) -> io::Result<()> {
        descriptor.validate(&self.boot)?;
        if descriptor.memory.is_some() != memory.is_some() {
            return Err(invalid());
        }
        if let (Some(identity), Some(memory)) = (&descriptor.memory, &memory)
            && !identity.matches(memory)?
        {
            return Err(invalid());
        }
        let mut state = self.state.lock().map_err(|_| invalid())?;
        if let Some(previous) = state.consumed.get(&descriptor.request.grant_id) {
            return if previous == &descriptor {
                Ok(())
            } else {
                Err(invalid())
            };
        }
        if let Some(pending) = &state.pending {
            return if pending.descriptor == descriptor {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "branch grant capacity is occupied",
                ))
            };
        }
        if state.consumed.len() >= MAX_GRANTS_PER_BOOT {
            return Err(io::Error::other(
                "branch grant replay capacity is exhausted",
            ));
        }
        if let (Some(identity), Some(memory)) = (&descriptor.memory, &memory) {
            super::memory_handoff::validate_bounded(memory, identity.length)?;
        }
        // Resolve fixed components locally. A host directory FD would retain the host mount's
        // ancestors and is deliberately neither sent nor accepted by this protocol.
        let runtime = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&self.runtime)?;
        let root = open_directory_at(&runtime, OUTPUT_ROOT)?;
        let output = open_directory_at(&root, &descriptor.request.grant_id)?;
        if !descriptor.output.matches(&output)? {
            return Err(invalid());
        }
        state.pending = Some(BranchGrant {
            descriptor,
            output,
            memory,
        });
        Ok(())
    }

    /// Consume an exact request once, after durable control admission and before any effects.
    pub fn consume(&self, request: &BranchCaptureScoped) -> io::Result<BranchGrant> {
        let mut state = self.state.lock().map_err(|_| invalid())?;
        let pending = state.pending.as_ref().ok_or_else(invalid)?;
        if &pending.descriptor.request != request {
            return Err(invalid());
        }
        let grant = state.pending.take().ok_or_else(invalid)?;
        state
            .consumed
            .insert(request.grant_id.clone(), grant.descriptor.clone());
        Ok(grant)
    }

    /// Revoke only exact pending admission, not an already-running mutation or its RAM charge.
    pub(crate) fn revoke(&self, descriptor: BranchGrantDescriptor) -> io::Result<()> {
        descriptor.validate(&self.boot)?;
        let mut state = self.state.lock().map_err(|_| invalid())?;
        if let Some(previous) = state.consumed.get(&descriptor.request.grant_id) {
            return if previous == &descriptor {
                Ok(())
            } else {
                Err(invalid())
            };
        }
        if state
            .pending
            .as_ref()
            .is_some_and(|pending| pending.descriptor != descriptor)
            || state.consumed.len() >= MAX_GRANTS_PER_BOOT
        {
            return Err(invalid());
        }
        state.pending.take();
        // A delayed grant packet must not restore authority after successful revocation.
        state
            .consumed
            .insert(descriptor.request.grant_id.clone(), descriptor);
        Ok(())
    }
}

impl BranchGrant {
    /// Descriptor alias inside this runtime's private procfs; callers retain `self` through I/O.
    pub fn output_path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.output.as_raw_fd()))
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Hash the complete typed request without modifying released control fingerprint encodings.
pub fn request_digest(request: &BranchCaptureScoped) -> io::Result<[u8; 32]> {
    let bytes = microsandbox_protocol::wire::encode(request).map_err(io::Error::other)?;
    let mut hash = Sha256::new();
    hash.update(b"msb-scoped-branch-request-v1\0");
    hash.update(bytes);
    Ok(hash.finalize().into())
}

fn control_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && value.bytes().all(|byte| byte.is_ascii_graphic())
}

fn lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn grant_id(value: &str) -> bool {
    value.len() == 32 && lower_hex(value) && value.bytes().any(|byte| byte != b'0')
}

fn open_directory_at(parent: &File, name: &str) -> io::Result<File> {
    let name = std::ffi::CString::new(name).map_err(|_| invalid())?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid scoped branch grant")
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (tempfile::TempDir, BranchGrantStore, BranchGrantDescriptor) {
        let root = tempfile::tempdir().unwrap();
        let grant_id = "11".repeat(16);
        let output = root.path().join(OUTPUT_ROOT).join(&grant_id);
        std::fs::create_dir_all(&output).unwrap();
        let request = BranchCaptureScoped {
            request_id: "request-1".into(),
            runtime_boot_id: format!("boot_{}", "22".repeat(16)),
            expected_revision: 0,
            operation_id: "operation-1".into(),
            grant_id,
            branch_id: format!("branch_{}", "33".repeat(16)),
            guest_flush: None,
            record_integrity: false,
        };
        let descriptor = BranchGrantDescriptor {
            request,
            output: BranchGrantObject::from_file(&File::open(&output).unwrap()).unwrap(),
            memory: None,
            reservation: None,
        };
        let store = BranchGrantStore::new([0x22; 16], root.path().into()).unwrap();
        (root, store, descriptor)
    }

    #[test]
    fn exact_retries_never_reinstall_consumed_authority() {
        let (_root, store, descriptor) = fixture();
        store.install(descriptor.clone(), None).unwrap();
        store.install(descriptor.clone(), None).unwrap();
        let consumed = store.consume(&descriptor.request).unwrap();
        assert_eq!(consumed.descriptor, descriptor);
        store.install(descriptor.clone(), None).unwrap();
        assert!(store.consume(&descriptor.request).is_err());
        let mut changed = descriptor;
        changed.request.operation_id = "another-operation".into();
        assert!(store.install(changed, None).is_err());
    }

    #[test]
    fn mismatched_fences_and_excess_grants_preserve_original_allowance() {
        let (_root, store, descriptor) = fixture();
        store.install(descriptor.clone(), None).unwrap();
        let mut changed = descriptor.clone();
        changed.request.request_id = "other-request".into();
        assert!(store.consume(&changed.request).is_err());
        assert!(store.install(changed, None).is_err());
        assert!(store.consume(&descriptor.request).is_ok());
    }

    #[test]
    fn substituted_directory_and_symlink_never_become_output_authority() {
        let (root, store, descriptor) = fixture();
        let output = root
            .path()
            .join(OUTPUT_ROOT)
            .join(&descriptor.request.grant_id);
        std::fs::rename(&output, output.with_extension("old")).unwrap();
        std::fs::create_dir(&output).unwrap();
        assert!(store.install(descriptor.clone(), None).is_err());
        std::fs::remove_dir(&output).unwrap();
        std::os::unix::fs::symlink(output.with_extension("old"), &output).unwrap();
        assert!(store.install(descriptor, None).is_err());
    }

    #[test]
    fn bounded_memory_requires_exact_identity_reservation_and_initial_seals() {
        let (_root, store, mut descriptor) = fixture();
        let memory = super::super::memory_handoff::create_bounded(4096).unwrap();
        descriptor.memory = Some(BranchGrantObject::from_file(&memory).unwrap());
        assert!(
            store
                .install(descriptor.clone(), Some(memory.try_clone().unwrap()))
                .is_err()
        );
        descriptor.reservation = Some(crate::checkpoint::MemoryReservationIdentity {
            lineage: [7; 16],
            boot: [0x22; 16],
            grant: [0x11; 16],
        });
        let wrong = super::super::memory_handoff::create_bounded(4096).unwrap();
        assert!(store.install(descriptor.clone(), Some(wrong)).is_err());
        store
            .install(descriptor.clone(), Some(memory.try_clone().unwrap()))
            .unwrap();
        let grant = store.consume(&descriptor.request).unwrap();
        assert!(grant.memory.as_ref().unwrap().set_len(8192).is_err());
        super::super::memory_handoff::seal(&memory).unwrap();
        // A lost acknowledgement after completion may resend the now-sealed original object.
        store.install(descriptor.clone(), Some(memory)).unwrap();
        assert!(store.consume(&descriptor.request).is_err());
    }

    #[test]
    fn traversal_zero_and_wrong_boot_are_rejected_before_lookup() {
        let (_root, store, descriptor) = fixture();
        for value in ["../escape", "", &"00".repeat(16)] {
            let mut invalid = descriptor.clone();
            invalid.request.grant_id = value.into();
            assert!(store.install(invalid, None).is_err());
        }
        let mut invalid = descriptor;
        invalid.request.runtime_boot_id = format!("boot_{}", "44".repeat(16));
        assert!(store.install(invalid, None).is_err());
    }
}
