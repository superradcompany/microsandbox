//! Authenticated recovery of the exact per-run capabilities retained by one runtime.
//!
//! The host binds a private SOCK_SEQPACKET listener before launch. The runtime
//! inherits it, per-run capabilities and a boot-scoped key, never its host directory.
//! Mutual challenge authentication precedes SCM_RIGHTS. The recipient checks the
//! original inode, boot, seals and access, not a runtime-supplied path or identity.
//! Log-only exchanges retain their original wire transcript. Auxiliary requests name one
//! manifest-bound object kind and cannot upgrade the runtime's read-only pressure handle.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::branch_grant::{BranchGrantDescriptor, BranchGrantStore};
use super::broker_grants::BrokerGrantSender;
use super::log_spool::{self, LogSpoolReader};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Fixed listener handoff; direct launches never inherit it.
pub const LISTENER_FD: i32 = 90;
/// Retained read-only ring capability, separate from the runtime's producer.
pub const READER_FD: i32 = 89;
/// Host-private recovery identity. Never projected into a jail or guest.
pub const MANIFEST_FILE: &str = "logs.recovery";
const SOCKET_FILE: &str = "logs.recovery.sock";
const BRANCH_GRANT_FILE: &str = "branch.grant";
const MAX_PACKET: usize = 4096;
const MAX_MANIFEST: u64 = 4096;
const DOMAIN: &[u8] = b"msb-log-recovery-v1\0";
const MAX_RETAINED: usize = 1024;
static RETAINED: OnceLock<Mutex<BTreeMap<[u8; 16], RetainedRing>>> = OnceLock::new();

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Private bootstrap identity, deliberately redacted in diagnostics.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryIdentity {
    boot: [u8; 16],
    key: [u8; 32],
    device: u64,
    inode: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    metrics: Option<ObjectIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pressure: Option<PressureIdentity>,
}

/// Nonsecret identity of the write-only producer. Jailed runtimes receive this instead
/// of the recovery authentication key and cannot impersonate a reconnecting host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogRingIdentity {
    /// Exact run boot bound by the trusted host.
    pub boot: [u8; 16],
    /// Backing object device.
    pub device: u64,
    /// Backing object inode.
    pub inode: u64,
    /// Fixed backing extent; never a runtime-selected capacity.
    pub length: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ObjectIdentity {
    device: u64,
    inode: u64,
    length: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PressureIdentity {
    object: ObjectIdentity,
    maximum: u64,
}

/// Authenticated capabilities recovered from the exact boot's original objects.
/// Their mutable contents are not lifecycle or catalog authority.
pub struct RecoveredAuxiliary {
    /// One-run metrics mapping; callers validate the fixed metrics layout on adoption.
    pub metrics: Option<File>,
    /// Read-only pressure object and its host-admitted maximum.
    pub pressure: Option<(File, u64)>,
}

/// Prepared host resources retained until the child has inherited them.
pub struct PreparedLogRecovery {
    /// Write-only size-sealed producer.
    pub producer: File,
    /// Read-only retained backing, passed separately for reconnect recovery.
    pub reader: File,
    /// Host-bound listener. No containing directory is inherited.
    pub listener: OwnedFd,
    /// Secret bootstrap data; serialize only over the private launch channel.
    pub identity: RecoveryIdentity,
    published: Cell<bool>,
}

/// Validated per-run recovery capabilities, retained without starting a worker.
///
/// Bootstrap must establish thread-inherited restrictions and close unrestricted receipt
/// handles before calling [`Self::start`]. Adoption alone never creates a thread.
pub struct RecoveryServer {
    identity: RecoveryIdentity,
    listener: OwnedFd,
    reader: File,
    metrics: Option<File>,
    pressure: Option<File>,
    branch_grants: Option<Arc<BranchGrantStore>>,
    broker_grants: Option<Arc<BrokerGrantSender>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryRecord {
    identity: RecoveryIdentity,
    process: Option<ProcessIdentity>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProcessIdentity {
    pid: u32,
    started: Option<String>,
    host_boot: String,
}

struct RetainedRing {
    file: File,
    runtime: PathBuf,
    process: Option<ProcessIdentity>,
}

pub(super) struct Packet {
    pub(super) bytes: Vec<u8>,
    pub(super) descriptors: Vec<OwnedFd>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl RecoveryIdentity {
    /// Strip all recovery authority before putting a producer identity in the VM recipe.
    pub fn log_ring_identity(&self) -> LogRingIdentity {
        LogRingIdentity {
            boot: self.boot,
            device: self.device,
            inode: self.inode,
            length: log_spool::SPOOL_BYTES as u64,
        }
    }
}

impl LogRingIdentity {
    /// Check exact backing and boot before the ordinary sealed producer validator adopts it.
    pub fn validate(&self, boot: &[u8; 16], producer: &File) -> io::Result<()> {
        let metadata = producer.metadata()?;
        if &self.boot != boot
            || self.boot == [0; 16]
            || self.device != metadata.dev()
            || self.inode != metadata.ino()
            || self.length != log_spool::SPOOL_BYTES as u64
            || metadata.len() != self.length
        {
            return Err(invalid());
        }
        // This performs the access, owner, anonymous backing, and fixed-size seal checks.
        let _ = log_spool::LogSpoolWriter::adopt_sealed(producer.try_clone()?)?;
        Ok(())
    }
}

impl PreparedLogRecovery {
    /// Bind additional per-run capabilities before spawn. Only exact identities, not paths,
    /// enter the runtime payload; the durable host manifest is replaced before returning.
    pub fn bind_auxiliary(
        &mut self,
        runtime: &Path,
        metrics: Option<&File>,
        pressure: Option<(&File, u64)>,
    ) -> io::Result<()> {
        if self.published.get()
            || self.identity.metrics.is_some()
            || self.identity.pressure.is_some()
        {
            return Err(invalid());
        }
        let mut identity = self.identity.clone();
        identity.metrics = metrics.map(object_identity).transpose()?;
        identity.pressure = pressure
            .map(|(file, maximum)| {
                Ok::<_, io::Error>(PressureIdentity {
                    object: object_identity(file)?,
                    maximum,
                })
            })
            .transpose()?;
        validate_auxiliary(&identity, metrics, pressure.map(|(file, _)| file))?;
        let directory =
            super::runtime_capability::runtime_state_directory(runtime, &identity.boot, false)
                .map_err(io::Error::other)?;
        replace_record(
            &directory,
            &RecoveryRecord {
                identity: identity.clone(),
                process: None,
            },
        )?;
        self.identity = identity;
        Ok(())
    }
}

impl RecoveryServer {
    /// Serve authenticated recovery in the dedicated broker process. The coordinator may
    /// disappear, but the exact VMM pidfd becoming readable ends this broker. Each peer
    /// gets one bounded exchange, with no unbounded task queue or detached worker.
    pub fn serve_broker(self, vmm: &OwnedFd) -> io::Result<()> {
        if self.broker_grants.is_none() || self.branch_grants.is_some() {
            return Err(invalid());
        }
        let mut watched = [
            libc::pollfd {
                fd: vmm.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let flags = unsafe { libc::fcntl(self.listener.as_raw_fd(), libc::F_GETFL) };
        if flags < 0
            || unsafe {
                libc::fcntl(
                    self.listener.as_raw_fd(),
                    libc::F_SETFL,
                    flags | libc::O_NONBLOCK,
                )
            } < 0
        {
            return Err(io::Error::last_os_error());
        }
        loop {
            if unsafe { libc::poll(watched.as_mut_ptr(), 2, -1) } < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if watched[0].revents & libc::POLLIN != 0 {
                return Ok(());
            }
            if watched[0].revents != 0 || watched[1].revents != libc::POLLIN {
                return Err(invalid());
            }
            let fd = unsafe {
                libc::accept4(
                    self.listener.as_raw_fd(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    libc::SOCK_CLOEXEC,
                )
            };
            if fd < 0 {
                let error = io::Error::last_os_error();
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) {
                    continue;
                }
                return Err(error);
            }
            let peer = unsafe { OwnedFd::from_raw_fd(fd) };
            // A malformed peer loses its connection, not the VM's recovery service.
            if set_timeout(&peer).is_ok() {
                let _ = serve_peer_with_destination(
                    &self.identity,
                    &self.reader,
                    self.metrics.as_ref(),
                    self.pressure.as_ref(),
                    None,
                    self.broker_grants.as_deref(),
                    &peer,
                );
            }
        }
    }

    /// Validate exact boot, ring and listener without parsing any guest input or starting work.
    pub fn adopt(
        identity: RecoveryIdentity,
        boot: &[u8; 16],
        listener: OwnedFd,
        reader: File,
    ) -> io::Result<Self> {
        if &identity.boot != boot {
            return Err(invalid());
        }
        validate_reader(&identity, reader.try_clone()?)?;
        for (option, expected) in [
            (libc::SO_TYPE, libc::SOCK_SEQPACKET),
            (libc::SO_ACCEPTCONN, 1),
            (libc::SO_DOMAIN, libc::AF_UNIX),
        ] {
            let mut value = 0_i32;
            let mut len = size_of::<i32>() as libc::socklen_t;
            if unsafe {
                libc::getsockopt(
                    listener.as_raw_fd(),
                    libc::SOL_SOCKET,
                    option,
                    (&mut value as *mut i32).cast(),
                    &mut len,
                )
            } != 0
                || len as usize != size_of::<i32>()
                || value != expected
            {
                return Err(invalid());
            }
        }
        set_cloexec(listener.as_raw_fd())?;
        set_cloexec(reader.as_raw_fd())?;
        Ok(Self {
            identity,
            listener,
            reader,
            metrics: None,
            pressure: None,
            branch_grants: None,
            broker_grants: None,
        })
    }

    /// Retain only the extra capabilities explicitly bound by the host before launch.
    /// Validation and descriptor adoption do not start workers or resolve ambient paths.
    pub fn with_auxiliary(
        mut self,
        metrics: Option<File>,
        pressure: Option<File>,
    ) -> io::Result<Self> {
        for file in metrics.iter().chain(pressure.iter()) {
            set_cloexec(file.as_raw_fd())?;
        }
        validate_auxiliary(&self.identity, metrics.as_ref(), pressure.as_ref())?;
        self.metrics = metrics;
        self.pressure = pressure;
        Ok(self)
    }

    /// Share the boot's one-use operation admission store with its fenced control executor.
    pub fn with_branch_grants(mut self, grants: Arc<BranchGrantStore>) -> Self {
        self.branch_grants = Some(grants);
        self
    }

    /// Route authenticated scoped grants to the exact private VM channel. The broker
    /// never installs runtime directory authority and cannot accept both destinations.
    pub fn with_broker_grants(mut self, grants: Arc<BrokerGrantSender>) -> io::Result<Self> {
        if self.branch_grants.is_some() || self.broker_grants.is_some() {
            return Err(invalid());
        }
        self.broker_grants = Some(grants);
        Ok(self)
    }

    /// Clone the explicitly shared admission store before the recovery worker takes ownership.
    pub fn branch_grants(&self) -> Option<Arc<BranchGrantStore>> {
        self.branch_grants.clone()
    }

    /// Start the sole bounded recovery worker after bootstrap restriction/descriptor setup.
    pub fn start(self) -> io::Result<()> {
        validate_auxiliary(
            &self.identity,
            self.metrics.as_ref(),
            self.pressure.as_ref(),
        )?;
        let Self {
            identity,
            listener,
            reader,
            metrics,
            pressure,
            branch_grants,
            broker_grants,
        } = self;
        std::thread::Builder::new()
            .name("msb-cap-recovery".into())
            .spawn(move || {
                loop {
                    let fd = unsafe {
                        libc::accept4(
                            listener.as_raw_fd(),
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                            libc::SOCK_CLOEXEC,
                        )
                    };
                    if fd < 0 {
                        if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        break;
                    }
                    let peer = unsafe { OwnedFd::from_raw_fd(fd) };
                    // One bounded exchange at a time: no attacker-controlled task/queue
                    // growth. Timeouts close only the peer, never reset or replace the ring.
                    let _ = set_timeout(&peer).and_then(|()| {
                        serve_peer_with_destination(
                            &identity,
                            &reader,
                            metrics.as_ref(),
                            pressure.as_ref(),
                            branch_grants.as_deref(),
                            broker_grants.as_deref(),
                            &peer,
                        )
                    });
                }
            })?;
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl std::fmt::Debug for RecoveryIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryIdentity(<redacted>)")
    }
}

impl Drop for RecoveryIdentity {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.key.zeroize();
    }
}

impl Drop for PreparedLogRecovery {
    fn drop(&mut self) {
        if !self.published.get() {
            let _ = forget(&self.identity.boot);
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Create and durably publish one boot's recovery authority before launching.
/// Only a validated protected runtime directory is accepted.
pub fn prepare(runtime: &Path, boot: &[u8; 16]) -> io::Result<PreparedLogRecovery> {
    let directory = super::runtime_capability::runtime_state_directory(runtime, boot, false)
        .map_err(io::Error::other)?;
    let (producer, reader) = log_spool::prepare_sealed(boot)?;
    let metadata = producer.metadata()?;
    let identity = RecoveryIdentity {
        boot: *boot,
        key: rand::random(),
        device: metadata.dev(),
        inode: metadata.ino(),
        metrics: None,
        pressure: None,
    };
    let root = open_directory(&directory)?;
    let listener = endpoint(&root, true)?;
    let bytes = Zeroizing::new(
        serde_json::to_vec(&RecoveryRecord {
            identity: identity.clone(),
            process: None,
        })
        .map_err(io::Error::other)?,
    );
    let mut manifest = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(directory.join(MANIFEST_FILE))?;
    manifest.write_all(&bytes)?;
    manifest.sync_all()?;
    root.sync_all()?;
    retain(boot, reader.try_clone_file()?, runtime, None)?;
    Ok(PreparedLogRecovery {
        producer,
        reader: reader.try_clone_file()?,
        listener,
        identity,
        published: Cell::new(false),
    })
}

/// Record the actual spawned process before awaiting readiness. This identity
/// only determines log retention; it must never authorize disk/cgroup reclamation.
pub fn publish_process(runtime: &Path, prepared: &PreparedLogRecovery, pid: u32) -> io::Result<()> {
    let directory =
        super::runtime_capability::runtime_state_directory(runtime, &prepared.identity.boot, false)
            .map_err(io::Error::other)?;
    let process = ProcessIdentity {
        pid,
        started: process_start(pid)?,
        host_boot: host_boot()?,
    };
    replace_record(
        &directory,
        &RecoveryRecord {
            identity: prepared.identity.clone(),
            process: Some(process.clone()),
        },
    )?;
    retain(
        &prepared.identity.boot,
        prepared.reader.try_clone()?,
        runtime,
        Some(process),
    )?;
    prepared.published.set(true);
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Bind the write capability to the same immutable host manifest as recovery.
pub fn validate_producer(identity: &RecoveryIdentity, file: &File) -> io::Result<()> {
    let metadata = file.metadata()?;
    if metadata.dev() != identity.device || metadata.ino() != identity.inode {
        return Err(invalid());
    }
    log_spool::LogSpoolWriter::adopt_sealed(file.try_clone()?)?;
    Ok(())
}

/// Recover the same backing after a supervisor restart. Failure does not create
/// a fresh ring, mark a run terminal, or authorize a log-loss declaration.
pub fn recover(runtime: &Path, boot: &[u8; 16]) -> io::Result<LogSpoolReader> {
    let directory = super::runtime_capability::runtime_state_directory(runtime, boot, false)
        .map_err(io::Error::other)?;
    let record = read_record(&directory)?;
    let identity = record.identity;
    if &identity.boot != boot {
        return Err(invalid());
    }
    if let Some(file) = retained(boot)? {
        return validate_reader(&identity, file);
    }
    let root = open_directory(&directory)?;
    let peer = endpoint(&root, false)?;
    set_timeout(&peer)?;
    let reader = recover_peer(&identity, &peer)?;
    retain(boot, reader.try_clone_file()?, runtime, record.process)?;
    Ok(reader)
}

/// Recover optional metrics/pressure handles through the existing mutually authenticated
/// channel. No missing object is recreated, and old log-only boots remain log-only.
pub fn recover_auxiliary(runtime: &Path, boot: &[u8; 16]) -> io::Result<RecoveredAuxiliary> {
    let directory = super::runtime_capability::runtime_state_directory(runtime, boot, false)
        .map_err(io::Error::other)?;
    let identity = read_record(&directory)?.identity;
    if &identity.boot != boot {
        return Err(invalid());
    }
    let root = open_directory(&directory)?;
    let mut result = RecoveredAuxiliary {
        metrics: None,
        pressure: None,
    };
    if identity.metrics.is_some() {
        let peer = endpoint(&root, false)?;
        result.metrics = Some(recover_auxiliary_peer(&identity, 1, &peer)?);
    }
    if let Some(pressure) = &identity.pressure {
        let peer = endpoint(&root, false)?;
        result.pressure = Some((
            recover_auxiliary_peer(&identity, 2, &peer)?,
            pressure.maximum,
        ));
    }
    validate_auxiliary(
        &identity,
        result.metrics.as_ref(),
        result.pressure.as_ref().map(|(file, _)| file),
    )?;
    Ok(result)
}

fn replace_record(directory: &Path, record: &RecoveryRecord) -> io::Result<()> {
    let bytes = Zeroizing::new(serde_json::to_vec(record).map_err(io::Error::other)?);
    let temporary = directory.join("logs.recovery.next");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&temporary)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    std::fs::rename(temporary, directory.join(MANIFEST_FILE))?;
    open_directory(directory)?.sync_all()?;
    Ok(())
}

/// Prove that the recorded process is gone using host boot and process birth,
/// never an endpoint timeout or a runtime assertion. Unknown publication fails closed.
pub fn producer_gone(runtime: &Path, boot: &[u8; 16]) -> io::Result<bool> {
    let directory = super::runtime_capability::runtime_state_directory(runtime, boot, false)
        .map_err(io::Error::other)?;
    let record = read_record(&directory)?;
    if &record.identity.boot != boot {
        return Err(invalid());
    }
    let Some(process) = record.process else {
        return Ok(false);
    };
    process_gone(&process)
}

/// Release host retention only after terminal collection or explicit startup rollback.
pub fn forget(boot: &[u8; 16]) -> io::Result<()> {
    cache().lock().map_err(|_| invalid())?.remove(boot);
    Ok(())
}

fn read_record(directory: &Path) -> io::Result<RecoveryRecord> {
    let mut manifest = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(directory.join(MANIFEST_FILE))?;
    let metadata = manifest.metadata()?;
    if !metadata.is_file()
        || metadata.len() > MAX_MANIFEST
        || metadata.nlink() != 1
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err(invalid());
    }
    // Wipe serialized credentials on success and every error path, including a
    // read failure or a file growing beyond the bounded manifest size.
    let mut bytes = Zeroizing::new(Vec::new());
    (&mut manifest)
        .take(MAX_MANIFEST + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_MANIFEST {
        return Err(invalid());
    }
    serde_json::from_slice(&bytes).map_err(|_| invalid())
}

fn cache() -> &'static Mutex<BTreeMap<[u8; 16], RetainedRing>> {
    RETAINED.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn retain(
    boot: &[u8; 16],
    file: File,
    runtime: &Path,
    process: Option<ProcessIdentity>,
) -> io::Result<()> {
    let mut retained = cache().lock().map_err(|_| invalid())?;
    // Explicit removal/ephemeral cleanup may delete the output directory before
    // the next collection tick. Retire only after that exact producer is gone;
    // unavailable identity checks retain the handle conservatively.
    retained.retain(|_, entry| {
        !(entry.runtime.try_exists().is_ok_and(|exists| !exists)
            && entry
                .process
                .as_ref()
                .is_some_and(|process| process_gone(process).unwrap_or(false)))
    });
    if let Some(existing) = retained.get_mut(boot) {
        let a = existing.file.metadata()?;
        let b = file.metadata()?;
        if (a.dev(), a.ino()) != (b.dev(), b.ino()) {
            return Err(invalid());
        }
        if process.is_some() {
            existing.process = process;
        }
        return Ok(());
    }
    if retained.len() >= MAX_RETAINED {
        return Err(io::Error::other(
            "supervisor retained log ring capacity exhausted",
        ));
    }
    retained.insert(
        *boot,
        RetainedRing {
            file,
            runtime: runtime.to_owned(),
            process,
        },
    );
    Ok(())
}

fn retained(boot: &[u8; 16]) -> io::Result<Option<File>> {
    cache()
        .lock()
        .map_err(|_| invalid())?
        .get(boot)
        .map(|entry| entry.file.try_clone())
        .transpose()
}

fn process_gone(process: &ProcessIdentity) -> io::Result<bool> {
    Ok(process.host_boot != host_boot()?
        || process.started.is_none()
        || process_start(process.pid)? != process.started)
}

fn process_start(pid: u32) -> io::Result<Option<String>> {
    let file = match File::open(format!("/proc/{pid}/stat")) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut stat = String::new();
    file.take(4097).read_to_string(&mut stat)?;
    if stat.len() > 4096 {
        return Err(invalid());
    }
    let (_, fields) = stat.rsplit_once(')').ok_or_else(invalid)?;
    let start = fields.split_whitespace().nth(19).ok_or_else(invalid)?;
    start.parse::<u64>().map_err(|_| invalid())?;
    Ok(Some(start.into()))
}

fn host_boot() -> io::Result<String> {
    let mut boot = String::new();
    File::open("/proc/sys/kernel/random/boot_id")?
        .take(65)
        .read_to_string(&mut boot)?;
    if boot.len() > 64 || boot.trim().len() != 36 {
        return Err(invalid());
    }
    Ok(boot.trim().into())
}

#[cfg(test)]
fn serve_peer(identity: &RecoveryIdentity, reader: &File, peer: &OwnedFd) -> io::Result<()> {
    serve_peer_with_auxiliary(identity, reader, None, None, peer)
}

#[cfg(test)]
fn serve_peer_with_auxiliary(
    identity: &RecoveryIdentity,
    reader: &File,
    metrics: Option<&File>,
    pressure: Option<&File>,
    peer: &OwnedFd,
) -> io::Result<()> {
    serve_peer_with_grants(identity, reader, metrics, pressure, None, peer)
}

#[cfg(test)]
fn serve_peer_with_grants(
    identity: &RecoveryIdentity,
    reader: &File,
    metrics: Option<&File>,
    pressure: Option<&File>,
    grants: Option<&BranchGrantStore>,
    peer: &OwnedFd,
) -> io::Result<()> {
    serve_peer_with_destination(identity, reader, metrics, pressure, grants, None, peer)
}

fn serve_peer_with_destination(
    identity: &RecoveryIdentity,
    reader: &File,
    metrics: Option<&File>,
    pressure: Option<&File>,
    grants: Option<&BranchGrantStore>,
    broker: Option<&BrokerGrantSender>,
    peer: &OwnedFd,
) -> io::Result<()> {
    let server_nonce: [u8; 32] = rand::random();
    let mut challenge = Vec::from(server_nonce);
    challenge.extend_from_slice(&tag(identity, b"server", &server_nonce, &[]));
    send(peer, &challenge, None)?;
    let mut request = receive(peer)?;
    if matches!(request.bytes.first(), Some(3 | 4)) && request.bytes.len() > 65 {
        let revoke = request.bytes[0] == 4;
        let split = request.bytes.len() - 32;
        let client_nonce = &request.bytes[1..33];
        let payload = &request.bytes[33..split];
        grant_authenticator(
            identity,
            if revoke { b"revoke" } else { b"grant" },
            &server_nonce,
            client_nonce,
            payload,
        )?
        .verify_slice(&request.bytes[split..])
        .map_err(|_| invalid())?;
        let descriptor: BranchGrantDescriptor =
            microsandbox_protocol::wire::decode_record(payload).map_err(|_| invalid())?;
        descriptor.validate(&format!("boot_{}", hex::encode(identity.boot)))?;
        if request.descriptors.len() != usize::from(!revoke && descriptor.memory.is_some()) {
            return Err(invalid());
        }
        if let Some(broker) = broker {
            if grants.is_some() {
                return Err(invalid());
            }
            broker.exchange(
                descriptor,
                request.descriptors.pop().map(File::from),
                revoke,
            )?;
        } else if revoke {
            grants.ok_or_else(invalid)?.revoke(descriptor)?;
        } else {
            grants
                .ok_or_else(invalid)?
                .install(descriptor, request.descriptors.pop().map(File::from))?;
        }
        let response =
            grant_authenticator(identity, b"accepted", &server_nonce, client_nonce, payload)?
                .finalize()
                .into_bytes();
        return send(peer, &response, None);
    }
    if !request.descriptors.is_empty() {
        return Err(invalid());
    }
    // The original 64-byte exchange remains byte-identical for already-running log-only
    // boots. Extra objects use an explicit kind and independent MAC transcript; there is
    // no implicit fallback or opportunity to interpret a log request as a writable grant.
    if request.bytes.len() == 65 {
        let kind = request.bytes[0];
        let client_nonce = &request.bytes[1..33];
        auxiliary_authenticator(identity, kind, b"client", &server_nonce, client_nonce)?
            .verify_slice(&request.bytes[33..])
            .map_err(|_| invalid())?;
        let file = match kind {
            1 => metrics,
            2 => pressure,
            _ => return Err(invalid()),
        }
        .ok_or_else(invalid)?;
        validate_auxiliary_object(identity, kind, file)?;
        let response =
            auxiliary_authenticator(identity, kind, b"handle", &server_nonce, client_nonce)?
                .finalize()
                .into_bytes();
        return send(peer, &response, Some(file.as_raw_fd()));
    }
    if request.bytes.len() != 64 {
        return Err(invalid());
    }
    let client_nonce = &request.bytes[..32];
    verify(
        identity,
        b"client",
        &server_nonce,
        client_nonce,
        &request.bytes[32..],
    )?;
    let response = tag(identity, b"handle", &server_nonce, client_nonce);
    send(peer, &response, Some(reader.as_raw_fd()))
}

/// Install one exact operation grant through the boot's existing mutually authenticated endpoint.
/// Only an anonymous size-bounded RAM descriptor may cross; host directory descriptors never do.
/// The caller must hold source transition ownership and freshly observe serialized runtime state.
pub fn grant_branch(
    runtime: &Path,
    boot: &[u8; 16],
    descriptor: &BranchGrantDescriptor,
    memory: Option<&File>,
) -> io::Result<()> {
    exchange_branch_grant(runtime, boot, descriptor, memory, false)
}

/// Close only pending capability admission. This never cancels remote effects, retires a RAM
/// charge, or authorizes removal of an operation's potentially live output directory.
pub fn revoke_branch(
    runtime: &Path,
    boot: &[u8; 16],
    descriptor: &BranchGrantDescriptor,
) -> io::Result<()> {
    exchange_branch_grant(runtime, boot, descriptor, None, true)
}

fn exchange_branch_grant(
    runtime: &Path,
    boot: &[u8; 16],
    descriptor: &BranchGrantDescriptor,
    memory: Option<&File>,
    revoke: bool,
) -> io::Result<()> {
    let directory = super::runtime_capability::runtime_state_directory(runtime, boot, false)
        .map_err(io::Error::other)?;
    let identity = read_record(&directory)?.identity;
    if &identity.boot != boot || (!revoke && descriptor.memory.is_some() != memory.is_some()) {
        return Err(invalid());
    }
    descriptor.validate(&format!("boot_{}", hex::encode(boot)))?;
    let root = open_directory(&directory)?;
    if !revoke {
        // The trusted caller retains source transition ownership and has just observed the
        // serialized runtime state. This record lets a replacement host recover an ACK-lost
        // or not-yet-sent grant, without guessing its identity or replaying a VM mutation.
        if let Some(previous) = read_branch_grant(&directory)?
            && previous != *descriptor
        {
            previous.validate(&format!("boot_{}", hex::encode(boot)))?;
            let peer = endpoint(&root, false)?;
            set_timeout(&peer)?;
            exchange_branch_peer(&identity, &peer, &previous, None, true)?;
        }
        persist_branch_grant(&directory, &root, descriptor)?;
    }
    let peer = endpoint(&root, false)?;
    set_timeout(&peer)?;
    exchange_branch_peer(&identity, &peer, descriptor, memory, revoke)
}

fn read_branch_grant(directory: &Path) -> io::Result<Option<BranchGrantDescriptor>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(directory.join(BRANCH_GRANT_FILE))
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.len() > MAX_PACKET as u64
        || metadata.nlink() != 1
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    file.take(MAX_PACKET as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_PACKET {
        return Err(invalid());
    }
    microsandbox_protocol::wire::decode_record(&bytes)
        .map(Some)
        .map_err(|_| invalid())
}

fn persist_branch_grant(
    directory: &Path,
    root: &File,
    descriptor: &BranchGrantDescriptor,
) -> io::Result<()> {
    let bytes = microsandbox_protocol::wire::encode(descriptor).map_err(|_| invalid())?;
    if bytes.len() > MAX_PACKET {
        return Err(invalid());
    }
    // NamedTempFile creates an exclusive 0600 inode. Atomic rename replaces a directory entry,
    // never follows an old entry's symlink or mutates an aliased previous record.
    let mut pending = tempfile::NamedTempFile::new_in(directory)?;
    pending.write_all(&bytes)?;
    pending.as_file().sync_all()?;
    pending
        .persist(directory.join(BRANCH_GRANT_FILE))
        .map_err(|error| error.error)?;
    root.sync_all()
}

#[cfg(test)]
fn grant_branch_peer(
    identity: &RecoveryIdentity,
    peer: &OwnedFd,
    descriptor: &BranchGrantDescriptor,
    memory: Option<&File>,
) -> io::Result<()> {
    exchange_branch_peer(identity, peer, descriptor, memory, false)
}

fn exchange_branch_peer(
    identity: &RecoveryIdentity,
    peer: &OwnedFd,
    descriptor: &BranchGrantDescriptor,
    memory: Option<&File>,
    revoke: bool,
) -> io::Result<()> {
    let payload = microsandbox_protocol::wire::encode(descriptor).map_err(|_| invalid())?;
    if payload.len() > MAX_PACKET - 65 {
        return Err(invalid());
    }
    let challenge = receive(peer)?;
    if challenge.bytes.len() != 64 || !challenge.descriptors.is_empty() {
        return Err(invalid());
    }
    let server_nonce = &challenge.bytes[..32];
    verify(
        identity,
        b"server",
        server_nonce,
        &[],
        &challenge.bytes[32..],
    )?;
    let client_nonce: [u8; 32] = rand::random();
    let mut request = vec![if revoke { 4 } else { 3 }];
    request.extend_from_slice(&client_nonce);
    request.extend_from_slice(&payload);
    request.extend_from_slice(
        &grant_authenticator(
            identity,
            if revoke { b"revoke" } else { b"grant" },
            server_nonce,
            &client_nonce,
            &payload,
        )?
        .finalize()
        .into_bytes(),
    );
    send(peer, &request, memory.map(AsRawFd::as_raw_fd))?;
    let response = receive(peer)?;
    if response.bytes.len() != 32 || !response.descriptors.is_empty() {
        return Err(invalid());
    }
    grant_authenticator(identity, b"accepted", server_nonce, &client_nonce, &payload)?
        .verify_slice(&response.bytes)
        .map_err(|_| invalid())
}

fn grant_authenticator(
    identity: &RecoveryIdentity,
    role: &[u8],
    server: &[u8],
    client: &[u8],
    payload: &[u8],
) -> io::Result<Hmac<Sha256>> {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(&identity.key).map_err(|_| invalid())?;
    mac.update(b"msb-branch-grant-v1\0");
    mac.update(&identity.boot);
    mac.update(role);
    mac.update(server);
    mac.update(client);
    mac.update(payload);
    Ok(mac)
}

fn recover_auxiliary_peer(
    identity: &RecoveryIdentity,
    kind: u8,
    peer: &OwnedFd,
) -> io::Result<File> {
    let challenge = receive(peer)?;
    if challenge.bytes.len() != 64 || !challenge.descriptors.is_empty() {
        return Err(invalid());
    }
    let server_nonce = &challenge.bytes[..32];
    verify(
        identity,
        b"server",
        server_nonce,
        &[],
        &challenge.bytes[32..],
    )?;
    let client_nonce: [u8; 32] = rand::random();
    let mut request = vec![kind];
    request.extend_from_slice(&client_nonce);
    request.extend_from_slice(
        &auxiliary_authenticator(identity, kind, b"client", server_nonce, &client_nonce)?
            .finalize()
            .into_bytes(),
    );
    send(peer, &request, None)?;
    let mut response = receive(peer)?;
    if response.bytes.len() != 32 || response.descriptors.len() != 1 {
        return Err(invalid());
    }
    auxiliary_authenticator(identity, kind, b"handle", server_nonce, &client_nonce)?
        .verify_slice(&response.bytes)
        .map_err(|_| invalid())?;
    let file = File::from(response.descriptors.pop().ok_or_else(invalid)?);
    validate_auxiliary_object(identity, kind, &file)?;
    Ok(file)
}

fn object_identity(file: &File) -> io::Result<ObjectIdentity> {
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > 16 * 1024 {
        return Err(invalid());
    }
    Ok(ObjectIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
        length: metadata.len(),
    })
}

fn validate_auxiliary(
    identity: &RecoveryIdentity,
    metrics: Option<&File>,
    pressure: Option<&File>,
) -> io::Result<()> {
    if identity.metrics.is_some() != metrics.is_some()
        || identity.pressure.is_some() != pressure.is_some()
    {
        return Err(invalid());
    }
    if let Some(file) = metrics {
        validate_auxiliary_object(identity, 1, file)?;
    }
    if let Some(file) = pressure {
        validate_auxiliary_object(identity, 2, file)?;
    }
    Ok(())
}

fn validate_auxiliary_object(identity: &RecoveryIdentity, kind: u8, file: &File) -> io::Result<()> {
    let (expected, access) = match kind {
        1 => (identity.metrics.as_ref().ok_or_else(invalid)?, libc::O_RDWR),
        2 => (
            &identity.pressure.as_ref().ok_or_else(invalid)?.object,
            libc::O_RDONLY,
        ),
        _ => return Err(invalid()),
    };
    let actual = object_identity(file)?;
    let fd = file.as_raw_fd();
    let seals = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    let required_seals = libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    if (actual.device, actual.inode, actual.length)
        != (expected.device, expected.inode, expected.length)
        || seals < 0
        || seals & required_seals != required_seals
        || flags < 0
        || flags & libc::O_ACCMODE != access
        || flags & (libc::O_APPEND | libc::O_PATH) != 0
        || fd_flags < 0
        || fd_flags & libc::FD_CLOEXEC == 0
    {
        return Err(invalid());
    }
    if kind == 2 {
        let maximum = identity.pressure.as_ref().ok_or_else(invalid)?.maximum;
        super::writeback::channel::PressureReader::adopt(
            file.try_clone()?,
            identity.boot,
            maximum,
        )?;
    } else {
        // This adoption validates the fixed one-slot layout, never a child-supplied capacity.
        microsandbox_metrics::MetricsRegistry::from_isolated(file.try_clone()?)
            .map_err(io::Error::other)?;
    }
    Ok(())
}

fn auxiliary_authenticator(
    identity: &RecoveryIdentity,
    kind: u8,
    role: &[u8],
    server: &[u8],
    client: &[u8],
) -> io::Result<Hmac<Sha256>> {
    let object = match kind {
        1 => identity.metrics.as_ref().ok_or_else(invalid)?,
        2 => &identity.pressure.as_ref().ok_or_else(invalid)?.object,
        _ => return Err(invalid()),
    };
    let mut mac = authenticator(identity, b"auxiliary-v1", server, client);
    mac.update(role);
    mac.update(&[kind]);
    mac.update(&object.device.to_le_bytes());
    mac.update(&object.inode.to_le_bytes());
    mac.update(&object.length.to_le_bytes());
    if let Some(pressure) = identity.pressure.as_ref().filter(|_| kind == 2) {
        mac.update(&pressure.maximum.to_le_bytes());
    }
    Ok(mac)
}

fn recover_peer(identity: &RecoveryIdentity, peer: &OwnedFd) -> io::Result<LogSpoolReader> {
    let challenge = receive(peer)?;
    if challenge.bytes.len() != 64 || !challenge.descriptors.is_empty() {
        return Err(invalid());
    }
    let server_nonce = &challenge.bytes[..32];
    verify(
        identity,
        b"server",
        server_nonce,
        &[],
        &challenge.bytes[32..],
    )?;
    let client_nonce: [u8; 32] = rand::random();
    let mut request = Vec::from(client_nonce);
    request.extend_from_slice(&tag(identity, b"client", server_nonce, &client_nonce));
    send(peer, &request, None)?;
    let mut response = receive(peer)?;
    if response.bytes.len() != 32 || response.descriptors.len() != 1 {
        return Err(invalid());
    }
    verify(
        identity,
        b"handle",
        server_nonce,
        &client_nonce,
        &response.bytes,
    )?;
    validate_reader(identity, File::from(response.descriptors.pop().unwrap()))
}

fn validate_reader(identity: &RecoveryIdentity, file: File) -> io::Result<LogSpoolReader> {
    let metadata = file.metadata()?;
    if metadata.dev() != identity.device || metadata.ino() != identity.inode {
        return Err(invalid());
    }
    LogSpoolReader::adopt_sealed(file, &identity.boot)
}

fn authenticator(
    identity: &RecoveryIdentity,
    role: &[u8],
    server: &[u8],
    client: &[u8],
) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(&identity.key).expect("fixed HMAC key length");
    mac.update(DOMAIN);
    mac.update(role);
    mac.update(&identity.boot);
    mac.update(&identity.device.to_le_bytes());
    mac.update(&identity.inode.to_le_bytes());
    mac.update(server);
    mac.update(client);
    mac
}

fn tag(identity: &RecoveryIdentity, role: &[u8], server: &[u8], client: &[u8]) -> [u8; 32] {
    authenticator(identity, role, server, client)
        .finalize()
        .into_bytes()
        .into()
}

fn verify(
    identity: &RecoveryIdentity,
    role: &[u8],
    server: &[u8],
    client: &[u8],
    tag: &[u8],
) -> io::Result<()> {
    // RustCrypto's MAC verifier performs a constant-time tag comparison.
    authenticator(identity, role, server, client)
        .verify_slice(tag)
        .map_err(|_| invalid())
}

fn endpoint(directory: &File, bind: bool) -> io::Result<OwnedFd> {
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    if !bind {
        set_timeout(&socket)?;
    }
    // Generated from a pinned host-only directory, avoiding both long sockaddr
    // paths and process-wide chdir. The runtime never receives this directory.
    let path = format!("/proc/self/fd/{}/{SOCKET_FILE}", directory.as_raw_fd());
    let mut address: libc::sockaddr_un = unsafe { zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    if path.len() >= address.sun_path.len() {
        return Err(invalid());
    }
    for (target, byte) in address.sun_path.iter_mut().zip(path.bytes()) {
        *target = byte as libc::c_char;
    }
    let result = unsafe {
        if bind {
            libc::bind(
                fd,
                (&address as *const libc::sockaddr_un).cast(),
                size_of::<libc::sockaddr_un>() as libc::socklen_t,
            )
        } else {
            libc::connect(
                fd,
                (&address as *const libc::sockaddr_un).cast(),
                size_of::<libc::sockaddr_un>() as libc::socklen_t,
            )
        }
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if bind && unsafe { libc::listen(fd, 8) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(socket)
}

fn open_directory(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

fn set_cloexec(fd: i32) -> io::Result<()> {
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn set_timeout(peer: &OwnedFd) -> io::Result<()> {
    let timeout = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    for option in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
        if unsafe {
            libc::setsockopt(
                peer.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&timeout as *const libc::timeval).cast(),
                size_of::<libc::timeval>() as libc::socklen_t,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub(super) fn send(peer: &OwnedFd, bytes: &[u8], descriptor: Option<i32>) -> io::Result<()> {
    let mut io = libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    };
    let mut message: libc::msghdr = unsafe { zeroed() };
    message.msg_iov = &mut io;
    message.msg_iovlen = 1;
    // usize storage supplies cmsghdr alignment on both supported 64-bit targets.
    let mut control = [0_usize; 16];
    if let Some(fd) = descriptor {
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = unsafe { libc::CMSG_SPACE(size_of::<i32>() as u32) } as _;
        unsafe {
            let header = libc::CMSG_FIRSTHDR(&message);
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN(size_of::<i32>() as u32) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(header).cast::<i32>(), fd);
        }
    }
    let written = unsafe { libc::sendmsg(peer.as_raw_fd(), &message, libc::MSG_NOSIGNAL) };
    if written < 0 {
        return Err(io::Error::last_os_error());
    }
    if written as usize != bytes.len() {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn receive(peer: &OwnedFd) -> io::Result<Packet> {
    let mut bytes = [0; MAX_PACKET];
    let mut control = [0_usize; 32];
    let mut io = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    let mut message: libc::msghdr = unsafe { zeroed() };
    message.msg_iov = &mut io;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = size_of_val(&control) as _;
    let count = unsafe { libc::recvmsg(peer.as_raw_fd(), &mut message, libc::MSG_CMSG_CLOEXEC) };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut descriptors = Vec::new();
    let mut valid = count > 0 && message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) == 0;
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            let length = (*header).cmsg_len as usize;
            let prefix = libc::CMSG_LEN(0) as usize;
            if length < prefix {
                valid = false;
                break;
            }
            if (*header).cmsg_level == libc::SOL_SOCKET && (*header).cmsg_type == libc::SCM_RIGHTS {
                let size = length - prefix;
                valid &= size.is_multiple_of(size_of::<i32>());
                for index in 0..size / size_of::<i32>() {
                    let fd =
                        std::ptr::read_unaligned(libc::CMSG_DATA(header).cast::<i32>().add(index));
                    descriptors.push(OwnedFd::from_raw_fd(fd));
                }
            } else {
                valid = false;
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
    }
    // Adopt every received descriptor before checking validity so all malformed,
    // oversized and unauthenticated packets close their delivered capabilities.
    if !valid || count as usize > bytes.len() {
        return Err(invalid());
    }
    Ok(Packet {
        bytes: bytes[..count as usize].to_vec(),
        descriptors,
    })
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid runtime handle recovery",
    )
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
#[path = "handle_recovery_tests.rs"]
mod tests;
