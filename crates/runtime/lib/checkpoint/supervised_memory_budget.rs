//! Host-owned branch RAM reservations, shared with the per-UID direct allocator.
//!
//! These records deliberately cannot be retired by dropping a flock. A released allocator
//! rejects the distinct schema before its unlink path and uses its existing disk fallback.
//! Host reconciliation, not the runtime or a missing supervisor, owns eventual retirement.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::local_memory_budget as legacy;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const SCHEMA: &str = "msb-supervised-memory-budget-1";
const MAX_RECORD_BYTES: u64 = 256 * 1024;
const MAX_HOLDERS: usize = 1024;
const SIZE_SEALS: i32 = libc::F_SEAL_GROW | libc::F_SEAL_SHRINK;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Exact host-observed process birth. PID alone never establishes reservation ownership.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryReservationHolder {
    /// Host PID namespace identity, not namespace-local PID 1.
    pub pid: u32,
    /// Kernel boot identifier captured with the process birth observation.
    pub host_boot: String,
    /// Kernel process start ticks from the same pinned process observation.
    pub start_ticks: u64,
    /// Supervisor-selected nonzero runtime boot, or the preparing host's operation identity.
    pub boot: [u8; 16],
}

/// Exact operation owning one bounded backing; this is never inferred from a sandbox name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryReservationIdentity {
    /// Logical sandbox incarnation.
    pub lineage: [u8; 16],
    /// Source runtime incarnation.
    pub boot: [u8; 16],
    /// Unique host-admitted capture grant.
    pub grant: [u8; 16],
}

/// Durable allocation retained independently of this Rust value and every runtime-held FD.
/// There is intentionally no release-on-drop implementation or runtime acknowledgement API.
pub struct HostMemoryReservation {
    path: PathBuf,
    identity: MemoryReservationIdentity,
    object: BackingIdentity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackingIdentity {
    device: u64,
    inode: u64,
    capacity: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    schema: String,
    identity: MemoryReservationIdentity,
    backing: BackingIdentity,
    holders: Vec<MemoryReservationHolder>,
    published: bool,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl MemoryReservationHolder {
    /// Capture a live host process using a pidfd and its kernel birth identity. The caller
    /// must additionally bind `boot` to its authenticated launch/control evidence; a PID
    /// supplied by a runtime is never authority to enroll an unrelated process.
    pub fn capture(pid: u32, boot: [u8; 16]) -> io::Result<Self> {
        if pid == 0 || pid > i32::MAX as u32 || boot == [0; 16] {
            return Err(invalid("invalid memory holder identity"));
        }
        let start_ticks =
            process_start(pid)?.ok_or_else(|| invalid("memory holder exited before enrollment"))?;
        let process = open_process(pid)?;
        if process_start(pid)? != Some(start_ticks) || process_exited(&process)? {
            return Err(invalid("memory holder changed during enrollment"));
        }
        let holder = Self {
            pid,
            host_boot: host_boot()?,
            start_ticks,
            boot,
        };
        validate_holder(&holder)?;
        Ok(holder)
    }

    /// Check the exact enrolled process, not a later process with a reused PID. This is
    /// diagnostic evidence only: even every holder exiting does not prove that an exported
    /// memory object has no other references. It never authorizes reservation retirement.
    pub fn has_exited(&self) -> io::Result<bool> {
        validate_holder(self)?;
        if self.host_boot != host_boot()? {
            return Ok(true);
        }
        let process = match open_process(self.pid) {
            Ok(process) => process,
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => return Ok(true),
            Err(error) => return Err(error),
        };
        let observed = process_start(self.pid)?;
        if observed.is_some_and(|start| start != self.start_ticks) {
            return Ok(true);
        }
        let exited = process_exited(&process)?;
        if !exited && observed.is_none() {
            return Err(invalid("live memory holder has no readable birth identity"));
        }
        Ok(exited)
    }

    fn verify_live(&self) -> io::Result<()> {
        if self.has_exited()? {
            return Err(invalid("memory holder exited or changed process identity"));
        }
        Ok(())
    }
}

impl HostMemoryReservation {
    /// Reserve before exporting the size-sealed backing. `None` means select disk/reflink
    /// before effects, never unaccounted anonymous RAM. Caller retains the operation's host
    /// ownership and independently verifies each supplied process birth.
    pub fn reserve(
        backend: &Path,
        identity: MemoryReservationIdentity,
        holder: MemoryReservationHolder,
        backing: &File,
    ) -> io::Result<Option<Self>> {
        let object = inspect_backing(backing, false)?;
        validate_identity(identity)?;
        holder.verify_live()?;
        if holder.boot != identity.boot {
            return Err(invalid("memory producer differs from reservation boot"));
        }
        let root = legacy::root(backend)?;
        let _lock = legacy::allocation_lock(&root)?;
        reconcile_prior_boots(&root, &holder.host_boot)?;
        let (charged, pending) = legacy::usage_and_reclaim(&root)?;
        let (total, available) = legacy::memory_capacity()?;
        if !legacy::admits(object.capacity, total, available, charged, pending) {
            return Ok(None);
        }
        let path = root.join(format!("supervised-{}.lease", hex::encode(identity.grant)));
        let record = Record {
            schema: SCHEMA.into(),
            identity,
            backing: object,
            holders: vec![holder],
            published: false,
        };
        write_new(&path, &record)?;
        Ok(Some(Self {
            path,
            identity,
            object,
        }))
    }

    /// Recover the exact durable record; it does not confer process-liveness or release proof.
    pub fn recover(backend: &Path, identity: MemoryReservationIdentity) -> io::Result<Self> {
        validate_identity(identity)?;
        let root = legacy::root(backend)?;
        let _lock = legacy::allocation_lock(&root)?;
        let path = root.join(format!("supervised-{}.lease", hex::encode(identity.grant)));
        let record = read_record(&path)?;
        if record.identity != identity {
            return Err(invalid("memory reservation owner changed"));
        }
        Ok(Self {
            path,
            identity,
            object: record.backing,
        })
    }

    /// Enroll a child before it can inherit or activate the backing. Once enrolled, a holder
    /// is not removed because a runtime claims to have dropped its baseline or mapping.
    pub fn enroll(&self, holder: MemoryReservationHolder) -> io::Result<()> {
        holder.verify_live()?;
        self.update(|record| {
            if record.holders.contains(&holder) {
                return Ok(());
            }
            if record.holders.len() >= MAX_HOLDERS {
                return Err(invalid("memory holder capacity exhausted"));
            }
            if record.holders.iter().any(|prior| prior.boot == holder.boot) {
                return Err(invalid("memory holder boot changed process identity"));
            }
            record.holders.push(holder);
            Ok(())
        })
    }

    /// Stop charging pending-allocation headroom only after the host independently observes
    /// complete immutable seals and the original backing identity and extent.
    pub fn publish(&self, backing: &File) -> io::Result<()> {
        if inspect_backing(backing, true)? != self.object {
            return Err(invalid("memory publication backing changed"));
        }
        self.update(|record| {
            record.published = true;
            Ok(())
        })
    }

    /// Reclaim only records whose entire kernel lifetime ended at a host reboot.
    ///
    /// Same-boot retirement deliberately remains unavailable: a dead enrolled process,
    /// a runtime release receipt, or an empty cgroup does not prove that a memfd exported
    /// through SCM_RIGHTS has no other owner. Until export confinement supplies that proof,
    /// keep the admitted extent charged. This conservative fence is not complete lifecycle
    /// reclamation and must not be used to advertise the jail profile as integrated.
    pub fn reconcile_after_host_reboot(backend: &Path) -> io::Result<usize> {
        let current_boot = host_boot()?;
        let root = legacy::root(backend)?;
        let _lock = legacy::allocation_lock(&root)?;
        reconcile_prior_boots(&root, &current_boot)
    }

    /// Exact host-generated grant identity; runtime handoffs receive this, never a ledger path.
    pub fn identity(&self) -> MemoryReservationIdentity {
        self.identity
    }

    /// Exact holder set for host reconciliation, never a statement that those processes died.
    pub fn holders(&self) -> io::Result<Vec<MemoryReservationHolder>> {
        let _lock = legacy::allocation_lock(self.path.parent().expect("host-generated parent"))?;
        Ok(self.read_owned()?.holders)
    }

    fn read_owned(&self) -> io::Result<Record> {
        let record = read_record(&self.path)?;
        if record.identity != self.identity || record.backing != self.object {
            return Err(invalid("memory reservation identity changed"));
        }
        Ok(record)
    }

    fn update(&self, modify: impl FnOnce(&mut Record) -> io::Result<()>) -> io::Result<()> {
        let root = self.path.parent().expect("host-generated parent");
        let _lock = legacy::allocation_lock(root)?;
        let mut record = self.read_owned()?;
        modify(&mut record)?;
        let mut temporary = tempfile::NamedTempFile::new_in(root)?;
        let bytes = encode(&record)?;
        temporary.write_all(&bytes)?;
        temporary.as_file().sync_all()?;
        temporary.persist(&self.path).map_err(|error| error.error)?;
        File::open(root)?.sync_all()
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// New direct allocators count durable claims but never apply legacy flock-based reclamation.
pub(super) fn durable_charge(file: &File) -> io::Result<Option<(u64, u64)>> {
    let mut reader = file.try_clone()?;
    reader.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    reader.take(MAX_RECORD_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(invalid("oversized memory lease"));
    }
    let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(invalid)?;
    if value.get("schema").and_then(|value| value.as_str()) == Some("msb-memfd-budget-1") {
        return Ok(None);
    }
    let record: Record = serde_json::from_slice(&bytes).map_err(invalid)?;
    validate_record(&record)?;
    Ok(Some((
        record.backing.capacity,
        if record.published {
            0
        } else {
            record.backing.capacity
        },
    )))
}

fn read_record(path: &Path) -> io::Result<Record> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let stat = file.metadata()?;
    if !stat.is_file() || stat.uid() != unsafe { libc::geteuid() } || stat.mode() & 0o077 != 0 {
        return Err(invalid("unprotected memory reservation"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_RECORD_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(invalid("oversized memory reservation"));
    }
    let record = serde_json::from_slice(&bytes).map_err(invalid)?;
    validate_record(&record)?;
    Ok(record)
}

fn write_new(path: &Path, record: &Record) -> io::Result<()> {
    // A temporary private inode prevents a crash during the first write from publishing a
    // half-record that would block every allocator sharing this UID indefinitely.
    let root = path.parent().expect("host-generated parent");
    let mut temporary = tempfile::NamedTempFile::new_in(root)?;
    temporary.write_all(&encode(record)?)?;
    temporary.as_file().sync_all()?;
    temporary
        .persist_noclobber(path)
        .map_err(|error| error.error)?;
    File::open(root)?.sync_all()
}

fn encode(record: &Record) -> io::Result<Vec<u8>> {
    validate_record(record)?;
    let bytes = serde_json::to_vec(record).map_err(invalid)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(invalid("oversized memory reservation"));
    }
    Ok(bytes)
}

fn validate_record(record: &Record) -> io::Result<()> {
    if record.schema != SCHEMA
        || record.backing.capacity == 0
        || record.holders.is_empty()
        || record.holders.len() > MAX_HOLDERS
        || record
            .holders
            .first()
            .is_none_or(|holder| holder.boot != record.identity.boot)
    {
        return Err(invalid("invalid durable memory reservation"));
    }
    validate_identity(record.identity)?;
    let mut boots = std::collections::BTreeSet::new();
    for holder in &record.holders {
        validate_holder(holder)?;
        if holder.host_boot != record.holders[0].host_boot {
            return Err(invalid("memory holders belong to different host boots"));
        }
        if !boots.insert(holder.boot) {
            return Err(invalid("duplicate memory holder boot"));
        }
    }
    Ok(())
}

fn validate_identity(identity: MemoryReservationIdentity) -> io::Result<()> {
    if [identity.lineage, identity.boot, identity.grant].contains(&[0; 16]) {
        return Err(invalid("invalid memory reservation identity"));
    }
    Ok(())
}

fn validate_holder(holder: &MemoryReservationHolder) -> io::Result<()> {
    if holder.pid == 0
        || holder.pid > i32::MAX as u32
        || holder.start_ticks == 0
        || holder.boot == [0; 16]
        || !valid_host_boot(&holder.host_boot)
    {
        return Err(invalid("invalid memory reservation process birth"));
    }
    Ok(())
}

fn inspect_backing(file: &File, published: bool) -> io::Result<BackingIdentity> {
    let stat = file.metadata()?;
    let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
    let required = SIZE_SEALS
        | if published {
            libc::F_SEAL_WRITE | libc::F_SEAL_SEAL
        } else {
            0
        };
    if !stat.is_file()
        || stat.uid() != unsafe { libc::geteuid() }
        || stat.len() == 0
        || stat.len() > i64::MAX as u64
        || seals < 0
        || seals & required != required
    {
        return Err(invalid(
            "memory reservation requires exact kernel-bounded backing",
        ));
    }
    Ok(BackingIdentity {
        device: stat.dev(),
        inode: stat.ino(),
        capacity: stat.len(),
    })
}

fn reconcile_prior_boots(root: &Path, current_boot: &str) -> io::Result<usize> {
    if !valid_host_boot(current_boot) {
        return Err(invalid("invalid current host boot identity"));
    }
    let mut retired = 0;
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.starts_with("supervised-") || !name.ends_with(".lease") {
            continue;
        }
        let record = read_record(&entry.path())?;
        if name != format!("supervised-{}.lease", hex::encode(record.identity.grant)) {
            return Err(invalid("memory reservation filename differs from grant"));
        }
        if record.holders[0].host_boot == current_boot {
            continue;
        }
        // Anonymous memory objects cannot survive a kernel reboot, regardless of descriptor
        // export, mmap lifetime, sparse holes, process migration or supervisor crash order.
        std::fs::remove_file(entry.path())?;
        retired += 1;
    }
    if retired != 0 {
        File::open(root)?.sync_all()?;
    }
    Ok(retired)
}

fn open_process(pid: u32) -> io::Result<OwnedFd> {
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw as i32) })
}

fn process_exited(process: &OwnedFd) -> io::Result<bool> {
    let mut poll = libc::pollfd {
        fd: process.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        if unsafe { libc::poll(&mut poll, 1, 0) } >= 0 {
            if poll.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
                return Err(invalid("memory holder process observation failed"));
            }
            return Ok(poll.revents & (libc::POLLIN | libc::POLLHUP) != 0);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn process_start(pid: u32) -> io::Result<Option<u64>> {
    let file = match File::open(format!("/proc/{pid}/stat")) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut text = String::new();
    file.take(4097).read_to_string(&mut text)?;
    if text.len() > 4096 {
        return Err(invalid("memory holder process stat exceeds bound"));
    }
    let start = text
        .rsplit_once(')')
        .and_then(|(_, fields)| fields.split_whitespace().nth(19))
        .ok_or_else(|| invalid("memory holder process stat has no birth identity"))?;
    Ok(Some(start.parse().map_err(invalid)?))
}

fn valid_host_boot(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

fn host_boot() -> io::Result<String> {
    let mut text = String::new();
    File::open("/proc/sys/kernel/random/boot_id")?
        .take(65)
        .read_to_string(&mut text)?;
    if text.len() > 64 || !valid_host_boot(text.trim()) {
        return Err(invalid("invalid kernel boot identity"));
    }
    Ok(text.trim().to_owned())
}

fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    struct ChildOwner(std::process::Child);

    impl Drop for ChildOwner {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn identity() -> MemoryReservationIdentity {
        MemoryReservationIdentity {
            lineage: [1; 16],
            boot: [2; 16],
            grant: [3; 16],
        }
    }

    fn holder(boot: u8) -> MemoryReservationHolder {
        MemoryReservationHolder::capture(std::process::id(), [boot; 16]).unwrap()
    }

    fn bounded() -> File {
        crate::memory_handoff::create_bounded(4096).unwrap()
    }

    fn fixture(backend: &Path, file: &File) -> HostMemoryReservation {
        let root = legacy::root(backend).unwrap();
        let path = root.join(format!(
            "supervised-{}.lease",
            hex::encode(identity().grant)
        ));
        let object = inspect_backing(file, false).unwrap();
        write_new(
            &path,
            &Record {
                schema: SCHEMA.into(),
                identity: identity(),
                backing: object,
                holders: vec![holder(2)],
                published: false,
            },
        )
        .unwrap();
        HostMemoryReservation {
            path,
            identity: identity(),
            object,
        }
    }

    #[test]
    fn allocator_keeps_unlocked_durable_claim_and_counts_pending_capacity() {
        let directory = tempfile::tempdir().unwrap();
        let backing = bounded();
        let reservation = fixture(directory.path(), &backing);
        let path = reservation.path.clone();
        let inode = std::fs::metadata(&path).unwrap().ino();
        drop(reservation);
        drop(backing);
        let root = legacy::root(directory.path()).unwrap();
        for _ in 0..3 {
            assert_eq!(legacy::usage_and_reclaim(&root).unwrap(), (4096, 4096));
            assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode);
        }
        let recovered = HostMemoryReservation::recover(directory.path(), identity()).unwrap();
        assert_eq!(recovered.holders().unwrap(), vec![holder(2)]);
    }

    #[test]
    fn abrupt_coordinator_exit_retains_pending_and_published_charges() {
        for published in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let ready = directory.path().join("ready");
            let mut child = ChildOwner(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "checkpoint::supervised_memory_budget::tests::child_process_reservation",
                        "--ignored",
                    ])
                    .env("MSB_DURABLE_RAM_TEST_ROOT", directory.path())
                    .env(
                        "MSB_DURABLE_RAM_TEST_PUBLISHED",
                        if published { "1" } else { "0" },
                    )
                    .stdout(std::process::Stdio::null())
                    .spawn()
                    .unwrap(),
            );
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !ready.exists() {
                assert!(
                    child.0.try_wait().unwrap().is_none(),
                    "reservation owner exited early"
                );
                assert!(
                    std::time::Instant::now() < deadline,
                    "reservation owner did not start"
                );
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let root = legacy::root(directory.path()).unwrap();
            let expected = (4096, if published { 0 } else { 4096 });
            assert_eq!(legacy::usage_and_reclaim(&root).unwrap(), expected);
            // No destructors run. Even loss of every backing FD cannot authorize the ordinary
            // allocator to retire this host-owned obligation on a later allocation scan.
            child.0.kill().unwrap();
            child.0.wait().unwrap();
            for _ in 0..3 {
                assert_eq!(legacy::usage_and_reclaim(&root).unwrap(), expected);
            }
            let recovered = HostMemoryReservation::recover(directory.path(), identity()).unwrap();
            let owners = recovered.holders().unwrap();
            assert_eq!(owners.len(), 1);
            assert_eq!(owners[0].pid, child.0.id());
            assert_eq!(owners[0].boot, [2; 16]);
            assert!(owners[0].has_exited().unwrap());
            assert_eq!(
                HostMemoryReservation::reconcile_after_host_reboot(directory.path()).unwrap(),
                0
            );
            assert_eq!(legacy::usage_and_reclaim(&root).unwrap(), expected);
        }
    }

    #[test]
    #[ignore = "subprocess fixture for abrupt_coordinator_exit; never uses the live UID ledger"]
    fn child_process_reservation() {
        let Some(directory) = std::env::var_os("MSB_DURABLE_RAM_TEST_ROOT") else {
            return;
        };
        let directory = PathBuf::from(directory);
        let backing = bounded();
        let reservation = fixture(&directory, &backing);
        if std::env::var("MSB_DURABLE_RAM_TEST_PUBLISHED").as_deref() == Ok("1") {
            crate::memory_handoff::seal(&backing).unwrap();
            reservation.publish(&backing).unwrap();
        }
        std::fs::write(directory.join("ready"), b"ready").unwrap();
        loop {
            std::thread::park();
        }
    }

    #[test]
    fn publication_requires_original_fully_sealed_backing() {
        let directory = tempfile::tempdir().unwrap();
        let backing = bounded();
        let reservation = fixture(directory.path(), &backing);
        assert!(backing.set_len(8192).is_err());
        assert!(backing.set_len(0).is_err());
        assert!(reservation.publish(&backing).is_err());
        let other = bounded();
        crate::memory_handoff::seal(&other).unwrap();
        assert!(reservation.publish(&other).is_err());
        crate::memory_handoff::seal(&backing).unwrap();
        reservation.publish(&backing).unwrap();
        assert_eq!(
            legacy::usage_and_reclaim(&legacy::root(directory.path()).unwrap()).unwrap(),
            (4096, 0)
        );
    }

    #[test]
    fn enrollment_survives_recovery_and_live_boot_cannot_release_capacity() {
        let directory = tempfile::tempdir().unwrap();
        let backing = bounded();
        let reservation = fixture(directory.path(), &backing);
        reservation.enroll(holder(4)).unwrap();
        reservation.enroll(holder(4)).unwrap();
        let mut reused = holder(4);
        reused.start_ticks += 1;
        assert!(reservation.enroll(reused).is_err());
        let recovered = HostMemoryReservation::recover(directory.path(), identity()).unwrap();
        let exact = recovered.holders().unwrap();
        assert_eq!(exact, vec![holder(2), holder(4)]);
        assert_eq!(
            HostMemoryReservation::reconcile_after_host_reboot(directory.path()).unwrap(),
            0
        );
        assert_eq!(
            legacy::usage_and_reclaim(&legacy::root(directory.path()).unwrap()).unwrap(),
            (4096, 4096)
        );
    }

    #[test]
    fn only_a_different_kernel_boot_reclaims_durable_memory() {
        let directory = tempfile::tempdir().unwrap();
        let backing = bounded();
        let reservation = fixture(directory.path(), &backing);
        let root = legacy::root(directory.path()).unwrap();
        let _lock = legacy::allocation_lock(&root).unwrap();
        assert_eq!(
            reconcile_prior_boots(&root, &host_boot().unwrap()).unwrap(),
            0
        );
        assert!(reconcile_prior_boots(&root, "not-a-boot-id").is_err());
        assert!(reservation.path.exists());
        // A synthetic reboot tests the decision only, never an actual machine reboot.
        assert_eq!(
            reconcile_prior_boots(&root, "00000000-0000-0000-0000-000000000001").unwrap(),
            1
        );
        assert!(!reservation.path.exists());
    }

    #[test]
    fn enrollment_rechecks_birth_and_rejects_pid_reuse_or_a_dead_process() {
        let directory = tempfile::tempdir().unwrap();
        let backing = bounded();
        let reservation = fixture(directory.path(), &backing);
        let mut changed = holder(4);
        changed.start_ticks += 1;
        assert!(changed.has_exited().unwrap());
        assert!(reservation.enroll(changed).is_err());

        let mut child = ChildOwner(
            std::process::Command::new("sleep")
                .arg("60")
                .spawn()
                .unwrap(),
        );
        let owner = MemoryReservationHolder::capture(child.0.id(), [5; 16]).unwrap();
        assert!(!owner.has_exited().unwrap());
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        assert!(owner.has_exited().unwrap());
        assert!(reservation.enroll(owner.clone()).is_err());
        let mut new_identity = identity();
        new_identity.boot = owner.boot;
        new_identity.grant = [8; 16];
        assert!(
            HostMemoryReservation::reserve(directory.path(), new_identity, owner, &backing)
                .is_err()
        );
        assert_eq!(reservation.holders().unwrap(), vec![holder(2)]);
    }

    #[test]
    fn forged_or_mixed_boots_and_wrong_record_names_are_not_reclaimed() {
        let directory = tempfile::tempdir().unwrap();
        let backing = bounded();
        let reservation = fixture(directory.path(), &backing);
        let mut record = reservation.read_owned().unwrap();
        let mut mixed = holder(4);
        mixed.host_boot = "00000000-0000-0000-0000-000000000001".into();
        record.holders.push(mixed);
        assert!(encode(&record).is_err());
        assert!(!valid_host_boot("------------------------------------"));

        let renamed = reservation.path.with_file_name("supervised-wrong.lease");
        std::fs::rename(&reservation.path, &renamed).unwrap();
        assert!(HostMemoryReservation::reconcile_after_host_reboot(directory.path()).is_err());
        assert!(renamed.exists());
    }

    #[test]
    fn ordinary_lease_reclamation_and_unknown_schema_refusal_remain_intact() {
        let directory = tempfile::tempdir().unwrap();
        let root = legacy::root(directory.path()).unwrap();
        let ordinary = root.join("ordinary.lease");
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&ordinary)
            .unwrap();
        file.write_all(br#"{"schema":"msb-memfd-budget-1","capacity":4096,"allocated":4096}"#)
            .unwrap();
        drop(file);
        assert_eq!(legacy::usage_and_reclaim(&root).unwrap(), (0, 0));
        assert!(!ordinary.exists());
        let unknown = root.join("future.lease");
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&unknown)
            .unwrap();
        file.write_all(br#"{"schema":"unknown"}"#).unwrap();
        drop(file);
        assert!(legacy::usage_and_reclaim(&root).is_err());
        assert!(unknown.exists());
    }

    #[test]
    fn corrupt_duplicate_and_unbounded_claims_refuse_before_publication() {
        let directory = tempfile::tempdir().unwrap();
        let file = crate::memory_handoff::create().unwrap();
        file.set_len(4096).unwrap();
        assert!(
            HostMemoryReservation::reserve(directory.path(), identity(), holder(2), &file).is_err()
        );
        assert!(!directory.path().join(".test-memfd-budget").exists());
        let backing = bounded();
        let first = fixture(directory.path(), &backing);
        let record = first.read_owned().unwrap();
        assert!(write_new(&first.path, &record).is_err());
        let mut changed = identity();
        changed.lineage = [9; 16];
        assert!(HostMemoryReservation::recover(directory.path(), changed).is_err());
        assert_eq!(first.holders().unwrap(), vec![holder(2)]);
        let mut bad = record.clone();
        bad.holders.push(holder(2));
        assert!(encode(&bad).is_err());
        bad = record;
        bad.backing.capacity = 0;
        assert!(encode(&bad).is_err());
    }
}
