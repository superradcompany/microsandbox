//! Account for one home under a lock shared by journal creation and rotation.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Read, Write};
use std::num::NonZeroU64;
use std::path::Path;
use std::time::{Duration, SystemTime};

use microsandbox_utils::event_retention::EventRetention;

use super::{
    LEASE, MAX_RECORD_BYTES, METADATA, SEGMENT_BYTES, cap_fs, directory, is_run_directory,
    open_directory, open_file, process_lock, read_metadata, segment_filename, segment_number,
    visit_sandboxes,
};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const HOME_LOCK: &str = "retention.lock";
const HOME_POLICY: &str = "retention.v1";
const PENDING_POLICY: &str = ".pending-retention";
const EXPIRED_PREFIX: &str = ".expired-";
// Charge every file and directory so many small runs cannot escape the byte budget.
const ENTRY_CHARGE: u64 = 4096;
const HOME_CHARGE: u64 = 4 * ENTRY_CHARGE;
const RUN_CHARGE: u64 = 4 * ENTRY_CHARGE;
const MAX_PROTECTED_DEPTH: usize = 32;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

struct Segment {
    number: u64,
    modified: SystemTime,
    bytes: u64,
}

/// Holds the exclusive home lock for every retention operation.
pub(super) struct RetentionGuard<'a> {
    root: &'a File,
    _lock: File,
}

struct RunUsage {
    sandbox_id: i32,
    name: String,
    reservation: Option<u64>,
    rotating: bool,
    protected: bool,
    base_charge: u64,
    segments: VecDeque<Segment>,
}

pub(super) enum Allocation<'a> {
    NewRun(u64),
    Rotate { sandbox_id: i32, run: &'a str },
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl RunUsage {
    fn read(sandbox: &File, sandbox_id: i32, name: &str, rotating: bool) -> io::Result<Self> {
        let run = directory(sandbox, name, false)?;
        // Validate the manifest before interpreting any lease or segment files.
        let usage = read_metadata(&run, sandbox_id, name)
            .and_then(|_| Self::read_v1(&run, sandbox_id, name, rotating));
        match usage {
            Ok(usage) => Ok(usage),
            Err(error) if !rotating => {
                tracing::warn!(sandbox_id, run = name, %error, "preserving unrecognized event journal");
                let base_charge = ENTRY_CHARGE + protected_charge(&run, 0)?;
                Ok(Self {
                    sandbox_id,
                    name: name.to_owned(),
                    reservation: None,
                    rotating: false,
                    protected: true,
                    base_charge,
                    segments: VecDeque::new(),
                })
            }
            Err(error) => Err(error),
        }
    }

    fn read_v1(run: &File, sandbox_id: i32, name: &str, rotating: bool) -> io::Result<Self> {
        let mut lease = open_file(run, LEASE, false)?;
        let lease_len = lease.metadata()?.len();
        if !matches!(lease_len, 0 | 16) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid event journal writer lease",
            ));
        }
        let reservation = if process_lock::try_lock_exclusive(&lease)? {
            None
        } else if lease_len == 0 {
            // A journal from before the shared budget has an empty lock file.
            Some(SEGMENT_BYTES)
        } else {
            let mut value = [0; 16];
            lease.read_exact(&mut value)?;
            let bytes = u64::from_le_bytes(value[8..].try_into().unwrap());
            if !(MAX_RECORD_BYTES..=SEGMENT_BYTES).contains(&bytes) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid event journal segment reservation",
                ));
            }
            Some(bytes)
        };
        let header = open_file(run, METADATA, false)?;
        let base_charge = RUN_CHARGE + header.metadata()?.len();
        let mut segments = Vec::new();
        for entry in cap_fs::read_base_dir(run)? {
            let name = entry?.file_name();
            let Some(filename) = name.to_str() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid event journal filename",
                ));
            };
            if matches!(filename, LEASE | METADATA) {
                continue;
            }
            let Some(number) = segment_number(filename) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unrecognized event journal file",
                ));
            };
            let metadata = open_file(run, filename, false)?.metadata()?;
            segments.push(Segment {
                number,
                modified: metadata.modified()?,
                bytes: metadata.len(),
            });
        }
        segments.sort_unstable_by_key(|segment| segment.number);
        Ok(Self {
            sandbox_id,
            name: name.to_owned(),
            reservation,
            rotating,
            protected: false,
            base_charge,
            segments: segments.into(),
        })
    }

    fn charge(&self) -> u64 {
        let files = self
            .segments
            .iter()
            .map(|segment| segment.bytes + ENTRY_CHARGE)
            .sum::<u64>();
        let room = self.reservation.map_or(0, |segment_bytes| {
            match self.segments.back().filter(|_| !self.rotating) {
                Some(active) => segment_bytes.saturating_sub(active.bytes),
                None => segment_reservation(segment_bytes),
            }
        });
        self.base_charge + files + room
    }

    fn oldest_closed(&self) -> Option<&Segment> {
        if self.protected
            || (self.reservation.is_some() && !self.rotating && self.segments.len() <= 1)
        {
            return None;
        }
        self.segments.front()
    }

    fn evict_oldest(&mut self, root: &File) -> io::Result<u64> {
        let segment = self.oldest_closed().expect("selected a closed segment");
        let sandbox = directory(root, &self.sandbox_id.to_string(), false)?;
        let run = directory(&sandbox, &self.name, false)?;
        cap_fs::remove_file(&run, Path::new(&segment_filename(segment.number)))?;
        let charge = segment.bytes + ENTRY_CHARGE;
        self.segments.pop_front();
        Ok(charge)
    }

    fn remove_if_empty(&self, root: &File) -> io::Result<u64> {
        if self.protected || self.reservation.is_some() || !self.segments.is_empty() {
            return Ok(0);
        }
        let sandbox_name = self.sandbox_id.to_string();
        let sandbox = directory(root, &sandbox_name, false)?;
        // Unpublish first so an interrupted deletion cannot leave an incomplete run visible.
        let expired = format!("{EXPIRED_PREFIX}{}", self.name);
        cap_fs::rename(
            &sandbox,
            Path::new(&self.name),
            &sandbox,
            Path::new(&expired),
        )?;
        cap_fs::remove_dir_all(&sandbox, Path::new(&expired))?;
        remove_empty_sandbox(root, self.sandbox_id)?;
        Ok(self.base_charge)
    }
}

impl<'a> RetentionGuard<'a> {
    pub(super) fn lock(root: &'a File) -> io::Result<Self> {
        let lock = match open_file(root, HOME_LOCK, true) {
            Ok(lock) => lock,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                open_file(root, HOME_LOCK, false)?
            }
            Err(error) => return Err(error),
        };
        process_lock::lock_exclusive(&lock)?;
        Ok(Self { root, _lock: lock })
    }

    /// Read the policy established by the latest recording launch request.
    pub(super) fn read_policy(&self) -> io::Result<Option<EventRetention>> {
        let mut file = match open_file(self.root, HOME_POLICY, false) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut bytes = [0; 20];
        file.read_exact(&mut bytes)?;
        let seconds = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        let nanos = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        let max_bytes = NonZeroU64::new(u64::from_le_bytes(bytes[12..].try_into().unwrap()))
            .filter(|_| nanos < 1_000_000_000)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid event retention policy")
            })?;
        Ok(Some(EventRetention {
            max_age: Duration::new(seconds, nanos),
            max_bytes,
        }))
    }

    /// Publish the launcher's limits before attempting admission, even when the
    /// reservations of already-running sandboxes leave no room for a new writer.
    pub(super) fn publish_policy(&mut self, retention: EventRetention) -> io::Result<()> {
        if self.read_policy()?.is_some_and(|current| {
            current.max_age == retention.max_age && current.max_bytes == retention.max_bytes
        }) {
            return Ok(());
        }
        let pending = Path::new(PENDING_POLICY);
        match cap_fs::remove_file(self.root, pending) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let mut file = open_file(self.root, PENDING_POLICY, true)?;
        file.write_all(&retention.max_age.as_secs().to_le_bytes())?;
        file.write_all(&retention.max_age.subsec_nanos().to_le_bytes())?;
        file.write_all(&retention.max_bytes.get().to_le_bytes())?;
        file.sync_all()?;
        cap_fs::rename(self.root, pending, self.root, Path::new(HOME_POLICY))?;
        self.root.sync_all()
    }

    /// Remove expired closed segments, then reclaim just enough additional history
    /// for the requested allocation.
    pub(super) fn make_room(
        &mut self,
        retention: EventRetention,
        allocation: Allocation<'_>,
    ) -> io::Result<()> {
        let mut runs = Vec::new();
        visit_sandboxes(self.root, |sandbox, id| {
            for entry in cap_fs::read_base_dir(sandbox)? {
                let entry_name = entry?.file_name();
                let Some(name) = entry_name.to_str() else {
                    continue;
                };
                if is_run_directory(name) {
                    let rotating = matches!(&allocation, Allocation::Rotate { sandbox_id, run }
                        if *sandbox_id == id && *run == name);
                    runs.push(RunUsage::read(sandbox, id, name, rotating)?);
                } else if name
                    .strip_prefix(".pending-")
                    .is_some_and(|boot| is_run_directory(&format!("1-{boot}")))
                    || name
                        .strip_prefix(EXPIRED_PREFIX)
                        .is_some_and(is_run_directory)
                {
                    // Publishers and evictors hold the home lock, so these directories are abandoned.
                    let _abandoned = directory(sandbox, name, false)?;
                    cap_fs::remove_dir_all(sandbox, Path::new(name))?;
                }
            }
            remove_empty_sandbox(self.root, id)
        })?;

        let mut total = HOME_CHARGE;
        let mut mandatory = HOME_CHARGE;
        let now = SystemTime::now();
        for run in &mut runs {
            while run.oldest_closed().is_some_and(|segment| {
                now.duration_since(segment.modified)
                    .is_ok_and(|age| age >= retention.max_age)
            }) {
                run.evict_oldest(self.root)?;
            }
            if run.remove_if_empty(self.root)? == 0 {
                total = total.saturating_add(run.charge());
            }
            if run.protected {
                mandatory = mandatory.saturating_add(run.charge());
            } else if let Some(segment_bytes) = run.reservation {
                mandatory =
                    mandatory.saturating_add(run.base_charge + segment_reservation(segment_bytes));
            }
        }

        let budget = retention.max_bytes.get();
        let (required, limit, admitted) = match allocation {
            Allocation::NewRun(required) if mandatory.saturating_add(required) <= budget => {
                (required, budget, true)
            }
            Allocation::NewRun(_) => (0, budget.max(mandatory), false),
            // After a decrease, already-admitted writers can still reuse their
            // reservations. No new writers can join until they fit the new limit.
            Allocation::Rotate { .. } => (0, budget.max(mandatory), true),
        };

        while total.saturating_add(required) > limit {
            let Some(oldest) = runs
                .iter_mut()
                .filter(|run| run.oldest_closed().is_some())
                .min_by_key(|run| run.oldest_closed().map(|segment| segment.modified))
            else {
                return Err(budget_exhausted(limit));
            };
            total -= oldest.evict_oldest(self.root)?;
            total -= oldest.remove_if_empty(self.root)?;
        }

        if !admitted {
            return Err(budget_exhausted(budget));
        }
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(super) fn segment_bytes(max_bytes: u64) -> u64 {
    (max_bytes / 4).clamp(MAX_RECORD_BYTES, SEGMENT_BYTES)
}

pub(super) fn segment_reservation(segment_bytes: u64) -> u64 {
    segment_bytes + ENTRY_CHARGE
}

pub(super) fn new_run_charge(metadata_bytes: u64, segment_bytes: u64) -> u64 {
    RUN_CHARGE + metadata_bytes + segment_reservation(segment_bytes)
}

/// Charge an unfamiliar run's current contents without using its file formats.
/// The walk never consumes file contents or follows links out of the run.
fn protected_charge(run: &File, depth: usize) -> io::Result<u64> {
    if depth == MAX_PROTECTED_DEPTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unrecognized event journal is too deeply nested to account for",
        ));
    }
    let mut charge = ENTRY_CHARGE;
    for entry in cap_fs::read_base_dir(run)? {
        let entry = entry?;
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let bytes = if metadata.is_dir() {
            let name = entry.file_name();
            let directory = match open_directory(run, Path::new(&name)) {
                Ok(directory) => directory,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            protected_charge(&directory, depth + 1)?
        } else {
            ENTRY_CHARGE.saturating_add(metadata.len())
        };
        charge = charge.saturating_add(bytes);
    }
    Ok(charge)
}

fn budget_exhausted(limit: u64) -> io::Error {
    io::Error::other(format!(
        "policy event journal has reached its {limit}-byte budget"
    ))
}

fn remove_empty_sandbox(root: &File, sandbox_id: i32) -> io::Result<()> {
    match cap_fs::remove_dir(root, Path::new(&sandbox_id.to_string())) {
        Ok(()) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::DirectoryNotEmpty
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}
