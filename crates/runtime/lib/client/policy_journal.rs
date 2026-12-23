//! Host-owned network policy journals and their replay format.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use cap_primitives::fs::{self as cap_fs, DirBuilderExt, OpenOptionsExt};
use chrono::Utc;
use microsandbox_types::network_event::{NetworkEventOutcome, NetworkEventRecord};
use microsandbox_utils::event_retention::EventRetention;
use microsandbox_utils::{EVENTS_SUBDIR, private_file, process_lock};
use serde::{Deserialize, Serialize};

mod retention;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const DIRECTORY: &str = EVENTS_SUBDIR;
const METADATA: &str = "metadata.json";
const LEASE: &str = "writer.lock";
const SCHEMA: u8 = 1;
const MAX_METADATA_BYTES: u64 = 1024 * 1024;
const MAX_RECORD_BYTES: u64 = 64 * 1024;
const SEGMENT_BYTES: u64 = 10 * 1024 * 1024;
const RETAINED_SEGMENTS: u64 = 4;
const BATCH_SIZE: usize = 64;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Ownership and label snapshot retained independently of the catalog.
#[derive(Clone, Deserialize, Serialize)]
pub struct RunMetadata {
    schema: u8,
    /// Name at launch time.
    pub sandbox: String,
    /// Sandbox row ID within the local catalog.
    pub sandbox_id: i32,
    /// Run row ID within the local catalog.
    pub run_id: i32,
    /// Unique runtime boot identity, also used to scope replay cursors.
    pub boot_id: String,
    /// Time the journal was opened.
    pub started_at_ms: i64,
    /// Organization stamped by a managed multi-tenant launcher.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    /// The run's user labels.
    pub labels: BTreeMap<String, String>,
}

/// One complete line in a run's journal.
#[derive(Deserialize, Serialize)]
pub struct Entry {
    /// Host timestamp in Unix milliseconds.
    pub timestamp_ms: i64,
    /// Versioned network decision.
    pub event: NetworkEventRecord,
}

/// A discoverable run with a finite replay boundary.
pub struct Run {
    /// Immutable run metadata.
    pub metadata: RunMetadata,
    /// Numbered segments in ascending order, with their snapshot lengths.
    pub segments: BTreeMap<u64, u64>,
}

/// A bounded reader that can finish a replay batch after the file is unlinked.
pub struct SegmentReader {
    file: File,
    run_id: i32,
    length: u64,
}

/// The event journal directory for a local Microsandbox home.
pub struct Journal {
    root: File,
}

/// The writer for a single VM run.
pub struct Writer {
    journal: Journal,
    directory: File,
    _lease: File,
    file: Option<File>,
    sandbox_id: i32,
    run_directory: String,
    segment: u64,
    segment_bytes: u64,
    offset: u64,
    failed: bool,
    retention: EventRetention,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl RunMetadata {
    /// Snapshot the identity and labels for a new journal.
    pub fn new(
        sandbox: String,
        sandbox_id: i32,
        run_id: i32,
        boot_id: String,
        org_id: Option<String>,
        labels: BTreeMap<String, String>,
    ) -> Self {
        Self {
            schema: SCHEMA,
            sandbox,
            sandbox_id,
            run_id,
            boot_id,
            started_at_ms: Utc::now().timestamp_millis(),
            org_id,
            labels,
        }
    }

    fn directory(&self) -> String {
        format!("{}-{}", self.run_id, self.boot_id)
    }
}

impl Run {
    /// Read a bounded batch after a previously returned offset.
    /// The snapshot length excludes writes made after discovery.
    pub fn read(&self, home: &Path, segment: u64, offset: u64) -> io::Result<Vec<(u64, Entry)>> {
        self.open_segment(home, segment)?.read(offset)
    }

    /// Open a segment at the length captured during discovery.
    pub fn open_segment(&self, home: &Path, segment: u64) -> io::Result<SegmentReader> {
        let length = self
            .segments
            .get(&segment)
            .copied()
            .ok_or_else(|| invalid("policy journal segment was not retained"))?;
        let root = open_root(home)?;
        let parent = directory(&root, &self.metadata.sandbox_id.to_string(), false)?;
        let run = directory(&parent, &self.metadata.directory(), false)?;
        let file = open_file(&run, &segment_filename(segment), false)?;
        Ok(SegmentReader {
            file,
            length,
            run_id: self.metadata.run_id,
        })
    }
}

impl SegmentReader {
    /// Read at most one batch of complete records within the snapshot.
    pub fn read(&mut self, offset: u64) -> io::Result<Vec<(u64, Entry)>> {
        let length = self.length;
        if offset > length {
            return Err(invalid("policy event cursor is beyond the journal"));
        }
        let file = &mut self.file;
        if offset > 0 {
            file.seek(SeekFrom::Start(offset - 1))?;
            let mut delimiter = [0];
            file.read_exact(&mut delimiter)?;
            if delimiter[0] != b'\n' {
                return Err(invalid("policy event cursor is not at a record boundary"));
            }
        } else {
            file.seek(SeekFrom::Start(0))?;
        }
        let mut reader = BufReader::new(file.take(length - offset));
        let mut position = offset;
        let mut entries = Vec::new();
        let mut line = Vec::new();
        while entries.len() < BATCH_SIZE {
            line.clear();
            let read = reader
                .by_ref()
                .take(MAX_RECORD_BYTES + 1)
                .read_until(b'\n', &mut line)?;
            if read as u64 > MAX_RECORD_BYTES {
                return Err(invalid("policy event record exceeds the size limit"));
            }
            if line.last() != Some(&b'\n') {
                // A writer can still be finishing this line. Advance only over complete records.
                break;
            }
            let entry: Entry = serde_json::from_slice(&line)?;
            if entry.event.run_id != Some(self.run_id) {
                return Err(invalid("policy event does not belong to its run"));
            }
            position += read as u64;
            entries.push((position, entry));
        }
        Ok(entries)
    }

    /// Timestamp of the event ending at an exact cursor boundary.
    pub fn cursor_timestamp(&mut self, offset: u64) -> io::Result<i64> {
        if offset == 0 || offset > self.length {
            return Err(invalid("policy event cursor is beyond the journal"));
        }
        let begin = offset.saturating_sub(MAX_RECORD_BYTES + 1);
        self.file.seek(SeekFrom::Start(begin))?;
        let mut bytes = vec![0; (offset - begin) as usize];
        self.file.read_exact(&mut bytes)?;
        let Some(line) = bytes.strip_suffix(b"\n") else {
            return Err(invalid("policy event cursor is not at a record boundary"));
        };
        let start = line
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |pos| pos + 1);
        let entry: Entry = serde_json::from_slice(&line[start..])?;
        if entry.event.run_id != Some(self.run_id) {
            return Err(invalid("policy event does not belong to its run"));
        }
        Ok(entry.timestamp_ms)
    }
}

impl Journal {
    /// Open the event journal directory, if one has been created in this home.
    pub fn open(home: &Path) -> io::Result<Option<Self>> {
        match open_root(home) {
            Ok(root) => Ok(Some(Self { root })),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn lock_retention(&self) -> io::Result<retention::RetentionGuard<'_>> {
        retention::RetentionGuard::lock(&self.root)
    }

    /// Find published run journals without consulting the sandbox catalog.
    pub fn discover(
        &self,
        sandbox_name: Option<&str>,
        sandbox_id: Option<i32>,
    ) -> io::Result<Vec<Run>> {
        let mut runs = Vec::new();
        if let Some(id) = sandbox_id {
            let sandbox = match directory(&self.root, &id.to_string(), false) {
                Ok(sandbox) => sandbox,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(runs),
                Err(error) => return Err(error),
            };
            discover_runs(&sandbox, id, sandbox_name, &mut runs)?;
        } else {
            visit_sandboxes(&self.root, |sandbox, id| {
                discover_runs(sandbox, id, sandbox_name, &mut runs)
            })?;
        }
        // Preserve launch order for a sandbox even when the wall clock moves backward.
        runs.sort_unstable_by_key(|run| (run.metadata.run_id, run.metadata.started_at_ms));
        Ok(runs)
    }
}

impl Writer {
    /// Publish an owner-private journal before any policy events can be emitted.
    pub fn create(
        home: &Path,
        metadata: RunMetadata,
        configured: Option<EventRetention>,
    ) -> io::Result<Self> {
        if !home.is_absolute()
            || metadata.sandbox_id <= 0
            || !is_run_directory(&metadata.directory())
        {
            return Err(invalid("invalid policy journal owner"));
        }
        let home = cap_fs::open_ambient_dir(home, cap_primitives::ambient_authority())?;
        let journal = Journal {
            root: directory(&home, DIRECTORY, true)?,
        };
        let mut guard = journal.lock_retention()?;
        let bytes = serde_json::to_vec(&metadata)?;
        if bytes.len() as u64 > MAX_METADATA_BYTES {
            return Err(invalid("policy event metadata exceeds the size limit"));
        }
        let retention = match configured {
            Some(retention) => {
                guard.publish_policy(retention)?;
                retention
            }
            None => guard.read_policy()?.unwrap_or_default(),
        };
        let segment_bytes = retention::segment_bytes(retention.max_bytes.get());
        guard.make_room(
            retention,
            retention::Allocation::NewRun(retention::new_run_charge(
                bytes.len() as u64,
                segment_bytes,
            )),
        )?;
        let sandbox_name = metadata.sandbox_id.to_string();
        let sandbox = directory(&journal.root, &sandbox_name, true)?;

        let run_directory = metadata.directory();
        let pending_name = format!(".pending-{}", metadata.boot_id);
        let pending = create_run_directory(&sandbox, &pending_name)?;
        let publish = || {
            let mut header = open_file(&pending, METADATA, true)?;
            header.write_all(&bytes)?;
            header.sync_all()?;

            let mut lease = open_file(&pending, LEASE, true)?;
            if !process_lock::try_lock_exclusive(&lease)? {
                return Err(io::Error::other("policy journal is already owned"));
            }
            lease.write_all(&retention.max_bytes.get().to_le_bytes())?;
            lease.write_all(&segment_bytes.to_le_bytes())?;
            lease.sync_all()?;
            let file = open_file(&pending, &segment_filename(1), true)?;
            file.sync_all()?;
            pending.sync_all()?;
            cap_fs::rename(
                &sandbox,
                Path::new(&pending_name),
                &sandbox,
                Path::new(&run_directory),
            )?;
            sandbox.sync_all()?;
            journal.root.sync_all()?;
            // On Unix the ambient cap handle can be O_PATH. Open "." for the directory sync.
            let mut options = cap_fs::OpenOptions::new();
            options.read(true).custom_flags(libc::O_DIRECTORY);
            cap_fs::open(&home, Path::new("."), &options)?.sync_all()?;
            Ok(Self {
                journal: Journal {
                    root: journal.root.try_clone()?,
                },
                directory: pending.try_clone()?,
                _lease: lease,
                file: Some(file),
                sandbox_id: metadata.sandbox_id,
                run_directory,
                segment: 1,
                segment_bytes,
                offset: 0,
                failed: false,
                retention,
            })
        };
        let result = publish();
        if result.is_err() {
            let _ = cap_fs::remove_dir_all(&sandbox, Path::new(&pending_name));
            let _ = cap_fs::remove_dir(&journal.root, Path::new(&sandbox_name));
        }
        result
    }

    /// Append a complete record. Sync a terminating violation before the
    /// networking engine can continue into teardown.
    pub fn append(&mut self, event: &NetworkEventRecord) -> io::Result<()> {
        self.append_entry(&Entry {
            timestamp_ms: Utc::now().timestamp_millis(),
            event: event.clone(),
        })
    }

    pub(crate) fn append_entry(&mut self, entry: &Entry) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other(
                "policy journal failed during an earlier write",
            ));
        }
        let mut bytes = serde_json::to_vec(entry)?;
        bytes.push(b'\n');
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(invalid("policy event record exceeds the size limit"));
        }
        if self.file.is_none() || self.offset + bytes.len() as u64 > self.segment_bytes {
            self.rotate()?;
        }

        let file = self.file.as_mut().expect("rotation opened the new segment");
        let result = file.write_all(&bytes).and_then(|()| {
            if entry.event.outcome == NetworkEventOutcome::BlockedAndTerminated {
                file.sync_data()
            } else {
                Ok(())
            }
        });
        if let Err(error) = result {
            // A partial record must never be followed by another record on the same line.
            self.failed = file.set_len(self.offset).is_err();
            return Err(error);
        }
        self.offset += bytes.len() as u64;
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        let mut guard = self.journal.lock_retention()?;
        let retention = guard.read_policy()?.unwrap_or(self.retention);
        if let Some(file) = &self.file {
            file.sync_data()?;
        }
        // Release the closing file before it becomes eligible for eviction.
        self.file = None;
        let segment = self.segment + 1;
        if let Some(expired) = segment
            .checked_sub(RETAINED_SEGMENTS)
            .filter(|index| *index > 0)
        {
            match cap_fs::remove_file(&self.directory, Path::new(&segment_filename(expired))) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        guard.make_room(
            retention,
            retention::Allocation::Rotate {
                sandbox_id: self.sandbox_id,
                run: &self.run_directory,
            },
        )?;
        let file = open_file(&self.directory, &segment_filename(segment), true)?;
        self.file = Some(file);
        self.segment = segment;
        self.offset = 0;
        self.directory.sync_all()
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn discover_runs(
    sandbox: &File,
    sandbox_id: i32,
    sandbox_name: Option<&str>,
    runs: &mut Vec<Run>,
) -> io::Result<()> {
    let entries = match cap_fs::read_base_dir(sandbox) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    for entry in entries {
        let name = entry?.file_name();
        let Some(name) = name.to_str().filter(|name| is_run_directory(name)) else {
            continue;
        };
        let read = || {
            let run = directory(sandbox, name, false)?;
            let metadata = read_metadata(&run, sandbox_id, name)?;
            if sandbox_name.is_some_and(|wanted| wanted != metadata.sandbox) {
                return Ok(None);
            }
            Ok::<_, io::Error>(Some(Run {
                metadata,
                segments: segment_lengths(&run)?,
            }))
        };
        match read() {
            Ok(Some(run)) => runs.push(run),
            Ok(None) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                tracing::warn!(sandbox_id, run = name, %error, "could not read policy event journal");
            }
        }
    }
    Ok(())
}

fn read_metadata(run: &File, sandbox_id: i32, name: &str) -> io::Result<RunMetadata> {
    let mut bytes = Vec::new();
    open_file(run, METADATA, false)?
        .take(MAX_METADATA_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_METADATA_BYTES {
        return Err(invalid("policy event metadata exceeds the size limit"));
    }
    let metadata: RunMetadata = serde_json::from_slice(&bytes)?;
    if metadata.schema != SCHEMA {
        return Err(invalid("unsupported policy journal metadata schema"));
    }
    if metadata.sandbox_id != sandbox_id || metadata.directory() != name {
        return Err(invalid(
            "policy journal metadata does not match its directory",
        ));
    }
    Ok(metadata)
}

fn segment_lengths(run: &File) -> io::Result<BTreeMap<u64, u64>> {
    let mut lengths = BTreeMap::new();
    for entry in cap_fs::read_base_dir(run)? {
        let name = entry?.file_name();
        let Some(number) = name.to_str().and_then(segment_number) else {
            continue;
        };
        match open_file(run, &segment_filename(number), false) {
            Ok(file) => {
                lengths.insert(number, file.metadata()?.len());
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(lengths)
}

fn segment_number(name: &str) -> Option<u64> {
    let number = name.strip_suffix(".jsonl")?.parse().ok()?;
    (number > 0 && segment_filename(number) == name).then_some(number)
}

fn segment_filename(number: u64) -> String {
    format!("{number:06}.jsonl")
}

fn visit_sandboxes(
    root: &File,
    mut visit: impl FnMut(&File, i32) -> io::Result<()>,
) -> io::Result<()> {
    for sandbox in cap_fs::read_base_dir(root)? {
        let entry_name = sandbox?.file_name();
        let Some((name, sandbox_id)) = entry_name
            .to_str()
            .and_then(|name| name.parse::<i32>().ok().map(|id| (name, id)))
            .filter(|(name, id)| *id > 0 && id.to_string() == *name)
        else {
            continue;
        };
        let sandbox = match directory(root, name, false) {
            Ok(sandbox) => sandbox,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        visit(&sandbox, sandbox_id)?;
    }
    Ok(())
}

fn is_run_directory(name: &str) -> bool {
    let Some((id, boot)) = name.split_once("-boot_") else {
        return false;
    };
    id.parse::<i32>().is_ok_and(|id| id > 0)
        && boot.len() == 32
        && boot.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn open_root(home: &Path) -> io::Result<File> {
    let home = cap_fs::open_ambient_dir(home, cap_primitives::ambient_authority())?;
    directory(&home, DIRECTORY, false)
}

fn directory(parent: &File, name: &str, create: bool) -> io::Result<File> {
    let path = Path::new(name);
    let mut created = false;
    if create {
        let mut options = cap_fs::DirOptions::new();
        options.mode(0o700);
        match cap_fs::create_dir(parent, path, &options) {
            Ok(()) => created = true,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    let file = open_directory(parent, path)?;
    if created {
        private_file::harden(&file, true)?;
    }
    private_file::verify(&file)?;
    Ok(file)
}

fn create_run_directory(parent: &File, name: &str) -> io::Result<File> {
    let mut options = cap_fs::DirOptions::new();
    options.mode(0o700);
    cap_fs::create_dir(parent, Path::new(name), &options)?;
    let file = open_directory(parent, Path::new(name))?;
    private_file::harden(&file, true)?;
    Ok(file)
}

fn open_directory(parent: &File, path: &Path) -> io::Result<File> {
    let mut options = cap_fs::OpenOptions::new();
    options.read(true).custom_flags(libc::O_DIRECTORY);
    options._cap_fs_ext_follow(cap_fs::FollowSymlinks::No);
    cap_fs::open(parent, path, &options)
}
fn open_file(parent: &File, name: &str, create: bool) -> io::Result<File> {
    let mut options = cap_fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        ._cap_fs_ext_follow(cap_fs::FollowSymlinks::No);
    if create {
        options.create_new(true).append(true).mode(0o600);
    }
    let file = cap_fs::open(parent, Path::new(name), &options)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(invalid(
            "policy journal entry is not a single-link regular file",
        ));
    }
    if create {
        private_file::harden(&file, false)?;
    }
    private_file::verify(&file)?;
    Ok(file)
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::fs;
    use std::num::NonZeroU64;
    use std::os::unix::fs::symlink;
    use std::sync::Barrier;
    use std::time::{Duration, SystemTime};

    use microsandbox_types::Direction;
    use microsandbox_types::network_event::NetworkEventKind;

    use super::*;

    fn owner_for(id: i32) -> RunMetadata {
        RunMetadata::new(
            "web".into(),
            id,
            id + 1,
            format!("boot_{id:032x}"),
            None,
            BTreeMap::from([("team".into(), "payments".into())]),
        )
    }

    fn owner() -> RunMetadata {
        owner_for(1)
    }

    fn event() -> NetworkEventRecord {
        let mut event = NetworkEventRecord::new(
            NetworkEventKind::Dns,
            NetworkEventOutcome::Denied,
            "a".repeat(48 * 1024),
            Direction::Egress,
            "udp",
        );
        event.run_id = Some(2);
        event
    }

    #[test]
    fn rotated_journal_keeps_its_newest_entries_and_rejects_expired_segments() {
        let home = tempfile::tempdir().unwrap();
        let mut writer =
            Writer::create(home.path(), owner(), Some(EventRetention::default())).unwrap();
        let event = event();
        let record = serde_json::to_vec(&Entry {
            timestamp_ms: 1767225600000,
            event: event.clone(),
        })
        .unwrap();
        let records_per_segment = SEGMENT_BYTES / (record.len() as u64 + 1);
        for _ in 0..(records_per_segment * RETAINED_SEGMENTS + 1) {
            writer.append(&event).unwrap();
        }
        drop(writer);

        let mut runs = Journal::open(home.path())
            .unwrap()
            .unwrap()
            .discover(Some("web"), None)
            .unwrap();
        let run = runs.pop().unwrap();
        assert!(runs.is_empty());
        assert_eq!(
            run.segments.keys().copied().collect::<Vec<_>>(),
            [2, 3, 4, 5]
        );
        assert!(
            matches!(run.read(home.path(), 1, 0), Err(error) if error.kind() == io::ErrorKind::InvalidData)
        );
        let mut tail = run.read(home.path(), 5, 0).unwrap();
        let (offset, entry) = tail.pop().unwrap();
        assert!(tail.is_empty());
        assert_eq!(entry.event, event);
        assert!(run.read(home.path(), 5, offset).unwrap().is_empty());
    }

    #[test]
    fn journal_refuses_a_linked_storage_root() {
        let home = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        symlink(outside.path(), home.path().join(DIRECTORY)).unwrap();

        assert!(Writer::create(home.path(), owner(), Some(EventRetention::default())).is_err());
        assert!(Journal::open(home.path()).is_err());
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
    }

    #[test]
    fn expiry_prunes_closed_segments_and_preserves_the_open_segment() {
        let home = tempfile::tempdir().unwrap();
        let limits = EventRetention {
            max_age: Duration::from_secs(60),
            max_bytes: NonZeroU64::new(384 * 1024).unwrap(),
        };
        let metadata = owner();
        let path = home
            .path()
            .join(DIRECTORY)
            .join("1")
            .join(metadata.directory());
        let mut writer = Writer::create(home.path(), metadata, Some(limits)).unwrap();
        let event = event();
        writer.append(&event).unwrap();
        writer.append(&event).unwrap();
        let expired = SystemTime::now() - limits.max_age - Duration::from_secs(10);
        for number in [1, 2] {
            File::open(path.join(segment_filename(number)))
                .unwrap()
                .set_modified(expired)
                .unwrap();
        }

        let another = Writer::create(home.path(), owner_for(2), Some(limits)).unwrap();
        assert!(!path.join(segment_filename(1)).exists());
        assert!(path.join(segment_filename(2)).exists());
        assert!(path.join(METADATA).exists());
        drop(writer);
        drop(another);

        let _last = Writer::create(home.path(), owner_for(3), Some(limits)).unwrap();
        assert!(!path.exists());
        assert!(!path.parent().unwrap().exists());
    }

    #[test]
    fn budget_pressure_evicts_only_the_oldest_closed_segment_needed() {
        let home = tempfile::tempdir().unwrap();
        let limits = EventRetention {
            max_bytes: NonZeroU64::new(360 * 1024).unwrap(),
            ..Default::default()
        };
        let mut writer = Writer::create(home.path(), owner(), Some(limits)).unwrap();
        let event = event();
        for _ in 0..3 {
            writer.append(&event).unwrap();
        }
        drop(writer);

        let _second = Writer::create(home.path(), owner_for(2), Some(limits)).unwrap();
        let _third = Writer::create(home.path(), owner_for(3), Some(limits)).unwrap();
        let runs = Journal::open(home.path())
            .unwrap()
            .unwrap()
            .discover(None, None)
            .unwrap();
        let first = &runs[0];
        assert_eq!(first.segments.keys().copied().collect::<Vec<_>>(), [2, 3]);
        assert_eq!(first.metadata.labels.get("team").unwrap(), "payments");
        assert_eq!(first.read(home.path(), 2, 0).unwrap()[0].1.event, event);
    }

    #[test]
    fn simultaneous_publishers_share_the_home_budget() {
        let home = tempfile::tempdir().unwrap();
        let limits = EventRetention {
            max_bytes: NonZeroU64::new(192 * 1024).unwrap(),
            ..Default::default()
        };
        let barrier = Barrier::new(4);
        std::thread::scope(|scope| {
            let attempts: Vec<_> = (1..=4)
                .map(|id| {
                    let barrier = &barrier;
                    let home = home.path();
                    scope.spawn(move || {
                        let result = Writer::create(home, owner_for(id), Some(limits));
                        // Hold admitted writers until all four attempts have settled.
                        barrier.wait();
                        result
                    })
                })
                .collect();
            let results: Vec<_> = attempts
                .into_iter()
                .map(|attempt| attempt.join().unwrap())
                .collect();
            assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 2);
            for error in results.iter().filter_map(|result| result.as_ref().err()) {
                assert!(error.to_string().contains("has reached its"));
            }
            assert_eq!(
                Journal::open(home.path())
                    .unwrap()
                    .unwrap()
                    .discover(None, None)
                    .unwrap()
                    .len(),
                2
            );
        });
    }

    #[test]
    fn rotation_reuses_the_reservation_when_two_recorders_fill_the_budget() {
        let home = tempfile::tempdir().unwrap();
        let limits = EventRetention {
            max_bytes: NonZeroU64::new(192 * 1024).unwrap(),
            ..Default::default()
        };
        let mut first = Writer::create(home.path(), owner(), Some(limits)).unwrap();
        let mut second = Writer::create(home.path(), owner_for(2), Some(limits)).unwrap();
        let event = event();
        let mut other = event.clone();
        other.run_id = Some(3);
        second.append(&other).unwrap();

        first.append(&event).unwrap();
        first.append(&event).unwrap();

        let runs = Journal::open(home.path())
            .unwrap()
            .unwrap()
            .discover(Some("web"), None)
            .unwrap();
        assert_eq!(runs[0].segments.keys().copied().collect::<Vec<_>>(), [2]);
        assert_eq!(runs[0].read(home.path(), 2, 0).unwrap()[0].1.event, event);
        assert_eq!(runs[1].read(home.path(), 1, 0).unwrap()[0].1.event, other);
    }

    #[test]
    fn new_budget_takes_effect_while_older_recorders_are_running() {
        let home = tempfile::tempdir().unwrap();
        let small = EventRetention {
            max_bytes: NonZeroU64::new(192 * 1024).unwrap(),
            ..Default::default()
        };
        let large = EventRetention::default();
        let mut old = Writer::create(home.path(), owner(), Some(small)).unwrap();
        let _new = Writer::create(home.path(), owner_for(2), Some(large)).unwrap();
        let event = event();
        old.append(&event).unwrap();
        old.append(&event).unwrap();
        let runs = Journal::open(home.path())
            .unwrap()
            .unwrap()
            .discover(None, Some(1))
            .unwrap();
        assert_eq!(runs[0].segments.keys().copied().collect::<Vec<_>>(), [1, 2]);

        assert!(Writer::create(home.path(), owner_for(3), Some(small)).is_err());
        assert!(Writer::create(home.path(), owner_for(4), None).is_err());
        old.append(&event).unwrap();
        let runs = Journal::open(home.path())
            .unwrap()
            .unwrap()
            .discover(None, Some(1))
            .unwrap();
        assert_eq!(runs[0].segments.keys().copied().collect::<Vec<_>>(), [3]);
        assert_eq!(runs[0].read(home.path(), 3, 0).unwrap()[0].1.event, event);
    }

    #[test]
    fn unknown_journal_schema_is_preserved_without_hiding_other_runs() {
        let home = tempfile::tempdir().unwrap();
        let original = owner();
        let metadata = home
            .path()
            .join(DIRECTORY)
            .join("1")
            .join(original.directory())
            .join(METADATA);
        let mut writer =
            Writer::create(home.path(), original, Some(EventRetention::default())).unwrap();
        writer.append(&event()).unwrap();
        drop(writer);
        let mut document: serde_json::Value =
            serde_json::from_slice(&fs::read(&metadata).unwrap()).unwrap();
        document["schema"] = serde_json::json!(2);
        fs::write(&metadata, serde_json::to_vec(&document).unwrap()).unwrap();
        let unknown = metadata.parent().unwrap();
        fs::remove_file(unknown.join(LEASE)).unwrap();
        let chunks = unknown.join("chunks");
        fs::create_dir(&chunks).unwrap();
        let chunk = chunks.join("old-events");
        fs::write(&chunk, vec![42; 160 * 1024]).unwrap();

        // The top-level files and a new writer fit within 256 KiB. The
        // nested file must be included for this admission to fail.
        let small = EventRetention {
            max_bytes: NonZeroU64::new(256 * 1024).unwrap(),
            ..Default::default()
        };
        let error = Writer::create(home.path(), owner_for(2), Some(small))
            .err()
            .unwrap();
        assert!(error.to_string().contains("byte budget"), "{error}");

        let retention = EventRetention {
            max_bytes: NonZeroU64::new(384 * 1024).unwrap(),
            ..Default::default()
        };
        let mut valid = Writer::create(home.path(), owner_for(2), Some(retention)).unwrap();
        let mut record = event();
        record.run_id = Some(3);
        valid.append(&record).unwrap();
        valid.append(&record).unwrap();
        let runs = Journal::open(home.path())
            .unwrap()
            .unwrap()
            .discover(None, None)
            .unwrap();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].metadata.run_id, 3);
        assert_eq!(runs[0].segments.keys().copied().collect::<Vec<_>>(), [2]);
        assert_eq!(runs[0].read(home.path(), 2, 0).unwrap()[0].1.event, record);
        assert!(metadata.exists());
        assert_eq!(fs::metadata(chunk).unwrap().len(), 160 * 1024);
        assert!(
            metadata
                .parent()
                .unwrap()
                .join(segment_filename(1))
                .exists()
        );
        drop(valid);
        fs::remove_file(unknown.join("chunks/old-events")).unwrap();
        let _fits_without_chunk = Writer::create(home.path(), owner_for(3), Some(small)).unwrap();
    }
}
