//! Shared filtered label state and the versioned JSONL writer.

use std::collections::{BTreeMap, BTreeSet};
#[cfg(unix)]
use std::fs::{File, OpenOptions};
use std::io;
#[cfg(unix)]
use std::io::Read;
#[cfg(any(unix, test))]
use std::io::Write;
#[cfg(unix)]
use std::os::fd::{AsRawFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::Condvar;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, mpsc};
use std::time::{Duration, Instant};

#[cfg(unix)]
use chrono::DateTime;
#[cfg(any(unix, test))]
use chrono::Utc;
use microsandbox_types::DeploymentProfile;
use microsandbox_utils::private_file;
use serde::Deserialize;
#[cfg(unix)]
use tokio::runtime::{Handle, RuntimeFlavor};
use tracing_subscriber::EnvFilter;
#[cfg(unix)]
use tracing_subscriber::fmt::MakeWriter;

use super::{LogLevel, RotatingLog};
use crate::launch::LabelRecordingPolicy;
#[cfg(any(unix, test))]
use crate::logging::jsonl::Data;
use crate::logging::jsonl::{LabelSnapshot, MAX_RECORD_BYTES, Record, StoredRecord, VERSION};
use crate::{RuntimeError, RuntimeResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const RECORDING_TARGET: &str = "microsandbox_runtime::recording";
const SEGMENT_BYTES: u64 = 10 * 1024 * 1024;
const QUEUED_RECORDS: usize = 256;
pub(super) const TEXT_BYTES: usize = 64 * 1024;
const FLUSH_TIMEOUT: Duration = Duration::from_millis(100);
#[cfg(unix)]
const PIPE_DRAIN_TIMEOUT: Duration = Duration::from_millis(200);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(super) type Snapshot = Arc<BTreeMap<String, String>>;

#[derive(Deserialize)]
pub(crate) struct SavedLabels {
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

/// Labels available to new log and event records after applying the recording policy.
pub(crate) struct ActiveLabels {
    current: RwLock<Option<Snapshot>>,
    excluded_prefixes: BTreeSet<String>,
    platform_keys: BTreeSet<String>,
}

#[derive(Clone)]
pub(super) struct Capture {
    sender: mpsc::SyncSender<PendingRecord>,
    labels: Arc<ActiveLabels>,
    filename: Arc<str>,
    stats: Arc<CaptureStats>,
}

#[derive(Default)]
struct CaptureStats {
    dropped: AtomicU64,
    failure: Mutex<Option<RuntimeError>>,
}

enum PendingRecord {
    Write(Record),
    Flush(mpsc::SyncSender<()>),
}

#[cfg(unix)]
pub(crate) struct KernelCapture {
    pub(crate) output: PathBuf,
    drain: Arc<KernelDrain>,
    // libkrun opens the console path inside Vm::enter().
    _write: OwnedFd,
}

#[cfg(unix)]
pub(crate) struct KernelDrain {
    pipe: PipeDrain,
    structured: Option<Capture>,
}

#[cfg(unix)]
struct PipeDrain {
    wake: Mutex<Option<OwnedFd>>,
    done: Mutex<mpsc::Receiver<()>>,
}

#[cfg(unix)]
struct TextCapture {
    capture: Capture,
    kernel: bool,
    bytes: Vec<u8>,
    initial: Option<(DateTime<Utc>, Option<Snapshot>)>,
}

#[cfg(unix)]
pub(crate) struct RuntimeCapture {
    trace: mpsc::SyncSender<PendingTrace>,
    trace_capacity: Arc<TraceCapacity>,
    dropped_traces: AtomicU64,
    pipe: PipeDrain,
    structured: Option<Capture>,
}

#[cfg(unix)]
#[derive(Default)]
struct TraceCapacity {
    shutdown_deadline: Mutex<Option<Instant>>,
    changed: Condvar,
}

#[cfg(unix)]
struct RuntimeOutput {
    legacy: Option<RotatingLog>,
    forward: Option<File>,
    needs_newline: bool,
}

#[cfg(unix)]
enum PendingTrace {
    Write(Vec<u8>),
    Flush {
        done: mpsc::SyncSender<()>,
        dropped: u64,
    },
}

/// Bind the process tracing subscriber to the capture owned by its runtime.
#[cfg(unix)]
struct RuntimeTraceWriter(Arc<RuntimeCapture>);

#[cfg(unix)]
struct TraceWriter {
    capture: Arc<RuntimeCapture>,
    initial: Option<(DateTime<Utc>, Option<Snapshot>)>,
    level: Option<String>,
    bytes: Vec<u8>,
}

struct SegmentWriter {
    file: RotatingLog,
    anchor: Option<(u64, Snapshot)>,
}

#[derive(Debug)]
enum WriteError {
    Encode,
    Storage(RuntimeError),
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl ActiveLabels {
    pub(crate) fn new(profile: DeploymentProfile, policy: LabelRecordingPolicy) -> Self {
        Self {
            current: RwLock::new(None),
            excluded_prefixes: policy
                .exclude_label_prefixes
                .unwrap_or_else(|| match profile {
                    DeploymentProfile::MultiTenant => BTreeSet::from([String::new()]),
                    _ => BTreeSet::new(),
                }),
            platform_keys: policy.retain_platform_label_keys,
        }
    }

    pub(crate) fn initialize(&self, mut labels: BTreeMap<String, String>) {
        labels.retain(|key, _| self.platform_keys.contains(key) || !self.excluded(key));
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(labels));
    }

    pub(crate) fn snapshot(&self) -> Option<Snapshot> {
        self.current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn update(&self, mut labels: BTreeMap<String, String>) {
        // The control executor serializes updates. Readers only take a reference
        // to an immutable snapshot and never hold a lock across file I/O.
        labels.retain(|key, _| !self.platform_keys.contains(key) && !self.excluded(key));
        if let Some(current) = self.snapshot() {
            for key in &self.platform_keys {
                if let Some(value) = current.get(key) {
                    labels.insert(key.clone(), value.clone());
                }
            }
            if labels == *current {
                return;
            }
        }
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(labels));
    }

    fn excluded(&self, key: &str) -> bool {
        self.excluded_prefixes
            .iter()
            .any(|prefix| key.starts_with(prefix))
    }
}

impl Capture {
    pub(super) fn open(
        log_dir: &Path,
        filename: &str,
        labels: Arc<ActiveLabels>,
    ) -> RuntimeResult<Self> {
        let mut writer = Some(SegmentWriter::open(log_dir, filename)?);
        let (sender, receiver) = mpsc::sync_channel(QUEUED_RECORDS);
        let stats = Arc::new(CaptureStats::default());
        let worker_stats = Arc::clone(&stats);
        std::thread::Builder::new()
            .name(filename.into())
            .spawn(move || {
                for record in receiver {
                    match record {
                        PendingRecord::Write(record) => {
                            let result = writer.as_mut().map(|writer| writer.write(&record));
                            match result {
                                Some(Ok(())) => continue,
                                Some(Err(WriteError::Storage(error))) => {
                                    writer = None;
                                    *worker_stats
                                        .failure
                                        .lock()
                                        .unwrap_or_else(PoisonError::into_inner) = Some(error);
                                }
                                Some(Err(WriteError::Encode)) | None => {}
                            }
                            worker_stats.dropped.fetch_add(1, Ordering::Relaxed);
                        }
                        PendingRecord::Flush(done) => {
                            let _ = done.try_send(());
                        }
                    }
                }
            })?;
        Ok(Self {
            sender,
            labels,
            filename: Arc::from(filename),
            stats,
        })
    }

    pub(super) fn snapshot(&self) -> Option<Snapshot> {
        self.labels.snapshot()
    }

    pub(super) fn submit(&self, record: Record) {
        // The legacy log and event writers have independent queues.
        if self.sender.try_send(PendingRecord::Write(record)).is_err() {
            self.stats.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) fn flush(&self) {
        let drained = flush_queue(&self.sender, PendingRecord::Flush);
        let dropped = self.stats.dropped.swap(0, Ordering::Relaxed);
        let failure = self
            .stats
            .failure
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        // Only the shutdown caller reports stats. Capture workers never
        // write into stderr or send diagnostics back into their own queue.
        if let Some(error) = failure {
            Self::report(format!(
                "structured log write failed for {}: {error}",
                self.filename
            ));
        }
        if dropped > 0 {
            Self::report(format!(
                "structured log {} dropped {dropped} records",
                self.filename
            ));
        }
        if !drained {
            Self::report(format!(
                "structured log {} did not drain before shutdown",
                self.filename
            ));
        }
    }

    fn report(message: String) {
        tracing::warn!(target: RECORDING_TARGET, "{message}");
    }

    #[cfg(unix)]
    fn text(self, kernel: bool) -> TextCapture {
        TextCapture {
            capture: self,
            kernel,
            bytes: Vec::new(),
            initial: None,
        }
    }
}

#[cfg(unix)]
impl KernelCapture {
    pub(crate) fn open(log_dir: &Path, labels: Arc<ActiveLabels>) -> RuntimeResult<Self> {
        let (read, write) = crate::runner::vm::create_pipe()?;
        let output = PathBuf::from(format!("/dev/fd/{}", write.as_raw_fd()));
        // Probe the path with the mode libkrun uses for its console backend.
        let probe = File::create(&output)?;
        let pipe = probe.metadata()?;
        let expected = File::from(write.try_clone()?).metadata()?;
        if pipe.ino() != expected.ino() || pipe.dev() != expected.dev() {
            return Err(io::Error::other("console capture path does not refer to its pipe").into());
        }
        drop(probe);

        let legacy = Self::open_legacy_file(&log_dir.join("kernel.log"))?;
        // A restored or silent guest can leave the console idle for the whole run.
        legacy.set_len(0)?;

        let structured = Capture::open(log_dir, "kernel.v1.jsonl", labels)
            .inspect_err(|error| tracing::warn!(%error, "could not open structured kernel log"))
            .ok();
        let mut text = structured.clone().map(|capture| capture.text(true));
        let mut legacy = Some(legacy);
        let pipe = PipeDrain::spawn("log-kernel", read, move |bytes| {
            if let Some(bytes) = bytes {
                if let Some(text) = &mut text {
                    text.receive(bytes);
                }
                if let Some(file) = &mut legacy
                    && let Err(error) = file.write_all(bytes)
                {
                    tracing::warn!(%error, "could not write the legacy kernel log");
                    legacy = None;
                }
            } else if let Some(text) = &mut text {
                text.flush();
            }
        })?;
        Ok(Self {
            output,
            drain: Arc::new(KernelDrain { pipe, structured }),
            _write: write,
        })
    }

    pub(crate) fn legacy_path(log_dir: &Path) -> io::Result<PathBuf> {
        let path = log_dir.join("kernel.log");
        Self::open_legacy_file(&path)?;
        Ok(path)
    }

    fn open_legacy_file(path: &Path) -> io::Result<File> {
        let file = match private_file::create_new_append(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)?,
            Err(error) => return Err(error),
        };
        private_file::verify_regular_file(&file, &file.metadata()?)?;
        Ok(file)
    }

    pub(crate) fn drain(&self) -> Arc<KernelDrain> {
        Arc::clone(&self.drain)
    }
}

#[cfg(unix)]
impl KernelDrain {
    pub(crate) fn finish(&self) {
        self.pipe.finish();
        if let Some(capture) = &self.structured {
            capture.flush();
        }
    }
}

#[cfg(unix)]
impl PipeDrain {
    fn spawn(
        name: &str,
        read: OwnedFd,
        mut consume: impl FnMut(Option<&[u8]>) + Send + 'static,
    ) -> RuntimeResult<Self> {
        let (wake_read, wake_write) = crate::runner::vm::create_pipe()?;
        let read_fd = read.as_raw_fd();
        let flags = unsafe { libc::fcntl(read_fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(read_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
        {
            return Err(io::Error::last_os_error().into());
        }

        let (done, wait) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                let mut reader = File::from(read);
                let mut buffer = [0; 4096];
                let mut poll = [
                    libc::pollfd {
                        fd: read_fd,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: wake_read.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                loop {
                    let ready = unsafe { libc::poll(poll.as_mut_ptr(), poll.len() as _, -1) };
                    if ready < 0 {
                        if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        break;
                    }

                    let draining = poll[1].revents != 0;
                    if draining {
                        poll[1].fd = -1;
                    }
                    let deadline = Instant::now() + PIPE_DRAIN_TIMEOUT;
                    if draining || poll[0].revents != 0 {
                        loop {
                            match reader.read(&mut buffer) {
                                Ok(0) => {
                                    consume(None);
                                    let _ = done.try_send(());
                                    return;
                                }
                                Ok(size) => consume(Some(&buffer[..size])),
                                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                                Err(_) => {
                                    consume(None);
                                    return;
                                }
                            }
                            // Check the wake descriptor between regular reads, even
                            // when a producer continuously keeps the pipe readable.
                            if !draining || Instant::now() >= deadline {
                                break;
                            }
                        }
                    }
                    if draining {
                        consume(None);
                        let _ = done.try_send(());
                        // Keep accepting late writes until the producer closes its fd.
                    }
                }
                consume(None);
            })?;
        Ok(Self {
            wake: Mutex::new(Some(wake_write)),
            done: Mutex::new(wait),
        })
    }

    fn finish(&self) {
        let wake = self
            .wake
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if wake.is_some() {
            // Closing the wake writer signals hangup without a potentially
            // blocking write or SIGPIPE if the capture worker already exited.
            drop(wake);
            let _ = self
                .done
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .recv_timeout(PIPE_DRAIN_TIMEOUT);
        }
    }
}

#[cfg(unix)]
impl TextCapture {
    pub(super) fn receive(&mut self, bytes: &[u8]) {
        let timestamp = Utc::now();
        let labels = self.capture.labels.snapshot();
        let mut rest = bytes;
        while !rest.is_empty() {
            self.initial
                .get_or_insert_with(|| (timestamp, labels.clone()));
            let limit = (TEXT_BYTES - self.bytes.len()).min(rest.len());
            let newline = rest[..limit].iter().position(|&byte| byte == b'\n');
            let n = newline.map_or(limit, |index| index + 1);
            self.bytes.extend_from_slice(&rest[..n]);
            rest = &rest[n..];
            if newline.is_some() || self.bytes.len() == TEXT_BYTES {
                self.flush();
            }
        }
    }

    pub(super) fn flush(&mut self) {
        if let Some((timestamp, labels)) = self.initial.take() {
            let text = String::from_utf8_lossy(&self.bytes).into_owned();
            self.bytes.clear();
            let data = if self.kernel {
                Data::Kernel { text }
            } else {
                Data::Runtime { level: None, text }
            };
            self.capture.submit(Record {
                timestamp,
                data,
                labels,
            });
        }
    }
}

#[cfg(unix)]
impl RuntimeCapture {
    pub(crate) fn open(
        log_dir: &Path,
        forward: Option<File>,
        labels: Option<Arc<ActiveLabels>>,
        stderr: OwnedFd,
    ) -> RuntimeResult<Arc<Self>> {
        let legacy = RotatingLog::new(log_dir, "runtime", SEGMENT_BYTES)
            .inspect_err(|error| tracing::warn!(%error, "could not open runtime log"))
            .ok();
        let structured = labels.and_then(|labels| {
            Capture::open(log_dir, "runtime.v1.jsonl", labels)
                .inspect_err(|error| eprintln!("could not open structured runtime log: {error}"))
                .ok()
        });
        let output = Arc::new(Mutex::new(RuntimeOutput {
            legacy,
            forward,
            needs_newline: false,
        }));
        let (trace, receiver) = mpsc::sync_channel(QUEUED_RECORDS);
        let trace_capacity = Arc::new(TraceCapacity::default());
        let worker_capacity = Arc::clone(&trace_capacity);
        let trace_output = Arc::clone(&output);
        std::thread::Builder::new()
            .name("log-tracing".into())
            .spawn(move || {
                for message in receiver {
                    worker_capacity.notify_space();
                    match message {
                        PendingTrace::Write(bytes) => trace_output
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .write(&bytes, true),
                        PendingTrace::Flush { done, dropped } => {
                            if dropped > 0 {
                                let warning =
                                    format!("runtime.log dropped {dropped} tracing records\n");
                                trace_output
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .write(warning.as_bytes(), true);
                            }
                            let _ = done.try_send(());
                        }
                    }
                }
            })?;

        let mut text = structured.clone().map(|capture| capture.text(false));
        let mut line = Vec::new();
        let pipe = PipeDrain::spawn("log-runtime", stderr, move |bytes| {
            let Some(bytes) = bytes else {
                if let Some(text) = &mut text {
                    text.flush();
                }
                if !line.is_empty() {
                    output
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .write(&line, false);
                    line.clear();
                }
                return;
            };
            if let Some(text) = &mut text {
                text.receive(bytes);
            }
            for part in bytes.split_inclusive(|&byte| byte == b'\n') {
                line.extend_from_slice(part);
                if part.ends_with(b"\n") || line.len() >= TEXT_BYTES {
                    output
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .write(&line, false);
                    line.clear();
                }
            }
        })?;
        Ok(Arc::new(Self {
            trace,
            trace_capacity,
            dropped_traces: AtomicU64::new(0),
            pipe,
            structured,
        }))
    }

    pub(crate) fn install_tracing(self: &Arc<Self>, level: LogLevel) {
        let _ = tracing_subscriber::fmt()
            .with_writer(RuntimeTraceWriter(Arc::clone(self)))
            .with_env_filter(runtime_filter(level))
            .with_ansi(false)
            .try_init();
    }

    pub(crate) fn start_shutdown(&self) {
        self.trace_capacity.start_shutdown();
    }

    pub(crate) fn finish(&self) {
        self.pipe.finish();
        if let Some(capture) = &self.structured {
            capture.flush();
        }
        let dropped = self.dropped_traces.swap(0, Ordering::Relaxed);
        let _ = flush_queue(&self.trace, |done| PendingTrace::Flush { done, dropped });
    }

    fn write_trace(&self, bytes: Vec<u8>) {
        let dropped = match self.trace.try_send(PendingTrace::Write(bytes)) {
            Ok(()) => false,
            Err(mpsc::TrySendError::Disconnected(_)) => true,
            Err(mpsc::TrySendError::Full(record)) => {
                let wait = || self.trace_capacity.send_when_ready(&self.trace, record);
                match Handle::try_current().map(|handle| handle.runtime_flavor()) {
                    // Let a replacement worker drive lifecycle timers and termination.
                    Ok(RuntimeFlavor::MultiThread) => !tokio::task::block_in_place(wait),
                    // The control listener shares this thread with every request.
                    Ok(_) => true,
                    Err(_) => !wait(),
                }
            }
        };
        if dropped {
            self.dropped_traces.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[cfg(unix)]
impl TraceCapacity {
    fn start_shutdown(&self) {
        let mut deadline = self
            .shutdown_deadline
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        deadline.get_or_insert_with(|| Instant::now() + FLUSH_TIMEOUT);
        self.changed.notify_all();
    }

    fn notify_space(&self) {
        // Synchronize with a producer checking the queue before it waits.
        let _deadline = self
            .shutdown_deadline
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.changed.notify_one();
    }

    fn send_when_ready(
        &self,
        sender: &mpsc::SyncSender<PendingTrace>,
        mut message: PendingTrace,
    ) -> bool {
        let mut deadline = self
            .shutdown_deadline
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        loop {
            match sender.try_send(message) {
                Ok(()) => return true,
                Err(mpsc::TrySendError::Disconnected(_)) => return false,
                Err(mpsc::TrySendError::Full(pending)) => message = pending,
            }

            // Periodically recheck the channel even if the receiver exits
            // unexpectedly without sending a notification.
            let remaining = deadline.map_or(Duration::from_secs(1), |deadline| {
                deadline.saturating_duration_since(Instant::now())
            });
            if remaining.is_zero() {
                return false;
            }
            (deadline, _) = self
                .changed
                .wait_timeout(deadline, remaining)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

#[cfg(unix)]
impl RuntimeOutput {
    fn write(&mut self, bytes: &[u8], trace: bool) {
        // An unterminated stderr line must not absorb the next tracing entry.
        if trace && self.needs_newline {
            self.write(b"\n", false);
        }
        if let Some(legacy) = &mut self.legacy {
            let _ = legacy.write(bytes);
        }
        if let Some(forward) = &mut self.forward {
            let _ = forward.write_all(bytes);
        }
        self.needs_newline = !bytes.ends_with(b"\n");
    }
}

#[cfg(unix)]
impl<'a> MakeWriter<'a> for RuntimeTraceWriter {
    type Writer = TraceWriter;

    fn make_writer(&'a self) -> Self::Writer {
        self.writer("info", false)
    }

    fn make_writer_for(&'a self, metadata: &tracing::Metadata<'_>) -> Self::Writer {
        self.writer(
            metadata.level().as_str(),
            metadata.target() != RECORDING_TARGET,
        )
    }
}

#[cfg(unix)]
impl RuntimeTraceWriter {
    fn writer(&self, level: &str, mirror: bool) -> TraceWriter {
        let initial = self
            .0
            .structured
            .as_ref()
            .filter(|_| mirror)
            .map(|capture| (Utc::now(), capture.labels.snapshot()));
        TraceWriter {
            capture: Arc::clone(&self.0),
            initial,
            level: Some(level.to_ascii_lowercase()),
            bytes: Vec::new(),
        }
    }
}

impl SegmentWriter {
    fn open(log_dir: &Path, filename: &str) -> RuntimeResult<Self> {
        private_file::create_private_dir_all(log_dir)?;
        let mut file = RotatingLog::open(log_dir.join(filename), SEGMENT_BYTES, true)?;
        // Each boot starts a new segment. An interrupted final record stays
        // isolated in its previous file and cannot swallow a fresh anchor.
        if file.len() > 0 {
            file.rotate()?;
        }
        Ok(Self { file, anchor: None })
    }

    fn write(&mut self, record: &Record) -> Result<(), WriteError> {
        let (mut line, mut anchor) = self.encode(record).map_err(|_| WriteError::Encode)?;
        if self.file.would_rotate(line.len()) {
            self.file.rotate().map_err(WriteError::Storage)?;
            self.anchor = None;
            (line, anchor) = self.encode(record).map_err(|_| WriteError::Encode)?;
        }
        let offset = self.file.len();
        self.file
            .append_record(&line)
            .map_err(WriteError::Storage)?;
        if let Some(labels) = anchor {
            self.anchor = Some((offset, labels));
        }
        Ok(())
    }

    fn encode(&self, record: &Record) -> io::Result<(Vec<u8>, Option<Snapshot>)> {
        let encode = |label_snapshot: Option<LabelSnapshot<&BTreeMap<String, String>>>| {
            let mut bytes = serde_json::to_vec(&StoredRecord {
                v: VERSION,
                ts: record.timestamp,
                data: &record.data,
                label_snapshot,
            })?;
            bytes.push(b'\n');
            Ok::<_, io::Error>(bytes)
        };
        if let Some(labels) = &record.labels {
            let existing = self
                .anchor
                .as_ref()
                .filter(|(_, saved)| Arc::ptr_eq(saved, labels));
            let snapshot = match existing {
                Some((offset, _)) => LabelSnapshot::Offset(*offset),
                None => LabelSnapshot::Labels(labels.as_ref()),
            };
            let bytes = encode(Some(snapshot))?;
            if bytes.len() <= MAX_RECORD_BYTES {
                return Ok((bytes, existing.is_none().then(|| Arc::clone(labels))));
            }
        }
        let bytes = encode(None)?;
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "structured record is too large",
            ));
        }
        Ok((bytes, None))
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

#[cfg(unix)]
impl Write for TraceWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for TraceWriter {
    fn drop(&mut self) {
        if self.bytes.is_empty() {
            return;
        }
        if let Some((timestamp, labels)) = self.initial.take()
            && let Some(writer) = &self.capture.structured
        {
            // Bound the structured copy of exceptionally large diagnostics.
            let text = String::from_utf8_lossy(&self.bytes[..self.bytes.len().min(TEXT_BYTES)])
                .into_owned();
            writer.submit(Record {
                timestamp,
                data: Data::Runtime {
                    level: self.level.take(),
                    text,
                },
                labels,
            });
        }

        self.capture.write_trace(std::mem::take(&mut self.bytes));
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

#[cfg(not(unix))]
pub(crate) fn install_tracing(level: LogLevel) {
    let _ = tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_env_filter(runtime_filter(level))
        .with_ansi(false)
        .try_init();
}

fn runtime_filter(level: LogLevel) -> EnvFilter {
    // OCI client debug diagnostics can include authentication material.
    EnvFilter::new(level.as_str()).add_directive("oci_client=info".parse().unwrap())
}

fn flush_queue<T>(
    sender: &mpsc::SyncSender<T>,
    barrier: impl FnOnce(mpsc::SyncSender<()>) -> T,
) -> bool {
    let deadline = Instant::now() + FLUSH_TIMEOUT;
    let (done, wait) = mpsc::sync_channel(1);
    send_before(sender, barrier(done), deadline)
        && wait
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .is_ok()
}

fn send_before<T>(sender: &mpsc::SyncSender<T>, mut pending: T, deadline: Instant) -> bool {
    loop {
        match sender.try_send(pending) {
            Ok(()) => return true,
            Err(mpsc::TrySendError::Disconnected(_)) => return false,
            Err(mpsc::TrySendError::Full(message)) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return false;
                }
                pending = message;
                std::thread::sleep(remaining.min(Duration::from_millis(1)));
            }
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::fs;

    use crate::logging::jsonl::SegmentReader;

    use super::*;

    #[test]
    fn structured_replays_changed_labels_and_rotates_an_interrupted_boot() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("runtime.v1.jsonl");
        let labels = ActiveLabels::new(
            DeploymentProfile::default(),
            LabelRecordingPolicy::default(),
        );
        labels.initialize(BTreeMap::from([("team".into(), "old".into())]));
        let mut writer = SegmentWriter::open(temp.path(), "runtime.v1.jsonl").unwrap();
        let record = |text: &str| Record {
            timestamp: Utc::now(),
            data: Data::Runtime {
                level: None,
                text: text.into(),
            },
            labels: labels.snapshot(),
        };
        writer.write(&record("before")).unwrap();
        labels.update(BTreeMap::from([("team".into(), "new".into())]));
        writer.write(&record("after")).unwrap();
        writer.write(&record("later")).unwrap();

        let mut reader = SegmentReader::open(&path).unwrap();
        let (offset, before) = reader.read(0).unwrap().unwrap();
        let (offset, after) = reader.read(offset).unwrap().unwrap();
        let (end, later) = SegmentReader::open(&path)
            .unwrap()
            .read(offset)
            .unwrap()
            .unwrap();
        assert_eq!(before.labels.as_ref().unwrap()["team"], "old");
        assert_eq!(after.labels.as_ref().unwrap()["team"], "new");
        assert_eq!(later.labels, after.labels);
        assert!(
            fs::read_to_string(&path)
                .unwrap()
                .lines()
                .last()
                .unwrap()
                .contains("\"offset\":")
        );

        drop(writer);
        fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"{")
            .unwrap();
        let mut next = SegmentWriter::open(temp.path(), "runtime.v1.jsonl").unwrap();
        next.write(&record("new boot")).unwrap();
        assert!(reader.read(end).unwrap().is_none());
        assert!(
            SegmentReader::open(&path)
                .unwrap()
                .read(0)
                .unwrap()
                .unwrap()
                .1
                .labels
                .is_some()
        );
    }

    #[test]
    fn open_structured_reader_survives_eviction_and_path_reuse() {
        let dir = tempfile::tempdir().unwrap();
        check_structured_rotation(dir.path());
    }

    #[cfg(windows)]
    #[test]
    fn long_structured_path_supports_creation_reopen_and_rotation() {
        use std::os::windows::ffi::OsStrExt;

        let root = tempfile::tempdir().unwrap();
        let name = "é".repeat(100);
        let dir = root.path().join(&name).join(&name).join(&name);
        let active = dir.join("exec.v1.jsonl");
        assert!(active.as_os_str().encode_wide().count() > 260);

        check_structured_rotation(&dir);

        let _reopened = SegmentWriter::open(&dir, "exec.v1.jsonl").unwrap();
        let mut current = SegmentReader::open(&active).unwrap();
        assert!(current.read(0).unwrap().is_none());
        let mut previous = SegmentReader::open(&dir.join("exec.v1.jsonl.1")).unwrap();
        let (_, previous) = previous.read(0).unwrap().unwrap();
        assert!(matches!(previous.data, Data::Exec { text, .. } if text == "new active"));
    }

    fn check_structured_rotation(dir: &Path) {
        let path = dir.join("exec.v1.jsonl");
        let mut writer = SegmentWriter::open(dir, "exec.v1.jsonl").unwrap();
        let labels = Arc::new(BTreeMap::from([("team".into(), "platform".into())]));
        let record = |text: &str| Record {
            timestamp: Utc::now(),
            data: Data::Exec {
                stream: microsandbox_types::LogSource::Stdout,
                session_id: Some(1),
                text: text.into(),
            },
            labels: Some(Arc::clone(&labels)),
        };
        writer.write(&record("original")).unwrap();
        writer.write(&record("original tail")).unwrap();
        let mut held = SegmentReader::open(&path).unwrap();
        let (next, _) = held.read(0).unwrap().unwrap();

        for text in [
            "younger 1",
            "younger 2",
            "younger 3",
            "younger 4",
            "new active",
        ] {
            writer.file.rotate().unwrap();
            writer.anchor = None;
            writer.write(&record(text)).unwrap();
        }

        let (_, tail) = held.read(next).unwrap().unwrap();
        assert!(matches!(tail.data, Data::Exec { text, .. } if text == "original tail"));
        assert_eq!(tail.labels.as_ref(), Some(&labels));

        let mut oldest = SegmentReader::open(&dir.join("exec.v1.jsonl.4")).unwrap();
        let (_, oldest) = oldest.read(0).unwrap().unwrap();
        assert!(matches!(oldest.data, Data::Exec { text, .. } if text == "younger 1"));

        let mut active = SegmentReader::open(&path).unwrap();
        let (_, active) = active.read(0).unwrap().unwrap();
        assert!(matches!(active.data, Data::Exec { text, .. } if text == "new active"));
    }

    #[test]
    fn multi_tenant_launch_without_policy_retains_no_user_labels() {
        let labels = ActiveLabels::new(
            DeploymentProfile::MultiTenant,
            LabelRecordingPolicy::default(),
        );
        labels.initialize(BTreeMap::from([("team".into(), "before".into())]));
        assert!(labels.snapshot().unwrap().is_empty());

        labels.update(BTreeMap::from([("team".into(), "after".into())]));
        assert!(labels.snapshot().unwrap().is_empty());
    }

    #[test]
    fn flush_waits_for_capacity_and_acknowledgment() {
        let (sender, receiver) = mpsc::sync_channel(1);
        sender
            .send(PendingRecord::Write(Record {
                timestamp: Utc::now(),
                data: Data::Runtime {
                    level: None,
                    text: "queued".into(),
                },
                labels: None,
            }))
            .unwrap();
        let (started, wait) = mpsc::sync_channel(0);
        let worker = std::thread::spawn(move || {
            wait.recv().unwrap();
            // Let the flush caller encounter a full queue before draining it.
            std::thread::sleep(Duration::from_millis(10));
            assert!(matches!(receiver.recv().unwrap(), PendingRecord::Write(_)));
            if let Ok(PendingRecord::Flush(done)) = receiver.recv_timeout(FLUSH_TIMEOUT) {
                done.send(()).unwrap();
            }
        });

        let drained = flush_queue(&sender, |done| {
            started.send(()).unwrap();
            PendingRecord::Flush(done)
        });
        worker.join().unwrap();

        assert!(drained);
    }

    #[test]
    fn oversized_record_does_not_stop_capture() {
        let temp = tempfile::tempdir().unwrap();
        let filename = "exec.v1.jsonl";
        let capture = Capture::open(
            temp.path(),
            filename,
            Arc::new(ActiveLabels::new(
                DeploymentProfile::default(),
                LabelRecordingPolicy::default(),
            )),
        )
        .unwrap();
        for text in ["x".repeat(MAX_RECORD_BYTES), "still recording".into()] {
            capture.submit(Record {
                timestamp: Utc::now(),
                data: Data::Exec {
                    stream: microsandbox_types::LogSource::Stdout,
                    session_id: Some(1),
                    text,
                },
                labels: None,
            });
        }
        assert!(flush_queue(&capture.sender, PendingRecord::Flush));
        assert_eq!(capture.stats.dropped.load(Ordering::Relaxed), 1);

        let mut reader = SegmentReader::open(&temp.path().join(filename)).unwrap();
        let (end, record) = reader.read(0).unwrap().unwrap();
        assert!(matches!(record.data, Data::Exec { text, .. } if text == "still recording"));
        assert!(reader.read(end).unwrap().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn runtime_trace_waits_for_capacity() {
        let (read, _write) = crate::runner::vm::create_pipe().unwrap();
        let (trace, receiver) = mpsc::sync_channel(1);
        let capture = Arc::new(RuntimeCapture {
            trace,
            trace_capacity: Arc::new(TraceCapacity::default()),
            dropped_traces: AtomicU64::new(0),
            pipe: PipeDrain::spawn("test-runtime-stderr", read, |_| {}).unwrap(),
            structured: None,
        });
        capture.write_trace(b"first\n".to_vec());

        let (done, wait) = mpsc::channel();
        let producer = Arc::clone(&capture);
        let thread = std::thread::spawn(move || {
            producer.write_trace(b"second\n".to_vec());
            done.send(()).unwrap();
        });

        assert_eq!(
            wait.recv_timeout(Duration::from_millis(50)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        let first = receiver.recv_timeout(Duration::from_secs(1)).unwrap();
        capture.trace_capacity.notify_space();
        assert!(matches!(first, PendingTrace::Write(bytes) if bytes == b"first\n"));
        wait.recv_timeout(Duration::from_secs(1)).unwrap();
        thread.join().unwrap();
        assert_eq!(capture.dropped_traces.load(Ordering::Relaxed), 0);

        let second = receiver.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(matches!(second, PendingTrace::Write(bytes) if bytes == b"second\n"));
    }

    #[cfg(unix)]
    #[test]
    fn current_thread_trace_cannot_stall_the_executor() {
        let (read, _write) = crate::runner::vm::create_pipe().unwrap();
        let (trace, receiver) = mpsc::sync_channel(1);
        let capture = Arc::new(RuntimeCapture {
            trace,
            trace_capacity: Arc::new(TraceCapacity::default()),
            dropped_traces: AtomicU64::new(0),
            pipe: PipeDrain::spawn("test-runtime-stderr", read, |_| {}).unwrap(),
            structured: None,
        });
        let writer = Arc::clone(&capture);
        let (ready, wait_ready) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            runtime.block_on(async {
                let (logged, wait_logged) = tokio::sync::oneshot::channel();
                tokio::spawn(async move {
                    writer.write_trace(b"queued\n".to_vec());
                    writer.write_trace(b"saturated\n".to_vec());
                    let _ = logged.send(());
                });
                wait_logged.await.unwrap();
                ready.send(()).unwrap();
            });
        });

        let responsive = wait_ready.recv_timeout(Duration::from_secs(2));
        let queued = receiver.try_recv();
        drop(receiver);
        thread.join().unwrap();

        assert_eq!(responsive, Ok(()));
        assert!(matches!(queued, Ok(PendingTrace::Write(bytes)) if bytes == b"queued\n"));
        assert_eq!(capture.dropped_traces.load(Ordering::Relaxed), 1);
    }

    #[cfg(unix)]
    #[test]
    fn stalled_trace_writers_keep_timers_running_and_wake_on_shutdown() {
        let (read, _write) = crate::runner::vm::create_pipe().unwrap();
        let (trace, receiver) = mpsc::sync_channel(1);
        let capture = Arc::new(RuntimeCapture {
            trace,
            trace_capacity: Arc::new(TraceCapacity::default()),
            dropped_traces: AtomicU64::new(0),
            pipe: PipeDrain::spawn("test-runtime-stderr", read, |_| {}).unwrap(),
            structured: None,
        });
        capture.write_trace(b"queued\n".to_vec());

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_time()
            .build()
            .unwrap();
        let (started, wait_started) = mpsc::channel();
        let (done, wait_done) = mpsc::channel();
        for _ in 0..2 {
            let capture = Arc::clone(&capture);
            let started = started.clone();
            let done = done.clone();
            runtime.spawn(async move {
                started.send(()).unwrap();
                capture.write_trace(b"waiting for space\n".to_vec());
                let _ = done.send(());
            });
        }
        drop(started);
        drop(done);

        for _ in 0..2 {
            wait_started.recv_timeout(Duration::from_secs(2)).unwrap();
        }
        let before_shutdown = wait_done.recv_timeout(Duration::from_millis(50));
        let (timer, wait_timer) = mpsc::channel();
        runtime.spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let _ = timer.send(());
        });
        let timer_result = wait_timer.recv_timeout(Duration::from_secs(2));

        // Start shutdown while the sink remains stalled and the queue stays full.
        capture.start_shutdown();
        let after_shutdown = [
            wait_done.recv_timeout(Duration::from_secs(2)),
            wait_done.recv_timeout(Duration::from_secs(2)),
        ];
        let queued = receiver.try_recv();
        drop(receiver);
        runtime.shutdown_timeout(Duration::from_secs(1));

        assert_eq!(before_shutdown, Err(mpsc::RecvTimeoutError::Timeout));
        assert_eq!(timer_result, Ok(()));
        assert_eq!(after_shutdown, [Ok(()), Ok(())]);
        assert_eq!(capture.dropped_traces.load(Ordering::Relaxed), 2);
        assert!(matches!(queued, Ok(PendingTrace::Write(bytes)) if bytes == b"queued\n"));
    }

    #[cfg(unix)]
    #[test]
    fn runtime_drain_keeps_trace_records_whole_and_flushes_partial_stderr() {
        let temp = tempfile::tempdir().unwrap();
        let labels = Arc::new(ActiveLabels::new(
            DeploymentProfile::default(),
            LabelRecordingPolicy::default(),
        ));
        let (read, write) = crate::runner::vm::create_pipe().unwrap();
        let capture = RuntimeCapture::open(temp.path(), None, Some(labels), read).unwrap();
        let mut stderr = File::from(write);
        let trace = format!("policy {}\n", "x".repeat(8192));
        capture.write_trace(trace.clone().into_bytes());
        stderr.write_all(b"raw line\nraw tail").unwrap();
        capture.finish();

        let legacy = fs::read_to_string(temp.path().join("runtime.log")).unwrap();
        assert!(legacy.contains(&trace));
        assert!(legacy.contains("raw line\n"));
        assert!(legacy.contains("raw tail"));

        let mut reader = SegmentReader::open(&temp.path().join("runtime.v1.jsonl")).unwrap();
        let (end, line) = reader.read(0).unwrap().unwrap();
        let (_, tail) = reader.read(end).unwrap().unwrap();
        assert!(matches!(line.data, Data::Runtime { text, .. } if text == "raw line\n"));
        assert!(matches!(tail.data, Data::Runtime { text, .. } if text == "raw tail"));

        // The drain acknowledges without closing the producer's pipe.
        stderr.write_all(b"late output\n").unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn structured_captures_the_same_kernel_bytes_in_both_formats() {
        let temp = tempfile::tempdir().unwrap();
        let labels = Arc::new(ActiveLabels::new(
            DeploymentProfile::default(),
            LabelRecordingPolicy::default(),
        ));
        labels.initialize(BTreeMap::from([("team".into(), "old".into())]));
        let path = temp.path().join("kernel.log");
        fs::write(&path, "previous boot").unwrap();
        let capture = KernelCapture::open(temp.path(), Arc::clone(&labels)).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);

        let mut console = fs::File::create(&capture.output).unwrap();
        console.write_all(b"before\n").unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while fs::metadata(&path).unwrap().len() == 0 {
            assert!(std::time::Instant::now() < deadline);
            std::thread::yield_now();
        }
        labels.update(BTreeMap::from([("team".into(), "new".into())]));
        console.write_all(b"after\nlater\n").unwrap();
        drop(console);
        capture.drain().finish();

        assert_eq!(fs::read(&path).unwrap(), b"before\nafter\nlater\n");
        let mut reader = SegmentReader::open(&temp.path().join("kernel.v1.jsonl")).unwrap();
        let mut offset = 0;
        for team in ["old", "new", "new"] {
            let (end, entry) = reader.read(offset).unwrap().unwrap();
            assert!(matches!(entry.data, Data::Kernel { .. }));
            assert_eq!(entry.labels.as_ref().unwrap()["team"], team);
            offset = end;
        }
        assert!(reader.read(offset).unwrap().is_none());
    }
}
