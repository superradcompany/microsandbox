//! Streaming engine. The [`LogEngine`] takes a
//! `&[LogFileConfig]` describing the streamable files, filters them
//! by the caller's requested sources, opens a reader for each
//! surviving file, and merges their outputs into one async
//! [`futures::Stream`] of [`LogEntry`] values — with optional
//! follow semantics and per-source cursor resume.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use futures::Stream;
use futures::stream;
use notify::Watcher;

use crate::host_file::HostFilePolicy;
use crate::{MicrosandboxError, MicrosandboxResult};

use super::cursor::{FilePosition, LogCursor};
use super::parser::{FileHandle, ParsedChunk, ParserKind};
use super::types::{LogEntry, LogSource};
use super::watch::LogSubscription;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const FALLBACK_POLL_INTERVAL: Duration = Duration::from_secs(2);

//--------------------------------------------------------------------------------------------------
// LogFileConfig
//--------------------------------------------------------------------------------------------------

/// On-disk format of a log file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LogFileFormat {
    /// JSON Lines, one record per line.
    Jsonl,
    /// Plain text, one entry per line, RFC 3339 timestamp prefix
    /// optional. All entries surface as [`LogSource::System`].
    Text,
}

/// Static description of one streamable log file. The engine takes
/// a `&[LogFileConfig]` at construction time and builds one reader
/// per entry whose `produces` intersects the caller's requested
/// sources.
pub(crate) struct LogFileConfig {
    /// Base filename within the directory passed to
    /// [`super::log_stream`].
    pub(crate) filename: &'static str,
    /// On-disk format.
    pub(crate) format: LogFileFormat,
    /// Highest rotation index. `0` means non-rotating — the file at
    /// the bare name is the only one ever read; on inode change
    /// the reader silently resets to the new file.
    pub(crate) max_rotation_index: usize,
    /// Which [`LogSource`] values entries from this file may
    /// carry. Used at stream construction to decide whether to
    /// open a reader for the file at all.
    pub(crate) produces: &'static [LogSource],
}

//--------------------------------------------------------------------------------------------------
// RotationConfig
//--------------------------------------------------------------------------------------------------

/// Per-reader rotation policy. `max_index == 0` denotes a
/// non-rotating file. `max_index > 0` enables the chain walker.
struct RotationConfig {
    host_file_policy: HostFilePolicy,
    log_dir: PathBuf,
    filename: String,
    max_index: usize,
}

impl RotationConfig {
    fn rotates(&self) -> bool {
        self.max_index > 0
    }

    /// Resolve the on-disk path for a rotation index. `0` is the
    /// live file (bare filename), `N>0` is `<filename>.N`.
    fn path(&self, index: usize) -> PathBuf {
        if index == 0 {
            self.log_dir.join(&self.filename)
        } else {
            self.log_dir.join(format!("{}.{index}", self.filename))
        }
    }

    async fn open_file(&self, index: usize) -> MicrosandboxResult<Option<FileHandle>> {
        FileHandle::open(
            &self.path(index),
            &self.host_file_policy,
            #[cfg(windows)]
            self.rotates(),
        )
        .await
    }

    async fn generation(&self, index: usize) -> MicrosandboxResult<Option<u64>> {
        // Windows file IDs are available only through an open handle.
        #[cfg(windows)]
        if self.rotates() {
            return Ok(self.open_file(index).await?.map(|file| file.inode));
        }
        Ok(FileHandle::generation_of_path(&self.path(index)).await)
    }

    /// Pin the whole readable range before returning any history. A rotation
    /// between two opens can otherwise skip a generation or add it twice.
    async fn open_chain(
        &self,
        resume: Option<FilePosition>,
        joins_rotated_text: bool,
    ) -> MicrosandboxResult<VecDeque<Option<FileHandle>>> {
        // Limit retries if the writer is rotating faster than we can open files.
        const ATTEMPTS: usize = 4;
        'retry: for attempt in 0..ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(1 << (attempt - 1))).await;
            }
            let mut chain = VecDeque::new();
            for index in 0..=self.max_index {
                let file = self.open_file(index).await?;
                let matched = matches!((&file, resume), (Some(src), Some(pos)) if src.inode == pos.generation);
                chain.push_front(file);
                if matched {
                    break;
                }
            }

            // Include gaps in the check. They break partial text lines and
            // can also indicate a rename in progress.
            for (index, slot) in chain.iter().rev().enumerate() {
                if self.generation(index).await? != slot.as_ref().map(|file| file.inode) {
                    continue 'retry;
                }
            }

            if let Some(pos) = resume {
                let Some(file) = chain
                    .front_mut()
                    .and_then(Option::as_mut)
                    .filter(|file| file.inode == pos.generation)
                else {
                    return Err(MicrosandboxError::InvalidCursor(format!(
                        "{} generation {} is not in the current rotation chain. Restart from retained logs",
                        self.filename, pos.generation
                    )));
                };
                if pos.offset > file.file.metadata().await?.len() {
                    return Err(MicrosandboxError::InvalidCursor(format!(
                        "{} position is past the end of the file. Restart from retained logs",
                        self.filename
                    )));
                }
                file.offset = pos.offset;
            }

            // A writer shifts .1 to .2 before moving the active file to .1.
            // Don't discard an unfinished line across this temporary gap.
            // A missing active file is fine: .1 can already contain new data.
            let mut retained = chain.iter().skip_while(|slot| slot.is_none());
            let gap = retained.any(Option::is_none) && retained.any(Option::is_some);
            // Only fresh JSONL replay can safely skip a missing file.
            // Text may have a partial line on either side of the gap.
            if gap && (joins_rotated_text || resume.is_some() || attempt + 1 < ATTEMPTS) {
                continue 'retry;
            }

            return Ok(chain);
        }
        Err(MicrosandboxError::Runtime(format!(
            "{} rotation chain is incomplete or changing. Retry the log stream",
            self.filename
        )))
    }
}

//--------------------------------------------------------------------------------------------------
// LogStreamStart
//--------------------------------------------------------------------------------------------------

/// Where a [`super::log_stream`] starts emitting from.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub enum LogStreamStart {
    /// Begin at the oldest available entry across the rotation
    /// chain. With `System` in sources, plain-text files like
    /// `runtime.log` / `kernel.log` are also drained from their
    /// start.
    #[default]
    Beginning,

    /// Begin at the first entry whose timestamp is at or after this
    /// instant.
    Since(DateTime<Utc>),

    /// Resume each source from the per-source position recorded in
    /// this cursor.
    ///
    /// Returns [`MicrosandboxError::InvalidCursor`] upfront if any
    /// rotating file's generation can no longer be located in the
    /// current rotation chain.
    From(LogCursor),
}

//--------------------------------------------------------------------------------------------------
// LogStreamOptions
//--------------------------------------------------------------------------------------------------

/// Options for [`super::log_stream`].
#[derive(Debug, Clone, Default)]
pub struct LogStreamOptions {
    /// Sources to include. If empty, defaults to
    /// `Stdout` + `Stderr` + `Output`. Include `System` to also
    /// interleave plain-text system files (and `system`-tagged
    /// JSONL entries) into the stream.
    pub sources: Vec<LogSource>,

    /// Where to begin emitting from.
    pub start: LogStreamStart,

    /// Optional upper bound on entry timestamp. The stream ends as
    /// soon as an entry with timestamp at or after this is observed
    /// (without emitting it).
    pub until: Option<DateTime<Utc>>,

    /// If `true`, the stream stays open past current EOF on each
    /// source and yields new entries as the producers append. If
    /// `false`, the stream ends once the historical content has
    /// been drained.
    pub follow: bool,
}

//--------------------------------------------------------------------------------------------------
// LogEngine
//--------------------------------------------------------------------------------------------------

/// Outcome of one engine step: keep going, end the stream cleanly,
/// or surface a terminal error to the consumer.
enum StepResult {
    Continue,
    Terminate,
    Error(MicrosandboxError),
}

/// One reader plus its most-recently-emitted [`FilePosition`]. The
/// position is folded into each entry's [`LogCursor`] so consumers
/// can resume per-source.
struct ReaderState {
    reader: Reader,
    last_position: FilePosition,
}

struct PositionedLogEntry {
    entry: LogEntry,
    reader_idx: usize,
    position: FilePosition,
}

pub(crate) struct LogEngine {
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,

    readers: Vec<ReaderState>,
    initial_positions: Vec<FilePosition>,
    pending: VecDeque<PositionedLogEntry>,

    follow: FollowMode,

    finished: bool,
}

impl LogEngine {
    /// Open one reader per [`LogFileConfig`] whose `produces` set
    /// intersects `sources`. When `follow` is true, also build a
    /// private filesystem watcher on `log_dir` so [`step`] can wake
    /// promptly on new writes (the standalone behavior).
    pub(crate) async fn new(
        log_dir: PathBuf,
        log_files: &'static [LogFileConfig],
        sources: Vec<LogSource>,
        start: &LogStreamStart,
        until: Option<DateTime<Utc>>,
        follow: bool,
        host_file_policy: HostFilePolicy,
    ) -> MicrosandboxResult<Self> {
        let mode = if follow {
            FollowMode::standalone(&log_dir)?
        } else {
            FollowMode::Off
        };
        Self::assemble(
            log_dir,
            log_files,
            sources,
            start,
            until,
            mode,
            host_file_policy,
        )
        .await
    }

    /// Like [`new`](Self::new) with `follow = true`, but wake from a
    /// shared [`LogRegistry`](super::watch::LogRegistry)
    /// subscription rather than a private watcher.
    pub(crate) async fn new_registry(
        log_dir: PathBuf,
        log_files: &'static [LogFileConfig],
        sources: Vec<LogSource>,
        start: &LogStreamStart,
        until: Option<DateTime<Utc>>,
        subscription: LogSubscription,
        host_file_policy: HostFilePolicy,
    ) -> MicrosandboxResult<Self> {
        Self::assemble(
            log_dir,
            log_files,
            sources,
            start,
            until,
            FollowMode::Registry(subscription),
            host_file_policy,
        )
        .await
    }

    /// Build readers and assemble the engine around a prepared follow
    /// mode. Shared by the standalone and registry-backed constructors.
    async fn assemble(
        log_dir: PathBuf,
        log_files: &'static [LogFileConfig],
        sources: Vec<LogSource>,
        start: &LogStreamStart,
        until: Option<DateTime<Utc>>,
        follow: FollowMode,
        host_file_policy: HostFilePolicy,
    ) -> MicrosandboxResult<Self> {
        if let LogStreamStart::From(cursor) = start
            && cursor.windows_file_ids != cfg!(windows)
            && LogCursor::has_file_position(&cursor.positions)
        {
            return Err(MicrosandboxError::InvalidCursor(
                "this cursor uses incompatible file identifiers. After a Windows SDK upgrade, restart from the beginning of retained logs and save a new cursor".into(),
            ));
        }
        let since = match start {
            LogStreamStart::Since(t) => Some(*t),
            _ => None,
        };

        let selected: Vec<&LogFileConfig> = log_files
            .iter()
            .filter(|c| c.produces.iter().any(|s| sources.contains(s)))
            .collect();

        let mut readers = Vec::with_capacity(selected.len());
        let mut initial_positions = Vec::with_capacity(selected.len());
        for (idx, config) in selected.iter().enumerate() {
            let initial_position = match start {
                LogStreamStart::From(c) => c.positions.get(idx).copied().unwrap_or_default(),
                _ => FilePosition::default(),
            };
            let reader = Reader::open(
                config,
                &log_dir,
                &sources,
                start,
                initial_position,
                host_file_policy.clone(),
            )
            .await?;
            initial_positions.push(initial_position);
            readers.push(ReaderState {
                reader,
                last_position: initial_position,
            });
        }

        Ok(Self {
            since,
            until,
            readers,
            initial_positions,
            pending: VecDeque::new(),
            follow,
            finished: false,
        })
    }

    /// Snapshot the watermark across every active source as a
    /// [`LogCursor`]. Called per emitted entry so the cursor on
    /// that entry reflects the complete cross-source state at emit
    /// time.
    fn snapshot_cursor(&self) -> LogCursor {
        LogCursor::local(self.readers.iter().map(|r| r.last_position).collect())
    }

    pub(crate) async fn drain_sorted_snapshot(
        mut self,
    ) -> MicrosandboxResult<(Vec<LogEntry>, LogCursor)> {
        let mut entries = Vec::new();
        loop {
            while let Some(entry) = self.pending.pop_front() {
                entries.push(entry);
            }
            if self.finished {
                break;
            }
            match self.step().await {
                StepResult::Continue => continue,
                StepResult::Terminate => break,
                StepResult::Error(e) => return Err(e),
            }
        }
        let end_cursor = self.snapshot_cursor();
        entries.sort_by_key(|e| e.entry.timestamp);

        let mut positions = self.initial_positions.clone();
        for entry in &mut entries {
            positions[entry.reader_idx] = entry.position;
            entry.entry.cursor = LogCursor::local(positions.clone());
        }

        Ok((entries.into_iter().map(|e| e.entry).collect(), end_cursor))
    }

    /// Drive every reader once: parse any newly-available entries,
    /// stamp them with a fresh cursor, and queue them in `pending`.
    /// If nothing parsed and `follow` is on, await a filesystem
    /// event (or a poll fallback) before signaling `Continue`.
    async fn step(&mut self) -> StepResult {
        let mut any_progress = false;

        for idx in 0..self.readers.len() {
            let since = self.since;
            let parsed = match self.readers[idx].reader.read_chunk(since).await {
                Ok(p) => p,
                Err(e) => return StepResult::Error(e),
            };
            if parsed.made_progress {
                any_progress = true;
            }
            for (mut entry, position) in parsed.entries {
                self.readers[idx].last_position = position;
                entry.cursor = self.snapshot_cursor();
                self.pending.push_back(PositionedLogEntry {
                    entry,
                    reader_idx: idx,
                    position,
                });
            }
            if let Some(position) = parsed.position {
                self.readers[idx].last_position = position;
            }
        }

        if any_progress {
            return StepResult::Continue;
        }

        if !self.follow.is_following() {
            return StepResult::Terminate;
        }

        let follow = &mut self.follow;
        tokio::select! {
            _ = follow.wait() => StepResult::Continue,
            _ = tokio::time::sleep(FALLBACK_POLL_INTERVAL) => StepResult::Continue,
        }
    }

    /// Consume the engine and yield its entries as a [`futures::Stream`].
    /// Drains `pending` first, then drives [`step`] until termination;
    /// on error the stream yields one `Err` and ends.
    pub(crate) fn into_stream(
        self,
    ) -> impl Stream<Item = MicrosandboxResult<LogEntry>> + Send + 'static + use<> {
        stream::unfold(self, |mut state| async move {
            loop {
                if let Some(positioned) = state.pending.pop_front() {
                    if let Some(until) = state.until
                        && positioned.entry.timestamp >= until
                    {
                        return None;
                    }
                    return Some((Ok(positioned.entry), state));
                }
                if state.finished {
                    return None;
                }
                match state.step().await {
                    StepResult::Continue => continue,
                    StepResult::Terminate => return None,
                    StepResult::Error(e) => {
                        state.finished = true;
                        return Some((Err(e), state));
                    }
                }
            }
        })
    }
}

//--------------------------------------------------------------------------------------------------
// FollowMode
//--------------------------------------------------------------------------------------------------

/// How a following engine learns the log files may have new bytes. Every
/// variant is just a wake — "read again" — so the fallback poll still
/// applies whenever the engine is following.
enum FollowMode {
    /// Not following; the stream ends at EOF.
    Off,
    /// Following via this stream's own private watcher.
    Standalone {
        _watcher: notify::RecommendedWatcher,
        rx: tokio::sync::mpsc::UnboundedReceiver<()>,
    },
    /// Following via a subscription to the shared registry's watcher.
    Registry(LogSubscription),
}

impl FollowMode {
    /// Build this stream's own non-recursive watcher on `log_dir`. The
    /// callback runs on a background thread and forwards only the wake
    /// signal so the async [`step`](LogEngine::step) loop can park
    /// between writes.
    fn standalone(log_dir: &Path) -> MicrosandboxResult<Self> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
            if let Ok(event) = res {
                use notify::EventKind;
                if matches!(
                    event.kind,
                    EventKind::Modify(_) | EventKind::Create(_) | EventKind::Remove(_)
                ) {
                    let _ = tx.send(());
                }
            }
        })
        .map_err(|e| MicrosandboxError::Custom(format!("log watcher init failed: {e}")))?;

        watcher
            .watch(log_dir, notify::RecursiveMode::NonRecursive)
            .map_err(|e| MicrosandboxError::Custom(format!("log watcher subscribe failed: {e}")))?;

        Ok(FollowMode::Standalone {
            _watcher: watcher,
            rx,
        })
    }

    fn is_following(&self) -> bool {
        !matches!(self, FollowMode::Off)
    }

    /// Await the next wake. For a `Registry` subscription a closed sender
    /// (`changed()` → `Err`) degrades to poll-only rather than
    /// terminating — the stream's own registration clone keeps the
    /// sender open, so this only guards a torn-down registry. Never
    /// resolves for `Off`; callers gate on [`is_following`](Self::is_following).
    async fn wait(&mut self) {
        match self {
            FollowMode::Off => std::future::pending::<()>().await,
            FollowMode::Standalone { rx, .. } => {
                let _ = rx.recv().await;
            }
            FollowMode::Registry(subscription) => {
                if subscription.changed().await.is_err() {
                    std::future::pending::<()>().await
                }
            }
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Reader
//--------------------------------------------------------------------------------------------------

struct Reader {
    parser: ParserKind,
    rotation: RotationConfig,
    backfill: VecDeque<Option<FileHandle>>,
    live: Option<FileHandle>,
    initial_live_offset: u64,
}

impl Reader {
    /// Prepare a reader for one log file. For rotating files we
    /// pre-queue the rotated siblings (oldest-first) when starting
    /// from `Beginning`, or walk the rotation chain to locate the
    /// cursor's generation when resuming from a [`LogCursor`].
    async fn open(
        config: &LogFileConfig,
        log_dir: &Path,
        sources: &[LogSource],
        start: &LogStreamStart,
        initial_position: FilePosition,
        host_file_policy: HostFilePolicy,
    ) -> MicrosandboxResult<Self> {
        let rotation = RotationConfig {
            host_file_policy,
            log_dir: log_dir.to_path_buf(),
            filename: config.filename.to_string(),
            max_index: config.max_rotation_index,
        };
        let parser = match config.format {
            LogFileFormat::Jsonl => ParserKind::Jsonl {
                sources: sources.to_vec(),
            },
            LogFileFormat::Text => ParserKind::text(rotation.rotates()),
        };

        if initial_position.rotated_runtime && !parser.joins_rotated_text() {
            return Err(MicrosandboxError::InvalidCursor(
                "this log cursor requires access to rotated runtime logs".into(),
            ));
        }

        let mut reader = Self {
            parser,
            rotation,
            backfill: VecDeque::new(),
            live: None,
            initial_live_offset: initial_position.offset,
        };
        if reader.rotation.rotates() {
            let resume = (matches!(start, LogStreamStart::From(_))
                && initial_position != FilePosition::default())
            .then_some(initial_position);
            reader.pin_chain(resume).await?;
        }
        Ok(reader)
    }

    async fn pin_chain(&mut self, resume: Option<FilePosition>) -> MicrosandboxResult<()> {
        self.backfill = self
            .rotation
            .open_chain(resume, self.parser.joins_rotated_text())
            .await?;
        // If the writer is between rename and create, keep the newest
        // available file as the anchor for subsequent rotations.
        while let Some(slot) = self.backfill.pop_back() {
            if slot.is_some() {
                self.live = slot;
                break;
            }
        }
        Ok(())
    }

    /// Read rotated files first, then the live file. A live file can
    /// become a backfill file while the reader still has it open.
    async fn read_chunk(
        &mut self,
        since: Option<DateTime<Utc>>,
    ) -> MicrosandboxResult<ParsedChunk> {
        if self.live.is_none() && self.rotation.rotates() {
            self.pin_chain(None).await?;
            if self.live.is_none() {
                return Ok(ParsedChunk::default());
            }
        }

        while let Some(slot) = self.backfill.front_mut() {
            if let Some(src) = slot {
                let mut chunk = self.parser.parse_from(src, since).await?;
                if chunk.made_progress {
                    if self.parser.joins_rotated_text() {
                        chunk.mark_rotated_runtime();
                    }
                    return Ok(chunk);
                }
            } else {
                self.parser.reset_text_continuation();
            }
            self.backfill.pop_front();
        }

        if self.live.is_none() {
            let Some(mut src) = self.rotation.open_file(0).await? else {
                return Ok(ParsedChunk::default());
            };
            src.offset = self.initial_live_offset;
            self.live = Some(src);
        }

        let live = self.live.as_mut().unwrap();
        let mut chunk = self.parser.parse_from(live, since).await?;
        if chunk.made_progress {
            if self.parser.joins_rotated_text()
                && self.rotation.generation(0).await? != Some(live.inode)
            {
                chunk.mark_rotated_runtime();
            }
            return Ok(chunk);
        }

        let current_inode = self.rotation.generation(0).await?;
        if current_inode == Some(live.inode) {
            return Ok(chunk);
        }
        if !self.rotation.rotates() {
            return self.replace_live().await;
        }

        // Reopen from the exact byte we drained, including any partial
        // text buffered by the parser. The previous file may have grown
        // between our EOF read and the rename. Pin and verify every newer
        // file even if the writer hasn't recreated the active path yet.
        let previous = FilePosition::new(live.inode, live.offset);
        match self.pin_chain(Some(previous)).await {
            Err(MicrosandboxError::InvalidCursor(_)) => {
                return Err(MicrosandboxError::MissedRotation {
                    dropped_from_offset: previous.offset,
                });
            }
            result => result?,
        }
        if !self.backfill.is_empty() {
            chunk.made_progress = true;
            return Ok(chunk);
        }

        // We caught the writer between rename and create. Recheck the
        // old file for a final append between the EOF read and rename.
        let latest = self
            .live
            .as_mut()
            .expect("a verified resume always has a file");
        let mut tail = self.parser.parse_from(latest, since).await?;
        if self.parser.joins_rotated_text() {
            tail.mark_rotated_runtime();
        }
        Ok(tail)
    }

    /// Non-rotating file's inode changed (e.g. truncate + rewrite):
    /// reopen the live FD against the new inode. Any data on the
    /// previous inode that wasn't read is lost by design — this
    /// case is reserved for files that don't promise retention.
    async fn replace_live(&mut self) -> MicrosandboxResult<ParsedChunk> {
        if let Some(src) = self.rotation.open_file(0).await? {
            self.live = Some(src);
        }
        Ok(ParsedChunk::default())
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use futures::StreamExt;

    const LOG_FILES: &[LogFileConfig] = &[
        LogFileConfig {
            filename: "exec.log",
            format: LogFileFormat::Jsonl,
            max_rotation_index: 4,
            produces: &[
                LogSource::Stdout,
                LogSource::Stderr,
                LogSource::Output,
                LogSource::System,
            ],
        },
        LogFileConfig {
            filename: "runtime.log",
            format: LogFileFormat::Text,
            max_rotation_index: 4,
            produces: &[LogSource::System],
        },
        LogFileConfig {
            filename: "kernel.log",
            format: LogFileFormat::Text,
            max_rotation_index: 0,
            produces: &[LogSource::System],
        },
    ];

    fn make_jsonl_line(ts: &str, source: &str, data: &str, id: Option<u64>) -> String {
        match id {
            Some(id) => format!(r#"{{"t":"{ts}","s":"{source}","d":"{data}","id":{id}}}"#),
            None => format!(r#"{{"t":"{ts}","s":"{source}","d":"{data}"}}"#),
        }
    }

    fn write_lines(path: &Path, lines: &[String]) {
        let mut blob = String::new();
        for l in lines {
            blob.push_str(l);
            blob.push('\n');
        }
        std::fs::write(path, blob).unwrap();
    }

    fn make_dir_with_exec(lines: &[String]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        write_lines(&dir.path().join("exec.log"), lines);
        dir
    }

    async fn make_state(
        log_dir: PathBuf,
        opts: &LogStreamOptions,
    ) -> MicrosandboxResult<LogEngine> {
        let sources = LogSource::effective(&opts.sources);
        LogEngine::new(
            log_dir,
            LOG_FILES,
            sources,
            &opts.start,
            opts.until,
            opts.follow,
            HostFilePolicy::Standard,
        )
        .await
    }

    async fn collect_with_timeout<S>(
        stream: S,
        timeout: Duration,
    ) -> Vec<MicrosandboxResult<LogEntry>>
    where
        S: Stream<Item = MicrosandboxResult<LogEntry>> + Unpin,
    {
        let mut out = Vec::new();
        let mut s = stream;
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            let remaining = deadline - now;
            match tokio::time::timeout(remaining, s.next()).await {
                Ok(Some(item)) => out.push(item),
                Ok(None) => break,
                Err(_) => break,
            }
        }
        out
    }

    #[tokio::test]
    async fn backfill_without_follow_drains_and_ends() {
        let lines = vec![
            make_jsonl_line("2026-04-30T20:32:59.000Z", "stdout", "a", Some(1)),
            make_jsonl_line("2026-04-30T20:33:00.000Z", "stdout", "b", Some(1)),
        ];
        let dir = make_dir_with_exec(&lines);
        let state = make_state(
            dir.path().to_path_buf(),
            &LogStreamOptions {
                follow: false,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let items =
            collect_with_timeout(Box::pin(state.into_stream()), Duration::from_secs(2)).await;
        assert_eq!(items.len(), 2);
        let entries: Vec<_> = items.into_iter().map(|r| r.unwrap()).collect();
        assert_eq!(entries[0].data, Bytes::from("a".as_bytes()));
        assert_eq!(entries[1].data, Bytes::from("b".as_bytes()));
        assert!(entries[1].cursor.positions[0].offset > entries[0].cursor.positions[0].offset);
    }

    #[tokio::test]
    async fn follow_picks_up_new_appends() {
        let initial = vec![make_jsonl_line(
            "2026-04-30T20:32:59.000Z",
            "stdout",
            "first",
            Some(1),
        )];
        let dir = make_dir_with_exec(&initial);
        let path = dir.path().to_path_buf();
        let state = make_state(
            path.clone(),
            &LogStreamOptions {
                follow: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let stream = state.into_stream();
        tokio::pin!(stream);

        let first = tokio::time::timeout(Duration::from_secs(3), stream.next())
            .await
            .expect("first entry within 3s")
            .expect("stream not ended")
            .expect("not an error");
        assert_eq!(first.data, Bytes::from("first".as_bytes()));

        let mut blob = String::new();
        for l in &initial {
            blob.push_str(l);
            blob.push('\n');
        }
        blob.push_str(&make_jsonl_line(
            "2026-04-30T20:33:00.000Z",
            "stdout",
            "second",
            Some(1),
        ));
        blob.push('\n');
        std::fs::write(path.join("exec.log"), blob).unwrap();

        let second = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("second entry within 5s")
            .expect("stream not ended")
            .expect("not an error");
        assert_eq!(second.data, Bytes::from("second".as_bytes()));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_rejects_unverifiable_legacy_positions_before_and_after_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let active = dir.path().join("runtime.log");
        std::fs::write(&active, b"first\n").unwrap();
        let exec = dir.path().join("exec.log");
        std::fs::write(&exec, b"output\n").unwrap();
        // v0.8.7 used a hash of creation time and length as the generation.
        let legacy_exec = FileHandle::generation_of_meta(&exec.metadata().unwrap());
        let cursor = LogCursor {
            windows_file_ids: false,
            positions: vec![FilePosition::new(legacy_exec, 7)],
        };
        let opts = LogStreamOptions {
            start: LogStreamStart::From(cursor.to_string().parse().unwrap()),
            ..Default::default()
        };
        let result = make_state(dir.path().to_owned(), &opts).await;
        assert!(
            matches!(result, Err(MicrosandboxError::InvalidCursor(message)) if message.contains("save a new cursor"))
        );

        let legacy = FileHandle::generation_of_meta(&active.metadata().unwrap());
        let cursor = LogCursor {
            windows_file_ids: false,
            positions: vec![
                FilePosition::default(),
                FilePosition::new(legacy, 6),
                FilePosition::default(),
            ],
        };
        let opts = LogStreamOptions {
            sources: vec![LogSource::System],
            start: LogStreamStart::From(cursor.to_string().parse().unwrap()),
            ..Default::default()
        };
        let result = make_state(dir.path().to_owned(), &opts).await;
        assert!(
            matches!(result, Err(MicrosandboxError::InvalidCursor(message)) if message.contains("save a new cursor"))
        );

        std::fs::rename(&active, dir.path().join("runtime.log.1")).unwrap();
        std::fs::write(&active, b"other\n").unwrap();
        let result = make_state(dir.path().to_owned(), &opts).await;
        assert!(
            matches!(result, Err(MicrosandboxError::InvalidCursor(message)) if message.contains("save a new cursor"))
        );
    }

    #[tokio::test]
    async fn catch_incomplete_rotation_before_initial_text_replay() {
        let dir = tempfile::tempdir().unwrap();
        let active = dir.path().join("runtime.log");
        std::fs::write(dir.path().join("runtime.log.2"), b"check").unwrap();
        std::fs::write(&active, b"point\n").unwrap();

        for start in [
            LogStreamStart::Beginning,
            LogStreamStart::Since(DateTime::UNIX_EPOCH),
        ] {
            for follow in [false, true] {
                let options = LogStreamOptions {
                    sources: vec![LogSource::System],
                    start: start.clone(),
                    follow,
                    ..Default::default()
                };
                let result = make_state(dir.path().to_owned(), &options).await;
                assert!(
                    matches!(result, Err(MicrosandboxError::Runtime(message)) if message.contains("Retry the log stream"))
                );
            }
        }

        std::fs::rename(&active, dir.path().join("runtime.log.1")).unwrap();
        std::fs::write(&active, b"next\n").unwrap();
        let options = LogStreamOptions {
            sources: vec![LogSource::System],
            ..Default::default()
        };
        let state = make_state(dir.path().to_owned(), &options).await.unwrap();
        let (lines, _) = state.drain_sorted_snapshot().await.unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].data, "checkpoint\n");
        assert_eq!(lines[1].data, "next\n");
    }

    #[tokio::test]
    async fn catch_up_reads_newer_backups_before_the_active_file_is_recreated() {
        let dir = tempfile::tempdir().unwrap();
        let active = dir.path().join("runtime.log");
        let backup = dir.path().join("runtime.log.1");
        std::fs::write(&active, b"first\ncheck").unwrap();
        let mut reader = Reader::open(
            &LOG_FILES[1],
            dir.path(),
            &[LogSource::System],
            &LogStreamStart::Beginning,
            FilePosition::default(),
            HostFilePolicy::Standard,
        )
        .await
        .unwrap();
        let first = reader.read_chunk(None).await.unwrap();
        assert_eq!(first.entries[0].0.data, "first\n");

        // The next rotation has renamed the active file, but has not
        // created its replacement. The second file is already readable.
        std::fs::rename(&active, dir.path().join("runtime.log.2")).unwrap();
        std::fs::write(&backup, b"point\n").unwrap();
        let mut lines = Vec::new();
        for _ in 0..5 {
            let chunk = reader.read_chunk(None).await.unwrap();
            for (entry, pos) in chunk.entries {
                assert!(pos.rotated_runtime);
                lines.push(entry.data);
            }
            if !chunk.made_progress {
                break;
            }
        }
        assert_eq!(lines, ["checkpoint\n"]);
        assert!(!reader.read_chunk(None).await.unwrap().made_progress);

        std::fs::write(&active, b"third\n").unwrap();
        assert!(reader.read_chunk(None).await.unwrap().made_progress);
        let third = reader.read_chunk(None).await.unwrap();
        assert_eq!(third.entries[0].0.data, "third\n");
        assert!(!third.entries[0].1.rotated_runtime);
    }

    #[tokio::test]
    async fn catch_up_preserves_a_split_line_while_a_backup_is_moving() {
        let dir = tempfile::tempdir().unwrap();
        let active = dir.path().join("runtime.log");
        std::fs::write(&active, b"check").unwrap();
        let mut reader = Reader::open(
            &LOG_FILES[1],
            dir.path(),
            &[LogSource::System],
            &LogStreamStart::Beginning,
            FilePosition::default(),
            HostFilePolicy::Standard,
        )
        .await
        .unwrap();
        assert!(reader.read_chunk(None).await.unwrap().made_progress);

        // Freeze the writer between .1 -> .2 and active -> .1. A bounded
        // retry must not consume the suffix, reset the line or report EOF.
        std::fs::rename(&active, dir.path().join("runtime.log.2")).unwrap();
        std::fs::write(&active, b"point\n").unwrap();
        let result = reader.read_chunk(None).await;
        assert!(
            matches!(result, Err(MicrosandboxError::Runtime(message)) if message.contains("rotation chain"))
        );

        std::fs::rename(&active, dir.path().join("runtime.log.1")).unwrap();
        std::fs::write(&active, b"third\n").unwrap();
        let mut lines = Vec::new();
        loop {
            let chunk = reader.read_chunk(None).await.unwrap();
            if !chunk.made_progress {
                break;
            }
            lines.extend(chunk.entries.into_iter().map(|(entry, _)| entry.data));
        }
        assert_eq!(lines, ["checkpoint\n", "third\n"]);
    }

    #[tokio::test]
    async fn catches_up_when_rotation_shifts_the_slots_before_open() {
        for config in &LOG_FILES[..2] {
            let dir = tempfile::tempdir().unwrap();
            let live_path = dir.path().join(config.filename);
            let write_entry = |body: &str| {
                let line = match config.format {
                    LogFileFormat::Jsonl => {
                        make_jsonl_line("2026-04-30T20:33:00.000Z", "stdout", body, Some(1))
                    }
                    LogFileFormat::Text => format!("2026-04-30T20:33:00.000Z {body}"),
                };
                write_lines(&live_path, &[line]);
            };
            write_entry("first");

            let mut reader = Reader::open(
                config,
                dir.path(),
                config.produces,
                &LogStreamStart::Beginning,
                FilePosition::default(),
                HostFilePolicy::Standard,
            )
            .await
            .unwrap();
            let first = reader.read_chunk(None).await.unwrap();
            assert_eq!(first.entries.len(), 1);

            let rotate = |new_body: &str| {
                for generation in (0..3).rev() {
                    let from = reader.rotation.path(generation);
                    let to = reader.rotation.path(generation + 1);
                    if from.exists() {
                        std::fs::rename(from, to).unwrap();
                    }
                }
                write_entry(new_body);
            };
            rotate("second");
            rotate("third");
            rotate("fourth");

            let mut bodies = Vec::new();
            loop {
                let chunk = reader.read_chunk(None).await.unwrap();
                if !chunk.made_progress {
                    break;
                }
                for (entry, _) in chunk.entries {
                    bodies.push(String::from_utf8_lossy(&entry.data).trim_end().to_owned());
                }
            }

            assert_eq!(bodies, ["second", "third", "fourth"], "{}", config.filename);
        }
    }

    #[tokio::test]
    async fn resume_from_cursor_starts_after_that_entry() {
        let lines = vec![
            make_jsonl_line("2026-04-30T20:32:59.000Z", "stdout", "a", Some(1)),
            make_jsonl_line("2026-04-30T20:33:00.000Z", "stdout", "b", Some(1)),
            make_jsonl_line("2026-04-30T20:33:01.000Z", "stdout", "c", Some(1)),
        ];
        let dir = make_dir_with_exec(&lines);
        let state = make_state(dir.path().to_path_buf(), &LogStreamOptions::default())
            .await
            .unwrap();
        let items =
            collect_with_timeout(Box::pin(state.into_stream()), Duration::from_secs(2)).await;
        let entries: Vec<_> = items.into_iter().map(|r| r.unwrap()).collect();
        assert_eq!(entries.len(), 3);
        let cursor_after_b = entries[1].cursor.clone();

        let state2 = make_state(
            dir.path().to_path_buf(),
            &LogStreamOptions {
                start: LogStreamStart::From(cursor_after_b),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let items2 =
            collect_with_timeout(Box::pin(state2.into_stream()), Duration::from_secs(2)).await;
        let entries2: Vec<_> = items2.into_iter().map(|r| r.unwrap()).collect();
        assert_eq!(entries2.len(), 1);
        assert_eq!(entries2[0].data, Bytes::from("c".as_bytes()));
    }

    #[tokio::test]
    async fn invalid_cursor_yields_error_upfront() {
        let dir = make_dir_with_exec(&[make_jsonl_line(
            "2026-04-30T20:32:59.000Z",
            "stdout",
            "a",
            Some(1),
        )]);
        let bogus = LogCursor::local(vec![FilePosition::new(u64::MAX, 0)]);
        let result = make_state(
            dir.path().to_path_buf(),
            &LogStreamOptions {
                start: LogStreamStart::From(bogus),
                ..Default::default()
            },
        )
        .await;
        match result {
            Err(MicrosandboxError::InvalidCursor(_)) => {}
            Err(other) => panic!("expected InvalidCursor, got: {other:?}"),
            Ok(_) => panic!("expected InvalidCursor, got Ok state"),
        }
    }

    #[tokio::test]
    async fn drains_rotated_files_in_chronological_order() {
        let dir = tempfile::tempdir().unwrap();
        write_lines(
            &dir.path().join("exec.log.1"),
            &[make_jsonl_line(
                "2026-04-30T20:30:00.000Z",
                "stdout",
                "old",
                Some(1),
            )],
        );
        write_lines(
            &dir.path().join("exec.log"),
            &[make_jsonl_line(
                "2026-04-30T20:33:00.000Z",
                "stdout",
                "new",
                Some(1),
            )],
        );
        let state = make_state(dir.path().to_path_buf(), &LogStreamOptions::default())
            .await
            .unwrap();
        let items =
            collect_with_timeout(Box::pin(state.into_stream()), Duration::from_secs(2)).await;
        let entries: Vec<_> = items.into_iter().map(|r| r.unwrap()).collect();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].data, Bytes::from("old".as_bytes()));
        assert_eq!(entries[1].data, Bytes::from("new".as_bytes()));
    }

    #[tokio::test]
    async fn includes_runtime_log_when_system_requested() {
        let dir = tempfile::tempdir().unwrap();
        write_lines(
            &dir.path().join("exec.log"),
            &[make_jsonl_line(
                "2026-04-30T20:33:00.000Z",
                "stdout",
                "user-output",
                Some(1),
            )],
        );
        write_lines(
            &dir.path().join("runtime.log"),
            &["2026-04-30T20:30:00.000Z  INFO starting up".to_string()],
        );
        let state = make_state(
            dir.path().to_path_buf(),
            &LogStreamOptions {
                sources: vec![LogSource::Stdout, LogSource::System],
                follow: false,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let items =
            collect_with_timeout(Box::pin(state.into_stream()), Duration::from_secs(2)).await;
        let entries: Vec<_> = items.into_iter().map(|r| r.unwrap()).collect();
        assert!(
            entries.iter().any(|e| e.data == "user-output".as_bytes()),
            "missing user-output entry: {entries:?}"
        );
        assert!(
            entries.iter().any(|e| e.source == LogSource::System
                && std::str::from_utf8(&e.data)
                    .unwrap_or("")
                    .contains("starting up")),
            "missing runtime.log system entry: {entries:?}"
        );
    }
}
