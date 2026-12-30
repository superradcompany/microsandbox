//! Read retained policy decisions without resolving a live sandbox or catalog row.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::path::PathBuf;
use std::time::Duration;

use chrono::Utc;
use futures::stream;
use microsandbox_runtime::logging::event_store::{EventStore, Run, RunReader};

use super::EventCategory;
use super::event::{EventStream, EventStreamOptions, SandboxEvent};
use super::{EventCursor, EventStreamStart};
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const POLL_INTERVAL: Duration = Duration::from_secs(1);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(super) struct EventReplay {
    home: PathBuf,
    name: Option<String>,
    sandbox_id: Option<i32>,
    options: EventStreamOptions,
    runs: VecDeque<Run>,
    positions: HashMap<String, (u64, u64)>,
    pending: VecDeque<SandboxEvent>,
    first_run_id: Option<i32>,
    segment: Option<(u64, RunReader)>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl EventReplay {
    pub(super) fn from_snapshot(
        home: PathBuf,
        name: Option<&str>,
        sandbox_id: Option<i32>,
        options: &EventStreamOptions,
        runs: VecDeque<Run>,
    ) -> Self {
        Self {
            home,
            name: name.map(str::to_owned),
            sandbox_id,
            options: options.clone(),
            runs,
            positions: HashMap::new(),
            pending: VecDeque::new(),
            first_run_id: None,
            segment: None,
        }
    }

    pub(super) async fn open(
        home: PathBuf,
        name: Option<&str>,
        sandbox_id: Option<i32>,
        options: &EventStreamOptions,
    ) -> MicrosandboxResult<Self> {
        let mut replay = Self::from_snapshot(home, name, sandbox_id, options, VecDeque::new());
        replay = tokio::task::spawn_blocking(move || {
            replay.refresh()?;
            if let EventStreamStart::From(cursor) = &replay.options.start {
                let (boot, segment, offset) = cursor.position();
                let Some(run) = replay.runs.iter().find(|run| run.metadata.boot_id == boot) else {
                    return Err(MicrosandboxError::InvalidCursor(
                        "policy event run was not retained for this sandbox".into(),
                    ));
                };
                let mut reader = run
                    .open_segment(&replay.home, segment)
                    .map_err(|error| MicrosandboxError::InvalidCursor(error.to_string()))?;
                reader
                    .validate_cursor(offset)
                    .map_err(|error| MicrosandboxError::InvalidCursor(error.to_string()))?;
                replay.first_run_id = Some(run.metadata.run_id);
                replay.positions.insert(boot, (segment, offset));
                replay
                    .runs
                    .retain(|run| Some(run.metadata.run_id) >= replay.first_run_id);
            }
            Ok::<_, MicrosandboxError>(replay)
        })
        .await
        .map_err(worker_error)??;
        Ok(replay)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.runs.is_empty()
    }

    pub(super) fn into_stream(self) -> EventStream {
        if !self.options.categories.is_empty()
            && !self.options.categories.contains(&EventCategory::Network)
        {
            return Box::pin(stream::empty());
        }
        Box::pin(stream::try_unfold(self, |mut replay| async move {
            loop {
                if let Some(event) = replay.pending.pop_front() {
                    return Ok(Some((event, replay)));
                }

                let caught_up = replay.runs.is_empty();
                if caught_up {
                    if !replay.options.follow {
                        return Ok(None);
                    }
                    let delay = match replay.options.until {
                        Some(until) => match (until - Utc::now()).to_std() {
                            Ok(remaining) => remaining.min(POLL_INTERVAL),
                            Err(_) => return Ok(None),
                        },
                        None => POLL_INTERVAL,
                    };
                    tokio::time::sleep(delay).await;
                }
                replay = tokio::task::spawn_blocking(move || {
                    if caught_up {
                        replay.refresh()?;
                    } else {
                        replay.read_batch()?;
                    }
                    Ok::<_, MicrosandboxError>(replay)
                })
                .await
                .map_err(worker_error)??;
            }
        }))
    }

    fn refresh(&mut self) -> MicrosandboxResult<()> {
        let name = self.name.as_deref().filter(|_| self.sandbox_id.is_none());
        let runs = match EventStore::open(&self.home)? {
            Some(store) => store.discover(name, self.sandbox_id)?,
            None => Vec::new(),
        };
        self.runs = runs
            .into_iter()
            .filter(|run| self.first_run_id.is_none_or(|id| id <= run.metadata.run_id))
            .collect();
        let boots: HashSet<_> = self
            .runs
            .iter()
            .map(|run| run.metadata.boot_id.as_str())
            .collect();
        self.positions
            .retain(|boot, _| boots.contains(boot.as_str()));
        Ok(())
    }

    fn read_batch(&mut self) -> MicrosandboxResult<()> {
        let Some(run) = self.runs.front() else {
            return Ok(());
        };
        let saved = self.positions.get(&run.metadata.boot_id).copied();
        let candidate = run.segments.iter().find(|(segment, length)| {
            saved.is_none_or(|(previous, offset)| {
                **segment > previous || (**segment == previous && **length > offset)
            })
        });
        let Some((&segment, _)) = candidate else {
            self.segment = None;
            self.runs.pop_front();
            return Ok(());
        };
        if let Some((previous, _)) = saved
            && !run.segments.contains_key(&previous)
        {
            tracing::warn!(
                sandbox = run.metadata.sandbox,
                run_id = run.metadata.run_id,
                previous,
                segment,
                "event store advanced past the last read segment"
            );
            self.positions
                .insert(run.metadata.boot_id.clone(), (segment, 0));
        }
        let offset = saved
            .filter(|(previous, _)| *previous == segment)
            .map_or(0, |(_, offset)| offset);
        if self
            .segment
            .as_ref()
            .is_none_or(|(number, _)| *number != segment)
        {
            match run.open_segment(&self.home, segment) {
                Ok(reader) => self.segment = Some((segment, reader)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    tracing::warn!(
                        sandbox = run.metadata.sandbox,
                        run_id = run.metadata.run_id,
                        segment,
                        "event store segment expired during replay"
                    );
                    self.runs.front_mut().unwrap().segments.remove(&segment);
                    return Ok(());
                }
                Err(error) => return Err(error.into()),
            }
        }
        let (_, reader) = self
            .segment
            .as_mut()
            .expect("opened the current event log segment");
        let entries = reader.read_labeled(offset)?;
        if entries.is_empty() {
            // A partial active line will be retried after refreshing its length.
            self.segment = None;
            self.runs.pop_front();
            return Ok(());
        }
        let since_ms = self.options.since_ms();
        for (offset, row) in entries {
            let entry = row.entry;
            self.positions
                .insert(run.metadata.boot_id.clone(), (segment, offset));
            if since_ms.is_some_and(|since| entry.timestamp_ms < since)
                || self
                    .options
                    .until
                    .is_some_and(|until| entry.timestamp_ms >= until.timestamp_millis())
            {
                continue;
            }
            let cursor =
                EventCursor::for_position(&run.metadata.boot_id, segment, offset, since_ms);
            self.pending.push_back(SandboxEvent::from_record(
                run.metadata.sandbox.clone(),
                entry.timestamp_ms,
                cursor,
                entry.event,
                row.labels,
            )?);
        }
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(super) fn worker_error(error: tokio::task::JoinError) -> MicrosandboxError {
    MicrosandboxError::Runtime(format!("event store reader task: {error}"))
}
