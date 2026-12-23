//! Replay and follow events across a local home.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use futures::StreamExt;
use futures::stream::{self, AbortHandle, Abortable, BoxStream, Fuse, SelectAll};
use tokio::time::{Instant, Interval, MissedTickBehavior};

use super::event_journal::JournalReplay;
use super::{EventStream, EventStreamOptions, EventStreamStart, LogRegistry, SandboxEvent};
use crate::context::{Context, LocalContext, SandboxOps};
use crate::sandbox::{SandboxId, SandboxListBuilder, SandboxRecord};
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const DISCOVERY_INTERVAL: Duration = Duration::from_secs(1);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

type NamedEvent = (Arc<FollowedSandbox>, MicrosandboxResult<SandboxEvent>);
type EventStreams = SelectAll<BoxStream<'static, NamedEvent>>;

struct FollowedSandbox {
    id: SandboxId,
    name: String,
}

struct EventFollower {
    local: LocalContext,
    options: EventStreamOptions,
    registry: LogRegistry,
    journals: Fuse<EventStream>,
    attached: HashMap<SandboxId, AbortHandle>,
    streams: EventStreams,
    discovery: Interval,
    deadline: Option<Instant>,
    discovering: bool,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LocalContext {
    pub(crate) async fn all_event_stream(
        &self,
        options: &EventStreamOptions,
    ) -> MicrosandboxResult<EventStream> {
        if matches!(options.start, EventStreamStart::From(_)) {
            return Err(MicrosandboxError::InvalidConfig(
                "all-sandbox replay requires a beginning or time-based start".into(),
            ));
        }

        let remaining = options.until.map(|until| (until - Utc::now()).to_std());
        if options.follow && !remaining.as_ref().is_some_and(Result::is_err) {
            let deadline = remaining
                .and_then(Result::ok)
                .and_then(|remaining| Instant::now().checked_add(remaining));
            let follower = EventFollower::open(self.clone(), options.clone(), deadline).await?;
            return Ok(Box::pin(stream::try_unfold(
                follower,
                |mut follower| async move { Ok(follower.next().await?.map(|event| (event, follower))) },
            )));
        }

        let options = EventStreamOptions {
            follow: false,
            ..options.clone()
        };
        let names = self
            .event_sandboxes()
            .await?
            .into_iter()
            .map(|sandbox| sandbox.name().to_owned())
            .collect();
        self.replay_all_events(names, &options).await
    }

    async fn event_sandboxes(&self) -> MicrosandboxResult<Vec<SandboxRecord>> {
        let backend = self.clone_shared();
        let mut query = SandboxListBuilder::default().limit(100);
        let mut sandboxes = Vec::new();

        loop {
            let page = self.list(backend.clone(), query).await?;
            sandboxes.extend(page.sandboxes);
            let Some(cursor) = page.next_cursor else {
                return Ok(sandboxes);
            };
            query = SandboxListBuilder::default().limit(100).cursor(cursor);
        }
    }
}

impl EventFollower {
    async fn open(
        local: LocalContext,
        options: EventStreamOptions,
        deadline: Option<Instant>,
    ) -> MicrosandboxResult<Self> {
        let registry = LogRegistry::new()?;
        let journal = JournalReplay::open(local.config().home(), None, None, &options).await?;
        let mut discovery = tokio::time::interval(DISCOVERY_INTERVAL);
        discovery.set_missed_tick_behavior(MissedTickBehavior::Skip);

        Ok(Self {
            local,
            options,
            registry,
            journals: journal.into_stream().fuse(),
            attached: HashMap::new(),
            streams: SelectAll::new(),
            discovery,
            deadline,
            discovering: true,
        })
    }

    async fn next(&mut self) -> MicrosandboxResult<Option<SandboxEvent>> {
        loop {
            tokio::select! {
                _ = self.discovery.tick(), if self.discovering => {
                    self.discovering = self.deadline.is_none_or(|deadline| Instant::now() < deadline);
                    self.refresh_streams().await?;
                }
                Some(event) = self.journals.next() => return event.map(Some),
                Some((sandbox, event)) = self.streams.next(), if !self.streams.is_empty() => {
                    match event {
                        Ok(event) => return Ok(Some(event)),
                        Err(MicrosandboxError::MissedRotation { .. } | MicrosandboxError::SandboxNotFound(_))
                            if sandbox.was_removed(&self.local).await? =>
                        {
                            self.attached.remove(&sandbox.id);
                        }
                        Err(error) => return Err(MicrosandboxError::Runtime(format!(
                            "read events for {}: {error}", sandbox.name,
                        ))),
                    }
                }
                else => return Ok(None),
            }
        }
    }

    async fn refresh_streams(&mut self) -> MicrosandboxResult<()> {
        let sandboxes: HashMap<_, _> = self
            .local
            .event_sandboxes()
            .await?
            .into_iter()
            .map(|sandbox| (sandbox.id(), sandbox))
            .collect();
        self.attached.retain(|id, handle| {
            let present = sandboxes.contains_key(id);
            if !present {
                handle.abort();
            }
            present
        });

        for (id, sandbox) in sandboxes {
            if self.attached.contains_key(&id) {
                continue;
            }
            // Include fallback events from a prior run that used managed recording.
            let events = match self
                .local
                .runtime_event_stream(sandbox.name(), &self.options, &self.registry, self.deadline)
                .await
            {
                Ok(events) => events,
                // A starting sandbox may not have its log directory yet.
                Err(MicrosandboxError::SandboxNotFound(_)) => continue,
                Err(error) => {
                    return Err(MicrosandboxError::Runtime(format!(
                        "open events for {}: {error}",
                        sandbox.name(),
                    )));
                }
            };
            let followed = Arc::new(FollowedSandbox {
                id: id.clone(),
                name: sandbox.name().to_owned(),
            });
            let (handle, registration) = AbortHandle::new_pair();
            let stream = Abortable::new(events, registration)
                .map(move |event| (Arc::clone(&followed), event))
                .boxed();
            self.streams.push(stream);
            self.attached.insert(id, handle);
        }
        Ok(())
    }
}

impl FollowedSandbox {
    async fn was_removed(&self, local: &LocalContext) -> MicrosandboxResult<bool> {
        match local.get(local.clone_shared(), &self.name).await {
            Ok(current) => Ok(current.id() != self.id),
            Err(MicrosandboxError::SandboxNotFound(_)) => Ok(true),
            Err(error) => Err(error),
        }
    }
}
