//! Subscription to structured sandbox events.

#[cfg(all(unix, feature = "local"))]
use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::pin::Pin;
#[cfg(all(unix, feature = "local"))]
use std::sync::Arc;

use chrono::{DateTime, Utc};
use futures::Stream;
#[cfg(all(unix, feature = "local"))]
use futures::{StreamExt, TryStreamExt, stream};
#[cfg(all(unix, feature = "local"))]
use microsandbox_db::entity::sandbox as sandbox_entity;
#[cfg(all(unix, feature = "local"))]
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QuerySelect};

pub use microsandbox_types::network_event::{
    NetworkEventKind, NetworkEventOutcome, NetworkEventRecord, NetworkEventSecret,
};

#[cfg(all(unix, feature = "local"))]
use microsandbox_types::network_event::{RECORD_PREFIX, VERSION};

#[cfg(all(unix, feature = "local"))]
use super::cursor::{CombinedEventAnchor, CombinedEventCursor};
#[cfg(all(unix, feature = "local"))]
use super::event_journal::JournalReplay;
#[cfg(all(unix, feature = "local"))]
use super::stream::SourceItem;
use super::{LogCursor, LogRegistry, LogStreamStart};
#[cfg(all(unix, feature = "local"))]
use super::{LogEngine, LogFileConfig, LogFileFormat, LogSource, SandboxLogger};
use crate::context::Context;
#[cfg(all(unix, feature = "local"))]
use crate::context::LocalContext;
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

#[cfg(all(unix, feature = "local"))]
const RUNTIME_LOG: &[LogFileConfig] = &[LogFileConfig {
    filename: "runtime.log",
    format: LogFileFormat::Text,
    max_rotation_index: 4,
    produces: &[LogSource::System],
}];

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[cfg(all(unix, feature = "local"))]
#[derive(serde::Deserialize)]
struct RuntimeEventRecord {
    #[serde(flatten)]
    event: NetworkEventRecord,
    #[serde(default)]
    journaled: bool,
}

/// Category of sandbox events to record or read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum EventCategory {
    /// Network policy decisions, including DNS, connections, and secrets.
    Network,
}

/// Options for a sandbox's event stream.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct EventStreamOptions {
    /// Where to start reading policy records.
    pub start: LogStreamStart,
    /// Stop before a record on or after this timestamp.
    pub until: Option<DateTime<Utc>>,
    /// Continue delivering records as they are written.
    pub follow: bool,
    /// Only yield events in these categories. An empty list yields all recorded categories.
    pub categories: Vec<EventCategory>,
}

/// A structured event and its capture position.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SandboxEvent {
    /// Version of the exported event shape.
    pub version: u8,
    /// Sandbox that produced the event.
    pub sandbox: String,
    /// Runtime run that produced the event, when recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<i32>,
    /// Time the host logged the decision, in milliseconds since the Unix epoch.
    pub timestamp_ms: i64,
    /// Resume from this position using this same sandbox's event stream.
    #[serde(serialize_with = "serialize_cursor")]
    pub cursor: LogCursor,
    /// Category-specific event data.
    #[serde(flatten)]
    pub event: SandboxEventData,
}

/// Category-specific sandbox event data.
#[derive(Debug, Clone, serde::Serialize)]
#[non_exhaustive]
#[serde(tag = "category", rename_all = "snake_case")]
pub enum SandboxEventData {
    /// A network policy decision.
    Network {
        /// How the runtime handled the network operation.
        outcome: NetworkEventOutcome,
        /// Network event kind and its details.
        #[serde(flatten)]
        event: NetworkEventDetails,
    },
}

/// Network event kind and its details.
#[derive(Debug, Clone, serde::Serialize)]
#[non_exhaustive]
#[serde(tag = "kind", content = "details", rename_all = "snake_case")]
pub enum NetworkEventDetails {
    /// A DNS policy decision.
    Dns(NetworkDetails),
    /// A connection policy decision.
    Connection {
        /// Common network fields.
        #[serde(flatten)]
        common: NetworkDetails,
        /// Remote peer for an ingress decision.
        #[serde(skip_serializing_if = "Option::is_none")]
        peer: Option<SocketAddr>,
        /// Guest-visible destination address when known.
        #[serde(skip_serializing_if = "Option::is_none")]
        guest_dst: Option<SocketAddr>,
    },
    /// A secret policy decision.
    Secret {
        /// Common network fields.
        #[serde(flatten)]
        common: NetworkDetails,
        /// Guest-visible destination address when known.
        #[serde(skip_serializing_if = "Option::is_none")]
        guest_dst: Option<SocketAddr>,
        /// Secret attribution without any secret values.
        #[serde(flatten)]
        secret: Option<NetworkEventSecret>,
    },
}

/// Fields shared across network policy decisions.
#[derive(Debug, Clone, serde::Serialize)]
pub struct NetworkDetails {
    /// DNS name, destination address, or ingress listener address.
    pub destination: String,
    /// Direction relative to the sandbox.
    pub direction: microsandbox_types::Direction,
    /// Protocol at the policy check.
    pub protocol: String,
    /// Machine-readable reason when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Stream of structured events from one sandbox.
pub type EventStream = Pin<Box<dyn Stream<Item = MicrosandboxResult<SandboxEvent>> + Send>>;

#[cfg(all(unix, feature = "local"))]
pub(super) type EventSource =
    Pin<Box<dyn Stream<Item = SourceItem<MicrosandboxResult<SandboxEvent>>> + Send>>;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl EventCategory {
    /// Stable configuration and output spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Network => "network",
        }
    }
}

impl EventStreamOptions {
    /// Create options that start from the given position.
    pub fn new(start: LogStreamStart, until: Option<DateTime<Utc>>, follow: bool) -> Self {
        Self {
            start,
            until,
            follow,
            categories: Vec::new(),
        }
    }

    /// Filter the stream to any of these categories.
    pub fn categories(mut self, categories: impl IntoIterator<Item = EventCategory>) -> Self {
        self.categories = categories.into_iter().collect();
        self
    }

    #[cfg(all(unix, feature = "local"))]
    pub(super) fn since_ms(&self) -> Option<i64> {
        match &self.start {
            LogStreamStart::Since(since) => Some(since.timestamp_millis()),
            LogStreamStart::From(cursor) => cursor.combined.and_then(|combined| combined.since_ms),
            _ => None,
        }
    }
}

impl SandboxEvent {
    /// The event's category.
    pub const fn category(&self) -> EventCategory {
        match &self.event {
            SandboxEventData::Network { .. } => EventCategory::Network,
        }
    }

    /// Stable name of the event within its category.
    pub const fn kind(&self) -> &'static str {
        match &self.event {
            SandboxEventData::Network { event, .. } => match event {
                NetworkEventDetails::Dns(_) => "dns",
                NetworkEventDetails::Connection { .. } => "connection",
                NetworkEventDetails::Secret { .. } => "secret",
            },
        }
    }

    /// Stable spelling of the policy decision.
    pub const fn outcome(&self) -> &'static str {
        match &self.event {
            SandboxEventData::Network { outcome, .. } => outcome.as_str(),
        }
    }

    /// Return the category-specific details using the event's JSON representation.
    #[doc(hidden)]
    pub fn json_details(&self) -> MicrosandboxResult<serde_json::Value> {
        let mut event = serde_json::to_value(&self.event)?;
        Ok(event["details"].take())
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl std::str::FromStr for EventCategory {
    type Err = MicrosandboxError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "network" => Ok(Self::Network),
            _ => Err(MicrosandboxError::InvalidConfig(format!(
                "unknown event category {value:?}; expected network"
            ))),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(crate) async fn event_stream(
    backend: &dyn Context,
    name: &str,
    sandbox_id: Option<i32>,
    opts: &EventStreamOptions,
    registry: Option<&LogRegistry>,
) -> MicrosandboxResult<EventStream> {
    #[cfg(all(unix, feature = "local"))]
    if let Some(local) = backend.as_local() {
        return stream_local(local, name, sandbox_id, opts, registry).await;
    }
    #[cfg(not(all(unix, feature = "local")))]
    let _ = (backend, name, sandbox_id, opts, registry);

    Err(MicrosandboxError::local_only(
        crate::Operation::SandboxEventStream,
    ))
}

/// Open event replay by retained name, or across all journals in the local home.
#[doc(hidden)]
pub async fn retained_event_stream(
    backend: &dyn Context,
    name: Option<&str>,
    opts: &EventStreamOptions,
) -> MicrosandboxResult<EventStream> {
    if let Some(name) = name {
        return event_stream(backend, name, None, opts, None).await;
    }
    #[cfg(all(unix, feature = "local"))]
    if let Some(local) = backend.as_local() {
        return Ok(JournalReplay::open(local.config().home(), None, None, opts)
            .await?
            .into_stream());
    }
    #[cfg(not(all(unix, feature = "local")))]
    let _ = (backend, opts);
    Err(MicrosandboxError::local_only(
        crate::Operation::SandboxEventStream,
    ))
}

/// Replay each sandbox's retained journal and runtime logs together.
#[doc(hidden)]
pub async fn replay_all_events(
    backend: &dyn Context,
    names: Vec<String>,
    opts: &EventStreamOptions,
) -> MicrosandboxResult<EventStream> {
    #[cfg(all(unix, feature = "local"))]
    if let Some(local) = backend.as_local() {
        if opts.follow || matches!(opts.start, LogStreamStart::From(_)) {
            return Err(MicrosandboxError::InvalidConfig(
                "all-sandbox replay requires a beginning or time-based start".into(),
            ));
        }
        let home = local.config().home();
        let journal_home = home.clone();
        let runs = tokio::task::spawn_blocking(move || {
            microsandbox_runtime::policy_journal::discover(&journal_home, None, None)
        })
        .await
        .map_err(super::event_journal::worker_error)??;
        let mut by_name: BTreeMap<String, VecDeque<_>> = names
            .into_iter()
            .map(|name| (name, VecDeque::new()))
            .collect();
        for run in runs {
            by_name
                .entry(run.metadata.sandbox.clone())
                .or_default()
                .push_back(run);
        }
        let sources = by_name
            .into_iter()
            .map(|(name, runs)| {
                crate::sandbox::validate_sandbox_name(&name)?;
                let journal = JournalReplay::from_snapshot(home.clone(), None, None, opts, runs);
                Ok((journal, SandboxLogger::for_local(local, &name)))
            })
            .collect::<MicrosandboxResult<Vec<_>>>()?;

        let opts = opts.clone();
        return Ok(Box::pin(
            stream::iter(sources)
                .then(move |(journal, logger)| {
                    let opts = opts.clone();
                    async move {
                        if !tokio::fs::try_exists(logger.log_dir()).await? {
                            return Ok(journal.into_stream());
                        }
                        combine_sources(journal, logger, &opts, LogCursor::empty(), None).await
                    }
                })
                .try_flatten(),
        ));
    }
    #[cfg(not(all(unix, feature = "local")))]
    let _ = (backend, names, opts);
    Err(MicrosandboxError::local_only(
        crate::Operation::SandboxEventStream,
    ))
}

/// Read older policy log records during node-wide CLI discovery.
#[doc(hidden)]
pub async fn runtime_event_stream(
    backend: &dyn Context,
    name: &str,
    opts: &EventStreamOptions,
    registry: Option<&LogRegistry>,
) -> MicrosandboxResult<EventStream> {
    #[cfg(all(unix, feature = "local"))]
    if let Some(local) = backend.as_local() {
        crate::sandbox::validate_sandbox_name(name)?;
        return legacy_runtime_stream(SandboxLogger::for_local(local, name), opts, registry).await;
    }
    #[cfg(not(all(unix, feature = "local")))]
    let _ = (backend, name, opts, registry);
    Err(MicrosandboxError::local_only(
        crate::Operation::SandboxEventStream,
    ))
}

#[cfg(all(unix, feature = "local"))]
async fn stream_local(
    local: &LocalContext,
    name: &str,
    sandbox_id: Option<i32>,
    opts: &EventStreamOptions,
    registry: Option<&LogRegistry>,
) -> MicrosandboxResult<EventStream> {
    crate::sandbox::validate_sandbox_name(name)?;
    let initial = match &opts.start {
        LogStreamStart::From(cursor) if cursor.positions.len() > 1 => {
            return Err(MicrosandboxError::InvalidCursor(
                "a multi-source log cursor cannot resume a sandbox event stream".into(),
            ));
        }
        LogStreamStart::From(cursor) => cursor.clone(),
        _ => LogCursor::empty(),
    };
    let journal = JournalReplay::open(local.config().home(), Some(name), sandbox_id, opts).await?;

    let logger = SandboxLogger::for_local(local, name);
    let log_exists = tokio::fs::try_exists(logger.log_dir()).await?;
    let owns_log = if let Some(id) = sandbox_id.filter(|_| log_exists) {
        let pools = local.db().await?;
        sandbox_entity::Entity::find_by_id(id)
            .filter(sandbox_entity::Column::Name.eq(name))
            .select_only()
            .column(sandbox_entity::Column::Id)
            .into_tuple::<i32>()
            .one(pools.read())
            .await?
            .is_some()
    } else {
        log_exists
    };
    if !owns_log {
        if initial.journal.is_none() && !initial.positions.is_empty() {
            return Err(MicrosandboxError::InvalidCursor(
                "the runtime log for this policy event cursor was not retained".into(),
            ));
        }
        if journal.is_empty() {
            return Err(MicrosandboxError::SandboxNotFound(name.to_owned()));
        }
        return Ok(journal.into_stream());
    }

    combine_sources(journal, logger, opts, initial, registry).await
}

#[cfg(all(unix, feature = "local"))]
async fn combine_sources(
    mut journal: JournalReplay,
    logger: SandboxLogger,
    opts: &EventStreamOptions,
    initial: LogCursor,
    registry: Option<&LogRegistry>,
) -> MicrosandboxResult<EventStream> {
    let since_ms = opts.since_ms();
    let mut legacy_opts = opts.clone();
    if initial.combined.is_some() || initial.journal.is_some() {
        legacy_opts.start = LogStreamStart::From(LogCursor {
            positions: initial.positions.clone(),
            ..LogCursor::empty()
        });
    }
    // A single-source cursor needs a boundary in the other source. Preserve
    // that original boundary even when following delivers one source first.
    let anchor = if let Some(combined) = initial.combined {
        combined.anchor
    } else if let Some((run, timestamp)) = journal.anchor() {
        Some(CombinedEventAnchor::Journal(run, timestamp))
    } else if !initial.positions.is_empty() && (opts.follow || !journal.is_empty()) {
        legacy_cursor_anchor(&logger, &initial)
            .await?
            .map(|(run, timestamp)| CombinedEventAnchor::Runtime(run, timestamp))
    } else {
        None
    };
    if let Some(CombinedEventAnchor::Runtime(run, timestamp)) = anchor {
        journal.after_runtime((run, timestamp));
    }
    let log_dir = Arc::new(logger.log_dir().to_path_buf());
    let legacy = match runtime_records(logger, &legacy_opts, registry, false).await {
        Ok(stream) => stream,
        Err(MicrosandboxError::SandboxNotFound(_))
            if initial.positions.is_empty() || initial.journal.is_some() =>
        {
            return Ok(journal.into_stream());
        }
        Err(error) => return Err(error),
    };
    if !opts.follow && journal.is_empty() && initial.combined.is_none() {
        return Ok(Box::pin(
            legacy.filter_map(|item| std::future::ready(item.into_entry())),
        ));
    }
    let legacy = legacy
        .filter(move |entry| {
            let keep = match entry {
                SourceItem::Entry(Ok(event)) => {
                    since_ms.is_none_or(|since| event.timestamp_ms >= since)
                        && match anchor {
                            Some(CombinedEventAnchor::Journal(run, timestamp)) => {
                                // A single-source cursor has no position in
                                // the other log. Keep same-millisecond events.
                                (event.run_id, event.timestamp_ms) >= (Some(run), timestamp)
                            }
                            _ => true,
                        }
                }
                _ => true,
            };
            std::future::ready(keep)
        })
        .take_while(move |entry| {
            let log_dir = log_dir.clone();
            let removed = matches!(
                entry,
                SourceItem::Entry(Err(MicrosandboxError::MissedRotation { .. }
                    | MicrosandboxError::SandboxNotFound(_)))
            );
            async move {
                !removed || !matches!(tokio::fs::try_exists(log_dir.as_ref()).await, Ok(false))
            }
        });

    let combined = merge_sources(Box::pin(legacy), journal.into_source());
    Ok(Box::pin(combined.scan(
        initial,
        move |cursor, mut entry| {
            if let Ok(event) = &mut entry {
                if event.cursor.journal.is_some() {
                    cursor.journal = event.cursor.journal;
                } else {
                    cursor.positions.clone_from(&event.cursor.positions);
                }
                cursor.combined = Some(CombinedEventCursor { since_ms, anchor });
                event.cursor = cursor.clone();
            }
            std::future::ready(Some(entry))
        },
    )))
}

#[cfg(all(unix, feature = "local"))]
fn merge_sources(legacy: EventSource, journal: EventSource) -> EventStream {
    let sources = (
        Box::pin(legacy.fuse().peekable()),
        Box::pin(journal.fuse().peekable()),
        false,
    );
    Box::pin(stream::unfold(
        sources,
        |(mut legacy, mut journal, mut live)| async move {
            if !live {
                // Keep each first-EOF marker buffered until the other backlog has
                // drained. The follow phase reuses the same readers and offsets.
                let left = legacy.as_mut().peek().await.and_then(SourceItem::entry);
                let right = journal.as_mut().peek().await.and_then(SourceItem::entry);
                let use_legacy = match (left, right) {
                    (None, None) => None,
                    (None, _) => Some(false),
                    (_, None) => Some(true),
                    (Some(Ok(left)), Some(Ok(right))) => {
                        Some((left.run_id, left.timestamp_ms) <= (right.run_id, right.timestamp_ms))
                    }
                    (Some(Err(_)), _) => Some(true),
                    (_, Some(Err(_))) => Some(false),
                };
                if let Some(use_legacy) = use_legacy {
                    let item = if use_legacy {
                        legacy.next().await
                    } else {
                        journal.next().await
                    };
                    let entry = item
                        .and_then(SourceItem::into_entry)
                        .expect("peeked a backlog entry");
                    return Some((entry, (legacy, journal, live)));
                }
                live = true;
            }

            loop {
                let item = tokio::select! {
                    Some(item) = legacy.next() => item,
                    Some(item) = journal.next() => item,
                    else => return None,
                };
                if let SourceItem::Entry(entry) = item {
                    return Some((entry, (legacy, journal, live)));
                }
            }
        },
    ))
}

#[cfg(all(unix, feature = "local"))]
async fn legacy_cursor_anchor(
    logger: &SandboxLogger,
    cursor: &LogCursor,
) -> MicrosandboxResult<Option<(Option<i32>, i64)>> {
    let Some(wanted) = cursor.positions.first() else {
        return Ok(None);
    };
    let opts = EventStreamOptions::default();
    let mut events = runtime_records(logger.clone(), &opts, None, true).await?;
    while let Some(event) = events.next().await {
        let Some(event) = event.into_entry() else {
            continue;
        };
        let event = event?;
        if event.cursor.positions.first().is_some_and(|position| {
            position.generation == wanted.generation && position.offset == wanted.offset
        }) {
            return Ok(Some((event.run_id, event.timestamp_ms)));
        }
    }
    Ok(None)
}

#[cfg(all(unix, feature = "local"))]
async fn legacy_runtime_stream(
    logger: SandboxLogger,
    opts: &EventStreamOptions,
    registry: Option<&LogRegistry>,
) -> MicrosandboxResult<EventStream> {
    let source = runtime_records(logger, opts, registry, false).await?;
    Ok(Box::pin(
        source.filter_map(|item| std::future::ready(item.into_entry())),
    ))
}

#[cfg(all(unix, feature = "local"))]
async fn runtime_records(
    logger: SandboxLogger,
    opts: &EventStreamOptions,
    registry: Option<&LogRegistry>,
    include_journaled: bool,
) -> MicrosandboxResult<EventSource> {
    let name = Arc::<str>::from(logger.name());
    if !tokio::fs::try_exists(logger.log_dir()).await? {
        return Err(MicrosandboxError::SandboxNotFound(name.to_string()));
    }

    // The system stream also reads guest console output. Only the host runtime
    // log is authoritative for policy events.
    let sources = vec![LogSource::System];
    let engine = if let Some(registry) = registry.filter(|_| opts.follow) {
        let log_dir = logger.log_dir.clone();
        let host_file_policy = logger.host_file_policy.clone();
        let registration = registry.register(logger).await?;
        LogEngine::new_registry(
            log_dir,
            RUNTIME_LOG,
            sources,
            &opts.start,
            opts.until,
            registration.subscribe(),
            host_file_policy,
        )
        .await?
    } else {
        LogEngine::new(
            logger.log_dir,
            RUNTIME_LOG,
            sources,
            &opts.start,
            opts.until,
            opts.follow,
            logger.host_file_policy,
        )
        .await?
    };
    let include_network =
        opts.categories.is_empty() || opts.categories.contains(&EventCategory::Network);
    let stream = engine.into_source().filter_map(move |entry| {
        let name = name.clone();
        async move {
            let SourceItem::Entry(entry) = entry else {
                return Some(SourceItem::CaughtUp);
            };
            let mut entry = match entry {
                Ok(entry) => entry,
                Err(error) => return Some(SourceItem::Entry(Err(error))),
            };

            let body = std::str::from_utf8(&entry.data).ok()?;
            let payload = body.strip_prefix(RECORD_PREFIX)?;
            if !include_network {
                return None;
            }

            let record: RuntimeEventRecord = match serde_json::from_str(payload) {
                Ok(record) => record,
                Err(error) => return Some(SourceItem::Entry(Err(error.into()))),
            };
            if record.journaled && !include_journaled {
                return None;
            }

            // Event replay always reads the runtime rotation chain. The
            // ordinary log cursor's rotation marker is unnecessary here.
            if let Some(position) = entry.cursor.positions.first_mut() {
                position.rotated_runtime = false;
            }

            Some(SourceItem::Entry(SandboxEvent::from_record(
                name.to_string(),
                entry.timestamp.timestamp_millis(),
                entry.cursor,
                record.event,
            )))
        }
    });
    Ok(Box::pin(stream))
}

#[cfg(all(unix, feature = "local"))]
impl SandboxEvent {
    pub(super) fn from_record(
        sandbox: String,
        timestamp_ms: i64,
        cursor: LogCursor,
        record: NetworkEventRecord,
    ) -> MicrosandboxResult<Self> {
        if record.version != VERSION {
            return Err(MicrosandboxError::Runtime(format!(
                "unsupported network event record version {}",
                record.version,
            )));
        }

        let common = NetworkDetails {
            destination: record.destination,
            direction: record.direction,
            protocol: record.protocol,
            reason: record.reason,
        };
        let event = match record.kind {
            NetworkEventKind::Dns => NetworkEventDetails::Dns(common),
            NetworkEventKind::Connection => NetworkEventDetails::Connection {
                common,
                peer: record.peer,
                guest_dst: record.guest_dst,
            },
            NetworkEventKind::Secret => NetworkEventDetails::Secret {
                common,
                guest_dst: record.guest_dst,
                secret: record.secret,
            },
            kind => {
                return Err(MicrosandboxError::Runtime(format!(
                    "unsupported network event kind: {}",
                    kind.as_str(),
                )));
            }
        };
        Ok(Self {
            version: 1,
            sandbox,
            run_id: record.run_id,
            timestamp_ms,
            cursor,
            event: SandboxEventData::Network {
                outcome: record.outcome,
                event,
            },
        })
    }
}

fn serialize_cursor<S: serde::Serializer>(
    cursor: &LogCursor,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_str(cursor)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, unix, feature = "local"))]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::Write;
    use std::num::NonZeroU64;
    use std::time::Duration;

    use futures::StreamExt;
    use microsandbox_runtime::policy_journal::{RunMetadata, Writer};
    use microsandbox_utils::event_retention::EventRetention;
    use sea_orm::Set;
    use serde_json::{Value, json};

    use super::*;

    fn dns_event(run_id: i32, destination: &str) -> NetworkEventRecord {
        let mut event = NetworkEventRecord::new(
            NetworkEventKind::Dns,
            NetworkEventOutcome::Denied,
            destination.to_owned(),
            microsandbox_types::Direction::Egress,
            "udp",
        );
        event.run_id = Some(run_id);
        event
    }

    #[tokio::test]
    async fn following_all_journals_continues_after_the_previous_segment_is_evicted() {
        let home = tempfile::tempdir().unwrap();
        let retention = EventRetention {
            max_bytes: NonZeroU64::new(128 * 1024).unwrap(),
            ..EventRetention::default()
        };
        let mut writer = Writer::create(
            home.path(),
            RunMetadata::new(
                "sbx".into(),
                1,
                1,
                format!("boot_{:032x}", 1),
                None,
                BTreeMap::new(),
            ),
            Some(retention),
        )
        .unwrap();
        let before = dns_event(1, &format!("before-{}", "a".repeat(48 * 1024)));
        let after = dns_event(1, &format!("after-{}", "b".repeat(48 * 1024)));
        writer.append(&before).unwrap();
        let options = EventStreamOptions::new(LogStreamStart::Beginning, None, true);
        let mut events = JournalReplay::open(home.path().to_path_buf(), None, None, &options)
            .await
            .unwrap()
            .into_stream();
        let first = events.next().await.unwrap().unwrap();
        assert_eq!(
            first.json_details().unwrap()["destination"],
            before.destination
        );

        writer.append(&after).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(4), events.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            next.json_details().unwrap()["destination"],
            after.destination
        );

        let expired = EventStreamOptions::new(LogStreamStart::From(first.cursor), None, false);
        assert!(matches!(
            JournalReplay::open(home.path().to_path_buf(), Some("sbx"), None, &expired).await,
            Err(MicrosandboxError::InvalidCursor(_))
        ));
    }

    #[tokio::test]
    async fn replay_merges_retained_and_fallback_events_and_resumes_both_sources() {
        let home = tempfile::tempdir().unwrap();
        let log_dir = home.path().join("log");
        fs::create_dir(&log_dir).unwrap();
        let logger = SandboxLogger::new("sbx".into(), log_dir.clone());
        let mut writer = Writer::create(
            home.path(),
            RunMetadata::new(
                "sbx".into(),
                1,
                2,
                format!("boot_{:032x}", 1),
                None,
                BTreeMap::new(),
            ),
            Some(EventRetention::default()),
        )
        .unwrap();
        writer.append(&dns_event(2, "journal.example")).unwrap();
        let line = |time, record: NetworkEventRecord| {
            format!(
                "{time} {RECORD_PREFIX}{}\n",
                serde_json::to_string(&record).unwrap()
            )
        };
        fs::write(
            log_dir.join("runtime.log"),
            line("2026-01-01T00:00:00Z", dns_event(1, "legacy.example"))
                + &line("2099-01-01T00:00:00Z", dns_event(2, "fallback.example")),
        )
        .unwrap();

        let replay = async |options: EventStreamOptions| {
            let initial = match &options.start {
                LogStreamStart::From(cursor) => cursor.clone(),
                _ => LogCursor::empty(),
            };
            let journal =
                JournalReplay::open(home.path().to_path_buf(), Some("sbx"), None, &options)
                    .await
                    .unwrap();
            combine_sources(journal, logger.clone(), &options, initial, None)
                .await
                .unwrap()
                .collect::<Vec<_>>()
                .await
                .into_iter()
                .collect::<MicrosandboxResult<Vec<_>>>()
                .unwrap()
        };
        let all = replay(EventStreamOptions::default()).await;
        let names = |events: &[SandboxEvent]| {
            events
                .iter()
                .map(|event| {
                    event.json_details().unwrap()["destination"]
                        .as_str()
                        .unwrap()
                        .to_owned()
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            names(&all),
            ["legacy.example", "journal.example", "fallback.example"]
        );
        for (index, event) in all.iter().enumerate() {
            let cursor = event.cursor.to_string().parse().unwrap();
            let resumed = replay(EventStreamOptions::new(
                LogStreamStart::From(cursor),
                None,
                false,
            ))
            .await;
            assert_eq!(names(&resumed), names(&all[index + 1..]));
        }
        let legacy_only = LogCursor {
            positions: all[0].cursor.positions.clone(),
            ..LogCursor::empty()
        };
        let journal_only = LogCursor {
            journal: all[1].cursor.journal,
            ..LogCursor::empty()
        };
        for (cursor, expected_index) in [(legacy_only, 1), (journal_only, 2)] {
            let resumed = replay(EventStreamOptions::new(
                LogStreamStart::From(cursor),
                None,
                false,
            ))
            .await;
            assert_eq!(names(&resumed), names(&all[expected_index..]));
        }

        let since = DateTime::from_timestamp_millis(all[1].timestamp_ms).unwrap();
        let filtered = replay(EventStreamOptions::new(
            LogStreamStart::Since(since),
            None,
            false,
        ))
        .await;
        assert_eq!(names(&filtered), names(&all[1..]));
        let resumed = replay(EventStreamOptions::new(
            LogStreamStart::From(filtered[0].cursor.to_string().parse().unwrap()),
            None,
            false,
        ))
        .await;
        assert_eq!(names(&resumed), ["fallback.example"]);
    }

    #[tokio::test]
    async fn named_follow_orders_the_backlog_and_runtime_cursor_keeps_the_since_filter() {
        let tmp = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend(crate::config::GlobalConfig {
            home: Some(tmp.path().canonicalize().unwrap()),
            ..Default::default()
        });
        let home = local.config().home();
        let log_dir = super::super::log_dir_for_local(&local, "sbx");
        fs::create_dir_all(&log_dir).unwrap();
        let runtime = log_dir.join("runtime.log");
        let journal_writer = |run_id| {
            Writer::create(
                &home,
                RunMetadata::new(
                    "sbx".into(),
                    1,
                    run_id,
                    format!("boot_{run_id:032x}"),
                    None,
                    BTreeMap::new(),
                ),
                Some(EventRetention::default()),
            )
            .unwrap()
        };
        journal_writer(1)
            .append(&dns_event(1, "old-journal.example"))
            .unwrap();
        let since = DateTime::from_timestamp_millis(Utc::now().timestamp_millis() + 1).unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        let mut writer = journal_writer(3);
        writer.append(&dns_event(3, "new-journal.example")).unwrap();
        let runtime_line = |record: NetworkEventRecord| {
            format!(
                "{} {RECORD_PREFIX}{}\n",
                Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                serde_json::to_string(&record).unwrap(),
            )
        };
        fs::write(
            &runtime,
            runtime_line(dns_event(2, "fallback.example"))
                + &runtime_line(dns_event(2, "second-fallback.example")),
        )
        .unwrap();

        async fn next_event(stream: &mut EventStream) -> SandboxEvent {
            tokio::time::timeout(Duration::from_secs(5), stream.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
        }
        let destination =
            |event: &SandboxEvent| event.json_details().unwrap()["destination"].clone();
        let follow = EventStreamOptions::new(LogStreamStart::Beginning, None, true);
        let mut events = stream_local(&local, "sbx", None, &follow, None)
            .await
            .unwrap();
        for name in [
            "old-journal.example",
            "fallback.example",
            "second-fallback.example",
            "new-journal.example",
        ] {
            assert_eq!(destination(&next_event(&mut events).await), name);
        }
        let mut live = fs::OpenOptions::new().append(true).open(&runtime).unwrap();
        live.write_all(runtime_line(dns_event(3, "live-fallback.example")).as_bytes())
            .unwrap();
        assert_eq!(
            destination(&next_event(&mut events).await),
            "live-fallback.example"
        );
        writer
            .append(&dns_event(3, "live-journal.example"))
            .unwrap();
        assert_eq!(
            destination(&next_event(&mut events).await),
            "live-journal.example"
        );

        let filter = EventStreamOptions::new(LogStreamStart::Since(since), None, false);
        let mut filtered = stream_local(&local, "sbx", None, &filter, None)
            .await
            .unwrap();
        let first = next_event(&mut filtered).await;
        assert_eq!(destination(&first), "fallback.example");
        let start = LogStreamStart::From(first.cursor.to_string().parse().unwrap());
        let mut resumed = stream_local(
            &local,
            "sbx",
            None,
            &EventStreamOptions::new(start, None, false),
            None,
        )
        .await
        .unwrap();
        let expected = filtered
            .map(|event| destination(&event.unwrap()))
            .collect::<Vec<_>>()
            .await;
        let actual = resumed
            .by_ref()
            .map(|event| destination(&event.unwrap()))
            .collect::<Vec<_>>()
            .await;
        assert_eq!(actual, expected);
        assert_eq!(actual.len(), 4);

        let old_cursor = LogCursor {
            positions: first.cursor.positions,
            ..LogCursor::empty()
        };
        let mut since_runtime = stream_local(
            &local,
            "sbx",
            None,
            &EventStreamOptions::new(LogStreamStart::From(old_cursor), None, false),
            None,
        )
        .await
        .unwrap();
        let second = next_event(&mut since_runtime).await;
        assert_eq!(destination(&second), "second-fallback.example");
        let start = LogStreamStart::From(second.cursor.to_string().parse().unwrap());
        let resumed = stream_local(
            &local,
            "sbx",
            None,
            &EventStreamOptions::new(start, None, false),
            None,
        )
        .await
        .unwrap();
        let events = resumed
            .map(|event| destination(&event.unwrap()))
            .collect::<Vec<_>>()
            .await;
        assert_eq!(events, actual[1..]);
    }

    #[tokio::test]
    async fn deleted_sandbox_rejects_runtime_cursors_after_its_name_is_reused() {
        let tmp = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend(crate::config::GlobalConfig {
            home: Some(tmp.path().canonicalize().unwrap()),
            ..Default::default()
        });
        let db = local.db().await.unwrap();
        let model = |id| sandbox_entity::ActiveModel {
            id: Set(id),
            name: Set("sbx".into()),
            config: Set("{}".into()),
            status: Set(sandbox_entity::SandboxStatus::Stopped),
            ephemeral: Set(false),
            ..Default::default()
        };
        sandbox_entity::Entity::insert(model(1))
            .exec(db.write())
            .await
            .unwrap();
        let log_dir = super::super::log_dir_for_local(&local, "sbx");
        fs::create_dir_all(&log_dir).unwrap();
        let runtime = log_dir.join("runtime.log");
        let record = dns_event(1, "original-runtime.example");
        fs::write(
            &runtime,
            format!(
                "2026-01-01T00:00:00Z {RECORD_PREFIX}{}\n",
                serde_json::to_string(&record).unwrap()
            ),
        )
        .unwrap();
        let mut writer = Writer::create(
            &local.config().home(),
            RunMetadata::new(
                "sbx".into(),
                1,
                1,
                format!("boot_{:032x}", 1),
                None,
                BTreeMap::new(),
            ),
            Some(EventRetention::default()),
        )
        .unwrap();
        writer
            .append(&dns_event(1, "first-journal.example"))
            .unwrap();
        writer
            .append(&dns_event(1, "second-journal.example"))
            .unwrap();
        drop(writer);
        let mut events = stream_local(&local, "sbx", Some(1), &EventStreamOptions::default(), None)
            .await
            .unwrap();
        let runtime_cursor = events.next().await.unwrap().unwrap().cursor;
        let journal_cursor = events.next().await.unwrap().unwrap().cursor;
        drop(events);

        sandbox_entity::Entity::delete_by_id(1)
            .exec(db.write())
            .await
            .unwrap();
        fs::remove_dir_all(&log_dir).unwrap();
        sandbox_entity::Entity::insert(model(2))
            .exec(db.write())
            .await
            .unwrap();
        fs::create_dir_all(&log_dir).unwrap();
        fs::write(&runtime, "replacement log\n").unwrap();

        let legacy = LogCursor {
            positions: runtime_cursor.positions.clone(),
            ..LogCursor::empty()
        };
        for cursor in [legacy, runtime_cursor] {
            let start = LogStreamStart::From(cursor.to_string().parse().unwrap());
            let opts = EventStreamOptions::new(start, None, false);
            assert!(matches!(
                stream_local(&local, "sbx", Some(1), &opts, None).await,
                Err(MicrosandboxError::InvalidCursor(_)),
            ));
        }

        let start = LogStreamStart::From(journal_cursor.to_string().parse().unwrap());
        let opts = EventStreamOptions::new(start, None, false);
        let mut replay = stream_local(&local, "sbx", Some(1), &opts, None)
            .await
            .unwrap();
        let event = replay.next().await.unwrap().unwrap();
        assert_eq!(
            event.json_details().unwrap()["destination"],
            "second-journal.example"
        );
        assert!(replay.next().await.is_none());
    }

    #[tokio::test]
    async fn runtime_only_follower_cursor_retains_an_unread_earlier_journal_event() {
        let tmp = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend(crate::config::GlobalConfig {
            home: Some(tmp.path().canonicalize().unwrap()),
            ..Default::default()
        });
        let log_dir = super::super::log_dir_for_local(&local, "sbx");
        fs::create_dir_all(&log_dir).unwrap();
        let mut writer = Writer::create(
            &local.config().home(),
            RunMetadata::new(
                "sbx".into(),
                1,
                3,
                format!("boot_{:032x}", 1),
                None,
                BTreeMap::new(),
            ),
            Some(EventRetention::default()),
        )
        .unwrap();
        let follow = EventStreamOptions::new(LogStreamStart::Beginning, None, true);
        let mut events = stream_local(&local, "sbx", None, &follow, None)
            .await
            .unwrap();

        // The initial journal snapshot was empty. Start both records in the
        // same run before the follower refreshes that snapshot.
        writer
            .append(&dns_event(3, "unread-journal.example"))
            .unwrap();
        let timestamp = Utc::now() + chrono::Duration::seconds(1);
        let timestamp = timestamp.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let log = dns_event(3, "later-fallback.example");
        fs::write(
            log_dir.join("runtime.log"),
            format!(
                "{timestamp} {RECORD_PREFIX}{}\n",
                serde_json::to_string(&log).unwrap()
            ),
        )
        .unwrap();
        let first = tokio::time::timeout(Duration::from_secs(5), events.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            first.json_details().unwrap()["destination"],
            "later-fallback.example"
        );

        let start = LogStreamStart::From(first.cursor.to_string().parse().unwrap());
        let opts = EventStreamOptions::new(start, None, false);
        let mut resumed = stream_local(&local, "sbx", None, &opts, None)
            .await
            .unwrap();
        let event = resumed.next().await.unwrap().unwrap();
        assert_eq!(
            event.json_details().unwrap()["destination"],
            "unread-journal.example"
        );
        assert!(event.timestamp_ms < first.timestamp_ms);
        assert!(resumed.next().await.is_none());

        let journal_only = LogCursor {
            journal: event.cursor.journal,
            ..LogCursor::empty()
        };
        let cursor: LogCursor = journal_only.to_string().parse().unwrap();
        let ordinary = super::super::LogStreamOptions {
            start: LogStreamStart::From(cursor.clone()),
            ..Default::default()
        };
        assert!(matches!(
            super::super::log_stream_local(&local, "sbx", &ordinary).await,
            Err(MicrosandboxError::InvalidCursor(_)),
        ));

        let matching_time = DateTime::from_timestamp_millis(event.timestamp_ms)
            .unwrap()
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let matching_log = dns_event(3, "same-millisecond-fallback.example");
        fs::write(
            log_dir.join("runtime.log"),
            format!(
                "{matching_time} {RECORD_PREFIX}{}\n",
                serde_json::to_string(&matching_log).unwrap()
            ),
        )
        .unwrap();
        let opts = EventStreamOptions::new(LogStreamStart::From(cursor), None, false);
        let mut resumed = stream_local(&local, "sbx", None, &opts, None)
            .await
            .unwrap();
        let fallback = resumed.next().await.unwrap().unwrap();
        assert_eq!(
            fallback.json_details().unwrap()["destination"],
            "same-millisecond-fallback.example"
        );
        assert!(resumed.next().await.is_none());
    }

    #[tokio::test]
    async fn policy_stream_replays_only_host_events_and_resumes_after_rotation() {
        let tmp = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend(crate::config::GlobalConfig {
            home: Some(tmp.path().canonicalize().unwrap()),
            ..Default::default()
        });
        let log_dir = super::super::log_dir_for_local(&local, "sbx");
        fs::create_dir_all(&log_dir).unwrap();
        let runtime_log = log_dir.join("runtime.log");
        let fixtures: Vec<Value> =
            serde_json::from_str(include_str!("fixtures/sandbox-events-v1.json")).unwrap();
        let [dns, secret, connection] = fixtures.as_slice() else {
            panic!("expected DNS, secret, and connection fixtures");
        };
        let log_line =
            |fixture: &Value, time| format!("{time} {RECORD_PREFIX}{}\n", fixture["stored"]);
        let secret_line = log_line(secret, "2026-01-01T00:00:01Z");
        let connection_line = log_line(connection, "2026-01-01T00:00:02Z");
        fs::write(&runtime_log, log_line(dns, "2026-01-01T00:00:00Z")).unwrap();
        fs::write(log_dir.join("kernel.log"), &secret_line).unwrap();

        let assert_exported = |event: &SandboxEvent, fixture: &Value| {
            let mut expected = fixture["exported"].clone();
            // The cursor carries the inode and offset of this temporary log.
            expected["cursor"] = json!(event.cursor.to_string());
            assert_eq!(serde_json::to_value(event).unwrap(), expected);
        };

        let opts = EventStreamOptions::default();
        let ordinary_opts = super::super::LogStreamOptions {
            sources: vec![LogSource::Stdout, LogSource::System],
            ..Default::default()
        };
        let ordinary = super::super::log_stream_local(&local, "sbx", &ordinary_opts)
            .await
            .unwrap();
        let mut ordinary = std::pin::pin!(ordinary);
        let entry = ordinary.next().await.unwrap().unwrap();
        let ordinary_cursor = entry.cursor.to_string().parse().unwrap();
        let wrong_start =
            EventStreamOptions::new(LogStreamStart::From(ordinary_cursor), None, false);
        assert!(matches!(
            stream_local(&local, "sbx", None, &wrong_start, None).await,
            Err(MicrosandboxError::InvalidCursor(_)),
        ));

        let mut first = stream_local(&local, "sbx", None, &opts, None)
            .await
            .unwrap();
        let event = first.next().await.unwrap().unwrap();
        assert_exported(&event, dns);
        assert!(first.next().await.is_none());

        fs::rename(&runtime_log, log_dir.join("runtime.log.1")).unwrap();
        fs::write(&runtime_log, secret_line + &connection_line).unwrap();

        let follow = EventStreamOptions::new(LogStreamStart::Beginning, None, true);
        let mut rotated = stream_local(&local, "sbx", None, &follow, None)
            .await
            .unwrap();
        let rotated = rotated.next().await.unwrap().unwrap();
        assert_exported(&rotated, dns);
        assert_eq!(
            rotated.cursor.to_string().parse::<LogCursor>().unwrap(),
            rotated.cursor
        );

        let cursor = event.cursor.to_string().parse().unwrap();
        let opts = EventStreamOptions::new(LogStreamStart::From(cursor), None, true);
        let mut live = stream_local(&local, "sbx", None, &opts, None)
            .await
            .unwrap();
        let event = tokio::time::timeout(Duration::from_secs(2), live.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_exported(&event, secret);
        let event = live.next().await.unwrap().unwrap();
        assert_exported(&event, connection);

        let cursor: LogCursor = event.cursor.to_string().parse().unwrap();
        assert_eq!(cursor, event.cursor);
        let wrong_start = super::super::LogStreamOptions {
            start: LogStreamStart::From(cursor.clone()),
            ..ordinary_opts
        };
        assert!(matches!(
            super::super::log_stream_local(&local, "sbx", &wrong_start).await,
            Err(MicrosandboxError::InvalidCursor(_)),
        ));
        let opts = EventStreamOptions::new(LogStreamStart::From(cursor), None, false);
        let mut exhausted = stream_local(&local, "sbx", None, &opts, None)
            .await
            .unwrap();
        assert!(exhausted.next().await.is_none());
    }
}
