//! Subscription to structured sandbox events.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use futures::Stream;
#[cfg(all(unix, feature = "local"))]
use microsandbox_db::entity::sandbox as sandbox_entity;
#[cfg(all(unix, feature = "local"))]
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

pub use microsandbox_types::network_event::{
    NetworkEventKind, NetworkEventOutcome, NetworkEventRecord, NetworkEventSecret,
};

#[cfg(all(unix, feature = "local"))]
use microsandbox_types::network_event::VERSION;

#[cfg(all(unix, feature = "local"))]
use super::event_replay::EventReplay;
use super::{EventCategory, EventCursor};
#[cfg(all(unix, feature = "local"))]
use crate::MicrosandboxError;
use crate::MicrosandboxResult;
#[cfg(all(unix, feature = "local"))]
use crate::context::LocalContext;
use crate::context::SandboxIdentity;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Options for a sandbox's event stream.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct EventStreamOptions {
    /// Where to start reading policy records.
    pub start: EventStreamStart,
    /// Stop before a record on or after this timestamp.
    pub until: Option<DateTime<Utc>>,
    /// Continue delivering records as they are written.
    pub follow: bool,
    /// Only yield events in these categories. An empty list yields all recorded categories.
    pub categories: Vec<EventCategory>,
}

/// Where an event stream begins.
#[derive(Debug, Clone, Copy, Default)]
pub enum EventStreamStart {
    /// Replay from the beginning of retained history.
    #[default]
    Beginning,
    /// Replay events at or after this time.
    Since(DateTime<Utc>),
    /// Resume after a previously delivered event.
    From(EventCursor),
}

/// Sandbox selection for a backend event stream.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum EventStreamScope<'a> {
    /// Read events by name, including retained events after deletion.
    Named(&'a str),
    /// Read events for the specific sandbox held by an SDK handle.
    Identified {
        /// Sandbox name.
        name: &'a str,
        /// Provider identity that survives name reuse.
        identity: &'a SandboxIdentity,
    },
    /// Read events across sandboxes in the selected backend.
    All,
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
    pub cursor: EventCursor,
    /// Filtered labels active when the host recorded the event.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_labels"
    )]
    pub labels: Option<Arc<BTreeMap<String, String>>>,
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

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl EventStreamOptions {
    /// Create options that start from the given position.
    pub fn new(start: EventStreamStart, until: Option<DateTime<Utc>>, follow: bool) -> Self {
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
            EventStreamStart::Since(since) => Some(since.timestamp_millis()),
            EventStreamStart::From(cursor) => cursor.since_ms(),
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

#[cfg(all(unix, feature = "local"))]
impl LocalContext {
    pub(crate) async fn event_stream(
        &self,
        name: &str,
        sandbox_id: Option<i32>,
        opts: &EventStreamOptions,
    ) -> MicrosandboxResult<EventStream> {
        crate::sandbox::validate_sandbox_name(name)?;
        let replay = EventReplay::open(self.config().home(), Some(name), sandbox_id, opts).await?;
        if replay.is_empty() {
            let pools = self.db().await?;
            let mut active =
                sandbox_entity::Entity::find().filter(sandbox_entity::Column::Name.eq(name));
            if let Some(id) = sandbox_id {
                active = active.filter(sandbox_entity::Column::Id.eq(id));
            }
            if active.one(pools.read()).await?.is_none() {
                return Err(MicrosandboxError::SandboxNotFound(name.to_owned()));
            }
        }

        Ok(replay.into_stream())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

#[cfg(all(unix, feature = "local"))]
impl SandboxEvent {
    pub(super) fn from_record(
        sandbox: String,
        timestamp_ms: i64,
        cursor: EventCursor,
        record: NetworkEventRecord,
        labels: Option<Arc<BTreeMap<String, String>>>,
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
            labels,
            event: SandboxEventData::Network {
                outcome: record.outcome,
                event,
            },
        })
    }
}

fn serialize_labels<S: serde::Serializer>(
    labels: &Option<Arc<BTreeMap<String, String>>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serde::Serialize::serialize(&labels.as_deref(), serializer)
}

fn serialize_cursor<S: serde::Serializer>(
    cursor: &EventCursor,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_str(cursor)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, unix, feature = "local"))]
mod tests {
    use std::num::NonZeroU64;
    use std::time::Duration;

    use futures::StreamExt;
    use microsandbox_runtime::logging::event_store::{RunMetadata, Writer};
    use microsandbox_types::events::EventRetention;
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
    async fn named_follow_drains_backlog_then_ends_at_until_with_idle_event_log() {
        let home = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend(crate::config::GlobalConfig {
            home: Some(home.path().canonicalize().unwrap()),
            ..Default::default()
        });
        let history = Utc::now() - chrono::TimeDelta::days(1);
        let mut writer = Writer::create(
            &local.config().home(),
            RunMetadata::new("sbx".into(), 1, 1, format!("boot_{:032x}", 1)),
            None,
        )
        .unwrap();
        writer
            .append_labeled(
                &microsandbox_runtime::logging::event_store::Entry {
                    timestamp_ms: history.timestamp_millis(),
                    event: dns_event(1, "recorded.example"),
                },
                None,
            )
            .unwrap();

        for until in [
            Utc::now() + chrono::TimeDelta::milliseconds(50),
            history + chrono::TimeDelta::hours(1),
        ] {
            let options = EventStreamOptions::new(EventStreamStart::Beginning, Some(until), true);
            let mut events = local.event_stream("sbx", None, &options).await.unwrap();
            let event = events.next().await.unwrap().unwrap();
            assert_eq!(
                event.json_details().unwrap()["destination"],
                "recorded.example"
            );
            let end = tokio::time::timeout(Duration::from_secs(2), events.next())
                .await
                .expect("idle stream must reach EOF after until");
            assert!(end.is_none());
            assert!(Utc::now() >= until);
        }
    }

    #[tokio::test]
    async fn following_all_events_continues_after_the_previous_segment_is_evicted() {
        let home = tempfile::tempdir().unwrap();
        let retention = EventRetention {
            max_bytes: NonZeroU64::new(128 * 1024).unwrap(),
            ..EventRetention::default()
        };
        let mut writer = Writer::create(
            home.path(),
            RunMetadata::new("sbx".into(), 1, 1, format!("boot_{:032x}", 1)),
            Some(retention),
        )
        .unwrap();
        let before = dns_event(1, &format!("before-{}", "a".repeat(48 * 1024)));
        let after = dns_event(1, &format!("after-{}", "b".repeat(48 * 1024)));
        writer.append(&before).unwrap();
        let options = EventStreamOptions::new(EventStreamStart::Beginning, None, true);
        let mut events = EventReplay::open(home.path().to_path_buf(), None, None, &options)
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

        let expired = EventStreamOptions::new(EventStreamStart::From(first.cursor), None, false);
        assert!(matches!(
            EventReplay::open(home.path().to_path_buf(), Some("sbx"), None, &expired).await,
            Err(MicrosandboxError::InvalidCursor(_))
        ));
    }

    #[tokio::test]
    async fn retained_name_replay_keeps_identity_and_label_history() {
        let home = tempfile::tempdir().unwrap();
        let local = crate::test_support::local_backend(crate::config::GlobalConfig {
            home: Some(home.path().canonicalize().unwrap()),
            ..Default::default()
        });
        for (id, team) in [(1, "before"), (2, "after")] {
            let boot_id = format!("boot_{id:032x}");
            let metadata = RunMetadata::new("sbx".into(), id, id, boot_id);
            let mut writer = Writer::create(&local.config().home(), metadata, None).unwrap();
            let record = microsandbox_runtime::logging::event_store::Entry {
                timestamp_ms: i64::from(id),
                event: dns_event(id, "blocked.example"),
            };
            let labels = [("team".to_owned(), team.to_owned())].into_iter().collect();
            writer
                .append_labeled(&record, Some(Arc::new(labels)))
                .unwrap();
        }

        let options = EventStreamOptions::default();
        let mut named = local.event_stream("sbx", None, &options).await.unwrap();
        let before = named.next().await.unwrap().unwrap();
        let after = named.next().await.unwrap().unwrap();
        assert_eq!(before.labels.unwrap()["team"], "before");
        assert_eq!(after.labels.unwrap()["team"], "after");
        assert!(named.next().await.is_none());

        let options = EventStreamOptions::new(EventStreamStart::From(before.cursor), None, false);
        let mut identified = local.event_stream("sbx", Some(1), &options).await.unwrap();
        assert!(identified.next().await.is_none());
        assert!(matches!(
            local.event_stream("sbx", Some(2), &options).await,
            Err(MicrosandboxError::InvalidCursor(_))
        ));
    }

    #[test]
    fn policy_event_export_matches_the_public_fixtures() {
        let fixtures: Vec<Value> =
            serde_json::from_str(include_str!("fixtures/sandbox-events-v1.json")).unwrap();
        let cursor = EventCursor::for_position(&format!("boot_{:032x}", 1), 1, 96, None);
        assert_eq!(cursor.to_string().parse::<EventCursor>().unwrap(), cursor);
        assert!(
            cursor
                .to_string()
                .parse::<super::super::LogCursor>()
                .is_err()
        );

        for fixture in fixtures {
            let mut expected = fixture["exported"].clone();
            expected["cursor"] = json!(cursor.to_string());
            let stored = serde_json::from_value(fixture["stored"].clone()).unwrap();
            let projected = SandboxEvent::from_record(
                "sbx".into(),
                expected["timestamp_ms"].as_i64().unwrap(),
                cursor,
                stored,
                None,
            )
            .unwrap();
            assert_eq!(serde_json::to_value(projected).unwrap(), expected);
        }
    }
}
