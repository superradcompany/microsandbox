//! Subscription to structured sandbox events.

use std::net::SocketAddr;
use std::pin::Pin;
#[cfg(all(unix, feature = "local"))]
use std::sync::Arc;

use chrono::{DateTime, Utc};
use futures::Stream;
#[cfg(all(unix, feature = "local"))]
use futures::StreamExt;

pub use microsandbox_types::network_event::{
    NetworkEventKind, NetworkEventOutcome, NetworkEventRecord, NetworkEventSecret,
};

#[cfg(all(unix, feature = "local"))]
use microsandbox_types::network_event::{RECORD_PREFIX, VERSION};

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
    opts: &EventStreamOptions,
    registry: Option<&LogRegistry>,
) -> MicrosandboxResult<EventStream> {
    #[cfg(all(unix, feature = "local"))]
    if let Some(local) = backend.as_local() {
        return stream_local(local, name, opts, registry).await;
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
    opts: &EventStreamOptions,
    registry: Option<&LogRegistry>,
) -> MicrosandboxResult<EventStream> {
    crate::sandbox::validate_sandbox_name(name)?;
    let logger = SandboxLogger::for_local(local, name);
    if !tokio::fs::try_exists(&logger.log_dir).await? {
        return Err(MicrosandboxError::SandboxNotFound(name.to_owned()));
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
    let name = Arc::<str>::from(name);
    let include_network =
        opts.categories.is_empty() || opts.categories.contains(&EventCategory::Network);
    let stream = engine.into_stream().filter_map(move |entry| {
        let name = name.clone();
        async move {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => return Some(Err(error)),
            };

            let body = std::str::from_utf8(&entry.data).ok()?;
            let payload = body.strip_prefix(RECORD_PREFIX)?;
            if !include_network {
                return None;
            }

            let record: NetworkEventRecord = match serde_json::from_str(payload) {
                Ok(record) => record,
                Err(error) => return Some(Err(error.into())),
            };

            if record.version != VERSION {
                let message = format!(
                    "unsupported network event record version {}",
                    record.version
                );
                return Some(Err(MicrosandboxError::Runtime(message)));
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
                    return Some(Err(MicrosandboxError::Runtime(format!(
                        "unsupported network event kind: {}",
                        kind.as_str()
                    ))));
                }
            };
            Some(Ok(SandboxEvent {
                version: 1,
                sandbox: name.to_string(),
                run_id: record.run_id,
                timestamp_ms: entry.timestamp.timestamp_millis(),
                cursor: entry.cursor,
                event: SandboxEventData::Network {
                    outcome: record.outcome,
                    event,
                },
            }))
        }
    });

    Ok(Box::pin(stream))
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
    use std::fs;
    use std::time::Duration;

    use futures::StreamExt;
    use serde_json::{Value, json};

    use super::*;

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
        let mut first = stream_local(&local, "sbx", &opts, None).await.unwrap();
        let event = first.next().await.unwrap().unwrap();
        assert_exported(&event, dns);
        assert!(first.next().await.is_none());

        fs::rename(&runtime_log, log_dir.join("runtime.log.1")).unwrap();
        fs::write(&runtime_log, secret_line + &connection_line).unwrap();

        let cursor = event.cursor.to_string().parse().unwrap();
        let opts = EventStreamOptions::new(LogStreamStart::From(cursor), None, true);
        let mut live = stream_local(&local, "sbx", &opts, None).await.unwrap();
        let event = tokio::time::timeout(Duration::from_secs(2), live.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_exported(&event, secret);
        let event = live.next().await.unwrap().unwrap();
        assert_exported(&event, connection);

        let opts = EventStreamOptions::new(LogStreamStart::From(event.cursor), None, false);
        let mut exhausted = stream_local(&local, "sbx", &opts, None).await.unwrap();
        assert!(exhausted.next().await.is_none());
    }
}
