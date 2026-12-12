//! Subscription to host-generated network policy events.

use std::pin::Pin;

use chrono::{DateTime, Utc};
use futures::Stream;
#[cfg(all(unix, feature = "local"))]
use futures::StreamExt;

pub use microsandbox_types::network_event::{
    NetworkEventKind, NetworkEventOutcome, NetworkEventRecord, NetworkEventSecret,
};

#[cfg(all(unix, feature = "local"))]
use microsandbox_types::network_event::{RECORD_PREFIX, VERSION};

use super::{LogCursor, LogStreamStart};
#[cfg(all(unix, feature = "local"))]
use super::{LogEngine, LogFileConfig, LogFileFormat, LogRegistry, LogSource, SandboxLogger};
#[cfg(all(unix, feature = "local"))]
use crate::MicrosandboxError;
use crate::MicrosandboxResult;
#[cfg(all(unix, feature = "local"))]
use crate::context::LocalContext;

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

/// Options for a sandbox's network event stream.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct NetworkEventStreamOptions {
    /// Where to start reading policy records.
    pub start: LogStreamStart,
    /// Stop before a record on or after this timestamp.
    pub until: Option<DateTime<Utc>>,
    /// Continue delivering records as they are written.
    pub follow: bool,
}

/// A policy event plus its capture position in the runtime log.
#[derive(Debug, Clone, serde::Serialize)]
pub struct NetworkEvent {
    /// Structured runtime event.
    #[serde(flatten)]
    pub record: NetworkEventRecord,
    /// Time the host logged the decision, in milliseconds since the Unix epoch.
    pub timestamp_ms: i64,
    /// Resume from this position using this same sandbox's network event stream.
    #[serde(serialize_with = "serialize_cursor")]
    pub cursor: LogCursor,
}

/// Stream of structured network policy events.
pub type NetworkEventStream = Pin<Box<dyn Stream<Item = MicrosandboxResult<NetworkEvent>> + Send>>;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl NetworkEventStreamOptions {
    /// Create options that start from the given position.
    pub fn new(start: LogStreamStart, until: Option<DateTime<Utc>>, follow: bool) -> Self {
        Self {
            start,
            until,
            follow,
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

#[cfg(all(unix, feature = "local"))]
pub(super) async fn stream_local(
    local: &LocalContext,
    name: &str,
    opts: &NetworkEventStreamOptions,
    registry: Option<&LogRegistry>,
) -> MicrosandboxResult<NetworkEventStream> {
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
    let stream = engine.into_stream().filter_map(|entry| async move {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => return Some(Err(error)),
        };

        let body = std::str::from_utf8(&entry.data).ok()?;
        let payload = body.strip_prefix(RECORD_PREFIX)?;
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

        Some(Ok(NetworkEvent {
            record,
            timestamp_ms: entry.timestamp.timestamp_millis(),
            cursor: entry.cursor,
        }))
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
        let denied = concat!(
            "2026-01-01T00:00:00Z DEBUG microsandbox_network::policy_event: ",
            r#"{"version":1,"kind":"dns","outcome":"denied","destination":"blocked.example","direction":"egress","protocol":"udp","reason":"query_policy"}"#,
            "
",
        );
        let injected = concat!(
            "2026-01-01T00:00:01Z DEBUG microsandbox_network::policy_event: ",
            r#"{"version":1,"kind":"secret","outcome":"substituted","destination":"api.example:443","direction":"egress","protocol":"http/2","secret_env_var":"TOKEN","location":"header","field":"authorization","http2_stream_id":1}"#,
            "
",
        );
        fs::write(&runtime_log, denied).unwrap();
        fs::write(log_dir.join("kernel.log"), injected).unwrap();

        let opts = NetworkEventStreamOptions::default();
        let mut first = stream_local(&local, "sbx", &opts, None).await.unwrap();
        let event = first.next().await.unwrap().unwrap();
        assert_eq!(event.record.outcome, NetworkEventOutcome::Denied);
        assert_eq!(event.record.reason.as_deref(), Some("query_policy"));
        assert!(first.next().await.is_none());

        fs::rename(&runtime_log, log_dir.join("runtime.log.1")).unwrap();
        fs::write(&runtime_log, injected).unwrap();

        let cursor = event.cursor.to_string().parse().unwrap();
        let opts = NetworkEventStreamOptions::new(LogStreamStart::From(cursor), None, true);
        let mut live = stream_local(&local, "sbx", &opts, None).await.unwrap();
        let event = tokio::time::timeout(Duration::from_secs(2), live.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(event.record.outcome, NetworkEventOutcome::Substituted);
        let secret = event.record.secret.unwrap();
        assert_eq!(secret.secret_env_var, "TOKEN");
        assert_eq!(secret.field.as_deref(), Some("authorization"));

        let opts = NetworkEventStreamOptions::new(LogStreamStart::From(event.cursor), None, false);
        let mut exhausted = stream_local(&local, "sbx", &opts, None).await.unwrap();
        assert!(exhausted.next().await.is_none());
    }
}
