//! The `msb sandbox events` command.

use std::collections::HashMap;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use clap::Args;
use futures::StreamExt;
use futures::stream::{AbortHandle, Abortable, BoxStream, SelectAll};
use microsandbox::logs::{
    LogRegistry, LogStreamStart, NetworkEvent, NetworkEventKind, NetworkEventOutcome,
    NetworkEventSecret, NetworkEventStreamOptions,
};
use microsandbox::sandbox::{SandboxId, SandboxRecord};
use microsandbox::{MicrosandboxError, MicrosandboxResult};

use super::{common, logs};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const DISCOVERY_INTERVAL: Duration = Duration::from_secs(1);
const CLI_EVENT_VERSION: u8 = 1;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Read recorded sandbox policy events.
#[derive(Debug, Args)]
pub struct EventsArgs {
    /// Read events from one sandbox.
    #[arg(required_unless_present = "all")]
    name: Option<String>,

    /// Read events across sandboxes in the selected local backend.
    #[arg(long, conflicts_with = "name")]
    all: bool,

    /// Keep reading new events as they are recorded.
    #[arg(short, long)]
    follow: bool,

    /// Start at an RFC 3339 time or a relative duration such as 10m.
    #[arg(long)]
    since: Option<String>,

    /// Emit one JSON object per line.
    #[arg(long)]
    json: bool,
}

type NamedEvent = (Arc<FollowedSandbox>, MicrosandboxResult<NetworkEvent>);
type EventStreams = SelectAll<BoxStream<'static, NamedEvent>>;

struct FollowedSandbox {
    id: SandboxId,
    name: String,
}

#[derive(serde::Serialize)]
struct SandboxEvent<'a> {
    version: u8,
    sandbox: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    run_id: Option<i32>,
    timestamp_ms: i64,
    cursor: String,
    #[serde(flatten)]
    event: EventCategory<'a>,
}

#[derive(serde::Serialize)]
#[serde(tag = "category", rename_all = "snake_case")]
enum EventCategory<'a> {
    Network {
        outcome: NetworkEventOutcome,
        #[serde(flatten)]
        event: NetworkEventDetails<'a>,
    },
}

#[derive(serde::Serialize)]
#[serde(tag = "kind", content = "details", rename_all = "snake_case")]
enum NetworkEventDetails<'a> {
    Dns(NetworkDetails<'a>),
    Connection {
        #[serde(flatten)]
        common: NetworkDetails<'a>,
        #[serde(skip_serializing_if = "Option::is_none")]
        peer: Option<SocketAddr>,
        #[serde(skip_serializing_if = "Option::is_none")]
        guest_dst: Option<SocketAddr>,
    },
    Secret {
        #[serde(flatten)]
        common: NetworkDetails<'a>,
        #[serde(skip_serializing_if = "Option::is_none")]
        guest_dst: Option<SocketAddr>,
        #[serde(flatten)]
        secret: Option<&'a NetworkEventSecret>,
    },
}

#[derive(serde::Serialize)]
struct NetworkDetails<'a> {
    destination: &'a str,
    direction: &'static str,
    protocol: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl<'a> SandboxEvent<'a> {
    fn from_network(sandbox: &'a str, event: &'a NetworkEvent) -> anyhow::Result<Self> {
        let record = &event.record;
        let common = NetworkDetails {
            destination: &record.destination,
            direction: record.direction_name(),
            protocol: &record.protocol,
            reason: record.reason.as_deref(),
        };
        let details = match record.kind {
            NetworkEventKind::Dns => NetworkEventDetails::Dns(common),
            NetworkEventKind::Connection => NetworkEventDetails::Connection {
                common,
                peer: record.peer,
                guest_dst: record.guest_dst,
            },
            NetworkEventKind::Secret => NetworkEventDetails::Secret {
                common,
                guest_dst: record.guest_dst,
                secret: record.secret.as_ref(),
            },
            kind => anyhow::bail!("unsupported network event kind: {}", kind.as_str()),
        };

        Ok(Self {
            version: CLI_EVENT_VERSION,
            sandbox,
            run_id: record.run_id,
            timestamp_ms: event.timestamp_ms,
            cursor: event.cursor.to_string(),
            event: EventCategory::Network {
                outcome: record.outcome,
                event: details,
            },
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Execute the `msb sandbox events` command.
pub async fn run(args: EventsArgs) -> anyhow::Result<()> {
    if !cfg!(unix) {
        anyhow::bail!("network event logs require a local Linux or macOS host");
    }
    common::resolve_local_backend()?;
    let start = logs::parse_time_arg(args.since.as_deref())?
        .map(LogStreamStart::Since)
        .unwrap_or_default();
    let options = NetworkEventStreamOptions::new(start, None, args.follow);
    let mut output = io::stdout();
    let result = if args.follow {
        tokio::select! {
            result = follow_events(&args, &options, &mut output) => result,
            signal = tokio::signal::ctrl_c() => signal.map_err(Into::into),
        }
    } else {
        replay_events(&args, &options, &mut output).await
    };
    match result {
        Err(error)
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|error| error.kind() == io::ErrorKind::BrokenPipe) =>
        {
            Ok(())
        }
        result => result,
    }
}

async fn replay_events(
    args: &EventsArgs,
    options: &NetworkEventStreamOptions,
    output: &mut impl Write,
) -> anyhow::Result<()> {
    let sandboxes = match &args.name {
        Some(name) => vec![common::sandbox_record(name).await?],
        None => common::list_sandboxes(&[]).await?,
    };
    for sandbox in sandboxes {
        let mut stream = match sandbox.network_event_stream(options).await {
            Ok(stream) => stream,
            Err(MicrosandboxError::SandboxNotFound(_)) if args.all => continue,
            Err(error) => return Err(error.into()),
        };
        while let Some(event) = stream.next().await {
            write_event(output, sandbox.name(), &event?, args.json)?;
        }
    }
    Ok(())
}

async fn follow_events(
    args: &EventsArgs,
    options: &NetworkEventStreamOptions,
    output: &mut impl Write,
) -> anyhow::Result<()> {
    if let Some(name) = &args.name {
        let sandbox = common::sandbox_record(name).await?;
        let mut stream = sandbox.network_event_stream(options).await?;
        while let Some(event) = stream.next().await {
            write_event(output, name, &event?, args.json)?;
        }
        return Ok(());
    }

    let registry = LogRegistry::new()?;
    let mut attached = HashMap::new();
    let mut streams = SelectAll::new();
    let mut discovery = tokio::time::interval(DISCOVERY_INTERVAL);
    discovery.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = discovery.tick() => {
                refresh_streams(&registry, options, &mut attached, &mut streams).await?;
            }
            Some((sandbox, event)) = streams.next(), if !streams.is_empty() => {
                let event = match event {
                    Ok(event) => event,
                    Err(MicrosandboxError::MissedRotation { .. } | MicrosandboxError::SandboxNotFound(_))
                        if sandbox_was_removed(&sandbox).await? =>
                    {
                        attached.remove(&sandbox.id);
                        continue;
                    }
                    Err(error) => {
                        return Err(error).with_context(|| format!("read network events for {}", sandbox.name));
                    }
                };
                write_event(output, &sandbox.name, &event, args.json)?;
            }
        }
    }
}

async fn refresh_streams(
    registry: &LogRegistry,
    options: &NetworkEventStreamOptions,
    attached: &mut HashMap<SandboxId, AbortHandle>,
    streams: &mut EventStreams,
) -> anyhow::Result<()> {
    let sandboxes: HashMap<_, SandboxRecord> = common::list_sandboxes(&[])
        .await?
        .into_iter()
        .map(|sandbox| (sandbox.id(), sandbox))
        .collect();
    attached.retain(|id, handle| {
        let present = sandboxes.contains_key(id);
        if !present {
            handle.abort();
        }
        present
    });

    for (id, sandbox) in sandboxes {
        if attached.contains_key(&id) {
            continue;
        }
        let config = sandbox
            .config()
            .with_context(|| format!("inspect recording settings for {}", sandbox.name()))?;
        if !config.records_network_policy_events() {
            continue;
        }

        let events = match sandbox
            .network_event_stream_with_registry(options, registry)
            .await
        {
            Ok(events) => events,
            // A starting sandbox may not have its log directory yet.
            Err(MicrosandboxError::SandboxNotFound(_)) => continue,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("open network events for {}", sandbox.name()));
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
        streams.push(stream);
        attached.insert(id, handle);
    }
    Ok(())
}

async fn sandbox_was_removed(sandbox: &FollowedSandbox) -> MicrosandboxResult<bool> {
    match common::sandbox_record(&sandbox.name).await {
        Ok(current) => Ok(current.id() != sandbox.id),
        Err(MicrosandboxError::SandboxNotFound(_)) => Ok(true),
        Err(error) => Err(error),
    }
}

fn write_event(
    output: &mut impl Write,
    sandbox: &str,
    event: &NetworkEvent,
    json: bool,
) -> anyhow::Result<()> {
    if json {
        let output_event = SandboxEvent::from_network(sandbox, event)?;
        writeln!(output, "{}", serde_json::to_string(&output_event)?)?;
    } else {
        let record = &event.record;
        let run_id = record
            .run_id
            .map_or_else(|| "-".into(), |id| id.to_string());
        write!(
            output,
            "{} {} run={} {} {} {} {} {:?}",
            event.timestamp_ms,
            sandbox,
            run_id,
            record.kind.as_str(),
            record.direction_name(),
            record.protocol,
            record.outcome.as_str(),
            record.destination,
        )?;
        if let Some(reason) = &record.reason {
            write!(output, " reason={reason:?}")?;
        }
        if let Some(secret) = &record.secret {
            write!(
                output,
                " secret={:?} location={:?}",
                secret.secret_env_var, secret.location,
            )?;
            if let Some(field) = &secret.field {
                write!(output, " field={field:?}")?;
            }
        }
        writeln!(output)?;
    }
    output.flush()?;
    Ok(())
}
