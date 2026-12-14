//! The `msb sandbox events` command.

use std::collections::HashMap;
use std::io::{self, Write};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use clap::Args;
use futures::StreamExt;
use futures::stream::{AbortHandle, Abortable, BoxStream, SelectAll};
use microsandbox::Context as SandboxContext;
use microsandbox::logs::{
    EventCategory, EventStreamOptions, LogRegistry, LogStreamStart, NetworkEventDetails,
    SandboxEvent, SandboxEventData, replay_all_events, retained_event_stream, runtime_event_stream,
};
use microsandbox::sandbox::{SandboxId, SandboxRecord};
use microsandbox::{MicrosandboxError, MicrosandboxResult};

use super::{common, logs};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const DISCOVERY_INTERVAL: Duration = Duration::from_secs(1);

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
    #[arg(short, long, conflicts_with = "name")]
    all: bool,

    /// Keep reading new events as they are recorded.
    #[arg(short, long)]
    follow: bool,

    /// Start at an RFC 3339 time or a relative duration such as 10m.
    #[arg(long)]
    since: Option<String>,

    /// Resume a named sandbox's event stream from an earlier event cursor.
    #[arg(long, conflicts_with_all = ["all", "since"])]
    from_cursor: Option<String>,

    /// Show events from these categories. Repeat or comma-separate them.
    #[arg(long = "category", value_name = "CATEGORY", value_delimiter = ',')]
    categories: Vec<EventCategory>,

    /// Emit one JSON object per line.
    #[arg(long)]
    json: bool,
}

type NamedEvent = (Arc<FollowedSandbox>, MicrosandboxResult<SandboxEvent>);
type EventStreams = SelectAll<BoxStream<'static, NamedEvent>>;

struct FollowedSandbox {
    id: SandboxId,
    name: String,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Execute the `msb sandbox events` command.
pub async fn run(args: EventsArgs) -> anyhow::Result<()> {
    if !cfg!(unix) {
        anyhow::bail!("network event logs require a local Linux or macOS host");
    }
    let backend = common::resolve_local_backend()?;
    let start = match &args.from_cursor {
        Some(cursor) => LogStreamStart::From(cursor.parse()?),
        None => logs::parse_time_arg(args.since.as_deref())?
            .map(LogStreamStart::Since)
            .unwrap_or_default(),
    };
    let options = EventStreamOptions::new(start, None, args.follow)
        .categories(args.categories.iter().copied());
    let mut output = io::stdout();
    let result = if args.follow {
        tokio::select! {
            result = follow_events(backend.as_ref(), &args, &options, &mut output) => result,
            signal = tokio::signal::ctrl_c() => signal.map_err(Into::into),
        }
    } else {
        replay_events(backend.as_ref(), &args, &options, &mut output).await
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
    backend: &dyn SandboxContext,
    args: &EventsArgs,
    options: &EventStreamOptions,
    output: &mut impl Write,
) -> anyhow::Result<()> {
    let mut events = if let Some(name) = &args.name {
        retained_event_stream(backend, Some(name), options).await?
    } else {
        let names = common::list_sandboxes(&[])
            .await?
            .into_iter()
            .map(|sandbox| sandbox.name().to_owned())
            .collect();
        replay_all_events(backend, names, options).await?
    };
    while let Some(event) = events.next().await {
        write_event(output, &event?, args.json)?;
    }
    Ok(())
}

async fn follow_events(
    backend: &dyn SandboxContext,
    args: &EventsArgs,
    options: &EventStreamOptions,
    output: &mut impl Write,
) -> anyhow::Result<()> {
    if let Some(name) = &args.name {
        let mut stream = retained_event_stream(backend, Some(name), options).await?;
        while let Some(event) = stream.next().await {
            write_event(output, &event?, args.json)?;
        }
        return Ok(());
    }

    let registry = LogRegistry::new()?;
    let mut journals = retained_event_stream(backend, None, options).await?;
    let mut attached = HashMap::new();
    let mut streams = SelectAll::new();
    let mut discovery = tokio::time::interval(DISCOVERY_INTERVAL);
    discovery.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = discovery.tick() => {
                refresh_streams(backend, &registry, options, &mut attached, &mut streams).await?;
            }
            Some(event) = journals.next() => {
                write_event(output, &event?, args.json)?;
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
                write_event(output, &event, args.json)?;
            }
        }
    }
}

async fn refresh_streams(
    backend: &dyn SandboxContext,
    registry: &LogRegistry,
    options: &EventStreamOptions,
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
        // A sandbox can retain events from a prior run that used managed recording.
        let events =
            match runtime_event_stream(backend, sandbox.name(), options, Some(registry)).await {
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

fn write_event(output: &mut impl Write, event: &SandboxEvent, json: bool) -> anyhow::Result<()> {
    if json {
        writeln!(output, "{}", serde_json::to_string(event)?)?;
    } else {
        let SandboxEventData::Network { event: details, .. } = &event.event else {
            anyhow::bail!("unsupported event category");
        };
        let (common, secret) = match details {
            NetworkEventDetails::Dns(common) | NetworkEventDetails::Connection { common, .. } => {
                (common, None)
            }
            NetworkEventDetails::Secret { common, secret, .. } => (common, secret.as_ref()),
            _ => anyhow::bail!("unsupported network event kind"),
        };
        let run_id = event.run_id.map_or_else(|| "-".into(), |id| id.to_string());
        let direction = match common.direction {
            microsandbox_types::Direction::Ingress => "ingress",
            microsandbox_types::Direction::Egress => "egress",
            microsandbox_types::Direction::Any => "any",
        };
        write!(
            output,
            "{} {} run={} {} {} {} {} {:?}",
            event.timestamp_ms,
            event.sandbox,
            run_id,
            event.kind(),
            direction,
            common.protocol,
            event.outcome(),
            common.destination,
        )?;
        if let Some(reason) = &common.reason {
            write!(output, " reason={reason:?}")?;
        }
        if let Some(secret) = secret {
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
