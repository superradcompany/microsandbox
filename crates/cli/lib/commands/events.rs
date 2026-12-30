//! The `msb events` command.

use std::io::{self, Write};
use std::ops::ControlFlow;
use std::time::Duration;

use chrono::{DateTime, SecondsFormat};
use clap::{Args, ValueEnum};
use futures::StreamExt;
use microsandbox::SandboxOps;
use microsandbox::logs::{
    EventCategory, EventStreamOptions, EventStreamScope, EventStreamStart, NetworkEventDetails,
    SandboxEvent, SandboxEventData,
};

use super::{common, logs};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Read recorded sandbox policy events.
#[derive(Debug, Args)]
pub struct EventsArgs {
    /// Read one sandbox's events. Omit to read all sandbox events in the local home.
    name: Option<String>,

    /// Keep reading new events as they are recorded.
    #[arg(short, long)]
    follow: bool,

    /// Start at an RFC 3339 time or a relative duration such as 10m.
    #[arg(long)]
    since: Option<String>,

    /// Stop before this RFC 3339 time or relative duration.
    #[arg(long)]
    until: Option<String>,

    /// Resume a named sandbox's event stream from an earlier event cursor.
    #[arg(long, requires = "name", conflicts_with = "since")]
    from_cursor: Option<String>,

    /// Show events from these categories. Repeat or comma-separate them.
    #[arg(long = "category", value_enum, value_delimiter = ',')]
    categories: Vec<EventCategoryArg>,

    /// Emit one JSON object per line.
    #[arg(long)]
    json: bool,
}

/// Event category accepted by the CLI.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum EventCategoryArg {
    /// Network policy decisions.
    Network,
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl From<EventCategoryArg> for EventCategory {
    fn from(category: EventCategoryArg) -> Self {
        match category {
            EventCategoryArg::Network => Self::Network,
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Execute the `msb events` command.
pub async fn run(args: EventsArgs) -> anyhow::Result<()> {
    let backend = common::selected_context()?;
    let start = match &args.from_cursor {
        Some(cursor) => EventStreamStart::From(cursor.parse()?),
        None => logs::parse_time_arg(args.since.as_deref())?
            .map(EventStreamStart::Since)
            .unwrap_or_default(),
    };
    let until = logs::parse_time_arg(args.until.as_deref())?;
    let options = EventStreamOptions::new(start, until, args.follow)
        .categories(args.categories.iter().copied().map(Into::into));
    let mut output = io::stdout();
    let read = read_events(backend.sandbox_ops(), &args, &options, &mut output);
    let result = if options.follow {
        tokio::select! {
            result = read => result,
            signal = tokio::signal::ctrl_c() => signal.map_err(Into::into),
        }
    } else {
        read.await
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

async fn read_events(
    backend: &dyn SandboxOps,
    args: &EventsArgs,
    options: &EventStreamOptions,
    output: &mut impl Write,
) -> anyhow::Result<()> {
    let scope = args
        .name
        .as_deref()
        .map_or(EventStreamScope::All, EventStreamScope::Named);
    let mut events = backend.event_stream(scope, options).await?;
    if let Some(name) = args.name.as_deref().filter(|_| options.follow) {
        // The journal follower polls once per second. Give it time for a final refresh.
        return logs::follow_until_stopped(
            events,
            logs::wait_for_sandbox_stop(name),
            Duration::from_millis(1200),
            |event| {
                write_event(output, &event?, args.json)?;
                Ok(ControlFlow::Continue(()))
            },
        )
        .await;
    }

    while let Some(event) = events.next().await {
        write_event(output, &event?, args.json)?;
    }

    Ok(())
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
        let direction = common.direction.as_str();
        let timestamp = DateTime::from_timestamp_millis(event.timestamp_ms)
            .ok_or_else(|| anyhow::anyhow!("invalid event timestamp"))?
            .to_rfc3339_opts(SecondsFormat::Millis, true);
        write!(
            output,
            "{} {} run={} {} {} {} {} {:?}",
            timestamp,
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
