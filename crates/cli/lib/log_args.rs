//! Shared CLI verbosity flags for `msb` and its hidden runtime subcommands.

use clap::Args;
use microsandbox_runtime::logging::LogLevel;
use microsandbox_types::network_event::TARGET as NETWORK_POLICY_EVENT_TARGET;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::Directive;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Mutually-exclusive tracing verbosity flags.
#[derive(Debug, Clone, Default, Args)]
pub struct LogArgs {
    /// Show error-level diagnostic logs.
    #[arg(long, global = true, conflicts_with_all = ["warn", "info", "debug", "trace"])]
    pub error: bool,

    /// Show warning and error diagnostic logs.
    #[arg(long, global = true, conflicts_with_all = ["error", "info", "debug", "trace"])]
    pub warn: bool,

    /// Show info, warning, and error diagnostic logs.
    #[arg(long, global = true, conflicts_with_all = ["error", "warn", "debug", "trace"])]
    pub info: bool,

    /// Show debug and higher diagnostic logs.
    #[arg(long, global = true, conflicts_with_all = ["error", "warn", "info", "trace"])]
    pub debug: bool,

    /// Show all diagnostic logs (most verbose).
    #[arg(long, global = true, conflicts_with_all = ["error", "warn", "info", "debug"])]
    pub trace: bool,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Install a tracing subscriber for the selected level.
///
/// `ansi` controls whether the formatter emits color escape sequences.
/// Pass `true` for the user-facing CLI (colored output on a TTY) and
/// `false` for the sandbox subprocess (whose stderr is captured into
/// `runtime.log`, where escape codes would be junk).
///
/// If no level is selected, logging stays disabled.
pub fn init_tracing(log_level: Option<LogLevel>, ansi: bool) {
    init_with_policy_events(log_level, ansi, false);
}

/// Install runtime tracing with independent capture of network policy events.
pub fn init_sandbox_tracing(log_level: Option<LogLevel>, network_policy_events: bool) {
    init_with_policy_events(log_level, false, network_policy_events);
}

fn init_with_policy_events(log_level: Option<LogLevel>, ansi: bool, network_policy_events: bool) {
    if let Some(level) = log_level {
        let filter = tracing_filter(level, network_policy_events);

        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_env_filter(filter)
            .with_ansi(ansi)
            .init();
    }
}

fn tracing_filter(level: LogLevel, network_policy_events: bool) -> EnvFilter {
    let policy_event_level = if network_policy_events {
        "debug"
    } else {
        "off"
    };
    let policy_events = format!("{NETWORK_POLICY_EVENT_TARGET}={policy_event_level}");

    // oci_client can emit authentication material at debug level.
    EnvFilter::new(level.as_str())
        .add_directive("oci_client=info".parse::<Directive>().unwrap())
        .add_directive(policy_events.parse().expect("valid policy event filter"))
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LogArgs {
    /// Return the selected log level, if any.
    pub const fn selected_level(&self) -> Option<LogLevel> {
        if self.error {
            Some(LogLevel::Error)
        } else if self.warn {
            Some(LogLevel::Warn)
        } else if self.info {
            Some(LogLevel::Info)
        } else if self.debug {
            Some(LogLevel::Debug)
        } else if self.trace {
            Some(LogLevel::Trace)
        } else {
            None
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{Parser, Subcommand};

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(flatten)]
        logs: LogArgs,

        #[command(subcommand)]
        command: TestCommand,
    }

    #[derive(Debug, Subcommand)]
    enum TestCommand {
        Machine,
        Run,
    }

    #[test]
    fn policy_event_capture_is_independent_of_diagnostics() {
        for (level, capture, diagnostics) in [
            (LogLevel::Info, true, false),
            (LogLevel::Debug, false, true),
        ] {
            let subscriber = tracing_subscriber::fmt()
                .with_env_filter(tracing_filter(level, capture))
                .finish();

            tracing::subscriber::with_default(subscriber, || {
                assert_eq!(
                    tracing::enabled!(target: NETWORK_POLICY_EVENT_TARGET, tracing::Level::DEBUG),
                    capture,
                );
                assert_eq!(tracing::enabled!(tracing::Level::DEBUG), diagnostics);
            });
        }
    }

    #[test]
    fn test_global_log_flag_after_subcommand() {
        let cli = TestCli::parse_from(["msb", "run", "--debug"]);
        assert_eq!(cli.logs.selected_level(), Some(LogLevel::Debug));
    }

    #[test]
    fn test_no_log_flag_means_silent() {
        let cli = TestCli::parse_from(["msb", "machine"]);
        assert_eq!(cli.logs.selected_level(), None);
    }

    #[test]
    fn test_log_flags_conflict() {
        let err = TestCli::try_parse_from(["msb", "--info", "--debug", "machine"]).unwrap_err();
        let rendered = err.to_string();
        assert!(rendered.contains("--debug"));
        assert!(rendered.contains("--info"));
    }
}
