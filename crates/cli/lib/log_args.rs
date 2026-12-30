//! Shared CLI verbosity flags for `msb` and its hidden runtime subcommands.

use clap::Args;
use microsandbox_runtime::logging::LogLevel;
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
// Functions
//--------------------------------------------------------------------------------------------------

/// Install a tracing subscriber for the selected CLI level.
///
/// With no explicit level, show only warnings about unapplied CLI configuration.
/// `ansi` controls whether the stderr formatter emits color escape sequences.
pub fn init_tracing(log_level: Option<LogLevel>, ansi: bool) {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_filter(log_level))
        .with_ansi(ansi)
        .init();
}

fn tracing_filter(level: Option<LogLevel>) -> EnvFilter {
    let Some(level) = level else {
        return EnvFilter::new("off,microsandbox::config_warning=warn");
    };

    // oci_client can emit authentication material at debug level.
    EnvFilter::new(level.as_str()).add_directive("oci_client=info".parse::<Directive>().unwrap())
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
    fn test_global_log_flag_after_subcommand() {
        let cli = TestCli::parse_from(["msb", "run", "--debug"]);
        assert_eq!(cli.logs.selected_level(), Some(LogLevel::Debug));
    }

    #[test]
    fn no_log_flag_shows_config_warnings_only() {
        let cli = TestCli::parse_from(["msb", "run"]);
        assert_eq!(cli.logs.selected_level(), None);

        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(tracing_filter(cli.logs.selected_level()))
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            assert!(
                tracing::enabled!(target: "microsandbox::config_warning", tracing::Level::WARN)
            );
            assert!(
                !tracing::enabled!(target: "microsandbox::config_warning", tracing::Level::INFO)
            );
            assert!(
                !tracing::enabled!(target: "microsandbox::context::cloud", tracing::Level::WARN)
            );
        });
    }

    #[test]
    fn test_log_flags_conflict() {
        let err = TestCli::try_parse_from(["msb", "--info", "--debug", "machine"]).unwrap_err();
        let rendered = err.to_string();
        assert!(rendered.contains("--debug"));
        assert!(rendered.contains("--info"));
    }
}
