//! `msb stop` command — stop a running sandbox.

use std::future::Future;
use std::time::Duration;

use clap::Args;
use microsandbox::{MicrosandboxError, MicrosandboxResult};

use crate::ui;

use super::common;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Stop one or more running sandboxes.
#[derive(Debug, Args)]
pub struct StopArgs {
    /// Sandbox(es) to stop. Required unless `--label` is given.
    #[arg(required_unless_present = "label")]
    pub names: Vec<String>,

    /// Stop every sandbox carrying this label (`KEY=VALUE`). Repeatable;
    /// AND-matched. Unioned with any explicitly named sandboxes.
    #[arg(long)]
    pub label: Vec<String>,

    /// Immediately kill the sandbox without graceful shutdown.
    /// Pending writes that the workload hasn't `fsync`'d may be lost.
    #[arg(short, long)]
    pub force: bool,

    /// Graceful completion budget in seconds; timeout fails without killing. Omit to wait indefinitely.
    #[arg(short = 't', long)]
    pub timeout: Option<u64>,

    /// Kill the sandbox if graceful shutdown has not completed after this many seconds.
    /// Pending writes that the workload hasn't `fsync`'d may be lost. Local sandboxes only.
    #[arg(
        long,
        value_name = "SECONDS",
        value_parser = clap::value_parser!(u64).range(1..),
        conflicts_with_all = ["force", "timeout"]
    )]
    pub force_after: Option<u64>,

    /// Suppress progress output.
    #[arg(short, long)]
    pub quiet: bool,
}

/// How a successful stop ended the sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StopOutcome {
    /// The requested stop completed.
    Stopped,
    /// Graceful shutdown ran out of time and the sandbox was killed.
    ForcedAfterTimeout,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Execute the `msb stop` command.
pub async fn run(args: StopArgs) -> anyhow::Result<()> {
    // Refuse before resolving targets: a backend without kill could only honor the graceful half.
    if args.force_after.is_some()
        && !common::selected_context()?
            .sandbox_ops()
            .should_force_kill_after_stop_timeout()
    {
        anyhow::bail!("--force-after is not supported for cloud sandboxes; use --timeout instead");
    }

    let names = common::resolve_bulk_targets(&args.names, &args.label, args.quiet).await?;
    let mut failed = false;

    for name in &names {
        let spinner = if args.quiet {
            ui::Spinner::quiet()
        } else {
            ui::Spinner::start("Stopping", name)
        };

        match stop_one(name, &args).await {
            Ok(StopOutcome::Stopped) => {
                spinner.finish_success("Stopped");
            }
            Ok(StopOutcome::ForcedAfterTimeout) => {
                spinner.finish_success("Killed");
                if !args.quiet {
                    ui::warn(&format!(
                        "sandbox {name:?} did not shut down in time and was killed; unsynced writes may be lost"
                    ));
                }
            }
            Err(e) => {
                spinner.finish_clear();
                ui::error(&format!("{e}"));
                failed = true;
            }
        }
    }

    // `process::exit` on a partial failure bypasses the binary's finalizer.
    // Cleanup remains outside each sandbox's graceful-stop timeout.
    super::finish_stopped_memory_cleanup().await;
    if failed {
        std::process::exit(1);
    }

    Ok(())
}

/// Stop a single sandbox.
async fn stop_one(name: &str, args: &StopArgs) -> anyhow::Result<StopOutcome> {
    let handle = common::sandbox_record(name).await?;
    if let Some(seconds) = args.force_after {
        let graceful = handle.stop_with_timeout(Duration::from_secs(seconds));
        return Ok(kill_after_timeout(graceful, || handle.kill()).await?);
    }

    if args.force {
        handle.kill().await?;
    } else if let Some(seconds) = args.timeout {
        handle
            .stop_with_timeout(Duration::from_secs(seconds))
            .await?;
    } else {
        handle.stop().await?;
    }
    Ok(StopOutcome::Stopped)
}

/// Escalate to `kill` only when `graceful` ran out of time. Any other failure is returned
/// as is, so a stop that was refused never turns into data loss.
async fn kill_after_timeout<K>(
    graceful: impl Future<Output = MicrosandboxResult<()>>,
    kill: impl FnOnce() -> K,
) -> MicrosandboxResult<StopOutcome>
where
    K: Future<Output = MicrosandboxResult<()>>,
{
    match graceful.await {
        Ok(()) => return Ok(StopOutcome::Stopped),
        Err(MicrosandboxError::StopTimeout { .. }) => {}
        Err(error) => return Err(error),
    }
    match kill().await {
        Ok(()) => Ok(StopOutcome::ForcedAfterTimeout),
        // An ephemeral sandbox that finished stopping at the deadline has already been removed.
        Err(MicrosandboxError::SandboxNotFound(_)) => Ok(StopOutcome::Stopped),
        Err(error) => Err(error),
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        args: StopArgs,
    }

    fn parse_stop_args(args: &[&str]) -> StopArgs {
        TestCli::parse_from(std::iter::once("msb").chain(args.iter().copied())).args
    }

    #[test]
    fn parses_one_name() {
        let args = parse_stop_args(&["reborn"]);

        assert_eq!(args.names, vec!["reborn"]);
    }

    #[test]
    fn parses_multiple_names() {
        let args = parse_stop_args(&["msb-28b6f33e", "reborn", "renamed"]);

        assert_eq!(args.names, vec!["msb-28b6f33e", "reborn", "renamed"]);
    }

    #[test]
    fn default_is_unbounded_and_zero_does_not_select_force() {
        let ordinary = parse_stop_args(&["reborn"]);
        assert_eq!(ordinary.timeout, None);
        assert!(!ordinary.force);
        let zero = parse_stop_args(&["-t", "0", "reborn"]);
        assert_eq!(zero.timeout, Some(0));
        assert!(!zero.force);
    }

    #[test]
    fn force_after_needs_a_positive_budget_and_excludes_other_modes() {
        let args = parse_stop_args(&["--force-after", "30", "reborn"]);
        assert_eq!(args.force_after, Some(30));
        assert_eq!(args.timeout, None);
        assert!(!args.force);

        for rejected in [
            &["msb", "--force-after", "0", "reborn"][..],
            &["msb", "--force-after", "30", "--force", "reborn"],
            &["msb", "--force-after", "30", "-t", "5", "reborn"],
        ] {
            assert!(TestCli::try_parse_from(rejected).is_err(), "{rejected:?}");
        }
    }

    fn stop_timeout() -> MicrosandboxError {
        MicrosandboxError::StopTimeout {
            name: "reborn".into(),
            identity: "Local(1)".into(),
            timeout: Duration::from_secs(1),
        }
    }

    #[tokio::test]
    async fn only_a_graceful_timeout_escalates_to_kill() {
        let completed = kill_after_timeout(async { Ok(()) }, || async {
            panic!("a completed stop must not kill")
        })
        .await;
        assert_eq!(completed.unwrap(), StopOutcome::Stopped);

        let refused = kill_after_timeout(
            async { Err(MicrosandboxError::Runtime("sandbox is paused".into())) },
            || async { panic!("a refused stop must not kill") },
        )
        .await;
        assert!(matches!(refused, Err(MicrosandboxError::Runtime(_))));

        let forced = kill_after_timeout(async { Err(stop_timeout()) }, || async { Ok(()) }).await;
        assert_eq!(forced.unwrap(), StopOutcome::ForcedAfterTimeout);
    }

    #[tokio::test]
    async fn kill_failures_are_reported_unless_the_sandbox_is_already_gone() {
        let gone = kill_after_timeout(async { Err(stop_timeout()) }, || async {
            Err(MicrosandboxError::SandboxNotFound("reborn".into()))
        })
        .await;
        assert_eq!(gone.unwrap(), StopOutcome::Stopped);

        let failed = kill_after_timeout(async { Err(stop_timeout()) }, || async {
            Err(MicrosandboxError::Runtime("kill failed".into()))
        })
        .await;
        assert!(matches!(failed, Err(MicrosandboxError::Runtime(_))));
    }
}
