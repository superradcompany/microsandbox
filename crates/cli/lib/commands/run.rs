//! `msb run` command — create and start a new sandbox.

use std::io::{self, IsTerminal, Write};
use std::time::Duration;

use clap::Args;
use futures::{FutureExt, StreamExt};
use microsandbox::logs::{LogSource, LogStreamOptions, LogStreamStart};
use microsandbox::sandbox::{ExecOptionsBuilder, ExecOutput, RlimitResource, Sandbox};

use super::common::{self, SandboxOpts, apply_sandbox_opts, apply_sandbox_opts_after_config};
use crate::{sandbox_config, ui};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Create a sandbox from an image and run a command in it.
#[derive(Debug, Args)]
pub struct RunArgs {
    /// Image to use (e.g. alpine, python, ./rootfs, ./disk.qcow2).
    ///
    /// May be omitted when a config file supplies `image`.
    pub image: Option<String>,

    /// Run the resolved image command in the background and print the sandbox name.
    ///
    /// Use `msb create` to boot an idle sandbox without starting the image command.
    #[arg(short, long)]
    pub detach: bool,

    /// Allocate a pseudo-terminal (enables colors, line editing).
    #[arg(short = 't', long, conflicts_with = "no_tty")]
    pub tty: bool,

    /// Disable pseudo-terminal allocation and run non-interactively.
    #[arg(long = "no-tty", conflicts_with = "tty")]
    pub no_tty: bool,

    /// Leave host stdin untouched and give the command EOF (disables automatic TTY).
    #[arg(long, conflicts_with = "tty")]
    pub no_stdin: bool,

    /// Stream stdin/stdout bidirectionally without a PTY
    /// (no echo/CRLF translation — safe for JSON lines).
    #[arg(long, conflicts_with_all = ["tty", "detach"])]
    pub stream: bool,

    /// Kill the command after this duration (e.g. 30s, 5m, 1h).
    #[arg(long)]
    pub timeout: Option<String>,

    /// Set a POSIX resource limit (e.g. nofile=1024, nproc=64, as=1073741824).
    #[arg(long)]
    pub rlimit: Vec<String>,

    /// Key sequence to detach from interactive session (default: ctrl-]).
    #[arg(long)]
    pub detach_keys: Option<String>,

    /// Command to run inside the sandbox (after --).
    ///
    /// Replaces the image CMD while preserving its effective entrypoint.
    #[arg(last = true)]
    pub command: Vec<String>,

    /// Snapshot source and restore-mode selection.
    #[command(flatten)]
    pub snapshot: crate::snapshot_source::SnapshotSourceArgs,

    /// Sandbox configuration options.
    #[command(flatten)]
    pub sandbox: SandboxOpts,
}

/// Parsed per-command execution options for `msb run`.
struct ExecOpts {
    inherited_command: bool,
    tty: bool,
    no_stdin: bool,
    stream: bool,
    timeout: Option<Duration>,
    rlimits: Vec<(RlimitResource, u64, u64)>,
    detach_keys: Option<String>,
}

impl ExecOpts {
    fn parse(args: &RunArgs) -> anyhow::Result<Self> {
        let rlimits: Vec<_> = args
            .rlimit
            .iter()
            .map(|s| common::parse_rlimit(s))
            .collect::<anyhow::Result<Vec<_>>>()?;

        let timeout = match &args.timeout {
            Some(t) => Some(Duration::from_secs(common::parse_duration_secs(t)?)),
            None => None,
        };

        Ok(Self {
            // OCI run may prepend a saved entrypoint even with a positional command.
            inherited_command: args.command.is_empty() || args.sandbox.entrypoint.is_none(),
            tty: args.tty,
            no_stdin: args.no_stdin,
            stream: args.stream,
            timeout,
            rlimits,
            detach_keys: args.detach_keys.clone(),
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Execute the `msb run` command.
pub async fn run(args: RunArgs, log_level: Option<microsandbox::LogLevel>) -> anyhow::Result<()> {
    // Fail fast before creating or starting anything: `--stream` targets a piped
    // host driver (matching `msb exec --stream`).
    let stdin_is_terminal = io::stdin().is_terminal();
    if args.stream && stdin_is_terminal && !args.no_stdin {
        anyhow::bail!(
            "`--stream` requires piped stdin or `--no-stdin`; use `--tty` for an interactive terminal session"
        );
    }

    let is_named = args.sandbox.name.is_some();
    let name = args.sandbox.name.clone().unwrap_or_else(ui::generate_name);

    // Named sandboxes are reused if they already exist (unless --replace
    // or --replace-with-timeout). --replace-with-timeout implies --replace,
    // so either flag opts out of the reuse path.
    let replace_requested = args.sandbox.replace || args.sandbox.replace_with_timeout.is_some();
    if is_named && !replace_requested && common::sandbox_record(&name).await.is_ok() {
        // Preserve image-run reuse (including ignored configuration), but never
        // discard a canonical snapshot source in favor of an existing sandbox.
        let configured = sandbox_config::resolve(&args.sandbox.config).ok();
        if args
            .snapshot
            .resolve(
                configured
                    .as_ref()
                    .and_then(|config| config.snapshot_source()),
                args.image.is_some(),
            )?
            .is_some()
        {
            anyhow::bail!(
                "sandbox '{name}' already exists; use --replace to launch from a snapshot"
            );
        }
        return run_existing(name, args).await;
    }

    run_new(name, is_named, args, log_level).await
}

/// Run in an existing named sandbox — start if stopped, connect if running.
async fn run_existing(name: String, args: RunArgs) -> anyhow::Result<()> {
    if let Some(ignored) = ignored_existing_inputs(&args) {
        ui::warn(&format!(
            "sandbox '{name}' already exists; {ignored} ignored (use --replace to recreate)"
        ));
    }

    let sandbox = super::resolve_and_start(&name, args.sandbox.quiet).await?;

    // Detach mode: ensure running and exit.
    if args.detach {
        warn_detached_command_ignored(&name, &args);
        sandbox.detach().await?;
        println!("{name}");
        return Ok(());
    }

    let mut exec_opts = ExecOpts::parse(&args)?;
    exec_opts.inherited_command = true;
    let interactive = common::use_interactive_tty(
        io::stdin().is_terminal(),
        args.no_tty || args.no_stdin || args.stream,
    );

    let result: anyhow::Result<i32> = async {
        let (cmd, cmd_args) =
            common::resolve_command(sandbox.config().await?.runtime(), args.command, interactive)?;
        match cmd {
            Some(cmd) => exec_in_sandbox(&sandbox, &cmd, cmd_args, interactive, &exec_opts).await,
            None => Ok(0),
        }
    }
    .await;

    // Stop only if we own the lifecycle (i.e., we started it from stopped).
    // Always runs, even if resolve_command or exec failed.
    super::maybe_stop(&sandbox).await;

    handle_exit(result?)
}

/// Create a new sandbox and run in it.
async fn run_new(
    name: String,
    is_named: bool,
    mut args: RunArgs,
    log_level: Option<microsandbox::LogLevel>,
) -> anyhow::Result<()> {
    // Parse command-only controls before source preparation or replacement can
    // stop a destination. An invalid duration/rlimit must not create a guest.
    let exec_opts = ExecOpts::parse(&args)?;
    let launch_started_at = chrono::Utc::now();
    let resolved = sandbox_config::resolve(&args.sandbox.config)?;
    let context = common::selected_context()?;
    let is_local = context.as_local().is_some();
    let builder = resolved.apply(context.sandboxes().builder(&name))?;
    let (builder, display_label) = args
        .snapshot
        .apply(&resolved, args.image.as_deref(), builder)
        .await?;
    if args.sandbox.log_level.is_none()
        && let Some(log_level) = log_level
    {
        args.sandbox.log_level = Some(log_level.to_string());
    }
    let mut builder = if resolved.loaded() {
        apply_sandbox_opts_after_config(builder, &args.sandbox)?
    } else {
        apply_sandbox_opts(builder, &args.sandbox)?
    };
    if !is_named {
        // Unnamed `msb run` (including `--detach`) is a one-off: mark it
        // ephemeral so the host runtime removes its persisted state on exit.
        // Named runs stay persistent and inspectable. This sets policy intent
        // only; cleanup is owned by the runtime, not this CLI.
        builder = builder.ephemeral(true);
    }
    if args.detach {
        builder = builder.background_command(args.command.clone());
    } else {
        builder = builder.foreground_command(args.command.clone());
    }

    // Create sandbox with pull progress — select attached vs detached mode.
    let builder = builder.detached(args.detach);
    let (mut progress, task) = if args.detach {
        builder.create_detached_with_progress()?
    } else {
        builder.create_with_progress()?
    };

    let mut display = if args.sandbox.quiet {
        ui::PullProgressDisplay::quiet(&display_label)
    } else {
        ui::PullProgressDisplay::new(&display_label)
    };

    while let Some(event) = progress.recv().await {
        display.handle_creation_event(event);
    }

    display.finish();
    let sandbox = match task.await {
        Ok(Ok(sandbox)) => sandbox,
        Ok(Err(e)) => {
            return Err(common::render_create_sandbox_error(
                is_local,
                e,
                &name,
                is_named,
                &args.sandbox,
            ));
        }
        Err(e) => return Err(anyhow::anyhow!("create task panicked: {e}")),
    };

    common::display_restore_warnings(&sandbox).await;

    // Detach mode: just print the name and exit.
    if args.detach {
        sandbox.detach().await?;
        println!("{name}");
        return Ok(());
    }

    let interactive = common::use_interactive_tty(
        io::stdin().is_terminal(),
        args.no_tty || args.no_stdin || args.stream,
    );

    if sandbox
        .launch_info()
        .is_some_and(|info| info.init_owns_boot_workload)
    {
        if exec_opts.stream {
            if let Err(error) = sandbox.stop().await {
                ui::warn(&format!("failed to stop sandbox: {error}"));
            }
            super::finish_stopped_memory_cleanup().await;
            anyhow::bail!(
                "`--stream` is not supported for init-owned workloads; start the sandbox and run the command with `msb exec --stream`"
            );
        }
        let observe = observe_init_owned_workload(&sandbox, launch_started_at);
        let result = match exec_opts.timeout {
            Some(duration) => match tokio::time::timeout(duration, observe).await {
                Ok(result) => result,
                Err(_) => Err(anyhow::anyhow!("command timed out after {duration:?}")),
            },
            None => observe.await,
        };

        if result.is_err()
            && let Err(error) = sandbox.stop().await
        {
            ui::warn(&format!("failed to stop sandbox: {error}"));
        }
        super::finish_stopped_memory_cleanup().await;
        return handle_exit(result?);
    }

    let (cmd, cmd_args) =
        common::resolve_command(sandbox.config().await?.runtime(), args.command, interactive)?;
    let (cmd, cmd_args) = match (cmd, cmd_args) {
        (Some(cmd), args) => (cmd, args),
        (None, _) => {
            if let Err(e) = sandbox.stop().await {
                ui::warn(&format!("failed to stop sandbox: {e}"));
            }
            super::finish_stopped_memory_cleanup().await;
            return Ok(());
        }
    };

    let result = exec_in_sandbox(&sandbox, &cmd, cmd_args, interactive, &exec_opts).await;

    // Stop always runs, even on exec/attach/IO errors. Unnamed (ephemeral)
    // sandboxes are removed by the host runtime on exit, not here.
    if let Err(e) = sandbox.stop().await {
        ui::warn(&format!("failed to stop sandbox: {e}"));
    }
    super::finish_stopped_memory_cleanup().await;

    handle_exit(result?)
}

/// Stream the VM console while an inherited image init owns the foreground workload.
///
/// Init-owned workloads are part of PID 1's argv, so issuing an agent exec would run them twice.
/// Their stdio is captured in the system console log and their exit is the VM process exit.
async fn observe_init_owned_workload(
    sandbox: &Sandbox,
    started_at: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<i32> {
    let options = LogStreamOptions {
        sources: vec![LogSource::System],
        start: LogStreamStart::Since(started_at),
        until: None,
        follow: true,
    };
    let mut logs = sandbox.log_stream(&options).await?;
    let wait = sandbox.wait();
    tokio::pin!(wait);

    loop {
        tokio::select! {
            status = &mut wait => {
                let status = status?;
                // The runtime can exit while its final console entries are already readable but
                // still queued behind the wait branch. Poll the stream to current EOF so attached
                // runs do not lose their last output chunk.
                loop {
                    match logs.next().now_or_never() {
                        Some(Some(Ok(entry))) => {
                            std::io::stdout().write_all(&entry.data)?;
                            std::io::stdout().flush()?;
                        }
                        Some(Some(Err(error))) => return Err(error.into()),
                        Some(None) | None => break,
                    }
                }
                return Ok(status.code().unwrap_or(1));
            }
            entry = logs.next() => {
                match entry {
                    Some(Ok(entry)) => {
                        std::io::stdout().write_all(&entry.data)?;
                        std::io::stdout().flush()?;
                    }
                    Some(Err(error)) => return Err(error.into()),
                    None => return Ok(wait.await?.code().unwrap_or(1)),
                }
            }
        }
    }
}

/// Execute or attach to a command in a sandbox.
async fn exec_in_sandbox(
    sandbox: &Sandbox,
    cmd: &str,
    cmd_args: Vec<String>,
    interactive: bool,
    opts: &ExecOpts,
) -> anyhow::Result<i32> {
    if interactive {
        let rlimits = opts.rlimits.clone();
        let detach_keys = opts.detach_keys.clone();
        let timeout = opts.timeout;
        let has_opts = opts.inherited_command || !rlimits.is_empty() || detach_keys.is_some();

        let attach_fut = async {
            if has_opts {
                Ok(sandbox
                    .attach_with(cmd, |a| {
                        let mut a = a
                            .with_inherited_command(opts.inherited_command)
                            .args(cmd_args);
                        for (resource, soft, hard) in rlimits {
                            a = a.rlimit_range(resource, soft, hard);
                        }
                        if let Some(keys) = detach_keys {
                            a = a.detach_keys(keys);
                        }
                        a
                    })
                    .await?)
            } else {
                Ok(sandbox.attach(cmd, cmd_args).await?)
            }
        };

        match timeout {
            Some(duration) => match tokio::time::timeout(duration, attach_fut).await {
                Ok(result) => result,
                Err(_) => anyhow::bail!("command timed out after {duration:?}"),
            },
            None => attach_fut.await,
        }
    } else {
        let rlimits = opts.rlimits.clone();
        let timeout = opts.timeout;
        let tty = opts.tty;

        // `--no-tty` from a terminal keeps ignoring terminal input.
        if opts.stream || (!opts.no_stdin && !io::stdin().is_terminal()) {
            let mut options = ExecOptionsBuilder::default()
                .with_inherited_command(opts.inherited_command)
                .args(cmd_args)
                .tty(tty);
            for (resource, soft, hard) in rlimits {
                options = options.rlimit_range(resource, soft, hard);
            }
            if opts.no_stdin {
                return super::exec::run_stream_no_stdin(
                    sandbox,
                    cmd.to_string(),
                    options,
                    timeout,
                    opts.stream,
                )
                .await;
            }
            return super::exec::run_piped(
                sandbox,
                cmd.to_string(),
                options,
                timeout,
                opts.stream,
                tty,
            )
            .await;
        }

        let has_opts = opts.inherited_command
            || tty
            || opts.no_stdin
            || timeout.is_some()
            || !rlimits.is_empty();
        let output: ExecOutput = if has_opts {
            sandbox
                .exec_with(cmd, |e| {
                    let mut e = e
                        .with_inherited_command(opts.inherited_command)
                        .args(cmd_args);
                    if opts.no_stdin {
                        e = e.stdin_bytes(Vec::new());
                    }
                    if tty {
                        e = e.tty(true);
                    }
                    if let Some(t) = timeout {
                        e = e.timeout(t);
                    }
                    for (resource, soft, hard) in rlimits {
                        e = e.rlimit_range(resource, soft, hard);
                    }
                    e
                })
                .await?
        } else {
            sandbox.exec(cmd, cmd_args).await?
        };

        io::stdout().write_all(output.stdout_bytes())?;
        io::stderr().write_all(output.stderr_bytes())?;

        Ok(if output.status().success {
            0
        } else {
            output.status().code
        })
    }
}

/// Exit the process with a non-zero code if needed.
fn handle_exit(exit_code: i32) -> anyhow::Result<()> {
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
    Ok(())
}

/// Describe creation-only inputs that are ignored when reusing an
/// existing named sandbox.
fn ignored_existing_inputs(args: &RunArgs) -> Option<&'static str> {
    args.sandbox
        .has_creation_flags()
        .then_some("creation flags")
}

/// Warn when a detached run reuses an existing sandbox and includes a command.
fn warn_detached_command_ignored(name: &str, args: &RunArgs) {
    if args.command.is_empty() {
        return;
    }

    ui::warn(&format!(
        "command after -- is not applied when reusing existing sandbox '{name}' in --detach mode (use `msb exec {name} -- ...`)"
    ));
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use clap::Parser;
    use clap::error::ErrorKind;

    use super::*;
    use crate::commands::common::SandboxConfigKind;

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(flatten)]
        args: RunArgs,
    }

    fn parse_run_args(args: &[&str]) -> RunArgs {
        TestCli::parse_from(std::iter::once("msb").chain(args.iter().copied())).args
    }

    #[test]
    fn no_tty_parses_after_image_before_command_delimiter() {
        let args = parse_run_args(&[
            "-q",
            "python:3-alpine",
            "--no-tty",
            "--",
            "python3",
            "-c",
            "print('ok')",
        ]);

        assert!(args.no_tty);
        assert_eq!(args.image.as_deref(), Some("python:3-alpine"));
        assert_eq!(
            args.command,
            vec![
                "python3".to_string(),
                "-c".to_string(),
                "print('ok')".to_string()
            ]
        );
    }

    #[test]
    fn entrypoint_executable_and_arguments_parse_separately() {
        let args = parse_run_args(&[
            "--entrypoint",
            "/bin/sh",
            "alpine",
            "--",
            "-c",
            "echo foo; exec something",
            "-",
        ]);

        assert_eq!(args.sandbox.entrypoint.as_deref(), Some("/bin/sh"));
        assert_eq!(args.image.as_deref(), Some("alpine"));
        assert_eq!(
            args.command,
            vec![
                "-c".to_string(),
                "echo foo; exec something".to_string(),
                "-".to_string()
            ]
        );
    }

    #[test]
    fn noninteractive_flags_conflict_with_tty() {
        for flag in ["--no-tty", "--no-stdin"] {
            let err =
                TestCli::try_parse_from(["msb", "--tty", flag, "python:3-alpine"]).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
        }
    }

    #[test]
    fn detached_entrypoint_can_use_image_cmd() {
        let args = parse_run_args(&[
            "--detach",
            "--entrypoint",
            "start-desktop",
            "debian:bookworm-slim",
        ]);

        assert!(args.detach);
        assert_eq!(args.sandbox.entrypoint.as_deref(), Some("start-desktop"));
        assert!(args.command.is_empty());
    }

    #[test]
    fn detach_help_points_idle_workloads_to_create() {
        let mut help = Vec::new();
        <TestCli as clap::CommandFactory>::command()
            .write_long_help(&mut help)
            .unwrap();
        let help = String::from_utf8(help).unwrap();

        assert!(help.contains("Use `msb create` to boot an idle sandbox"));
    }

    #[cfg(feature = "net")]
    #[test]
    fn net_profiles_are_repeatable_and_preserve_comma_groups() {
        let args = parse_run_args(&["--net", "public,private", "--net", "host", "alpine"]);
        assert_eq!(args.sandbox.net, ["public,private", "host"]);
    }

    #[cfg(feature = "net")]
    #[test]
    fn net_profile_conflicts_with_low_level_default_baselines() {
        for conflicting in ["--no-net", "--net-default"] {
            let mut argv = vec!["msb", "--net", "public", conflicting];
            if conflicting == "--net-default" {
                argv.push("deny");
            }
            argv.push("alpine");
            let err = TestCli::try_parse_from(argv).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
        }
    }

    #[cfg(feature = "net")]
    #[test]
    fn net_conf_conflicts_with_policy_cli_flags() {
        for policy_args in [
            &["--net", "public"][..],
            &["--no-net"][..],
            &["--net-rule", "allow@public"][..],
            &["--net-default", "deny"][..],
            &["--net-default-egress", "deny"][..],
            &["--net-default-ingress", "deny"][..],
        ] {
            let argv = ["msb", "--net-conf", "network.yaml"]
                .into_iter()
                .chain(policy_args.iter().copied())
                .chain(["alpine"]);
            let err = TestCli::try_parse_from(argv).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
        }
    }

    #[cfg(feature = "net")]
    #[test]
    fn net_conf_allows_non_policy_network_overrides() {
        let args = parse_run_args(&[
            "--net-conf",
            "network.yaml",
            "--net-ipv4-pool",
            "172.20.0.0/16",
            "alpine",
        ]);

        assert_eq!(args.sandbox.net_ipv4_pool.as_deref(), Some("172.20.0.0/16"));
    }

    #[cfg(feature = "net")]
    #[test]
    fn root_conf_allows_policy_cli_overrides() {
        let args = parse_run_args(&["--conf", "sandbox.yaml", "--no-net", "alpine"]);

        assert!(args.sandbox.no_net);
    }

    #[test]
    fn config_can_supply_the_image_before_a_trailing_command() {
        let args = parse_run_args(&[
            "--conf",
            "sandbox.yaml",
            "--net-conf",
            "network.yaml",
            "--",
            "python",
            "app.py",
        ]);

        assert!(args.image.is_none());
        assert_eq!(
            args.sandbox
                .config
                .iter()
                .map(|source| (source.kind, source.path.clone()))
                .collect::<Vec<_>>(),
            [
                (SandboxConfigKind::Root, PathBuf::from("sandbox.yaml")),
                (SandboxConfigKind::Network, PathBuf::from("network.yaml")),
            ]
        );
        assert_eq!(args.command, ["python", "app.py"]);
    }

    #[test]
    fn repeated_config_flags_preserve_cross_flag_command_line_order() {
        let args = parse_run_args(&[
            "python",
            "--resource-conf",
            "first.yaml",
            "--conf",
            "base.yaml",
            "--resource-conf",
            "second.yaml",
            "--file",
            "Sandboxfile",
            "--net-conf",
            "network.yaml",
        ]);

        assert_eq!(
            args.sandbox
                .config
                .iter()
                .map(|source| (source.kind, source.path.clone()))
                .collect::<Vec<_>>(),
            [
                (SandboxConfigKind::Resources, PathBuf::from("first.yaml")),
                (SandboxConfigKind::Root, PathBuf::from("base.yaml")),
                (SandboxConfigKind::Resources, PathBuf::from("second.yaml")),
                (SandboxConfigKind::Root, PathBuf::from("Sandboxfile")),
                (SandboxConfigKind::Network, PathBuf::from("network.yaml")),
            ]
        );
    }

    #[test]
    fn existing_reuse_does_not_warn_for_required_image() {
        let args = parse_run_args(&["--name", "box", "alpine", "--", "echo", "hello"]);

        assert_eq!(ignored_existing_inputs(&args), None);
    }

    #[test]
    fn snapshot_selection_survives_named_detached_parsing() {
        let args = parse_run_args(&["--name", "box", "--detach", "--from-snapshot", "clean"]);
        assert!(args.snapshot.resolve(None, false).unwrap().is_some());
        assert!(args.detach);
    }

    #[cfg(feature = "net")]
    #[test]
    fn existing_reuse_warns_for_proxy_creation_flag() {
        let args = parse_run_args(&[
            "--name",
            "box",
            "--proxy",
            "socks5://127.0.0.1:1080",
            "alpine",
        ]);

        assert_eq!(ignored_existing_inputs(&args), Some("creation flags"));
    }

    #[cfg(feature = "net")]
    #[test]
    fn protocol_specific_proxy_authentication_flags_parse() {
        let socks4 = parse_run_args(&[
            "--proxy",
            "socks4://127.0.0.1:1080",
            "--socks4-user-id",
            "sandbox",
            "alpine",
        ]);
        assert_eq!(socks4.sandbox.socks4_user_id.as_deref(), Some("sandbox"));

        let socks5 = parse_run_args(&[
            "--proxy",
            "socks5://127.0.0.1:1080",
            "--socks5-username",
            "sandbox",
            "--socks5-password-env",
            "SOCKS5_PASSWORD",
            "alpine",
        ]);
        assert_eq!(socks5.sandbox.socks5_username.as_deref(), Some("sandbox"));
        assert_eq!(
            socks5.sandbox.socks5_password_env.as_deref(),
            Some("SOCKS5_PASSWORD")
        );

        let http = parse_run_args(&[
            "--proxy",
            "http://127.0.0.1:3128",
            "--http-connect-username",
            "sandbox",
            "--http-connect-password-env",
            "HTTP_CONNECT_PASSWORD",
            "alpine",
        ]);
        assert_eq!(
            http.sandbox.http_connect_username.as_deref(),
            Some("sandbox")
        );
        assert_eq!(
            http.sandbox.http_connect_password_env.as_deref(),
            Some("HTTP_CONNECT_PASSWORD")
        );

        let http_stored = parse_run_args(&[
            "--proxy",
            "http://127.0.0.1:3128",
            "--http-connect-username",
            "sandbox",
            "--http-connect-password-store",
            "proxy/http",
            "alpine",
        ]);
        assert_eq!(
            http_stored.sandbox.http_connect_password_store.as_deref(),
            Some("proxy/http")
        );

        let stored = parse_run_args(&[
            "--proxy",
            "socks5://127.0.0.1:1080",
            "--socks5-username",
            "sandbox",
            "--socks5-password-store",
            "proxy/production",
            "alpine",
        ]);
        assert_eq!(
            stored.sandbox.socks5_password_store.as_deref(),
            Some("proxy/production")
        );
    }

    #[cfg(feature = "net")]
    #[test]
    fn http_connect_cli_credentials_require_the_complete_pair() {
        for auth in [
            &["--http-connect-username", "sandbox"][..],
            &["--http-connect-password-env", "HTTP_CONNECT_PASSWORD"][..],
            &["--http-connect-password-store", "proxy/http"][..],
        ] {
            let argv = ["msb", "--proxy", "http://127.0.0.1:3128"]
                .into_iter()
                .chain(auth.iter().copied())
                .chain(["alpine"]);
            let error = TestCli::try_parse_from(argv).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
        }
    }

    #[cfg(feature = "net")]
    #[test]
    fn socks5_cli_credentials_require_the_complete_pair() {
        for auth in [
            &["--socks5-username", "sandbox"][..],
            &["--socks5-password-env", "SOCKS5_PASSWORD"][..],
            &["--socks5-password-store", "proxy/production"][..],
        ] {
            let argv = ["msb", "--proxy", "socks5://127.0.0.1:1080"]
                .into_iter()
                .chain(auth.iter().copied())
                .chain(["alpine"]);
            let error = TestCli::try_parse_from(argv).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
        }
    }

    #[test]
    fn snapshot_source_and_legacy_alias_select_the_same_group() {
        for flag in ["--from-snapshot", "--from-snap"] {
            let args = parse_run_args(&["--name", "box", flag, "clean"]);
            assert_eq!(args.snapshot.sources, ["clean"]);
        }
    }

    #[test]
    fn restore_only_flags_are_rejected_by_run() {
        for flag in ["--disk-only", "--cow-mem", "--forked"] {
            assert!(TestCli::try_parse_from(["msb", "alpine", flag]).is_err());
        }
    }

    #[test]
    fn external_mount_policy_is_validated_and_requires_a_snapshot_source() {
        for args in [
            vec!["msb", "alpine", "--external-mount-policy", "relaxed"],
            vec![
                "msb",
                "--from-snapshot",
                "saved",
                "--external-mount-policy",
                "unknown",
            ],
        ] {
            assert!(TestCli::try_parse_from(&args).is_err(), "accepted {args:?}");
        }
        let args = parse_run_args(&[
            "--from-snapshot",
            "saved",
            "--external-mount-policy",
            "relaxed",
            "--disk-only",
        ]);
        assert_eq!(
            args.snapshot.external_mount_policy.as_deref(),
            Some("relaxed")
        );
        assert!(args.snapshot.disk_only);
    }

    #[test]
    fn snapshot_launch_is_visible_in_help() {
        let mut help = Vec::new();
        <TestCli as clap::CommandFactory>::command()
            .write_long_help(&mut help)
            .unwrap();
        let help = String::from_utf8(help).unwrap();

        assert!(help.contains("--from-snapshot"));
        assert!(help.contains("--from-snap"));
    }

    #[test]
    fn existing_reuse_warns_for_creation_flags() {
        let args = parse_run_args(&["--name", "box", "--memory", "1G"]);

        assert_eq!(ignored_existing_inputs(&args), Some("creation flags"));
    }

    #[test]
    fn stream_flag_parses_and_conflicts_with_tty_and_detach() {
        let args = parse_run_args(&["alpine", "--stream", "--", "omp", "acp"]);
        assert!(args.stream);
        assert_eq!(args.command, vec!["omp".to_string(), "acp".to_string()]);

        let no_stdin = parse_run_args(&["alpine", "--stream", "--no-stdin", "--", "echo", "hi"]);
        assert!(no_stdin.stream);
        assert!(no_stdin.no_stdin);

        assert!(TestCli::try_parse_from(["msb", "alpine", "--stream", "--tty"]).is_err());
        assert!(TestCli::try_parse_from(["msb", "alpine", "--stream", "--detach"]).is_err());
        assert!(TestCli::try_parse_from(["msb", "alpine", "--stream", "-d"]).is_err());
    }
}
