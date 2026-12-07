//! Home-scoped supervisor lifecycle commands.

use std::{
    fs::OpenOptions,
    process::Stdio,
    time::{Duration, Instant},
};

use anyhow::Context;
use clap::{Args, Subcommand, ValueEnum};
use microsandbox::context::LocalContext;
use microsandbox_protocol::supervisor::{LaunchProfile, StopSupervisorIntent};
use microsandbox_supervisor::{
    SupervisorServer, new_client_instance_id, new_supervisor_request_id, supervisor_home_digest,
    supervisor_socket_path,
};
use microsandbox_supervisor_client::{
    ClientError, ErrorKind, GetSupervisorCapabilities, GetSupervisorStatus, StopSupervisor,
    SupervisorClient, SupervisorClientConfig,
};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const START_TIMEOUT: Duration = Duration::from_secs(5);
const START_POLL_INTERVAL: Duration = Duration::from_millis(25);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Manage the home-scoped sandbox supervisor.
#[derive(Debug, Args)]
pub struct SupervisorArgs {
    /// Supervisor lifecycle operation.
    #[command(subcommand)]
    pub command: SupervisorCommands,
}

/// Home-scoped supervisor lifecycle operations.
#[derive(Debug, Subcommand)]
pub enum SupervisorCommands {
    /// Start the supervisor in the background, or wait for an existing starter.
    Start,
    /// Run the foreground supervisor service.
    Serve {
        /// Describe how this supervisor process was launched.
        #[arg(long, value_enum, default_value_t = LaunchProfileArg::Explicit)]
        launch_profile: LaunchProfileArg,
    },
    /// Show supervisor health and durable obligations.
    Status {
        /// Emit the complete status record as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Stop an idle supervisor after it proves it has no durable obligations.
    Stop,
}

/// Command-line spelling for the diagnostic supervisor launch profile.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum LaunchProfileArg {
    /// Spawned automatically by an SDK or CLI sandbox operation.
    Autostarted,
    /// Started explicitly by a user command.
    Explicit,
    /// Started and monitored by a host service manager.
    ServiceManaged,
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl From<LaunchProfileArg> for LaunchProfile {
    fn from(value: LaunchProfileArg) -> Self {
        match value {
            LaunchProfileArg::Autostarted => Self::Autostarted,
            LaunchProfileArg::Explicit => Self::Explicit,
            LaunchProfileArg::ServiceManaged => Self::ServiceManaged,
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Execute one supervisor lifecycle command against the active local home.
pub async fn run(args: SupervisorArgs) -> anyhow::Result<()> {
    let backend = crate::commands::common::selected_context()?;
    let local = backend
        .as_local()
        .context("the supervisor is only available for the local backend")?;

    match args.command {
        SupervisorCommands::Start => start(local).await,
        SupervisorCommands::Serve { launch_profile } => {
            SupervisorServer::from_backend(backend.clone(), launch_profile.into())
                .await?
                .serve()
                .await?;
            Ok(())
        }
        SupervisorCommands::Status { json } => status(local, json).await,
        SupervisorCommands::Stop => stop(local).await,
    }
}

async fn start(backend: &LocalContext) -> anyhow::Result<()> {
    backend.config().supervisor.require_enabled()?;
    // Discovery must not reconcile an existing catalog using an unchecked context.
    microsandbox_utils::private_file::create_private_dir_all(&backend.config().home())?;
    match connect_client(backend).await? {
        Ok(_) => {
            println!("Supervisor is already running");
            return Ok(());
        }
        Err(error) if autostartable_connection_failure(error.kind) => {}
        Err(error) => return Err(error.into()),
    }

    let executable = std::env::current_exe().context("resolving the current msb executable")?;
    let run_dir = backend.config().home().join(microsandbox_utils::RUN_SUBDIR);
    std::fs::create_dir_all(&run_dir)?;
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .open(run_dir.join("supervisor.log"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700))?;
        std::fs::set_permissions(
            run_dir.join("supervisor.log"),
            std::fs::Permissions::from_mode(0o600),
        )?;
    }
    let mut command = tokio::process::Command::new(executable);
    command
        .args(["supervisor", "serve", "--launch-profile", "explicit"])
        .env("MSB_HOME", backend.config().home())
        .stdin(Stdio::null())
        .stdout(Stdio::from(log.try_clone()?))
        .stderr(Stdio::from(log))
        .kill_on_drop(false);
    #[cfg(unix)]
    unsafe {
        // The foreground `start` command may itself run under a terminal or job wrapper. A new
        // session prevents that launcher's hangup from terminating the home supervisor.
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    #[cfg(windows)]
    let mut child = {
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
        command.creation_flags(
            DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB,
        );
        match command.spawn() {
            Ok(child) => child,
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                command.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
                command.spawn().context("starting the supervisor process")?
            }
            Err(error) => return Err(error).context("starting the supervisor process"),
        }
    };
    #[cfg(not(windows))]
    let mut child = command.spawn().context("starting the supervisor process")?;

    let deadline = Instant::now() + START_TIMEOUT;
    loop {
        match connect_client(backend).await? {
            Ok(_) => {
                println!("Supervisor started");
                return Ok(());
            }
            Err(error) if autostartable_connection_failure(error.kind) => {}
            Err(error) => return Err(error.into()),
        }
        if let Some(status) = child.try_wait().context("checking supervisor startup")? {
            // A concurrent starter may have won the singleton lock. Give its endpoint one final
            // chance before reporting this child's otherwise opaque detached failure.
            if connect_client(backend).await?.is_ok() {
                println!("Supervisor is already running");
                return Ok(());
            }
            let log_path = run_dir.join("supervisor.log");
            if let Some(tail) = read_log_tail(&log_path, 12) {
                anyhow::bail!(
                    "supervisor exited during startup with {status}\n--- {} ---\n{tail}",
                    log_path.display()
                );
            }
            anyhow::bail!(
                "supervisor exited during startup with {status} (check {})",
                log_path.display()
            );
        }
        if Instant::now() >= deadline {
            anyhow::bail!("timed out waiting for the supervisor endpoint");
        }
        tokio::time::sleep(START_POLL_INTERVAL).await;
    }
}

async fn status(backend: &LocalContext, json: bool) -> anyhow::Result<()> {
    let client = match connect_client(backend).await? {
        Ok(client) => client,
        Err(error) if autostartable_connection_failure(error.kind) => {
            if json {
                let stopped = serde_json::json!({
                    "running": false,
                    "status": "stopped",
                });
                println!("{}", serde_json::to_string_pretty(&stopped)?);
            } else {
                println!("Supervisor: stopped");
                println!("Enabled in config: {}", backend.config().supervisor.enabled);
                println!(
                    "Linux jail configured: {}",
                    if backend.config().supervisor.jailer.is_some() {
                        "yes"
                    } else {
                        "no"
                    }
                );
            }
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    let status = client.request_typed(&GetSupervisorStatus).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&status)?);
    } else {
        let capabilities = client.request_typed(&GetSupervisorCapabilities).await.ok();
        println!("Supervisor: running");
        println!("Launch profile: {:?}", status.launch_profile);
        println!("Catalog revision: {}", status.catalog_revision);
        println!("Sandboxes: {}", status.sandbox_count);
        println!("Running: {}", status.running_count);
        println!(
            "Pending operations: {}",
            status.obligations.non_terminal_operations
        );
        println!("Shutdown eligible: {}", status.shutdown_eligible);
        if let Some(caps) = capabilities {
            println!("Isolation profiles: {}", caps.isolation_profiles.join(", "));
            if backend.config().supervisor.jailer.is_some()
                && !caps
                    .isolation_profiles
                    .iter()
                    .any(|profile| profile == "linux-jail-v1")
            {
                let log_path = backend
                    .config()
                    .home()
                    .join(microsandbox_utils::RUN_SUBDIR)
                    .join("supervisor.log");
                println!(
                    "Note: supervisor.jailer is configured, but linux-jail-v1 is not ready (run 'msb doctor' or check {})",
                    log_path.display()
                );
            }
        }
    }
    Ok(())
}

async fn stop(backend: &LocalContext) -> anyhow::Result<()> {
    let client = connect(backend).await?;
    let result = client
        .request_typed(&StopSupervisor(StopSupervisorIntent {
            supervisor_request_id: new_supervisor_request_id(),
        }))
        .await?;
    if result.accepted {
        println!("Supervisor stopped");
        Ok(())
    } else {
        anyhow::bail!("supervisor refused shutdown")
    }
}

async fn connect(backend: &LocalContext) -> anyhow::Result<SupervisorClient> {
    connect_client(backend).await?.map_err(Into::into)
}

async fn connect_client(
    backend: &LocalContext,
) -> anyhow::Result<Result<SupervisorClient, ClientError>> {
    let home = backend.config().home();
    let config =
        SupervisorClientConfig::new(new_client_instance_id(), supervisor_home_digest(&home)?);
    let endpoint = supervisor_socket_path(&home);
    let client = {
        #[cfg(windows)]
        {
            match tokio::net::windows::named_pipe::ClientOptions::new().open(&endpoint) {
                Ok(stream) => SupervisorClient::connect_stream(stream, config).await,
                Err(error) if error.raw_os_error() == Some(231) => {
                    SupervisorClient::discover(&endpoint, config).await
                }
                Err(error) => Err(ClientError::from(error)),
            }
        }
        #[cfg(not(windows))]
        {
            SupervisorClient::discover(endpoint, config).await
        }
    };
    let client = match client {
        Err(error) => return Ok(Err(error)),
        Ok(client) => client,
    };
    let expected = backend.supervisor_host_policy()?;
    Ok(Ok(client.bind_host_policy(&expected).map_err(
        |setting| {
            anyhow::anyhow!(
                "home supervisor configuration differs at {setting} (delivery: NotSent)"
            )
        },
    )?))
}

fn read_log_tail(path: &std::path::Path, max_lines: usize) -> Option<String> {
    let content = std::fs::read_to_string(path).ok()?;
    let lines: Vec<&str> = content
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    if lines.is_empty() {
        return None;
    }
    let start = lines.len().saturating_sub(max_lines);
    Some(lines[start..].join("\n"))
}

fn autostartable_connection_failure(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::Io(
            std::io::ErrorKind::NotFound
                | std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::ConnectionReset
        )
    )
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supervisor_start_only_replaces_an_absent_or_stale_endpoint() {
        assert!(autostartable_connection_failure(ErrorKind::Io(
            std::io::ErrorKind::NotFound
        )));
        assert!(!autostartable_connection_failure(ErrorKind::Timeout));
        assert!(!autostartable_connection_failure(ErrorKind::InvalidData));
    }
}
