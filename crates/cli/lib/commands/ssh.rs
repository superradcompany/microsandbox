//! `msb ssh` command — connect to and serve sandboxes over SSH.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use clap::{ArgGroup, Args, Subcommand};
use microsandbox::sandbox::{
    DEFAULT_SSH_HOST, DEFAULT_SSH_PORT, SshClientOptionsBuilder, SshServerOptionsBuilder,
    SshStdioStream,
};
use russh::keys::PublicKeyBase64;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::ui;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Connect to a sandbox over SSH.
#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct SshArgs {
    /// Explicit sandbox name. Useful when the sandbox is named like a subcommand.
    #[arg(short, long)]
    pub name: Option<String>,

    /// Sandbox to connect to.
    pub sandbox: Option<String>,

    /// Run SSH sessions as the specified guest user.
    #[arg(short = 'u', long)]
    pub user: Option<String>,

    /// Remote command to run inside the sandbox (after --).
    #[arg(last = true)]
    pub remote_command: Vec<String>,

    /// SSH inactivity timeout options.
    #[command(flatten)]
    pub inactivity: SshInactivityTimeoutArgs,

    /// SSH subcommand.
    #[command(subcommand)]
    pub subcommand: Option<SshCommand>,
}

/// SSH subcommands.
#[derive(Debug, Subcommand)]
pub enum SshCommand {
    /// Connect to a sandbox over SSH.
    Connect(SshConnectArgs),

    /// Serve a sandbox over SSH.
    Serve(SshServeArgs),

    /// Add a public key to microsandbox SSH authorization.
    Authorize(SshAuthorizeArgs),
}

/// Arguments for `msb ssh connect`.
#[derive(Debug, Args)]
pub struct SshConnectArgs {
    /// Explicit sandbox name. Useful when the sandbox is named like a subcommand.
    #[arg(short, long)]
    pub name: Option<String>,

    /// Sandbox to connect to.
    pub sandbox: Option<String>,

    /// Run SSH sessions as the specified guest user.
    #[arg(short = 'u', long)]
    pub user: Option<String>,

    /// Remote command to run inside the sandbox (after --).
    #[arg(last = true)]
    pub remote_command: Vec<String>,

    /// SSH inactivity timeout options.
    #[command(flatten)]
    pub inactivity: SshInactivityTimeoutArgs,
}

/// Arguments for `msb ssh serve`.
#[derive(Debug, Args)]
pub struct SshServeArgs {
    /// Sandbox to serve.
    pub sandbox: String,

    /// Listener host.
    #[arg(long, conflicts_with = "stdio")]
    pub host: Option<String>,

    /// Listener port.
    #[arg(short, long, conflicts_with = "stdio")]
    pub port: Option<u16>,

    /// Serve one SSH transport over stdin/stdout.
    #[arg(long)]
    pub stdio: bool,

    /// Run SSH sessions as the specified guest user.
    #[arg(short = 'u', long)]
    pub user: Option<String>,

    /// SSH inactivity timeout options.
    #[command(flatten)]
    pub inactivity: SshInactivityTimeoutArgs,
}

/// Arguments controlling SSH session inactivity timeouts.
#[derive(Debug, Args)]
pub struct SshInactivityTimeoutArgs {
    /// Disconnect after this duration without SSH traffic. Use 0 to disable.
    #[arg(
        long,
        value_name = "DURATION",
        conflicts_with = "no_inactivity_timeout"
    )]
    pub inactivity_timeout: Option<String>,

    /// Disable the SSH session inactivity timeout.
    #[arg(long)]
    pub no_inactivity_timeout: bool,
}

/// Arguments for `msb ssh authorize`.
#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("source")
        .required(true)
        .args(["file", "key", "stdin"])
))]
pub struct SshAuthorizeArgs {
    /// Read a public key from this file.
    #[arg(long)]
    pub file: Option<PathBuf>,

    /// Public key string.
    #[arg(long)]
    pub key: Option<String>,

    /// Read a public key from stdin.
    #[arg(long)]
    pub stdin: bool,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Execute the `msb ssh` command.
pub async fn run(args: SshArgs) -> anyhow::Result<()> {
    match args.subcommand {
        Some(SshCommand::Connect(connect)) => run_connect_args(connect).await,
        Some(SshCommand::Serve(args)) => run_serve(args).await,
        Some(SshCommand::Authorize(args)) => run_authorize(args).await,
        None => run_connect(args).await,
    }
}

async fn run_connect(args: SshArgs) -> anyhow::Result<()> {
    let inactivity_timeout = parse_inactivity_timeout(&args.inactivity)?;
    let mut remote_command = args.remote_command;
    let sandbox = match (args.name.as_ref(), args.sandbox) {
        (None, None)
            if remote_command
                .first()
                .is_some_and(|value| is_reserved_name(value)) =>
        {
            Some(remote_command.remove(0))
        }
        (_, sandbox) => sandbox,
    };
    let name = resolve_sandbox_name(args.name, sandbox)?;
    connect_to_sandbox(name, args.user, remote_command, inactivity_timeout).await
}

async fn run_connect_args(args: SshConnectArgs) -> anyhow::Result<()> {
    let inactivity_timeout = parse_inactivity_timeout(&args.inactivity)?;
    let name = resolve_sandbox_name(args.name, args.sandbox)?;
    connect_to_sandbox(name, args.user, args.remote_command, inactivity_timeout).await
}

async fn connect_to_sandbox(
    name: String,
    user: Option<String>,
    remote_command: Vec<String>,
    inactivity_timeout: Option<Option<Duration>>,
) -> anyhow::Result<()> {
    let sandbox = super::resolve_and_start(&name, false).await?;
    let result = async {
        let ssh = sandbox
            .ssh()
            .open_client_with(|builder| {
                let builder = apply_client_inactivity_timeout(builder, inactivity_timeout);
                match user.as_deref() {
                    Some(user) => builder.user(user),
                    None => builder,
                }
            })
            .await?;
        if remote_command.is_empty() {
            ssh.attach().await
        } else {
            let output = ssh.exec(remote_command.join(" ")).await?;
            let mut stdout = tokio::io::stdout();
            let mut stderr = tokio::io::stderr();
            stdout.write_all(&output.stdout).await?;
            stdout.flush().await?;
            stderr.write_all(&output.stderr).await?;
            stderr.flush().await?;
            Ok(output.status)
        }
    }
    .await;
    super::maybe_stop(&sandbox).await;

    let exit_code = result?;
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
    Ok(())
}

async fn run_serve(args: SshServeArgs) -> anyhow::Result<()> {
    let inactivity_timeout = parse_inactivity_timeout(&args.inactivity)?;
    let sandbox = super::resolve_and_start(&args.sandbox, args.stdio).await?;
    let host = args.host.unwrap_or_else(|| DEFAULT_SSH_HOST.to_string());
    let port = args.port.unwrap_or(DEFAULT_SSH_PORT);

    let result = async {
        let server = sandbox
            .ssh()
            .prepare_server_with(|builder| {
                let builder = apply_server_inactivity_timeout(builder, inactivity_timeout);
                match args.user.as_deref() {
                    Some(user) => builder.user(user),
                    None => builder,
                }
            })
            .await?;
        if args.stdio {
            server.serve_connection(SshStdioStream::new()).await
        } else {
            let listener = TcpListener::bind((host.as_str(), port)).await?;
            let addr = listener.local_addr()?;
            ui::success("SSH listening", &addr.to_string());
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (stream, _) = accepted?;
                        let server = server.clone();
                        tokio::spawn(async move {
                            if let Err(error) = server.serve_connection(stream).await {
                                tracing::debug!(%error, "SSH connection failed");
                            }
                        });
                    }
                    signal = tokio::signal::ctrl_c() => {
                        signal?;
                        break Ok(());
                    }
                }
            }
        }
    }
    .await;
    super::maybe_stop(&sandbox).await;
    result.map_err(Into::into)
}

async fn run_authorize(args: SshAuthorizeArgs) -> anyhow::Result<()> {
    let key_text = read_public_key_source(args).await?;
    let (key_base64, line) = parse_public_key_line(&key_text)?;
    let local_backend = microsandbox::LocalContext::lazy()?;
    let ssh_dir = local_backend.config().ssh_dir();
    let authorized_keys = ssh_dir.join("authorized_keys");
    if authorize_key_in_dir(&ssh_dir, &key_base64, &line)? {
        ui::success("Authorized key", &authorized_keys.display().to_string());
    } else {
        ui::success("Already authorized", &authorized_keys.display().to_string());
    }
    Ok(())
}

/// Add an authorized key under `ssh_dir`, refusing links and publishing atomically.
///
/// The SSH directory and `authorized_keys` are user-controlled host paths. Resolve each
/// entry's metadata without following links so a symbolic link cannot redirect reads,
/// permission changes, or appends into an unrelated file.
fn authorize_key_in_dir(ssh_dir: &Path, key_base64: &str, line: &str) -> anyhow::Result<bool> {
    ensure_secure_dir(ssh_dir)?;
    let authorized_keys = ssh_dir.join("authorized_keys");
    let existing = read_authorized_keys(&authorized_keys)?;
    for existing_line in existing.lines() {
        if let Ok((existing_base64, _)) = parse_public_key_line(existing_line)
            && existing_base64 == key_base64
        {
            return Ok(false);
        }
    }

    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(line);
    updated.push('\n');
    write_authorized_keys(&authorized_keys, &updated)?;
    Ok(true)
}

fn resolve_sandbox_name(name: Option<String>, sandbox: Option<String>) -> anyhow::Result<String> {
    match (name, sandbox) {
        (Some(_), Some(_)) => {
            anyhow::bail!("use either --name or the sandbox positional, not both")
        }
        (Some(name), None) | (None, Some(name)) => Ok(name),
        (None, None) => anyhow::bail!("missing sandbox name"),
    }
}

fn is_reserved_name(value: &str) -> bool {
    matches!(value, "serve" | "authorize" | "help")
}

fn parse_inactivity_timeout(
    args: &SshInactivityTimeoutArgs,
) -> anyhow::Result<Option<Option<Duration>>> {
    if args.no_inactivity_timeout {
        return Ok(Some(None));
    }
    let Some(value) = &args.inactivity_timeout else {
        return Ok(None);
    };
    let timeout = super::common::parse_duration(value)
        .map_err(|error| anyhow::anyhow!("--inactivity-timeout: {error}"))?;
    Ok(Some((!timeout.is_zero()).then_some(timeout)))
}

fn apply_client_inactivity_timeout(
    builder: SshClientOptionsBuilder,
    timeout: Option<Option<Duration>>,
) -> SshClientOptionsBuilder {
    match timeout {
        Some(Some(timeout)) => builder.inactivity_timeout(timeout),
        Some(None) => builder.disable_inactivity_timeout(),
        None => builder,
    }
}

fn apply_server_inactivity_timeout(
    builder: SshServerOptionsBuilder,
    timeout: Option<Option<Duration>>,
) -> SshServerOptionsBuilder {
    match timeout {
        Some(Some(timeout)) => builder.inactivity_timeout(timeout),
        Some(None) => builder.disable_inactivity_timeout(),
        None => builder,
    }
}

async fn read_public_key_source(args: SshAuthorizeArgs) -> anyhow::Result<String> {
    if let Some(path) = args.file {
        return tokio::fs::read_to_string(&path)
            .await
            .with_context(|| format!("failed to read {}", path.display()));
    }
    if let Some(key) = args.key {
        return Ok(key);
    }
    if args.stdin {
        let mut input = String::new();
        tokio::io::stdin()
            .read_to_string(&mut input)
            .await
            .context("failed to read public key from stdin")?;
        return Ok(input);
    }
    unreachable!("clap requires exactly one public key source")
}

fn parse_public_key_line(line: &str) -> anyhow::Result<(String, String)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        anyhow::bail!("public key cannot be empty");
    }

    let mut parts = line.split_whitespace();
    let first = parts.next().context("public key cannot be empty")?;
    let key_part = if first.starts_with("ssh-") || first.starts_with("ecdsa-") {
        parts.next().context("public key is missing key data")?
    } else {
        first
    };
    let key = russh::keys::parse_public_key_base64(key_part).context("invalid public key")?;
    let canonical = if first.starts_with("ssh-") || first.starts_with("ecdsa-") {
        line.to_string()
    } else {
        key.to_openssh().context("failed to encode public key")?
    };
    Ok((key.public_key_base64(), canonical))
}

fn ensure_secure_dir(path: &Path) -> anyhow::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => reject_link_or_non_dir(path, &metadata)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            microsandbox_utils::private_file::create_private_dir_all(path)
                .with_context(|| format!("failed to create {}", path.display()))?;
            let metadata = fs::symlink_metadata(path)
                .with_context(|| format!("failed to inspect {}", path.display()))?;
            reject_link_or_non_dir(path, &metadata)?;
        }
        Err(error) => {
            return Err(error).with_context(|| format!("failed to inspect {}", path.display()));
        }
    }
    microsandbox_utils::private_file::harden_existing_directory(path)
        .with_context(|| format!("failed to secure {}", path.display()))
}

fn reject_link_or_non_dir(path: &Path, metadata: &fs::Metadata) -> anyhow::Result<()> {
    if metadata.file_type().is_symlink() {
        anyhow::bail!("refusing to use symbolic link {}", path.display());
    }
    if !metadata.is_dir() {
        anyhow::bail!("SSH directory is not a directory: {}", path.display());
    }
    Ok(())
}

fn read_authorized_keys(path: &Path) -> anyhow::Result<String> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to inspect {}", path.display()));
        }
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                anyhow::bail!("refusing to use symbolic link {}", path.display());
            }
            if !metadata.is_file() {
                anyhow::bail!(
                    "authorized keys path is not a regular file: {}",
                    path.display()
                );
            }
        }
    }

    #[cfg(unix)]
    microsandbox_utils::private_file::harden_existing_file(path)
        .with_context(|| format!("failed to secure {}", path.display()))?;

    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("failed to open {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.nlink() != 1 {
            anyhow::bail!(
                "authorized keys must be a single-link regular file: {}",
                path.display()
            );
        }
    }
    let mut contents = String::new();
    std::io::Read::read_to_string(&mut file, &mut contents)
        .with_context(|| format!("failed to read {}", path.display()))?;
    Ok(contents)
}

fn write_authorized_keys(path: &Path, contents: &str) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .with_context(|| format!("{} has no parent directory", path.display()))?;
    let mut staging = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("failed to stage {}", path.display()))?;
    microsandbox_utils::private_file::harden(staging.as_file(), false)
        .with_context(|| format!("failed to secure staged {}", path.display()))?;
    std::io::Write::write_all(&mut staging, contents.as_bytes())?;
    staging.as_file().sync_all()?;
    let (file, temporary) = staging.keep().map_err(|error| error.error)?;
    drop(file);
    if let Err(error) = replace_file(&temporary, path) {
        let _ = fs::remove_file(&temporary);
        return Err(error).with_context(|| format!("failed to write {}", path.display()));
    }
    sync_parent_dir(parent)?;
    Ok(())
}

fn replace_file(temporary: &Path, target: &Path) -> std::io::Result<()> {
    #[cfg(not(windows))]
    {
        fs::rename(temporary, target)
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt as _;

        use windows_sys::Win32::Storage::FileSystem::{
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        };

        let temporary = temporary
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let target = target
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let moved = unsafe {
            MoveFileExW(
                temporary.as_ptr(),
                target.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if moved == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

fn sync_parent_dir(parent: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        fs::File::open(parent)
            .with_context(|| format!("failed to open {}", parent.display()))?
            .sync_all()
            .with_context(|| format!("failed to sync {}", parent.display()))?;
    }
    #[cfg(not(unix))]
    let _ = parent;
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn args(timeout: Option<&str>, disabled: bool) -> SshInactivityTimeoutArgs {
        SshInactivityTimeoutArgs {
            inactivity_timeout: timeout.map(str::to_string),
            no_inactivity_timeout: disabled,
        }
    }

    #[test]
    fn inactivity_timeout_inherits_when_unspecified() {
        assert_eq!(parse_inactivity_timeout(&args(None, false)).unwrap(), None);
    }

    #[test]
    fn inactivity_timeout_parses_duration() {
        assert_eq!(
            parse_inactivity_timeout(&args(Some("30m"), false)).unwrap(),
            Some(Some(Duration::from_secs(1800)))
        );
    }

    #[test]
    fn inactivity_timeout_zero_and_disable_flag_turn_it_off() {
        assert_eq!(
            parse_inactivity_timeout(&args(Some("0"), false)).unwrap(),
            Some(None)
        );
        assert_eq!(
            parse_inactivity_timeout(&args(None, true)).unwrap(),
            Some(None)
        );
    }

    #[test]
    fn inactivity_timeout_rejects_invalid_duration() {
        assert!(parse_inactivity_timeout(&args(Some("later"), false)).is_err());
    }

    #[test]
    fn user_flag_parses_for_ssh_connect_and_serve() {
        use clap::Parser;

        #[derive(Debug, Parser)]
        struct TestCli {
            #[command(flatten)]
            args: SshArgs,
        }

        let direct = TestCli::parse_from(["ssh", "worker", "-u", "nonroot"]).args;
        assert_eq!(direct.sandbox.as_deref(), Some("worker"));
        assert_eq!(direct.user.as_deref(), Some("nonroot"));

        let connect =
            TestCli::parse_from(["ssh", "connect", "worker", "--user", "nonroot", "--", "id"]).args;
        let Some(SshCommand::Connect(connect)) = connect.subcommand else {
            panic!("expected connect subcommand");
        };
        assert_eq!(connect.user.as_deref(), Some("nonroot"));
        assert_eq!(connect.remote_command, vec!["id".to_string()]);

        let serve = TestCli::parse_from(["ssh", "serve", "worker", "--user", "nonroot"]).args;
        let Some(SshCommand::Serve(serve)) = serve.subcommand else {
            panic!("expected serve subcommand");
        };
        assert_eq!(serve.user.as_deref(), Some("nonroot"));
    }
    #[test]
    #[cfg(unix)]
    fn authorize_rejects_symlinked_authorized_keys_without_touching_target() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let ssh_dir = root.path().join("ssh");
        fs::create_dir(&ssh_dir).unwrap();
        let authorized_keys = ssh_dir.join("authorized_keys");

        let victim = root.path().join("victim");
        fs::write(&victim, "keep\n").unwrap();
        symlink(&victim, &authorized_keys).unwrap();

        let error = authorize_key_in_dir(&ssh_dir, "new-key", "ssh-ed25519 new-key").unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("symbolic link"),
            "unexpected error: {message}"
        );
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep\n");
        assert!(
            fs::symlink_metadata(&authorized_keys)
                .unwrap()
                .file_type()
                .is_symlink()
        );

        fs::remove_file(&authorized_keys).unwrap();
        let missing_target = root.path().join("unrelated");
        symlink(&missing_target, &authorized_keys).unwrap();
        assert!(authorize_key_in_dir(&ssh_dir, "new-key", "ssh-ed25519 new-key").is_err());
        assert!(!missing_target.exists());
    }

    #[test]
    #[cfg(unix)]
    fn authorize_rejects_symlinked_ssh_directory() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let real_dir = root.path().join("real-ssh");
        fs::create_dir(&real_dir).unwrap();
        let ssh_dir = root.path().join("ssh");
        symlink(&real_dir, &ssh_dir).unwrap();

        let error = authorize_key_in_dir(&ssh_dir, "new-key", "ssh-ed25519 new-key").unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("symbolic link"),
            "unexpected error: {message}"
        );
        assert!(!real_dir.join("authorized_keys").exists());
    }

    #[test]
    #[cfg(unix)]
    fn authorize_rejects_hardlinked_authorized_keys() {
        let root = tempfile::tempdir().unwrap();
        let ssh_dir = root.path().join("ssh");
        fs::create_dir(&ssh_dir).unwrap();
        let victim = root.path().join("victim");
        fs::write(&victim, "keep\n").unwrap();
        let authorized_keys = ssh_dir.join("authorized_keys");
        fs::hard_link(&victim, &authorized_keys).unwrap();

        let error = authorize_key_in_dir(&ssh_dir, "new-key", "ssh-ed25519 new-key").unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("single-link"),
            "unexpected error: {message}"
        );
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep\n");
    }

    #[test]
    #[cfg(unix)]
    fn authorize_appends_key_and_sets_private_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let ssh_dir = root.path().join("ssh");
        fs::create_dir(&ssh_dir).unwrap();
        fs::set_permissions(&ssh_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let authorized_keys = ssh_dir.join("authorized_keys");
        fs::write(&authorized_keys, "ssh-ed25519 existing").unwrap();
        fs::set_permissions(&authorized_keys, fs::Permissions::from_mode(0o644)).unwrap();

        assert!(
            authorize_key_in_dir(&ssh_dir, "new-base64", "ssh-ed25519 new-base64 note").unwrap()
        );
        assert_eq!(
            fs::read_to_string(&authorized_keys).unwrap(),
            "ssh-ed25519 existing\nssh-ed25519 new-base64 note\n"
        );
        assert_eq!(
            fs::metadata(&ssh_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&authorized_keys).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
