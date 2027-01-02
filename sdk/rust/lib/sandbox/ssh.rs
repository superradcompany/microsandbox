//! SSH client and server helpers for sandboxes.

use std::collections::HashMap;
#[cfg(unix)]
use std::os::fd::{AsFd, AsRawFd};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use microsandbox_agent_client::AgentFrame;
use microsandbox_protocol::{
    bulk::{
        BULK_FLOW_MASK_GUEST_TO_HOST, BULK_FLOW_MASK_HOST_TO_GUEST, BulkCancel, BulkCancelReason,
        BulkCredit, BulkFinish, BulkFlow, BulkKind, BulkOffer, BulkReceiveState, BulkRecord,
        BulkSendState,
    },
    fs::{
        FS_CHUNK_SIZE, FsEntryInfo, FsOp, FsOpenOptions, FsRequest, FsResponse, FsResponseData,
        FsSetAttrs,
    },
    message::MessageType,
    tcp::{TcpClose, TcpClosed, TcpConnect, TcpConnected, TcpData, TcpEof, TcpFailed},
};
use microsandbox_types::{ConfigPatch, EnvVar};
use russh::client::Msg as ClientMsg;
use russh::keys::{
    Algorithm, PrivateKey, PrivateKeyWithHashAlg, PublicKeyBase64, decode_secret_key,
};
use russh::server::{
    Auth, ChannelOpenHandle, Handle as SshServerHandle, Msg, PublicKeyOffer, Session,
    VerifiedPublicKey,
};
use russh::{Channel, ChannelId, ChannelMsg, ChannelOpenFailure, Sig};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Mutex, Notify, mpsc};

#[cfg(unix)]
use super::terminal::TerminalResize;
#[cfg(windows)]
use super::terminal::{
    WindowsTerminalEvent, WindowsTerminalEventPump, WindowsTerminalGuard, current_terminal_size,
};
use super::{
    attach,
    state::{RuntimeSession, WeakSandbox},
};
use crate::config::{
    DEFAULT_SSH_INACTIVITY_TIMEOUT_SECS, GlobalConfigPatch,
    layers::{BackendConfig, ConfigLayers, Overlay},
};
use crate::sandbox::exec::{ExecControl, ExecEvent, ExecOptions, ExecSink, StdinMode};
use crate::{MicrosandboxError, MicrosandboxResult, Sandbox, agent::AgentClient, error::Operation};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Default SSH listener host used by the CLI adapter.
pub const DEFAULT_SSH_HOST: &str = "127.0.0.1";

/// Default SSH listener port used by the CLI adapter.
pub const DEFAULT_SSH_PORT: u16 = 2222;

/// Native in-process SSH uses a smaller receive window so its bounded duplex transport can always
/// flush one full window in each direction before either session must process a window adjustment.
const SSH_IN_PROCESS_WINDOW: u32 = 256 * 1024;

/// One native SSH receive window plus ample encryption/framing overhead per direction.
const SSH_IN_PROCESS_DUPLEX_CAPACITY: usize = 512 * 1024;

/// Russh's advertised maximum channel packet size.
const SSH_TCP_PACKET_BYTES: usize = 32 * 1024;

/// Mirrors agentd's largest session-output item queue. The negotiated receive window bounds raw
/// bytes; this item bound lets control credits pass while russh waits for the peer's output window.
const TCP_OUTPUT_QUEUE_CAPACITY: usize = 1024;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Inactivity timeout after saved settings, server options, and policy are combined.
#[derive(Clone, Default, ConfigPatch)]
pub(crate) struct SshTimeout {
    #[config_patch(nullable)]
    inactivity: Option<Duration>,
}

/// SSH namespace for a sandbox.
#[derive(Clone)]
pub struct SandboxSshOps {
    sandbox: WeakSandbox,
}

/// Host-side SSH defaults resolved from a local backend when one is available.
///
/// Owning these values keeps the rest of the SSH implementation backend-neutral: cloud-only SDK
/// builds never need to name `LocalContext` or `LocalConfig`.
struct LocalSshDefaults {
    authorized_keys_path: PathBuf,
    host_key_path: PathBuf,
}

/// Builder for [`SshClientOptions`].
#[derive(Default)]
pub struct SshClientOptionsBuilder {
    options: SshClientOptions,
}

/// Options for a native SSH client connection.
pub struct SshClientOptions {
    user: String,
    term: String,
    sftp: bool,
    inactivity_timeout: Option<Option<Duration>>,
}

/// Builder for [`SshExecOptions`].
#[derive(Default)]
pub struct SshExecOptionsBuilder {
    options: SshExecOptions,
}

/// Options for an SSH exec request.
#[derive(Default)]
pub struct SshExecOptions {
    tty: bool,
}

/// Builder for [`SshAttachOptions`].
#[derive(Default)]
pub struct SshAttachOptionsBuilder {
    options: SshAttachOptions,
}

/// Options for an interactive SSH attach session.
pub struct SshAttachOptions {
    term: String,
    detach_keys: Option<String>,
}

/// Output from an SSH exec request.
#[derive(Debug)]
pub struct SshOutput {
    /// Exit status code.
    pub status: i32,

    /// Captured stdout bytes.
    pub stdout: Bytes,

    /// Captured stderr bytes.
    pub stderr: Bytes,
}

/// Native in-process SSH client session.
pub struct SshClient {
    handle: russh::client::Handle<SshClientHandler>,
    term: String,
    server_task: Option<tokio::task::JoinHandle<MicrosandboxResult<()>>>,
    /// Cached local-agent protocol version for an early SFTP compatibility
    /// error. Cloud negotiates on the server-side relay connection instead.
    negotiated_version: Option<u8>,
}

/// High-level SFTP client session.
pub type SftpClient = russh_sftp::client::SftpSession;

/// Builder for [`SshServerOptions`].
#[derive(Default)]
pub struct SshServerOptionsBuilder {
    options: SshServerOptions,
}

/// SSH server options.
pub struct SshServerOptions {
    host_key_path: Option<PathBuf>,
    host_key: Option<PrivateKey>,
    authorized_keys_path: Option<PathBuf>,
    authorized_keys: Vec<String>,
    guest_user: Option<String>,
    sftp: bool,
    inactivity_timeout: Option<Option<Duration>>,
}

/// Reusable SSH server endpoint for a sandbox.
#[derive(Clone)]
pub struct SshServer {
    config: Arc<russh::server::Config>,
    settings: SshSettings,
}

#[derive(Clone)]
struct SshSettings {
    sandbox: Sandbox,
    runtime: Arc<RuntimeSession>,
    authorized_keys: Arc<Vec<String>>,
    guest_user: Option<String>,
    sftp: bool,
}

struct SshSession {
    settings: SshSettings,
    client: Option<Arc<AgentClient>>,
    user: Option<String>,
    channels: HashMap<ChannelId, ChannelState>,
}

impl Drop for SshSession {
    fn drop(&mut self) {
        for state in self.channels.values() {
            if let ChannelState::Tcp {
                input,
                output,
                relay,
                ..
            } = state
            {
                input.abort();
                output.abort();
                relay.abort();
            }
        }
    }
}

enum ChannelState {
    Pending {
        channel: Option<Channel<Msg>>,
        pty: Option<PtyInfo>,
        env: Vec<EnvVar>,
    },
    Exec {
        control: ExecControl,
        stdin: Option<ExecSink>,
    },
    Tcp {
        id: u32,
        client: Arc<AgentClient>,
        bulk: Option<Arc<TcpBulkSender>>,
        /// Host-to-guest relay reading Russh's independent channel stream. Agent backpressure can
        /// stop this task without stopping the SSH session loop that advances the opposite half.
        input: tokio::task::JoinHandle<()>,
        /// SSH output worker. Kept separate from the agent stream pump so a full SSH window cannot
        /// prevent the pump from dispatching bulk-credit control messages.
        output: tokio::task::JoinHandle<()>,
        /// Guest-to-SSH relay task. It is aborted on channel/session teardown
        /// so a dropped SSH connection does not leave a stream reader behind.
        relay: tokio::task::JoinHandle<()>,
    },
    Sftp,
}

/// Host-to-guest credit state shared by SSH callbacks and the guest-to-host relay task.
struct TcpBulkSender {
    state: Mutex<BulkSendState>,
    credit_ready: Notify,
    closed: AtomicBool,
}

struct TcpRelayCloseGuard(Option<Arc<TcpBulkSender>>);

enum TcpOutput {
    Data {
        payload: Bytes,
        consumed_offset: Option<u64>,
    },
    Eof,
    Close,
}

#[derive(Clone)]
struct PtyInfo {
    term: String,
    rows: u16,
    cols: u16,
}

struct SftpServerSession {
    client: Arc<AgentClient>,
    runtime: Option<Arc<RuntimeSession>>,
    cwd: String,
    user: Option<String>,
    next_handle: u64,
    handles: HashMap<String, crate::sandbox::fs::AgentFsHandle>,
}

/// Ordered duplex stream backed by this process's stdin and stdout.
pub struct SshStdioStream {
    stdin: tokio::io::Stdin,
    stdout: tokio::io::Stdout,
}

#[derive(Clone)]
struct SshClientHandler;

enum ExecCommand {
    Shell,
    Command(String),
}

//--------------------------------------------------------------------------------------------------
// Methods: Sandbox
//--------------------------------------------------------------------------------------------------

impl Sandbox {
    /// Return the SSH namespace for this sandbox.
    pub fn ssh(&self) -> SandboxSshOps {
        SandboxSshOps {
            sandbox: WeakSandbox::new(self),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Methods: SandboxSshOps
//--------------------------------------------------------------------------------------------------

impl SandboxSshOps {
    /// Connect a native in-process SSH client to this sandbox.
    pub async fn connect(&self) -> MicrosandboxResult<SshClient> {
        self.connect_with(|opts| opts).await
    }

    /// Connect a native in-process SSH client to this sandbox.
    pub async fn open_client(&self) -> MicrosandboxResult<SshClient> {
        self.connect().await
    }

    /// Connect a native in-process SSH client with custom options.
    pub async fn connect_with(
        &self,
        f: impl FnOnce(SshClientOptionsBuilder) -> SshClientOptionsBuilder,
    ) -> MicrosandboxResult<SshClient> {
        let options = f(SshClientOptionsBuilder::default()).build();
        let (client_key, host_key) = {
            let mut rng = russh::keys::key::safe_rng();
            let client_key = PrivateKey::random(&mut rng, Algorithm::Ed25519)
                .map_err(|e| MicrosandboxError::Custom(format!("generate SSH client key: {e}")))?;
            let host_key = PrivateKey::random(&mut rng, Algorithm::Ed25519)
                .map_err(|e| MicrosandboxError::Custom(format!("generate SSH host key: {e}")))?;
            (client_key, host_key)
        };
        let authorized_key = client_key.public_key().public_key_base64();
        let user = options.user.clone();
        let term = options.term.clone();
        let sftp = options.sftp;
        let inactivity_timeout = options.inactivity_timeout;
        let mut server = self
            .server_with(|opts| {
                let opts = opts
                    .host_key(host_key)
                    .authorized_key(authorized_key)
                    .user(user.clone())
                    .sftp(sftp);
                apply_inactivity_timeout(opts, inactivity_timeout)
            })
            .await?;
        Arc::get_mut(&mut server.config)
            .expect("new SSH server config is not shared")
            .window_size = SSH_IN_PROCESS_WINDOW;

        let (client_stream, server_stream) = tokio::io::duplex(SSH_IN_PROCESS_DUPLEX_CAPACITY);
        let negotiated_version = local_negotiated_version(&server.settings.runtime);
        let server_task = tokio::spawn(async move { server.serve(server_stream).await });
        let client_config = russh::client::Config {
            window_size: SSH_IN_PROCESS_WINDOW,
            ..Default::default()
        };
        let mut client = match russh::client::connect_stream(
            Arc::new(client_config),
            client_stream,
            SshClientHandler,
        )
        .await
        {
            Ok(client) => client,
            Err(error) => {
                server_task.abort();
                return Err(ssh_error("client handshake", error));
            }
        };
        let hash_alg = client
            .best_supported_rsa_hash()
            .await
            .map_err(|e| {
                server_task.abort();
                ssh_error("server signature algorithms", e)
            })?
            .flatten();
        let auth = client
            .authenticate_publickey(
                user,
                PrivateKeyWithHashAlg::new(Arc::new(client_key), hash_alg),
            )
            .await
            .map_err(|e| {
                server_task.abort();
                ssh_error("public-key authentication", e)
            })?;
        if !auth.success() {
            server_task.abort();
            return Err(MicrosandboxError::Custom(
                "SSH public-key authentication failed".into(),
            ));
        }

        Ok(SshClient {
            handle: client,
            term,
            server_task: Some(server_task),
            negotiated_version,
        })
    }

    /// Connect a native in-process SSH client with custom options.
    pub async fn open_client_with(
        &self,
        f: impl FnOnce(SshClientOptionsBuilder) -> SshClientOptionsBuilder,
    ) -> MicrosandboxResult<SshClient> {
        self.connect_with(f).await
    }

    /// Prepare a reusable SSH server endpoint for this sandbox.
    pub async fn server(&self) -> MicrosandboxResult<SshServer> {
        self.server_with(|opts| opts).await
    }

    /// Prepare a reusable SSH server endpoint for this sandbox.
    pub async fn prepare_server(&self) -> MicrosandboxResult<SshServer> {
        self.server().await
    }

    /// Prepare a reusable SSH server endpoint with custom options.
    pub async fn server_with(
        &self,
        f: impl FnOnce(SshServerOptionsBuilder) -> SshServerOptionsBuilder,
    ) -> MicrosandboxResult<SshServer> {
        let options = f(SshServerOptionsBuilder::default()).build();
        let sandbox = self.sandbox.upgrade()?;
        let local_defaults = local_ssh_defaults(&sandbox);
        let layers = match BackendConfig::for_backend(sandbox.backend().as_ref()) {
            Some(config) => config.ssh_layers(),
            // Custom backends without device settings retain the built-in timeout.
            None => ConfigLayers::unmanaged().base(SshTimeoutPatch::builtin()),
        };
        let inactivity_timeout = layers
            .options(SshTimeoutPatch::from_options(options.inactivity_timeout))
            .build()
            .into_config()
            .inactivity;

        // Explicit/in-memory key material is backend-neutral. Only the
        // convenience defaults live under the local backend's config/runtime
        // directories, so cloud `open_client()` can keep its ephemeral keys
        // entirely in memory without weakening the public server defaults.
        let authorized_keys = build_authorized_keys(
            &options,
            local_defaults
                .as_ref()
                .map(|defaults| defaults.authorized_keys_path.as_path()),
        )
        .await?;
        let host_key = match options.host_key {
            Some(key) => key,
            None => {
                let (host_key_path, secure_parent) = match options.host_key_path {
                    Some(path) => (path, false),
                    None => {
                        let path = local_defaults
                            .as_ref()
                            .map(|defaults| defaults.host_key_path.clone())
                            .ok_or_else(|| {
                                MicrosandboxError::local_only(Operation::SandboxSshServer)
                            })?;
                        (path, true)
                    }
                };
                load_or_create_host_key(&host_key_path, secure_parent).await?
            }
        };
        let config = Arc::new(russh::server::Config {
            auth_rejection_time: Duration::from_secs(3),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            keys: vec![host_key],
            inactivity_timeout,
            ..Default::default()
        });
        // A prepared endpoint is active and run-bound; an idle ssh() facade is not.
        let runtime = sandbox.refresh_runtime().await?;
        let settings = SshSettings {
            sandbox: sandbox.observer(),
            runtime,
            authorized_keys: Arc::new(authorized_keys),
            guest_user: options.guest_user,
            sftp: options.sftp,
        };

        Ok(SshServer { config, settings })
    }

    /// Prepare a reusable SSH server endpoint with custom options.
    pub async fn prepare_server_with(
        &self,
        f: impl FnOnce(SshServerOptionsBuilder) -> SshServerOptionsBuilder,
    ) -> MicrosandboxResult<SshServer> {
        self.server_with(f).await
    }
}

//--------------------------------------------------------------------------------------------------
// Methods: SshClientOptionsBuilder
//--------------------------------------------------------------------------------------------------

impl Default for SshClientOptions {
    fn default() -> Self {
        Self {
            user: "root".to_string(),
            term: default_ssh_term(),
            sftp: true,
            inactivity_timeout: None,
        }
    }
}

impl SshClientOptionsBuilder {
    /// Set the SSH login user.
    pub fn user(mut self, user: impl Into<String>) -> Self {
        self.options.user = user.into();
        self
    }

    /// Set the terminal name requested for interactive SSH sessions.
    pub fn term(mut self, term: impl Into<String>) -> Self {
        self.options.term = term.into();
        self
    }

    /// Enable or disable SFTP on the internal server used by this client.
    pub fn sftp(mut self, enabled: bool) -> Self {
        self.options.sftp = enabled;
        self
    }

    /// Override the inactivity timeout for the internal SSH server.
    ///
    /// [`Duration::ZERO`] disables the timeout. If this method is not called,
    /// the active local backend's global SSH default is used.
    pub fn inactivity_timeout(mut self, timeout: Duration) -> Self {
        self.options.inactivity_timeout = Some((!timeout.is_zero()).then_some(timeout));
        self
    }

    /// Disable the inactivity timeout for the internal SSH server.
    pub fn disable_inactivity_timeout(mut self) -> Self {
        self.options.inactivity_timeout = Some(None);
        self
    }

    /// Finalize the options.
    pub fn build(self) -> SshClientOptions {
        self.options
    }
}

//--------------------------------------------------------------------------------------------------
// Methods: SshExecOptionsBuilder
//--------------------------------------------------------------------------------------------------

impl SshExecOptionsBuilder {
    /// Request a PTY for the SSH exec channel.
    pub fn tty(mut self, enabled: bool) -> Self {
        self.options.tty = enabled;
        self
    }

    /// Finalize the options.
    pub fn build(self) -> SshExecOptions {
        self.options
    }
}

//--------------------------------------------------------------------------------------------------
// Methods: SshAttachOptionsBuilder
//--------------------------------------------------------------------------------------------------

impl Default for SshAttachOptions {
    fn default() -> Self {
        Self {
            term: default_ssh_term(),
            detach_keys: None,
        }
    }
}

impl SshAttachOptionsBuilder {
    /// Set the terminal name requested for the interactive shell.
    pub fn term(mut self, term: impl Into<String>) -> Self {
        self.options.term = term.into();
        self
    }

    /// Set the detach key sequence.
    pub fn detach_keys(mut self, keys: impl Into<String>) -> Self {
        self.options.detach_keys = Some(keys.into());
        self
    }

    /// Finalize the options.
    pub fn build(self) -> SshAttachOptions {
        self.options
    }
}

//--------------------------------------------------------------------------------------------------
// Methods: SshClient
//--------------------------------------------------------------------------------------------------

impl SshClient {
    /// Run an SSH exec request and collect stdout, stderr, and exit status.
    ///
    /// Returns an error if the channel closes without an exit status or signal.
    pub async fn exec(&self, command: impl Into<String>) -> MicrosandboxResult<SshOutput> {
        self.exec_with(command, |opts| opts).await
    }

    /// Run an SSH exec request with custom options.
    ///
    /// Returns an error if the channel closes without an exit status or signal.
    pub async fn exec_with(
        &self,
        command: impl Into<String>,
        f: impl FnOnce(SshExecOptionsBuilder) -> SshExecOptionsBuilder,
    ) -> MicrosandboxResult<SshOutput> {
        let options = f(SshExecOptionsBuilder::default()).build();
        let mut channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(|e| ssh_error("open session channel", e))?;
        if options.tty {
            channel
                .request_pty(true, &self.term, 80, 24, 0, 0, &[])
                .await
                .map_err(|e| ssh_error("request PTY", e))?;
            wait_channel_success(&mut channel, "request PTY").await?;
        }
        channel
            .exec(true, command.into())
            .await
            .map_err(|e| ssh_error("send exec request", e))?;
        wait_channel_success(&mut channel, "exec request").await?;

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut status = None;

        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, ext: 1 } => stderr.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, .. } => stderr.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status as i32),
                ChannelMsg::ExitSignal {
                    signal_name,
                    error_message,
                    ..
                } => {
                    let message = if error_message.is_empty() {
                        format!("process exited by signal {signal_name:?}")
                    } else {
                        error_message
                    };
                    stderr.extend_from_slice(message.as_bytes());
                    status = Some(ssh_signal_exit_status(&signal_name));
                }
                ChannelMsg::Close => break,
                ChannelMsg::Eof
                | ChannelMsg::Success
                | ChannelMsg::Failure
                | ChannelMsg::WindowAdjusted { .. }
                | ChannelMsg::XonXoff { .. } => {}
                ChannelMsg::Open { .. }
                | ChannelMsg::OpenFailure(_)
                | ChannelMsg::RequestPty { .. }
                | ChannelMsg::RequestShell { .. }
                | ChannelMsg::Exec { .. }
                | ChannelMsg::Signal { .. }
                | ChannelMsg::RequestSubsystem { .. }
                | ChannelMsg::RequestX11 { .. }
                | ChannelMsg::SetEnv { .. }
                | ChannelMsg::WindowChange { .. }
                | ChannelMsg::AgentForward { .. } => {}
                _ => {}
            }
        }

        let status = status
            .ok_or_else(|| ssh_error("exec", "channel closed without an exit status or signal"))?;

        Ok(SshOutput {
            status,
            stdout: Bytes::from(stdout),
            stderr: Bytes::from(stderr),
        })
    }

    /// Attach the local terminal to an interactive SSH shell.
    pub async fn attach(&self) -> MicrosandboxResult<i32> {
        self.attach_with(|opts| opts).await
    }

    /// Attach the local terminal to an interactive SSH shell with custom options.
    pub async fn attach_with(
        &self,
        f: impl FnOnce(SshAttachOptionsBuilder) -> SshAttachOptionsBuilder,
    ) -> MicrosandboxResult<i32> {
        let options = f(SshAttachOptionsBuilder::default()).build();

        #[cfg(windows)]
        {
            let detach_keys = match &options.detach_keys {
                Some(spec) => attach::DetachKeys::parse(spec)?,
                None => attach::DetachKeys::default_keys(),
            };
            let (cols, rows) = current_terminal_size().unwrap_or((80, 24));
            let mut channel = self
                .handle
                .channel_open_session()
                .await
                .map_err(|e| ssh_error("open session channel", e))?;
            channel
                .request_pty(
                    true,
                    &options.term,
                    u32::from(cols),
                    u32::from(rows),
                    0,
                    0,
                    &[],
                )
                .await
                .map_err(|e| ssh_error("request PTY", e))?;
            wait_channel_success(&mut channel, "request PTY").await?;
            channel
                .request_shell(true)
                .await
                .map_err(|e| ssh_error("request shell", e))?;
            wait_channel_success(&mut channel, "request shell").await?;

            let mut terminal_guard = WindowsTerminalGuard::enter()?;
            let mut terminal_events = WindowsTerminalEventPump::spawn_for_guard(&terminal_guard)?;
            let detach_seq = detach_keys.sequence();
            let mut match_pos = 0usize;
            let mut exit_code = 0i32;
            let (mut channel_rx, channel_tx) = channel.split();

            loop {
                tokio::select! {
                    Some(event) = terminal_events.recv() => {
                        match event {
                            WindowsTerminalEvent::Input(data) => {
                                if attach::input_contains_detach_sequence(
                                    &data,
                                    detach_seq,
                                    &mut match_pos,
                                ) {
                                    break;
                                }

                                channel_tx
                                    .data_bytes(Bytes::from(data))
                                    .await
                                    .map_err(|e| ssh_error("write channel data", e))?;
                            }
                            WindowsTerminalEvent::Resize { cols, rows } => {
                                let _ = channel_tx
                                    .window_change(u32::from(cols), u32::from(rows), 0, 0)
                                    .await;
                            }
                            WindowsTerminalEvent::Error(error) => {
                                return Err(MicrosandboxError::Terminal(error));
                            }
                        }
                    }
                    msg = channel_rx.wait() => {
                        let Some(msg) = msg else {
                            break;
                        };
                        match msg {
                            ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                                terminal_guard.write_output(&data)?;
                            }
                            ChannelMsg::ExitStatus { exit_status } => {
                                exit_code = exit_status as i32;
                            }
                            ChannelMsg::ExitSignal { signal_name, .. } => {
                                exit_code = ssh_signal_exit_status(&signal_name);
                            }
                            ChannelMsg::Close => break,
                            _ => {}
                        }
                    }
                }
            }

            terminal_guard.finish_output()?;

            Ok(exit_code)
        }

        #[cfg(unix)]
        {
            let detach_keys = match &options.detach_keys {
                Some(spec) => attach::DetachKeys::parse(spec)?,
                None => attach::DetachKeys::default_keys(),
            };
            let (cols, rows) = crossterm::terminal::size().unwrap_or((80, 24));
            let mut channel = self
                .handle
                .channel_open_session()
                .await
                .map_err(|e| ssh_error("open session channel", e))?;
            channel
                .request_pty(
                    true,
                    &options.term,
                    u32::from(cols),
                    u32::from(rows),
                    0,
                    0,
                    &[],
                )
                .await
                .map_err(|e| ssh_error("request PTY", e))?;
            wait_channel_success(&mut channel, "request PTY").await?;
            channel
                .request_shell(true)
                .await
                .map_err(|e| ssh_error("request shell", e))?;
            wait_channel_success(&mut channel, "request shell").await?;

            crossterm::terminal::enable_raw_mode()
                .map_err(|e| MicrosandboxError::Terminal(e.to_string()))?;
            let _raw_guard = scopeguard::guard((), |_| {
                let _ = crossterm::terminal::disable_raw_mode();
            });

            let tty_input_path = terminal_path_for_fd(std::io::stdin().as_raw_fd())
                .map_err(|e| MicrosandboxError::Terminal(format!("resolve tty path: {e}")))?;
            let tty_input = open_nonblocking_terminal_input(&tty_input_path)
                .map_err(|e| MicrosandboxError::Terminal(format!("open tty input: {e}")))?;
            // SAFETY: The owned terminal file keeps its non-blocking descriptor open and unchanged.
            let stdin_async = unsafe { tokio::io::unix::AsyncFd::register(tty_input) }
                .map_err(|e| MicrosandboxError::Terminal(format!("async tty input: {e}")))?;
            let mut stdout = tokio::io::stdout();
            let mut resize = TerminalResize::new(stdin_async.get_ref().as_fd(), (cols, rows));
            let detach_seq = detach_keys.sequence();
            let mut match_pos = 0usize;
            let mut exit_code = 0i32;
            let (mut channel_rx, channel_tx) = channel.split();

            loop {
                tokio::select! {
                    result = stdin_async.readable() => {
                        let mut guard = match result {
                            Ok(guard) => guard,
                            Err(_) => break,
                        };
                        let mut input_buf = [0u8; 1024];
                        match guard.try_io(|inner| {
                            read_from_fd(inner.get_ref().as_raw_fd(), &mut input_buf)
                        }) {
                            Ok(Ok(0)) => {
                                let _ = channel_tx.eof().await;
                                break;
                            }
                            Ok(Ok(n)) => {
                                let data = &input_buf[..n];
                                let mut detached = false;
                                for &byte in data {
                                    if byte == detach_seq[match_pos] {
                                        match_pos += 1;
                                        if match_pos == detach_seq.len() {
                                            detached = true;
                                            break;
                                        }
                                    } else {
                                        match_pos = 0;
                                        if byte == detach_seq[0] {
                                            match_pos = 1;
                                        }
                                    }
                                }
                                if detached {
                                    break;
                                }
                                channel_tx
                                    .data_bytes(Bytes::copy_from_slice(data))
                                    .await
                                    .map_err(|e| ssh_error("write channel data", e))?;
                            }
                            Ok(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Ok(Err(_)) => break,
                            Err(_) => continue,
                        }
                    }
                    msg = channel_rx.wait() => {
                        let Some(msg) = msg else {
                            break;
                        };
                        match msg {
                            ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                                stdout.write_all(&data).await?;
                                stdout.flush().await?;
                            }
                            ChannelMsg::ExitStatus { exit_status } => {
                                exit_code = exit_status as i32;
                            }
                            ChannelMsg::ExitSignal { signal_name, .. } => {
                                exit_code = ssh_signal_exit_status(&signal_name);
                            }
                            ChannelMsg::Close => break,
                            _ => {}
                        }
                    }
                    (cols, rows) = resize.changed() => {
                        let _ = channel_tx
                            .window_change(u32::from(cols), u32::from(rows), 0, 0)
                            .await;
                    }
                }
            }

            Ok(exit_code)
        }
    }

    /// Open an SFTP client session over this SSH connection.
    pub async fn sftp(&self) -> MicrosandboxResult<SftpClient> {
        if let Some(version) = self.negotiated_version {
            AgentClient::ensure_version_compat_for(MessageType::FsRequest, version)?;
        }

        let mut channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(|e| ssh_error("open SFTP channel", e))?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| ssh_error("request SFTP subsystem", e))?;
        wait_channel_success(&mut channel, "SFTP subsystem").await?;
        russh_sftp::client::SftpSession::new(channel.into_stream())
            .await
            .map_err(|e| MicrosandboxError::Custom(format!("start SFTP client: {e}")))
    }

    /// Close this native SSH client session.
    pub async fn close(mut self) -> MicrosandboxResult<()> {
        let _ = self
            .handle
            .disconnect(russh::Disconnect::ByApplication, "closed", "")
            .await;
        if let Some(server_task) = self.server_task.take() {
            server_task.abort();
        }
        Ok(())
    }
}

impl Drop for SshClient {
    fn drop(&mut self) {
        if let Some(server_task) = self.server_task.take() {
            server_task.abort();
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Methods: SshServerOptionsBuilder
//--------------------------------------------------------------------------------------------------

impl Default for SshServerOptions {
    fn default() -> Self {
        Self {
            host_key_path: None,
            host_key: None,
            authorized_keys_path: None,
            authorized_keys: Vec::new(),
            guest_user: None,
            sftp: true,
            inactivity_timeout: None,
        }
    }
}

impl SshServerOptionsBuilder {
    /// Override the host private key path.
    pub fn host_key_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.options.host_key_path = Some(path.into());
        self
    }

    /// Use an in-memory host private key.
    pub fn host_key(mut self, key: PrivateKey) -> Self {
        self.options.host_key = Some(key);
        self
    }

    /// Override the authorized-keys path.
    pub fn authorized_keys_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.options.authorized_keys_path = Some(path.into());
        self
    }

    /// Add one in-memory authorized public key.
    pub fn authorized_key(mut self, key: impl Into<String>) -> Self {
        self.options.authorized_keys.push(key.into());
        self
    }

    /// Override the guest user used for exec requests.
    pub fn user(mut self, user: impl Into<String>) -> Self {
        self.options.guest_user = Some(user.into());
        self
    }

    /// Enable or disable SFTP.
    pub fn sftp(mut self, enabled: bool) -> Self {
        self.options.sftp = enabled;
        self
    }

    /// Override the SSH session inactivity timeout.
    ///
    /// [`Duration::ZERO`] disables the timeout. If this method is not called,
    /// the active local backend's global SSH default is used.
    pub fn inactivity_timeout(mut self, timeout: Duration) -> Self {
        self.options.inactivity_timeout = Some((!timeout.is_zero()).then_some(timeout));
        self
    }

    /// Disable the SSH session inactivity timeout.
    pub fn disable_inactivity_timeout(mut self) -> Self {
        self.options.inactivity_timeout = Some(None);
        self
    }

    /// Finalize the options.
    pub fn build(self) -> SshServerOptions {
        self.options
    }
}

//--------------------------------------------------------------------------------------------------
// Methods: SshServer
//--------------------------------------------------------------------------------------------------

impl SshServer {
    /// Serve one SSH connection over an ordered duplex stream.
    pub async fn serve<S>(&self, stream: S) -> MicrosandboxResult<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let session = russh::server::run_stream(
            self.config.clone(),
            stream,
            SshSession::new(self.settings.clone()),
        )
        .await
        .map_err(|e| ssh_error("server handshake", e))?;
        session
            .await
            .map_err(|e| MicrosandboxError::Custom(format!("SSH session failed: {e}")))?;
        Ok(())
    }

    /// Serve one SSH connection over an ordered duplex stream.
    pub async fn serve_connection<S>(&self, stream: S) -> MicrosandboxResult<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.serve(stream).await
    }
}

//--------------------------------------------------------------------------------------------------
// Methods: TcpBulkSender
//--------------------------------------------------------------------------------------------------

impl TcpBulkSender {
    fn new(state: BulkSendState) -> Self {
        Self {
            state: Mutex::new(state),
            credit_ready: Notify::new(),
            closed: AtomicBool::new(false),
        }
    }

    async fn send(&self, client: &AgentClient, id: u32, data: Bytes) -> MicrosandboxResult<()> {
        let mut remaining = data;
        while !remaining.is_empty() {
            if self.closed.load(Ordering::Acquire) {
                return Err(MicrosandboxError::Custom(
                    "TCP bulk stream is already closed".into(),
                ));
            }
            // Register the waiter before inspecting credit so an update cannot be lost between
            // the check and the await.
            let notified = self.credit_ready.notified();
            let next = {
                let mut state = self.state.lock().await;
                let len = remaining
                    .len()
                    .min(state.max_record_payload() as usize)
                    .min(state.available_credit() as usize);
                if len == 0 {
                    None
                } else {
                    let offset = state.admit(len).map_err(|error| {
                        MicrosandboxError::Custom(format!("admit TCP bulk record: {error}"))
                    })?;
                    Some((offset, len))
                }
            };

            let Some((offset, len)) = next else {
                if self.closed.load(Ordering::Acquire) {
                    return Err(MicrosandboxError::Custom(
                        "TCP bulk stream closed while waiting for credit".into(),
                    ));
                }
                notified.await;
                continue;
            };
            client
                .send_bulk(BulkRecord {
                    id,
                    kind: BulkKind::Tcp,
                    flow: BulkFlow::HostToGuest,
                    offset,
                    payload: remaining.split_to(len),
                })
                .await?;
        }
        Ok(())
    }

    async fn apply_credit(&self, credit: BulkCredit) -> MicrosandboxResult<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(MicrosandboxError::Custom(
                "TCP bulk stream is already closed".into(),
            ));
        }
        self.state
            .lock()
            .await
            .apply_credit(credit)
            .map_err(|error| {
                MicrosandboxError::Custom(format!("apply TCP bulk credit: {error}"))
            })?;
        self.credit_ready.notify_waiters();
        Ok(())
    }

    async fn finish(&self, client: &AgentClient, id: u32) -> MicrosandboxResult<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(MicrosandboxError::Custom(
                "TCP bulk stream is already closed".into(),
            ));
        }
        let finish =
            self.state.lock().await.finish().map_err(|error| {
                MicrosandboxError::Custom(format!("finish TCP bulk flow: {error}"))
            })?;
        client.send(id, MessageType::BulkFinish, &finish).await?;
        Ok(())
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.credit_ready.notify_waiters();
    }
}

//--------------------------------------------------------------------------------------------------
// Methods: SshSession
//--------------------------------------------------------------------------------------------------

impl SshSession {
    fn new(settings: SshSettings) -> Self {
        Self {
            settings,
            client: None,
            user: None,
            channels: HashMap::new(),
        }
    }

    async fn agent_client(&mut self) -> anyhow::Result<Arc<AgentClient>> {
        if let Some(client) = &self.client {
            return Ok(Arc::clone(client));
        }

        #[cfg(feature = "local")]
        if let crate::context::SandboxInner::Local(local) = &self.settings.runtime.inner {
            let client = local.client.clone();
            self.client = Some(client.clone());
            return Ok(client);
        }

        let client = Arc::new(
            crate::sandbox::fs::agent::connect_agent(
                self.settings.sandbox.backend().as_ref(),
                self.settings.sandbox.name(),
            )
            .await?,
        );
        self.client = Some(Arc::clone(&client));
        Ok(client)
    }

    fn key_is_authorized(&self, public_key: &russh::keys::PublicKey) -> bool {
        let key = public_key.public_key_base64();
        self.settings
            .authorized_keys
            .iter()
            .any(|authorized| authorized == &key)
    }

    async fn start_exec(
        &mut self,
        channel: ChannelId,
        command: ExecCommand,
        session: &mut Session,
    ) -> anyhow::Result<()> {
        let Some(ChannelState::Pending { pty, env, .. }) = self.channels.remove(&channel) else {
            session.channel_failure(channel)?;
            return Ok(());
        };

        let runtime = self.settings.runtime.clone();
        let shell = runtime
            .config
            .spec
            .runtime
            .shell
            .as_deref()
            .unwrap_or("/bin/sh")
            .to_string();
        let (cmd, args) = match command {
            ExecCommand::Shell => (shell, Vec::new()),
            ExecCommand::Command(command) => (shell, vec!["-c".to_string(), command]),
        };
        let mut env = env;
        if let Some(pty) = &pty {
            env.push(EnvVar::new("TERM", pty.term.clone()));
        }
        let user = self
            .settings
            .guest_user
            .clone()
            .or_else(|| self.user.clone());
        let opts = ExecOptions {
            args,
            cwd: None,
            user,
            env,
            timeout: None,
            stdin: StdinMode::Pipe,
            tty: pty.is_some(),
            rlimits: Vec::new(),
        };
        let rows = pty.as_ref().map(|p| p.rows).unwrap_or(24);
        let cols = pty.as_ref().map(|p| p.cols).unwrap_or(80);
        let client = self.agent_client().await?;
        #[cfg(feature = "local")]
        let config = runtime.ssh_exec_config(&self.settings.sandbox).await?;
        #[cfg(not(feature = "local"))]
        let config = &runtime.config;
        let mut handle = crate::sandbox::exec::agent::exec_stream_on_client(
            client,
            self.settings.sandbox.name(),
            &config,
            crate::sandbox::exec::agent::ExecSessionSpec {
                cmd,
                opts,
                size: (rows, cols),
                explicit_argv: true,
            },
        )
        .await?;
        handle.retain_runtime(runtime);
        let (control, stdin, mut events) = handle.into_parts();
        let session_handle = session.handle();
        let pty_enabled = pty.is_some();

        tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                match event {
                    ExecEvent::Started { .. } => {}
                    ExecEvent::Stdout(data) => {
                        let _ = session_handle.data(channel, data).await;
                    }
                    ExecEvent::Stderr(data) => {
                        if pty_enabled {
                            let _ = session_handle.data(channel, data).await;
                        } else {
                            let _ = session_handle.extended_data(channel, 1, data).await;
                        }
                    }
                    ExecEvent::Exited { code } => {
                        send_exec_exit(&session_handle, channel, code).await;
                        break;
                    }
                    ExecEvent::Failed(failed) => {
                        let message = Bytes::from(failed.message);
                        if pty_enabled {
                            let _ = session_handle.data(channel, message).await;
                        } else {
                            let _ = session_handle.extended_data(channel, 1, message).await;
                        }
                        let _ = session_handle.exit_status_request(channel, 127).await;
                        let _ = session_handle.eof(channel).await;
                        let _ = session_handle.close(channel).await;
                        break;
                    }
                    ExecEvent::StdinError(_) => {}
                }
            }
        });

        self.channels
            .insert(channel, ChannelState::Exec { control, stdin });
        session.channel_success(channel)?;
        Ok(())
    }

    async fn start_tcp_forward(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        originator_address: &str,
        originator_port: u32,
        session: &mut Session,
    ) -> anyhow::Result<Result<(), ChannelOpenFailure>> {
        if host_to_connect.is_empty() || port_to_connect > u16::MAX as u32 {
            tracing::warn!(
                host = host_to_connect,
                port = port_to_connect,
                originator_address,
                originator_port,
                "ssh direct-tcpip rejected invalid destination"
            );
            return Ok(Err(ChannelOpenFailure::AdministrativelyProhibited));
        }

        let client = self.agent_client().await?;
        if !client.supports(MessageType::TcpConnect) {
            tracing::warn!(
                negotiated_version = client.negotiated_version(),
                "ssh direct-tcpip needs a newer sandbox runtime; restart the sandbox to enable forwarding"
            );
            return Ok(Err(ChannelOpenFailure::AdministrativelyProhibited));
        }

        let channel_id = channel.id();
        let req = TcpConnect {
            host: host_to_connect.to_string(),
            port: port_to_connect as u16,
            bulk: client
                .supports(MessageType::BulkAccepted)
                .then(BulkOffer::tcp),
        };
        let (tcp_id, mut tcp_rx) = client.stream_frames(MessageType::TcpConnect, &req).await?;
        let Some(first) = tcp_rx.recv().await else {
            tracing::debug!(
                host = host_to_connect,
                port = port_to_connect,
                "ssh direct-tcpip rejected because agent stream closed before connect reply"
            );
            return Ok(Err(ChannelOpenFailure::ConnectFailed));
        };

        let AgentFrame::Control(first) = first else {
            tracing::warn!(
                host = host_to_connect,
                port = port_to_connect,
                "ssh direct-tcpip received raw data before connect reply"
            );
            return Ok(Err(ChannelOpenFailure::ConnectFailed));
        };
        match first.t {
            MessageType::TcpConnected => {
                let _: TcpConnected = first.payload()?;
                let (bulk_sender, bulk_receiver) = match req.bulk {
                    Some(offer) => {
                        let Some(AgentFrame::Control(accepted_message)) = tcp_rx.recv().await
                        else {
                            tracing::warn!(
                                host = host_to_connect,
                                port = port_to_connect,
                                "ssh direct-tcpip stream closed before bulk acceptance"
                            );
                            return Ok(Err(ChannelOpenFailure::ConnectFailed));
                        };
                        if accepted_message.t != MessageType::BulkAccepted {
                            tracing::warn!(
                                host = host_to_connect,
                                port = port_to_connect,
                                message_type = accepted_message.t.as_str(),
                                "ssh direct-tcpip received unexpected bulk negotiation reply"
                            );
                            return Ok(Err(ChannelOpenFailure::ConnectFailed));
                        }
                        let accepted = accepted_message
                            .payload::<microsandbox_protocol::bulk::BulkAccepted>()?;
                        let accepted = accepted
                            .validate_against(
                                offer,
                                BulkKind::Tcp,
                                BULK_FLOW_MASK_HOST_TO_GUEST | BULK_FLOW_MASK_GUEST_TO_HOST,
                            )
                            .map_err(|error| {
                                MicrosandboxError::Custom(format!(
                                    "invalid TCP bulk acceptance: {error}"
                                ))
                            })?;
                        let sender = BulkSendState::new(
                            BulkKind::Tcp,
                            BulkFlow::HostToGuest,
                            accepted.max_record_payload,
                            accepted.host_to_guest_credit_limit,
                        )
                        .map_err(|error| {
                            MicrosandboxError::Custom(format!(
                                "create TCP bulk send state: {error}"
                            ))
                        })?;
                        let receiver = BulkReceiveState::new(
                            BulkKind::Tcp,
                            BulkFlow::GuestToHost,
                            accepted.max_record_payload,
                            accepted.guest_to_host_credit_limit,
                            offer.guest_to_host_credit_limit,
                        )
                        .map_err(|error| {
                            MicrosandboxError::Custom(format!(
                                "create TCP bulk receive state: {error}"
                            ))
                        })?;
                        (Some(Arc::new(TcpBulkSender::new(sender))), Some(receiver))
                    }
                    None => (None, None),
                };
                let bulk_receiver = bulk_receiver.map(|receiver| Arc::new(Mutex::new(receiver)));
                let session_handle = session.handle();
                // Russh already routes channel data into this independent stream before invoking
                // the handler callbacks. Reading it in a dedicated task means waiting on agent
                // credit never blocks the session loop that must process reverse window updates.
                let (channel_reader, channel_writer) = tokio::io::split(channel.into_stream());
                let input = tokio::spawn(relay_ssh_to_tcp(
                    channel_id,
                    tcp_id,
                    channel_reader,
                    session_handle.clone(),
                    Arc::clone(&client),
                    bulk_sender.as_ref().map(Arc::clone),
                ));
                let (output_tx, output_rx) = mpsc::channel(TCP_OUTPUT_QUEUE_CAPACITY);
                let output = tokio::spawn(relay_tcp_output_to_ssh(
                    channel_id,
                    tcp_id,
                    output_rx,
                    channel_writer,
                    session_handle.clone(),
                    Arc::clone(&client),
                    bulk_receiver.as_ref().map(Arc::clone),
                ));
                let relay_sender = bulk_sender.as_ref().map(Arc::clone);
                let relay = tokio::spawn(async move {
                    relay_tcp_to_ssh(tcp_rx, output_tx, relay_sender, bulk_receiver).await;
                });
                self.channels.insert(
                    channel_id,
                    ChannelState::Tcp {
                        id: tcp_id,
                        client,
                        bulk: bulk_sender,
                        input,
                        output,
                        relay,
                    },
                );
                Ok(Ok(()))
            }
            MessageType::TcpFailed => {
                let failed: TcpFailed = first.payload()?;
                tracing::debug!(
                    host = host_to_connect,
                    port = port_to_connect,
                    error = failed.error,
                    "ssh direct-tcpip rejected because guest TCP connect failed"
                );
                Ok(Err(ChannelOpenFailure::ConnectFailed))
            }
            other => {
                tracing::warn!(
                    host = host_to_connect,
                    port = port_to_connect,
                    message_type = other.as_str(),
                    "ssh direct-tcpip rejected unexpected agent reply"
                );
                Ok(Err(ChannelOpenFailure::ConnectFailed))
            }
        }
    }
}

impl russh::server::Handler for SshSession {
    type Error = anyhow::Error;

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        if self.key_is_authorized(offer.public_key) {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if self.key_is_authorized(key.public_key) {
            self.user = Some(user.to_string());
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(
            channel.id(),
            ChannelState::Pending {
                channel: Some(channel),
                pty: None,
                env: Vec::new(),
            },
        );
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        originator_address: &str,
        originator_port: u32,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        match self
            .start_tcp_forward(
                channel,
                host_to_connect,
                port_to_connect,
                originator_address,
                originator_port,
                session,
            )
            .await?
        {
            Ok(()) => reply.accept().await,
            Err(reason) => reply.reject(reason).await,
        }
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(ChannelState::Pending { env, .. }) = self.channels.get_mut(&channel) {
            env.push(EnvVar::new(variable_name, variable_value));
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(ChannelState::Pending { pty, .. }) = self.channels.get_mut(&channel) {
            *pty = Some(PtyInfo {
                term: term.to_string(),
                rows: row_height.min(u16::MAX as u32) as u16,
                cols: col_width.min(u16::MAX as u32) as u16,
            });
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.start_exec(channel, ExecCommand::Shell, session).await
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).to_string();
        self.start_exec(channel, ExecCommand::Command(command), session)
            .await
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name != "sftp" || !self.settings.sftp {
            session.channel_failure(channel)?;
            return Ok(());
        }

        let Some(ChannelState::Pending {
            channel: Some(channel_stream),
            ..
        }) = self.channels.remove(&channel)
        else {
            session.channel_failure(channel)?;
            return Ok(());
        };

        let client = self.agent_client().await?;
        if client.is_legacy_protocol() {
            // TODO(upgrade-0.6): Remove in 0.6.x or later once live-sandbox
            // compatibility for versions before 0.5 is no longer supported.
            session.channel_failure(channel)?;
            return Ok(());
        }

        // Root sessions keep the agent's own identity; others act as the same user as exec.
        let user = self
            .settings
            .guest_user
            .clone()
            .or_else(|| self.user.clone())
            .filter(|user| user != "root");
        let fallback_cwd = self
            .settings
            .sandbox
            .config()
            .await?
            .runtime()
            .workdir
            .as_deref()
            .filter(|path| !path.is_empty() && path.starts_with('/'))
            .map(str::to_string)
            .unwrap_or_else(|| "/".to_string());
        let cwd = resolve_sftp_cwd(&client, user.as_deref(), &fallback_cwd).await;
        let sftp = SftpServerSession {
            client,
            runtime: Some(self.settings.runtime.clone()),
            cwd,
            user,
            next_handle: 0,
            handles: HashMap::new(),
        };
        self.channels.insert(channel, ChannelState::Sftp);
        session.channel_success(channel)?;
        tokio::spawn(async move {
            russh_sftp::server::run(channel_stream.into_stream(), sftp).await;
        });
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Direct-TCP data is consumed from the `ChannelStream` installed at channel-open time.
        // Russh mirrors it there before this callback, so doing work here would duplicate bytes
        // and, more importantly, couple agent backpressure to the SSH session loop.
        if matches!(self.channels.get(&channel), Some(ChannelState::Tcp { .. })) {
            return Ok(());
        }

        if let Some(ChannelState::Exec {
            stdin: Some(stdin), ..
        }) = self.channels.get(&channel)
        {
            stdin.write(data).await?;
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // The channel stream observes EOF independently of the callback path.
        if matches!(self.channels.get(&channel), Some(ChannelState::Tcp { .. })) {
            return Ok(());
        }

        if let Some(ChannelState::Exec {
            stdin: Some(stdin), ..
        }) = self.channels.get(&channel)
        {
            let _ = stdin.close().await;
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        match self.channels.remove(&channel) {
            Some(ChannelState::Tcp {
                id,
                client,
                bulk,
                input,
                output,
                relay,
            }) => {
                input.abort();
                output.abort();
                relay.abort();
                if let Some(bulk) = bulk {
                    bulk.close();
                    let _ = client
                        .cancel_bulk(
                            id,
                            &BulkCancel {
                                kind: BulkKind::Tcp,
                                reason: BulkCancelReason::CallerCancelled,
                                message: "SSH direct-tcpip channel was closed".into(),
                            },
                        )
                        .await;
                } else {
                    let _ = client.send(id, MessageType::TcpClose, &TcpClose {}).await;
                    client.forget_stream(id).await;
                }
            }
            Some(ChannelState::Exec { control, stdin }) => {
                if let Some(stdin) = stdin {
                    let _ = stdin.close().await;
                }
                let _ = control.kill().await;
            }
            _ => {}
        }
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(ChannelState::Exec { control, .. }) = self.channels.get(&channel)
            && control
                .try_resize(
                    row_height.min(u16::MAX as u32) as u16,
                    col_width.min(u16::MAX as u32) as u16,
                )
                .await?
        {
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    async fn signal(
        &mut self,
        channel: ChannelId,
        signal: Sig,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(ChannelState::Exec { control, .. }) = self.channels.get(&channel)
            && let Some(signal) = signal_to_libc(signal)
        {
            let _ = control.try_signal(signal).await?;
        }
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SshTimeoutPatch {
    /// Supply the built-in timeout even when no file or caller sets one.
    pub(crate) fn builtin() -> Self {
        Self::new().inactivity(Duration::from_secs(DEFAULT_SSH_INACTIVITY_TIMEOUT_SECS))
    }

    /// Convert saved or managed whole-second settings; zero disables the timeout.
    pub(crate) fn from_global(global: &GlobalConfigPatch) -> Self {
        let mut patch = Self::new();
        if let Some(secs) = global.ssh.inactivity_timeout_secs {
            patch.set_inactivity_mut((secs > 0).then(|| Duration::from_secs(secs)));
        }
        patch
    }

    /// Preserve caller omission, explicit disabling, and subsecond durations.
    fn from_options(timeout: Option<Option<Duration>>) -> Self {
        let mut patch = Self::new();
        if let Some(timeout) = timeout {
            patch.set_inactivity_mut(timeout);
        }
        patch
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Overlay for SshTimeoutPatch {
    fn overlay(self, higher: Self) -> Self {
        self.overlay(higher)
    }
}

impl Drop for TcpRelayCloseGuard {
    fn drop(&mut self) {
        if let Some(sender) = &self.0 {
            sender.close();
        }
    }
}

impl russh::client::Handler for SshClientHandler {
    type Error = anyhow::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

impl SftpServerSession {
    fn normalize_path(&self, path: String) -> String {
        let cwd = if self.cwd.is_empty() {
            "/"
        } else {
            self.cwd.as_str()
        };

        if path.is_empty() || path == "." {
            return cwd.to_string();
        }
        if path.starts_with('/') {
            return path;
        }

        let cwd = cwd.trim_end_matches('/');
        if cwd.is_empty() {
            format!("/{path}")
        } else {
            format!("{cwd}/{path}")
        }
    }

    fn track_handle(&mut self, handle: crate::sandbox::fs::AgentFsHandle) -> String {
        self.next_handle = self.next_handle.wrapping_add(1).max(1);
        let token = self.next_handle.to_string();
        self.handles.insert(token.clone(), handle);
        token
    }

    fn resolve_handle(
        &self,
        token: &str,
    ) -> Result<crate::sandbox::fs::AgentFsHandle, russh_sftp::protocol::StatusCode> {
        self.handles
            .get(token)
            .copied()
            .ok_or(russh_sftp::protocol::StatusCode::Failure)
    }

    fn forget_handle(
        &mut self,
        token: &str,
    ) -> Result<crate::sandbox::fs::AgentFsHandle, russh_sftp::protocol::StatusCode> {
        self.handles
            .remove(token)
            .ok_or(russh_sftp::protocol::StatusCode::Failure)
    }
}

impl Drop for SftpServerSession {
    fn drop(&mut self) {
        let client = Arc::clone(&self.client);
        let handles: Vec<_> = self.handles.drain().map(|(_, handle)| handle).collect();
        let runtime = self.runtime.take();
        let Ok(executor) = tokio::runtime::Handle::try_current() else {
            return;
        };
        executor.spawn(async move {
            let _runtime = runtime;
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                for handle in handles {
                    let _ = sftp_close_handle(&client, handle).await;
                }
            })
            .await;
        });
    }
}

impl russh_sftp::server::Handler for SftpServerSession {
    type Error = russh_sftp::protocol::StatusCode;

    fn unimplemented(&self) -> Self::Error {
        russh_sftp::protocol::StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<russh_sftp::protocol::Version, Self::Error> {
        Ok(russh_sftp::protocol::Version::new())
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: russh_sftp::protocol::OpenFlags,
        attrs: russh_sftp::protocol::FileAttributes,
    ) -> Result<russh_sftp::protocol::Handle, Self::Error> {
        let path = self.normalize_path(filename);
        let mut options = open_flags_to_options(pflags, &attrs);
        options.user = self.user.clone();
        let handle = sftp_open_file(&self.client, &path, options)
            .await
            .map_err(status_code)?;
        Ok(russh_sftp::protocol::Handle {
            id,
            handle: self.track_handle(handle),
        })
    }

    async fn close(
        &mut self,
        id: u32,
        handle: String,
    ) -> Result<russh_sftp::protocol::Status, Self::Error> {
        let handle = self.forget_handle(&handle)?;
        sftp_close_handle(&self.client, handle)
            .await
            .map_err(status_code)?;
        Ok(status(id, russh_sftp::protocol::StatusCode::Ok))
    }

    async fn read(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        len: u32,
    ) -> Result<russh_sftp::protocol::Data, Self::Error> {
        let handle = self.resolve_handle(&handle)?;
        let len = len.min(FS_CHUNK_SIZE as u32);
        let data = sftp_read_handle(&self.client, handle, offset, Some(len as u64))
            .await
            .map_err(status_code)?;
        if data.is_empty() {
            return Err(russh_sftp::protocol::StatusCode::Eof);
        }
        Ok(russh_sftp::protocol::Data {
            id,
            data: data.to_vec(),
        })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<russh_sftp::protocol::Status, Self::Error> {
        let handle = self.resolve_handle(&handle)?;
        sftp_write_handle(&self.client, handle, offset, data)
            .await
            .map_err(status_code)?;
        Ok(status(id, russh_sftp::protocol::StatusCode::Ok))
    }

    async fn lstat(
        &mut self,
        id: u32,
        path: String,
    ) -> Result<russh_sftp::protocol::Attrs, Self::Error> {
        let path = self.normalize_path(path);
        let attrs = sftp_stat(&self.client, &path, false)
            .await
            .map_err(status_code)?;
        Ok(russh_sftp::protocol::Attrs {
            id,
            attrs: metadata_to_sftp_attrs(&attrs),
        })
    }

    async fn stat(
        &mut self,
        id: u32,
        path: String,
    ) -> Result<russh_sftp::protocol::Attrs, Self::Error> {
        let path = self.normalize_path(path);
        let attrs = sftp_stat(&self.client, &path, true)
            .await
            .map_err(status_code)?;
        Ok(russh_sftp::protocol::Attrs {
            id,
            attrs: metadata_to_sftp_attrs(&attrs),
        })
    }

    async fn fstat(
        &mut self,
        id: u32,
        handle: String,
    ) -> Result<russh_sftp::protocol::Attrs, Self::Error> {
        let handle = self.resolve_handle(&handle)?;
        let attrs = sftp_fstat(&self.client, handle)
            .await
            .map_err(status_code)?;
        Ok(russh_sftp::protocol::Attrs {
            id,
            attrs: metadata_to_sftp_attrs(&attrs),
        })
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: String,
        attrs: russh_sftp::protocol::FileAttributes,
    ) -> Result<russh_sftp::protocol::Status, Self::Error> {
        let path = self.normalize_path(path);
        sftp_set_stat(&self.client, &path, true, attrs_to_set_attrs(&attrs))
            .await
            .map_err(status_code)?;
        Ok(status(id, russh_sftp::protocol::StatusCode::Ok))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        handle: String,
        attrs: russh_sftp::protocol::FileAttributes,
    ) -> Result<russh_sftp::protocol::Status, Self::Error> {
        let handle = self.resolve_handle(&handle)?;
        sftp_fset_stat(&self.client, handle, attrs_to_set_attrs(&attrs))
            .await
            .map_err(status_code)?;
        Ok(status(id, russh_sftp::protocol::StatusCode::Ok))
    }

    async fn opendir(
        &mut self,
        id: u32,
        path: String,
    ) -> Result<russh_sftp::protocol::Handle, Self::Error> {
        let path = self.normalize_path(path);
        let handle = sftp_open_dir(&self.client, &path)
            .await
            .map_err(status_code)?;
        Ok(russh_sftp::protocol::Handle {
            id,
            handle: self.track_handle(handle),
        })
    }

    async fn readdir(
        &mut self,
        id: u32,
        handle: String,
    ) -> Result<russh_sftp::protocol::Name, Self::Error> {
        let handle = self.resolve_handle(&handle)?;
        let entries = sftp_read_dir(&self.client, handle, None)
            .await
            .map_err(status_code)?;
        if entries.is_empty() {
            return Err(russh_sftp::protocol::StatusCode::Eof);
        }
        Ok(russh_sftp::protocol::Name {
            id,
            files: entries.into_iter().map(entry_to_sftp_file).collect(),
        })
    }

    async fn remove(
        &mut self,
        id: u32,
        filename: String,
    ) -> Result<russh_sftp::protocol::Status, Self::Error> {
        let path = self.normalize_path(filename);
        sftp_simple_op(&self.client, FsOp::Remove { path })
            .await
            .map_err(status_code)?;
        Ok(status(id, russh_sftp::protocol::StatusCode::Ok))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: String,
        attrs: russh_sftp::protocol::FileAttributes,
    ) -> Result<russh_sftp::protocol::Status, Self::Error> {
        let path = self.normalize_path(path);
        sftp_simple_op(
            &self.client,
            FsOp::Mkdir {
                path: path.clone(),
                mode: attrs.permissions,
                user: self.user.clone(),
            },
        )
        .await
        .map_err(status_code)?;
        if attrs.permissions.is_some() {
            sftp_set_stat(&self.client, &path, true, attrs_to_set_attrs(&attrs))
                .await
                .map_err(status_code)?;
        }
        Ok(status(id, russh_sftp::protocol::StatusCode::Ok))
    }

    async fn rmdir(
        &mut self,
        id: u32,
        path: String,
    ) -> Result<russh_sftp::protocol::Status, Self::Error> {
        let path = self.normalize_path(path);
        sftp_simple_op(
            &self.client,
            FsOp::RemoveDir {
                path,
                recursive: false,
            },
        )
        .await
        .map_err(status_code)?;
        Ok(status(id, russh_sftp::protocol::StatusCode::Ok))
    }

    async fn realpath(
        &mut self,
        id: u32,
        path: String,
    ) -> Result<russh_sftp::protocol::Name, Self::Error> {
        let path = self.normalize_path(path);
        let path = sftp_path_op(&self.client, FsOp::RealPath { path })
            .await
            .map_err(status_code)?;
        Ok(russh_sftp::protocol::Name {
            id,
            files: vec![russh_sftp::protocol::File::dummy(path)],
        })
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: String,
        newpath: String,
    ) -> Result<russh_sftp::protocol::Status, Self::Error> {
        let oldpath = self.normalize_path(oldpath);
        let newpath = self.normalize_path(newpath);
        sftp_simple_op(
            &self.client,
            FsOp::Rename {
                src: oldpath,
                dst: newpath,
            },
        )
        .await
        .map_err(status_code)?;
        Ok(status(id, russh_sftp::protocol::StatusCode::Ok))
    }

    async fn readlink(
        &mut self,
        id: u32,
        path: String,
    ) -> Result<russh_sftp::protocol::Name, Self::Error> {
        let path = self.normalize_path(path);
        let target = sftp_path_op(&self.client, FsOp::ReadLink { path })
            .await
            .map_err(status_code)?;
        Ok(russh_sftp::protocol::Name {
            id,
            files: vec![russh_sftp::protocol::File::dummy(target)],
        })
    }

    async fn symlink(
        &mut self,
        id: u32,
        linkpath: String,
        targetpath: String,
    ) -> Result<russh_sftp::protocol::Status, Self::Error> {
        let target = linkpath;
        let link_path = self.normalize_path(targetpath);
        let user = self.user.clone();
        sftp_simple_op(
            &self.client,
            FsOp::Symlink {
                target,
                link_path,
                user,
            },
        )
        .await
        .map_err(status_code)?;
        Ok(status(id, russh_sftp::protocol::StatusCode::Ok))
    }
}

impl SshStdioStream {
    /// Create a stdio SSH transport stream.
    pub fn new() -> Self {
        Self {
            stdin: tokio::io::stdin(),
            stdout: tokio::io::stdout(),
        }
    }
}

impl Default for SshStdioStream {
    fn default() -> Self {
        Self::new()
    }
}

impl AsyncRead for SshStdioStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.stdin).poll_read(cx, buf)
    }
}

impl AsyncWrite for SshStdioStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        let this = self.get_mut();
        Pin::new(&mut this.stdout).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), std::io::Error>> {
        let this = self.get_mut();
        Pin::new(&mut this.stdout).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        let this = self.get_mut();
        Pin::new(&mut this.stdout).poll_shutdown(cx)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Complete an SSH command without turning an unknown abnormal guest exit into success.
async fn send_exec_exit(session: &SshServerHandle, channel: ChannelId, code: i32) {
    // Agentd reports -1 when it has no exit code: the process died by a signal it does not
    // report, or its exit notification was lost. Use a generic failure rather than inventing
    // a signal or OOM cause.
    let status = u32::try_from(code).unwrap_or(1);
    let _ = session.exit_status_request(channel, status).await;
    let _ = session.eof(channel).await;
    let _ = session.close(channel).await;
}

/// Convert the SSH signal names from RFC 4254 to conventional shell exit statuses.
fn ssh_signal_exit_status(signal: &Sig) -> i32 {
    // Sandboxes run Linux. Host libc signal numbers differ on macOS (notably USR1/USR2).
    let number = match signal {
        Sig::HUP => 1,
        Sig::INT => 2,
        Sig::QUIT => 3,
        Sig::ILL => 4,
        Sig::ABRT => 6,
        Sig::FPE => 8,
        Sig::KILL => 9,
        Sig::USR1 => 10,
        Sig::SEGV => 11,
        Sig::Custom(name) if name == "USR2" => 12,
        Sig::PIPE => 13,
        Sig::ALRM => 14,
        Sig::TERM => 15,
        // Preserve failure for unrecognized extension signals without guessing their number.
        Sig::Custom(_) => 0,
    };

    128 + number
}

/// Forward SSH input from Russh's independent channel stream.
///
/// This task may wait on guest bulk credit safely: the Russh session loop remains free to process
/// the opposite direction's channel-window updates and outbound data.
async fn relay_ssh_to_tcp<R>(
    channel: ChannelId,
    tcp_id: u32,
    mut input: R,
    session: russh::server::Handle,
    client: Arc<AgentClient>,
    bulk_sender: Option<Arc<TcpBulkSender>>,
) where
    R: AsyncRead + Unpin,
{
    let mut read_buf = vec![0u8; SSH_TCP_PACKET_BYTES];
    loop {
        let (result, finished) = match input.read(&mut read_buf).await {
            Ok(0) => (
                match bulk_sender.as_ref() {
                    Some(sender) => sender.finish(&client, tcp_id).await,
                    None => client
                        .send(tcp_id, MessageType::TcpEof, &TcpEof {})
                        .await
                        .map_err(MicrosandboxError::from),
                },
                true,
            ),
            Ok(read) => (
                match bulk_sender.as_ref() {
                    Some(sender) => {
                        sender
                            .send(&client, tcp_id, Bytes::copy_from_slice(&read_buf[..read]))
                            .await
                    }
                    None => client
                        .send(
                            tcp_id,
                            MessageType::TcpData,
                            &TcpData {
                                data: read_buf[..read].to_vec(),
                            },
                        )
                        .await
                        .map_err(MicrosandboxError::from),
                },
                false,
            ),
            Err(error) => (
                Err(MicrosandboxError::Custom(format!(
                    "read SSH direct-tcpip input: {error}"
                ))),
                true,
            ),
        };

        if let Err(error) = result {
            tracing::warn!(
                channel = ?channel,
                tcp_id,
                "ssh direct-tcpip: host-to-guest relay failed: {error}"
            );
            if let Some(sender) = &bulk_sender {
                sender.close();
            }
            let _ = session.close(channel).await;
            return;
        }
        if finished {
            return;
        }
    }
}

/// Drain guest TCP data into the independently writable Russh channel stream.
async fn relay_tcp_output_to_ssh<W>(
    channel: ChannelId,
    tcp_id: u32,
    mut output: mpsc::Receiver<TcpOutput>,
    mut writer: W,
    session: russh::server::Handle,
    client: Arc<AgentClient>,
    bulk_receiver: Option<Arc<Mutex<BulkReceiveState>>>,
) where
    W: AsyncWrite + Unpin,
{
    while let Some(event) = output.recv().await {
        match event {
            TcpOutput::Data {
                payload,
                consumed_offset,
            } => {
                if writer.write_all(&payload).await.is_err() {
                    break;
                }
                let Some(consumed_offset) = consumed_offset else {
                    continue;
                };
                let Some(receiver) = bulk_receiver.as_ref() else {
                    tracing::warn!("ssh direct-tcpip: raw output lost its receive state");
                    break;
                };
                let credit = match receiver.lock().await.consume(consumed_offset) {
                    Ok(credit) => credit,
                    Err(error) => {
                        tracing::warn!(
                            "ssh direct-tcpip: failed to advance TCP bulk credit: {error}"
                        );
                        break;
                    }
                };
                if let Some(credit) = credit
                    && let Err(error) = client.send(tcp_id, MessageType::BulkCredit, &credit).await
                {
                    tracing::warn!(
                        "ssh direct-tcpip: failed to replenish TCP bulk credit: {error}"
                    );
                    break;
                }
            }
            TcpOutput::Eof => {
                if writer.shutdown().await.is_err() {
                    break;
                }
            }
            TcpOutput::Close => break,
        }
    }

    let _ = writer.shutdown().await;
    // EOF closes only the SSH channel's write half. The terminal guest TcpClosed/TcpFailed event
    // owns the full channel lifecycle and must emit SSH CLOSE so Russh wakes the input half too.
    let _ = session.close(channel).await;
}

/// Pump agent frames without waiting on the SSH channel's output window. The bounded output queue
/// can hold agentd's complete per-flow record queue, while negotiated credit independently bounds
/// its payload bytes.
async fn relay_tcp_to_ssh(
    mut tcp_rx: tokio::sync::mpsc::Receiver<AgentFrame>,
    output: mpsc::Sender<TcpOutput>,
    bulk_sender: Option<Arc<TcpBulkSender>>,
    bulk_receiver: Option<Arc<Mutex<BulkReceiveState>>>,
) {
    let _close_guard = TcpRelayCloseGuard(bulk_sender.as_ref().map(Arc::clone));
    while let Some(frame) = tcp_rx.recv().await {
        match frame {
            AgentFrame::Bulk(record) => {
                let Some(receiver) = bulk_receiver.as_ref() else {
                    tracing::warn!("ssh direct-tcpip: raw data arrived without bulk negotiation");
                    break;
                };
                let end = match receiver.lock().await.accept_record(&record) {
                    Ok(end) => end,
                    Err(error) => {
                        tracing::warn!("ssh direct-tcpip: invalid raw TCP record: {error}");
                        break;
                    }
                };
                if output
                    .send(TcpOutput::Data {
                        payload: record.payload,
                        consumed_offset: Some(end),
                    })
                    .await
                    .is_err()
                {
                    return;
                }
            }
            AgentFrame::Control(msg) => match msg.t {
                MessageType::TcpData => {
                    if bulk_receiver.is_some() {
                        tracing::warn!(
                            "ssh direct-tcpip: CBOR TCP data arrived after bulk acceptance"
                        );
                        break;
                    }
                    let data = match msg.payload::<TcpData>() {
                        Ok(data) => data,
                        Err(error) => {
                            tracing::warn!("ssh direct-tcpip: failed to decode tcp data: {error}");
                            break;
                        }
                    };
                    if output
                        .send(TcpOutput::Data {
                            payload: Bytes::from(data.data),
                            consumed_offset: None,
                        })
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                MessageType::BulkCredit => {
                    let Some(sender) = bulk_sender.as_ref() else {
                        tracing::warn!("ssh direct-tcpip: bulk credit arrived without negotiation");
                        break;
                    };
                    let credit = match msg.payload::<BulkCredit>() {
                        Ok(credit) => credit,
                        Err(error) => {
                            tracing::warn!(
                                "ssh direct-tcpip: failed to decode TCP bulk credit: {error}"
                            );
                            break;
                        }
                    };
                    if let Err(error) = sender.apply_credit(credit).await {
                        tracing::warn!("ssh direct-tcpip: invalid TCP bulk credit: {error}");
                        break;
                    }
                }
                MessageType::BulkFinish => {
                    let Some(receiver) = bulk_receiver.as_ref() else {
                        tracing::warn!("ssh direct-tcpip: bulk finish arrived without negotiation");
                        break;
                    };
                    let finish = match msg.payload::<BulkFinish>() {
                        Ok(finish) => finish,
                        Err(error) => {
                            tracing::warn!(
                                "ssh direct-tcpip: failed to decode TCP bulk finish: {error}"
                            );
                            break;
                        }
                    };
                    if let Err(error) = receiver.lock().await.accept_finish(finish) {
                        tracing::warn!("ssh direct-tcpip: invalid TCP bulk finish: {error}");
                        break;
                    }
                    if output.send(TcpOutput::Eof).await.is_err() {
                        return;
                    }
                }
                MessageType::BulkCancel => {
                    match msg.payload::<BulkCancel>() {
                        Ok(cancel) => tracing::debug!(
                            reason = ?cancel.reason,
                            message = cancel.message,
                            "ssh direct-tcpip: guest cancelled TCP bulk stream"
                        ),
                        Err(error) => tracing::warn!(
                            "ssh direct-tcpip: failed to decode TCP bulk cancellation: {error}"
                        ),
                    }
                    break;
                }
                MessageType::TcpEof => {
                    if bulk_receiver.is_some() {
                        tracing::warn!(
                            "ssh direct-tcpip: CBOR TCP EOF arrived after bulk acceptance"
                        );
                        break;
                    }
                    if let Err(error) = msg.payload::<TcpEof>() {
                        tracing::warn!("ssh direct-tcpip: failed to decode tcp eof: {error}");
                    }
                    if output.send(TcpOutput::Eof).await.is_err() {
                        return;
                    }
                }
                MessageType::TcpClosed => {
                    if let Err(error) = msg.payload::<TcpClosed>() {
                        tracing::warn!("ssh direct-tcpip: failed to decode tcp closed: {error}");
                    }
                    break;
                }
                MessageType::TcpFailed => {
                    match msg.payload::<TcpFailed>() {
                        Ok(failed) => tracing::debug!(
                            error = failed.error,
                            "ssh direct-tcpip: guest TCP stream failed"
                        ),
                        Err(error) => {
                            tracing::warn!("ssh direct-tcpip: failed to decode tcp failed: {error}")
                        }
                    }
                    break;
                }
                _ => {}
            },
        }
    }

    let _ = output.send(TcpOutput::Close).await;
}

async fn build_authorized_keys(
    options: &SshServerOptions,
    default_path: Option<&Path>,
) -> MicrosandboxResult<Vec<String>> {
    let mut keys = Vec::new();
    if let Some(path) = &options.authorized_keys_path {
        keys.extend(load_authorized_keys(path).await?);
    } else if options.authorized_keys.is_empty() {
        let path = default_path
            .ok_or_else(|| MicrosandboxError::local_only(Operation::SandboxSshServer))?;
        keys.extend(load_authorized_keys(path).await?);
    }
    for key in &options.authorized_keys {
        keys.push(parse_authorized_key(key)?);
    }
    if keys.is_empty() {
        return Err(MicrosandboxError::Custom(
            "SSH server has no authorized public keys".into(),
        ));
    }
    Ok(keys)
}

fn local_negotiated_version(runtime: &RuntimeSession) -> Option<u8> {
    #[cfg(feature = "local")]
    if let crate::context::SandboxInner::Local(local) = &runtime.inner {
        return Some(local.client.negotiated_version());
    }
    let _ = runtime;
    None
}

fn local_ssh_defaults(sandbox: &Sandbox) -> Option<LocalSshDefaults> {
    #[cfg(feature = "local")]
    {
        let backend = sandbox.backend().as_local()?;
        let config = backend.config();
        Some(LocalSshDefaults {
            authorized_keys_path: config.ssh_dir().join("authorized_keys"),
            host_key_path: backend
                .sandboxes_dir()
                .join(sandbox.name())
                .join(microsandbox_utils::SSH_SUBDIR)
                .join("host_ed25519"),
        })
    }

    #[cfg(not(feature = "local"))]
    {
        let _ = sandbox;
        None
    }
}

async fn load_or_create_host_key(
    path: &Path,
    secure_parent: bool,
) -> MicrosandboxResult<PrivateKey> {
    if tokio::fs::try_exists(path).await? {
        set_private_file_permissions(path).await?;
        let secret = tokio::fs::read_to_string(path)
            .await
            .map_err(|e| MicrosandboxError::Custom(format!("load SSH host key: {e}")))?;
        return decode_secret_key(&secret, None)
            .map_err(|e| MicrosandboxError::Custom(format!("load SSH host key: {e}")));
    }

    if let Some(parent) = path.parent() {
        if secure_parent {
            create_secure_dir(parent).await?;
        } else {
            tokio::fs::create_dir_all(parent).await?;
        }
    }
    let key = {
        let mut rng = russh::keys::key::safe_rng();
        PrivateKey::random(&mut rng, Algorithm::Ed25519)
            .map_err(|e| MicrosandboxError::Custom(format!("generate SSH host key: {e}")))?
    };
    let encoded = key
        .to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .map_err(|e| MicrosandboxError::Custom(format!("encode SSH host key: {e}")))?;
    let mut open_options = tokio::fs::OpenOptions::new();
    open_options.create_new(true).write(true);
    #[cfg(unix)]
    {
        open_options.mode(0o600);
    }
    let mut file = open_options.open(path).await?;
    file.write_all(encoded.as_bytes()).await?;
    file.flush().await?;
    set_private_file_permissions(path).await?;
    Ok(key)
}

async fn load_authorized_keys(path: &Path) -> MicrosandboxResult<Vec<String>> {
    let content = tokio::fs::read_to_string(path).await.map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            MicrosandboxError::Custom(format!(
                "SSH authorized keys not found at {}; add one with `msb ssh authorize --file ~/.ssh/id_ed25519.pub`",
                path.display()
            ))
        } else {
            MicrosandboxError::Io(error)
        }
    })?;

    let mut keys = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        keys.push(parse_authorized_key(line)?);
    }

    if keys.is_empty() {
        return Err(MicrosandboxError::Custom(format!(
            "SSH authorized keys file is empty at {}; add one with `msb ssh authorize --file ~/.ssh/id_ed25519.pub`",
            path.display()
        )));
    }

    Ok(keys)
}

fn parse_authorized_key(line: &str) -> MicrosandboxResult<String> {
    let mut parts = line.split_whitespace();
    let Some(first) = parts.next() else {
        return Err(MicrosandboxError::Custom("invalid authorized key".into()));
    };
    let key_part = if first.starts_with("ssh-") || first.starts_with("ecdsa-") {
        parts
            .next()
            .ok_or_else(|| MicrosandboxError::Custom("invalid authorized key".into()))?
    } else {
        first
    };
    let key = russh::keys::parse_public_key_base64(key_part)
        .map_err(|e| MicrosandboxError::Custom(format!("parse authorized key: {e}")))?;
    Ok(key.public_key_base64())
}

async fn create_secure_dir(path: &Path) -> MicrosandboxResult<()> {
    tokio::fs::create_dir_all(path).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).await?;
    }
    Ok(())
}

async fn set_private_file_permissions(_path: &Path) -> MicrosandboxResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(_path, std::fs::Permissions::from_mode(0o600)).await?;
    }
    Ok(())
}

async fn wait_channel_success(
    channel: &mut Channel<ClientMsg>,
    context: &str,
) -> MicrosandboxResult<()> {
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Success) => return Ok(()),
            Some(ChannelMsg::Failure) => {
                return Err(MicrosandboxError::Custom(format!("SSH {context} failed")));
            }
            Some(ChannelMsg::Close) | None => {
                return Err(MicrosandboxError::Custom(format!(
                    "SSH channel closed during {context}"
                )));
            }
            Some(ChannelMsg::Data { .. })
            | Some(ChannelMsg::ExtendedData { .. })
            | Some(ChannelMsg::Eof)
            | Some(ChannelMsg::ExitStatus { .. })
            | Some(ChannelMsg::ExitSignal { .. })
            | Some(ChannelMsg::WindowAdjusted { .. })
            | Some(ChannelMsg::XonXoff { .. })
            | Some(ChannelMsg::Open { .. })
            | Some(ChannelMsg::OpenFailure(_))
            | Some(ChannelMsg::RequestPty { .. })
            | Some(ChannelMsg::RequestShell { .. })
            | Some(ChannelMsg::Exec { .. })
            | Some(ChannelMsg::Signal { .. })
            | Some(ChannelMsg::RequestSubsystem { .. })
            | Some(ChannelMsg::RequestX11 { .. })
            | Some(ChannelMsg::SetEnv { .. })
            | Some(ChannelMsg::WindowChange { .. })
            | Some(ChannelMsg::AgentForward { .. })
            | Some(_) => {}
        }
    }
}

#[cfg(unix)]
fn signal_to_libc(signal: Sig) -> Option<i32> {
    match signal {
        Sig::ABRT => Some(libc::SIGABRT),
        Sig::ALRM => Some(libc::SIGALRM),
        Sig::FPE => Some(libc::SIGFPE),
        Sig::HUP => Some(libc::SIGHUP),
        Sig::ILL => Some(libc::SIGILL),
        Sig::INT => Some(libc::SIGINT),
        Sig::KILL => Some(libc::SIGKILL),
        Sig::PIPE => Some(libc::SIGPIPE),
        Sig::QUIT => Some(libc::SIGQUIT),
        Sig::SEGV => Some(libc::SIGSEGV),
        Sig::TERM => Some(libc::SIGTERM),
        Sig::USR1 => Some(libc::SIGUSR1),
        Sig::Custom(_) => None,
    }
}

#[cfg(windows)]
fn signal_to_libc(signal: Sig) -> Option<i32> {
    match signal {
        Sig::ABRT => Some(6),
        Sig::ALRM => Some(14),
        Sig::FPE => Some(8),
        Sig::HUP => Some(1),
        Sig::ILL => Some(4),
        Sig::INT => Some(2),
        Sig::KILL => Some(9),
        Sig::PIPE => Some(13),
        Sig::QUIT => Some(3),
        Sig::SEGV => Some(11),
        Sig::TERM => Some(15),
        Sig::USR1 => Some(10),
        Sig::Custom(_) => None,
    }
}

async fn resolve_sftp_cwd(
    client: &Arc<AgentClient>,
    user: Option<&str>,
    fallback_cwd: &str,
) -> String {
    let target_user = user.unwrap_or("root");
    let passwd = match sftp_open_file(
        client,
        "/etc/passwd",
        FsOpenOptions {
            read: true,
            ..Default::default()
        },
    )
    .await
    {
        Ok(handle) => {
            let bytes = sftp_read_handle(client, handle, 0, Some(64 * 1024)).await;
            let _ = sftp_close_handle(client, handle).await;
            bytes.ok()
        }
        Err(_) => None,
    };

    if let Some(bytes) = passwd
        && let Ok(text) = std::str::from_utf8(&bytes)
        && let Some(home) = parse_passwd_home(text, target_user)
        && sftp_stat(client, &home, true)
            .await
            .is_ok_and(|info| (info.mode & 0o170000) == 0o040000)
    {
        return home;
    }

    fallback_cwd.to_string()
}

fn parse_passwd_home(passwd: &str, user: &str) -> Option<String> {
    let user_key = user.split(':').next().unwrap_or(user);
    let numeric_uid = user_key.parse::<u32>().ok().map(|uid| uid.to_string());

    for line in passwd.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':');
        let (Some(name), Some(_password), Some(uid), Some(_gid), Some(_gecos), Some(home)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            continue;
        };

        let matched = name == user_key
            || numeric_uid
                .as_deref()
                .is_some_and(|target_uid| uid == target_uid);
        if matched && home.starts_with('/') {
            return Some(home.to_string());
        }
    }

    None
}

async fn sftp_response(client: &AgentClient, op: FsOp) -> MicrosandboxResult<FsResponse> {
    let req = FsRequest { op, bulk: None };
    let resp_msg = client.request(MessageType::FsRequest, &req).await?;
    let resp: FsResponse = resp_msg.payload()?;
    if resp.ok {
        Ok(resp)
    } else {
        Err(MicrosandboxError::SandboxFsOps(
            resp.error.unwrap_or_else(|| "unknown error".into()),
        ))
    }
}

async fn sftp_simple_op(client: &AgentClient, op: FsOp) -> MicrosandboxResult<()> {
    sftp_response(client, op).await.map(|_| ())
}

async fn sftp_path_op(client: &AgentClient, op: FsOp) -> MicrosandboxResult<String> {
    match sftp_response(client, op).await?.data {
        Some(FsResponseData::Path(path)) => Ok(path),
        _ => Err(MicrosandboxError::SandboxFsOps(
            "unexpected response data for path operation".into(),
        )),
    }
}

async fn sftp_open_file(
    client: &AgentClient,
    path: &str,
    options: FsOpenOptions,
) -> MicrosandboxResult<crate::sandbox::fs::AgentFsHandle> {
    sftp_handle_op(
        client,
        FsOp::OpenFile {
            path: path.to_string(),
            options,
        },
    )
    .await
}

async fn sftp_open_dir(
    client: &AgentClient,
    path: &str,
) -> MicrosandboxResult<crate::sandbox::fs::AgentFsHandle> {
    sftp_handle_op(
        client,
        FsOp::OpenDir {
            path: path.to_string(),
        },
    )
    .await
}

async fn sftp_handle_op(
    client: &AgentClient,
    op: FsOp,
) -> MicrosandboxResult<crate::sandbox::fs::AgentFsHandle> {
    match sftp_response(client, op).await?.data {
        Some(FsResponseData::Handle(handle)) => Ok(handle),
        _ => Err(MicrosandboxError::SandboxFsOps(
            "unexpected response data for handle operation".into(),
        )),
    }
}

async fn sftp_close_handle(
    client: &AgentClient,
    handle: crate::sandbox::fs::AgentFsHandle,
) -> MicrosandboxResult<()> {
    sftp_simple_op(client, FsOp::CloseHandle { handle }).await
}

async fn sftp_read_handle(
    client: &Arc<AgentClient>,
    handle: crate::sandbox::fs::AgentFsHandle,
    offset: u64,
    len: Option<u64>,
) -> MicrosandboxResult<Bytes> {
    let mut stream = crate::sandbox::fs::agent::read_handle_stream(
        Arc::clone(client),
        handle,
        offset,
        len,
        None,
    )
    .await?;
    let mut data = Vec::new();
    while let Some(chunk) = stream.recv().await? {
        data.extend_from_slice(&chunk);
    }
    Ok(Bytes::from(data))
}

async fn sftp_write_handle(
    client: &Arc<AgentClient>,
    handle: crate::sandbox::fs::AgentFsHandle,
    offset: u64,
    data: Vec<u8>,
) -> MicrosandboxResult<()> {
    let sink = crate::sandbox::fs::agent::write_handle_stream(
        Arc::clone(client),
        handle,
        offset,
        Some(data.len() as u64),
        None,
        true,
    )
    .await?;
    for chunk in data.chunks(FS_CHUNK_SIZE) {
        sink.write(chunk).await?;
    }
    sink.close().await
}

async fn sftp_stat(
    client: &AgentClient,
    path: &str,
    follow_symlink: bool,
) -> MicrosandboxResult<FsEntryInfo> {
    sftp_stat_op(
        client,
        FsOp::Stat {
            path: path.to_string(),
            follow_symlink,
        },
    )
    .await
}

async fn sftp_fstat(
    client: &AgentClient,
    handle: crate::sandbox::fs::AgentFsHandle,
) -> MicrosandboxResult<FsEntryInfo> {
    sftp_stat_op(client, FsOp::FStat { handle }).await
}

async fn sftp_stat_op(client: &AgentClient, op: FsOp) -> MicrosandboxResult<FsEntryInfo> {
    match sftp_response(client, op).await?.data {
        Some(FsResponseData::Stat(info)) => Ok(info),
        _ => Err(MicrosandboxError::SandboxFsOps(
            "unexpected response data for stat operation".into(),
        )),
    }
}

async fn sftp_set_stat(
    client: &AgentClient,
    path: &str,
    follow_symlink: bool,
    attrs: FsSetAttrs,
) -> MicrosandboxResult<()> {
    sftp_simple_op(
        client,
        FsOp::SetStat {
            path: path.to_string(),
            follow_symlink,
            attrs,
        },
    )
    .await
}

async fn sftp_fset_stat(
    client: &AgentClient,
    handle: crate::sandbox::fs::AgentFsHandle,
    attrs: FsSetAttrs,
) -> MicrosandboxResult<()> {
    sftp_simple_op(client, FsOp::FSetStat { handle, attrs }).await
}

async fn sftp_read_dir(
    client: &AgentClient,
    handle: crate::sandbox::fs::AgentFsHandle,
    limit: Option<u32>,
) -> MicrosandboxResult<Vec<FsEntryInfo>> {
    match sftp_response(client, FsOp::ReadDir { handle, limit })
        .await?
        .data
    {
        Some(FsResponseData::List(entries)) => Ok(entries),
        _ => Err(MicrosandboxError::SandboxFsOps(
            "unexpected response data for readdir operation".into(),
        )),
    }
}

fn open_flags_to_options(
    flags: russh_sftp::protocol::OpenFlags,
    attrs: &russh_sftp::protocol::FileAttributes,
) -> FsOpenOptions {
    FsOpenOptions {
        read: flags.contains(russh_sftp::protocol::OpenFlags::READ),
        write: flags.contains(russh_sftp::protocol::OpenFlags::WRITE),
        append: flags.contains(russh_sftp::protocol::OpenFlags::APPEND),
        create: flags.contains(russh_sftp::protocol::OpenFlags::CREATE),
        truncate: flags.contains(russh_sftp::protocol::OpenFlags::TRUNCATE),
        create_new: flags.contains(russh_sftp::protocol::OpenFlags::EXCLUDE),
        mode: attrs.permissions,
        user: None,
    }
}

fn attrs_to_set_attrs(attrs: &russh_sftp::protocol::FileAttributes) -> FsSetAttrs {
    FsSetAttrs {
        mode: attrs.permissions,
        uid: attrs.uid,
        gid: attrs.gid,
        size: attrs.size,
        atime: attrs.atime.map(i64::from),
        mtime: attrs.mtime.map(i64::from),
    }
}

fn metadata_to_sftp_attrs(metadata: &FsEntryInfo) -> russh_sftp::protocol::FileAttributes {
    russh_sftp::protocol::FileAttributes {
        size: Some(metadata.size),
        uid: Some(metadata.uid),
        user: None,
        gid: Some(metadata.gid),
        group: None,
        permissions: Some(metadata.mode),
        atime: metadata.atime.map(|t| t.max(0) as u32),
        mtime: metadata
            .mtime
            .or(metadata.modified)
            .map(|t| t.max(0) as u32),
    }
}

fn entry_to_sftp_file(entry: FsEntryInfo) -> russh_sftp::protocol::File {
    let filename = entry
        .path
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(entry.path.as_str())
        .to_string();
    russh_sftp::protocol::File::new(
        filename,
        russh_sftp::protocol::FileAttributes {
            size: Some(entry.size),
            uid: Some(entry.uid),
            user: None,
            gid: Some(entry.gid),
            group: None,
            permissions: Some(entry.mode),
            atime: entry.atime.map(|t| t.max(0) as u32),
            mtime: entry.mtime.or(entry.modified).map(|t| t.max(0) as u32),
        },
    )
}

fn status(id: u32, status_code: russh_sftp::protocol::StatusCode) -> russh_sftp::protocol::Status {
    russh_sftp::protocol::Status {
        id,
        status_code,
        error_message: status_code.to_string(),
        language_tag: "en-US".to_string(),
    }
}

fn status_code(error: MicrosandboxError) -> russh_sftp::protocol::StatusCode {
    let message = error.to_string();
    if message.contains("No such file") || message.contains("not found") {
        russh_sftp::protocol::StatusCode::NoSuchFile
    } else if message.contains("Permission denied") || message.contains("permission denied") {
        russh_sftp::protocol::StatusCode::PermissionDenied
    } else {
        russh_sftp::protocol::StatusCode::Failure
    }
}

fn apply_inactivity_timeout(
    builder: SshServerOptionsBuilder,
    timeout: Option<Option<Duration>>,
) -> SshServerOptionsBuilder {
    match timeout {
        Some(Some(timeout)) => builder.inactivity_timeout(timeout),
        Some(None) => builder.disable_inactivity_timeout(),
        None => builder,
    }
}

fn default_ssh_term() -> String {
    match std::env::var("TERM") {
        Ok(term) if !term.trim().is_empty() && term != "dumb" => term,
        _ => "xterm".to_string(),
    }
}

#[cfg(unix)]
fn terminal_path_for_fd(fd: std::os::fd::RawFd) -> std::io::Result<std::path::PathBuf> {
    let mut buf = [0u8; 1024];
    let rc = unsafe { libc::ttyname_r(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if rc != 0 {
        return Err(std::io::Error::from_raw_os_error(rc));
    }

    let end = buf
        .iter()
        .position(|&byte| byte == 0)
        .ok_or_else(|| std::io::Error::other("ttyname_r did not NUL-terminate"))?;

    let path = std::str::from_utf8(&buf[..end]).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "tty path is not valid UTF-8",
        )
    })?;

    Ok(std::path::PathBuf::from(path))
}

#[cfg(unix)]
fn open_nonblocking_terminal_input(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::fd::AsRawFd;

    let file = std::fs::File::open(path)?;
    let fd = file.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags == -1 {
        return Err(std::io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(file)
}

#[cfg(unix)]
fn read_from_fd(fd: std::os::fd::RawFd, buf: &mut [u8]) -> std::io::Result<usize> {
    let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

fn ssh_error(context: &str, error: impl std::fmt::Display) -> MicrosandboxError {
    MicrosandboxError::Custom(format!("SSH {context}: {error}"))
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Exercise real SSH framing without a VM or a listening socket.
    #[derive(Default)]
    struct ExitTestServer {
        channels: Vec<Channel<Msg>>,
    }

    impl russh::server::Handler for ExitTestServer {
        type Error = anyhow::Error;

        async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
            // This test server is reachable only through an in-memory duplex stream.
            Ok(Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            channel: Channel<Msg>,
            reply: ChannelOpenHandle,
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            self.channels.push(channel);
            reply.accept().await;
            Ok(())
        }

        async fn exec_request(
            &mut self,
            channel: ChannelId,
            data: &[u8],
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            let command = std::str::from_utf8(data)?;
            session.channel_success(channel)?;
            session.data(channel, Bytes::from_static(b"stdout"))?;
            session.extended_data(channel, 1, Bytes::from_static(b"stderr\n"))?;

            if let Some(code) = command.strip_prefix("exit:") {
                let code = code.parse()?;
                let handle = session.handle();
                tokio::spawn(async move { send_exec_exit(&handle, channel, code).await });
                return Ok(());
            }

            if let Some(signal) = command.strip_prefix("signal:") {
                session.exit_signal_request(
                    channel,
                    Sig::Custom(signal.to_owned()),
                    false,
                    "terminated",
                    "",
                )?;
            } else {
                assert_eq!(command, "missing");
            }

            session.eof(channel)?;
            session.close(channel)?;
            Ok(())
        }
    }

    async fn exit_test_client() -> SshClient {
        let key =
            PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519).unwrap();
        let config = russh::server::Config {
            keys: vec![key],
            ..Default::default()
        };
        let (client_io, server_io) = tokio::io::duplex(SSH_IN_PROCESS_DUPLEX_CAPACITY);
        let server_task = tokio::spawn(async move {
            let session =
                russh::server::run_stream(Arc::new(config), server_io, ExitTestServer::default())
                    .await
                    .map_err(|e| ssh_error("test server handshake", e))?;
            session.await.map_err(|e| ssh_error("test server", e))
        });
        let mut handle = russh::client::connect_stream(
            Arc::new(russh::client::Config::default()),
            client_io,
            SshClientHandler,
        )
        .await
        .unwrap();
        assert!(handle.authenticate_none("test").await.unwrap().success());

        SshClient {
            handle,
            term: default_ssh_term(),
            server_task: Some(server_task),
            negotiated_version: None,
        }
    }

    #[tokio::test]
    async fn ssh_exec_preserves_normal_exits_and_rejects_abnormal_success() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let client = exit_test_client().await;

            // Agentd emits -1 for signal termination or a lost exit notification, including
            // older running guests. The adapter must preserve failure without a wire change.
            for (guest_code, expected) in [(0, 0), (17, 17), (127, 127), (137, 137), (-1, 1)] {
                let output = client.exec(format!("exit:{guest_code}")).await.unwrap();

                assert_eq!(output.status, expected, "guest code {guest_code}");
                assert_eq!(output.stdout.as_ref(), b"stdout");
                assert_eq!(output.stderr.as_ref(), b"stderr\n");
            }

            client.close().await.unwrap();
        })
        .await
        .expect("SSH exit round trips timed out");
    }

    #[tokio::test]
    async fn ssh_exec_preserves_signal_status_and_diagnostic() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let client = exit_test_client().await;

            for (signal, expected) in [
                ("HUP", 129),
                ("INT", 130),
                ("QUIT", 131),
                ("ILL", 132),
                ("ABRT", 134),
                ("FPE", 136),
                ("KILL", 137),
                ("USR1", 138),
                ("SEGV", 139),
                ("USR2", 140),
                ("PIPE", 141),
                ("ALRM", 142),
                ("TERM", 143),
                ("unknown@example.com", 128),
            ] {
                let output = client.exec(format!("signal:{signal}")).await.unwrap();

                assert_eq!(output.status, expected, "signal {signal}");
                assert_eq!(output.stdout.as_ref(), b"stdout");
                assert_eq!(output.stderr.as_ref(), b"stderr\nterminated");
            }

            client.close().await.unwrap();
        })
        .await
        .expect("SSH signal round trips timed out");
    }

    #[tokio::test]
    async fn ssh_exec_requires_an_explicit_outcome() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let client = exit_test_client().await;

            let error = client.exec("missing").await.unwrap_err();

            assert!(
                error
                    .to_string()
                    .contains("without an exit status or signal"),
                "unexpected error: {error}"
            );
            client.close().await.unwrap();
        })
        .await
        .expect("SSH missing-outcome round trip timed out");
    }

    #[tokio::test]
    async fn persisted_ssh_keys_are_reused_with_private_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ssh/host_ed25519");
        let key = load_or_create_host_key(&path, true).await.unwrap();
        let reloaded = load_or_create_host_key(&path, true).await.unwrap();
        assert_eq!(key.public_key(), reloaded.public_key());

        let authorized_keys = dir.path().join("authorized_keys");
        tokio::fs::write(&authorized_keys, key.public_key().to_openssh().unwrap())
            .await
            .unwrap();
        assert_eq!(
            load_authorized_keys(&authorized_keys).await.unwrap(),
            vec![key.public_key().public_key_base64()]
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for (path, mode) in [(path.as_path(), 0o600), (path.parent().unwrap(), 0o700)] {
                let permissions = tokio::fs::metadata(path).await.unwrap().permissions();
                assert_eq!(permissions.mode() & 0o777, mode);
            }
        }
    }

    #[test]
    fn ssh_timeout_preserves_subseconds_and_managed_disable() {
        let global: GlobalConfigPatch =
            serde_json::from_str(r#"{"ssh":{"inactivity_timeout_secs":30}}"#).unwrap();
        let layers = BackendConfig::new(global.clone(), Default::default());
        let subsecond = Some(Some(Duration::from_millis(250)));
        assert_eq!(
            layers
                .ssh_layers()
                .options(SshTimeoutPatch::from_options(subsecond))
                .build()
                .into_config()
                .inactivity,
            subsecond.flatten()
        );
        assert_eq!(
            layers
                .ssh_layers()
                .options(SshTimeoutPatch::from_options(Some(None)))
                .build()
                .into_config()
                .inactivity,
            None
        );
        assert_eq!(
            layers
                .ssh_layers()
                .options(SshTimeoutPatch::from_options(None))
                .build()
                .into_config()
                .inactivity,
            Some(Duration::from_secs(30))
        );
        let layers = BackendConfig::new(
            global.clone(),
            serde_json::from_str(r#"{"ssh":{"inactivity_timeout_secs":0}}"#).unwrap(),
        );
        assert_eq!(
            layers
                .ssh_layers()
                .options(SshTimeoutPatch::from_options(subsecond))
                .build()
                .into_config()
                .inactivity,
            None
        );
        let layers = BackendConfig::new(
            global.clone(),
            serde_json::from_str(r#"{"ssh":{"inactivity_timeout_secs":10}}"#).unwrap(),
        );
        assert_eq!(
            layers
                .ssh_layers()
                .options(SshTimeoutPatch::from_options(Some(None)))
                .build()
                .into_config()
                .inactivity,
            Some(Duration::from_secs(10))
        );
    }

    #[test]
    fn ssh_timeout_source_matrix() {
        for saved in [None, Some(0), Some(30)] {
            for managed in [None, Some(0), Some(10)] {
                for option in [None, Some(None), Some(Some(Duration::from_millis(250)))] {
                    let patch = |secs| {
                        let mut global = GlobalConfigPatch::new();
                        global.ssh.inactivity_timeout_secs = secs;
                        global
                    };
                    let layers = BackendConfig::new(patch(saved), patch(managed));
                    let seconds = |secs| {
                        if secs == 0 {
                            None
                        } else {
                            Some(Duration::from_secs(secs))
                        }
                    };
                    let expected = managed
                        .map(seconds)
                        .or(option)
                        .or(saved.map(seconds))
                        .unwrap_or(Some(Duration::from_secs(
                            DEFAULT_SSH_INACTIVITY_TIMEOUT_SECS,
                        )));
                    assert_eq!(
                        layers
                            .ssh_layers()
                            .options(SshTimeoutPatch::from_options(option))
                            .build()
                            .into_config()
                            .inactivity,
                        expected,
                        "saved={saved:?}, managed={managed:?}, option={option:?}"
                    );
                }
            }
        }
        assert!(
            serde_json::from_str::<GlobalConfigPatch>(
                r#"{"ssh":{"inactivity_timeout_secs":null}}"#
            )
            .is_err()
        );
    }

    fn resolve_inactivity_timeout(
        timeout: Option<Option<Duration>>,
        config: Option<&crate::config::GlobalConfig>,
    ) -> Option<Duration> {
        crate::config::layers::BackendConfig::new(
            config
                .map(|config| config.clone().into())
                .unwrap_or_default(),
            Default::default(),
        )
        .ssh_layers()
        .options(SshTimeoutPatch::from_options(timeout))
        .build()
        .into_config()
        .inactivity
    }

    #[cfg(feature = "cloud")]
    #[tokio::test]
    async fn cloud_ssh_uses_its_captured_policy_above_session_options() {
        use tokio::io::{AsyncBufReadExt, BufReader};

        // Preparing an SSH endpoint now inspects its captured resource. Serve
        // those observations locally; policy precedence must never use ambient.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let provider = tokio::spawn(async move {
            for _ in 0..9 {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                assert_eq!(
                    line.trim(),
                    "GET /v1/sandboxes/by-name/cloud-timeout HTTP/1.1"
                );
                loop {
                    line.clear();
                    assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                let body = serde_json::json!({
                    "id": "test-sandbox", "org_id": "test-org", "name": "cloud-timeout",
                    "slug": "cloud-timeout", "status": "running", "ephemeral": false,
                    "created_at": "2026-11-16T00:00:00Z"
                })
                .to_string();
                stream.get_mut().write_all(format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()
                ).as_bytes()).await.unwrap();
            }
        });
        let ambient_policy =
            serde_json::from_str(r#"{"ssh":{"inactivity_timeout_secs":99}}"#).unwrap();
        let ambient = crate::RemoteContext::builder()
            .url("https://other-cloud.example")
            .api_key("test-token")
            .config_sources(BackendConfig::new(Default::default(), ambient_policy))
            .build()
            .unwrap();
        let key =
            PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519).unwrap();
        let public_key = key.public_key().public_key_base64();
        async {
            let _unrelated_context: std::sync::Arc<dyn crate::Context> = (ambient).into();

            for managed in [None, Some(0), Some(10)] {
                let saved =
                    serde_json::from_str(r#"{"ssh":{"inactivity_timeout_secs":30}}"#).unwrap();
                let mut policy = GlobalConfigPatch::new();
                policy.ssh.inactivity_timeout_secs = managed;
                let cloud = crate::RemoteContext::builder()
                    .url(&url)
                    .api_key("test-token")
                    .config_sources(BackendConfig::new(saved, policy))
                    .build()
                    .unwrap();
                let sandbox = Sandbox::from_cloud_state(
                    Arc::new(cloud),
                    crate::context::SandboxRemoteState {
                        id: "test-sandbox".into(),
                        org_id: "test-org".into(),
                        created_at: chrono::Utc::now(),
                    },
                    "cloud-timeout".into(),
                    crate::SandboxConfig::default(),
                );
                for timeout in [None, Some(None), Some(Some(Duration::from_millis(250)))] {
                    let server = sandbox
                        .ssh()
                        .server_with(|options| {
                            let options = options
                                .host_key(key.clone())
                                .authorized_key(public_key.clone());
                            apply_inactivity_timeout(options, timeout)
                        })
                        .await
                        .unwrap();
                    let expected = match managed {
                        Some(0) => None,
                        Some(seconds) => Some(Duration::from_secs(seconds)),
                        None => timeout.unwrap_or(Some(Duration::from_secs(30))),
                    };
                    assert_eq!(server.config.inactivity_timeout, expected);
                }
            }
        }
        .await;
        provider.await.unwrap();
    }

    #[tokio::test]
    async fn sftp_creations_carry_the_session_user() {
        use microsandbox_protocol::{
            codec,
            core::Ready,
            fs::{FsRequest, FsResponse, FsResponseData},
            message::{Message, MessageType},
        };
        use russh_sftp::{protocol::FileAttributes, server::Handler};

        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        tokio::spawn(async move {
            server_io.write_all(&1u32.to_be_bytes()).await.unwrap();
            server_io.write_all(&1024u32.to_be_bytes()).await.unwrap();
            let ready = Message::with_payload(MessageType::Ready, 0, &Ready::default()).unwrap();
            codec::write_message(&mut server_io, &ready).await.unwrap();
            while let Ok(message) = codec::read_message(&mut server_io).await {
                let request: FsRequest = message.payload().unwrap();
                recorded
                    .lock()
                    .unwrap()
                    .push(serde_json::to_value(&request.op).unwrap());
                let response = FsResponse {
                    ok: true,
                    error: None,
                    data: matches!(request.op, FsOp::OpenFile { .. })
                        .then_some(FsResponseData::Handle(1)),
                };
                let reply =
                    Message::with_payload(MessageType::FsResponse, message.id, &response).unwrap();
                codec::write_message(&mut server_io, &reply).await.unwrap();
            }
        });
        let client = AgentClient::connect_stream_with_timeout(client_io, Duration::from_secs(1))
            .await
            .unwrap();
        let mut sftp = SftpServerSession {
            client: Arc::new(client),
            runtime: None,
            cwd: "/".to_string(),
            user: Some("alice".to_string()),
            next_handle: 0,
            handles: HashMap::new(),
        };

        let flags =
            russh_sftp::protocol::OpenFlags::WRITE | russh_sftp::protocol::OpenFlags::CREATE;
        sftp.open(1, "/home/alice/file".into(), flags, FileAttributes::empty())
            .await
            .unwrap();
        sftp.mkdir(2, "/home/alice/dir".into(), FileAttributes::empty())
            .await
            .unwrap();
        sftp.symlink(3, "file".into(), "/home/alice/link".into())
            .await
            .unwrap();

        let requests = requests.lock().unwrap();
        for name in ["OpenFile", "Mkdir", "Symlink"] {
            let fields = requests.iter().find_map(|op| op.get(name)).unwrap();
            let user = fields.get("user").or_else(|| fields["options"].get("user"));
            assert_eq!(user, Some(&serde_json::json!("alice")), "{name}: {fields}");
        }
    }

    #[test]
    fn parse_passwd_home_resolves_names_and_numeric_uids() {
        let passwd = "\
# comment
malformed-line
root:x:0:0:root:/root:/bin/sh
nonroot:x:65532:65532:nonroot:/home/nonroot:/bin/sh
relhome:x:1001:1001:rel:relative/home:/bin/sh
";
        assert_eq!(parse_passwd_home(passwd, "root").as_deref(), Some("/root"));
        assert_eq!(
            parse_passwd_home(passwd, "nonroot").as_deref(),
            Some("/home/nonroot")
        );
        assert_eq!(
            parse_passwd_home(passwd, "65532").as_deref(),
            Some("/home/nonroot")
        );
        assert_eq!(
            parse_passwd_home(passwd, "65532:65532").as_deref(),
            Some("/home/nonroot")
        );
        assert_eq!(parse_passwd_home(passwd, "relhome"), None);
        assert_eq!(parse_passwd_home(passwd, "missing"), None);
    }

    #[tokio::test]
    async fn explicit_authorized_key_does_not_require_local_config() {
        let mut rng = russh::keys::key::safe_rng();
        let key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let public_key = key.public_key().public_key_base64();
        let options = SshServerOptionsBuilder::default()
            .authorized_key(public_key.clone())
            .build();

        let keys = build_authorized_keys(&options, None).await.unwrap();

        assert_eq!(keys, vec![public_key]);
    }

    #[tokio::test]
    async fn implicit_authorized_key_path_still_requires_local_config() {
        let options = SshServerOptionsBuilder::default().build();

        let error = build_authorized_keys(&options, None).await.unwrap_err();

        assert!(matches!(error, MicrosandboxError::Unsupported { .. }));
    }

    #[test]
    fn inactivity_timeout_defaults_to_ten_minutes() {
        assert_eq!(
            resolve_inactivity_timeout(None, None),
            Some(Duration::from_secs(600))
        );
    }

    #[test]
    fn inactivity_timeout_uses_global_config() {
        assert_eq!(
            resolve_inactivity_timeout(
                None,
                Some(&crate::config::GlobalConfig {
                    ssh: crate::config::SshConfig {
                        inactivity_timeout_secs: 1800
                    },
                    ..Default::default()
                })
            ),
            Some(Duration::from_secs(1800))
        );

        assert_eq!(
            resolve_inactivity_timeout(
                None,
                Some(&crate::config::GlobalConfig {
                    ssh: crate::config::SshConfig {
                        inactivity_timeout_secs: 0
                    },
                    ..Default::default()
                })
            ),
            None
        );
    }

    #[test]
    fn inactivity_timeout_per_call_override_wins() {
        assert_eq!(
            resolve_inactivity_timeout(
                Some(Some(Duration::from_secs(30))),
                Some(&crate::config::GlobalConfig {
                    ssh: crate::config::SshConfig {
                        inactivity_timeout_secs: 1800
                    },
                    ..Default::default()
                })
            ),
            Some(Duration::from_secs(30))
        );
        assert_eq!(
            resolve_inactivity_timeout(
                Some(None),
                Some(&crate::config::GlobalConfig {
                    ssh: crate::config::SshConfig {
                        inactivity_timeout_secs: 1800
                    },
                    ..Default::default()
                })
            ),
            None
        );
    }

    #[cfg(feature = "local")]
    async fn direct_tcpip_test_client(
        agent_client: Arc<AgentClient>,
    ) -> (
        russh::client::Handle<SshClientHandler>,
        tokio::task::JoinHandle<anyhow::Result<()>>,
        tempfile::TempDir,
    ) {
        let home = tempfile::tempdir().unwrap();
        let backend = Arc::new(
            crate::test_support::local_backend_builder(home.path())
                .build()
                .unwrap(),
        );
        let config = crate::SandboxConfig::default();
        let make_local_state = || crate::context::SandboxLocalState {
            db_id: 0,
            run_id: None,
            handle: None,
            cleanup: None,
            owned_run_id: None,
            client: Arc::clone(&agent_client),
        };
        let sandbox = Sandbox::from_local(backend, make_local_state(), config.clone());
        let runtime = Arc::new(RuntimeSession::new(
            crate::context::SandboxInner::Local(Arc::new(make_local_state())),
            config,
        ));

        let mut rng = russh::keys::key::safe_rng();
        let host_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let client_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let authorized_key = client_key.public_key().public_key_base64();

        let server_config = Arc::new(russh::server::Config {
            keys: vec![host_key],
            ..Default::default()
        });
        let settings = SshSettings {
            sandbox: sandbox.observer(),
            runtime,
            authorized_keys: Arc::new(vec![authorized_key]),
            guest_user: None,
            sftp: false,
        };
        let mut session = SshSession::new(settings);
        session.client = Some(agent_client);

        let (client_io, server_io) = tokio::io::duplex(SSH_IN_PROCESS_DUPLEX_CAPACITY);
        let server_task = tokio::spawn(async move {
            let server = russh::server::run_stream(server_config, server_io, session).await?;
            server.await
        });

        let mut handle = russh::client::connect_stream(
            Arc::new(russh::client::Config::default()),
            client_io,
            SshClientHandler,
        )
        .await
        .unwrap();
        let auth = handle
            .authenticate_publickey(
                "root",
                PrivateKeyWithHashAlg::new(Arc::new(client_key), None),
            )
            .await
            .unwrap();
        assert!(auth.success());

        (handle, server_task, home)
    }

    #[cfg(feature = "local")]
    #[tokio::test]
    async fn direct_tcpip_rejects_guest_tcp_failed_with_connect_failed() {
        use microsandbox_protocol::{
            codec,
            core::Ready,
            message::{Message, MessageType, PROTOCOL_VERSION},
        };

        tokio::time::timeout(Duration::from_secs(10), async {
            let (client_io, mut server_io) = tokio::io::duplex(4096);
            let agent_task = tokio::spawn(async move {
                server_io.write_all(&1u32.to_be_bytes()).await.unwrap();
                server_io.write_all(&1024u32.to_be_bytes()).await.unwrap();
                let mut ready =
                    Message::with_payload(MessageType::Ready, 0, &Ready::default()).unwrap();
                ready.v = PROTOCOL_VERSION;
                codec::write_message(&mut server_io, &ready).await.unwrap();

                let msg = codec::read_message(&mut server_io).await.unwrap();
                assert_eq!(msg.t, MessageType::TcpConnect);
                let req: TcpConnect = msg.payload().unwrap();
                assert_eq!(req.host, "127.0.0.1");
                assert_eq!(req.port, 9999);

                let reply = Message::with_payload(
                    MessageType::TcpFailed,
                    msg.id,
                    &TcpFailed {
                        error: "connection refused".into(),
                    },
                )
                .unwrap();
                codec::write_message(&mut server_io, &reply).await.unwrap();
                // Keep stream open until client disconnects.
                let _ = codec::read_message(&mut server_io).await;
            });

            let agent_client = Arc::new(
                AgentClient::connect_stream_with_timeout(client_io, Duration::from_secs(1))
                    .await
                    .unwrap(),
            );
            let (handle, server_task, _home) = direct_tcpip_test_client(agent_client).await;

            let err = handle
                .channel_open_direct_tcpip("127.0.0.1", 9999, "127.0.0.1", 12345)
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    russh::Error::ChannelOpenFailure(ChannelOpenFailure::ConnectFailed)
                ),
                "expected ConnectFailed, got {err:?}"
            );

            handle
                .disconnect(russh::Disconnect::ByApplication, "", "")
                .await
                .unwrap();
            let _ = server_task.await;
            agent_task.abort();
        })
        .await
        .expect("direct-tcpip TcpFailed test timed out");
    }

    #[cfg(feature = "local")]
    #[tokio::test]
    async fn direct_tcpip_rejects_unsupported_runtime_with_administratively_prohibited() {
        use microsandbox_protocol::{
            codec,
            core::Ready,
            message::{Message, MessageType},
        };

        tokio::time::timeout(Duration::from_secs(10), async {
            let (client_io, mut server_io) = tokio::io::duplex(4096);
            let agent_task = tokio::spawn(async move {
                server_io.write_all(&1u32.to_be_bytes()).await.unwrap();
                server_io.write_all(&1024u32.to_be_bytes()).await.unwrap();
                let mut ready =
                    Message::with_payload(MessageType::Ready, 0, &Ready::default()).unwrap();
                // Generation 2 predates MessageType::TcpConnect (generation 4).
                ready.v = 2;
                codec::write_message(&mut server_io, &ready).await.unwrap();
                let _ = codec::read_message(&mut server_io).await;
            });

            let agent_client = Arc::new(
                AgentClient::connect_stream_with_timeout(client_io, Duration::from_secs(1))
                    .await
                    .unwrap(),
            );
            assert!(!agent_client.supports(MessageType::TcpConnect));
            let (handle, server_task, _home) = direct_tcpip_test_client(agent_client).await;

            let err = handle
                .channel_open_direct_tcpip("127.0.0.1", 9999, "127.0.0.1", 12345)
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    russh::Error::ChannelOpenFailure(
                        ChannelOpenFailure::AdministrativelyProhibited
                    )
                ),
                "expected AdministrativelyProhibited, got {err:?}"
            );

            handle
                .disconnect(russh::Disconnect::ByApplication, "", "")
                .await
                .unwrap();
            let _ = server_task.await;
            agent_task.abort();
        })
        .await
        .expect("direct-tcpip unsupported runtime test timed out");
    }

    #[cfg(feature = "local")]
    #[tokio::test]
    async fn direct_tcpip_rejects_closed_agent_stream_with_connect_failed() {
        use microsandbox_protocol::{
            codec,
            core::Ready,
            message::{Message, MessageType, PROTOCOL_VERSION},
        };

        tokio::time::timeout(Duration::from_secs(10), async {
            let (client_io, mut server_io) = tokio::io::duplex(4096);
            let agent_task = tokio::spawn(async move {
                server_io.write_all(&1u32.to_be_bytes()).await.unwrap();
                server_io.write_all(&1024u32.to_be_bytes()).await.unwrap();
                let mut ready =
                    Message::with_payload(MessageType::Ready, 0, &Ready::default()).unwrap();
                ready.v = PROTOCOL_VERSION;
                codec::write_message(&mut server_io, &ready).await.unwrap();

                let msg = codec::read_message(&mut server_io).await.unwrap();
                assert_eq!(msg.t, MessageType::TcpConnect);
                // Close stream without sending a connect reply.
                drop(server_io);
            });

            let agent_client = Arc::new(
                AgentClient::connect_stream_with_timeout(client_io, Duration::from_secs(1))
                    .await
                    .unwrap(),
            );
            let (handle, server_task, _home) = direct_tcpip_test_client(agent_client).await;

            let err = handle
                .channel_open_direct_tcpip("127.0.0.1", 9999, "127.0.0.1", 12345)
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    russh::Error::ChannelOpenFailure(ChannelOpenFailure::ConnectFailed)
                ),
                "expected ConnectFailed, got {err:?}"
            );

            handle
                .disconnect(russh::Disconnect::ByApplication, "", "")
                .await
                .unwrap();
            let _ = server_task.await;
            let _ = agent_task.await;
        })
        .await
        .expect("direct-tcpip closed stream test timed out");
    }

    #[cfg(feature = "local")]
    #[tokio::test]
    async fn direct_tcpip_rejects_invalid_destination_with_administratively_prohibited() {
        use microsandbox_protocol::{
            codec,
            core::Ready,
            message::{Message, MessageType, PROTOCOL_VERSION},
        };

        tokio::time::timeout(Duration::from_secs(10), async {
            let (client_io, mut server_io) = tokio::io::duplex(4096);
            let agent_task = tokio::spawn(async move {
                server_io.write_all(&1u32.to_be_bytes()).await.unwrap();
                server_io.write_all(&1024u32.to_be_bytes()).await.unwrap();
                let mut ready =
                    Message::with_payload(MessageType::Ready, 0, &Ready::default()).unwrap();
                ready.v = PROTOCOL_VERSION;
                codec::write_message(&mut server_io, &ready).await.unwrap();
                let _ = codec::read_message(&mut server_io).await;
            });

            let agent_client = Arc::new(
                AgentClient::connect_stream_with_timeout(client_io, Duration::from_secs(1))
                    .await
                    .unwrap(),
            );
            let (handle, server_task, _home) = direct_tcpip_test_client(agent_client).await;

            for (host, port) in [("", 9999), ("127.0.0.1", 70_000)] {
                let err = handle
                    .channel_open_direct_tcpip(host, port, "127.0.0.1", 12345)
                    .await
                    .unwrap_err();
                assert!(
                    matches!(
                        err,
                        russh::Error::ChannelOpenFailure(
                            ChannelOpenFailure::AdministrativelyProhibited
                        )
                    ),
                    "host={host:?} port={port}: expected AdministrativelyProhibited, got {err:?}"
                );
            }

            handle
                .disconnect(russh::Disconnect::ByApplication, "", "")
                .await
                .unwrap();
            let _ = server_task.await;
            agent_task.abort();
        })
        .await
        .expect("direct-tcpip invalid destination test timed out");
    }

    #[cfg(feature = "local")]
    #[tokio::test]
    async fn direct_tcpip_accepts_when_guest_tcp_connect_succeeds() {
        use microsandbox_protocol::{
            codec,
            core::Ready,
            message::{Message, MessageType},
        };

        tokio::time::timeout(Duration::from_secs(10), async {
            let (client_io, mut server_io) = tokio::io::duplex(4096);
            let agent_task = tokio::spawn(async move {
                server_io.write_all(&1u32.to_be_bytes()).await.unwrap();
                server_io.write_all(&1024u32.to_be_bytes()).await.unwrap();
                let mut ready =
                    Message::with_payload(MessageType::Ready, 0, &Ready::default()).unwrap();
                // Generation 4 supports TcpConnect without bulk negotiation.
                ready.v = 4;
                codec::write_message(&mut server_io, &ready).await.unwrap();

                let msg = codec::read_message(&mut server_io).await.unwrap();
                assert_eq!(msg.t, MessageType::TcpConnect);
                let reply =
                    Message::with_payload(MessageType::TcpConnected, msg.id, &TcpConnected {})
                        .unwrap();
                codec::write_message(&mut server_io, &reply).await.unwrap();
                let _ = codec::read_message(&mut server_io).await;
            });

            let agent_client = Arc::new(
                AgentClient::connect_stream_with_timeout(client_io, Duration::from_secs(1))
                    .await
                    .unwrap(),
            );
            let (handle, server_task, _home) = direct_tcpip_test_client(agent_client).await;

            let channel = handle
                .channel_open_direct_tcpip("127.0.0.1", 8080, "127.0.0.1", 12345)
                .await
                .unwrap();
            channel.close().await.unwrap();

            handle
                .disconnect(russh::Disconnect::ByApplication, "", "")
                .await
                .unwrap();
            let _ = server_task.await;
            agent_task.abort();
        })
        .await
        .expect("direct-tcpip accept test timed out");
    }
}

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------
