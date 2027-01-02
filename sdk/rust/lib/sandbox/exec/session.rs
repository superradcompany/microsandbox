//! Execution types for running commands inside sandboxes.

use std::{
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use microsandbox_protocol::{
    exec::{ExecFailed, ExecResize, ExecSignal, ExecStdin},
    message::MessageType,
};

use microsandbox_types::EnvVar;

use crate::{MicrosandboxResult, agent::AgentConnection};

use super::io::{self, EventReceiver, InputWindow};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Options for command execution (everything except the command itself).
#[derive(Debug, Clone, Default)]
pub struct ExecOptions {
    /// Arguments.
    pub args: Vec<String>,

    /// Working directory (overrides sandbox default).
    pub cwd: Option<String>,

    /// Guest user override for this command.
    pub user: Option<String>,

    /// Environment variables (merged with sandbox env).
    pub env: Vec<EnvVar>,

    /// Execution timeout. On expiry, SIGKILL is sent.
    pub timeout: Option<Duration>,

    /// Stdin mode.
    pub stdin: StdinMode,

    /// Allocate a PTY (pseudo-terminal).
    pub tty: bool,

    /// Resource limits applied before exec via `setrlimit()`.
    pub rlimits: Vec<Rlimit>,
}

/// Builder for [`ExecOptions`].
#[derive(Default)]
pub struct ExecOptionsBuilder {
    inherited_argv: bool,
    options: ExecOptions,
}

/// How stdin is provided to the command.
#[derive(Debug, Clone, Default)]
pub enum StdinMode {
    /// No stdin (`/dev/null`).
    #[default]
    Null,

    /// Pipe stdin via [`ExecSink`].
    Pipe,

    /// Provide fixed bytes as stdin.
    Bytes(Vec<u8>),
}

/// Output of a completed command execution.
#[derive(Debug)]
pub struct ExecOutput {
    /// Exit status.
    status: ExitStatus,

    /// Captured stdout.
    stdout: Bytes,

    /// Captured stderr.
    stderr: Bytes,
}

/// Process exit status.
#[derive(Debug, Clone, Copy)]
pub struct ExitStatus {
    /// Exit code.
    pub code: i32,

    /// Whether the process exited successfully (code == 0).
    pub success: bool,
}

/// Handle to a streaming exec session.
///
/// Output buffering defaults to 1 MiB shared by stdout and stderr. Supported guests
/// wait on a full buffer until output is consumed. Older guests warn and retain
/// unlimited buffering. Collecting output is not size-limited.
pub struct ExecHandle {
    /// Correlation ID for this session (protocol-level u32, exposed as String).
    id: u32,

    /// Event receiver; reading acknowledges consumed output to the guest.
    events: EventReceiver,

    /// Stdin sink (only if `StdinMode::Pipe` was used).
    stdin: Option<ExecSink>,

    /// Shared connection slot for sending signals/stdin. While the session is
    /// running, the handle, its control clones, and its stdin sink keep the
    /// connection open together. Once the guest reports a terminal event, the
    /// event pump clears the slot after marking the connection finished so a
    /// pooled connection returns immediately — even in GC-managed bindings
    /// that keep handles alive after completion.
    client: SessionConnection,

    /// Client-owned deadline state, shared with the independent event pump.
    timeout: Option<Arc<StreamTimeout>>,

    /// Confirmed terminal outcome only; output and observer failures are not retained.
    completion: Option<ExecCompletion>,
}

struct StreamTimeout {
    /// Requested timeout, measured from request dispatch.
    duration: Duration,
    /// Whether the deadline elapsed, independently of application output reads.
    expired: AtomicBool,
    /// Failure to deliver timeout termination, reported to the output consumer.
    failure: Mutex<Option<String>>,
}

/// Reproducible terminal result, independent of the consumed event stream.
enum ExecCompletion {
    Exited(ExitStatus),
    TimedOut(Duration),
    Failed(ExecFailed),
}

/// Cloneable control handle for a streaming exec session.
#[derive(Clone)]
pub struct ExecControl {
    /// Correlation ID for this session.
    id: u32,

    /// Shared connection slot cleared when the session reaches a terminal state.
    client: SessionConnection,
}

/// Shared holder for an exec session's agent connection.
///
/// Clearing the inner `Option` on terminal exit releases a pooled connection
/// deterministically without waiting for every handle or FFI wrapper to drop,
/// and prevents late control or stdin calls from writing onto a recycled socket.
#[derive(Clone)]
struct SessionConnection {
    slot: Arc<Mutex<Option<Arc<AgentConnection>>>>,
}

/// Non-owning view held by the session's background event pump so abandoning
/// every caller handle still closes the underlying connection.
#[derive(Clone)]
struct WeakSessionConnection {
    slot: Weak<Mutex<Option<Arc<AgentConnection>>>>,
}

/// Events emitted by a streaming exec session.
#[derive(Debug)]
pub enum ExecEvent {
    /// Process started.
    Started {
        /// Guest PID.
        pid: u32,
    },

    /// Stdout data.
    Stdout(Bytes),

    /// Stderr data.
    Stderr(Bytes),

    /// Process exited.
    Exited {
        /// Exit code.
        code: i32,
    },

    /// Process failed to spawn (binary not found, permission
    /// denied, etc.). Distinct from `Exited` — `Failed` means the
    /// user code never ran. Terminal: no further events follow.
    Failed(ExecFailed),

    /// A stdin write to the child failed (e.g. broken pipe). Non-terminal:
    /// the session keeps running and may still emit further output and
    /// an `Exited` event.
    StdinError(microsandbox_protocol::exec::ExecStdinError),
}

/// Sink for writing to a running process's stdin.
pub struct ExecSink {
    id: u32,
    client: SessionConnection,
    /// Guest-advertised stdin allowance; absent for legacy buffering.
    window: Option<Arc<io::InputWindow>>,
    /// Serializes writes and EOF; true once EOF is committed to the transport queue.
    write_lock: tokio::sync::Mutex<bool>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl ExecOptionsBuilder {
    /// Mark a program or arguments resolved from sandbox defaults by a higher-level client.
    pub fn with_inherited_command(mut self, inherited: bool) -> Self {
        self.inherited_argv = inherited;
        self
    }

    pub(crate) fn explicit_argv(&self) -> bool {
        !self.inherited_argv
    }

    /// Append a command-line argument (e.g., `"-la"` or `"/tmp"`).
    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.options.args.push(arg.into());
        self
    }

    /// Append multiple command-line arguments.
    pub fn args(mut self, args: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.options.args.extend(args.into_iter().map(Into::into));
        self
    }

    /// Override the working directory for this command (overrides the
    /// sandbox default set via the builder's `workdir` method).
    pub fn cwd(mut self, cwd: impl Into<String>) -> Self {
        self.options.cwd = Some(cwd.into());
        self
    }

    /// Override the guest user for this command.
    pub fn user(mut self, user: impl Into<String>) -> Self {
        self.options.user = Some(user.into());
        self
    }

    /// Set an environment variable for this command. Merged on top of
    /// the sandbox-level env vars.
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.options.env.push(EnvVar::new(key, value));
        self
    }

    /// Set multiple environment variables for this command.
    pub fn envs(
        mut self,
        vars: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>,
    ) -> Self {
        self.options
            .env
            .extend(vars.into_iter().map(|(key, value)| EnvVar::new(key, value)));
        self
    }

    /// Kill the process with SIGKILL if it hasn't exited within this duration.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.options.timeout = Some(timeout);
        self
    }

    /// Set stdin mode to null (`/dev/null`).
    pub fn stdin_null(mut self) -> Self {
        self.options.stdin = StdinMode::Null;
        self
    }

    /// Set stdin mode to pipe (use `ExecHandle::stdin()`).
    pub fn stdin_pipe(mut self) -> Self {
        self.options.stdin = StdinMode::Pipe;
        self
    }

    /// Set stdin to fixed bytes.
    pub fn stdin_bytes(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.options.stdin = StdinMode::Bytes(data.into());
        self
    }

    /// Allocate a pseudo-terminal. Enable for interactive programs (shells,
    /// editors, `top`); disable for scripts and batch jobs (default: false).
    pub fn tty(mut self, enabled: bool) -> Self {
        self.options.tty = enabled;
        self
    }

    /// Set a resource limit (soft = hard).
    pub fn rlimit(mut self, resource: RlimitResource, limit: u64) -> Self {
        self.options.rlimits.push(Rlimit {
            resource,
            soft: limit,
            hard: limit,
        });
        self
    }

    /// Set a resource limit with different soft/hard values.
    pub fn rlimit_range(mut self, resource: RlimitResource, soft: u64, hard: u64) -> Self {
        self.options.rlimits.push(Rlimit {
            resource,
            soft,
            hard,
        });
        self
    }

    /// Append multiple resource limits. An empty iterator leaves the existing
    /// limits unchanged. See [`rlimit`](Self::rlimit).
    pub fn rlimits(mut self, limits: impl IntoIterator<Item = Rlimit>) -> Self {
        self.options.rlimits.extend(limits);
        self
    }

    /// Finalize the options. Called automatically when using the closure form.
    ///
    /// Returns an error if any rlimit entry has `soft > hard`, or if any env
    /// entry has an empty key, a key containing `=` or NUL, or a value
    /// containing NUL. Empty values and values containing `=` are accepted.
    pub fn build(self) -> MicrosandboxResult<ExecOptions> {
        validate_rlimits(&self.options.rlimits)?;
        validate_exec_env(&self.options.env)?;
        Ok(self.options)
    }
}

impl ExecOutput {
    /// Exit code and success flag of the completed process.
    pub fn status(&self) -> ExitStatus {
        self.status
    }

    /// Get stdout as a UTF-8 string.
    pub fn stdout(&self) -> Result<String, std::string::FromUtf8Error> {
        String::from_utf8(self.stdout.to_vec())
    }

    /// Get stderr as a UTF-8 string.
    pub fn stderr(&self) -> Result<String, std::string::FromUtf8Error> {
        String::from_utf8(self.stderr.to_vec())
    }

    /// Get stdout as raw bytes.
    pub fn stdout_bytes(&self) -> &Bytes {
        &self.stdout
    }

    /// Get stderr as raw bytes.
    pub fn stderr_bytes(&self) -> &Bytes {
        &self.stderr
    }
}

impl ExecCompletion {
    fn result(&self) -> MicrosandboxResult<ExitStatus> {
        match self {
            Self::Exited(status) => Ok(*status),
            Self::TimedOut(duration) => Err(crate::MicrosandboxError::ExecTimeout(*duration)),
            Self::Failed(failure) => Err(crate::MicrosandboxError::ExecFailed(failure.clone())),
        }
    }
}

impl SessionConnection {
    fn from_arc(connection: Arc<AgentConnection>) -> Self {
        Self {
            slot: Arc::new(Mutex::new(Some(connection))),
        }
    }

    fn get(&self) -> Option<Arc<AgentConnection>> {
        self.slot
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    fn downgrade(&self) -> WeakSessionConnection {
        WeakSessionConnection {
            slot: Arc::downgrade(&self.slot),
        }
    }
}

impl WeakSessionConnection {
    #[cfg(test)]
    fn empty() -> Self {
        Self { slot: Weak::new() }
    }

    fn upgrade(&self) -> Option<Arc<AgentConnection>> {
        let slot = self.slot.upgrade()?;
        slot.lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    fn take(&self) -> Option<Arc<AgentConnection>> {
        let slot = self.slot.upgrade()?;
        slot.lock()
            .unwrap_or_else(|error| error.into_inner())
            .take()
    }

    fn take_and_finish(&self) -> Option<Arc<AgentConnection>> {
        let connection = self.take()?;
        connection.finish();
        Some(connection)
    }
}

impl ExecHandle {
    /// Create a new exec handle.
    fn new(
        id: u32,
        events: EventReceiver,
        stdin: Option<ExecSink>,
        client: SessionConnection,
        timeout: Option<Arc<StreamTimeout>>,
    ) -> Self {
        Self {
            id,
            events,
            stdin,
            client,
            timeout,
            completion: None,
        }
    }

    pub(crate) fn retain_runtime(&mut self, runtime: Arc<crate::sandbox::state::RuntimeSession>) {
        self.events.retain_runtime(runtime);
    }

    /// Get the execution session ID.
    pub fn id(&self) -> String {
        self.id.to_string()
    }

    /// Get a cloneable control handle for this session.
    pub fn control(&self) -> ExecControl {
        ExecControl {
            id: self.id,
            client: self.client.clone(),
        }
    }

    /// Consume this handle into separately owned control, stdin, and event parts.
    #[cfg(feature = "ssh")]
    pub(crate) fn into_parts(self) -> (ExecControl, Option<ExecSink>, EventReceiver) {
        (
            ExecControl {
                id: self.id,
                client: self.client.clone(),
            },
            self.stdin,
            self.events,
        )
    }

    /// Receive the next exec event.
    ///
    /// Returns `None` when the session has ended. A configured timeout is enforced even
    /// while no events are polled. This raw event API reports the actual exit event;
    /// [`Self::wait`] and [`Self::collect`] report `ExecTimeout` after a timed-out exit.
    pub async fn recv(&mut self) -> Option<ExecEvent> {
        let event = self.events.recv().await?;
        // Record before exposing the event, with no intervening await. Cancelling a
        // caller cannot erase an outcome whose terminal event we already consumed.
        if self.completion.is_none() {
            self.completion = match &event {
                ExecEvent::Exited { code } => {
                    let expired = self
                        .timeout
                        .as_ref()
                        .filter(|timeout| timeout.expired.load(Ordering::Acquire));
                    Some(match expired {
                        Some(timeout) => ExecCompletion::TimedOut(timeout.duration),
                        None => ExecCompletion::Exited(ExitStatus {
                            code: *code,
                            success: *code == 0,
                        }),
                    })
                }
                ExecEvent::Failed(failure) => Some(ExecCompletion::Failed(failure.clone())),
                _ => None,
            };
        }
        Some(event)
    }

    /// Take the stdin sink (if `StdinMode::Pipe` was used).
    ///
    /// Returns `None` if stdin was not piped or was already taken.
    pub fn take_stdin(&mut self) -> Option<ExecSink> {
        self.stdin.take()
    }

    /// Wait for the command to complete and return the exit status.
    ///
    /// Returns `ExecTimeout` after the process exits following its configured deadline.
    /// Cancelling this wait does not cancel the deadline. Failure to deliver termination
    /// is reported separately, without claiming that the process exited.
    /// Once observed through `wait`, `collect`, or `recv`, the terminal outcome is
    /// retained: later waits return it without rerunning the command or replaying output.
    pub async fn wait(&mut self) -> MicrosandboxResult<ExitStatus> {
        loop {
            if let Some(completion) = &self.completion {
                return completion.result();
            }
            if self.recv().await.is_none() {
                // EOF or lost observation does not confirm command completion.
                return Err(self.incomplete_error());
            }
        }
    }

    /// Wait for completion and collect all stdout/stderr.
    ///
    /// Uses the same timeout and termination-confirmation behavior as [`Self::wait`].
    /// Records completion for later waits, but does not retain or replay output.
    pub async fn collect(&mut self) -> MicrosandboxResult<ExecOutput> {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code: Option<i32> = None;

        while let Some(event) = self.recv().await {
            match event {
                ExecEvent::Started { pid: _ } => {}
                ExecEvent::Stdout(data) => {
                    stdout.extend_from_slice(&data);
                }
                ExecEvent::Stderr(data) => {
                    stderr.extend_from_slice(&data);
                }
                ExecEvent::Exited { code } => {
                    self.check_timeout()?;
                    exit_code = Some(code);
                    break;
                }
                ExecEvent::Failed(payload) => {
                    return Err(crate::MicrosandboxError::ExecFailed(payload));
                }
                ExecEvent::StdinError(_) => {}
            }
        }

        let code = exit_code.ok_or_else(|| self.incomplete_error())?;

        Ok(ExecOutput {
            status: ExitStatus {
                code,
                success: code == 0,
            },
            stdout: Bytes::from(stdout),
            stderr: Bytes::from(stderr),
        })
    }

    /// Send a Unix signal (e.g., `libc::SIGTERM`, `libc::SIGINT`) to the
    /// running process inside the guest.
    pub async fn signal(&self, signal: i32) -> MicrosandboxResult<()> {
        self.control().signal(signal).await
    }

    /// Send SIGKILL to the running process.
    pub async fn kill(&self) -> MicrosandboxResult<()> {
        self.control().kill().await
    }

    /// Resize the PTY for this session.
    pub async fn resize(&self, rows: u16, cols: u16) -> MicrosandboxResult<()> {
        self.control().resize(rows, cols).await
    }

    fn check_timeout(&self) -> MicrosandboxResult<()> {
        if let Some(timeout) = &self.timeout
            && timeout.expired.load(Ordering::Acquire)
        {
            return Err(crate::MicrosandboxError::ExecTimeout(timeout.duration));
        }
        Ok(())
    }

    fn incomplete_error(&self) -> crate::MicrosandboxError {
        let failure = self
            .timeout
            .as_ref()
            .and_then(|timeout| timeout.failure.lock().unwrap().clone());
        crate::MicrosandboxError::Runtime(
            failure.unwrap_or_else(|| "exec session ended without exit event".into()),
        )
    }
}

impl ExecControl {
    /// Get the execution session ID.
    pub fn id(&self) -> String {
        self.id.to_string()
    }

    /// Send a Unix signal (e.g., `libc::SIGTERM`, `libc::SIGINT`) to the
    /// running process inside the guest.
    pub async fn signal(&self, signal: i32) -> MicrosandboxResult<()> {
        if !self.try_signal(signal).await? {
            return Err(crate::MicrosandboxError::Runtime(
                "exec session already ended".into(),
            ));
        }
        Ok(())
    }

    /// Best-effort signal delivery that returns `Ok(false)` when the exec
    /// session has already ended and released its connection.
    pub(crate) async fn try_signal(&self, signal: i32) -> MicrosandboxResult<bool> {
        let Some(client) = self.client.get() else {
            return Ok(false);
        };
        let payload = ExecSignal { signal };
        client
            .send(self.id, MessageType::ExecSignal, &payload)
            .await?;
        Ok(true)
    }

    /// Send SIGKILL to the running process.
    pub async fn kill(&self) -> MicrosandboxResult<()> {
        self.signal(9).await
    }

    /// Resize the PTY for this session.
    pub async fn resize(&self, rows: u16, cols: u16) -> MicrosandboxResult<()> {
        if !self.try_resize(rows, cols).await? {
            return Err(crate::MicrosandboxError::Runtime(
                "exec session already ended".into(),
            ));
        }
        Ok(())
    }

    /// Best-effort PTY resize that returns `Ok(false)` when the exec session
    /// has already ended and released its connection.
    pub(crate) async fn try_resize(&self, rows: u16, cols: u16) -> MicrosandboxResult<bool> {
        let Some(client) = self.client.get() else {
            return Ok(false);
        };
        let payload = ExecResize { rows, cols };
        client
            .send(self.id, MessageType::ExecResize, &payload)
            .await?;
        Ok(true)
    }
}

impl ExecSink {
    /// Create a new stdin sink.
    fn new(id: u32, client: SessionConnection, window: Option<Arc<InputWindow>>) -> Self {
        Self {
            id,
            client,
            window,
            write_lock: tokio::sync::Mutex::new(false),
        }
    }

    /// Write data to the process's stdin, waiting until all bytes have been sent.
    /// Empty data is a no-op, never EOF. Call [`close`](Self::close) when done writing; in pipe
    /// mode it sends EOF.
    /// A cancelled write may have queued a prefix that is still delivered.
    pub async fn write(&self, data: impl AsRef<[u8]>) -> MicrosandboxResult<()> {
        let data = data.as_ref();
        if data.is_empty() {
            return Ok(());
        }

        // Serialize chunks so concurrent writes and EOF keep their original operation order.
        let closed = self.write_lock.lock().await;
        if *closed {
            return Err(crate::MicrosandboxError::Runtime(
                "execution stdin closed".into(),
            ));
        }
        if let Some(window) = &self.window {
            window.wait_started().await?;
        }

        let client = self
            .client
            .get()
            .ok_or_else(|| crate::MicrosandboxError::Runtime("execution stdin closed".into()))?;

        if let Some(window) = &self.window {
            window.send(&client, self.id, data).await?;
            return Ok(());
        }

        client
            .send(
                self.id,
                MessageType::ExecStdin,
                &ExecStdin {
                    data: data.to_vec(),
                },
            )
            .await?;
        Ok(())
    }

    /// Close stdin (sends EOF to the process).
    /// Waits for any current write to finish. Cancel a blocked write first if the process
    /// is not consuming input; any prefix already sent may still arrive before EOF.
    pub async fn close(&self) -> MicrosandboxResult<()> {
        let mut closed = self.write_lock.lock().await;
        if *closed {
            return Ok(());
        }
        if self.client.get().is_none() {
            *closed = true;
            return Ok(());
        }
        if let Some(window) = &self.window {
            window.wait_started().await?;
        }
        let Some(client) = self.client.get() else {
            *closed = true;
            return Ok(());
        };

        // An empty frame is the protocol's EOF marker.
        client
            .send_and_commit(
                self.id,
                MessageType::ExecStdin,
                &ExecStdin { data: Vec::new() },
                || *closed = true,
            )
            .await?;
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Validates every per-exec environment variable pair.
pub(crate) fn validate_exec_env(env: &[EnvVar]) -> MicrosandboxResult<()> {
    for var in env {
        crate::sandbox::init::validate_env_pair("exec env", &var.key, &var.value)?;
    }
    Ok(())
}

/// Validates that every rlimit has `soft <= hard`.
pub(crate) fn validate_rlimits(rlimits: &[Rlimit]) -> MicrosandboxResult<()> {
    for rlimit in rlimits {
        if rlimit.soft > rlimit.hard {
            return Err(crate::MicrosandboxError::InvalidConfig(format!(
                "rlimit {}: soft ({}) must not exceed hard ({})",
                rlimit.resource.as_str(),
                rlimit.soft,
                rlimit.hard
            )));
        }
    }
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Module: agent (backend-agnostic ops driven over an agent connection)
//--------------------------------------------------------------------------------------------------

pub(crate) mod agent {
    //! Local exec dispatch keyed by `(sandbox_name, cmd, opts)`.
    //!
    //! Opens a fresh agent UDS each call (option A in the parity plan).
    //!
    //! On cloud, a remote context may give a call an idle connection kept open after an earlier
    //! call finished. The call still has that connection to itself.

    use std::{sync::Arc, time::Duration};

    use bytes::Bytes;
    use microsandbox_protocol::{
        exec::{
            EXEC_OUTPUT_EVENT_OVERHEAD, ExecExited, ExecFailed, ExecFailureKind, ExecSignal,
            ExecStarted, ExecStderr, ExecStdinAck, ExecStdout,
        },
        message::{Message, MessageType},
    };
    use tokio::{
        sync::{mpsc, watch},
        task::JoinHandle,
        time::Instant,
    };

    #[cfg(feature = "ssh")]
    use crate::agent::AgentClient;
    use crate::{
        MicrosandboxError, MicrosandboxResult,
        agent::{AGENT_CONNECT_TIMEOUT, AgentConnection},
        sandbox::SandboxConfig,
    };

    use super::{
        ExecEvent, ExecHandle, ExecOptions, ExecOutput, ExecSink, ExitStatus, SessionConnection,
        StdinMode, StreamTimeout, WeakSessionConnection,
        io::{self, EventReceiver},
    };

    pub(crate) async fn exec_stream(
        backend: &dyn crate::context::Context,
        name: &str,
        config: &SandboxConfig,
        cmd: String,
        opts: ExecOptions,
    ) -> MicrosandboxResult<ExecHandle> {
        exec_stream_with_pty_size(backend, name, config, cmd, opts, 24, 80).await
    }

    pub(crate) struct ExecSessionSpec {
        pub(crate) cmd: String,
        pub(crate) opts: ExecOptions,
        pub(crate) size: (u16, u16),
        pub(crate) explicit_argv: bool,
    }

    pub(crate) async fn exec_stream_with_pty_size(
        backend: &dyn crate::context::Context,
        name: &str,
        config: &SandboxConfig,
        cmd: String,
        opts: ExecOptions,
        rows: u16,
        cols: u16,
    ) -> MicrosandboxResult<ExecHandle> {
        let client = backend.dial_agent(name, AGENT_CONNECT_TIMEOUT).await?;
        exec_stream_on_connection(
            AgentConnection::fresh(client),
            name,
            config,
            ExecSessionSpec {
                cmd,
                opts,
                size: (rows, cols),
                explicit_argv: true,
            },
        )
        .await
    }

    #[cfg(feature = "ssh")]
    pub(crate) async fn exec_stream_on_client(
        client: Arc<AgentClient>,
        name: &str,
        config: &SandboxConfig,
        spec: ExecSessionSpec,
    ) -> MicrosandboxResult<ExecHandle> {
        exec_stream_on_connection(AgentConnection::shared(client), name, config, spec).await
    }

    pub(crate) async fn exec_stream_on_connection(
        connection: AgentConnection,
        name: &str,
        config: &SandboxConfig,
        spec: ExecSessionSpec,
    ) -> MicrosandboxResult<ExecHandle> {
        start_session(connection, name, config, spec).await
    }

    async fn start_session(
        connection: AgentConnection,
        name: &str,
        config: &SandboxConfig,
        spec: ExecSessionSpec,
    ) -> MicrosandboxResult<ExecHandle> {
        let ExecSessionSpec {
            cmd,
            opts,
            size,
            explicit_argv,
        } = spec;
        super::validate_exec_env(&opts.env)?;
        let client = Arc::new(connection);
        let (rows, cols) = size;
        let policy = client.ready()?.exec_limits;

        if let Some(policy) = policy {
            policy
                .validate()
                .map_err(|error| MicrosandboxError::Runtime(error.into()))?;
        }

        let controlled = policy.is_some() && client.supports(MessageType::ExecOutputAck);
        if !controlled {
            tracing::warn!(
                sandbox = %name,
                "guest does not support exec output backpressure; \
                retaining legacy unbounded buffering"
            );
        }

        let ExecOptions {
            args,
            cwd,
            user,
            env,
            rlimits,
            tty,
            stdin: stdin_mode,
            timeout,
        } = opts;

        // Validate before dispatch. Count execution time from request dispatch, but never
        // signal a pre-start correlation: older agents also require ExecStarted first.
        let deadline = timeout
            .map(|duration| {
                Instant::now().checked_add(duration).ok_or_else(|| {
                    MicrosandboxError::InvalidConfig(
                        "execution timeout exceeds the supported duration range".into(),
                    )
                })
            })
            .transpose()?;
        let timeout = timeout.map(|duration| {
            Arc::new(StreamTimeout {
                duration,
                expired: super::AtomicBool::new(false),
                failure: super::Mutex::new(None),
            })
        });

        tracing::debug!(
            sandbox = %name,
            cmd = %cmd,
            args = ?args,
            cwd = ?cwd,
            tty,
            "exec_stream"
        );

        let req = crate::sandbox::build_exec_request_from_spec(crate::sandbox::ExecRequestSpec {
            config,
            cmd,
            args,
            cwd,
            user,
            env: &env,
            rlimits: &rlimits,
            tty,
            rows,
            cols,
        });
        let input_window = policy.filter(|_| controlled).map(|policy| {
            io::InputWindow::new(policy.input_limit, policy.stdin_chunk_size as usize)
        });
        let (id, rx) = client.stream_exec(&req, &env, explicit_argv).await?;
        let session = SessionConnection::from_arc(client);

        let stdin = match &stdin_mode {
            StdinMode::Pipe => Some(ExecSink::new(id, session.clone(), input_window.clone())),
            _ => None,
        };

        let finite_input = match stdin_mode {
            // A pipe with no caller-owned writer still needs an explicit guest EOF.
            // PTYs have no independent stdin half; retain their existing terminal semantics.
            StdinMode::Null if !tty => Some(Vec::new()),
            StdinMode::Bytes(data) => Some(data),
            _ => None,
        };
        let feeder = finite_input.map(|data| {
            let sink = ExecSink::new(id, session.clone(), input_window.clone());

            tokio::spawn(async move {
                if !data.is_empty() {
                    let _ = sink.write(data).await;
                }
                let _ = sink.close().await;
            })
        });

        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let (event_rx, acknowledgements) = EventReceiver::new(event_rx, controlled);
        tokio::spawn(event_mapper_task(
            rx,
            event_tx,
            deadline.zip(timeout.clone()),
            session.downgrade(),
            id,
            acknowledgements,
            input_window,
            feeder,
        ));

        Ok(ExecHandle::new(id, event_rx, stdin, session, timeout))
    }

    pub(crate) async fn exec(
        backend: &dyn crate::context::Context,
        name: &str,
        config: &SandboxConfig,
        cmd: String,
        mut opts: ExecOptions,
    ) -> MicrosandboxResult<ExecOutput> {
        // Buffered exec keeps its existing deadline and error contract. Do not start a
        // second timer in its underlying streaming session.
        let timeout_duration = opts.timeout.take();
        let handle = exec_stream(backend, name, config, cmd, opts).await?;
        collect_buffered(handle, timeout_duration).await
    }

    pub(crate) async fn collect_buffered(
        mut handle: ExecHandle,
        timeout_duration: Option<Duration>,
    ) -> MicrosandboxResult<ExecOutput> {
        match timeout_duration {
            Some(duration) => match tokio::time::timeout(duration, handle.collect()).await {
                Ok(result) => result,
                Err(_) => {
                    let _ = handle.kill().await;
                    let _ =
                        tokio::time::timeout(std::time::Duration::from_secs(5), handle.collect())
                            .await;
                    Err(MicrosandboxError::ExecTimeout(duration))
                }
            },
            None => handle.collect().await,
        }
    }

    /// Background task that converts raw protocol messages into [`ExecEvent`]s.
    ///
    /// `feeder` is the task writing input the caller supplied up front, when there was any. It
    /// holds the session's connection, so on a connection that goes back to a pool the pump
    /// stops it once the guest ends the session.
    #[allow(clippy::too_many_arguments)]
    async fn event_mapper_task(
        mut rx: mpsc::Receiver<Message>,
        tx: mpsc::UnboundedSender<ExecEvent>,
        timeout: Option<(Instant, Arc<StreamTimeout>)>,
        client: WeakSessionConnection,
        id: u32,
        acknowledgements: Option<io::OutputAcknowledgements>,
        input_window: Option<Arc<io::InputWindow>>,
        feeder: Option<JoinHandle<()>>,
    ) {
        let policy = client
            .upgrade()
            .and_then(|client| client.ready().ok())
            .and_then(|ready| ready.exec_limits);

        let mut output_sent = 0_u64;
        let discarded = acknowledgements
            .as_ref()
            .map(|acknowledgements| acknowledgements.consumed.clone());
        let acknowledgement_client = client.clone();
        let acknowledgement = async move {
            match acknowledgements {
                Some(acknowledgements) => {
                    acknowledgements
                        .run(|acknowledgement| {
                            let client = acknowledgement_client.clone();
                            async move {
                                let client = client.upgrade().ok_or("exec connection closed")?;
                                client
                                    .send(id, MessageType::ExecOutputAck, &acknowledgement)
                                    .await
                                    .map_err(|error| error.to_string())
                            }
                        })
                        .await
                }
                None => std::future::pending().await,
            }
        };

        let worker = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(acknowledgement));
        let acknowledging = worker.abort_handle();
        let acknowledgement = async move { worker.await.map_err(|error| error.to_string())? };
        tokio::pin!(acknowledgement);

        let (started_tx, started_rx) = watch::channel(false);
        let monitor = async {
            let Some((deadline, state)) = &timeout else {
                return std::future::pending::<Result<(), String>>().await;
            };
            enforce_deadline(*deadline, started_rx, state, async {
                let client = client
                    .upgrade()
                    .ok_or("exec connection closed before timeout termination")?;
                client
                    .send(id, MessageType::ExecSignal, &ExecSignal { signal: 9 })
                    .await
                    .map_err(|error| error.to_string())
            })
            .await
        };
        let mut monitor = Some(Box::pin(monitor));
        let mut acknowledgement_completed = false;
        let mut reader_closed = false;
        let mut ended = None;
        loop {
            let msg = tokio::select! {
                // Preserve completion while a retained stdin/control handle owns the connection.
                _ = tx.closed(), if !reader_closed => {
                    reader_closed = true;
                    continue;
                },

                result = &mut acknowledgement => {
                    acknowledgement_completed = true;
                    if let Err(error) = result
                        && !tx.is_closed()
                    {
                        tracing::warn!(%error, "exec output acknowledgement delivery failed");
                    }
                    break;
                }

                result = async { monitor.as_mut().expect("active deadline").await }, if monitor.is_some() => {
                    monitor = None;

                    if let Err(error) = result {
                        let diagnostic = format!("exec timeout termination failed; process exit is unconfirmed: {error}");
                        if let Some((_, state)) = &timeout {
                            *state.failure.lock().unwrap() = Some(diagnostic.clone());
                        }
                        tracing::warn!(%diagnostic);
                        break;
                    }
                    continue;
                }
                msg = rx.recv() => match msg { Some(msg) => msg, None => break },
            };

            let event = match msg.t {
                MessageType::ExecStdinAck => {
                    if let Some(window) = &input_window {
                        match msg.payload::<ExecStdinAck>() {
                            Ok(acknowledgement) if window.acknowledge(acknowledgement.consumed) => {
                            }
                            _ => {
                                tracing::warn!("invalid execution stdin acknowledgement");
                                if let Some(client) = client.upgrade() {
                                    client.abort().await;
                                }
                                break;
                            }
                        }
                    }

                    continue;
                }
                MessageType::ExecStarted => match msg.payload::<ExecStarted>() {
                    Ok(started) => {
                        started_tx.send_replace(true);
                        if let Some(window) = &input_window {
                            window.mark_started();
                        }

                        ExecEvent::Started { pid: started.pid }
                    }
                    Err(_) => continue,
                },
                MessageType::ExecStdout => match msg.payload::<ExecStdout>() {
                    Ok(out) => ExecEvent::Stdout(Bytes::from(out.data)),
                    Err(_) => continue,
                },
                MessageType::ExecStderr => match msg.payload::<ExecStderr>() {
                    Ok(err) => ExecEvent::Stderr(Bytes::from(err.data)),
                    Err(_) => continue,
                },
                MessageType::ExecExited => {
                    ended = msg
                        .payload::<ExecExited>()
                        .ok()
                        .map(|exited| ExecEvent::Exited { code: exited.code });
                    break;
                }
                MessageType::ExecFailed => {
                    ended = msg.payload::<ExecFailed>().ok().map(ExecEvent::Failed);
                    break;
                }
                MessageType::ExecStdinError => {
                    if let Some(window) = &input_window {
                        window.close();
                    }
                    match msg.payload::<microsandbox_protocol::exec::ExecStdinError>() {
                        Ok(payload) => ExecEvent::StdinError(payload),
                        Err(_) => continue,
                    }
                }
                _ => continue,
            };

            if let (Some(policy), Some(consumed)) = (policy, discarded.as_ref())
                && let ExecEvent::Stdout(data) | ExecEvent::Stderr(data) = &event
            {
                let sent = output_sent
                    .checked_add(data.len() as u64 + u64::from(EXEC_OUTPUT_EVENT_OVERHEAD));
                if data.len() > policy.output_chunk_size as usize
                    || sent.is_none_or(|sent| {
                        sent.saturating_sub(consumed.borrow().consumed)
                            > u64::from(policy.output_limit)
                    })
                {
                    let _ = tx.send(ExecEvent::Failed(ExecFailed {
                        kind: ExecFailureKind::Other,
                        errno: None,
                        errno_name: None,
                        message: "guest output exceeds the advertised execution policy".into(),
                        stage: Some("protocol".into()),
                    }));

                    if let Some(client) = client.upgrade() {
                        client.abort().await;
                    }

                    break;
                }
                output_sent = sent.unwrap();
            }

            if let Err(error) = tx.send(event)
                && let Some(consumed) = &discarded
            {
                io::consume(consumed, &error.0);
            }
        }

        // Drop any pending deadline future and stop helper tasks before taking the
        // shared connection slot so no background task holds an extra strong reference.
        drop(monitor);
        if !acknowledgement_completed {
            acknowledging.abort();
            let _ = acknowledgement.await;
        }
        if let Some(feeder) = feeder {
            feeder.abort();
            let _ = feeder.await;
        }

        if let Some(event) = ended {
            // Release the shared connection slot before notifying the caller, so a pooled
            // connection returns immediately even when GC-managed bindings retain
            // ExecHandle, ExecControl, or ExecSink after the command ends.
            if let Some(connection) = client.take_and_finish() {
                drop(connection);
            }

            let _ = tx.send(event);
        } else {
            drop(client.take());
        }

        if let Some(window) = input_window {
            window.close();
        }
    }

    async fn enforce_deadline(
        deadline: Instant,
        mut started: watch::Receiver<bool>,
        state: &StreamTimeout,
        signal: impl std::future::Future<Output = Result<(), String>>,
    ) -> Result<(), String> {
        tokio::time::sleep_until(deadline).await;
        started
            .wait_for(|started| *started)
            .await
            .map_err(|_| "exec ended before startup acknowledgement")?;
        state.expired.store(true, super::Ordering::Release);
        // Older transports may block a signal behind input. Bound delivery instead of
        // hanging the caller or falsely claiming that the guest has exited.
        tokio::time::timeout(Duration::from_secs(5), signal)
            .await
            .map_err(|_| "signal delivery did not complete within five seconds".to_owned())?
    }

    // Re-export so backend trait impl can also use ExitStatus for typing.
    #[allow(dead_code)]
    pub(crate) fn _exit_status(code: i32) -> ExitStatus {
        ExitStatus {
            code,
            success: code == 0,
        }
    }

    //--------------------------------------------------------------------------------------------------
    // Tests
    //--------------------------------------------------------------------------------------------------

    #[cfg(test)]
    mod tests {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicBool, Ordering};

        use super::*;
        use crate::{
            agent::AgentClient,
            sandbox::exec::{ExecOptionsBuilder, Rlimit, RlimitResource},
            test_support::{expect_closed, expect_silence, pooled_agent_connection},
        };
        use microsandbox_protocol::{codec, core::Ready, message::PROTOCOL_VERSION};

        const TEST_INPUT_LIMIT: u32 = 64 * 1024;

        async fn flow_test_client() -> (Arc<AgentConnection>, tokio::io::DuplexStream) {
            flow_test_client_with_version(PROTOCOL_VERSION).await
        }

        async fn flow_test_client_with_version(
            version: u8,
        ) -> (Arc<AgentConnection>, tokio::io::DuplexStream) {
            use tokio::io::AsyncWriteExt;

            let (host, mut peer) = tokio::io::duplex(1024);
            let connect = AgentClient::connect_stream_with_timeout(host, Duration::from_secs(3));
            let handshake = async {
                peer.write_all(&1u32.to_be_bytes()).await.unwrap();
                peer.write_all(&1024u32.to_be_bytes()).await.unwrap();
                let mut ready =
                    Message::with_payload(MessageType::Ready, 0, &Ready::default()).unwrap();
                ready.v = version;
                codec::write_message(&mut peer, &ready).await.unwrap();
                peer
            };
            let (client, peer) = tokio::join!(connect, handshake);
            (Arc::new(AgentConnection::fresh(client.unwrap())), peer)
        }

        async fn completion_handle(
            timeout: Option<Arc<StreamTimeout>>,
        ) -> (
            ExecHandle,
            mpsc::UnboundedSender<ExecEvent>,
            tokio::io::DuplexStream,
        ) {
            let (client, peer) = flow_test_client().await;
            let (sender, receiver) = mpsc::unbounded_channel();
            let (events, _) = EventReceiver::new(receiver, false);
            (
                ExecHandle::new(
                    77,
                    events,
                    None,
                    SessionConnection::from_arc(client),
                    timeout,
                ),
                sender,
                peer,
            )
        }

        #[test]
        fn rlimits_appends_in_order_and_build_rejects_inverted_range() {
            let options = ExecOptionsBuilder::default()
                .rlimits([
                    Rlimit {
                        resource: RlimitResource::Nofile,
                        soft: 64,
                        hard: 128,
                    },
                    Rlimit {
                        resource: RlimitResource::Core,
                        soft: 0,
                        hard: 0,
                    },
                ])
                .build()
                .unwrap();

            assert_eq!(options.rlimits.len(), 2);
            assert_eq!(options.rlimits[0].resource, RlimitResource::Nofile);
            assert_eq!(options.rlimits[0].soft, 64);
            assert_eq!(options.rlimits[0].hard, 128);
            assert_eq!(options.rlimits[1].resource, RlimitResource::Core);
            assert_eq!(options.rlimits[1].soft, 0);
            assert_eq!(options.rlimits[1].hard, 0);

            let inverted = ExecOptionsBuilder::default()
                .rlimits([Rlimit {
                    resource: RlimitResource::Nofile,
                    soft: 9,
                    hard: 8,
                }])
                .build();
            assert!(inverted.is_err());
        }

        #[tokio::test]
        async fn completion_wait_is_repeatable_including_nonzero_exit() {
            for code in [0, 17] {
                let (mut handle, sender, _peer) = completion_handle(None).await;
                sender
                    .send(ExecEvent::Stdout(Bytes::from_static(b"discarded")))
                    .unwrap();
                sender.send(ExecEvent::Exited { code }).unwrap();
                let first = handle.wait().await.unwrap();
                // Keep the sender open: subsequent waits must not await another event.
                let second = tokio::time::timeout(Duration::from_secs(1), handle.wait())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(first.code, code);
                assert_eq!(second.code, first.code);
                assert_eq!(second.success, code == 0);
                drop(sender);
                assert!(handle.recv().await.is_none());
            }
        }

        #[tokio::test]
        async fn completion_collect_then_wait_preserves_bytes_without_replay() {
            let (mut handle, sender, _peer) = completion_handle(None).await;
            sender
                .send(ExecEvent::Stdout(Bytes::from_static(b"\xff\0out")))
                .unwrap();
            sender
                .send(ExecEvent::Stderr(Bytes::from_static(b"\xfe\0err")))
                .unwrap();
            sender.send(ExecEvent::Exited { code: 3 }).unwrap();
            drop(sender);
            let output = handle.collect().await.unwrap();
            assert_eq!(output.stdout_bytes().as_ref(), b"\xff\0out");
            assert_eq!(output.stderr_bytes().as_ref(), b"\xfe\0err");
            assert_eq!(handle.wait().await.unwrap().code, output.status().code);
            assert!(handle.recv().await.is_none());
        }

        #[tokio::test]
        async fn completion_received_exit_is_available_to_wait() {
            let (mut handle, sender, _peer) = completion_handle(None).await;
            sender.send(ExecEvent::Exited { code: 4 }).unwrap();
            assert!(matches!(
                handle.recv().await,
                Some(ExecEvent::Exited { code: 4 })
            ));
            assert_eq!(handle.wait().await.unwrap().code, 4);
            assert_eq!(handle.wait().await.unwrap().code, 4);
        }

        #[tokio::test]
        async fn completion_failure_is_retained_through_each_observer() {
            for observer in 0..3 {
                let (mut handle, sender, _peer) = completion_handle(None).await;
                sender
                    .send(ExecEvent::Failed(ExecFailed {
                        kind: ExecFailureKind::NotFound,
                        errno: Some(2),
                        errno_name: Some("ENOENT".to_owned()),
                        message: "command missing".to_owned(),
                        stage: Some("spawn".to_owned()),
                    }))
                    .unwrap();
                match observer {
                    0 => {
                        assert!(handle.wait().await.is_err());
                    }
                    1 => {
                        assert!(handle.collect().await.is_err());
                    }
                    _ => {
                        assert!(matches!(handle.recv().await, Some(ExecEvent::Failed(_))));
                    }
                }
                for _ in 0..2 {
                    let MicrosandboxError::ExecFailed(failure) = handle.wait().await.unwrap_err()
                    else {
                        panic!("expected retained execution failure");
                    };
                    assert_eq!(failure.kind, ExecFailureKind::NotFound);
                    assert_eq!(failure.errno, Some(2));
                    assert_eq!(failure.errno_name.as_deref(), Some("ENOENT"));
                    assert_eq!(failure.message, "command missing");
                    assert_eq!(failure.stage.as_deref(), Some("spawn"));
                }
            }
        }

        #[tokio::test]
        async fn completion_confirmed_timeout_is_retained() {
            for observer in 0..3 {
                let timeout = Arc::new(state());
                timeout.expired.store(true, Ordering::Release);
                let (mut handle, sender, _peer) = completion_handle(Some(timeout)).await;
                sender.send(ExecEvent::Exited { code: 143 }).unwrap();
                match observer {
                    0 => {
                        assert!(handle.wait().await.is_err());
                    }
                    1 => {
                        assert!(handle.collect().await.is_err());
                    }
                    _ => {
                        assert!(matches!(
                            handle.recv().await,
                            Some(ExecEvent::Exited { code: 143 })
                        ));
                    }
                }
                for _ in 0..2 {
                    assert!(
                        matches!(handle.wait().await, Err(MicrosandboxError::ExecTimeout(duration)) if duration == Duration::from_secs(1))
                    );
                }
            }
        }

        #[tokio::test]
        async fn completion_cancelled_observer_does_not_finish_execution() {
            let (mut handle, sender, _peer) = completion_handle(None).await;
            assert!(
                tokio::time::timeout(Duration::from_millis(10), handle.wait())
                    .await
                    .is_err()
            );
            assert!(handle.completion.is_none());
            sender.send(ExecEvent::Exited { code: 0 }).unwrap();
            assert!(handle.wait().await.unwrap().success);
        }

        #[tokio::test]
        async fn completion_lost_transport_or_signal_failure_is_not_terminal() {
            for signal_failed in [false, true] {
                let timeout = Arc::new(state());
                if signal_failed {
                    timeout.expired.store(true, Ordering::Release);
                    *timeout.failure.lock().unwrap() = Some("signal delivery failed".to_owned());
                }
                let (mut handle, sender, _peer) = completion_handle(Some(timeout)).await;
                drop(sender);
                for _ in 0..2 {
                    assert!(matches!(
                        handle.wait().await,
                        Err(MicrosandboxError::Runtime(_))
                    ));
                    assert!(handle.completion.is_none());
                }
            }
        }

        #[tokio::test]
        async fn stdin_allowance_preserves_control_progress_and_eof_order() {
            use microsandbox_protocol::{
                codec,
                exec::{ExecOutputAck, ExecStdin},
            };
            for chunk_size in [1024, 16384, 65536] {
                let (client, mut peer) = flow_test_client().await;
                let window = super::super::io::InputWindow::new(TEST_INPUT_LIMIT, chunk_size);
                window.mark_started();
                let sink = ExecSink::new(
                    77,
                    SessionConnection::from_arc(client.clone()),
                    Some(window.clone()),
                );
                let total = 2 * TEST_INPUT_LIMIT as usize + 3;
                let writer = async {
                    sink.write(vec![7; total]).await.unwrap();
                    sink.close().await.unwrap();
                };
                let reader = async {
                    let mut received = 0;
                    let allowance = TEST_INPUT_LIMIT as usize;
                    while received < allowance {
                        let msg = codec::read_message(&mut peer).await.unwrap();
                        assert_eq!(msg.t, MessageType::ExecStdin);
                        let data = msg.payload::<ExecStdin>().unwrap().data;
                        assert!(!data.is_empty());
                        assert!(data.len() <= chunk_size);
                        assert!(data.iter().all(|byte| *byte == 7));
                        received += data.len();
                    }
                    assert_eq!(received, allowance);
                    assert!(
                        tokio::time::timeout(
                            Duration::from_millis(20),
                            codec::read_message(&mut peer)
                        )
                        .await
                        .is_err(),
                        "stdin must wait until the guest acknowledges consumed bytes"
                    );

                    // Control traffic must pass while stdin is waiting for guest acknowledgement.
                    let (sent, message) = tokio::join!(
                        client.send(
                            77,
                            MessageType::ExecOutputAck,
                            &ExecOutputAck { consumed: 256 }
                        ),
                        codec::read_message(&mut peer),
                    );
                    sent.unwrap();
                    assert_eq!(message.unwrap().t, MessageType::ExecOutputAck);
                    assert!(window.acknowledge(received as u64));

                    loop {
                        let msg = codec::read_message(&mut peer).await.unwrap();
                        assert_eq!(msg.t, MessageType::ExecStdin);
                        let data = msg.payload::<ExecStdin>().unwrap().data;
                        if data.is_empty() {
                            break;
                        }
                        assert!(data.iter().all(|byte| *byte == 7));
                        received += data.len();
                        assert!(window.acknowledge(received as u64));
                    }
                    assert_eq!(received, total, "EOF must follow every byte");
                };
                tokio::time::timeout(Duration::from_secs(10), async {
                    tokio::join!(writer, reader);
                })
                .await
                .unwrap();
            }
        }

        #[tokio::test]
        async fn empty_stdin_write_does_not_send_eof() {
            use microsandbox_protocol::exec::ExecStdin;

            for controlled in [false, true] {
                let (client, mut peer) = flow_test_client().await;
                let window = controlled.then(|| {
                    let window = super::super::io::InputWindow::new(TEST_INPUT_LIMIT, 16384);
                    window.mark_started();
                    window
                });
                let sink = ExecSink::new(77, SessionConnection::from_arc(client), window);

                sink.write(b"aaaaa").await.unwrap();
                sink.write(b"").await.unwrap();
                sink.write(b"bbbbb").await.unwrap();
                sink.close().await.unwrap();

                let mut frames = Vec::new();
                for _ in 0..3 {
                    let msg = codec::read_message(&mut peer).await.unwrap();
                    assert_eq!(msg.id, 77);
                    frames.push(msg.payload::<ExecStdin>().unwrap().data);
                }
                assert_eq!(frames, [b"aaaaa".to_vec(), b"bbbbb".to_vec(), Vec::new()]);

                sink.write(b"").await.unwrap();
                assert!(sink.write(b"after EOF").await.is_err());
                sink.close().await.unwrap();
                assert!(
                    tokio::time::timeout(Duration::from_millis(20), codec::read_message(&mut peer))
                        .await
                        .is_err(),
                    "only the first close may send EOF"
                );
            }
        }

        #[tokio::test]
        async fn closing_stdin_wakes_waiting_writes() {
            use microsandbox_protocol::{codec, exec::ExecStdin};
            for started in [false, true] {
                let (client, mut peer) = flow_test_client().await;
                let window = super::super::io::InputWindow::new(TEST_INPUT_LIMIT, 16 * 1024);
                if started {
                    window.mark_started();
                }
                let sink = ExecSink::new(
                    77,
                    SessionConnection::from_arc(client),
                    Some(window.clone()),
                );
                let writer = async {
                    assert!(sink.write(vec![1; 256 * 1024]).await.is_err());
                };
                let reader = async {
                    for _ in 0..if started { 4 } else { 0 } {
                        let msg = codec::read_message(&mut peer).await.unwrap();
                        assert!(!msg.payload::<ExecStdin>().unwrap().data.is_empty());
                    }
                    window.close();
                };
                tokio::time::timeout(Duration::from_secs(3), async {
                    tokio::join!(writer, reader);
                })
                .await
                .expect("closed stdin must wake queued and in-flight writes");
            }
        }

        #[tokio::test]
        async fn cancelling_admitted_eof_keeps_stdin_closed() {
            use microsandbox_protocol::exec::ExecStdin;
            use std::future::{Future, poll_fn};
            use std::task::Poll;

            for controlled in [false, true] {
                let (client, mut peer) = flow_test_client().await;
                let window = controlled.then(|| {
                    let window = super::super::io::InputWindow::new(TEST_INPUT_LIMIT, 16384);
                    window.mark_started();
                    window
                });
                let sink = ExecSink::new(77, SessionConnection::from_arc(client.clone()), window);
                let mut close = Box::pin(sink.close());
                // Queue EOF without yielding to the socket writer, then cancel its caller while
                // the accepted frame still waits for physical delivery.
                poll_fn(|cx| {
                    assert!(close.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
                drop(close);

                let mut write = Box::pin(sink.write(b"after EOF"));
                poll_fn(|cx| {
                    assert!(
                        matches!(write.as_mut().poll(cx), Poll::Ready(Err(_))),
                        "an admitted EOF must reject subsequent writes even if close was cancelled"
                    );
                    Poll::Ready(())
                })
                .await;
                sink.close().await.unwrap();
                let eof = codec::read_message(&mut peer).await.unwrap();
                assert_eq!(eof.id, 77);
                assert!(eof.payload::<ExecStdin>().unwrap().data.is_empty());
            }
        }

        #[tokio::test]
        async fn cancelled_stdin_respects_transport_admission() {
            use microsandbox_protocol::exec::ExecStdin;
            use std::future::{Future, poll_fn};
            use std::task::Poll;

            for limit in [16 * 1024, 32 * 1024, TEST_INPUT_LIMIT] {
                let (client, mut peer) = flow_test_client().await;
                let window = super::super::io::InputWindow::new(limit, 16 * 1024);
                let filler = ExecStdin {
                    data: vec![1; 4096],
                };
                let mut pending: Vec<_> = (100..132)
                    .map(|id| Box::pin(client.send(id, MessageType::ExecStdin, &filler)))
                    .collect();
                // Fill the real bounded writer queue while the peer does not read.
                poll_fn(|cx| {
                    for send in &mut pending {
                        assert!(send.as_mut().poll(cx).is_pending());
                    }
                    Poll::Ready(())
                })
                .await;

                for _ in 0..4 {
                    let mut write = Box::pin(window.send(&client, 77, vec![2; 16 * 1024]));
                    poll_fn(|cx| {
                        assert!(write.as_mut().poll(cx).is_pending());
                        Poll::Ready(())
                    })
                    .await;
                    drop(write);
                }
                drop(pending);

                let receive = async {
                    let mut bytes = 0;
                    while bytes < limit as usize {
                        let msg = codec::read_message(&mut peer).await.unwrap();
                        if msg.id == 77 {
                            let data = msg.payload::<ExecStdin>().unwrap().data;
                            assert!(data.iter().all(|byte| *byte == 3));
                            bytes += data.len();
                        }
                    }
                    assert_eq!(bytes, limit as usize);
                };
                tokio::time::timeout(Duration::from_secs(3), async {
                    tokio::join!(
                        async {
                            window
                                .send(&client, 77, vec![3; limit as usize])
                                .await
                                .unwrap();
                        },
                        receive
                    );
                })
                .await
                .expect("cancelled writes must not consume capacity");

                let mut blocked = Box::pin(window.send(&client, 77, vec![5; 16 * 1024]));
                poll_fn(|cx| {
                    assert!(blocked.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
                assert!(
                    tokio::time::timeout(
                        Duration::from_millis(20),
                        codec::read_message(&mut peer),
                    )
                    .await
                    .is_err(),
                    "a full configured input window must not admit another chunk",
                );
                drop(blocked);

                assert!(window.acknowledge(u64::from(limit)));
                let mut write = Box::pin(window.send(&client, 77, vec![4; 16 * 1024]));
                poll_fn(|cx| {
                    assert!(write.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
                // The frame is admitted, but the peer has not read it yet. Cancelling
                // must keep its charge and allow the eventual acknowledgement.
                drop(write);
                let msg =
                    tokio::time::timeout(Duration::from_secs(3), codec::read_message(&mut peer))
                        .await
                        .unwrap()
                        .unwrap();
                assert_eq!(msg.id, 77);
                assert_eq!(msg.payload::<ExecStdin>().unwrap().data, vec![4; 16 * 1024]);
                assert!(window.acknowledge(u64::from(limit) + 16 * 1024));
            }
        }

        #[tokio::test(start_paused = true)]
        async fn dropped_reader_preserves_timeout_and_output_flow() {
            use microsandbox_protocol::exec::{
                EXEC_OUTPUT_EVENT_OVERHEAD, ExecOutputAck, ExecRequest,
            };

            for controlled in [false, true] {
                let (client, mut peer) = flow_test_client().await;
                let request: ExecRequest = serde_json::from_value(
                    serde_json::json!({"cmd":"cat", "output_limit":controlled.then_some(65536)}),
                )
                .unwrap();
                let ((id, rx), _) = tokio::join!(
                    async {
                        client
                            .stream(MessageType::ExecRequest, &request)
                            .await
                            .unwrap()
                    },
                    async {
                        codec::read_message(&mut peer).await.unwrap();
                    }
                );
                let (tx, events) = mpsc::unbounded_channel();
                let (events, acknowledgements) =
                    super::super::io::EventReceiver::new(events, controlled);
                let session = SessionConnection::from_arc(client);
                let pump = tokio::spawn(event_mapper_task(
                    rx,
                    tx,
                    Some((Instant::now() + Duration::from_secs(10), Arc::new(state()))),
                    session.downgrade(),
                    id,
                    acknowledgements,
                    None,
                    None,
                ));
                let handle = ExecHandle::new(id, events, None, session, None);
                let control = handle.control();

                let started =
                    Message::with_payload(MessageType::ExecStarted, id, &ExecStarted { pid: 123 })
                        .unwrap();
                codec::write_message(&mut peer, &started).await.unwrap();

                let output = Message::with_payload(
                    MessageType::ExecStdout,
                    id,
                    &ExecStdout {
                        data: vec![1; 4096],
                    },
                )
                .unwrap();
                codec::write_message(&mut peer, &output).await.unwrap();
                drop(handle);

                tokio::time::timeout(Duration::from_secs(20), async {
                    if controlled {
                        for chunks in 1..=2 {
                            let expected = chunks * (4096 + u64::from(EXEC_OUTPUT_EVENT_OVERHEAD));
                            let msg = codec::read_message(&mut peer).await.unwrap();
                            assert_eq!(msg.t, MessageType::ExecOutputAck);
                            assert_eq!(msg.payload::<ExecOutputAck>().unwrap().consumed, expected);
                            if chunks == 1 {
                                codec::write_message(&mut peer, &output).await.unwrap();
                            }
                        }
                    }
                    tokio::time::advance(Duration::from_secs(10)).await;
                    let signal = codec::read_message(&mut peer).await.unwrap();
                    assert_eq!(signal.t, MessageType::ExecSignal);
                    assert_eq!(signal.payload::<ExecSignal>().unwrap().signal, 9);
                    let exited =
                        Message::with_payload(MessageType::ExecExited, id, &ExecExited { code: 0 })
                            .unwrap();
                    codec::write_message(&mut peer, &exited).await.unwrap();
                    pump.await.unwrap();
                })
                .await
                .expect("retained control handle must not strand the producer");
                drop(control);
            }
        }

        fn state() -> StreamTimeout {
            StreamTimeout {
                duration: Duration::from_secs(1),
                expired: AtomicBool::new(false),
                failure: Mutex::new(None),
            }
        }

        #[tokio::test(start_paused = true)]
        async fn stream_deadline_waits_for_start_and_fires_once() {
            let state = state();
            let (started, receiver) = watch::channel(false);
            let signalled = AtomicBool::new(false);
            let deadline = enforce_deadline(Instant::now(), receiver, &state, async {
                assert!(!signalled.swap(true, Ordering::SeqCst));
                Ok(())
            });
            tokio::pin!(deadline);
            assert!(
                tokio::time::timeout(Duration::from_secs(10), &mut deadline)
                    .await
                    .is_err()
            );
            assert!(!state.expired.load(Ordering::Acquire));
            assert!(!signalled.load(Ordering::SeqCst));
            started.send_replace(true);
            deadline.await.unwrap();
            assert!(state.expired.load(Ordering::Acquire));
            assert!(signalled.load(Ordering::SeqCst));
        }

        #[tokio::test(start_paused = true)]
        async fn stream_deadline_cancelled_before_expiry_does_not_signal() {
            let state = state();
            let (_started, receiver) = watch::channel(true);
            let signalled = AtomicBool::new(false);
            {
                let deadline = enforce_deadline(
                    Instant::now() + Duration::from_secs(2),
                    receiver,
                    &state,
                    async {
                        signalled.store(true, Ordering::SeqCst);
                        Ok(())
                    },
                );
                tokio::pin!(deadline);
                assert!(
                    tokio::time::timeout(Duration::from_secs(1), &mut deadline)
                        .await
                        .is_err()
                );
            }
            tokio::time::advance(Duration::from_secs(10)).await;
            assert!(!state.expired.load(Ordering::Acquire));
            assert!(!signalled.load(Ordering::SeqCst));
        }

        #[tokio::test(start_paused = true)]
        async fn stream_deadline_bounds_and_reports_signal_failure() {
            let state = state();
            let (_started, receiver) = watch::channel(true);
            assert_eq!(
                enforce_deadline(Instant::now(), receiver.clone(), &state, async {
                    Err("delivery_unconfirmed".into())
                })
                .await
                .unwrap_err(),
                "delivery_unconfirmed"
            );
            let before = Instant::now();
            let error = enforce_deadline(before, receiver, &state, std::future::pending())
                .await
                .unwrap_err();
            assert!(error.contains("five seconds"));
            assert_eq!(Instant::now() - before, Duration::from_secs(5));
        }

        #[tokio::test(start_paused = true)]
        async fn stream_pump_exit_cancels_deadline_without_late_signal() {
            let state = Arc::new(state());
            let (tx, rx) = mpsc::channel(2);
            let (events_tx, mut events) = mpsc::unbounded_channel();
            tx.send(
                Message::with_payload(MessageType::ExecStarted, 1, &ExecStarted { pid: 123 })
                    .unwrap(),
            )
            .await
            .unwrap();
            tx.send(
                Message::with_payload(MessageType::ExecExited, 1, &ExecExited { code: 0 }).unwrap(),
            )
            .await
            .unwrap();
            event_mapper_task(
                rx,
                events_tx,
                Some((Instant::now() + Duration::from_secs(1), state.clone())),
                WeakSessionConnection::empty(),
                1,
                None,
                None,
                None,
            )
            .await;
            assert!(matches!(
                events.recv().await,
                Some(ExecEvent::Started { pid: 123 })
            ));
            assert!(matches!(
                events.recv().await,
                Some(ExecEvent::Exited { code: 0 })
            ));
            tokio::time::advance(Duration::from_secs(2)).await;
            assert!(!state.expired.load(Ordering::Acquire));
        }

        #[tokio::test(start_paused = true)]
        async fn stream_pump_reports_unconfirmed_termination_without_fake_exit() {
            let state = Arc::new(state());
            let (tx, rx) = mpsc::channel(1);
            let (events_tx, mut events) = mpsc::unbounded_channel();
            tx.send(
                Message::with_payload(MessageType::ExecStarted, 1, &ExecStarted { pid: 123 })
                    .unwrap(),
            )
            .await
            .unwrap();
            event_mapper_task(
                rx,
                events_tx,
                Some((Instant::now(), state.clone())),
                WeakSessionConnection::empty(),
                1,
                None,
                None,
                None,
            )
            .await;
            assert!(matches!(
                events.recv().await,
                Some(ExecEvent::Started { .. })
            ));
            assert!(events.recv().await.is_none());
            assert!(
                state
                    .failure
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .contains("process exit is unconfirmed")
            );
        }

        /// Start a command with piped stdin, so the request is all the session sends by itself.
        async fn start_piped(connection: AgentConnection, cmd: &str) -> ExecHandle {
            let opts = ExecOptions {
                stdin: StdinMode::Pipe,
                ..Default::default()
            };
            let config = SandboxConfig::default();

            start_session(
                connection,
                "sandbox",
                &config,
                ExecSessionSpec {
                    cmd: cmd.to_owned(),
                    opts,
                    size: (24, 80),
                    explicit_argv: true,
                },
            )
            .await
            .unwrap()
        }

        async fn expect_request(peer: &mut tokio::io::DuplexStream) -> Message {
            let message = tokio::time::timeout(Duration::from_secs(2), codec::read_message(peer))
                .await
                .expect("the request arrives")
                .unwrap();
            assert_eq!(message.t, MessageType::ExecRequest);

            message
        }

        async fn guest_started(peer: &mut tokio::io::DuplexStream, id: u32) {
            let started =
                Message::with_payload(MessageType::ExecStarted, id, &ExecStarted { pid: 7 })
                    .unwrap();
            codec::write_message(peer, &started).await.unwrap();
        }

        async fn guest_exited(peer: &mut tokio::io::DuplexStream, id: u32) {
            let exited =
                Message::with_payload(MessageType::ExecExited, id, &ExecExited { code: 0 })
                    .unwrap();
            codec::write_message(peer, &exited).await.unwrap();
        }

        #[tokio::test]
        async fn finished_session_hands_its_connection_back_immediately() {
            let (connection, mut peer, pool) = pooled_agent_connection().await;
            let mut handle = start_piped(connection, "true").await;
            let control = handle.control();
            let stdin = handle.take_stdin().unwrap();
            let request = expect_request(&mut peer).await;
            guest_started(&mut peer, request.id).await;
            guest_exited(&mut peer, request.id).await;

            let output = handle.collect().await.unwrap();

            assert!(output.status().success);
            assert_eq!(
                pool.count(),
                1,
                "connection must return to the pool on exit without waiting for handles to drop"
            );
            assert!(control.signal(9).await.is_err());
            assert!(control.resize(24, 80).await.is_err());
            assert!(!control.try_signal(9).await.unwrap());
            assert!(!control.try_resize(24, 80).await.unwrap());
            assert!(stdin.write(b"late").await.is_err());
            assert!(stdin.close().await.is_ok());
            drop((handle, control, stdin));
            expect_silence(&mut peer).await;
        }

        #[tokio::test]
        async fn acknowledgement_failure_cleans_up_connection_and_closes_stdin() {
            let (connection, peer, pool) = pooled_agent_connection().await;
            let session = SessionConnection::from_arc(Arc::new(connection));
            let window = super::super::io::InputWindow::new(TEST_INPUT_LIMIT, 16 * 1024);
            let (_tx, rx) = mpsc::channel(1);
            let (events_tx, events_rx) = mpsc::unbounded_channel();
            let (mut events, acknowledgements) = EventReceiver::new(events_rx, true);

            let pump = tokio::spawn(event_mapper_task(
                rx,
                events_tx.clone(),
                None,
                session.downgrade(),
                1,
                acknowledgements,
                Some(window.clone()),
                None,
            ));

            // Close the guest transport so sending ExecOutputAck fails in the acknowledgement task.
            drop(peer);
            events_tx
                .send(ExecEvent::Stdout(Bytes::from_static(b"output")))
                .unwrap();
            assert!(matches!(events.recv().await, Some(ExecEvent::Stdout(_))));

            tokio::time::timeout(Duration::from_secs(2), pump)
                .await
                .expect("event pump must exit cleanly after acknowledgement failure")
                .expect("event pump must not panic during cleanup");

            assert!(session.get().is_none(), "failed session must release slot");
            assert_eq!(pool.count(), 0, "failed session must not return to pool");
            assert!(
                window.wait_started().await.is_err(),
                "stdin window must close on acknowledgement failure"
            );
            drop(session);
        }

        #[tokio::test]
        async fn retained_control_keeps_running_session_alive_until_exit() {
            let (connection, mut peer, pool) = pooled_agent_connection().await;
            let handle = start_piped(connection, "sleep").await;
            let control = handle.control();
            let request = expect_request(&mut peer).await;
            guest_started(&mut peer, request.id).await;

            drop(handle);
            assert_eq!(
                pool.count(),
                0,
                "a running session with a retained control handle keeps its connection open"
            );

            control.signal(15).await.unwrap();
            let signal =
                tokio::time::timeout(Duration::from_secs(2), codec::read_message(&mut peer))
                    .await
                    .expect("signal reaches the guest while session is running")
                    .unwrap();
            assert_eq!(signal.t, MessageType::ExecSignal);
            assert_eq!(signal.payload::<ExecSignal>().unwrap().signal, 15);

            guest_exited(&mut peer, request.id).await;
            tokio::time::timeout(Duration::from_secs(2), async {
                while pool.count() == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("pooled connection returns once the running session exits");

            assert!(control.signal(9).await.is_err());
            drop(control);
            expect_silence(&mut peer).await;
        }

        #[tokio::test]
        async fn abandoned_session_closes_its_connection() {
            let (connection, mut peer, pool) = pooled_agent_connection().await;
            let handle = start_piped(connection, "sleep").await;
            let request = expect_request(&mut peer).await;
            guest_started(&mut peer, request.id).await;

            drop(handle);
            let next = tokio::time::timeout(Duration::from_secs(2), codec::read_message(&mut peer))
                .await
                .expect("the far end sees the connection close");

            // Closing is the whole signal: no kill is sent in-band first.
            assert!(next.is_err());
            assert_eq!(pool.count(), 0);
        }

        #[tokio::test]
        async fn session_that_never_started_hands_its_connection_back() {
            let (connection, mut peer, pool) = pooled_agent_connection().await;
            let mut handle = start_piped(connection, "missing").await;
            let request = expect_request(&mut peer).await;
            let refusal = ExecFailed {
                kind: ExecFailureKind::Other,
                errno: None,
                errno_name: None,
                message: "no such file".into(),
                stage: None,
            };
            let failed =
                Message::with_payload(MessageType::ExecFailed, request.id, &refusal).unwrap();
            codec::write_message(&mut peer, &failed).await.unwrap();

            let event = handle.recv().await;

            assert!(matches!(event, Some(ExecEvent::Failed(_))));
            assert_eq!(pool.count(), 1);
            drop(handle);
        }

        #[tokio::test]
        async fn cancelled_start_closes_its_connection() {
            let (connection, mut peer, pool) = pooled_agent_connection().await;
            let config = SandboxConfig::default();
            let opts = ExecOptions {
                stdin: StdinMode::Pipe,
                ..Default::default()
            };
            let mut starting = Box::pin(start_session(
                connection,
                "sandbox",
                &config,
                ExecSessionSpec {
                    cmd: "sleep".to_owned(),
                    opts,
                    size: (24, 80),
                    explicit_argv: true,
                },
            ));

            // The caller gives up while the request is still on its way out.
            assert!(futures::poll!(starting.as_mut()).is_pending());
            drop(starting);

            expect_closed(&mut peer).await;
            assert_eq!(pool.count(), 0);
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

pub use microsandbox_types::{Rlimit, RlimitResource};

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::{ExecOptions, ExecOptionsBuilder, validate_exec_env};
    use crate::sandbox::EnvVar;

    #[test]
    fn build_rejects_invalid_exec_env_pairs() {
        assert!(ExecOptionsBuilder::default().env("", "x").build().is_err());
        assert!(
            ExecOptionsBuilder::default()
                .env("A=B", "x")
                .build()
                .is_err()
        );
        assert!(
            ExecOptionsBuilder::default()
                .env("A\0B", "x")
                .build()
                .is_err()
        );
        assert!(
            ExecOptionsBuilder::default()
                .env("K", "a\0b")
                .build()
                .is_err()
        );
        assert!(
            ExecOptionsBuilder::default()
                .envs([("OK", "1"), ("BAD=KEY", "2")])
                .build()
                .is_err()
        );
        assert!(ExecOptionsBuilder::default().env("K", "").build().is_ok());
        assert!(
            ExecOptionsBuilder::default()
                .env("K", "v=x")
                .build()
                .is_ok()
        );
    }

    #[test]
    fn validate_exec_env_rejects_direct_options_bypass() {
        let mut opts = ExecOptions::default();
        opts.env.push(EnvVar::new("A=B", "x"));
        assert!(validate_exec_env(&opts.env).is_err());

        let mut nul_key = ExecOptions::default();
        nul_key.env.push(EnvVar::new("A\0B", "x"));
        assert!(validate_exec_env(&nul_key.env).is_err());
    }
}
