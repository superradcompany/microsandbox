//! Authenticated local socket server for the supervisor protocol.

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use zeroize::{Zeroize, Zeroizing};

use microsandbox::context::Context;
use microsandbox_protocol::{
    codec::{self, RawFrame},
    message::FLAG_TERMINAL,
    supervisor::{
        CatalogEvent, CompactSandboxIntent, CreateSandboxIntent, CreateSnapshotArchiveIntent,
        CreateSnapshotIntent, DEFAULT_SUPERVISOR_SETUP_TIMEOUT, Empty, ForkSandboxIntent,
        GetRequest, HomeDigest, InspectSandbox, LaunchProfile, ListSandboxes,
        MAX_SUPERVISOR_FRAME_SIZE, MAX_SUPERVISOR_HANDSHAKE_FRAME_SIZE, MIN_SUPERVISOR_GENERATION,
        ModifySandboxIntent, Mutation, MutationSubmission, OperationId, OperationRecord,
        OperationSelector, ProvideOperationInputs, ResidentStateIntent, RestartSandboxIntent,
        RestoreSnapshotIntent, RetryClass, SUPERVISOR_GENERATION, SUPERVISOR_HANDSHAKE_GENERATION,
        SUPERVISOR_MAGIC, SUPERVISOR_PROTOCOL, SafeAction, SandboxActionIntent, StartSandboxIntent,
        StopSupervisorIntent, StopSupervisorResult, StreamDisposition, SupervisorCapabilities,
        SupervisorError, SupervisorHello, SupervisorLimits, SupervisorRequestId, SupervisorWelcome,
        TouchSandboxIntent, TransientInputDelivery, WatchCatalog, WatchEnd, WatchOperationRequest,
        select_supervisor_generation,
    },
    wire::Envelope,
};

use crate::{
    BackendEffectExecutor, Reconciler, SupervisorServiceError, SupervisorServiceResult,
    SupervisorStore, TransientInputLeases,
};

#[cfg(unix)]
use std::{
    fs::File,
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, PermissionsExt},
    },
};

#[cfg(unix)]
use microsandbox_utils::process_lock::{open_lock_file, try_lock_exclusive};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const MAX_CONNECTIONS: usize = 64;
const MAX_AGGREGATE_REQUESTS: usize = 1_024;
const MAX_AGGREGATE_WATCHES: usize = 1_024;
const MAX_AGGREGATE_QUEUED_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONNECTION_QUEUED_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONNECTION_QUEUED_RESPONSE_FRAMES: usize = 128;
const AUTOSTART_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
const IDLE_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);
// Keep real-IPC heartbeat race tests fast without changing the production cadence.
const WATCH_HEARTBEAT_INTERVAL: std::time::Duration = if cfg!(test) {
    std::time::Duration::from_millis(100)
} else {
    std::time::Duration::from_secs(15)
};
const RESPONSE_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct MutationIdentity {
    supervisor_request_id: microsandbox_protocol::supervisor::SupervisorRequestId,
}

#[derive(Deserialize)]
struct DurableIdentity {
    mutation: MutationIdentity,
}

#[derive(Deserialize)]
struct SubmissionIdentity {
    durable: DurableIdentity,
}

struct ConnectionWriter<S> {
    stream: tokio::sync::Mutex<tokio::io::WriteHalf<S>>,
    frame_budget: Arc<tokio::sync::Semaphore>,
    byte_budget: Arc<tokio::sync::Semaphore>,
    abort: tokio::sync::watch::Sender<bool>,
}

struct SensitiveEnvelope(Envelope);

/// One home-scoped supervisor endpoint and its durable catalog.
pub struct SupervisorServer {
    backend: Arc<dyn Context>,
    store: Arc<SupervisorStore>,
    socket_path: PathBuf,
    home_digest: HomeDigest,
    host_policy: microsandbox_protocol::supervisor::SupervisorHostPolicy,
    launch_profile: LaunchProfile,
    shutdown: tokio::sync::watch::Sender<bool>,
    draining: AtomicBool,
    mutation_gate: tokio::sync::RwLock<()>,
    aggregate_requests: Arc<tokio::sync::Semaphore>,
    aggregate_watches: Arc<tokio::sync::Semaphore>,
    queued_response_bytes: Arc<tokio::sync::Semaphore>,
    input_leases: Arc<TransientInputLeases>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SupervisorServer {
    async fn collect_logs(self: Arc<Self>) {
        let mut after = 0;
        let mut shutdown = self.shutdown.subscribe();
        let mut interval = tokio::time::interval(std::time::Duration::from_millis(250));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = interval.tick() => {}
            }
            let Some(local) = self.backend.as_local() else {
                return;
            };
            let owners = match self.store.log_owners(after).await {
                Ok(owners) => owners,
                Err(error) => {
                    tracing::warn!(%error, "log owner discovery failed");
                    continue;
                }
            };
            if owners.is_empty() {
                after = 0;
                continue;
            }
            after = owners.last().expect("nonempty page").run_record;
            let sandboxes = local.sandboxes_dir();
            let run = local.config().run_dir();
            let store = Arc::clone(&self.store);
            let runtime = tokio::runtime::Handle::current();
            // Filesystem latency and fsync never run on a VM/data-plane thread or
            // hold up the reconciler. Only one collection pass is active at a time;
            // each boot contributes at most one fixed ring's worth of records.
            let _ = tokio::task::spawn_blocking(move || {
                for owner in owners {
                    let name = &owner.name;
                    if name.is_empty()
                        || Path::new(&name).components().count() != 1
                        || !matches!(
                            Path::new(&name).components().next(),
                            Some(std::path::Component::Normal(_))
                        )
                    {
                        continue;
                    }
                    let Ok(Some(_transition)) =
                        microsandbox_runtime::ipc::try_acquire_transition_guard(&run, name)
                    else {
                        continue;
                    };
                    // The page was read before the transition lock. Revalidate all identities
                    // under it; name reuse must not replay old logs into the new sandbox.
                    if !matches!(
                        runtime.block_on(store.log_owner_is_current(&owner)),
                        Ok(true)
                    ) {
                        continue;
                    }
                    if let Err(error) = microsandbox_runtime::log_collect::collect_sandbox_boot(
                        &sandboxes.join(name),
                        &owner.boot,
                    ) && error.kind() != std::io::ErrorKind::NotFound
                    {
                        tracing::debug!(%error, "supervised log collection deferred");
                    }
                }
            })
            .await;
        }
    }

    /// Initialize the migrated catalog and resolve this home endpoint.
    pub async fn from_backend(
        backend: Arc<dyn Context>,
        launch_profile: LaunchProfile,
    ) -> SupervisorServiceResult<Self> {
        let (store, home, host_policy) = {
            let local = backend.as_local().ok_or_else(|| {
                SupervisorServiceError::Backend(
                    "the supervisor requires a local microsandbox backend".into(),
                )
            })?;
            local
                .config()
                .supervisor
                .require_enabled()
                .map_err(|error| SupervisorServiceError::Backend(error.to_string()))?;
            let policy = local
                .supervisor_host_policy()
                .map_err(|error| SupervisorServiceError::Backend(error.to_string()))?;
            let pools = local
                .db()
                .await
                .map_err(|error| SupervisorServiceError::Backend(error.to_string()))?;
            let mut store = SupervisorStore::from_pools(pools);
            if local.config().supervisor.jailer.is_some() {
                // Socket discovery must not depend on hashing a cold immutable bundle.
                let (publisher, proof) =
                    tokio::sync::watch::channel(crate::isolation::JailProbeState::Pending);
                let backend = backend.clone();
                tokio::spawn(async move {
                    match backend
                        .as_local()
                        .expect("validated local backend")
                        .prepare_supervisor_jailer()
                        .await
                    {
                        Ok(Some(proof)) => {
                            publisher.send_replace(crate::isolation::JailProbeState::Ready(
                                Arc::new(proof),
                            ));
                        }
                        Ok(None) => {
                            publisher.send_replace(crate::isolation::JailProbeState::Failed(
                                "linux-jail-v1 requires supervisor.jailer to be configured in config.json"
                                    .into(),
                            ));
                        }
                        Err(error) => {
                            let reason = error.to_string();
                            tracing::warn!(%error, "linux-jail-v1 unavailable; jailed requests will be refused");
                            publisher
                                .send_replace(crate::isolation::JailProbeState::Failed(reason));
                        }
                    }
                });
                store = store.with_isolation(crate::isolation::IsolationSupport::checking(proof));
            }
            (Arc::new(store), local.config().home(), policy)
        };
        Ok(Self {
            backend,
            store,
            socket_path: supervisor_socket_path(&home),
            home_digest: supervisor_home_digest(&home)?,
            host_policy,
            launch_profile,
            shutdown: tokio::sync::watch::channel(false).0,
            draining: AtomicBool::new(false),
            mutation_gate: tokio::sync::RwLock::new(()),
            aggregate_requests: Arc::new(tokio::sync::Semaphore::new(MAX_AGGREGATE_REQUESTS)),
            aggregate_watches: Arc::new(tokio::sync::Semaphore::new(MAX_AGGREGATE_WATCHES)),
            queued_response_bytes: Arc::new(tokio::sync::Semaphore::new(
                MAX_AGGREGATE_QUEUED_RESPONSE_BYTES,
            )),
            input_leases: Arc::new(TransientInputLeases::default()),
        })
    }

    /// Return the stable endpoint path for diagnostics and readiness reporting.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    async fn launch_admission_guard(
        &self,
        profile: &str,
    ) -> SupervisorServiceResult<tokio::sync::RwLockReadGuard<'_, ()>> {
        if profile == crate::isolation::LINUX_JAIL_V1 {
            self.store.wait_for_jail_probe().await;
        }
        let guard = self.mutation_gate.read().await;
        if self.draining.load(Ordering::Acquire) {
            return Err(SupervisorServiceError::Conflict(
                "the supervisor is draining and no longer accepts mutations".into(),
            ));
        }
        Ok(guard)
    }

    async fn status(
        &self,
    ) -> SupervisorServiceResult<microsandbox_protocol::supervisor::SupervisorStatus> {
        let mut status = self.store.status(self.launch_profile).await?;
        status.obligations.leases = self.input_leases.available_count().await;
        status.draining = self.draining.load(Ordering::Acquire);
        status.shutdown_eligible = status.obligations
            == microsandbox_protocol::supervisor::SupervisorObligations::default();
        Ok(status)
    }

    /// Publish draining before scheduling process shutdown so no later mutation can be admitted.
    fn begin_accepted_shutdown(&self) {
        self.draining.store(true, Ordering::Release);
        let shutdown = self.shutdown.clone();
        tokio::spawn(async move {
            // Let the accepting response reach the connection writer before serve loops exit.
            tokio::task::yield_now().await;
            let _ = shutdown.send(true);
        });
    }

    /// Atomically enter autostart idle shutdown after proving no request or obligation is active.
    ///
    /// Open but idle transports are deliberately not lifetime owners. The write guard fences
    /// mutation admission across the final obligation check; a mutation admitted concurrently
    /// either completes before this guard is acquired or observes `draining` and fails closed.
    async fn begin_idle_shutdown(&self) -> SupervisorServiceResult<bool> {
        if self.aggregate_requests.available_permits() != MAX_AGGREGATE_REQUESTS {
            return Ok(false);
        }
        let _drain_guard = self.mutation_gate.write().await;
        if self.aggregate_requests.available_permits() != MAX_AGGREGATE_REQUESTS
            || !self.status().await?.shutdown_eligible
        {
            return Ok(false);
        }
        if self
            .draining
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(false);
        }
        let _ = self.shutdown.send(true);
        Ok(true)
    }

    async fn idle_shutdown_eligible(&self) -> SupervisorServiceResult<bool> {
        Ok(
            self.aggregate_requests.available_permits() == MAX_AGGREGATE_REQUESTS
                && self.status().await?.shutdown_eligible,
        )
    }

    /// Best-effort initial attachment after durable acceptance.
    ///
    /// Aggregate input exhaustion must not hide an operation that is already durable. The caller
    /// still receives its acceptance and can reattach the same in-memory delivery after capacity
    /// becomes available. Structural or ownership errors remain conclusive request failures.
    async fn attach_initial_inputs(
        &self,
        operation_id: OperationId,
        origin_request_id: SupervisorRequestId,
        delivery: TransientInputDelivery,
    ) -> SupervisorServiceResult<Option<OperationRecord>> {
        let requirements = self
            .store
            .input_requirements_for_attachment(operation_id, origin_request_id)
            .await?;
        match self
            .input_leases
            .attach(operation_id, &requirements, delivery)
            .await
        {
            Ok(()) => {}
            Err(SupervisorServiceError::Capacity(_)) => return Ok(None),
            Err(error) => return Err(error),
        }
        if self
            .input_leases
            .inputs_ready(operation_id, &requirements)
            .await
        {
            self.store
                .activate_after_input_attachment(operation_id)
                .await
                .map(Some)
        } else {
            Ok(None)
        }
    }

    /// Bind and serve until the process is terminated.
    #[cfg(unix)]
    pub async fn serve(self) -> SupervisorServiceResult<()> {
        let _lock = acquire_singleton_lock(&self.socket_path)?;
        // Recovery runs before endpoint publication so a successful handshake never observes the
        // pre-recovery catalog as ready.
        let reconciler = Reconciler::new(
            self.store.clone(),
            Arc::new(BackendEffectExecutor::new(
                self.backend.clone(),
                self.store.clone(),
            )),
            self.input_leases.clone(),
            64,
        );
        reconciler.recover().await?;
        self.store.recover_missing_transient_inputs().await?;
        prepare_socket_parent(&self.socket_path)?;
        remove_stale_socket(&self.socket_path)?;
        let listener = tokio::net::UnixListener::bind(&self.socket_path)?;
        std::fs::set_permissions(&self.socket_path, std::fs::Permissions::from_mode(0o600))?;
        let capacity = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
        let mut shutdown = self.shutdown.subscribe();
        let server = Arc::new(self);
        let mut reconciliation = tokio::spawn(reconciler.run(server.shutdown.subscribe()));
        // JoinSet owns cancellation even if an accept/database error exits serve early.
        let mut log_collection = tokio::task::JoinSet::new();
        log_collection.spawn(server.clone().collect_logs());
        let mut connections = tokio::task::JoinSet::new();
        let mut idle_check = tokio::time::interval(IDLE_CHECK_INTERVAL);
        idle_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut idle_since = None;
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        // Give admitted stop responses and watch terminals a bounded flush window.
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        connections.abort_all();
                        while connections.join_next().await.is_some() {}
                        let _ = (&mut reconciliation).await;
                        while log_collection.join_next().await.is_some() {}
                        let _ = std::fs::remove_file(&server.socket_path);
                        return Ok(());
                    }
                }
                result = &mut reconciliation => {
                    let _ = server.shutdown.send(true);
                    let _ = std::fs::remove_file(&server.socket_path);
                    return match result {
                        Ok(result) => result,
                        Err(error) => Err(SupervisorServiceError::Backend(format!("reconciler task failed: {error}"))),
                    };
                }
                Some(result) = connections.join_next(), if !connections.is_empty() => {
                    if let Err(error) = result {
                        tracing::debug!(error = %error, "supervisor connection task failed");
                    }
                }
                _ = idle_check.tick(), if server.launch_profile == LaunchProfile::Autostarted => {
                    let eligible = server.idle_shutdown_eligible().await?;
                    if eligible {
                        let since = idle_since.get_or_insert_with(tokio::time::Instant::now);
                        if since.elapsed() >= AUTOSTART_IDLE_TIMEOUT
                            && !server.begin_idle_shutdown().await?
                        {
                            idle_since = None;
                        }
                    } else {
                        idle_since = None;
                    }
                }
                accepted = listener.accept() => {
                    let (stream, _) = accepted?;
                    let Ok(permit) = capacity.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let server = server.clone();
                    connections.spawn(async move {
                        let _permit = permit;
                        if let Err(error) = server.serve_connection(stream).await {
                            tracing::debug!(error = %error, "supervisor connection closed");
                        }
                    });
                }
            }
        }
    }

    /// Serve the same framed protocol over a home-derived, local-only Windows named pipe.
    #[cfg(windows)]
    pub async fn serve(self) -> SupervisorServiceResult<()> {
        use tokio::net::windows::named_pipe::{NamedPipeServer, PipeMode, ServerOptions};

        fn pipe(path: &Path, first: bool) -> std::io::Result<NamedPipeServer> {
            let mut options = ServerOptions::new();
            options
                .pipe_mode(PipeMode::Byte)
                .reject_remote_clients(true)
                .first_pipe_instance(first);
            options.create(path)
        }

        // First-instance creation is the Windows singleton claim. Create it before recovery so a
        // concurrent process cannot mutate the same recovery ledger as another supervisor.
        let mut listener = pipe(&self.socket_path, true)?;
        let reconciler = Reconciler::new(
            self.store.clone(),
            Arc::new(BackendEffectExecutor::new(
                self.backend.clone(),
                self.store.clone(),
            )),
            self.input_leases.clone(),
            64,
        );
        reconciler.recover().await?;
        self.store.recover_missing_transient_inputs().await?;
        let capacity = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
        let mut shutdown = self.shutdown.subscribe();
        let server = Arc::new(self);
        let mut reconciliation = tokio::spawn(reconciler.run(server.shutdown.subscribe()));
        let mut connections = tokio::task::JoinSet::new();
        let mut log_collection = tokio::task::JoinSet::new();
        log_collection.spawn(server.clone().collect_logs());
        let mut idle_check = tokio::time::interval(IDLE_CHECK_INTERVAL);
        idle_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut idle_since = None;
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        connections.abort_all();
                        while connections.join_next().await.is_some() {}
                        let _ = (&mut reconciliation).await;
                        while log_collection.join_next().await.is_some() {}
                        return Ok(());
                    }
                }
                result = &mut reconciliation => {
                    let _ = server.shutdown.send(true);
                    return match result {
                        Ok(result) => result,
                        Err(error) => Err(SupervisorServiceError::Backend(format!("reconciler task failed: {error}"))),
                    };
                }
                Some(result) = connections.join_next(), if !connections.is_empty() => {
                    if let Err(error) = result {
                        tracing::debug!(error = %error, "supervisor connection task failed");
                    }
                }
                _ = idle_check.tick(), if server.launch_profile == LaunchProfile::Autostarted => {
                    let eligible = server.idle_shutdown_eligible().await?;
                    if eligible {
                        let since = idle_since.get_or_insert_with(tokio::time::Instant::now);
                        if since.elapsed() >= AUTOSTART_IDLE_TIMEOUT
                            && !server.begin_idle_shutdown().await?
                        {
                            idle_since = None;
                        }
                    } else {
                        idle_since = None;
                    }
                }
                accepted = listener.connect() => {
                    accepted?;
                    let connected = listener;
                    listener = pipe(&server.socket_path, false)?;
                    let Ok(permit) = capacity.clone().try_acquire_owned() else {
                        drop(connected);
                        continue;
                    };
                    let server = server.clone();
                    connections.spawn(async move {
                        let _permit = permit;
                        if let Err(error) = server.serve_stream(connected).await {
                            tracing::debug!(error = %error, "supervisor connection closed");
                        }
                    });
                }
            }
        }
    }

    #[cfg(unix)]
    async fn serve_connection(
        self: &Arc<Self>,
        stream: tokio::net::UnixStream,
    ) -> SupervisorServiceResult<()> {
        verify_peer(&stream)?;
        self.serve_stream(stream).await
    }

    async fn serve_stream<S>(self: &Arc<Self>, mut stream: S) -> SupervisorServiceResult<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let hello = tokio::time::timeout(
            DEFAULT_SUPERVISOR_SETUP_TIMEOUT,
            read_handshake(&mut stream),
        )
        .await
        .map_err(|_| incomplete_frame_timeout("supervisor handshake"))??;
        if hello.canonical_home_digest != self.home_digest {
            write_setup_error(
                &mut stream,
                public_error(
                    "home_identity_mismatch",
                    "the endpoint belongs to another microsandbox home",
                ),
            )
            .await?;
            return Ok(());
        }
        let generation = match select_supervisor_generation(&hello) {
            Ok(generation) => generation,
            Err(_) => {
                write_setup_error(
                    &mut stream,
                    public_error(
                        "unsupported_protocol_generation",
                        "no supervisor protocol generation is shared",
                    ),
                )
                .await?;
                return Ok(());
            }
        };
        let limits = effective_limits(hello.requested_limits);
        let welcome = SupervisorWelcome {
            protocol: SUPERVISOR_PROTOCOL.into(),
            generation,
            implementation_version: env!("CARGO_PKG_VERSION").into(),
            supervisor_instance_id: self.store.instance_id(),
            canonical_home_digest: self.home_digest,
            host_policy: self.host_policy.clone(),
            effective_limits: limits,
            current_catalog_revision: self.store.catalog_revision().await?,
            oldest_catalog_revision: self.store.oldest_catalog_revision().await?,
            launch_profile: self.launch_profile,
        };
        write_envelope(
            &mut stream,
            0,
            FLAG_TERMINAL,
            "supervisor.welcome",
            &welcome,
        )
        .await?;

        let (mut reader, writer) = tokio::io::split(stream);
        let (connection_abort, mut connection_aborted) = tokio::sync::watch::channel(false);
        let writer = Arc::new(ConnectionWriter {
            stream: tokio::sync::Mutex::new(writer),
            frame_budget: Arc::new(tokio::sync::Semaphore::new(
                MAX_CONNECTION_QUEUED_RESPONSE_FRAMES,
            )),
            byte_budget: Arc::new(tokio::sync::Semaphore::new(
                MAX_CONNECTION_QUEUED_RESPONSE_BYTES,
            )),
            abort: connection_abort,
        });
        let connection_requests =
            Arc::new(tokio::sync::Semaphore::new(limits.max_in_flight as usize));
        let connection_watches = Arc::new(tokio::sync::Semaphore::new(limits.max_watches as usize));
        let active_ids = Arc::new(Mutex::new(HashSet::new()));
        let mut tasks = tokio::task::JoinSet::new();
        let mut shutdown = self.shutdown.subscribe();

        'connection: loop {
            // Keep the same parser (including consumed bytes and its partial-frame deadline)
            // alive while reaping request tasks. Cancelling it is safe only when closing the
            // connection, never when another request happens to finish.
            let frame = {
                let read = read_application_frame(&mut reader, limits.max_frame_size);
                tokio::pin!(read);
                loop {
                    tokio::select! {
                        changed = shutdown.changed() => {
                            if changed.is_err() || *shutdown.borrow() {
                                break 'connection;
                            }
                            continue;
                        }
                        changed = connection_aborted.changed() => {
                            if changed.is_err() || *connection_aborted.borrow() {
                                break 'connection;
                            }
                            continue;
                        }
                        Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                            if let Err(error) = result {
                                tracing::debug!(error = %error, "supervisor request task failed");
                            }
                            continue;
                        }
                        frame = &mut read => match frame? {
                            Some(frame) => break frame,
                            None => break 'connection,
                        }
                    }
                }
            };
            if frame.id == 0
                || frame.flags != 0
                || frame.body.len() + 5 > limits.max_frame_size as usize
            {
                return Err(SupervisorServiceError::InvalidRequest(
                    "invalid supervisor application frame".into(),
                ));
            }
            let envelope = match Envelope::decode(&frame.body) {
                Ok(envelope) if envelope.v == generation => envelope,
                _ => {
                    self.write_public_error(
                        &writer,
                        frame.id,
                        public_error("invalid_payload", "invalid supervisor envelope"),
                    )
                    .await?;
                    continue;
                }
            };
            let is_watch = matches!(envelope.t.as_str(), "supervisor.watch" | "operation.watch");
            let request_permit = match connection_requests.clone().try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    self.write_public_error(
                        &writer,
                        frame.id,
                        capacity_error("connection request capacity is full"),
                    )
                    .await?;
                    continue;
                }
            };
            let aggregate_request_permit = match self.aggregate_requests.clone().try_acquire_owned()
            {
                Ok(permit) => permit,
                Err(_) => {
                    self.write_public_error(
                        &writer,
                        frame.id,
                        capacity_error("supervisor request capacity is full"),
                    )
                    .await?;
                    continue;
                }
            };
            let watch_permits = if is_watch {
                let connection = match connection_watches.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        self.write_public_error(
                            &writer,
                            frame.id,
                            capacity_error("connection watch capacity is full"),
                        )
                        .await?;
                        continue;
                    }
                };
                let aggregate = match self.aggregate_watches.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        self.write_public_error(
                            &writer,
                            frame.id,
                            capacity_error("supervisor watch capacity is full"),
                        )
                        .await?;
                        continue;
                    }
                };
                Some((connection, aggregate))
            } else {
                None
            };
            let inserted = active_ids
                .lock()
                .expect("active correlation IDs poisoned")
                .insert(frame.id);
            if !inserted {
                // A terminal error on the duplicated ID would be indistinguishable from the
                // original operation's terminal response and could release the wrong client-side
                // correlation. Treat reuse as a connection-level protocol violation instead.
                return Err(SupervisorServiceError::InvalidRequest(
                    "correlation ID is already active on this connection".into(),
                ));
            }
            let server = self.clone();
            let writer = writer.clone();
            let active_ids = active_ids.clone();
            tasks.spawn(async move {
                let _request_permit = request_permit;
                let _aggregate_request_permit = aggregate_request_permit;
                let _watch_permits = watch_permits;
                let id = frame.id;
                let result = if is_watch {
                    server.serve_watch(id, envelope, &writer).await
                } else {
                    server.serve_unary(frame, &writer).await
                };
                active_ids
                    .lock()
                    .expect("active correlation IDs poisoned")
                    .remove(&id);
                if let Err(error) = result {
                    tracing::debug!(correlation_id = id, error = %error, "supervisor request ended");
                }
            });
        }

        if *shutdown.borrow() {
            let _ = tokio::time::timeout(std::time::Duration::from_millis(75), async {
                while tasks.join_next().await.is_some() {}
            })
            .await;
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        Ok(())
    }

    async fn serve_unary<S>(
        &self,
        frame: RawFrame,
        writer: &Arc<ConnectionWriter<S>>,
    ) -> SupervisorServiceResult<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        match self.dispatch(frame).await {
            Ok((id, kind, payload)) => {
                self.write_encoded(writer, id, FLAG_TERMINAL, kind, payload)
                    .await
            }
            Err((id, error)) => self.write_public_error(writer, id, error).await,
        }
    }

    async fn serve_watch<S>(
        &self,
        id: u32,
        envelope: Envelope,
        writer: &Arc<ConnectionWriter<S>>,
    ) -> SupervisorServiceResult<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let result = match envelope.t.as_str() {
            "supervisor.watch" => {
                match envelope.payload::<WatchCatalog>().map_err(invalid_payload) {
                    Ok(watch) => self.serve_catalog_watch(id, watch, writer).await,
                    Err(error) => Err(error),
                }
            }
            "operation.watch" => {
                match envelope
                    .payload::<WatchOperationRequest>()
                    .map_err(invalid_payload)
                {
                    Ok(watch) => self.serve_operation_watch(id, watch, writer).await,
                    Err(error) => Err(error),
                }
            }
            _ => Err(SupervisorServiceError::InvalidRequest(
                "unsupported supervisor watch".into(),
            )),
        };
        match result {
            Ok(()) => Ok(()),
            Err(error) => {
                self.write_public_error(writer, id, error.public_error())
                    .await
            }
        }
    }

    async fn serve_catalog_watch<S>(
        &self,
        id: u32,
        mut watch: WatchCatalog,
        writer: &Arc<ConnectionWriter<S>>,
    ) -> SupervisorServiceResult<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut shutdown = self.shutdown.subscribe();
        let mut last_emission = std::time::Instant::now();
        // Validate the resume cursor before emitting any stream item, then mark the exact
        // exclusive boundary from which subsequent retained events are ordered.
        let mut next_batch = Some(self.store.catalog_events(&watch).await?);
        if !self
            .write_watch_item(
                writer,
                id,
                "supervisor.event".into(),
                encoded(CatalogEvent {
                    catalog_revision: watch.after_revision,
                    event_kind: "supervisor.snapshot_boundary".into(),
                    sandbox: None,
                    operation: None,
                })?,
            )
            .await?
        {
            return self
                .write_watch_capacity_end(writer, id, "supervisor.watch.end", watch.after_revision)
                .await;
        }
        loop {
            let batch = match next_batch.take() {
                Some(batch) => batch,
                None => self.store.catalog_events(&watch).await?,
            };
            let emitted = !batch.events.is_empty();
            for event in batch.events {
                let revision = event.catalog_revision;
                if !self
                    .write_watch_item(writer, id, "supervisor.event".into(), encoded(event)?)
                    .await?
                {
                    return self
                        .write_watch_capacity_end(
                            writer,
                            id,
                            "supervisor.watch.end",
                            watch.after_revision,
                        )
                        .await;
                }
                watch.after_revision = revision;
            }
            watch.after_revision = watch.after_revision.max(batch.scanned_through);
            if emitted {
                last_emission = std::time::Instant::now();
            } else if last_emission.elapsed() >= WATCH_HEARTBEAT_INTERVAL {
                if !self
                    .write_watch_item(
                        writer,
                        id,
                        "supervisor.event".into(),
                        encoded(CatalogEvent {
                            // A newer catalog revision may include events not yet scanned.
                            catalog_revision: watch.after_revision,
                            event_kind: "supervisor.heartbeat".into(),
                            sandbox: None,
                            operation: None,
                        })?,
                    )
                    .await?
                {
                    return self
                        .write_watch_capacity_end(
                            writer,
                            id,
                            "supervisor.watch.end",
                            watch.after_revision,
                        )
                        .await;
                }
                last_emission = std::time::Instant::now();
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return self.write_watch_end(
                            writer,
                            id,
                            "supervisor.watch.end",
                            watch.after_revision,
                            StreamDisposition::ServerShutdown,
                        ).await;
                    }
                }
                _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
            }
        }
    }

    async fn serve_operation_watch<S>(
        &self,
        id: u32,
        mut watch: WatchOperationRequest,
        writer: &Arc<ConnectionWriter<S>>,
    ) -> SupervisorServiceResult<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut shutdown = self.shutdown.subscribe();
        loop {
            let operation = self.store.operation(watch.operation_id).await?;
            if operation.progress_revision > watch.after_progress_revision {
                watch.after_progress_revision = operation.progress_revision;
                if !self
                    .write_watch_item(writer, id, "operation.event".into(), encoded(&operation)?)
                    .await?
                {
                    return self
                        .write_watch_capacity_end(
                            writer,
                            id,
                            "operation.watch.end",
                            operation.catalog_revision,
                        )
                        .await;
                }
            }
            if matches!(
                operation.lifecycle,
                microsandbox_protocol::supervisor::OperationLifecycle::Succeeded
                    | microsandbox_protocol::supervisor::OperationLifecycle::Failed
                    | microsandbox_protocol::supervisor::OperationLifecycle::Canceled
                    | microsandbox_protocol::supervisor::OperationLifecycle::Superseded
            ) {
                return self
                    .write_watch_end(
                        writer,
                        id,
                        "operation.watch.end",
                        operation.catalog_revision,
                        StreamDisposition::Completed,
                    )
                    .await;
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return self.write_watch_end(
                            writer,
                            id,
                            "operation.watch.end",
                            operation.catalog_revision,
                            StreamDisposition::ServerShutdown,
                        ).await;
                    }
                }
                _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
            }
        }
    }

    async fn write_watch_end<S>(
        &self,
        writer: &Arc<ConnectionWriter<S>>,
        id: u32,
        kind: &str,
        final_catalog_revision: u64,
        disposition: StreamDisposition,
    ) -> SupervisorServiceResult<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let end = WatchEnd {
            final_catalog_revision,
            disposition,
            error: None,
        };
        self.write_terminal_encoded(writer, id, kind.into(), encoded(end)?)
            .await
    }

    /// End one saturated watch without consuming the ordinary queue it exhausted.
    async fn write_watch_capacity_end<S>(
        &self,
        writer: &Arc<ConnectionWriter<S>>,
        id: u32,
        kind: &str,
        final_catalog_revision: u64,
    ) -> SupervisorServiceResult<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let error = SupervisorError {
            code: "resource_exhausted".into(),
            retry_class: RetryClass::AfterRevision,
            safe_action: SafeAction::WaitForRevision,
            message: "watch output capacity is exhausted; resume from the last processed revision"
                .into(),
            details: Vec::new(),
        };
        let end = WatchEnd {
            final_catalog_revision,
            disposition: StreamDisposition::Failed,
            error: Some(error),
        };
        self.write_terminal_encoded(writer, id, kind.into(), encoded(end)?)
            .await
    }

    async fn write_public_error<S>(
        &self,
        writer: &Arc<ConnectionWriter<S>>,
        id: u32,
        error: SupervisorError,
    ) -> SupervisorServiceResult<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.write_encoded(
            writer,
            id,
            FLAG_TERMINAL,
            "supervisor.error".into(),
            encoded(error)?,
        )
        .await
    }

    async fn write_encoded<S>(
        &self,
        writer: &Arc<ConnectionWriter<S>>,
        id: u32,
        flags: u8,
        kind: String,
        payload: Vec<u8>,
    ) -> SupervisorServiceResult<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.write_accounted_encoded(writer, id, flags, kind, payload, true)
            .await
    }

    /// Queue a nonterminal watch item, returning false when that watch exhausted output capacity.
    async fn write_watch_item<S>(
        &self,
        writer: &Arc<ConnectionWriter<S>>,
        id: u32,
        kind: String,
        payload: Vec<u8>,
    ) -> SupervisorServiceResult<bool>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        match self
            .write_accounted_encoded(writer, id, 0, kind, payload, false)
            .await
        {
            Ok(()) => Ok(true),
            Err(SupervisorServiceError::Capacity(_)) => Ok(false),
            Err(error) => Err(error),
        }
    }

    async fn write_accounted_encoded<S>(
        &self,
        writer: &Arc<ConnectionWriter<S>>,
        id: u32,
        flags: u8,
        kind: String,
        payload: Vec<u8>,
        abort_on_capacity: bool,
    ) -> SupervisorServiceResult<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let frame = Envelope {
            v: SUPERVISOR_GENERATION,
            t: kind,
            p: payload,
        }
        .frame(id, flags)
        .map_err(|_| SupervisorServiceError::InvalidRequest("response encoding failed".into()))?;
        let queued_bytes = frame.body.len().saturating_add(9);
        let permits = u32::try_from(queued_bytes).map_err(|_| {
            SupervisorServiceError::InvalidRequest("response exceeds queue accounting".into())
        })?;
        let capacity = || {
            if abort_on_capacity {
                let _ = writer.abort.send(true);
            }
            SupervisorServiceError::Capacity("connection output capacity is exhausted".into())
        };
        let _frame = writer
            .frame_budget
            .clone()
            .try_acquire_owned()
            .map_err(|_| capacity())?;
        let _connection_bytes = writer
            .byte_budget
            .clone()
            .try_acquire_many_owned(permits)
            .map_err(|_| capacity())?;
        let _aggregate_bytes = self
            .queued_response_bytes
            .clone()
            .try_acquire_many_owned(permits)
            .map_err(|_| capacity())?;
        self.write_frame(writer, &frame).await
    }

    /// Terminal watch records use a small reserved path so saturation can be reported in-band.
    async fn write_terminal_encoded<S>(
        &self,
        writer: &Arc<ConnectionWriter<S>>,
        id: u32,
        kind: String,
        payload: Vec<u8>,
    ) -> SupervisorServiceResult<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let frame = Envelope {
            v: SUPERVISOR_GENERATION,
            t: kind,
            p: payload,
        }
        .frame(id, FLAG_TERMINAL)
        .map_err(|_| SupervisorServiceError::InvalidRequest("response encoding failed".into()))?;
        self.write_frame(writer, &frame).await
    }

    async fn write_frame<S>(
        &self,
        writer: &Arc<ConnectionWriter<S>>,
        frame: &RawFrame,
    ) -> SupervisorServiceResult<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let abort = writer.abort.clone();
        let mut stream = writer.stream.lock().await;
        match tokio::time::timeout(
            RESPONSE_WRITE_TIMEOUT,
            codec::write_raw_frame(&mut *stream, frame),
        )
        .await
        {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => {
                let _ = abort.send(true);
                Err(protocol_error(error))
            }
            Err(_) => {
                let _ = abort.send(true);
                Err(SupervisorServiceError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "supervisor response write timed out",
                )))
            }
        }
    }

    async fn dispatch(
        &self,
        frame: RawFrame,
    ) -> Result<(u32, String, Vec<u8>), (u32, SupervisorError)> {
        let id = frame.id;
        let replay_identity = Envelope::decode(&frame.body)
            .ok()
            .map(SensitiveEnvelope)
            .and_then(|envelope| mutation_replay_identity(&envelope));
        let result = self.dispatch_inner(frame).await;
        match result {
            Ok(response) => Ok(response),
            Err(error) => {
                let mut public = error.public_error();
                if durable_rejection(&error)
                    && let Some((kind, request_id, payload)) = replay_identity
                {
                    public = match self
                        .store
                        .record_rejection(&kind, request_id, &payload, &public)
                        .await
                    {
                        Ok(retained) => retained,
                        Err(record_error) => record_error.public_error(),
                    };
                }
                Err((id, public))
            }
        }
    }

    async fn dispatch_inner(
        &self,
        frame: RawFrame,
    ) -> SupervisorServiceResult<(u32, String, Vec<u8>)> {
        let body = Zeroizing::new(frame.body);
        let envelope = SensitiveEnvelope(Envelope::decode(&body).map_err(|_| {
            SupervisorServiceError::InvalidRequest("invalid supervisor envelope".into())
        })?);
        if envelope.v != SUPERVISOR_GENERATION {
            return Err(SupervisorServiceError::InvalidRequest(
                "unsupported supervisor application generation".into(),
            ));
        }
        // Stop takes the write side before its zero-obligation check. Holding the read side
        // through durable intake makes it impossible for a mutation to slip in between that
        // check and the transition to draining.
        if matches!(
            envelope.t.as_str(),
            "sandbox.start" | "sandbox.restart" | "sandbox.fork"
        ) {
            // These operations may inherit a profile from their target. Wait outside the
            // shutdown gate and the SQLite transaction that resolves that target.
            self.store.wait_for_jail_probe().await;
        }
        let deferred_guard = matches!(
            envelope.t.as_str(),
            "sandbox.create"
                | "sandbox.create.limited"
                | "snapshot.restore"
                | "snapshot.restore.limited"
        );
        let _mutation_guard = if is_mutating_message(&envelope.t)
            && envelope.t != "supervisor.stop"
            && !deferred_guard
        {
            Some(self.mutation_gate.read().await)
        } else {
            None
        };
        if self.draining.load(Ordering::Acquire)
            && is_mutating_message(&envelope.t)
            && envelope.t != "supervisor.stop"
        {
            return Err(SupervisorServiceError::Conflict(
                "the supervisor is draining and no longer accepts mutations".into(),
            ));
        }
        let payload = match envelope.t.as_str() {
            "supervisor.status" => {
                let _: Empty = envelope.payload().map_err(invalid_payload)?;
                encoded(self.status().await?)?
            }
            "supervisor.capabilities" => {
                let _: Empty = envelope.payload().map_err(invalid_payload)?;
                encoded(capabilities(&self.store))?
            }
            "supervisor.stop" => {
                let request: StopSupervisorIntent = envelope.payload().map_err(invalid_payload)?;
                if !request.supervisor_request_id.is_uuid_v7() {
                    return Err(SupervisorServiceError::InvalidRequest(
                        "supervisor_request_id must be a UUIDv7".into(),
                    ));
                }
                let canonical = canonical_payload(&request)?;
                let _drain_guard = self.mutation_gate.write().await;
                if let Some(result) = self
                    .store
                    .replayed_supervisor_stop(&request, &canonical)
                    .await?
                {
                    // Replay is history, not renewed authority to drain this instance. A
                    // replacement may own obligations that did not exist at the old stop.
                    return Ok((frame.id, "supervisor.stop.result".into(), encoded(result)?));
                }
                if self.draining.load(Ordering::Acquire) {
                    return Err(SupervisorServiceError::Conflict(
                        "the supervisor is already draining".into(),
                    ));
                }
                let status = self.status().await?;
                if !status.shutdown_eligible {
                    return Err(SupervisorServiceError::Conflict(
                        "supervisor still owns active runtimes or durable obligations".into(),
                    ));
                }
                let proposed = StopSupervisorResult {
                    accepted: true,
                    obligations: status.obligations,
                };
                let result = self
                    .store
                    .accept_supervisor_stop(&request, &canonical, &proposed)
                    .await?;
                self.begin_accepted_shutdown();
                encoded(result)?
            }
            "sandbox.inspect" => {
                let request: InspectSandbox = envelope.payload().map_err(invalid_payload)?;
                encoded(self.store.inspect(&request.sandbox).await?)?
            }
            "sandbox.list" => {
                let request: ListSandboxes = envelope.payload().map_err(invalid_payload)?;
                encoded(
                    self.store
                        .list_sandboxes(request.limit, &request.cursor)
                        .await?,
                )?
            }
            "request.get" => {
                let request: GetRequest = envelope.payload().map_err(invalid_payload)?;
                encoded(
                    self.store
                        .request_disposition(request.supervisor_request_id)
                        .await?,
                )?
            }
            "operation.get" => {
                let request: OperationSelector = envelope.payload().map_err(invalid_payload)?;
                encoded(self.store.operation(request.operation_id).await?)?
            }
            "operation.provide_inputs" => {
                let request: ProvideOperationInputs =
                    envelope.payload().map_err(invalid_payload)?;
                if !request.delivery.validate() {
                    return Err(SupervisorServiceError::InvalidRequest(
                        "transient input delivery is invalid".into(),
                    ));
                }
                let requirements = self
                    .store
                    .input_requirements_for_attachment(
                        request.operation_id,
                        request.origin_supervisor_request_id,
                    )
                    .await?;
                self.input_leases
                    .attach(request.operation_id, &requirements, request.delivery)
                    .await?;
                if self
                    .input_leases
                    .inputs_ready(request.operation_id, &requirements)
                    .await
                {
                    encoded(
                        self.store
                            .activate_after_input_attachment(request.operation_id)
                            .await?,
                    )?
                } else {
                    encoded(self.store.operation(request.operation_id).await?)?
                }
            }
            kind @ ("operation.cancel" | "operation.retry") => {
                let request: Mutation<OperationSelector> =
                    envelope.payload().map_err(invalid_payload)?;
                let canonical = canonical_payload(&request)?;
                let kind = if kind == "operation.cancel" {
                    "operation.cancel"
                } else {
                    "operation.retry"
                };
                encoded(
                    self.store
                        .act_on_operation(kind, &request, &canonical)
                        .await?,
                )?
            }
            "sandbox.create" | "sandbox.create.limited" => {
                let request: MutationSubmission<CreateSandboxIntent> =
                    envelope.payload().map_err(invalid_payload)?;
                if !request.validate()
                    || envelope.t.ends_with(".limited")
                        == request
                            .durable
                            .mutation
                            .intent
                            .create_options
                            .jail_limits
                            .is_empty()
                {
                    return Err(SupervisorServiceError::InvalidRequest(
                        "create submission is invalid".into(),
                    ));
                }
                let _guard = self
                    .launch_admission_guard(&request.durable.mutation.intent.isolation_profile)
                    .await?;
                let mut accepted = self.store.accept_create(&request.durable).await?.operation;
                if let Some(delivery) = request.transient_inputs {
                    let current = self.store.operation(accepted.operation_id).await?;
                    if current.lifecycle
                        == microsandbox_protocol::supervisor::OperationLifecycle::Blocked
                        && let Some(active) = self
                            .attach_initial_inputs(
                                accepted.operation_id,
                                accepted.supervisor_request_id,
                                delivery,
                            )
                            .await?
                    {
                        accepted.lifecycle = active.lifecycle;
                        accepted.current_phase = active.current_phase;
                        accepted.catalog_revision = active.catalog_revision;
                    }
                }
                let current = self.store.operation(accepted.operation_id).await?;
                accepted.lifecycle = current.lifecycle;
                accepted.current_phase = current.current_phase;
                accepted.catalog_revision = current.catalog_revision;
                accepted.already_terminal = matches!(
                    current.lifecycle,
                    microsandbox_protocol::supervisor::OperationLifecycle::Succeeded
                        | microsandbox_protocol::supervisor::OperationLifecycle::Failed
                        | microsandbox_protocol::supervisor::OperationLifecycle::Canceled
                        | microsandbox_protocol::supervisor::OperationLifecycle::Superseded
                );
                encoded(accepted)?
            }
            "sandbox.start" => {
                let request: Mutation<StartSandboxIntent> =
                    envelope.payload().map_err(invalid_payload)?;
                let canonical = canonical_payload(&request)?;
                encoded(
                    self.store
                        .accept_start(&request, &canonical)
                        .await?
                        .operation,
                )?
            }
            kind @ ("sandbox.stop" | "sandbox.drain" | "sandbox.kill" | "sandbox.remove") => {
                let request: Mutation<SandboxActionIntent> =
                    envelope.payload().map_err(invalid_payload)?;
                let canonical = canonical_payload(&request)?;
                let kind: &'static str = match kind {
                    "sandbox.stop" => "sandbox.stop",
                    "sandbox.drain" => "sandbox.drain",
                    "sandbox.kill" => "sandbox.kill",
                    _ => "sandbox.remove",
                };
                encoded(
                    self.store
                        .accept_action(kind, &request, &canonical)
                        .await?
                        .operation,
                )?
            }
            "sandbox.restart" => {
                let request: Mutation<RestartSandboxIntent> =
                    envelope.payload().map_err(invalid_payload)?;
                let canonical = canonical_payload(&request)?;
                let action = Mutation {
                    supervisor_request_id: request.supervisor_request_id,
                    expected_catalog_revision: request.expected_catalog_revision,
                    intent: SandboxActionIntent {
                        sandbox: request.intent.sandbox,
                    },
                };
                encoded(
                    self.store
                        .accept_action("sandbox.restart", &action, &canonical)
                        .await?
                        .operation,
                )?
            }
            "sandbox.modify" => {
                let request: MutationSubmission<ModifySandboxIntent> =
                    envelope.payload().map_err(invalid_payload)?;
                if !request.validate() {
                    return Err(SupervisorServiceError::InvalidRequest(
                        "invalid modification delivery".into(),
                    ));
                }
                let mut accepted = self.store.accept_modify(&request.durable).await?.operation;
                if let Some(delivery) = request.transient_inputs
                    && self.store.operation(accepted.operation_id).await?.lifecycle
                        == microsandbox_protocol::supervisor::OperationLifecycle::Blocked
                    && let Some(current) = self
                        .attach_initial_inputs(
                            accepted.operation_id,
                            accepted.supervisor_request_id,
                            delivery,
                        )
                        .await?
                {
                    accepted.lifecycle = current.lifecycle;
                    accepted.current_phase = current.current_phase;
                    accepted.catalog_revision = current.catalog_revision;
                }
                encoded(accepted)?
            }
            kind @ ("sandbox.pause" | "sandbox.resume") => {
                let request: Mutation<ResidentStateIntent> =
                    envelope.payload().map_err(invalid_payload)?;
                let canonical = canonical_payload(&request)?;
                let kind = if kind == "sandbox.pause" {
                    "sandbox.pause"
                } else {
                    "sandbox.resume"
                };
                encoded(
                    self.store
                        .accept_scoped_mutation(
                            kind,
                            request.supervisor_request_id,
                            request.expected_catalog_revision,
                            &request.intent.sandbox,
                            &canonical,
                        )
                        .await?
                        .operation,
                )?
            }
            "sandbox.touch" => {
                let request: Mutation<TouchSandboxIntent> =
                    envelope.payload().map_err(invalid_payload)?;
                let canonical = canonical_payload(&request)?;
                encoded(
                    self.store
                        .accept_scoped_mutation(
                            "sandbox.touch",
                            request.supervisor_request_id,
                            request.expected_catalog_revision,
                            &request.intent.sandbox,
                            &canonical,
                        )
                        .await?
                        .operation,
                )?
            }
            "sandbox.fork" => {
                let request: Mutation<ForkSandboxIntent> =
                    envelope.payload().map_err(invalid_payload)?;
                let canonical = canonical_payload(&request)?;
                encoded(
                    self.store
                        .accept_fork(&request, &canonical)
                        .await?
                        .operation,
                )?
            }
            "sandbox.compact" => {
                let request: Mutation<CompactSandboxIntent> =
                    envelope.payload().map_err(invalid_payload)?;
                let canonical = canonical_payload(&request)?;
                encoded(
                    self.store
                        .accept_scoped_mutation(
                            "sandbox.compact",
                            request.supervisor_request_id,
                            request.expected_catalog_revision,
                            &request.intent.sandbox,
                            &canonical,
                        )
                        .await?
                        .operation,
                )?
            }
            "snapshot.create" => {
                let request: Mutation<CreateSnapshotIntent> =
                    envelope.payload().map_err(invalid_payload)?;
                if !request.intent.options.validate() {
                    return Err(SupervisorServiceError::InvalidRequest(
                        "snapshot destination must be an absolute host path".into(),
                    ));
                }
                let canonical = canonical_payload(&request)?;
                encoded(
                    self.store
                        .accept_scoped_mutation(
                            "snapshot.create",
                            request.supervisor_request_id,
                            request.expected_catalog_revision,
                            &request.intent.sandbox,
                            &canonical,
                        )
                        .await?
                        .operation,
                )?
            }
            "snapshot.create_archive" => {
                let request: Mutation<CreateSnapshotArchiveIntent> =
                    envelope.payload().map_err(invalid_payload)?;
                if !request.intent.options.validate()
                    || !Path::new(&request.intent.output_path).is_absolute()
                    || request.intent.output_path.contains('\0')
                {
                    return Err(SupervisorServiceError::InvalidRequest(
                        "snapshot destinations must be absolute host paths".into(),
                    ));
                }
                let canonical = canonical_payload(&request)?;
                encoded(
                    self.store
                        .accept_scoped_mutation(
                            "snapshot.create_archive",
                            request.supervisor_request_id,
                            request.expected_catalog_revision,
                            &request.intent.sandbox,
                            &canonical,
                        )
                        .await?
                        .operation,
                )?
            }
            "snapshot.restore" | "snapshot.restore.limited" => {
                let request: MutationSubmission<RestoreSnapshotIntent> =
                    envelope.payload().map_err(invalid_payload)?;
                if !request.validate()
                    || envelope.t.ends_with(".limited")
                        == request
                            .durable
                            .mutation
                            .intent
                            .create_options
                            .jail_limits
                            .is_empty()
                {
                    return Err(SupervisorServiceError::InvalidRequest(
                        "restore submission is invalid".into(),
                    ));
                }
                let _guard = self
                    .launch_admission_guard(&request.durable.mutation.intent.isolation_profile)
                    .await?;
                let mut accepted = self.store.accept_restore(&request.durable).await?.operation;
                if let Some(delivery) = request.transient_inputs {
                    let current = self.store.operation(accepted.operation_id).await?;
                    if current.lifecycle
                        == microsandbox_protocol::supervisor::OperationLifecycle::Blocked
                        && let Some(active) = self
                            .attach_initial_inputs(
                                accepted.operation_id,
                                accepted.supervisor_request_id,
                                delivery,
                            )
                            .await?
                    {
                        accepted.lifecycle = active.lifecycle;
                        accepted.current_phase = active.current_phase;
                        accepted.catalog_revision = active.catalog_revision;
                    }
                }
                let current = self.store.operation(accepted.operation_id).await?;
                accepted.lifecycle = current.lifecycle;
                accepted.current_phase = current.current_phase;
                accepted.catalog_revision = current.catalog_revision;
                accepted.already_terminal = matches!(
                    current.lifecycle,
                    microsandbox_protocol::supervisor::OperationLifecycle::Succeeded
                        | microsandbox_protocol::supervisor::OperationLifecycle::Failed
                        | microsandbox_protocol::supervisor::OperationLifecycle::Canceled
                        | microsandbox_protocol::supervisor::OperationLifecycle::Superseded
                );
                encoded(accepted)?
            }
            _ => {
                return Err(SupervisorServiceError::InvalidRequest(
                    "unsupported supervisor message".into(),
                ));
            }
        };
        let response_kind = match envelope.t.as_str() {
            "supervisor.status" => "supervisor.status.result",
            "supervisor.capabilities" => "supervisor.capabilities.result",
            "supervisor.stop" => "supervisor.stop.result",
            "sandbox.inspect" => "sandbox.inspect.result",
            "sandbox.list" => "sandbox.list.result",
            "request.get" => "request.get.result",
            "operation.get" => "operation.get.result",
            "operation.cancel" | "operation.retry" | "operation.provide_inputs" => {
                "operation.action.result"
            }
            _ => "operation.accepted",
        };
        Ok((frame.id, response_kind.into(), payload))
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl std::ops::Deref for SensitiveEnvelope {
    type Target = Envelope;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for SensitiveEnvelope {
    fn drop(&mut self) {
        self.0.p.zeroize();
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn mutation_identity(
    envelope: &Envelope,
) -> Option<microsandbox_protocol::supervisor::SupervisorRequestId> {
    if !is_mutating_message(&envelope.t)
        || envelope.t == "operation.provide_inputs"
        || envelope.v != SUPERVISOR_GENERATION
    {
        return None;
    }
    let request_id = match envelope.t.as_str() {
        "supervisor.stop" => envelope
            .payload::<StopSupervisorIntent>()
            .ok()
            .map(|intent| intent.supervisor_request_id),
        "sandbox.modify"
        | "sandbox.create"
        | "sandbox.create.limited"
        | "snapshot.restore"
        | "snapshot.restore.limited" => envelope
            .payload::<SubmissionIdentity>()
            .ok()
            .map(|identity| identity.durable.mutation.supervisor_request_id),
        _ => envelope
            .payload::<MutationIdentity>()
            .ok()
            .map(|identity| identity.supervisor_request_id),
    };
    request_id.filter(|request_id| request_id.is_uuid_v7())
}

fn is_mutating_message(kind: &str) -> bool {
    matches!(
        kind,
        "supervisor.stop"
            | "operation.cancel"
            | "operation.retry"
            | "operation.provide_inputs"
            | "sandbox.create"
            | "sandbox.create.limited"
            | "sandbox.start"
            | "sandbox.stop"
            | "sandbox.drain"
            | "sandbox.kill"
            | "sandbox.remove"
            | "sandbox.restart"
            | "sandbox.modify"
            | "sandbox.pause"
            | "sandbox.resume"
            | "sandbox.touch"
            | "sandbox.fork"
            | "sandbox.compact"
            | "snapshot.create"
            | "snapshot.create_archive"
            | "snapshot.restore"
            | "snapshot.restore.limited"
    )
}

fn mutation_replay_identity(
    envelope: &Envelope,
) -> Option<(
    String,
    microsandbox_protocol::supervisor::SupervisorRequestId,
    Vec<u8>,
)> {
    let request_id = mutation_identity(envelope)?;
    // The limited names select a decoder that understands limits, not a different
    // durable operation. Fingerprint the same kind as the admission transaction.
    let kind = match envelope.t.as_str() {
        "sandbox.create.limited" => "sandbox.create",
        "snapshot.restore.limited" => "snapshot.restore",
        other => other,
    };
    let payload = match kind {
        "supervisor.stop" => decode_canonical_payload::<StopSupervisorIntent>(envelope)?,
        "sandbox.create" => {
            let submission = envelope
                .payload::<MutationSubmission<CreateSandboxIntent>>()
                .ok()?;
            microsandbox_protocol::wire::encode(&submission.durable).ok()?
        }
        "snapshot.restore" => {
            let submission = envelope
                .payload::<MutationSubmission<RestoreSnapshotIntent>>()
                .ok()?;
            microsandbox_protocol::wire::encode(&submission.durable).ok()?
        }
        "operation.cancel" | "operation.retry" => {
            decode_canonical_payload::<Mutation<OperationSelector>>(envelope)?
        }
        "sandbox.start" => decode_canonical_payload::<Mutation<StartSandboxIntent>>(envelope)?,
        "sandbox.stop" | "sandbox.drain" | "sandbox.kill" | "sandbox.remove" => {
            decode_canonical_payload::<Mutation<SandboxActionIntent>>(envelope)?
        }
        "sandbox.restart" => decode_canonical_payload::<Mutation<RestartSandboxIntent>>(envelope)?,
        "sandbox.modify" => {
            let submission = envelope
                .payload::<MutationSubmission<ModifySandboxIntent>>()
                .ok()?;
            microsandbox_protocol::wire::encode(&submission.durable).ok()?
        }
        "sandbox.pause" | "sandbox.resume" => {
            decode_canonical_payload::<Mutation<ResidentStateIntent>>(envelope)?
        }
        "sandbox.touch" => decode_canonical_payload::<Mutation<TouchSandboxIntent>>(envelope)?,
        "sandbox.fork" => decode_canonical_payload::<Mutation<ForkSandboxIntent>>(envelope)?,
        "sandbox.compact" => decode_canonical_payload::<Mutation<CompactSandboxIntent>>(envelope)?,
        "snapshot.create" => decode_canonical_payload::<Mutation<CreateSnapshotIntent>>(envelope)?,
        "snapshot.create_archive" => {
            decode_canonical_payload::<Mutation<CreateSnapshotArchiveIntent>>(envelope)?
        }
        _ => return None,
    };
    Some((kind.to_owned(), request_id, payload))
}

fn canonical_payload<T: Serialize>(value: &T) -> SupervisorServiceResult<Vec<u8>> {
    microsandbox_protocol::wire::encode(value).map_err(|_| {
        SupervisorServiceError::InvalidRequest("request could not be canonically encoded".into())
    })
}

fn decode_canonical_payload<T>(envelope: &Envelope) -> Option<Vec<u8>>
where
    T: DeserializeOwned + Serialize,
{
    let value = envelope.payload::<T>().ok()?;
    microsandbox_protocol::wire::encode(&value).ok()
}

fn durable_rejection(error: &SupervisorServiceError) -> bool {
    matches!(
        error,
        SupervisorServiceError::InvalidRequest(_)
            | SupervisorServiceError::InvalidJailLimits(_)
            | SupervisorServiceError::UnsupportedIsolation(_)
            | SupervisorServiceError::Conflict(_)
            | SupervisorServiceError::SandboxNotFound
            | SupervisorServiceError::RequestNotFound
            | SupervisorServiceError::OperationNotFound
            | SupervisorServiceError::RetainedRejection(_)
    )
}

/// Resolve the stable local supervisor endpoint for one microsandbox home.
#[cfg(unix)]
pub fn supervisor_socket_path(home: &Path) -> PathBuf {
    home.join(microsandbox_utils::RUN_SUBDIR)
        .join("supervisor.sock")
}

/// Resolve the stable local supervisor named pipe for one microsandbox home.
#[cfg(windows)]
pub fn supervisor_socket_path(home: &Path) -> PathBuf {
    let digest = blake3::hash(home.to_string_lossy().as_bytes());
    PathBuf::from(format!(
        r"\\.\pipe\microsandbox-supervisor-{}",
        &digest.to_hex()[..32]
    ))
}

/// Hash the canonical home identity used to bind the handshake to one endpoint.
pub fn supervisor_home_digest(home: &Path) -> SupervisorServiceResult<HomeDigest> {
    Ok(HomeDigest(
        microsandbox_utils::home_identity::canonical_home_digest(home)?,
    ))
}

fn capabilities(store: &SupervisorStore) -> SupervisorCapabilities {
    let profiles = store.isolation_profiles();
    let limited = profiles.iter().any(|p| p == "linux-jail-v1");
    SupervisorCapabilities {
        request_kinds: [
            "supervisor.status",
            "supervisor.capabilities",
            "supervisor.stop",
            "supervisor.watch",
            "request.get",
            "sandbox.inspect",
            "sandbox.list",
            "sandbox.create",
            "sandbox.start",
            "sandbox.stop",
            "sandbox.drain",
            "sandbox.kill",
            "sandbox.restart",
            "sandbox.remove",
            "sandbox.modify",
            "sandbox.pause",
            "sandbox.resume",
            "sandbox.touch",
            "sandbox.fork",
            "sandbox.compact",
            "snapshot.create",
            "snapshot.create_archive",
            "snapshot.restore",
            "operation.get",
            "operation.watch",
            "operation.cancel",
            "operation.retry",
            "operation.provide_inputs",
        ]
        .into_iter()
        .chain(
            ["sandbox.create.limited", "snapshot.restore.limited"]
                .into_iter()
                .filter(|_| limited),
        )
        .map(str::to_owned)
        .collect(),
        isolation_profiles: profiles,
        host_features: [
            Some("transient_env_secrets"),
            Some("snapshot_group_modes"),
            store.managed_tls_ca_feature(),
        ]
        .into_iter()
        .flatten()
        .map(str::to_owned)
        .collect(),
        sandbox_spec_generation: if cfg!(feature = "net") { 2 } else { 1 },
        operation_result_generation: 1,
    }
}

fn effective_limits(requested: SupervisorLimits) -> SupervisorLimits {
    let defaults = SupervisorLimits::default();
    SupervisorLimits {
        max_frame_size: requested
            .max_frame_size
            .min(defaults.max_frame_size)
            .min(MAX_SUPERVISOR_FRAME_SIZE),
        max_in_flight: requested.max_in_flight.min(defaults.max_in_flight),
        max_watches: requested
            .max_watches
            .min(defaults.max_watches)
            .min(requested.max_in_flight),
    }
}

fn public_error(code: &str, message: &str) -> SupervisorError {
    SupervisorError {
        code: code.into(),
        retry_class: RetryClass::Never,
        safe_action: SafeAction::None,
        message: message.into(),
        details: Vec::new(),
    }
}

fn capacity_error(message: &str) -> SupervisorError {
    SupervisorError {
        code: "capacity".into(),
        retry_class: RetryClass::SameRequest,
        safe_action: SafeAction::RetrySameRequest,
        message: message.into(),
        details: Vec::new(),
    }
}

fn invalid_payload(_: microsandbox_protocol::wire::WireError) -> SupervisorServiceError {
    SupervisorServiceError::InvalidRequest("invalid supervisor payload".into())
}

fn encoded(value: impl serde::Serialize) -> SupervisorServiceResult<Vec<u8>> {
    microsandbox_protocol::wire::encode(&value)
        .map_err(|_| SupervisorServiceError::InvalidRequest("response encoding failed".into()))
}

fn protocol_error(error: microsandbox_protocol::ProtocolError) -> SupervisorServiceError {
    match error {
        microsandbox_protocol::ProtocolError::Io(error) => error.into(),
        other => SupervisorServiceError::InvalidRequest(other.to_string()),
    }
}

fn incomplete_frame_timeout(context: &str) -> SupervisorServiceError {
    SupervisorServiceError::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        format!("{context} timed out"),
    ))
}

/// Read one application frame without expiring a completely idle established connection.
///
/// Once the peer sends the first length byte, the remainder shares the setup deadline so a
/// partial frame cannot retain one of the bounded connection slots indefinitely.
async fn read_application_frame<S>(
    stream: &mut S,
    max_frame_size: u32,
) -> SupervisorServiceResult<Option<RawFrame>>
where
    S: AsyncRead + Unpin,
{
    let mut prefix = [0_u8; 4];
    let read = stream.read(&mut prefix[..1]).await?;
    if read == 0 {
        return Ok(None);
    }
    let frame = tokio::time::timeout(DEFAULT_SUPERVISOR_SETUP_TIMEOUT, async {
        stream.read_exact(&mut prefix[1..]).await?;
        let length = u32::from_be_bytes(prefix);
        if !(5..=max_frame_size).contains(&length) {
            return Err(SupervisorServiceError::InvalidRequest(
                "invalid supervisor application frame length".into(),
            ));
        }
        let mut encoded = vec![0_u8; length as usize];
        stream.read_exact(&mut encoded).await?;
        let id = u32::from_be_bytes(encoded[..4].try_into().expect("fixed correlation ID"));
        let body = encoded.split_off(5);
        Ok(RawFrame {
            id,
            flags: encoded[4],
            body,
        })
    })
    .await
    .map_err(|_| incomplete_frame_timeout("supervisor application frame"))??;
    Ok(Some(frame))
}

async fn read_handshake<S>(stream: &mut S) -> SupervisorServiceResult<SupervisorHello>
where
    S: AsyncRead + Unpin,
{
    let mut magic = [0; 4];
    stream.read_exact(&mut magic).await?;
    if &magic != SUPERVISOR_MAGIC {
        return Err(SupervisorServiceError::InvalidRequest(
            "invalid supervisor preamble".into(),
        ));
    }
    let length = stream.read_u32().await?;
    if !(5..=MAX_SUPERVISOR_HANDSHAKE_FRAME_SIZE).contains(&length) {
        return Err(SupervisorServiceError::InvalidRequest(
            "invalid supervisor handshake frame length".into(),
        ));
    }
    let id = stream.read_u32().await?;
    let flags = stream.read_u8().await?;
    let mut body = vec![0_u8; length as usize - 5];
    stream.read_exact(&mut body).await?;
    let frame = RawFrame { id, flags, body };
    let envelope = Envelope::decode(&frame.body)
        .map_err(|_| SupervisorServiceError::InvalidRequest("invalid supervisor hello".into()))?;
    if frame.id != 0
        || frame.flags != 0
        || envelope.v != SUPERVISOR_HANDSHAKE_GENERATION
        || envelope.t != "supervisor.hello"
    {
        return Err(SupervisorServiceError::InvalidRequest(
            "invalid supervisor hello routing".into(),
        ));
    }
    let hello: SupervisorHello = envelope.payload().map_err(invalid_payload)?;
    hello.validate().map_err(|_| {
        SupervisorServiceError::InvalidRequest("invalid supervisor hello fields".into())
    })?;
    if hello.min_generation < MIN_SUPERVISOR_GENERATION
        && hello.max_generation < MIN_SUPERVISOR_GENERATION
    {
        return Err(SupervisorServiceError::InvalidRequest(
            "unsupported supervisor generation".into(),
        ));
    }
    Ok(hello)
}

async fn write_setup_error<S>(stream: &mut S, error: SupervisorError) -> SupervisorServiceResult<()>
where
    S: AsyncWrite + Unpin,
{
    write_envelope(stream, 0, FLAG_TERMINAL, "supervisor.error", &error).await
}

async fn write_envelope<S>(
    stream: &mut S,
    id: u32,
    flags: u8,
    kind: &str,
    payload: &impl serde::Serialize,
) -> SupervisorServiceResult<()>
where
    S: AsyncWrite + Unpin,
{
    let frame = Envelope::new(SUPERVISOR_HANDSHAKE_GENERATION, kind, payload)
        .map_err(|_| SupervisorServiceError::InvalidRequest("response encoding failed".into()))?
        .frame(id, flags)
        .map_err(|_| SupervisorServiceError::InvalidRequest("response framing failed".into()))?;
    tokio::time::timeout(
        RESPONSE_WRITE_TIMEOUT,
        codec::write_raw_frame(stream, &frame),
    )
    .await
    .map_err(|_| incomplete_frame_timeout("supervisor setup response"))?
    .map_err(protocol_error)
}

#[cfg(unix)]
fn prepare_socket_parent(socket_path: &Path) -> SupervisorServiceResult<()> {
    let parent = socket_path.parent().ok_or_else(|| {
        SupervisorServiceError::InvalidRequest("supervisor socket has no parent".into())
    })?;
    std::fs::create_dir_all(parent)?;
    let metadata = std::fs::symlink_metadata(parent)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(SupervisorServiceError::InvalidRequest(
            "supervisor run path is not a real directory".into(),
        ));
    }
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(unix)]
fn acquire_singleton_lock(socket_path: &Path) -> SupervisorServiceResult<File> {
    let parent = socket_path.parent().ok_or_else(|| {
        SupervisorServiceError::InvalidRequest("supervisor socket has no parent".into())
    })?;
    std::fs::create_dir_all(parent)?;
    let file = open_lock_file(&parent.join("supervisor.lock"))?;
    if !try_lock_exclusive(&file)? {
        return Err(SupervisorServiceError::Conflict(
            "another supervisor owns this microsandbox home".into(),
        ));
    }
    Ok(file)
}

#[cfg(unix)]
fn remove_stale_socket(socket_path: &Path) -> SupervisorServiceResult<()> {
    match std::fs::symlink_metadata(socket_path) {
        Ok(metadata) if metadata.file_type().is_socket() => std::fs::remove_file(socket_path)?,
        Ok(_) => {
            return Err(SupervisorServiceError::InvalidRequest(
                "supervisor endpoint exists and is not a socket".into(),
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

#[cfg(unix)]
fn verify_peer(stream: &tokio::net::UnixStream) -> SupervisorServiceResult<()> {
    let fd = stream.as_raw_fd();
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        let mut uid = 0;
        let mut gid = 0;
        if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if uid != unsafe { libc::geteuid() } {
            return Err(SupervisorServiceError::InvalidRequest(
                "supervisor peer user does not match endpoint owner".into(),
            ));
        }
    }
    #[cfg(target_os = "linux")]
    {
        let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
        let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut credentials as *mut _ as *mut _,
                &mut length,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        if credentials.uid != unsafe { libc::geteuid() } {
            return Err(SupervisorServiceError::InvalidRequest(
                "supervisor peer user does not match endpoint owner".into(),
            ));
        }
    }
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, unix))]
#[path = "server/payload_tests.rs"]
mod payload_tests;

#[cfg(test)]
#[path = "server/frame_tests.rs"]
mod frame_tests;

#[cfg(all(test, unix))]
mod tests {
    use ciborium::Value;
    use tokio::io::AsyncWriteExt as _;

    use microsandbox::context::LocalContext;
    use microsandbox_protocol::supervisor::{
        ClientInstanceId, SandboxActionIntent, SandboxLocator, StopSupervisorIntent,
        SupervisorRequestId, WatchCatalog,
    };
    use microsandbox_supervisor_client::{
        GetSupervisorStatus, StopSupervisor, SupervisorClient, SupervisorClientConfig,
        WatchSupervisor, decode_catalog_event,
    };

    use super::*;

    #[test]
    fn semantic_replay_canonicalizes_equivalent_cbor_map_order() {
        let request = Mutation {
            supervisor_request_id: SupervisorRequestId([7; 16]),
            expected_catalog_revision: Some(42),
            intent: SandboxActionIntent {
                sandbox: SandboxLocator::Name {
                    name: "canonical".into(),
                },
            },
        };
        let canonical = microsandbox_protocol::wire::encode(&request).unwrap();
        let Value::Map(mut fields) = microsandbox_protocol::wire::decode_value(&canonical).unwrap()
        else {
            panic!("mutation must encode as a record");
        };
        fields.reverse();
        let reordered = microsandbox_protocol::wire::encode(&Value::Map(fields)).unwrap();
        assert_ne!(canonical, reordered);

        let envelope = Envelope {
            v: SUPERVISOR_GENERATION,
            t: "sandbox.stop".into(),
            p: reordered,
        };
        assert_eq!(
            decode_canonical_payload::<Mutation<SandboxActionIntent>>(&envelope).unwrap(),
            canonical
        );
    }

    #[tokio::test]
    async fn handshake_rejects_an_oversized_frame_before_payload_allocation() {
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(SUPERVISOR_MAGIC).await.unwrap();
        client
            .write_u32(MAX_SUPERVISOR_HANDSHAKE_FRAME_SIZE + 1)
            .await
            .unwrap();
        let error = read_handshake(&mut server).await.unwrap_err();
        assert!(error.to_string().contains("handshake frame length"));
    }

    #[tokio::test]
    async fn application_frame_reader_preserves_idle_eof_and_decodes_a_complete_frame() {
        let (mut client, mut server) = tokio::io::duplex(256);
        let frame = Envelope::new(SUPERVISOR_GENERATION, "supervisor.status", &Empty {})
            .unwrap()
            .frame(23, 0)
            .unwrap();
        codec::write_raw_frame(&mut client, &frame).await.unwrap();
        drop(client);

        let decoded = read_application_frame(&mut server, MAX_SUPERVISOR_FRAME_SIZE)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(decoded.id, frame.id);
        assert_eq!(decoded.flags, frame.flags);
        assert_eq!(decoded.body, frame.body);
        assert!(
            read_application_frame(&mut server, MAX_SUPERVISOR_FRAME_SIZE)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn idle_shutdown_ignores_connections_but_waits_for_active_requests() {
        let directory = crate::test_home::private_home();
        let backend = LocalContext::builder()
            .home(directory.path())
            .build()
            .unwrap();
        let server = SupervisorServer::from_backend(Arc::new(backend), LaunchProfile::Autostarted)
            .await
            .unwrap();
        let active_request = server
            .aggregate_requests
            .clone()
            .try_acquire_owned()
            .unwrap();
        assert!(!server.begin_idle_shutdown().await.unwrap());
        assert!(!server.draining.load(Ordering::Acquire));

        drop(active_request);
        assert!(server.begin_idle_shutdown().await.unwrap());
        assert!(server.status().await.unwrap().draining);
    }

    #[tokio::test]
    async fn saturated_watch_uses_reserved_typed_terminal_path() {
        let directory = crate::test_home::private_home();
        let backend = LocalContext::builder()
            .home(directory.path())
            .build()
            .unwrap();
        let server = SupervisorServer::from_backend(Arc::new(backend), LaunchProfile::Autostarted)
            .await
            .unwrap();
        let (mut client, transport) = tokio::io::duplex(4 * 1024);
        let (abort, _) = tokio::sync::watch::channel(false);
        let writer = Arc::new(ConnectionWriter {
            stream: tokio::sync::Mutex::new(tokio::io::split(transport).1),
            frame_budget: Arc::new(tokio::sync::Semaphore::new(0)),
            byte_budget: Arc::new(tokio::sync::Semaphore::new(0)),
            abort,
        });

        assert!(
            !server
                .write_watch_item(&writer, 7, "supervisor.event".into(), vec![0xa0])
                .await
                .unwrap()
        );
        server
            .write_watch_capacity_end(&writer, 7, "supervisor.watch.end", 41)
            .await
            .unwrap();

        let frame = codec::read_raw_frame(&mut client).await.unwrap();
        assert_eq!(frame.id, 7);
        assert_eq!(frame.flags, FLAG_TERMINAL);
        let envelope = Envelope::decode(&frame.body).unwrap();
        assert_eq!(envelope.t, "supervisor.watch.end");
        let end: WatchEnd = envelope.payload().unwrap();
        assert_eq!(end.final_catalog_revision, 41);
        assert_eq!(end.disposition, StreamDisposition::Failed);
        assert_eq!(end.error.unwrap().code, "resource_exhausted");
    }

    #[tokio::test]
    async fn serves_a_real_authenticated_status_exchange() {
        let directory = crate::test_home::private_home();
        let backend = LocalContext::builder()
            .home(directory.path())
            .build()
            .unwrap();
        let digest = supervisor_home_digest(directory.path()).unwrap();
        let server = SupervisorServer::from_backend(Arc::new(backend), LaunchProfile::Autostarted)
            .await
            .unwrap();
        let socket = server.socket_path().to_path_buf();
        let task = tokio::spawn(server.serve());
        for _ in 0..100 {
            if socket.exists() {
                break;
            }
            if task.is_finished() {
                panic!("supervisor exited before readiness: {:?}", task.await);
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(socket.exists(), "supervisor did not publish its endpoint");
        let client = SupervisorClient::connect(
            &socket,
            SupervisorClientConfig::new(ClientInstanceId([1; 16]), digest),
        )
        .await
        .unwrap();
        let status = client.request_typed(&GetSupervisorStatus).await.unwrap();
        assert_eq!(status.launch_profile, LaunchProfile::Autostarted);
        assert!(status.reconciled);
        let mut concurrent = tokio::task::JoinSet::new();
        for _ in 0..32 {
            let client = client.clone();
            concurrent.spawn(async move { client.request_typed(&GetSupervisorStatus).await });
        }
        while let Some(status) = concurrent.join_next().await {
            assert!(status.unwrap().unwrap().reconciled);
        }
        let mut watch = client
            .stream(
                WatchSupervisor(WatchCatalog {
                    after_revision: status.catalog_revision,
                    sandbox_lineage_ids: Vec::new(),
                    operation_ids: Vec::new(),
                    event_families: Vec::new(),
                })
                .message()
                .unwrap(),
            )
            .await
            .unwrap();
        let boundary = tokio::time::timeout(std::time::Duration::from_secs(1), watch.recv())
            .await
            .unwrap()
            .unwrap()
            .expect("catalog watch ended before its resume boundary");
        let boundary = decode_catalog_event(boundary).unwrap();
        assert_eq!(boundary.catalog_revision, status.catalog_revision);
        assert_eq!(boundary.event_kind, "supervisor.snapshot_boundary");
        watch.close();
        let stopped = client
            .request_typed(&StopSupervisor(StopSupervisorIntent {
                supervisor_request_id: SupervisorRequestId([
                    0, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 1,
                ]),
            }))
            .await
            .unwrap();
        assert!(stopped.accepted);
        client.close().await;
        tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}
