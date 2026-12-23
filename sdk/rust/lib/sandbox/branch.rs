//! Direct local execution forking through the existing control and restore paths.

#[cfg(feature = "local")]
use std::path::Path;
use std::sync::Arc;
#[cfg(feature = "local")]
use std::sync::Mutex;
#[cfg(feature = "local")]
use std::time::{Duration, Instant};

#[cfg(all(feature = "local", not(target_os = "linux")))]
use microsandbox_control_client::CreateBranch;
#[cfg(feature = "local")]
use microsandbox_runtime::checkpoint::LocalBranchState;
#[cfg(all(feature = "local", target_os = "linux"))]
use microsandbox_runtime::control::ControlRequest;
#[cfg(feature = "local")]
use microsandbox_runtime::launch::{CheckpointRestoreConfig, RootfsUpperLayerConfig};
use microsandbox_types::GuestFlush;

use crate::context::Context;
#[cfg(feature = "local")]
use crate::context::local::creation::CreationStorage;
use crate::context::sandbox::SandboxIdentity;
#[cfg(feature = "local")]
use crate::context::{ControlSession, LocalContext};
use crate::{MicrosandboxError, MicrosandboxResult};

#[cfg(feature = "local")]
use super::SandboxStatus;
use super::{Sandbox, SandboxBuilder, SandboxConfig, SandboxRecord};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Bound recovery scans across batches and rapid checkpoint chains within this SDK process.
#[cfg(feature = "local")]
static LAST_MEMORY_SWEEP: Mutex<Option<Instant>> = Mutex::new(None);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Configure a new local sandbox that starts from a running or paused sandbox's state.
pub struct ForkBuilder {
    pub(super) config: ForkConfig,
}

/// Configure several children that share one capture of the source sandbox.
pub struct ForkManyBuilder {
    pub(super) config: ForkConfig,
    names: Vec<String>,
}

/// Settings and preparation shared by single-child and batch forks.
pub(super) struct ForkConfig {
    guest_flush: GuestFlush,
    backend: Arc<dyn Context>,
    source: String,
    identity: SandboxIdentity,
    pub(super) inner: SandboxBuilder,
    record_integrity: bool,
}

/// Result for one requested child. Other children are not rolled back on startup failure.
pub struct ForkOutcome {
    /// Requested child name.
    pub name: String,
    /// Started child, or its individual startup error.
    pub result: MicrosandboxResult<Sandbox>,
}

/// Deprecated spelling for a live fork builder.
#[deprecated(note = "use ForkBuilder instead")]
pub type BranchBuilder = ForkBuilder;

/// Deprecated spelling for a capture-once live fork builder.
#[deprecated(note = "use ForkManyBuilder instead")]
pub type BranchManyBuilder = ForkManyBuilder;

/// Deprecated spelling for a live fork outcome.
#[deprecated(note = "use ForkOutcome instead")]
pub type BranchOutcome = ForkOutcome;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Sandbox {
    /// Deprecated spelling for live execution forking.
    #[deprecated(note = "use fork instead")]
    pub fn branch(&self, name: impl Into<String>) -> ForkBuilder {
        self.fork(name)
    }

    /// Deprecated spelling for capture-once live forking.
    #[deprecated(note = "use fork_many instead")]
    pub fn branch_many(
        &self,
        names: impl IntoIterator<Item = impl Into<String>>,
    ) -> ForkManyBuilder {
        self.fork_many(names)
    }

    /// Capture one point in time for all names; no durable snapshot is published.
    pub fn fork_many(&self, names: impl IntoIterator<Item = impl Into<String>>) -> ForkManyBuilder {
        ForkManyBuilder::new(self.fork(""), names)
    }

    /// Fork current execution into an independent local child using private CoW RAM.
    /// The source keeps its running/paused state; no durable full snapshot is created.
    pub fn fork(&self, name: impl Into<String>) -> ForkBuilder {
        ForkBuilder::new(
            self.backend().clone(),
            self.name(),
            self.identity(),
            name.into(),
        )
    }
}

impl SandboxRecord {
    /// Deprecated spelling for live execution forking.
    #[deprecated(note = "use fork instead")]
    pub fn branch(&self, name: impl Into<String>) -> ForkBuilder {
        self.fork(name)
    }

    /// Deprecated spelling for capture-once live forking.
    #[deprecated(note = "use fork_many instead")]
    pub fn branch_many(
        &self,
        names: impl IntoIterator<Item = impl Into<String>>,
    ) -> ForkManyBuilder {
        self.fork_many(names)
    }

    /// Capture one point in time for all names without connecting to the source guest.
    pub fn fork_many(&self, names: impl IntoIterator<Item = impl Into<String>>) -> ForkManyBuilder {
        ForkManyBuilder::new(self.fork(""), names)
    }

    /// Fork a running or user-paused local sandbox without connecting to its guest.
    pub fn fork(&self, name: impl Into<String>) -> ForkBuilder {
        ForkBuilder::new(
            self.backend.clone(),
            self.name(),
            self.identity(),
            name.into(),
        )
    }
}

impl ForkConfig {
    fn new(
        backend: Arc<dyn Context>,
        source: &str,
        identity: SandboxIdentity,
        name: String,
    ) -> Self {
        let mut inner = SandboxBuilder::new(name);
        // A fork inherits its active environment; the creation builder's empty env is not a clear.
        inner.config.spec.clear_env_mut();

        Self {
            backend,
            source: source.into(),
            identity,
            inner,
            record_integrity: false,
            guest_flush: GuestFlush::Auto,
        }
    }

    /// Resolve host paths and validate the child settings before starting a capture.
    fn prepare(&mut self) -> MicrosandboxResult<SandboxConfig> {
        #[cfg(feature = "local")]
        self.inner.capture_host_paths(self.backend.as_ref())?;

        let caller_config_overrides = std::mem::take(&mut self.inner.config);
        let mut child_config = caller_config_overrides.clone().into_config();
        child_config.caller_config_overrides = Some(Box::new(caller_config_overrides));

        SandboxBuilder::validate_vsock_routes(&child_config)?;
        if let Some(error) = self.inner.build_error.take() {
            return Err(error);
        }

        Ok(child_config)
    }
}

impl ForkManyBuilder {
    /// Deprecated spelling for starting live forks.
    #[deprecated(note = "use fork instead")]
    pub async fn branch(self) -> MicrosandboxResult<Vec<ForkOutcome>> {
        self.fork().await
    }

    fn new(inner: ForkBuilder, names: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            config: inner.config,
            names: names.into_iter().map(Into::into).collect(),
        }
    }

    /// Select optional guest writeback for the single shared capture.
    pub fn guest_flush(mut self, policy: GuestFlush) -> Self {
        self.config.guest_flush = policy;
        self
    }

    /// Apply disk content integrity to the single shared capture.
    pub fn record_integrity(mut self) -> Self {
        self.config.record_integrity = true;
        self
    }

    /// Validate the batch, capture once, and return one startup outcome per name.
    /// Validation/capture failures fail the batch; later child failures do not recapture.
    pub async fn fork(mut self) -> MicrosandboxResult<Vec<ForkOutcome>> {
        let child_config = self.config.prepare()?;
        #[cfg(feature = "local")]
        if let Some(local) = self.config.backend.as_local() {
            let SandboxIdentity::Local(expected_id) = self.config.identity else {
                return Err(MicrosandboxError::InvalidConfig(
                    "supervised forking requires a local source".into(),
                ));
            };
            if let Some(sandbox) =
                crate::supervisor::supervised_locator(local, &self.config.source, Some(expected_id))
                    .await?
            {
                return crate::supervisor::fork_many(
                    self.config.backend.clone(),
                    local,
                    &self.config.source,
                    sandbox,
                    child_config,
                    self.config.record_integrity,
                    self.names,
                    self.config.guest_flush,
                )
                .await;
            }
        }
        super::branch_batch::branch_many(
            self.config.backend,
            &self.config.source,
            self.config.identity,
            child_config,
            self.config.record_integrity,
            self.names,
            self.config.guest_flush,
            None,
        )
        .await
    }
}

impl ForkBuilder {
    /// Deprecated spelling for starting live forks.
    #[deprecated(note = "use fork instead")]
    pub async fn branch(self) -> MicrosandboxResult<Sandbox> {
        self.fork().await
    }

    /// Deprecated spelling for live forking with startup progress.
    #[cfg(feature = "local")]
    #[deprecated(note = "use fork_with_progress instead")]
    pub fn branch_with_progress(
        self,
    ) -> MicrosandboxResult<(
        crate::CreationProgressHandle,
        tokio::task::JoinHandle<MicrosandboxResult<Sandbox>>,
    )> {
        self.fork_with_progress()
    }

    fn new(
        backend: Arc<dyn Context>,
        source: &str,
        identity: SandboxIdentity,
        name: String,
    ) -> Self {
        Self {
            config: ForkConfig::new(backend, source, identity, name),
        }
    }

    /// Require or skip optional guest writeback before this capture. Auto retains dirty RAM.
    pub fn guest_flush(mut self, policy: GuestFlush) -> Self {
        self.config.guest_flush = policy;
        self
    }

    /// Record disk content integrity for the captured layers. Off by default; RAM is not hashed.
    pub fn record_integrity(mut self) -> Self {
        self.config.record_integrity = true;
        self
    }

    /// Capture source execution and start an independent child; preserve source running/paused state.
    pub async fn fork(mut self) -> MicrosandboxResult<Sandbox> {
        let child_config = self.config.prepare()?;
        let child_name = child_config.spec.name.clone();
        #[cfg(feature = "local")]
        if let Some(local) = self.config.backend.as_local() {
            let SandboxIdentity::Local(expected_id) = self.config.identity else {
                return Err(MicrosandboxError::InvalidConfig(
                    "supervised forking requires a local source".into(),
                ));
            };
            if let Some(sandbox) =
                crate::supervisor::supervised_locator(local, &self.config.source, Some(expected_id))
                    .await?
            {
                let mut outcomes = crate::supervisor::fork_many(
                    self.config.backend.clone(),
                    local,
                    &self.config.source,
                    sandbox,
                    child_config,
                    self.config.record_integrity,
                    vec![child_name],
                    self.config.guest_flush,
                )
                .await?;
                return outcomes.remove(0).result;
            }
        }
        branch(
            self.config.backend,
            &self.config.source,
            self.config.identity,
            child_config,
            self.config.record_integrity,
            self.config.guest_flush,
        )
        .await
    }

    /// Fork with the shared startup progress and task cancellation contract.
    #[cfg(feature = "local")]
    pub fn fork_with_progress(
        mut self,
    ) -> MicrosandboxResult<(
        crate::CreationProgressHandle,
        tokio::task::JoinHandle<MicrosandboxResult<Sandbox>>,
    )> {
        self.config
            .inner
            .capture_host_paths(self.config.backend.as_ref())?;
        let (handle, sender) = crate::progress::channel();
        self.config.inner.config.creation_progress = Some(sender.downgrade());
        let task = tokio::spawn(async move {
            let result = self.fork().await;
            drop(sender);
            result
        });
        Ok((handle, task))
    }
}

/// Execute a supervisor-owned capture through the existing direct fork implementation.
#[doc(hidden)]
#[cfg(feature = "local")]
pub async fn execute_supervised_fork_many(
    backend: Arc<dyn crate::Context>,
    source: &str,
    options: SandboxConfig,
    record_integrity: bool,
    children: Vec<(String, [u8; 16])>,
    guest_flush: microsandbox_types::GuestFlush,
) -> MicrosandboxResult<Vec<ForkOutcome>> {
    let (names, lineages) = children.into_iter().unzip();
    let identity = backend
        .sandbox_ops()
        .get(backend.clone(), source)
        .await?
        .identity();
    // Keep the capture/startup state machine out of the supervisor worker's enclosing
    // future. It is much larger than an ordinary control operation in debug builds.
    Box::pin(super::branch_batch::branch_many(
        backend,
        source,
        identity,
        options,
        record_integrity,
        names,
        guest_flush,
        Some(lineages),
    ))
    .await
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

#[cfg(not(feature = "local"))]
async fn branch(
    _backend: Arc<dyn Context>,
    _source: &str,
    _identity: SandboxIdentity,
    _options: super::SandboxConfig,
    _record_integrity: bool,
    _guest_flush: GuestFlush,
) -> MicrosandboxResult<Sandbox> {
    Err(MicrosandboxError::InvalidConfig(
        "direct forking requires a local backend".into(),
    ))
}

#[cfg(feature = "local")]
async fn branch(
    backend: Arc<dyn Context>,
    source: &str,
    identity: SandboxIdentity,
    options: SandboxConfig,
    record_integrity: bool,
    guest_flush: GuestFlush,
) -> MicrosandboxResult<Sandbox> {
    let config = prepare_branch(
        backend.clone(),
        source,
        identity,
        options,
        record_integrity,
        guest_flush,
    )
    .await?;
    backend
        .sandbox_ops()
        .create_detached(backend.clone(), config)
        .await
}

/// Resolve source configuration once, shared by single-child and explicit batch operations.
#[cfg(feature = "local")]
pub(super) async fn prepare_branch(
    backend: Arc<dyn Context>,
    source: &str,
    identity: SandboxIdentity,
    options: SandboxConfig,
    record_integrity: bool,
    guest_flush: GuestFlush,
) -> MicrosandboxResult<SandboxConfig> {
    let name = options.spec.name.clone();
    super::validate_sandbox_name(&name)?;
    let local = backend.as_local().ok_or_else(|| {
        MicrosandboxError::InvalidConfig("direct forking requires a local backend".into())
    })?;
    let SandboxIdentity::Local(expected_id) = identity else {
        return Err(MicrosandboxError::InvalidConfig(
            "direct forking requires a local source".into(),
        ));
    };
    let run = {
        let _transition =
            LocalContext::acquire_sandbox_transition_guard(&local.config().run_dir(), source)
                .await?;
        local.control_run_identity(source, expected_id).await?
    };
    let handle = backend.sandbox_ops().get(backend.clone(), source).await?;
    if handle.identity() != SandboxIdentity::Local(expected_id) {
        return Err(MicrosandboxError::SandboxReplaced {
            name: source.into(),
            expected: format!("local:{expected_id}"),
            actual: handle.id().to_string(),
        });
    }
    if !matches!(
        handle.status_snapshot(),
        SandboxStatus::Running | SandboxStatus::Paused
    ) {
        return Err(MicrosandboxError::InvalidConfig(
            "branch requires a running or user-paused source".into(),
        ));
    }
    let mut config = fork_source_config(handle.active_config()?, handle.config()?);
    if !options.restore_resources.inherit
        && (config.spec.network.outbound_proxy.is_some()
            || config.spec.network.secrets.is_some()
            || config.spec.network.tls.is_some()
            || config.spec.network.trust_host_cas)
    {
        return Err(MicrosandboxError::InvalidConfig(
            "source uses host-backed proxy, TLS or secret resources; explicit compatible authorization is required (or dangerously_inherit_resources for this local source)".into(),
        ));
    }
    if options.restore_resources.inherit {
        // Resolve inherited msb-managed/ entries once before spawning fork_many siblings so later
        // queued children cannot fail if the parent rotates or deletes its secrets after capture.
        local
            .managed_secrets()
            .materialize_branch(&mut config)
            .await?;
    }

    config.caller_config_overrides = options.caller_config_overrides.clone();

    // Owned declarations contain no source host path. Retain them as the required inventory
    // until capture proves that every one has independent child backing; clear external mounts.
    config
        .spec
        .mounts
        .retain(|mount| matches!(mount, microsandbox_types::VolumeMount::Owned { .. }));
    config.spec.mounts.extend(options.spec.mounts);
    if !options.restore_resources.inherit || !options.spec.network.ports.is_empty() {
        config.spec.network.ports = options.spec.network.ports;
    }
    if let Some(user) = options.spec.runtime.user {
        config.spec.runtime.user = Some(user);
    }
    config.restore_resources = options.restore_resources;
    if !config.restore_resources.inherit {
        // Retained guest streams reset; an omitted route grants no source host access.
        config.spec.vsock = Default::default();
    }
    for route in options.spec.vsock.routes {
        config.spec.vsock.routes.retain(|existing| {
            existing.port != route.port || existing.socket_type != route.socket_type
        });
        config.spec.vsock.routes.push(route);
    }
    config.external_mount_policy = options.external_mount_policy;
    config.creation_progress = options.creation_progress;
    let session = local.control_session_for_run(source, run).await?;
    let capabilities = session.capabilities();
    if !capabilities.branch_create {
        return Err(MicrosandboxError::Runtime(
            "source runtime does not support direct local branching".into(),
        ));
    }
    if !capabilities.optional_disk_integrity {
        return Err(MicrosandboxError::Runtime(
            "source runtime lacks optional disk integrity; restart with the matching runtime"
                .into(),
        ));
    }
    #[cfg(target_os = "linux")]
    if !capabilities.branch_memfd && !capabilities.branch_capture_scoped {
        return Err(MicrosandboxError::Runtime("source runtime lacks the memory-descriptor branch handoff; restart with the matching runtime".into()));
    }
    config.spec.name = name;
    config.replace_existing = false;
    config.spec.patches.clear();
    config.branch_source = Some(super::identity::BranchSource {
        guest_flush: ControlSession::capture_flush_policy(Some(capabilities), guest_flush, false)?,
        batch: None,
        record_integrity,
        name: source.into(),
        run,
    });
    config.suppress_launch_for_full_restore();
    Ok(config)
}

/// A released runtime can write an active config without the host cache binding.
#[cfg(feature = "local")]
fn fork_source_config(active: Option<SandboxConfig>, desired: SandboxConfig) -> SandboxConfig {
    let Some(active) = active else {
        return desired.clone_for_persistence();
    };
    let mut child = active.clone_for_persistence();
    if child.image_cache_dir.is_none() {
        child.image_cache_dir = desired.image_cache_dir;
    }
    child
}

/// Called only after the ordinary create path reserves the child name and directory.
/// Retain this pin through spawn, until the runtime owns its independent mapping handle.
#[cfg(feature = "local")]
pub(crate) async fn capture_child(
    local: &LocalContext,
    config: &mut SandboxConfig,
    source: &super::identity::BranchSource,
    child: &CreationStorage,
    child_id: i32,
) -> MicrosandboxResult<Arc<microsandbox_runtime::checkpoint::LocalMemoryPin>> {
    crate::runtime::protected_state::require_running(local, &source.name)?;
    if let Some(capture) = source.batch.as_ref().and_then(|batch| batch.get()) {
        let closure = child.join(".branch-restore");
        // Only local hardlinks and small directory metadata; no background copier may
        // outlive cancellation and race the create path's staging cleanup.
        crate::snapshot::stage_local_branch_closure(capture.staging.path(), &closure)?;
        config.snapshot_parent = capture.snapshot_parent.clone();
        capture.state.validate_files(&closure)?;
        return adopt_capture(
            config,
            child,
            (&local.config().home(), source.run.sandbox_id, child_id),
            closure,
            &capture.state,
            capture.pin.clone(),
        )
        .await;
    }
    reclaim_abandoned_memory(&local.cache_dir().join("memory"));
    let record_integrity = source.record_integrity;
    // Child reservation precedes capture; source transition ownership now excludes restart or
    // replacement until the exact selected generation has handed off its state.
    let _transition = Arc::new(
        LocalContext::acquire_sandbox_transition_guard(&local.config().run_dir(), &source.name)
            .await?,
    );
    local.validate_control_run(&source.name, source.run).await?;
    // Serialize with durable source captures so a child's ancestry describes its actual cut.
    let lineage = crate::snapshot::lineage::begin(local, &source.name).await?;
    config.snapshot_parent = lineage.parent.as_ref().map(ToString::to_string);
    let id = format!("branch_{:032x}", rand::random::<u128>());
    #[cfg(target_os = "linux")]
    {
        let session = local
            .control_session_for_run(&source.name, source.run)
            .await?;
        if session.capabilities().branch_capture_scoped {
            let captured = super::branch_scoped::capture(
                local,
                source,
                child,
                session,
                id,
                Arc::clone(&_transition),
                lineage.clone(),
            )
            .await?;
            local.validate_control_run(&source.name, source.run).await?;
            lineage.validate_source(local, &source.name).await?;
            publish_batch_capture(
                local,
                config,
                source,
                &captured.closure,
                captured.state.clone(),
                captured.pin.clone(),
            )?;
            drop(lineage);
            drop(_transition);
            return adopt_capture(
                config,
                child,
                (&local.config().home(), source.run.sandbox_id, child_id),
                captured.closure,
                &captured.state,
                captured.pin,
            )
            .await;
        }
    }
    // Acquired before publication: source exit or another capture cannot create an unpinned
    // eviction window before this caller opens the completed memory file.
    let _handoff = microsandbox_runtime::checkpoint::LocalMemory::reserve(
        &local.cache_dir().join("memory"),
        &id,
    )?;

    let reservation_path = child.join(".branch-reservation");
    let reservation_id = id.clone();
    let worker_storage = child.clone();

    tokio::task::spawn_blocking(move || {
        let _storage = worker_storage;
        std::fs::write(reservation_path, reservation_id)
    })
    .await
    .map_err(|error| MicrosandboxError::Runtime(format!("branch reservation: {error}")))??;

    #[cfg(not(target_os = "linux"))]
    let request = microsandbox_protocol::control::BranchCreate {
        guest_flush: source.guest_flush,
        record_integrity,
        branch_id: id.clone(),
        child_name: config.spec.name.clone(),
        memory_cache_dir: local.cache_dir().join("memory"),
    };
    #[cfg(target_os = "linux")]
    let memory = Some(microsandbox_runtime::memory_handoff::create()?);
    #[cfg(not(target_os = "linux"))]
    let memory: Option<std::fs::File> = None;
    #[cfg(target_os = "linux")]
    let request = ControlRequest::BranchCreateMemfd {
        guest_flush: source.guest_flush,
        record_integrity,
        branch_id: id.clone(),
        child_name: config.spec.name.clone(),
        memory_cache_dir: local.cache_dir().join("memory"),
        backing: None,
    };
    #[cfg(not(target_os = "linux"))]
    let response = local
        .control_session_for_run(&source.name, source.run)
        .await?
        .capture(&CreateBranch(request))
        .await
        .map_err(MicrosandboxError::ControlClient)?;
    #[cfg(target_os = "linux")]
    let response = local
        .control_request_for_run_with_memory(
            &source.name,
            source.run,
            format!("{}\n", serde_json::to_string(&request)?),
            memory.as_ref(),
        )
        .await?;
    local.validate_control_run(&source.name, source.run).await?;
    lineage.validate_source(local, &source.name).await?;
    let closure = child.join(".branch-restore");
    #[cfg(target_os = "linux")]
    let response_path = response.branch.as_ref();
    #[cfg(not(target_os = "linux"))]
    let response_path = Some(&response.path);
    if response_path != Some(&closure) {
        return Err(MicrosandboxError::Runtime(
            "branch returned an unexpected handoff path".into(),
        ));
    }
    #[allow(unused_mut)]
    let mut state = LocalBranchState::open(&closure)?;
    if state.id != id {
        return Err(MicrosandboxError::Runtime("branch identity differs".into()));
    }
    let pin = Arc::new(state.memory.pin_backing(memory.as_ref())?);
    #[cfg(target_os = "linux")]
    let pin = if crate::supervisor::current_effect_lineage().is_some()
        && state.memory.memfd_lease.is_some()
    {
        // A direct/older source keeps its released RAM accounting. At the supervised child
        // boundary the host adopts independent named backing before any child launch.
        let maximum = u64::from(
            config
                .spec
                .resources
                .max_memory_mib
                .max(config.spec.resources.memory_mib),
        )
        .checked_mul(1024 * 1024)
        .and_then(|value| value.checked_add(512 * 1024 * 1024))
        .ok_or_else(|| MicrosandboxError::Runtime("branch memory aperture overflow".into()))?;
        Arc::new(crate::runtime::protected_state::filesystem_work(
            &source.name,
            || {
                let adopted = microsandbox_runtime::checkpoint::adopt_legacy_branch_memory(
                    &mut state,
                    &pin,
                    &local.cache_dir().join("memory"),
                    maximum,
                )
                .map_err(|error| error.to_string())?;
                let mut metadata =
                    tempfile::NamedTempFile::new_in(&closure).map_err(|error| error.to_string())?;
                std::io::Write::write_all(
                    &mut metadata,
                    &serde_json::to_vec(&state).map_err(|error| error.to_string())?,
                )
                .map_err(|error| error.to_string())?;
                metadata
                    .persist(closure.join("branch.json"))
                    .map_err(|error| error.to_string())?;
                Ok(adopted)
            },
        )?)
    } else {
        pin
    };
    let state = Arc::new(state);
    publish_batch_capture(local, config, source, &closure, state.clone(), pin.clone())?;
    // The captured files and RAM are now independently retained. Child adoption
    // and readiness do not need to exclude later source lifecycle operations.
    drop(lineage);
    drop(_transition);

    let reservation_path = child.join(".branch-reservation");
    let worker_storage = child.clone();
    tokio::task::spawn_blocking(move || {
        let _storage = worker_storage;
        std::fs::remove_file(reservation_path)
    })
    .await
    .map_err(|error| {
        MicrosandboxError::Runtime(format!("branch reservation cleanup: {error}"))
    })??;

    adopt_capture(
        config,
        child,
        (&local.config().home(), source.run.sandbox_id, child_id),
        closure,
        &state,
        pin,
    )
    .await
}

#[cfg(feature = "local")]
fn publish_batch_capture(
    local: &LocalContext,
    config: &SandboxConfig,
    source: &super::identity::BranchSource,
    closure: &Path,
    state: Arc<LocalBranchState>,
    pin: Arc<microsandbox_runtime::checkpoint::LocalMemoryPin>,
) -> MicrosandboxResult<()> {
    if let Some(batch) = &source.batch {
        // Keep independent disk links before the first child can launch or fail. A sibling
        // never depends on that child's directory, and RAM is pinned rather than copied.
        let staging = tempfile::Builder::new()
            .prefix(".branch-batch-")
            .tempdir_in(local.sandboxes_dir())?;
        crate::snapshot::stage_local_branch_closure(closure, staging.path())?;
        batch
            .publish(super::branch_batch::BatchCapture {
                staging,
                pin: pin.clone(),
                state: state.clone(),
                snapshot_parent: config.snapshot_parent.clone(),
            })
            .map_err(|_| {
                MicrosandboxError::Runtime("batch capture was already established".into())
            })?;
    }
    Ok(())
}

#[cfg(feature = "local")]
async fn adopt_capture(
    config: &mut SandboxConfig,
    child: &CreationStorage,
    identities: (&std::path::Path, i32, i32),
    closure: std::path::PathBuf,
    state: &LocalBranchState,
    pin: Arc<microsandbox_runtime::checkpoint::LocalMemoryPin>,
) -> MicrosandboxResult<Arc<microsandbox_runtime::checkpoint::LocalMemoryPin>> {
    #[cfg(feature = "net")]
    if config.restore_resources.inherit
        && let Some(tls) = &mut config.spec.network.tls
        && let Some(owned) = microsandbox_runtime::checkpoint::tls_identity::inherit_for_child(
            identities.0,
            identities.1,
            identities.2,
            &tls.intercept_ca,
            &state.resources,
        )
        .map_err(MicrosandboxError::Runtime)?
    {
        tls.intercept_ca = owned;
    }
    #[cfg(not(feature = "net"))]
    let _ = identities;
    // Every sibling must retain the captured owned inventory, not just the child
    // that established the batch. External-resource choices cannot replace it.
    crate::snapshot::validate_owned_inventory(&config.spec.mounts, &state.owned_volumes)?;
    let memory_descriptor = state.memory.has_descriptor_backing();
    #[cfg(target_os = "linux")]
    {
        // Prepared launches transfer every branch backing explicitly, including named disk
        // generations. Direct launch retains its released descriptor-selection semantics.
        config.branch_memory = Some(pin.clone());
    }
    config.spec.resources.cpus = state.vcpus;
    config.spec.resources.max_cpus = state.max_cpus;
    config.spec.resources.memory_mib = state.memory_mib;
    config.spec.resources.max_memory_mib = state.max_memory_mib;
    let nested = microsandbox_runtime::checkpoint::captured_nested_virt(&state.resources)
        .map_err(MicrosandboxError::SnapshotIntegrity)?;
    // Forks retain captured execution state instead of the current host default.
    config.spec.resources.nested_virt = Some(nested);
    // The captured effective address wins over launch-time pools/defaults. Each user-mode
    // network stack is isolated; host listeners were rejected before source mutation.
    config.spec.network.interface = None;
    super::builder::apply_capture_network(config, &state.resources)?;
    let layout = match config.spec.image.oci_root_disk() {
        Some(super::RootDisk::Flat { .. }) => crate::snapshot::SnapshotRootDisk::Flat,
        Some(super::RootDisk::Tmpfs { size_mib }) => crate::snapshot::SnapshotRootDisk::Tmpfs {
            size_mib: *size_mib,
        },
        _ => crate::snapshot::SnapshotRootDisk::Managed,
    };
    let root_device = crate::snapshot::root_device(&layout);
    let root_disks = state
        .disks
        .iter()
        .filter(|disk| matches!(disk.device_id.as_str(), "vda" | "vdb"))
        .collect::<Vec<_>>();
    match root_disks.as_slice() {
        [] if matches!(layout, crate::snapshot::SnapshotRootDisk::Tmpfs { .. }) => {}
        [disk] if Some(disk.device_id.as_str()) == root_device => {
            // The shared state was decoded and validated before publication; do not
            // allocate a throwaway canonical manifest for every sibling.
            if disk.pause_generation != state.pause_generation {
                return Err(MicrosandboxError::SnapshotIntegrity(
                    "branch disk epoch differs".into(),
                ));
            }
            let sources = disk
                .layers
                .iter()
                .map(|layer| RootfsUpperLayerConfig {
                    path: closure
                        .join("layers")
                        .join(format!("{}.{}", layer.layer_id, layer.format)),
                    format: layer.format.clone(),
                })
                .collect::<Vec<_>>();
            let size = disk
                .layers
                .last()
                .ok_or_else(|| MicrosandboxError::SnapshotIntegrity("branch disk is empty".into()))?
                .virtual_size;
            config.snapshot_upper_layers =
                crate::snapshot::adopt_local_branch_for_child(&sources, size, child, &layout)
                    .await?;
        }
        _ => {
            return Err(MicrosandboxError::SnapshotIntegrity(
                "branch disk closure differs from root layout".into(),
            ));
        }
    }
    let mut mounts = crate::snapshot::materialize_owned_volumes(
        &state.owned_volumes,
        &closure,
        child,
        &config.restore_resources,
    )
    .await?;
    mounts.extend(
        crate::snapshot::materialize_additional_disks(
            &state.disks,
            &state.resources,
            &closure,
            child,
            root_device,
            &config.restore_resources,
        )
        .await?,
    );
    crate::snapshot::apply_additional_disks(config, mounts);
    config.checkpoint_restore = Some(CheckpointRestoreConfig {
        memory_descriptor,
        network_gateway_mac: microsandbox_runtime::checkpoint::captured_gateway_mac(
            &state.resources,
        )
        .map_err(MicrosandboxError::SnapshotIntegrity)?,
        external_mount_policy: config.external_mount_policy,
        external_mounts: Vec::new(),
        unavailable_disks: Default::default(),
        local_branch: true,
        forked: true,
        closure,
        checkpoint_root: String::new(),
        checkpoint_id: state.id.clone(),
    });
    config.forked = true;
    config.suppress_launch_for_full_restore();
    Ok(pin)
}

/// Schedule crash recovery before source locking/freezing, with bounded work and scan frequency.
#[cfg(feature = "local")]
fn reclaim_abandoned_memory(root: &Path) {
    let Ok(mut last) = LAST_MEMORY_SWEEP.try_lock() else {
        return;
    };
    if last.is_some_and(|last| last.elapsed() < Duration::from_secs(30)) {
        return;
    }
    *last = Some(Instant::now());
    drop(last);
    let root = root.to_owned();
    // Filesystem metadata and unlink may stall on cold or remote storage. Recovery is
    // best-effort and must not occupy the async worker that drives branch capture.
    // This shared cache sweep must not retain the child's preparation lock.
    tokio::task::spawn_blocking(move || {
        let options = microsandbox_runtime::checkpoint::MemoryPruneOptions {
            branches_only: true,
            max_entries: Some(256),
            ..Default::default()
        };
        if let Err(error) = microsandbox_runtime::checkpoint::prune_memory_cache(&root, &options) {
            tracing::debug!(%error, "deferred abandoned branch memory cleanup");
        }
    });
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, feature = "local"))]
mod tests {
    use super::*;

    fn fork() -> ForkBuilder {
        let backend = crate::test_support::local_backend(Default::default());
        ForkBuilder::new(
            Arc::new(backend),
            "source",
            SandboxIdentity::Local(1),
            "child".into(),
        )
    }

    fn assert_disk_mount(config: &SandboxConfig) {
        let mounts = &config.spec.mounts;
        assert_eq!(mounts.len(), 1);
        assert!(matches!(
            &mounts[0],
            crate::sandbox::VolumeMount::DiskImage { host, guest, .. }
                if host == Path::new("/images/seed.img") && guest == "/data"
        ));
        assert!(config.restore_resources.mapped.contains("/data"));
    }

    #[test]
    fn fork_uses_saved_cache_binding_when_active_config_predates_it() {
        let mut desired = SandboxConfig::default();
        let cache = std::env::temp_dir().join("private-image-cache");
        desired.image_cache_dir = Some(cache.clone());
        desired.manifest_digest = Some(format!("sha256:{}", "a".repeat(64)));
        let mut active = desired.clone();
        active.image_cache_dir = None;

        let mut child = fork_source_config(Some(active), desired);
        child.spec.name = "child".into();
        child.spec.image = microsandbox_types::RootfsSource::oci("alpine");
        let rebuilt = SandboxBuilder::from(child).finish(None, None).unwrap();

        assert_eq!(rebuilt.image_cache_dir, Some(cache));
        assert_eq!(
            rebuilt.manifest_digest(),
            Some(format!("sha256:{}", "a".repeat(64)).as_str())
        );
    }

    #[test]
    fn forked_bindings_survive_persistence_and_rebuild() {
        for explicit_mount in [false, true] {
            let mut fork = fork();
            if explicit_mount {
                fork = fork.volume("/extra", |v| v.tmpfs());
            }
            let mut child = fork.config.prepare().unwrap();
            child.spec.image = microsandbox_types::RootfsSource::oci("alpine");
            child
                .spec
                .env
                .push(microsandbox_types::EnvVar::new("CAPTURED", "value"));
            let captured = SandboxBuilder::new("source")
                .volume("/data", |v| v.tmpfs())
                .config
                .into_config();
            crate::snapshot::apply_additional_disks(&mut child, captured.spec.mounts);
            let json = serde_json::to_string(&child).unwrap();
            let overrides = child.caller_config_overrides_json(&json).unwrap();
            let loaded = SandboxConfig::from_stored(&json, overrides.as_deref()).unwrap();
            let rebuilt = SandboxBuilder::from(loaded).finish(None, None).unwrap();

            assert_eq!(rebuilt.spec.env, child.spec.env);
            let mut guests: Vec<_> = rebuilt
                .spec
                .mounts
                .iter()
                .map(|mount| mount.guest())
                .collect();
            guests.sort_unstable();
            assert_eq!(
                guests,
                if explicit_mount {
                    vec!["/data", "/extra"]
                } else {
                    vec!["/data"]
                }
            );
        }
    }

    #[test]
    fn fork_and_fork_many_accept_a_host_disk_volume() {
        let disk = |v: crate::sandbox::MountBuilder| v.disk("/images/seed.img");
        let single = fork().volume("/data", disk);
        assert_disk_mount(&single.config.inner.config.clone().into_config());
        let many = ForkManyBuilder::new(fork(), ["a", "b"]).volume("/data", disk);
        assert_disk_mount(&many.config.inner.config.clone().into_config());
    }

    #[test]
    fn a_later_disk_volume_replaces_a_bind_at_the_same_guest_path() {
        let builder = fork()
            .volume("/data", |v| v.bind("/host/data"))
            .volume("/data", |v| v.disk("/images/seed.img"));
        assert_disk_mount(&builder.config.inner.config.clone().into_config());
    }
}
