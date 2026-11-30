//! Supervised local-mode resolution and lifecycle admission.

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{
    fs::OpenOptions,
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use microsandbox_protocol::supervisor::{
    ClientInstanceId, CompactSandboxIntent, CompactSandboxOptions, CreateSandboxIntent,
    CreateSnapshotArchiveIntent, CreateSnapshotArchiveResult, CreateSnapshotIntent,
    CreateSnapshotResult, DurableMutation, ForkChild, ForkSandboxIntent, ForkSandboxOptions,
    ForkSandboxResult, HomeDigest, InputDeliveryId, InputRequirement, InputSlotId,
    ModifySandboxIntent, Mutation, MutationSubmission, OperationAccepted, OperationLifecycle,
    ResidentStateIntent, RestartSandboxIntent, RestoreSnapshotIntent, RuntimeBootId,
    SandboxActionIntent, SandboxCreateOptions, SandboxLineageId, SandboxLocator,
    SensitiveRegistryAuth, StartSandboxIntent, SupervisorRequestId, TouchSandboxIntent,
    TouchSandboxResult, TransientInput, TransientInputDelivery, VersionedDocument,
    WatchOperationRequest,
};
use microsandbox_supervisor_client::{
    ClientError, CompactSandbox, CreateSandbox, CreateSnapshot, CreateSnapshotArchive,
    DrainSandbox, ErrorKind, ForkSandbox, GetOperation, KillSandbox, ModifySandbox,
    OperationSelector, PauseSandbox, RemoveSandbox, Request, RestartSandbox, RestoreSnapshot,
    ResumeSandbox, StartSandbox, StopSandbox, SupervisorClient, SupervisorClientConfig,
    SupervisorClientError, SupervisorProtocol, TouchSandbox, WatchOperation,
    decode_operation_event, decode_operation_watch_end,
};
use rand::Rng;
use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

use crate::context::{Context as Backend, LocalContext as LocalBackend};
use crate::sandbox::RootfsSource;
use crate::{
    MicrosandboxError, MicrosandboxResult, RegistryAuth, Sandbox, SandboxConfig,
    SupervisorStartPolicy,
};

mod payload;
pub use payload::{
    snapshot_capture_config, supervisor_construction_config, supervisor_construction_document,
};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const START_TIMEOUT: Duration = Duration::from_secs(5);
const START_POLL_INTERVAL: Duration = Duration::from_millis(25);
const MAX_OPERATION_RECONNECTS: usize = 3;

tokio::task_local! {
    static EFFECT_SCOPE: EffectScope;
}

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Keep launch policy with the connection through every admission replay and watch reconnect.
/// This context is SDK-local; it changes no wire, runtime launch or persisted representation.
struct SupervisorConnection {
    client: SupervisorClient,
    start_policy: SupervisorStartPolicy,
}

#[derive(Clone, Copy)]
enum LifecycleAction {
    Stop,
    Drain,
    Kill,
    Remove,
}

struct EffectScope {
    operation_id: [u8; 16],
    effect_id: Vec<u8>,
    sandbox_lineage_id: Option<[u8; 16]>,
    next_request: AtomicU64,
}

#[derive(Clone, Default)]
struct ProgressObservers {
    creation: Option<tokio::sync::mpsc::WeakSender<crate::CreationProgress>>,
    pull: Option<microsandbox_image::PullProgressSender>,
}

pub(crate) struct EffectControlFence {
    pub request_id: String,
    pub operation_id: String,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SupervisorConnection {
    async fn reconnect(&self, backend: &LocalBackend) -> MicrosandboxResult<Self> {
        resolve(backend, self.start_policy).await
    }
}

impl LifecycleAction {
    fn name(self) -> &'static str {
        match self {
            Self::Stop => "stop",
            Self::Drain => "drain",
            Self::Kill => "kill",
            Self::Remove => "remove",
        }
    }
}

impl ProgressObservers {
    fn forward(&self, progress: &VersionedDocument) {
        let Ok(event) =
            microsandbox_protocol::wire::decode_record::<crate::CreationProgress>(&progress.cbor)
        else {
            return;
        };
        match event {
            crate::CreationProgress::Pull(event) => {
                if let Some(pull) = &self.pull {
                    pull.send(event);
                }
            }
            event @ crate::CreationProgress::Startup(_) => {
                crate::progress::report(&self.creation, event);
            }
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl std::ops::Deref for SupervisorConnection {
    type Target = SupervisorClient;

    fn deref(&self) -> &Self::Target {
        &self.client
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(crate) async fn create(
    backend: Arc<dyn Backend>,
    local: &LocalBackend,
    mut config: SandboxConfig,
    start_policy: SupervisorStartPolicy,
    pull_progress: Option<microsandbox_image::PullProgressSender>,
) -> MicrosandboxResult<Sandbox> {
    let client = resolve(local, start_policy).await?;
    let name = config.spec.name.clone();
    let creation_progress = config.creation_progress.clone();
    let create_options = take_create_options(&mut config);
    let (input_requirements, transient_inputs) = take_registry_auth(&mut config)?;
    let request = MutationSubmission {
        durable: DurableMutation {
            mutation: Mutation {
                supervisor_request_id: new_request_id(),
                expected_catalog_revision: None,
                intent: CreateSandboxIntent {
                    sandbox_lineage_id: new_lineage_id(),
                    name: name.clone(),
                    spec: supervisor_construction_document(&config, None)?,
                    create_options,
                    isolation_profile: "none".into(),
                },
            },
            input_requirements,
        },
        transient_inputs,
    };
    let submission = CreateSandbox(request);
    let (client, accepted) = admit_replayable_operation(local, client, &submission).await?;

    wait_for_replayable_operation(
        local,
        client,
        &submission,
        accepted.operation_id,
        &name,
        "create",
        ProgressObservers {
            creation: creation_progress,
            pull: pull_progress,
        },
    )
    .await?;

    let handle = backend.sandbox_ops().get(backend.clone(), &name).await?;
    handle.connect().await
}

pub(crate) async fn restore(
    backend: Arc<dyn Backend>,
    local: &LocalBackend,
    mut config: SandboxConfig,
    source: crate::snapshot::SnapshotReference,
    start_policy: SupervisorStartPolicy,
    pull_progress: Option<microsandbox_image::PullProgressSender>,
) -> MicrosandboxResult<Sandbox> {
    let client = resolve(local, start_policy).await?;
    let name = config.spec.name.clone();
    let creation_progress = config.creation_progress.clone();
    let create_options = take_create_options(&mut config);
    let (input_requirements, transient_inputs) = take_registry_auth(&mut config)?;
    let submission = RestoreSnapshot(MutationSubmission {
        durable: DurableMutation {
            mutation: Mutation {
                supervisor_request_id: new_request_id(),
                expected_catalog_revision: None,
                intent: RestoreSnapshotIntent {
                    sandbox_lineage_id: new_lineage_id(),
                    name: name.clone(),
                    options: supervisor_construction_document(&config, Some(source))?,
                    create_options,
                    isolation_profile: "none".into(),
                },
            },
            input_requirements,
        },
        transient_inputs,
    });
    let (client, accepted) = admit_replayable_operation(local, client, &submission).await?;
    wait_for_replayable_operation(
        local,
        client,
        &submission,
        accepted.operation_id,
        &name,
        "restore",
        ProgressObservers {
            creation: creation_progress,
            pull: pull_progress,
        },
    )
    .await?;
    backend
        .sandbox_ops()
        .get(backend.clone(), &name)
        .await?
        .connect()
        .await
}

/// Run an effect through the direct local backend without recursively re-admitting it.
#[doc(hidden)]
pub async fn with_effect_scope<F: std::future::Future>(
    operation_id: [u8; 16],
    effect_id: Vec<u8>,
    future: F,
) -> F::Output {
    EFFECT_SCOPE
        .scope(
            EffectScope {
                operation_id,
                effect_id,
                sandbox_lineage_id: None,
                next_request: AtomicU64::new(0),
            },
            future,
        )
        .await
}

/// Run an effect with the logical sandbox identity required by durable supervised launches.
#[doc(hidden)]
pub async fn with_effect_scope_for_lineage<F: std::future::Future>(
    operation_id: [u8; 16],
    effect_id: Vec<u8>,
    sandbox_lineage_id: [u8; 16],
    future: F,
) -> F::Output {
    EFFECT_SCOPE
        .scope(
            EffectScope {
                operation_id,
                effect_id,
                sandbox_lineage_id: Some(sandbox_lineage_id),
                next_request: AtomicU64::new(0),
            },
            future,
        )
        .await
}

/// Return the lineage owned by the active supervisor effect, when there is one.
///
/// Runtime launch uses this identity to opt into the durable supervised-control contract without
/// changing the launch behavior of direct callers.
pub(crate) fn current_effect_lineage() -> Option<[u8; 16]> {
    EFFECT_SCOPE
        .try_with(|scope| scope.sandbox_lineage_id)
        .ok()
        .flatten()
}

/// Open and validate one run-private journal without granting recovery directory authority to the
/// runtime process itself.
#[cfg(any(unix, windows))]
#[doc(hidden)]
pub fn scan_supervised_runtime_state(
    local: &LocalBackend,
    name: &str,
    lineage_id: SandboxLineageId,
    runtime_boot_id: RuntimeBootId,
) -> MicrosandboxResult<microsandbox_runtime::runtime_state::RuntimeStateScan> {
    let runtime_dir = local.sandboxes_dir().join(name).join("runtime");
    let directory = microsandbox_runtime::runtime_capability::runtime_state_directory(
        &runtime_dir,
        &runtime_boot_id.0,
        false,
    )
    .map_err(MicrosandboxError::Runtime)?;
    let open = |name: &str| -> MicrosandboxResult<std::fs::File> {
        let path = directory.join(name);
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(
                windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT,
            );
        }
        let file = options.open(&path).map_err(|error| {
            MicrosandboxError::Runtime(format!(
                "open supervised runtime state {}: {error}",
                path.display()
            ))
        })?;
        let metadata = file.metadata()?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if metadata.file_attributes()
                & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                != 0
            {
                return Err(MicrosandboxError::Runtime(format!(
                    "supervised runtime state is a reparse point: {}",
                    path.display()
                )));
            }
        }
        if !metadata.file_type().is_file() {
            return Err(MicrosandboxError::Runtime(format!(
                "supervised runtime state is not a regular file: {}",
                path.display()
            )));
        }
        Ok(file)
    };
    let mut journal_file = open("runtime.journal")?;
    let mut projection_a = open("runtime.projection.a")?;
    let mut projection_b = open("runtime.projection.b")?;
    let boot = format!("boot_{}", hex::encode(runtime_boot_id.0));
    let journal = microsandbox_runtime::runtime_state::scan_runtime_journal(
        &mut journal_file,
        lineage_id.0,
        &boot,
    )
    .map_err(|error| MicrosandboxError::Runtime(error.to_string()))?;
    let projection = microsandbox_runtime::runtime_state::scan_runtime_projection_slots(
        &mut projection_a,
        &mut projection_b,
        lineage_id.0,
        &boot,
        journal
            .records
            .last()
            .map(|record| record.sequence)
            .unwrap_or(0),
    )
    .map_err(|error| MicrosandboxError::Runtime(error.to_string()))?;
    Ok(microsandbox_runtime::runtime_state::RuntimeStateScan {
        journal,
        projection,
    })
}

/// Supervised descriptor journals are not yet a launch capability on other hosts.
#[cfg(not(any(unix, windows)))]
#[doc(hidden)]
pub fn scan_supervised_runtime_state(
    _local: &LocalBackend,
    _name: &str,
    _lineage_id: SandboxLineageId,
    _runtime_boot_id: RuntimeBootId,
) -> MicrosandboxResult<microsandbox_runtime::runtime_state::RuntimeStateScan> {
    Err(MicrosandboxError::Runtime(
        "supervised runtime journals are unavailable on this host".into(),
    ))
}

pub(crate) fn next_effect_control_fence() -> Option<EffectControlFence> {
    EFFECT_SCOPE
        .try_with(|scope| {
            let sequence = scope.next_request.fetch_add(1, Ordering::Relaxed);
            EffectControlFence {
                request_id: format!("{}-{sequence}", hex::encode(&scope.effect_id)),
                operation_id: hex::encode(scope.operation_id),
            }
        })
        .ok()
}

pub(crate) async fn supervised_locator(
    backend: &LocalBackend,
    name: &str,
    expected_id: Option<i32>,
) -> MicrosandboxResult<Option<SandboxLocator>> {
    if EFFECT_SCOPE.try_with(|_| ()).is_ok() {
        return Ok(None);
    }
    let row = backend
        .db()
        .await?
        .read()
        .query_one_raw(Statement::from_sql_and_values(
            DatabaseBackend::Sqlite,
            "SELECT sandbox_id, sandbox_lineage_id, preferred_control_mode FROM sandbox_local_control WHERE sandbox_name = ?",
            [name.into()],
        ))
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    if row.try_get::<String>("", "preferred_control_mode")? != "supervised" {
        return Ok(None);
    }
    let actual_id = row.try_get::<Option<i32>>("", "sandbox_id")?;
    if let Some(expected_id) = expected_id
        && actual_id != Some(expected_id)
    {
        return Err(MicrosandboxError::SandboxReplaced {
            name: name.into(),
            expected: format!("local:{expected_id}"),
            actual: actual_id
                .map(|id| format!("local:{id}"))
                .unwrap_or_else(|| "absent".into()),
        });
    }
    let lineage = row.try_get::<Vec<u8>>("", "sandbox_lineage_id")?;
    let lineage_id = lineage.try_into().map_err(|_| {
        MicrosandboxError::Runtime("supervisor catalog contains an invalid lineage identity".into())
    })?;
    Ok(Some(SandboxLocator::Lineage {
        lineage_id: SandboxLineageId(lineage_id),
    }))
}

pub(crate) async fn start(
    backend: Arc<dyn Backend>,
    local: &LocalBackend,
    name: &str,
    sandbox: SandboxLocator,
    control_mode: Option<microsandbox_protocol::supervisor::LocalControlMode>,
    detached: bool,
    start_policy: SupervisorStartPolicy,
) -> MicrosandboxResult<Sandbox> {
    let client = resolve(local, start_policy).await?;
    let request = StartSandbox(Mutation {
        supervisor_request_id: new_request_id(),
        expected_catalog_revision: None,
        intent: StartSandboxIntent {
            sandbox,
            control_mode,
            isolation_profile: None,
        },
    });
    let (client, accepted) = admit_replayable_operation(local, client, &request).await?;
    wait_for_operation(local, client, accepted.operation_id, name, "start").await?;
    let handle = backend.sandbox_ops().get(backend.clone(), name).await?;
    if control_mode == Some(microsandbox_protocol::supervisor::LocalControlMode::Direct) {
        // The supervisor durably released ownership while stopped. Start through the direct
        // backend here so attached child-watchdog and detached lifetime semantics belong to the
        // requesting SDK process, exactly as they do for an ordinary direct start.
        if detached {
            handle.start_detached().await
        } else {
            handle.start().await
        }
    } else {
        handle.connect().await
    }
}

pub(crate) async fn stop(
    local: &LocalBackend,
    name: &str,
    sandbox: SandboxLocator,
) -> MicrosandboxResult<()> {
    action(local, name, sandbox, LifecycleAction::Stop).await
}

pub(crate) async fn kill(
    local: &LocalBackend,
    name: &str,
    sandbox: SandboxLocator,
) -> MicrosandboxResult<()> {
    action(local, name, sandbox, LifecycleAction::Kill).await
}

pub(crate) async fn drain(
    local: &LocalBackend,
    name: &str,
    sandbox: SandboxLocator,
) -> MicrosandboxResult<()> {
    action(local, name, sandbox, LifecycleAction::Drain).await
}

pub(crate) async fn remove(
    local: &LocalBackend,
    name: &str,
    sandbox: SandboxLocator,
) -> MicrosandboxResult<()> {
    action(local, name, sandbox, LifecycleAction::Remove).await
}

async fn action(
    backend: &LocalBackend,
    name: &str,
    sandbox: SandboxLocator,
    action: LifecycleAction,
) -> MicrosandboxResult<()> {
    let client = resolve(backend, SupervisorStartPolicy::Autostart).await?;
    let mutation = Mutation {
        supervisor_request_id: new_request_id(),
        expected_catalog_revision: None,
        intent: SandboxActionIntent { sandbox },
    };
    let (client, accepted) = match action {
        LifecycleAction::Stop => {
            admit_replayable_operation(backend, client, &StopSandbox(mutation)).await?
        }
        LifecycleAction::Drain => {
            admit_replayable_operation(backend, client, &DrainSandbox(mutation)).await?
        }
        LifecycleAction::Kill => {
            admit_replayable_operation(backend, client, &KillSandbox(mutation)).await?
        }
        LifecycleAction::Remove => {
            admit_replayable_operation(backend, client, &RemoveSandbox(mutation)).await?
        }
    };
    wait_for_operation(backend, client, accepted.operation_id, name, action.name())
        .await
        .map(|_| ())
}

pub(crate) async fn restart(
    backend: Arc<dyn Backend>,
    local: &LocalBackend,
    name: &str,
    sandbox: SandboxLocator,
    options: crate::sandbox::RestartOptions,
) -> MicrosandboxResult<Sandbox> {
    let client = resolve(local, SupervisorStartPolicy::Autostart).await?;
    let timeout_ms = u64::try_from(options.timeout.as_millis()).unwrap_or(u64::MAX);
    let request = RestartSandbox(Mutation {
        supervisor_request_id: new_request_id(),
        expected_catalog_revision: None,
        intent: RestartSandboxIntent {
            sandbox,
            force: options.force,
            timeout_ms,
            detached: options.detached,
        },
    });
    let (client, accepted) = admit_replayable_operation(local, client, &request).await?;
    wait_for_operation(local, client, accepted.operation_id, name, "restart").await?;
    backend
        .sandbox_ops()
        .get(backend.clone(), name)
        .await?
        .connect()
        .await
}

pub(crate) async fn resident_state(
    local: &LocalBackend,
    name: &str,
    sandbox: SandboxLocator,
    paused: bool,
    guest_flush: Option<microsandbox_types::GuestFlush>,
) -> MicrosandboxResult<()> {
    let client = resolve(local, SupervisorStartPolicy::Autostart).await?;
    let mutation = Mutation {
        supervisor_request_id: new_request_id(),
        expected_catalog_revision: None,
        intent: ResidentStateIntent {
            sandbox,
            expected_runtime_boot_id: None,
            expected_pause_generation: None,
            guest_flush,
        },
    };
    let (client, accepted) = if paused {
        admit_replayable_operation(local, client, &PauseSandbox(mutation)).await?
    } else {
        admit_replayable_operation(local, client, &ResumeSandbox(mutation)).await?
    };
    wait_for_operation(
        local,
        client,
        accepted.operation_id,
        name,
        if paused { "pause" } else { "resume" },
    )
    .await
    .map(|_| ())
}

pub(crate) async fn touch(
    local: &LocalBackend,
    name: &str,
    sandbox: SandboxLocator,
) -> MicrosandboxResult<crate::SandboxTouchResult> {
    let client = resolve(local, SupervisorStartPolicy::Autostart).await?;
    let observed_at_unix_ms = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX);
    let request = TouchSandbox(Mutation {
        supervisor_request_id: new_request_id(),
        expected_catalog_revision: None,
        intent: TouchSandboxIntent {
            sandbox,
            observed_at_unix_ms,
        },
    });
    let (client, accepted) = admit_replayable_operation(local, client, &request).await?;
    let result = wait_for_operation(local, client, accepted.operation_id, name, "touch")
        .await?
        .ok_or_else(|| MicrosandboxError::Runtime("supervised touch returned no result".into()))?;
    let touched: TouchSandboxResult = microsandbox_protocol::wire::decode_record(&result.cbor)
        .map_err(|_| {
            MicrosandboxError::Runtime("supervised touch returned an invalid result".into())
        })?;
    Ok(crate::SandboxTouchResult {
        name: name.into(),
        activity_seq: touched.activity_seq,
    })
}

pub(crate) async fn modify(
    local: &LocalBackend,
    name: &str,
    sandbox: SandboxLocator,
    patch: crate::SandboxModificationPatch,
    policy: crate::ModificationPolicy,
) -> MicrosandboxResult<crate::SandboxModificationPlan> {
    let client = resolve(local, SupervisorStartPolicy::Autostart).await?;
    let request = ModifySandbox(Mutation {
        supervisor_request_id: new_request_id(),
        expected_catalog_revision: None,
        intent: ModifySandboxIntent {
            sandbox,
            patch: document(&patch)?,
            apply_policy: policy,
        },
    });
    let (client, accepted) = admit_replayable_operation(local, client, &request).await?;
    let result = wait_for_operation(local, client, accepted.operation_id, name, "modify")
        .await?
        .ok_or_else(|| MicrosandboxError::Runtime("supervised modify returned no result".into()))?;
    microsandbox_protocol::wire::decode_record(&result.cbor).map_err(|_| {
        MicrosandboxError::Runtime("supervised modify returned an invalid result".into())
    })
}

pub(crate) async fn compact(
    local: &LocalBackend,
    name: &str,
    sandbox: SandboxLocator,
    target: microsandbox_types::DiskCompactionTarget,
    layers: Option<usize>,
    plan_only: bool,
) -> MicrosandboxResult<crate::sandbox::DiskCompactionResult> {
    let client = resolve(local, SupervisorStartPolicy::Autostart).await?;
    let layers = layers
        .map(|value| {
            u64::try_from(value).map_err(|_| {
                MicrosandboxError::InvalidConfig("compaction layer limit is too large".into())
            })
        })
        .transpose()?;
    let request = CompactSandbox(Mutation {
        supervisor_request_id: new_request_id(),
        expected_catalog_revision: None,
        intent: CompactSandboxIntent {
            sandbox,
            plan_only,
            options: CompactSandboxOptions { target, layers },
        },
    });
    let (client, accepted) = admit_replayable_operation(local, client, &request).await?;
    let result = wait_for_operation(local, client, accepted.operation_id, name, "compact")
        .await?
        .ok_or_else(|| {
            MicrosandboxError::Runtime("supervised compact returned no result".into())
        })?;
    microsandbox_protocol::wire::decode_record(&result.cbor).map_err(|_| {
        MicrosandboxError::Runtime("supervised compact returned an invalid result".into())
    })
}

pub(crate) async fn create_snapshot(
    backend: Arc<dyn Backend>,
    local: &LocalBackend,
    sandbox: SandboxLocator,
    config: crate::snapshot::SnapshotConfig,
) -> MicrosandboxResult<crate::snapshot::Checkpoint> {
    let source = config.source_sandbox.clone();
    let options = payload::snapshot_capture_options(config)?;
    let client = resolve(local, SupervisorStartPolicy::Autostart).await?;
    let request = CreateSnapshot(Mutation {
        supervisor_request_id: new_request_id(),
        expected_catalog_revision: None,
        intent: CreateSnapshotIntent { sandbox, options },
    });
    let (client, accepted) = admit_replayable_operation(local, client, &request).await?;
    let result = wait_for_operation(local, client, accepted.operation_id, &source, "snapshot")
        .await?
        .ok_or_else(|| {
            MicrosandboxError::Runtime("supervised snapshot returned no result".into())
        })?;
    let result: CreateSnapshotResult = microsandbox_protocol::wire::decode_record(&result.cbor)
        .map_err(|_| {
            MicrosandboxError::Runtime("supervised snapshot returned an invalid result".into())
        })?;
    backend
        .snapshot_ops()
        .open(
            backend.clone(),
            crate::snapshot::SnapshotReference::path(result.artifact_path),
        )
        .await
}

pub(crate) async fn create_snapshot_archive(
    local: &LocalBackend,
    sandbox: SandboxLocator,
    config: crate::snapshot::SnapshotConfig,
    output: &std::path::Path,
    plain_tar: bool,
) -> MicrosandboxResult<crate::snapshot::SnapshotArchive> {
    let source = config.source_sandbox.clone();
    let options = payload::snapshot_capture_options(config)?;
    let output = std::path::absolute(output)?;
    let client = resolve(local, SupervisorStartPolicy::Autostart).await?;
    let request = CreateSnapshotArchive(Mutation {
        supervisor_request_id: new_request_id(),
        expected_catalog_revision: None,
        intent: CreateSnapshotArchiveIntent {
            sandbox,
            options,
            output_path: output.to_string_lossy().into_owned(),
            plain_tar,
        },
    });
    let (client, accepted) = admit_replayable_operation(local, client, &request).await?;
    let result = wait_for_operation(
        local,
        client,
        accepted.operation_id,
        &source,
        "snapshot archive",
    )
    .await?
    .ok_or_else(|| {
        MicrosandboxError::Runtime("supervised snapshot archive returned no result".into())
    })?;
    let result: CreateSnapshotArchiveResult =
        microsandbox_protocol::wire::decode_record(&result.cbor).map_err(|_| {
            MicrosandboxError::Runtime(
                "supervised snapshot archive returned an invalid result".into(),
            )
        })?;
    let manifest =
        microsandbox_protocol::wire::decode_record(&result.manifest.cbor).map_err(|_| {
            MicrosandboxError::Runtime(
                "supervised snapshot archive returned an invalid manifest".into(),
            )
        })?;
    Ok(crate::snapshot::SnapshotArchive::from_parts(
        result.artifact_path.into(),
        result.descriptor_digest,
        manifest,
        result.labels,
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn fork_many(
    backend: Arc<dyn Backend>,
    local: &LocalBackend,
    source: &str,
    sandbox: SandboxLocator,
    options: SandboxConfig,
    record_integrity: bool,
    names: Vec<String>,
    guest_flush: microsandbox_types::GuestFlush,
) -> MicrosandboxResult<Vec<crate::sandbox::ForkOutcome>> {
    let client = resolve(local, SupervisorStartPolicy::Autostart).await?;
    let creation_progress = options.creation_progress.clone();
    let patch = supervisor_construction_document(&options, None)?;
    let children = names
        .iter()
        .map(|name| ForkChild {
            sandbox_lineage_id: new_lineage_id(),
            name: name.clone(),
            patch: Some(patch.clone()),
        })
        .collect();
    let request = ForkSandbox(Mutation {
        supervisor_request_id: new_request_id(),
        expected_catalog_revision: None,
        intent: ForkSandboxIntent {
            sandbox,
            children,
            options: ForkSandboxOptions {
                guest_flush,
                record_integrity,
            },
        },
    });
    let (client, accepted) = admit_replayable_operation(local, client, &request).await?;
    let result = wait_for_operation_with_progress(
        local,
        client,
        accepted.operation_id,
        source,
        "fork",
        ProgressObservers {
            creation: creation_progress,
            pull: None,
        },
    )
    .await?
    .ok_or_else(|| MicrosandboxError::Runtime("supervised fork returned no result".into()))?;
    let result: ForkSandboxResult = microsandbox_protocol::wire::decode_record(&result.cbor)
        .map_err(|_| {
            MicrosandboxError::Runtime("supervised fork returned an invalid result".into())
        })?;
    Ok(resolve_fork_outcomes(backend, result).await)
}

/// A child's discovery/connection failure belongs to that child, not to the whole batch.
async fn resolve_fork_outcomes(
    backend: Arc<dyn Backend>,
    result: ForkSandboxResult,
) -> Vec<crate::sandbox::ForkOutcome> {
    let mut outcomes = Vec::with_capacity(result.children.len());
    for child in result.children {
        let result = if let Some(error) = child.error {
            Err(MicrosandboxError::Runtime(error.message))
        } else {
            async {
                backend
                    .sandbox_ops()
                    .get(backend.clone(), &child.name)
                    .await?
                    .connect()
                    .await
            }
            .await
        };
        outcomes.push(crate::sandbox::ForkOutcome {
            name: child.name,
            result,
        });
    }
    outcomes
}

async fn wait_for_operation(
    backend: &LocalBackend,
    client: SupervisorConnection,
    operation_id: microsandbox_protocol::supervisor::OperationId,
    name: &str,
    action: &str,
) -> MicrosandboxResult<Option<VersionedDocument>> {
    wait_for_operation_with_progress(
        backend,
        client,
        operation_id,
        name,
        action,
        ProgressObservers::default(),
    )
    .await
}

async fn wait_for_operation_with_progress(
    backend: &LocalBackend,
    mut client: SupervisorConnection,
    operation_id: microsandbox_protocol::supervisor::OperationId,
    name: &str,
    action: &str,
    observers: ProgressObservers,
) -> MicrosandboxResult<Option<VersionedDocument>> {
    let mut reconnects = 0;
    loop {
        let error =
            match wait_for_operation_once(&client, operation_id, name, action, observers.clone())
                .await
            {
                Ok(result) => return Ok(result),
                Err(error) => error,
            };
        if operation_is_terminal(&client, operation_id).await {
            return Err(error);
        }
        if reconnects == MAX_OPERATION_RECONNECTS {
            return Err(error);
        }
        reconnects += 1;
        client = client.reconnect(backend).await?;
    }
}

async fn wait_for_operation_once(
    client: &SupervisorClient,
    operation_id: microsandbox_protocol::supervisor::OperationId,
    name: &str,
    action: &str,
    observers: ProgressObservers,
) -> MicrosandboxResult<Option<VersionedDocument>> {
    let opening = WatchOperation(WatchOperationRequest {
        operation_id,
        after_progress_revision: 0,
    })
    .message()
    .map_err(client_error)?;
    let mut stream = client.stream(opening).await.map_err(client_error)?;
    let mut terminal = None;
    while let Some(message) = stream.recv().await.map_err(client_error)? {
        if message.flags & microsandbox_protocol::message::FLAG_TERMINAL != 0 {
            decode_operation_watch_end(message).map_err(client_error)?;
            break;
        }
        let operation = decode_operation_event(message).map_err(client_error)?;
        if let Some(progress) = operation.progress.as_ref() {
            observers.forward(progress);
        }
        if requires_input_reattachment(operation.lifecycle, &operation.safe_actions) {
            // The replayable caller still owns the transient delivery in memory. Returning from
            // this watch lets it reconnect and replay the exact semantic request, which reattaches
            // the same input slots without minting a second operation or persisting credentials.
            return Err(MicrosandboxError::Runtime(format!(
                "supervised {action} for {name:?} requires transient input reattachment"
            )));
        }
        if matches!(
            operation.lifecycle,
            OperationLifecycle::Succeeded
                | OperationLifecycle::Failed
                | OperationLifecycle::Canceled
                | OperationLifecycle::Superseded
        ) {
            terminal = Some(operation);
        }
    }
    let operation = match terminal {
        Some(operation) => operation,
        None => client
            .request_typed(&GetOperation(OperationSelector { operation_id }))
            .await
            .map_err(client_error)?,
    };
    match operation.lifecycle {
        OperationLifecycle::Succeeded => Ok(operation.result),
        OperationLifecycle::Failed
        | OperationLifecycle::Canceled
        | OperationLifecycle::Superseded
        | OperationLifecycle::Blocked
        | OperationLifecycle::Recovering => {
            let detail = operation
                .error
                .map(|error| error.message)
                .unwrap_or_else(|| format!("operation entered {:?}", operation.lifecycle));
            Err(MicrosandboxError::Runtime(format!(
                "supervised {action} for {name:?} did not converge: {detail}"
            )))
        }
        OperationLifecycle::Pending | OperationLifecycle::Running => {
            Err(MicrosandboxError::Runtime(format!(
                "supervised {action} for {name:?} ended its watch before reaching a terminal state"
            )))
        }
    }
}

async fn wait_for_replayable_operation<R>(
    backend: &LocalBackend,
    mut client: SupervisorConnection,
    submission: &R,
    operation_id: microsandbox_protocol::supervisor::OperationId,
    name: &str,
    action: &str,
    observers: ProgressObservers,
) -> MicrosandboxResult<Option<VersionedDocument>>
where
    R: Request<SupervisorProtocol, Response = OperationAccepted, Error = SupervisorClientError>,
{
    let mut reconnects = 0;
    loop {
        let error =
            match wait_for_operation_once(&client, operation_id, name, action, observers.clone())
                .await
            {
                Ok(result) => return Ok(result),
                Err(error) => error,
            };

        // A reachable terminal record is an operation failure, not a transport interruption.
        // Preserve its domain error instead of turning every failed create into a replay.
        if operation_is_terminal(&client, operation_id).await {
            return Err(error);
        }
        if reconnects == MAX_OPERATION_RECONNECTS {
            return Err(error);
        }
        reconnects += 1;

        // Replaying the exact durable request is the recovery handshake. Its stable request ID
        // selects the original operation, while the still-memory-only delivery reattaches secrets
        // that vanished with the old supervisor process. The store rejects any changed intent.
        let replacement = client.reconnect(backend).await?;
        let replayed = replacement
            .request_typed(submission)
            .await
            .map_err(client_error)?;
        if replayed.operation_id != operation_id {
            return Err(MicrosandboxError::Runtime(format!(
                "supervised {action} for {name:?} replay resolved to a different operation"
            )));
        }
        client = replacement;
    }
}

async fn admit_replayable_operation<R>(
    backend: &LocalBackend,
    mut client: SupervisorConnection,
    submission: &R,
) -> MicrosandboxResult<(SupervisorConnection, OperationAccepted)>
where
    R: Request<SupervisorProtocol, Response = OperationAccepted, Error = SupervisorClientError>,
{
    let mut reconnects = 0;
    loop {
        match client.request_typed(submission).await {
            Ok(accepted) => return Ok((client, accepted)),
            Err(error) => {
                // Peer rejections and malformed local/remote payloads are conclusive. Only a
                // transport failure has ambiguous delivery and benefits from idempotent replay.
                if !matches!(&error, SupervisorClientError::Client(_))
                    || reconnects == MAX_OPERATION_RECONNECTS
                {
                    return Err(client_error(error));
                }
                reconnects += 1;
                client = client.reconnect(backend).await?;
            }
        }
    }
}

async fn operation_is_terminal(
    client: &SupervisorClient,
    operation_id: microsandbox_protocol::supervisor::OperationId,
) -> bool {
    client
        .request_typed(&GetOperation(OperationSelector { operation_id }))
        .await
        .is_ok_and(|operation| {
            matches!(
                operation.lifecycle,
                OperationLifecycle::Succeeded
                    | OperationLifecycle::Failed
                    | OperationLifecycle::Canceled
                    | OperationLifecycle::Superseded
            )
        })
}

async fn resolve(
    backend: &LocalBackend,
    start_policy: SupervisorStartPolicy,
) -> MicrosandboxResult<SupervisorConnection> {
    // Every initial connection and reconnect/replay passes through this policy gate.
    backend.config().supervisor.require_enabled()?;
    // Database initialization creates and migrates the home before canonical identity is hashed.
    let _ = backend.db().await?;
    let initial_error = match connect(backend).await {
        Ok(client) => {
            return Ok(SupervisorConnection {
                client,
                start_policy,
            });
        }
        Err(error) => error,
    };
    if start_policy == SupervisorStartPolicy::RequireRunning {
        return Err(MicrosandboxError::Runtime(format!(
            "the supervised sandbox mode requires a compatible running home supervisor: {initial_error}"
        )));
    }
    if !autostartable_connection_failure(initial_error.kind) {
        return Err(client_error(initial_error));
    }

    let executable = backend.config().resolve_msb_path()?;
    // Capability negotiation, not package version comparison, protects users who point a newer
    // SDK at an older or independently packaged runtime binary. Fail before spawning an unknown
    // `supervisor` subcommand and return the same precise upgrade boundary used for runtime boot.
    crate::runtime::launch_contract::require_runtime_supervision(&executable).await?;
    let mut child = spawn(backend, &executable)?;
    let deadline = Instant::now() + START_TIMEOUT;
    loop {
        match connect(backend).await {
            Ok(client) => {
                return Ok(SupervisorConnection {
                    client,
                    start_policy,
                });
            }
            Err(error) if autostartable_connection_failure(error.kind) => {}
            Err(error) => return Err(client_error(error)),
        }
        if let Some(status) = child.try_wait()? {
            // A concurrent SDK may have won the singleton race. The shared endpoint, not this
            // child process, determines whether autostart succeeded.
            if let Ok(client) = connect(backend).await {
                return Ok(SupervisorConnection {
                    client,
                    start_policy,
                });
            }
            return Err(MicrosandboxError::Runtime(format!(
                "supervisor exited during autostart with {status}"
            )));
        }
        if Instant::now() >= deadline {
            return Err(MicrosandboxError::Runtime(
                "timed out waiting for the home supervisor".into(),
            ));
        }
        tokio::time::sleep(START_POLL_INTERVAL).await;
    }
}

fn spawn(
    backend: &LocalBackend,
    executable: &std::path::Path,
) -> MicrosandboxResult<tokio::process::Child> {
    let run_dir = backend.config().home().join(microsandbox_utils::RUN_SUBDIR);
    std::fs::create_dir_all(&run_dir)?;
    let log_path = run_dir.join("supervisor.log");
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700))?;
        std::fs::set_permissions(&log_path, std::fs::Permissions::from_mode(0o600))?;
    }
    let mut command = tokio::process::Command::new(executable);
    command
        .args(["supervisor", "serve", "--launch-profile", "autostarted"])
        .stdin(Stdio::null())
        .stdout(Stdio::from(log.try_clone()?))
        .stderr(Stdio::from(log))
        .kill_on_drop(false);
    #[cfg(unix)]
    unsafe {
        // Autostart must survive the SDK process and any terminal session that launched it.
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    #[cfg(windows)]
    {
        // Match Unix setsid(): keep the home supervisor alive after the launching SDK exits.
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
        command.creation_flags(
            DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB,
        );
        match command.spawn() {
            Ok(child) => return Ok(child),
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                command.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
                return command.spawn().map_err(Into::into);
            }
            Err(error) => return Err(error.into()),
        }
    }
    #[cfg(not(windows))]
    command.spawn().map_err(Into::into)
}

async fn connect(backend: &LocalBackend) -> Result<SupervisorClient, ClientError> {
    let home = backend.config().home();
    let config = SupervisorClientConfig::new(
        ClientInstanceId(random_bytes()),
        HomeDigest(
            microsandbox_utils::home_identity::canonical_home_digest(&home)
                .map_err(ClientError::from)?,
        ),
    );
    let endpoint = supervisor_endpoint(&home);
    #[cfg(windows)]
    {
        // On Windows, LocalConnector retries ERROR_FILE_NOT_FOUND until setup_timeout expires,
        // turning an absent supervisor into ErrorKind::Timeout instead of NotFound. Probe once so
        // autostart detects an absent pipe immediately while still retrying ERROR_PIPE_BUSY (231).
        match tokio::net::windows::named_pipe::ClientOptions::new().open(&endpoint) {
            Ok(stream) => SupervisorClient::connect_stream(stream, config).await,
            Err(error) if error.raw_os_error() == Some(231) => {
                SupervisorClient::connect(&endpoint, config).await
            }
            Err(error) => Err(ClientError::from(error)),
        }
    }
    #[cfg(not(windows))]
    {
        SupervisorClient::connect(endpoint, config).await
    }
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

#[cfg(unix)]
fn supervisor_endpoint(home: &std::path::Path) -> std::path::PathBuf {
    home.join(microsandbox_utils::RUN_SUBDIR)
        .join("supervisor.sock")
}

#[cfg(windows)]
fn supervisor_endpoint(home: &std::path::Path) -> std::path::PathBuf {
    let digest = blake3::hash(home.to_string_lossy().as_bytes());
    std::path::PathBuf::from(format!(
        r"\\.\pipe\microsandbox-supervisor-{}",
        &digest.to_hex()[..32]
    ))
}

fn new_request_id() -> SupervisorRequestId {
    SupervisorRequestId(uuid_v7_bytes())
}

fn take_registry_auth(
    config: &mut SandboxConfig,
) -> MicrosandboxResult<(Vec<InputRequirement>, Option<TransientInputDelivery>)> {
    let Some(auth) = config.registry_auth.take() else {
        return Ok((Vec::new(), None));
    };
    let RegistryAuth::Basic { username, password } = auth else {
        return Ok((Vec::new(), None));
    };
    let registry_reference = match &config.spec.image {
        RootfsSource::Oci(image) => image.reference.clone(),
        _ => {
            return Err(MicrosandboxError::InvalidConfig(
                "registry authentication requires an OCI root filesystem".into(),
            ));
        }
    };
    let slot_id = InputSlotId(1);
    Ok((
        vec![InputRequirement::RegistryAuth {
            slot_id,
            registry_reference,
        }],
        Some(TransientInputDelivery {
            input_delivery_id: InputDeliveryId(random_bytes()),
            inputs: vec![TransientInput::RegistryAuth {
                slot_id,
                auth: SensitiveRegistryAuth {
                    username: zeroize::Zeroizing::new(username),
                    password: zeroize::Zeroizing::new(password),
                },
            }],
        }),
    ))
}

fn take_create_options(config: &mut SandboxConfig) -> SandboxCreateOptions {
    SandboxCreateOptions {
        registry_anonymous: matches!(config.registry_auth, Some(RegistryAuth::Anonymous)),
        registry_insecure: std::mem::take(&mut config.insecure),
        registry_ca_certs: std::mem::take(&mut config.ca_certs)
            .into_iter()
            .map(Into::into)
            .collect(),
        replace_existing: std::mem::take(&mut config.replace_existing),
        replace_timeout_ms: u64::try_from(config.replace_with_timeout.as_millis())
            .unwrap_or(u64::MAX),
    }
}

fn document<T: serde::Serialize>(value: &T) -> MicrosandboxResult<VersionedDocument> {
    Ok(VersionedDocument {
        schema_generation: 1,
        cbor: microsandbox_protocol::wire::encode(value).map_err(|_| {
            MicrosandboxError::InvalidConfig(
                "supervisor request contains a value that cannot be encoded".into(),
            )
        })?,
    })
}

fn new_lineage_id() -> SandboxLineageId {
    SandboxLineageId(uuid_v7_bytes())
}

fn random_bytes() -> [u8; 16] {
    let mut bytes = [0; 16];
    rand::rng().fill_bytes(&mut bytes);
    bytes
}

fn uuid_v7_bytes() -> [u8; 16] {
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min((1u128 << 48) - 1) as u64;
    let mut bytes = random_bytes();
    bytes[..6].copy_from_slice(&millis.to_be_bytes()[2..]);
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    bytes
}

fn client_error(error: impl std::fmt::Display) -> MicrosandboxError {
    MicrosandboxError::Runtime(format!("supervisor request failed: {error}"))
}

fn requires_input_reattachment(
    lifecycle: OperationLifecycle,
    safe_actions: &[microsandbox_protocol::supervisor::OperationAction],
) -> bool {
    lifecycle == OperationLifecycle::Blocked
        && safe_actions
            .contains(&microsandbox_protocol::supervisor::OperationAction::ResubmitInputs)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
#[path = "supervisor/optout_tests.rs"]
mod optout_tests;

#[cfg(test)]
mod tests {
    use microsandbox_protocol::{
        codec,
        supervisor::{
            ForkChildResult, LaunchProfile, OperationId, SUPERVISOR_MAGIC, SUPERVISOR_PROTOCOL,
            SupervisorInstanceId, SupervisorLimits, SupervisorWelcome,
        },
        wire::Envelope,
    };
    use tokio::io::AsyncReadExt;

    use super::*;

    /// Establish a real framed client, then remove its peer to exercise recovery paths.
    async fn disconnected_required_connection() -> SupervisorConnection {
        let (client_stream, mut peer) = tokio::io::duplex(16 * 1024);
        let home = HomeDigest([4; 32]);
        let handshake = tokio::spawn(async move {
            let mut magic = [0; 4];
            peer.read_exact(&mut magic).await.unwrap();
            assert_eq!(&magic, SUPERVISOR_MAGIC);
            let _ = codec::read_raw_frame(&mut peer).await.unwrap();
            let welcome = SupervisorWelcome {
                protocol: SUPERVISOR_PROTOCOL.into(),
                generation: 1,
                implementation_version: "test".into(),
                supervisor_instance_id: SupervisorInstanceId([5; 16]),
                canonical_home_digest: home,
                effective_limits: SupervisorLimits::default(),
                current_catalog_revision: 0,
                oldest_catalog_revision: 0,
                launch_profile: LaunchProfile::Explicit,
            };
            let response = Envelope::new(1, "supervisor.welcome", &welcome)
                .unwrap()
                .frame(0, 1)
                .unwrap();
            codec::write_raw_frame(&mut peer, &response).await.unwrap();
            peer
        });
        let client = SupervisorClient::connect_stream(
            client_stream,
            SupervisorClientConfig::new(ClientInstanceId([1; 16]), home),
        )
        .await
        .unwrap();
        drop(handshake.await.unwrap());
        // Make closure conclusive before the first recovery attempt, without a timing sleep.
        client.close().await;
        SupervisorConnection {
            client,
            start_policy: SupervisorStartPolicy::RequireRunning,
        }
    }

    #[tokio::test]
    async fn require_running_survives_admission_and_both_watch_recovery_paths() {
        let home = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(
            home.path(),
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .unwrap();
        let backend = LocalBackend::builder().home(home.path()).build().unwrap();
        let submission = StopSandbox(Mutation {
            supervisor_request_id: new_request_id(),
            expected_catalog_revision: None,
            intent: SandboxActionIntent {
                sandbox: SandboxLocator::Name {
                    name: "absent".into(),
                },
            },
        });
        let operation = OperationId([7; 16]);
        let admitted = admit_replayable_operation(
            &backend,
            disconnected_required_connection().await,
            &submission,
        )
        .await;
        let Err(error) = admitted else {
            panic!("closed connection unexpectedly admitted work")
        };
        assert!(
            error
                .to_string()
                .contains("requires a compatible running home supervisor"),
            "{error}"
        );

        let result = wait_for_operation(
            &backend,
            disconnected_required_connection().await,
            operation,
            "absent",
            "stop",
        )
        .await;
        let error = result.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("requires a compatible running home supervisor"),
            "{error}"
        );

        let result = wait_for_replayable_operation(
            &backend,
            disconnected_required_connection().await,
            &submission,
            operation,
            "absent",
            "create",
            ProgressObservers::default(),
        )
        .await;
        let error = result.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("requires a compatible running home supervisor"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn fork_lookup_failure_does_not_discard_other_child_outcomes() {
        let home = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(
            home.path(),
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .unwrap();
        let backend: Arc<dyn Backend> =
            Arc::new(LocalBackend::builder().home(home.path()).build().unwrap());
        let result = ForkSandboxResult {
            children: vec![
                ForkChildResult {
                    name: "disappeared-first".into(),
                    error: None,
                },
                ForkChildResult {
                    name: "failed-second".into(),
                    error: Some(microsandbox_protocol::supervisor::SupervisorError {
                        code: "child_failure".into(),
                        retry_class: microsandbox_protocol::supervisor::RetryClass::Never,
                        safe_action: microsandbox_protocol::supervisor::SafeAction::None,
                        message: "second child failed".into(),
                        details: Vec::new(),
                    }),
                },
                ForkChildResult {
                    name: "disappeared-third".into(),
                    error: None,
                },
            ],
        };
        let outcomes = resolve_fork_outcomes(backend, result).await;
        assert_eq!(outcomes.len(), 3);
        assert_eq!(
            outcomes
                .iter()
                .map(|child| child.name.as_str())
                .collect::<Vec<_>>(),
            ["disappeared-first", "failed-second", "disappeared-third"]
        );
        assert!(outcomes.iter().all(|child| child.result.is_err()));
        assert!(
            outcomes[1]
                .result
                .as_ref()
                .err()
                .unwrap()
                .to_string()
                .contains("second child failed")
        );
    }

    #[test]
    fn supervised_create_options_round_trip_non_persisted_local_behavior() {
        let mut source = SandboxConfig {
            insecure: true,
            registry_auth: Some(RegistryAuth::Anonymous),
            ca_certs: vec![b"test-ca".to_vec()],
            replace_existing: true,
            replace_with_timeout: Duration::from_millis(1_234),
            ..Default::default()
        };

        let options = take_create_options(&mut source);
        let (requirements, inputs) = take_registry_auth(&mut source).unwrap();
        assert!(requirements.is_empty());
        assert!(inputs.is_none());
        let mut destination = SandboxConfig::default();
        destination.apply_supervised_create_options(options);

        assert!(destination.insecure);
        assert!(matches!(
            destination.registry_auth,
            Some(RegistryAuth::Anonymous)
        ));
        assert_eq!(destination.ca_certs, [b"test-ca".to_vec()]);
        assert!(destination.replace_existing);
        assert_eq!(
            destination.replace_with_timeout,
            Duration::from_millis(1_234)
        );
    }

    #[tokio::test]
    async fn supervised_progress_documents_reach_the_existing_creation_stream() {
        let (mut events, sender) = crate::progress::channel();
        let observers = ProgressObservers {
            creation: Some(sender.downgrade()),
            pull: None,
        };
        let progress = document(&crate::CreationProgress::Startup(
            crate::StartupProgress::phase(crate::StartupPhase::Activating),
        ))
        .unwrap();

        observers.forward(&progress);

        assert!(matches!(
            events.recv().await,
            Some(crate::CreationProgress::Startup(event))
                if event.phase == crate::StartupPhase::Activating
        ));
    }

    #[test]
    fn blocked_transient_input_operation_requests_exact_replay() {
        use microsandbox_protocol::supervisor::OperationAction;

        assert!(requires_input_reattachment(
            OperationLifecycle::Blocked,
            &[OperationAction::ResubmitInputs],
        ));
        assert!(!requires_input_reattachment(
            OperationLifecycle::Running,
            &[OperationAction::ResubmitInputs],
        ));
        assert!(!requires_input_reattachment(
            OperationLifecycle::Blocked,
            &[OperationAction::Inspect],
        ));
    }

    #[test]
    fn autostart_only_replaces_an_absent_or_stale_endpoint() {
        assert!(autostartable_connection_failure(ErrorKind::Io(
            std::io::ErrorKind::NotFound
        )));
        assert!(autostartable_connection_failure(ErrorKind::Io(
            std::io::ErrorKind::ConnectionRefused
        )));
        assert!(!autostartable_connection_failure(ErrorKind::Timeout));
        assert!(!autostartable_connection_failure(ErrorKind::InvalidData));
        assert!(!autostartable_connection_failure(
            ErrorKind::UnsupportedOperation
        ));
    }
}
