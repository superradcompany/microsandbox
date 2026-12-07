//! Durable sandbox-keyed reconciliation and external-effect execution.

use std::{collections::BTreeMap, sync::Arc};

use futures::future::BoxFuture;
use microsandbox::{
    context::Context,
    sandbox::{RestartOptions, SandboxConfig},
};
use microsandbox_protocol::{
    supervisor::{
        CompactSandboxIntent, CreateSandboxIntent, CreateSnapshotArchiveIntent,
        CreateSnapshotArchiveResult, CreateSnapshotIntent, CreateSnapshotResult, ForkChildResult,
        ForkSandboxIntent, ForkSandboxOptions, ForkSandboxResult, InputRequirement,
        LocalControlMode, ModifySandboxIntent, Mutation, ResidentStateIntent, RestartSandboxIntent,
        RestoreSnapshotIntent, RetryClass, RuntimeBootId, SafeAction, SandboxActionIntent,
        SandboxLocator, SnapshotCaptureMode, SnapshotHeadUpdate, SnapshotHeadUpdateReason,
        StartSandboxIntent, SupervisorError, TouchSandboxIntent, TouchSandboxResult,
        VersionedDocument,
    },
    wire,
};
use microsandbox_runtime::maintenance::CleanupOutcome;

use crate::{
    BorrowedTransientInputs, ClaimedCleanup, ClaimedOperation, CleanupResolution, ExecutedEffect,
    ObservedChildRuntime, ObservedRuntime, SupervisorServiceResult, SupervisorStore,
    TransientInputLeases,
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Execute a previously prepared external effect without owning durability decisions.
pub trait SupervisorEffectExecutor: Send + Sync {
    /// Apply one exact effect and return a bounded portable result or public failure.
    fn execute<'a>(
        &'a self,
        operation: &'a ClaimedOperation,
        inputs: &'a BorrowedTransientInputs,
        progress: EffectProgressReporter,
    ) -> BoxFuture<'a, Result<ExecutedEffect, SupervisorError>>;

    /// Inspect an effect that was issued before the previous supervisor exited.
    fn recover<'a>(
        &'a self,
        _operation: &'a ClaimedOperation,
    ) -> BoxFuture<'a, Result<ExecutedEffect, SupervisorError>> {
        Box::pin(async {
            Err(uncertain_error(
                "the issued effect has no operation-specific recovery proof",
            ))
        })
    }

    /// Remove one exact supervisor-owned terminal ephemeral sandbox.
    fn cleanup<'a>(
        &'a self,
        _cleanup: &'a ClaimedCleanup,
    ) -> BoxFuture<'a, Result<CleanupOutcome, SupervisorError>> {
        Box::pin(async {
            Err(internal_error(
                "the supervisor effect executor does not support durable cleanup".into(),
            ))
        })
    }

    /// Detect and commit runtimes whose process-ownership locks were released unexpectedly.
    fn reconcile_runtime_exits<'a>(&'a self) -> BoxFuture<'a, Result<u64, SupervisorError>> {
        Box::pin(async { Ok(0) })
    }
}

/// Nonblocking latest-value progress path from one effect into its operation projection.
#[derive(Clone)]
pub struct EffectProgressReporter {
    sender: tokio::sync::mpsc::Sender<VersionedDocument>,
}

/// Existing local SDK operations used as the initial unjailed effect implementation.
pub struct BackendEffectExecutor {
    backend: Arc<dyn Context>,
    store: Arc<SupervisorStore>,
}

/// Polling durable scheduler; SQLite remains the queue and source of truth.
pub struct Reconciler<E: SupervisorEffectExecutor> {
    store: Arc<SupervisorStore>,
    executor: Arc<E>,
    input_leases: Arc<TransientInputLeases>,
    max_parallel: usize,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl BackendEffectExecutor {
    /// Commit the binding cut before exposing a group member or archive. A crash after
    /// the barrier can leave an unused digest receipt, never an unreceipted published artifact.
    async fn run_snapshot_capture<T>(
        &self,
        operation: &ClaimedOperation,
        capture: impl std::future::Future<Output = microsandbox::MicrosandboxResult<T>>,
    ) -> microsandbox::MicrosandboxResult<T> {
        let fail = |e: crate::SupervisorServiceError| {
            microsandbox::MicrosandboxError::Runtime(e.to_string())
        };
        let Some(cut) = self
            .store
            .begin_snapshot_bindings(operation)
            .await
            .map_err(fail)?
        else {
            return capture.await;
        };
        let store = self.store.clone();
        let operation = Arc::new(operation.clone());
        microsandbox::with_snapshot_sealer(
            move |digest| {
                let (store, operation, cut) = (store.clone(), operation.clone(), cut.clone());
                async move {
                    store
                        .finish_snapshot_bindings(&operation, Some(cut), &digest)
                        .await
                        .map_err(fail)
                }
            },
            capture,
        )
        .await
    }

    /// Bind effects to the exact local backend owned by the supervisor process.
    pub fn new(backend: Arc<dyn Context>, store: Arc<SupervisorStore>) -> Self {
        Self { backend, store }
    }
}

impl EffectProgressReporter {
    fn new(sender: tokio::sync::mpsc::Sender<VersionedDocument>) -> Self {
        Self { sender }
    }

    /// Report a typed, bounded progress sample without ever delaying the external effect.
    pub fn report<T: serde::Serialize>(&self, progress: &T) {
        let Ok(progress) = wire::encode(progress) else {
            return;
        };
        let _ = self.sender.try_send(VersionedDocument {
            schema_generation: 1,
            cbor: progress,
        });
    }
}

impl<E: SupervisorEffectExecutor + 'static> Reconciler<E> {
    /// Build a reconciler with a bounded number of independent sandbox lanes.
    pub fn new(
        store: Arc<SupervisorStore>,
        executor: Arc<E>,
        input_leases: Arc<TransientInputLeases>,
        max_parallel: usize,
    ) -> Self {
        Self {
            store,
            executor,
            input_leases,
            max_parallel: max_parallel.max(1),
        }
    }

    /// Recover prepared claims and inspect issued effects without replaying either blindly.
    pub async fn recover(&self) -> SupervisorServiceResult<()> {
        self.store.recover_cleanup_obligations().await?;
        self.store.recover_incomplete_effects().await?;
        for operation in self.store.recovering_effects().await? {
            let outcome = self.executor.recover(&operation).await;
            self.store.complete_effect(&operation, outcome).await?;
        }
        Ok(())
    }

    /// Recover durable claims, then converge pending work until shutdown.
    pub async fn run(
        self,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> SupervisorServiceResult<()> {
        self.recover().await?;
        let mut active = tokio::task::JoinSet::new();
        let mut runtime_observation = tokio::time::interval(std::time::Duration::from_millis(250));
        runtime_observation.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            while active.len() < self.max_parallel {
                let Some(operation) = self.store.claim_next_operation().await? else {
                    break;
                };
                let store = self.store.clone();
                let executor = self.executor.clone();
                let input_leases = self.input_leases.clone();
                active.spawn(async move {
                    let Some(inputs) = input_leases
                        .borrow(operation.operation_id, &operation.input_requirements)
                        .await
                    else {
                        store.reblock_missing_inputs(&operation).await?;
                        return store.operation(operation.operation_id).await;
                    };
                    let outcome = match store.mark_effect_issued(&operation.effect_id).await {
                        Ok(()) => {
                            let (progress_sender, mut progress_receiver) =
                                tokio::sync::mpsc::channel(256);
                            let execute = executor.execute(
                                &operation,
                                &inputs,
                                EffectProgressReporter::new(progress_sender),
                            );
                            let persist_progress = async {
                                while let Some(progress) = progress_receiver.recv().await {
                                    if let Err(error) = store
                                        .record_operation_progress(operation.operation_id, progress)
                                        .await
                                    {
                                        tracing::debug!(
                                            operation_id = %hex::encode(operation.operation_id.0),
                                            error = %error,
                                            "supervisor progress sample was not persisted"
                                        );
                                    }
                                }
                            };
                            let (outcome, ()) = tokio::join!(execute, persist_progress);
                            outcome
                        }
                        Err(error) => Err(internal_error(error.to_string())),
                    };
                    let result = store.complete_effect(&operation, outcome).await;
                    input_leases.discard(operation.operation_id).await;
                    result
                });
            }

            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                Some(result) = active.join_next(), if !active.is_empty() => {
                    match result {
                        Ok(Ok(_)) => {}
                        Ok(Err(error)) => tracing::error!(error = %error, "supervisor reconciliation commit failed"),
                        Err(error) => tracing::error!(error = %error, "supervisor reconciliation task failed"),
                    }
                }
                _ = runtime_observation.tick() => {
                    if let Err(error) = self.executor.reconcile_runtime_exits().await {
                        tracing::error!(
                            error_code = %error.code,
                            error = %error.message,
                            "supervisor runtime ownership inspection failed"
                        );
                    }
                    if let Err(error) = self.store.reconcile_terminated_runs().await {
                        tracing::error!(error = %error, "supervisor runtime observation failed");
                    }
                    if let Err(error) = self.reconcile_one_cleanup().await {
                        tracing::error!(error = %error, "supervisor durable cleanup failed");
                    }
                }
                _ = tokio::time::sleep(std::time::Duration::from_millis(25)) => {}
            }
        }
        while let Some(result) = active.join_next().await {
            if let Ok(Err(error)) = result {
                tracing::error!(error = %error, "supervisor reconciliation commit failed during shutdown");
            }
        }
        Ok(())
    }

    /// Claim and execute at most one durable cleanup per observation tick.
    async fn reconcile_one_cleanup(&self) -> SupervisorServiceResult<()> {
        let Some(cleanup) = self.store.claim_next_cleanup_obligation().await? else {
            return Ok(());
        };
        let (resolution, detail) = match self.executor.cleanup(&cleanup).await {
            Ok(
                outcome @ (CleanupOutcome::Removed
                | CleanupOutcome::AlreadyGone
                | CleanupOutcome::AlreadyClaimed),
            ) => (CleanupResolution::Completed, format!("{outcome:?}")),
            Ok(outcome @ (CleanupOutcome::SkippedPersistent | CleanupOutcome::SkippedNotOwned)) => {
                (CleanupResolution::Canceled, format!("{outcome:?}"))
            }
            Ok(outcome) => (CleanupResolution::Retry, format!("{outcome:?}")),
            Err(error) => (CleanupResolution::Retry, error.message),
        };
        self.store
            .complete_cleanup_obligation(&cleanup, resolution, &detail)
            .await
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl SupervisorEffectExecutor for BackendEffectExecutor {
    fn execute<'a>(
        &'a self,
        operation: &'a ClaimedOperation,
        inputs: &'a BorrowedTransientInputs,
        progress: EffectProgressReporter,
    ) -> BoxFuture<'a, Result<ExecutedEffect, SupervisorError>> {
        Box::pin(async move {
            let isolation = self.validate_launch_isolation(operation).await?;
            let direct_handoff = transfers_to_direct(operation).map_err(sdk_error)?;
            let (result, runtime, child_runtimes) = if direct_handoff {
                // Releasing ownership has no host-side effect. The requesting SDK starts the
                // sandbox directly only after the store commits the direct/stopped handoff.
                (empty_result(), None, Vec::new())
            } else {
                let result = microsandbox::with_supervisor_effect_scope_for_isolation(
                    operation.operation_id.0,
                    operation.effect_id.clone(),
                    operation.sandbox_lineage_id.0,
                    isolation,
                    self.select_effect(operation, inputs, &progress),
                )
                .await
                .map_err(sdk_error)?;
                // Terminal effects prove exit/removal in their backend operation. An active
                // control probe after that proof can only race teardown (including a leftover
                // socket), or accidentally observe a replacement. Never make successful
                // termination depend on the terminated process answering another request.
                let runtime = if matches!(
                    operation.kind.as_str(),
                    "sandbox.stop" | "sandbox.kill" | "sandbox.remove"
                ) {
                    None
                } else {
                    self.observe_runtime(operation).await.map_err(sdk_error)?
                };
                let child_runtimes = self.observe_fork_child_runtimes(operation, &result).await?;
                (result, runtime, child_runtimes)
            };
            if !direct_handoff && requires_runtime_observation(&operation.kind) && runtime.is_none()
            {
                return Err(uncertain_error(
                    "the lifecycle effect completed but its active runtime could not be observed",
                ));
            }
            let effect = ExecutedEffect {
                result,
                runtime,
                child_runtimes,
            };
            self.store
                .record_effect_execution_receipt(operation, &effect)
                .await
                .map_err(|error| internal_error(error.to_string()))?;
            Ok(effect)
        })
    }

    fn recover<'a>(
        &'a self,
        operation: &'a ClaimedOperation,
    ) -> BoxFuture<'a, Result<ExecutedEffect, SupervisorError>> {
        Box::pin(async move {
            self.validate_launch_isolation(operation).await?;
            self.recover_inner(operation)
                .await
                .map_err(|error| uncertain_error(error.to_string()))
        })
    }

    fn cleanup<'a>(
        &'a self,
        cleanup: &'a ClaimedCleanup,
    ) -> BoxFuture<'a, Result<CleanupOutcome, SupervisorError>> {
        Box::pin(async move {
            let Some(sandbox_id) = cleanup.sandbox_id else {
                return Ok(CleanupOutcome::AlreadyGone);
            };
            let local = self.backend.as_local().ok_or_else(|| {
                internal_error("the supervisor cleanup backend is not local".into())
            })?;
            let pools = local.db().await.map_err(sdk_error)?;
            microsandbox_runtime::maintenance::cleanup_supervised_terminal_ephemeral_sandbox(
                pools.write(),
                &local.config().sandboxes_dir(),
                &local.config().run_dir(),
                sandbox_id,
                cleanup.sandbox_lineage_id.0,
            )
            .await
            .map_err(|error| internal_error(error.to_string()))
        })
    }

    fn reconcile_runtime_exits<'a>(&'a self) -> BoxFuture<'a, Result<u64, SupervisorError>> {
        Box::pin(async move {
            let local = self.backend.as_local().ok_or_else(|| {
                internal_error("the supervisor runtime monitor backend is not local".into())
            })?;
            let run_dir = local.config().run_dir();
            let mut reconciled = 0_u64;
            #[cfg(target_os = "linux")]
            {
                microsandbox::reconcile_prepared_runtime_hosts(local)
                    .await
                    .map_err(|error| internal_error(error.to_string()))?;
            }
            for runtime in self
                .store
                .active_runtime_monitors()
                .await
                .map_err(|error| internal_error(error.to_string()))?
            {
                // The transition lock closes the gap between one boot releasing lifecycle
                // ownership and a replacement boot claiming the same sandbox name.
                let Some(_transition) = microsandbox_runtime::ipc::try_acquire_transition_guard(
                    &run_dir,
                    &runtime.sandbox_name,
                )
                .map_err(|error| internal_error(error.to_string()))?
                else {
                    continue;
                };
                let Some(_lifecycle) = microsandbox_runtime::ipc::try_acquire_lifecycle_guard(
                    &run_dir,
                    &runtime.sandbox_name,
                )
                .map_err(|error| internal_error(error.to_string()))?
                else {
                    continue;
                };
                // Runtime code can close an ownership fd before exiting (or be compromised).
                // Locks serialize transitions; they are not process-death attestation. Unknown
                // kernel state conservatively retains the run, endpoints and cleanup obligation.
                if !runtime_process_exited(runtime.pid) {
                    continue;
                }
                if self
                    .store
                    .finalize_unowned_runtime(&runtime)
                    .await
                    .map_err(|error| internal_error(error.to_string()))?
                {
                    reconciled += 1;
                    // Database finalization is authoritative. Stale socket cleanup is best effort
                    // and remains safe while the transition lock excludes a replacement launch.
                    if let Err(error) =
                        microsandbox_runtime::ipc::SandboxSocketPaths::in_sandboxes_dir(
                            &run_dir,
                            &local.sandboxes_dir(),
                            &runtime.sandbox_name,
                        )
                        .remove_artifacts()
                    {
                        tracing::warn!(
                            sandbox = %runtime.sandbox_name,
                            error = %error,
                            "supervisor could not remove stale runtime socket artifacts"
                        );
                    }
                }
            }
            Ok(reconciled)
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Conservative observation for the legacy, unjailed runtime monitor. This is not sufficient to
/// reclaim prepared resources: descendants and backing writes require the separate host fence.
fn runtime_process_exited(pid: Option<i32>) -> bool {
    let Some(pid) = pid.filter(|pid| *pid > 0) else {
        return false;
    };
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        // Pin the kernel process before observing it. If the numeric PID has been reused, the
        // replacement is conservatively treated as live, never signalled or reclaimed here.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if raw < 0 {
            return std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
        }
        // SAFETY: pidfd_open returned a fresh descriptor, adopted exactly once.
        let process = unsafe { OwnedFd::from_raw_fd(raw as i32) };
        let mut event = libc::pollfd {
            fd: process.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // Nonblocking; access errors, unsupported syscalls and interrupted polls retain state.
        let observed = unsafe { libc::poll(&mut event, 1, 0) };
        observed == 1
            && event.revents & (libc::POLLIN | libc::POLLHUP) != 0
            && event.revents & (libc::POLLERR | libc::POLLNVAL) == 0
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        // A zombie/reused PID retains state until its original owner reaps it. Only ESRCH is
        // absence; EPERM and every other inspection failure must not authorize cleanup.
        let observed = unsafe { libc::kill(pid, 0) };
        observed == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    }
    #[cfg(not(unix))]
    {
        !microsandbox_utils::process::pid_is_alive(pid)
    }
}

impl BackendEffectExecutor {
    async fn recover_inner(
        &self,
        operation: &ClaimedOperation,
    ) -> microsandbox::MicrosandboxResult<ExecutedEffect> {
        if let Some(receipt) = self
            .store
            .effect_execution_receipt(operation)
            .await
            .map_err(|error| microsandbox::MicrosandboxError::Runtime(error.to_string()))?
        {
            return Ok(receipt);
        }
        if transfers_to_direct(operation)? {
            // The durable catalog transition is the entire effect. Recovery can safely recreate
            // the empty receipt because no external process or filesystem mutation was issued.
            return Ok(ExecutedEffect {
                result: empty_result(),
                runtime: None,
                child_runtimes: Vec::new(),
            });
        }
        let local = self.backend.as_local().ok_or_else(|| {
            microsandbox::MicrosandboxError::Runtime(
                "supervisor effect backend is not local".into(),
            )
        })?;
        #[cfg(target_os = "linux")]
        if matches!(
            operation.kind.as_str(),
            "sandbox.create" | "snapshot.restore"
        ) {
            // A ready surviving guest can still have unfinished host-side validation.
            // Recover only that exact prepared creation; this neither replays launch nor
            // treats an authenticated control endpoint alone as successful publication.
            local
                .recover_prepared_supervised_creation(
                    &operation.sandbox_name,
                    operation.sandbox_lineage_id.0,
                )
                .await?;
        }
        let runtime = self.observe_runtime(operation).await?;
        let journal = match &runtime {
            Some(runtime) => {
                let scan = microsandbox::scan_supervised_runtime_state(
                    local,
                    &operation.sandbox_name,
                    operation.sandbox_lineage_id,
                    runtime.runtime_boot_id,
                )?;
                if scan.journal.discarded_incomplete_tail {
                    tracing::warn!(
                        sandbox = %operation.sandbox_name,
                        "supervisor recovery ignored an incomplete runtime journal tail"
                    );
                }
                let journal_revision = scan
                    .journal
                    .records
                    .last()
                    .map(|record| record.runtime_revision)
                    .unwrap_or(0);
                if journal_revision != runtime.runtime_revision {
                    return Err(microsandbox::MicrosandboxError::Runtime(format!(
                        "runtime journal revision {journal_revision} does not match observed revision {}",
                        runtime.runtime_revision
                    )));
                }
                Some(scan.journal)
            }
            None => None,
        };
        let status = local
            .supervised_sandbox_status(&operation.sandbox_name)
            .await?;
        let mut proven = recovery_outcome_is_proven(
            operation.kind.as_str(),
            status.as_deref(),
            operation.target_runtime_boot_id,
            &runtime,
        );
        if matches!(operation.kind.as_str(), "sandbox.pause" | "sandbox.resume") {
            proven &= journal.as_ref().is_some_and(|journal| {
                journal_proves_resident_operation(
                    journal,
                    operation.operation_id,
                    operation.kind.as_str(),
                )
            });
        }
        if !proven {
            return Err(microsandbox::MicrosandboxError::Runtime(format!(
                "issued {} effect is not provable from current runtime and catalog state",
                operation.kind
            )));
        }
        Ok(ExecutedEffect {
            result: empty_result(),
            runtime,
            child_runtimes: Vec::new(),
        })
    }

    async fn observe_runtime(
        &self,
        operation: &ClaimedOperation,
    ) -> microsandbox::MicrosandboxResult<Option<ObservedRuntime>> {
        self.observe_sandbox_runtime(&operation.sandbox_name).await
    }

    async fn observe_sandbox_runtime(
        &self,
        sandbox_name: &str,
    ) -> microsandbox::MicrosandboxResult<Option<ObservedRuntime>> {
        let local = self.backend.as_local().ok_or_else(|| {
            microsandbox::MicrosandboxError::Runtime(
                "supervisor effect backend is not local".into(),
            )
        })?;
        let Some(observed) = local.runtime_observation(sandbox_name).await? else {
            return Ok(None);
        };
        let boot_hex = observed
            .runtime_boot_id
            .strip_prefix("boot_")
            .ok_or_else(|| {
                microsandbox::MicrosandboxError::Runtime(
                    "runtime returned an invalid boot identity".into(),
                )
            })?;
        let mut boot = [0; 16];
        hex::decode_to_slice(boot_hex, &mut boot).map_err(|_| {
            microsandbox::MicrosandboxError::Runtime(
                "runtime returned an invalid boot identity".into(),
            )
        })?;
        Ok(Some(ObservedRuntime {
            run_id: observed.run_id,
            runtime_boot_id: RuntimeBootId(boot),
            runtime_revision: observed.runtime_revision,
            lifecycle: observed.lifecycle.into(),
            pid: observed.pid,
            agent_endpoint: observed.agent_endpoint.to_string_lossy().into_owned(),
        }))
    }

    async fn observe_fork_child_runtimes(
        &self,
        operation: &ClaimedOperation,
        result: &VersionedDocument,
    ) -> Result<Vec<ObservedChildRuntime>, SupervisorError> {
        if operation.kind != "sandbox.fork" {
            return Ok(Vec::new());
        }
        let request: Mutation<ForkSandboxIntent> =
            decode(&operation.canonical_intent).map_err(sdk_error)?;
        let fork_result: ForkSandboxResult = wire::decode_record(&result.cbor)
            .map_err(|error| internal_error(format!("invalid fork effect result: {error}")))?;
        let mut child_runtimes = Vec::new();
        for child in &request.intent.children {
            let child_succeeded = fork_result
                .children
                .iter()
                .any(|outcome| outcome.name == child.name && outcome.error.is_none());
            if !child_succeeded {
                continue;
            }
            let runtime = self
                .observe_sandbox_runtime(&child.name)
                .await
                .map_err(sdk_error)?
                .ok_or_else(|| {
                    uncertain_error(format!(
                        "fork child {:?} succeeded but its active runtime could not be observed",
                        child.name
                    ))
                })?;
            child_runtimes.push(ObservedChildRuntime {
                sandbox_lineage_id: child.sandbox_lineage_id,
                runtime,
            });
        }
        Ok(child_runtimes)
    }

    async fn create_detached_with_progress(
        &self,
        mut config: SandboxConfig,
        progress: &EffectProgressReporter,
    ) -> microsandbox::MicrosandboxResult<microsandbox::Sandbox> {
        let local = self.backend.as_local().ok_or_else(|| {
            microsandbox::MicrosandboxError::Runtime(
                "supervisor effect backend is not local".into(),
            )
        })?;
        let (mut startup_events, startup_sender) =
            microsandbox::attach_supervised_observer(&mut config);
        let (mut pull_events, pull_sender) = microsandbox_image::progress_channel();
        let create = async {
            let result = local
                .create_supervised_detached(self.backend.clone(), config, pull_sender)
                .await;
            // The configuration intentionally carries a weak sender. Releasing this strong guard
            // after the effect completes gives the forwarding loop an unambiguous terminal EOF.
            drop(startup_sender);
            result
        };
        let forward = async {
            let mut startup_open = true;
            let mut pull_open = true;
            while startup_open || pull_open {
                tokio::select! {
                    event = startup_events.recv(), if startup_open => match event {
                        Some(event) => progress.report(&event),
                        None => startup_open = false,
                    },
                    event = pull_events.recv(), if pull_open => match event {
                        Some(event) => progress.report(&microsandbox::CreationProgress::Pull(event)),
                        None => pull_open = false,
                    },
                }
            }
        };
        let (result, ()) = tokio::join!(create, forward);
        result
    }

    /// Old development builds could persist unsupported policies. Admission checks alone
    /// cannot protect their queued effects after restart; fail before any backend operation,
    /// including restart's stop phase and the ownership handoff to a direct launcher.
    async fn checked_runtime_profile(
        &self,
        profile: &str,
        limits: microsandbox_protocol::supervisor::JailLimitRequest,
    ) -> Result<microsandbox::SupervisorRuntimeIsolation, SupervisorError> {
        // Recovery can see previously admitted jail effects before the cold probe completes.
        // Ordinary supervised effects have no dependency on a configured jail.
        if profile == crate::isolation::LINUX_JAIL_V1 {
            self.store.wait_for_jail_probe().await;
        }
        self.store
            .validate_jail_request(profile, limits)
            .map_err(|error| error.public_error())?;
        match profile {
            crate::isolation::NONE => Ok(microsandbox::SupervisorRuntimeIsolation::None),
            crate::isolation::LINUX_JAIL_V1 => Ok(
                microsandbox::SupervisorRuntimeIsolation::LinuxJailV1(limits),
            ),
            _ => Err(internal_error(
                "unsupported admitted isolation profile".into(),
            )),
        }
    }

    async fn validate_launch_isolation(
        &self,
        operation: &ClaimedOperation,
    ) -> Result<microsandbox::SupervisorRuntimeIsolation, SupervisorError> {
        match operation.kind.as_str() {
            "sandbox.create" => {
                let request: Mutation<CreateSandboxIntent> =
                    decode(&operation.canonical_intent).map_err(sdk_error)?;
                return self
                    .checked_runtime_profile(
                        &request.intent.isolation_profile,
                        request.intent.create_options.jail_limits,
                    )
                    .await;
            }
            "snapshot.restore" => {
                let request: Mutation<RestoreSnapshotIntent> =
                    decode(&operation.canonical_intent).map_err(sdk_error)?;
                return self
                    .checked_runtime_profile(
                        &request.intent.isolation_profile,
                        request.intent.create_options.jail_limits,
                    )
                    .await;
            }
            "sandbox.start" => {
                let request: Mutation<StartSandboxIntent> =
                    decode(&operation.canonical_intent).map_err(sdk_error)?;
                if let Some(profile) = &request.intent.isolation_profile {
                    self.checked_runtime_profile(profile, Default::default())
                        .await?;
                }
            }
            "sandbox.restart" | "sandbox.fork" | "sandbox.modify" => {}
            "snapshot.create" | "snapshot.create_archive" => {
                // Capture consumes an existing boot, not a launcher. Keep its host ownership
                // even if a future boot could not pass the current host policy probe.
                let source = self
                    .store
                    .inspect(&SandboxLocator::Lineage {
                        lineage_id: operation.sandbox_lineage_id,
                    })
                    .await
                    .map_err(|e| e.public_error())?;
                return match source.isolation_profile.as_str() {
                    crate::isolation::LINUX_JAIL_V1 => {
                        Ok(microsandbox::SupervisorRuntimeIsolation::LinuxJailV1(
                            source.jail_limits_requested,
                        ))
                    }
                    crate::isolation::NONE => Ok(microsandbox::SupervisorRuntimeIsolation::None),
                    _ => Err(internal_error("unknown snapshot source isolation".into())),
                };
            }
            _ => return Ok(microsandbox::SupervisorRuntimeIsolation::None),
        }
        let record = self
            .store
            .inspect(&SandboxLocator::Lineage {
                lineage_id: operation.sandbox_lineage_id,
            })
            .await
            .map_err(|error| error.public_error())?;
        let isolation = self
            .checked_runtime_profile(&record.isolation_profile, record.jail_limits_requested)
            .await?;
        if operation.kind == "sandbox.fork" {
            let request: Mutation<ForkSandboxIntent> =
                decode(&operation.canonical_intent).map_err(sdk_error)?;
            for child in request.intent.children {
                let record = self
                    .store
                    .inspect(&SandboxLocator::Lineage {
                        lineage_id: child.sandbox_lineage_id,
                    })
                    .await
                    .map_err(|error| error.public_error())?;
                if self
                    .checked_runtime_profile(
                        &record.isolation_profile,
                        record.jail_limits_requested,
                    )
                    .await?
                    != isolation
                {
                    return Err(internal_error(
                        "fork child isolation differs from its source".into(),
                    ));
                }
            }
        }
        Ok(isolation)
    }

    // Fork polls child creation on this worker. Select its future before entering the
    // general-purpose dispatcher so the two large poll frames never nest.
    fn select_effect<'a>(
        &'a self,
        operation: &'a ClaimedOperation,
        inputs: &'a BorrowedTransientInputs,
        progress: &'a EffectProgressReporter,
    ) -> BoxFuture<'a, microsandbox::MicrosandboxResult<VersionedDocument>> {
        if operation.kind == "sandbox.fork" {
            Box::pin(self.execute_fork(operation, progress))
        } else {
            Box::pin(self.execute_inner(operation, inputs, progress))
        }
    }

    async fn execute_fork(
        &self,
        operation: &ClaimedOperation,
        progress: &EffectProgressReporter,
    ) -> microsandbox::MicrosandboxResult<VersionedDocument> {
        let request: Mutation<ForkSandboxIntent> = decode(&operation.canonical_intent)?;
        let fork_options: ForkSandboxOptions = request.intent.options;
        let template = request
            .intent
            .children
            .first()
            .and_then(|child| child.patch.as_ref())
            .ok_or_else(|| {
                microsandbox::MicrosandboxError::InvalidConfig(
                    "supervised fork is missing its child configuration".into(),
                )
            })?;
        let mut options = microsandbox::supervisor_construction_config(template, false)?;
        let names = request
            .intent
            .children
            .iter()
            .map(|child| (child.name.clone(), child.sandbox_lineage_id.0))
            .collect();
        let (mut startup_events, startup_sender) =
            microsandbox::attach_supervised_observer(&mut options);
        let execute = async {
            let result = Box::pin(microsandbox::execute_supervised_fork_many(
                self.backend.clone(),
                &operation.sandbox_name,
                options,
                fork_options.record_integrity,
                names,
                fork_options.guest_flush,
            ))
            .await;
            // The child configurations retain weak senders, so this guard defines the
            // terminal boundary for the supervisor operation's progress stream.
            drop(startup_sender);
            result
        };
        let forward = async {
            while let Some(event) = startup_events.recv().await {
                progress.report(&event);
            }
        };
        let (outcomes, ()) = tokio::join!(execute, forward);
        let outcomes = outcomes?;
        encode_result(&ForkSandboxResult {
            children: outcomes
                .into_iter()
                .map(|outcome| ForkChildResult {
                    name: outcome.name,
                    error: outcome.result.err().map(sdk_error),
                })
                .collect(),
        })
    }

    async fn execute_inner(
        &self,
        operation: &ClaimedOperation,
        inputs: &BorrowedTransientInputs,
        progress: &EffectProgressReporter,
    ) -> microsandbox::MicrosandboxResult<VersionedDocument> {
        match operation.kind.as_str() {
            "sandbox.create" => {
                let request: Mutation<CreateSandboxIntent> = decode(&operation.canonical_intent)?;
                let mut config =
                    microsandbox::supervisor_construction_config(&request.intent.spec, false)?;
                if config.spec.name != operation.sandbox_name {
                    return Err(microsandbox::MicrosandboxError::InvalidConfig(
                        "create target differs from admitted sandbox name".into(),
                    ));
                }
                config.apply_supervised_create_options(request.intent.create_options);
                if let Some(auth) = inputs.registry_auth() {
                    config.registry_auth = Some(microsandbox_types::RegistryAuth::Basic {
                        username: auth.username.to_string(),
                        password: auth.password.to_string(),
                    });
                }
                let env_secrets =
                    borrow_create_env_secrets(&config, &operation.input_requirements, inputs)?;
                let sandbox = microsandbox::with_transient_env_secrets(
                    env_secrets,
                    self.create_detached_with_progress(config, progress),
                )
                .await?;
                // A supervised handle never owns lifecycle through its caller. The detached
                // runtime remains under supervisor reconciliation after this temporary handle.
                drop(sandbox);
                Ok(empty_result())
            }
            "snapshot.restore" => {
                let request: Mutation<RestoreSnapshotIntent> = decode(&operation.canonical_intent)?;
                let mut config =
                    microsandbox::supervisor_construction_config(&request.intent.options, true)?;
                config.apply_supervised_create_options(request.intent.create_options);
                if let Some(auth) = inputs.registry_auth() {
                    config.registry_auth = Some(microsandbox_types::RegistryAuth::Basic {
                        username: auth.username.to_string(),
                        password: auth.password.to_string(),
                    });
                }
                if config.spec.name != request.intent.name {
                    return Err(microsandbox::MicrosandboxError::InvalidConfig(
                        "restore target name differs from its sandbox configuration".into(),
                    ));
                }
                config.spec.name = operation.sandbox_name.clone();
                let env_secrets =
                    borrow_create_env_secrets(&config, &operation.input_requirements, inputs)?;
                let sandbox = microsandbox::with_transient_env_secrets(
                    env_secrets,
                    self.create_detached_with_progress(config, progress),
                )
                .await?;
                drop(sandbox);
                Ok(empty_result())
            }
            "sandbox.start" => {
                let _: Mutation<StartSandboxIntent> = decode(&operation.canonical_intent)?;
                let sandbox = self
                    .backend
                    .sandbox_ops()
                    .start_detached(self.backend.clone(), &operation.sandbox_name)
                    .await?;
                drop(sandbox);
                Ok(empty_result())
            }
            "sandbox.stop" => {
                let _: Mutation<SandboxActionIntent> = decode(&operation.canonical_intent)?;
                let handle = self
                    .backend
                    .sandbox_ops()
                    .get(self.backend.clone(), &operation.sandbox_name)
                    .await?;
                // Unlike the backend's dispatch-only stop, this waits for the selected run's
                // terminal state and lifecycle ownership release. The effect scope prevents
                // recursive supervisor admission while retaining direct-mode exit safeguards.
                handle.stop().await?;
                Ok(empty_result())
            }
            "sandbox.drain" => {
                let _: Mutation<SandboxActionIntent> = decode(&operation.canonical_intent)?;
                self.backend
                    .sandbox_ops()
                    .drain(self.backend.clone(), &operation.sandbox_name)
                    .await?;
                Ok(empty_result())
            }
            "sandbox.kill" => {
                let _: Mutation<SandboxActionIntent> = decode(&operation.canonical_intent)?;
                let handle = self
                    .backend
                    .sandbox_ops()
                    .get(self.backend.clone(), &operation.sandbox_name)
                    .await?;
                handle.kill().await?;
                Ok(empty_result())
            }
            "sandbox.restart" => {
                let request: Mutation<RestartSandboxIntent> = decode(&operation.canonical_intent)?;
                let handle = self
                    .backend
                    .sandbox_ops()
                    .get(self.backend.clone(), &operation.sandbox_name)
                    .await?;
                let sandbox = handle
                    .restart_with(RestartOptions {
                        force: request.intent.force,
                        timeout: std::time::Duration::from_millis(request.intent.timeout_ms),
                        // The supervisor, never the requesting SDK handle, owns replacement
                        // runtime lifetime. An attached direct restart would arm the supervisor
                        // process's child watchdog and dropping this temporary handle would stop
                        // the runtime immediately after a successful restart.
                        detached: true,
                    })
                    .await?;
                drop(sandbox);
                Ok(empty_result())
            }
            "sandbox.remove" => {
                let _: Mutation<SandboxActionIntent> = decode(&operation.canonical_intent)?;
                self.backend
                    .sandbox_ops()
                    .remove(self.backend.clone(), &operation.sandbox_name)
                    .await?;
                Ok(empty_result())
            }
            "sandbox.pause" => {
                let request: Mutation<ResidentStateIntent> = decode(&operation.canonical_intent)?;
                let handle = self
                    .backend
                    .sandbox_ops()
                    .get(self.backend.clone(), &operation.sandbox_name)
                    .await?;
                if let Some(guest_flush) = request.intent.guest_flush {
                    handle.pause_with_guest_flush(guest_flush).await?;
                } else {
                    handle.pause().await?;
                }
                Ok(empty_result())
            }
            "sandbox.resume" => {
                let _: Mutation<ResidentStateIntent> = decode(&operation.canonical_intent)?;
                self.backend
                    .sandbox_ops()
                    .get(self.backend.clone(), &operation.sandbox_name)
                    .await?
                    .resume()
                    .await?;
                Ok(empty_result())
            }
            "sandbox.touch" => {
                let _: Mutation<TouchSandboxIntent> = decode(&operation.canonical_intent)?;
                let touched = self
                    .backend
                    .sandbox_ops()
                    .get(self.backend.clone(), &operation.sandbox_name)
                    .await?
                    .touch()
                    .await?;
                encode_result(&TouchSandboxResult {
                    activity_seq: touched.activity_seq,
                })
            }
            "sandbox.modify" => {
                let request: Mutation<ModifySandboxIntent> = decode(&operation.canonical_intent)?;
                let mut patch: microsandbox_types::SandboxModificationPatch =
                    decode(&request.intent.patch.cbor)?;
                let mut env_secrets = BTreeMap::new();
                for requirement in &operation.input_requirements {
                    let InputRequirement::InlineSecret { slot_id } = requirement else {
                        return Err(microsandbox::MicrosandboxError::InvalidConfig(
                            "invalid modify input kind".into(),
                        ));
                    };
                    let entry = slot_id
                        .0
                        .checked_sub(1)
                        .and_then(|i| patch.secrets.get_mut(i as usize))
                        .ok_or_else(|| {
                            microsandbox::MicrosandboxError::InvalidConfig(
                                "invalid modify input slot".into(),
                            )
                        })?;
                    let leased = inputs.inline_secret(*slot_id).ok_or_else(|| {
                        microsandbox::MicrosandboxError::InvalidConfig(
                            "missing inline secret lease".into(),
                        )
                    })?;
                    match &entry.source {
                        None => entry.value = leased.clone(),
                        Some(microsandbox_types::SecretSource::Env { var }) if !var.is_empty() => {
                            env_secrets.insert(var.clone(), leased.clone());
                        }
                        _ => {
                            return Err(microsandbox::MicrosandboxError::InvalidConfig(
                                "invalid modify secret source".into(),
                            ));
                        }
                    }
                }
                let policy = request.intent.apply_policy;
                let result = microsandbox::with_transient_env_secrets(env_secrets, async {
                    let mut builder = self
                        .backend
                        .sandbox_ops()
                        .get(self.backend.clone(), &operation.sandbox_name)
                        .await?
                        .modify()
                        .with_patch(patch);
                    builder = match policy {
                        microsandbox::ModificationPolicy::NoRestart => builder,
                        microsandbox::ModificationPolicy::NextStart => builder.next_start(),
                        microsandbox::ModificationPolicy::Restart => builder.restart(),
                    };
                    if request.intent.track_resize {
                        builder.apply_with_resize_tracking().await
                    } else {
                        Ok(microsandbox::sandbox::SandboxModificationResult {
                            plan: builder.apply().await?,
                            resize_operations: None,
                        })
                    }
                })
                .await?;
                encode_result(&result)
            }
            "sandbox.compact" => {
                let request: Mutation<CompactSandboxIntent> = decode(&operation.canonical_intent)?;
                let mut builder = self
                    .backend
                    .sandbox_ops()
                    .get(self.backend.clone(), &operation.sandbox_name)
                    .await?
                    .compact();
                if let Some(layers) = request.intent.options.layers {
                    builder = builder.layers(usize::try_from(layers).map_err(|_| {
                        microsandbox::MicrosandboxError::InvalidConfig(
                            "compaction layer limit is too large".into(),
                        )
                    })?);
                }
                builder = match request.intent.options.target {
                    microsandbox_types::DiskCompactionTarget::All => builder,
                    microsandbox_types::DiskCompactionTarget::Root => builder.root_disk_only(),
                    microsandbox_types::DiskCompactionTarget::Disk { guest_path } => {
                        builder.disk(guest_path)
                    }
                };
                let result = if request.intent.plan_only {
                    builder.dry_run().await?
                } else {
                    builder.apply().await?
                };
                encode_result(&result)
            }
            "snapshot.create" => {
                let request: Mutation<CreateSnapshotIntent> = decode(&operation.canonical_intent)?;
                let config = microsandbox::supervised_snapshot_capture_config(
                    request.intent.options,
                    operation.sandbox_name.clone(),
                )?;
                let snapshot = match request.intent.capture_mode {
                    SnapshotCaptureMode::NewGroup => {
                        let source_id = self
                            .backend
                            .sandbox_ops()
                            .get(self.backend.clone(), &operation.sandbox_name)
                            .await?
                            .id();
                        self.run_snapshot_capture(
                            operation,
                            self.backend.snapshot_ops().create_group(
                                self.backend.clone(),
                                config,
                                source_id,
                            ),
                        )
                        .await?
                    }
                    SnapshotCaptureMode::ExistingGroup => {
                        self.run_snapshot_capture(
                            operation,
                            self.backend
                                .snapshot_ops()
                                .checkpoint(self.backend.clone(), config),
                        )
                        .await?
                    }
                    SnapshotCaptureMode::Legacy => {
                        self.run_snapshot_capture(
                            operation,
                            self.backend
                                .snapshot_ops()
                                .create(self.backend.clone(), config),
                        )
                        .await?
                    }
                };
                let artifact_path = match snapshot.reference() {
                    microsandbox::snapshot::SnapshotReference::Path(path) => path,
                    _ => {
                        return Err(microsandbox::MicrosandboxError::Runtime(
                            "supervised local snapshot returned a non-path reference".into(),
                        ));
                    }
                };
                let head_update = snapshot.head_update().cloned().map(to_wire_head_update);
                encode_result(&CreateSnapshotResult {
                    artifact_path,
                    head_update,
                })
            }
            "snapshot.create_archive" => {
                let request: Mutation<CreateSnapshotArchiveIntent> =
                    decode(&operation.canonical_intent)?;
                let config = microsandbox::supervised_snapshot_capture_config(
                    request.intent.options,
                    operation.sandbox_name.clone(),
                )?;
                let archive = self
                    .run_snapshot_capture(
                        operation,
                        self.backend.snapshot_ops().create_archive(
                            config,
                            std::path::Path::new(&request.intent.output_path),
                            request.intent.plain_tar,
                        ),
                    )
                    .await?;
                encode_result(&CreateSnapshotArchiveResult {
                    artifact_path: archive.path().to_string_lossy().into_owned(),
                    descriptor_digest: archive.descriptor_digest().into(),
                    manifest: encode_result(archive.manifest())?,
                    labels: archive.labels().clone(),
                })
            }
            kind => Err(microsandbox::MicrosandboxError::Custom(format!(
                "supervisor effect {kind} is not implemented"
            ))),
        }
    }
}

fn borrow_create_env_secrets(
    config: &SandboxConfig,
    requirements: &[InputRequirement],
    inputs: &BorrowedTransientInputs,
) -> microsandbox::MicrosandboxResult<BTreeMap<String, zeroize::Zeroizing<String>>> {
    let vars = microsandbox::collect_supervised_env_secret_vars(config);
    let mut resolved = BTreeMap::new();
    for requirement in requirements {
        let InputRequirement::InlineSecret { slot_id } = requirement else {
            continue;
        };
        let var = slot_id
            .0
            .checked_sub(2)
            .and_then(|index| vars.get(index as usize))
            .ok_or_else(|| {
                microsandbox::MicrosandboxError::InvalidConfig(
                    "invalid transient env secret slot".into(),
                )
            })?;
        let value = inputs.inline_secret(*slot_id).ok_or_else(|| {
            microsandbox::MicrosandboxError::InvalidConfig("missing transient secret lease".into())
        })?;
        resolved.insert(var.clone(), value.clone());
    }
    Ok(resolved)
}

fn to_wire_head_update(update: microsandbox::HeadUpdate) -> SnapshotHeadUpdate {
    let reason = match update.reason {
        microsandbox::HeadUpdateReason::Initialized => SnapshotHeadUpdateReason::Initialized,
        microsandbox::HeadUpdateReason::FastForwarded => SnapshotHeadUpdateReason::FastForwarded,
        microsandbox::HeadUpdateReason::Selected => SnapshotHeadUpdateReason::Selected,
        microsandbox::HeadUpdateReason::Unchanged => SnapshotHeadUpdateReason::Unchanged,
        microsandbox::HeadUpdateReason::Diverged => SnapshotHeadUpdateReason::Diverged,
        microsandbox::HeadUpdateReason::UnknownAncestry => {
            SnapshotHeadUpdateReason::UnknownAncestry
        }
        microsandbox::HeadUpdateReason::AmbiguousCandidates => {
            SnapshotHeadUpdateReason::AmbiguousCandidates
        }
        microsandbox::HeadUpdateReason::Cleared => SnapshotHeadUpdateReason::Cleared,
        microsandbox::HeadUpdateReason::ParentSelected => SnapshotHeadUpdateReason::ParentSelected,
    };
    SnapshotHeadUpdate {
        group: update.group,
        previous: update.previous,
        head: update.head,
        reason,
        changed: update.changed,
    }
}

/// Identify the terminal supervised-to-direct ownership handoff encoded by a start request.
fn transfers_to_direct(operation: &ClaimedOperation) -> microsandbox::MicrosandboxResult<bool> {
    if operation.kind != "sandbox.start" {
        return Ok(false);
    }
    let request: Mutation<StartSandboxIntent> = decode(&operation.canonical_intent)?;
    Ok(request.intent.control_mode == Some(LocalControlMode::Direct))
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> microsandbox::MicrosandboxResult<T> {
    wire::decode_record(bytes).map_err(|_| {
        microsandbox::MicrosandboxError::InvalidConfig(
            "supervisor operation contains an invalid versioned document".into(),
        )
    })
}

fn empty_result() -> VersionedDocument {
    VersionedDocument {
        schema_generation: 1,
        cbor: wire::encode(&microsandbox_protocol::supervisor::Empty {}).unwrap_or_default(),
    }
}

fn encode_result<T: serde::Serialize>(
    value: &T,
) -> microsandbox::MicrosandboxResult<VersionedDocument> {
    Ok(VersionedDocument {
        schema_generation: 1,
        cbor: wire::encode(value).map_err(|_| {
            microsandbox::MicrosandboxError::Runtime(
                "supervisor effect result could not be encoded".into(),
            )
        })?,
    })
}

fn sdk_error(error: microsandbox::MicrosandboxError) -> SupervisorError {
    SupervisorError {
        code: "effect_failed".into(),
        retry_class: RetryClass::AfterInspect,
        safe_action: SafeAction::Inspect,
        message: error.to_string(),
        details: Vec::new(),
    }
}

fn internal_error(message: String) -> SupervisorError {
    SupervisorError {
        code: "effect_issue_failed".into(),
        retry_class: RetryClass::AfterOperatorAction,
        safe_action: SafeAction::OperatorAction,
        message,
        details: Vec::new(),
    }
}

fn uncertain_error(message: impl Into<String>) -> SupervisorError {
    SupervisorError {
        code: "effect_outcome_uncertain".into(),
        retry_class: RetryClass::AfterInspect,
        safe_action: SafeAction::Inspect,
        message: message.into(),
        details: Vec::new(),
    }
}

fn requires_runtime_observation(kind: &str) -> bool {
    matches!(
        kind,
        "sandbox.create"
            | "sandbox.start"
            | "sandbox.restart"
            | "sandbox.pause"
            | "sandbox.resume"
            | "snapshot.restore"
    )
}

fn recovery_outcome_is_proven(
    kind: &str,
    status: Option<&str>,
    target_runtime_boot_id: Option<RuntimeBootId>,
    runtime: &Option<ObservedRuntime>,
) -> bool {
    match kind {
        // Guest readiness alone does not prove host-side creation checks completed. In
        // particular, a surviving boot can still be Starting after its supervisor died
        // before workdir validation, restore finalization, or catalog publication. Never
        // manufacture a successful effect receipt from that live process alone.
        "sandbox.create" | "sandbox.start" | "snapshot.restore" => {
            status == Some("running")
                && runtime
                    .as_ref()
                    .is_some_and(|runtime| runtime.lifecycle == "running")
        }
        "sandbox.pause" => runtime.as_ref().is_some_and(|runtime| {
            runtime.lifecycle == "paused" && Some(runtime.runtime_boot_id) == target_runtime_boot_id
        }),
        "sandbox.resume" => runtime.as_ref().is_some_and(|runtime| {
            runtime.lifecycle == "running"
                && Some(runtime.runtime_boot_id) == target_runtime_boot_id
        }),
        "sandbox.restart" => runtime.as_ref().is_some_and(|runtime| {
            status == Some("running")
                && runtime.lifecycle == "running"
                && target_runtime_boot_id.is_some()
                && Some(runtime.runtime_boot_id) != target_runtime_boot_id
        }),
        "sandbox.stop" | "sandbox.drain" | "sandbox.kill" => {
            runtime.is_none() && matches!(status, Some("created" | "stopped" | "crashed"))
        }
        "sandbox.remove" => status.is_none(),
        // Result-bearing mutations need operation-specific receipts that are not reconstructible
        // from lifecycle state alone.
        _ => false,
    }
}

fn journal_proves_resident_operation(
    journal: &microsandbox_runtime::runtime_state::RuntimeJournalScan,
    operation_id: microsandbox_protocol::supervisor::OperationId,
    kind: &str,
) -> bool {
    use std::collections::BTreeMap;

    use microsandbox_runtime::control::RuntimeLifecycle;
    use microsandbox_runtime::runtime_state::RuntimeJournalBody;

    let operation_id = hex::encode(operation_id.0);
    let mut accepted = BTreeMap::new();
    for record in &journal.records {
        match &record.typed_body {
            RuntimeJournalBody::ControlAccepted {
                request_id,
                operation_id: Some(owner),
                command_digest,
            } if owner == &operation_id => {
                accepted.insert(request_id.as_str(), *command_digest);
            }
            RuntimeJournalBody::ControlResult {
                request_id,
                command_digest,
                response,
            } if accepted.get(request_id.as_str()) == Some(command_digest)
                && response.response.ok
                && matches!(
                    (kind, response.runtime.lifecycle),
                    ("sandbox.pause", RuntimeLifecycle::Quiesced)
                        | ("sandbox.resume", RuntimeLifecycle::Running)
                ) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };

    use microsandbox_db::pool::DbPools;
    use microsandbox_migration::{Migrator, MigratorTrait};
    use microsandbox_protocol::supervisor::{
        Empty, OperationLifecycle, SandboxCreateOptions, SandboxLineageId, SandboxLocator,
        SupervisorRequestId,
    };
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};

    use super::*;

    struct RecordingExecutor {
        active: AtomicUsize,
        maximum: AtomicUsize,
        calls: AtomicUsize,
    }

    struct RecoveryExecutor;

    impl SupervisorEffectExecutor for RecordingExecutor {
        fn execute<'a>(
            &'a self,
            _operation: &'a ClaimedOperation,
            _inputs: &'a BorrowedTransientInputs,
            progress: EffectProgressReporter,
        ) -> BoxFuture<'a, Result<ExecutedEffect, SupervisorError>> {
            Box::pin(async move {
                let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
                self.maximum.fetch_max(active, Ordering::SeqCst);
                self.calls.fetch_add(1, Ordering::SeqCst);
                progress.report(&Empty {});
                tokio::time::sleep(Duration::from_millis(25)).await;
                self.active.fetch_sub(1, Ordering::SeqCst);
                Ok(ExecutedEffect {
                    result: empty_result(),
                    runtime: None,
                    child_runtimes: Vec::new(),
                })
            })
        }
    }

    impl SupervisorEffectExecutor for RecoveryExecutor {
        fn execute<'a>(
            &'a self,
            _operation: &'a ClaimedOperation,
            _inputs: &'a BorrowedTransientInputs,
            _progress: EffectProgressReporter,
        ) -> BoxFuture<'a, Result<ExecutedEffect, SupervisorError>> {
            Box::pin(async { unreachable!("recovery must never replay the issued effect") })
        }

        fn recover<'a>(
            &'a self,
            _operation: &'a ClaimedOperation,
        ) -> BoxFuture<'a, Result<ExecutedEffect, SupervisorError>> {
            Box::pin(async {
                Ok(ExecutedEffect {
                    result: empty_result(),
                    runtime: None,
                    child_runtimes: Vec::new(),
                })
            })
        }
    }

    fn request_id(last: u8) -> SupervisorRequestId {
        SupervisorRequestId([0, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, last])
    }

    fn observed(lifecycle: &str) -> Option<ObservedRuntime> {
        Some(ObservedRuntime {
            run_id: 1,
            runtime_boot_id: RuntimeBootId([1; 16]),
            runtime_revision: 1,
            lifecycle: lifecycle.into(),
            pid: 1,
            agent_endpoint: "agent.sock".into(),
        })
    }

    #[test]
    fn issued_effect_recovery_requires_operation_specific_proof() {
        assert!(recovery_outcome_is_proven(
            "sandbox.create",
            Some("running"),
            None,
            &observed("running")
        ));
        assert!(recovery_outcome_is_proven(
            "sandbox.pause",
            Some("paused"),
            Some(RuntimeBootId([1; 16])),
            &observed("paused")
        ));
        assert!(recovery_outcome_is_proven(
            "sandbox.stop",
            Some("stopped"),
            Some(RuntimeBootId([1; 16])),
            &None
        ));
        assert!(recovery_outcome_is_proven(
            "sandbox.remove",
            None,
            Some(RuntimeBootId([1; 16])),
            &None
        ));
        assert!(recovery_outcome_is_proven(
            "sandbox.restart",
            Some("running"),
            Some(RuntimeBootId([2; 16])),
            &observed("running")
        ));
        assert!(!recovery_outcome_is_proven(
            "sandbox.restart",
            Some("running"),
            Some(RuntimeBootId([1; 16])),
            &observed("running")
        ));
        assert!(!recovery_outcome_is_proven(
            "snapshot.create",
            Some("running"),
            Some(RuntimeBootId([1; 16])),
            &observed("running")
        ));
    }

    #[test]
    fn launch_recovery_requires_published_host_and_running_guest_state() {
        for kind in [
            "sandbox.create",
            "sandbox.start",
            "snapshot.restore",
            "sandbox.restart",
        ] {
            let previous_boot = Some(RuntimeBootId([2; 16]));
            assert!(recovery_outcome_is_proven(
                kind,
                Some("running"),
                previous_boot,
                &observed("running"),
            ));
            for status in [
                None,
                Some("starting"),
                Some("created"),
                Some("crashed"),
                Some("stopped"),
            ] {
                assert!(
                    !recovery_outcome_is_proven(kind, status, previous_boot, &observed("running")),
                    "{kind} must not infer completed host validation from a live boot with catalog {status:?}",
                );
            }
            for lifecycle in ["starting", "paused", "stopped", "crashed"] {
                assert!(
                    !recovery_outcome_is_proven(
                        kind,
                        Some("running"),
                        previous_boot,
                        &observed(lifecycle)
                    ),
                    "{kind} must not infer guest readiness from lifecycle {lifecycle:?}",
                );
            }
            assert!(!recovery_outcome_is_proven(
                kind,
                Some("running"),
                previous_boot,
                &None
            ));
        }
    }

    #[tokio::test]
    async fn unsupported_persisted_launch_fails_before_execution_or_recovery() {
        let home = crate::test_home::private_home();
        let backend = Arc::new(
            microsandbox::context::LocalContext::builder()
                .home(home.path())
                .build()
                .unwrap(),
        );
        let pools = backend.db().await.unwrap();
        let store = Arc::new(SupervisorStore::from_pools(pools));
        let executor = BackendEffectExecutor::new(backend.clone(), store.clone());
        for profile in ["linux-jail-v1", "unknown"] {
            let request = Mutation {
                supervisor_request_id: request_id(85),
                expected_catalog_revision: None,
                intent: CreateSandboxIntent {
                    sandbox_lineage_id: microsandbox_protocol::supervisor::SandboxLineageId(
                        [85; 16],
                    ),
                    name: "must-not-launch".into(),
                    // Invalid config deliberately proves isolation refusal precedes preparation.
                    spec: VersionedDocument {
                        schema_generation: 1,
                        cbor: Vec::new(),
                    },
                    create_options: Default::default(),
                    isolation_profile: profile.into(),
                },
            };
            let operation = ClaimedOperation {
                operation_id: crate::new_operation_id(),
                kind: "sandbox.create".into(),
                sandbox_lineage_id: request.intent.sandbox_lineage_id,
                sandbox_name: request.intent.name.clone(),
                target_runtime_boot_id: None,
                canonical_intent: wire::encode(&request).unwrap(),
                effect_id: vec![85; 16],
                input_requirements: Vec::new(),
            };
            let (sender, _receiver) = tokio::sync::mpsc::channel(1);
            let error = executor
                .execute(
                    &operation,
                    &BorrowedTransientInputs::default(),
                    EffectProgressReporter::new(sender),
                )
                .await
                .unwrap_err();
            assert_eq!(error.code, "unsupported_isolation_profile");
            let error = executor.recover(&operation).await.unwrap_err();
            assert_eq!(error.code, "unsupported_isolation_profile");
            assert_eq!(store.catalog_revision().await.unwrap(), 0);
        }
    }

    #[tokio::test]
    async fn one_lineage_never_executes_two_effects_concurrently() {
        let directory = crate::test_home::private_home();
        let pools = DbPools::open(
            &directory.path().join("msb.db"),
            2,
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        Migrator::up(pools.write().inner(), None).await.unwrap();
        let store = Arc::new(SupervisorStore::from_pools(&pools));
        let lineage = SandboxLineageId([7; 16]);
        let create = Mutation {
            supervisor_request_id: request_id(1),
            expected_catalog_revision: None,
            intent: CreateSandboxIntent {
                sandbox_lineage_id: lineage,
                name: "serial".into(),
                spec: VersionedDocument {
                    schema_generation: 1,
                    cbor: vec![0xa0],
                },
                create_options: SandboxCreateOptions::default(),
                isolation_profile: "none".into(),
            },
        };
        let create_operation = store
            .accept_create(&microsandbox_protocol::supervisor::DurableMutation {
                mutation: create,
                input_requirements: Vec::new(),
            })
            .await
            .unwrap()
            .operation;
        let start = Mutation {
            supervisor_request_id: request_id(2),
            expected_catalog_revision: None,
            intent: SandboxActionIntent {
                sandbox: SandboxLocator::Lineage {
                    lineage_id: lineage,
                },
            },
        };
        let start_operation = store
            .accept_action("sandbox.start", &start, &wire::encode(&start).unwrap())
            .await
            .unwrap()
            .operation;

        let executor = Arc::new(RecordingExecutor {
            active: AtomicUsize::new(0),
            maximum: AtomicUsize::new(0),
            calls: AtomicUsize::new(0),
        });
        let (shutdown, receiver) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(
            Reconciler::new(
                store.clone(),
                executor.clone(),
                Arc::new(TransientInputLeases::default()),
                8,
            )
            .run(receiver),
        );
        for _ in 0..100 {
            let first = store
                .operation(create_operation.operation_id)
                .await
                .unwrap();
            let second = store.operation(start_operation.operation_id).await.unwrap();
            if matches!(
                first.lifecycle,
                microsandbox_protocol::supervisor::OperationLifecycle::Succeeded
            ) && matches!(
                second.lifecycle,
                microsandbox_protocol::supervisor::OperationLifecycle::Succeeded
            ) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        shutdown.send(true).unwrap();
        task.await.unwrap().unwrap();
        assert_eq!(executor.calls.load(Ordering::SeqCst), 2);
        assert_eq!(executor.maximum.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn recovery_inspects_an_issued_effect_without_executing_it_again() {
        let directory = crate::test_home::private_home();
        let pools = DbPools::open(
            &directory.path().join("msb.db"),
            2,
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        Migrator::up(pools.write().inner(), None).await.unwrap();
        let store = Arc::new(SupervisorStore::from_pools(&pools));
        let accepted = store
            .accept_create(&microsandbox_protocol::supervisor::DurableMutation {
                mutation: Mutation {
                    supervisor_request_id: request_id(9),
                    expected_catalog_revision: None,
                    intent: CreateSandboxIntent {
                        sandbox_lineage_id: SandboxLineageId([9; 16]),
                        name: "recover".into(),
                        spec: VersionedDocument {
                            schema_generation: 1,
                            cbor: vec![0xa0],
                        },
                        create_options: SandboxCreateOptions::default(),
                        isolation_profile: "none".into(),
                    },
                },
                input_requirements: Vec::new(),
            })
            .await
            .unwrap()
            .operation;
        let claimed = store.claim_next_operation().await.unwrap().unwrap();
        store.mark_effect_issued(&claimed.effect_id).await.unwrap();
        let reconciler = Reconciler::new(
            store.clone(),
            Arc::new(RecoveryExecutor),
            Arc::new(TransientInputLeases::default()),
            1,
        );

        reconciler.recover().await.unwrap();

        let operation = store.operation(accepted.operation_id).await.unwrap();
        assert_eq!(operation.lifecycle, OperationLifecycle::Succeeded);
        assert!(store.recovering_effects().await.unwrap().is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn process_observation_requires_kernel_exit_not_a_missing_lock() {
        assert!(!runtime_process_exited(None));
        assert!(!runtime_process_exited(Some(-1)));
        assert!(!runtime_process_exited(Some(0)));
        assert!(!runtime_process_exited(Some(std::process::id() as i32)));
        // An owned child exercises pidfd readiness independently of catalog/lock state. Even
        // after it exits, this observation alone is not a descendant/backing cleanup grant.
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        let alive = !runtime_process_exited(Some(pid));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(alive);
        assert!(runtime_process_exited(Some(pid)));
    }

    #[tokio::test]
    async fn runtime_monitor_waits_for_kernel_exit_and_lifecycle_ownership() {
        let directory = crate::test_home::private_home();
        let backend = Arc::new(
            microsandbox::context::LocalContext::builder()
                .home(directory.path())
                .build()
                .unwrap(),
        );
        let pools = backend.db().await.unwrap();
        let store = Arc::new(SupervisorStore::from_pools(pools));
        pools
            .write()
            .execute_unprepared(
                "INSERT INTO sandbox (name, config, active_config, status, network_slot, ephemeral) VALUES ('owned-runtime', '{}', '{}', 'Running', 51, 0);
                 UPDATE sandbox_local_control SET sandbox_lineage_id = X'51515151515151515151515151515151', preferred_control_mode = 'supervised', desired_lifecycle = 'running', observed_lifecycle = 'running' WHERE sandbox_name = 'owned-runtime';
                 INSERT INTO run (sandbox_id, pid, status) SELECT id, 5151, 'Running' FROM sandbox WHERE name = 'owned-runtime';
                 INSERT INTO supervisor_run (run_id, sandbox_lineage_id, control_mode, runtime_boot_id, observed_lifecycle, agent_endpoint) SELECT id, X'51515151515151515151515151515151', 'supervised', X'61616161616161616161616161616161', 'running', '/tmp/owned-runtime.agent.sock' FROM run WHERE pid = 5151;",
            )
            .await
            .unwrap();
        let lifecycle = microsandbox_runtime::ipc::acquire_lifecycle_guard(
            &backend.config().run_dir(),
            "owned-runtime",
        )
        .unwrap();
        let executor = BackendEffectExecutor::new(backend.clone(), store);

        // A live runtime owns this guard for its entire process lifetime, so a free PID or stale
        // socket observation can never cause the supervisor to project a crash by itself.
        assert_eq!(executor.reconcile_runtime_exits().await.unwrap(), 0);
        drop(lifecycle);

        // A process which releases its lifecycle fd is still alive. Reconciliation must not
        // turn that into restart/cleanup permission, even when no lifecycle operation is active.
        pools.write().execute_unprepared(&format!(
            "UPDATE run SET pid = {} WHERE sandbox_id = (SELECT id FROM sandbox WHERE name = 'owned-runtime')",
            std::process::id(),
        )).await.unwrap();
        assert_eq!(executor.reconcile_runtime_exits().await.unwrap(), 0);
        pools.write().execute_unprepared(
            "UPDATE run SET pid = 2147483647 WHERE sandbox_id = (SELECT id FROM sandbox WHERE name = 'owned-runtime')",
        ).await.unwrap();
        assert_eq!(executor.reconcile_runtime_exits().await.unwrap(), 1);

        let state = pools
            .read()
            .query_one_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT s.status, s.network_slot, r.status AS run_status, sr.terminal_disposition FROM sandbox s JOIN run r ON r.sandbox_id = s.id JOIN supervisor_run sr ON sr.run_id = r.id WHERE s.name = 'owned-runtime'",
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(state.try_get::<String>("", "status").unwrap(), "Crashed");
        assert!(
            state
                .try_get::<Option<i32>>("", "network_slot")
                .unwrap()
                .is_none()
        );
        assert_eq!(
            state.try_get::<String>("", "run_status").unwrap(),
            "Terminated"
        );
        assert_eq!(
            state.try_get::<String>("", "terminal_disposition").unwrap(),
            "runtime_ownership_released"
        );
    }
}
