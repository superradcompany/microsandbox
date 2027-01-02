//! Local sandbox lifecycle: the [`SandboxOps`] impl for [`LocalContext`]
//! plus the inherent lifecycle and runtime-state helpers it dispatches to.
//!
//! The create flow (image pull, rootfs preparation, record insertion,
//! process spawn) lives in the `create` submodule as further inherent
//! methods; [`LocalContext::create_sandbox`] is its entry point.

mod create;
pub(crate) use create::RETAINED_SANDBOX_PREFIX;
mod inventory;
#[cfg(target_os = "linux")]
mod process_exit;
#[cfg(target_os = "macos")]
#[path = "process_exit_macos.rs"]
mod process_exit;
#[cfg(target_os = "linux")]
mod recover_creation;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod signals;
mod stop;

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod signal_tests;

use std::collections::{BTreeMap, HashMap, HashSet};
#[cfg(windows)]
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use futures::{StreamExt, future::BoxFuture, stream};
use microsandbox_db::{
    DbReadConnection, DbWriteConnection, catalog::clear_runtime_fields, pool::DbPools,
};
use microsandbox_image::{Digest, GlobalCache};
#[cfg(unix)]
use microsandbox_runtime::ipc::SandboxSocketPaths;
use microsandbox_utils::{SECRETS_SUBDIR, resolve_home};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DatabaseBackend, EntityTrait, ExprTrait, QueryFilter,
    QueryOrder, QuerySelect, Statement, sea_query::Expr,
};
#[cfg(windows)]
use windows_sys::Win32::Foundation::CloseHandle;
#[cfg(windows)]
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_TERMINATE, TerminateProcess};

use self::inventory::{RuntimeInspection, SandboxInventoryRow};
use super::{LocalContext, creation};
use crate::context::local::creation::CreationStorage;
use crate::context::local::volume::named_volume_mount_names;
use crate::context::{
    Context,
    sandbox::{LogStream, MetricsStream, SandboxIdentity, SandboxOps, SandboxRecordPage},
};
use crate::db::entity::{
    run as run_entity, sandbox as sandbox_entity, sandbox_label as sandbox_label_entity,
};
use crate::logs::{BootError, LogEntry, LogOptions, LogStreamOptions};
use crate::runtime::SpawnMode;
#[cfg(windows)]
use crate::runtime::ownership::{RecordedOwnerObservation, observe_recorded_owner};
use crate::runtime::protected_state::StoragePreparation;
use crate::runtime::spawn::DiskReservations;
use crate::sandbox::metrics::SandboxMetrics;
use crate::sandbox::{
    RootfsSource, Sandbox, SandboxConfig, SandboxListBuilder, SandboxRecord, SandboxStatus,
    load_sandbox_record, validate_env, validate_hostname, validate_labels, validate_volume_mounts,
};
use crate::secret_store::{ManagedSecretRefs, ManagedSecretStore};
use crate::volume::{lock_volume_name, try_lock_volume_name};
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Maximum time to wait when connecting to the agent for lifecycle shutdown.
const AGENT_SHUTDOWN_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Reservations and configuration selected by a restart-backed modification.
#[derive(Default)]
pub(crate) struct SandboxStartOptions<'a> {
    pub(crate) transition_timeout: Option<Duration>,
    pub(crate) disk_reservations: DiskReservations,
    /// Saved configuration for a modify restart. Callers supplying this
    /// already hold the named-volume locks for both configurations.
    pub(crate) expected_config: Option<&'a str>,
}

enum SandboxStartAttempt {
    Started(Sandbox),
    VolumeBusy { sandbox_id: i32, volume: String },
}

enum RuntimeReconciliationError {
    Other(MicrosandboxError),
    #[cfg(windows)]
    AccessDenied(Box<sandbox_entity::Model>, io::Error),
}

//--------------------------------------------------------------------------------------------------
// Methods: Lifecycle
//--------------------------------------------------------------------------------------------------

impl LocalContext {
    /// Local start path. Returns a complete [`Sandbox`] wrapping the supplied
    /// backend Arc.
    ///
    /// `backend` must be the `Arc<dyn Context>` wrapping `self`: the trait
    /// impl forwards the Arc it was handed so the returned [`Sandbox`] routes
    /// follow-up calls through this same backend.
    async fn start_sandbox(
        &self,
        backend: Arc<dyn Context>,
        name: &str,
        expected_id: Option<i32>,
        mode: SpawnMode,
    ) -> MicrosandboxResult<Sandbox> {
        self.start_sandbox_with_options(
            backend,
            name,
            expected_id,
            mode,
            SandboxStartOptions::default(),
        )
        .await
    }

    /// [`Self::start_sandbox`] for a caller that already holds host resources.
    ///
    /// A modify restart supplies the saved configuration it validated and the disk locks
    /// reserved for that configuration. Only acquisition of transition ownership is bounded.
    pub(crate) async fn start_sandbox_with_options(
        &self,
        backend: Arc<dyn Context>,
        name: &str,
        mut expected_id: Option<i32>,
        mode: SpawnMode,
        mut options: SandboxStartOptions<'_>,
    ) -> MicrosandboxResult<Sandbox> {
        // A would-be start should stay bound to the same sandbox after releasing the
        // transition guard, even when the caller selected it by name.
        loop {
            match self
                .try_start_sandbox(&backend, name, expected_id, mode, &mut options)
                .await?
            {
                SandboxStartAttempt::Started(sandbox) => return Ok(sandbox),
                SandboxStartAttempt::VolumeBusy { sandbox_id, volume } => {
                    expected_id = Some(sandbox_id);
                    // Wait without sandbox ownership, then reacquire locks against the
                    // current configuration. Recovery itself can need the volume lock.
                    drop(lock_volume_name(self, &volume).await?);
                }
            }
        }
    }

    /// Attempt a start under sandbox transition and runtime ownership.
    ///
    /// An ordinary start tries the named-volume locks without waiting and keeps
    /// them until the catalog records `Starting`. If a volume is busy, this
    /// returns its name and the sandbox identity before claiming the start. The
    /// guards are released so the caller can wait and retry with fresh catalog
    /// state. During modify restart, the caller already owns the volume locks.
    async fn try_start_sandbox(
        &self,
        backend: &Arc<dyn Context>,
        name: &str,
        expected_id: Option<i32>,
        mode: SpawnMode,
        options: &mut SandboxStartOptions<'_>,
    ) -> MicrosandboxResult<SandboxStartAttempt> {
        let expected_config = options.expected_config;
        let transition_timeout = options.transition_timeout;
        tracing::debug!(sandbox = name, ?mode, "start_local: loading record");
        // Serialize the state decision and launcher-to-runtime handoff by name. The database CAS
        // below remains the authoritative start claim; this guard also protects deterministic
        // host resources that are outside SQLite.
        let _transition_guard = Self::acquire_sandbox_transition_guard_with_timeout(
            &self.config().run_dir(),
            name,
            transition_timeout,
        )
        .await?;
        let pools = self.db().await?;
        if expected_config.is_some() {
            // A modify restart can hold named-volume locks that recovery needs.
            if Self::has_pending_replacement(pools.read(), name).await? {
                return Err(crate::MicrosandboxError::ControlStateChanged);
            }
        } else {
            self.recover_replacement(name, None).await?;
        }
        let write_db = pools.write();
        let model = self.load_sandbox_record_reconciled(pools, name).await?;
        ensure_local_identity(name, expected_id, model.id)?;
        if expected_config.is_some_and(|expected| model.config != expected) {
            return Err(crate::MicrosandboxError::ControlStateChanged);
        }
        tracing::debug!(sandbox = name, status = ?model.status, "start_local: current status");

        if model.status == SandboxStatus::Running || model.status == SandboxStatus::Draining {
            return Err(crate::MicrosandboxError::SandboxStillRunning(format!(
                "cannot start sandbox '{name}': already running"
            )));
        }

        if !matches!(
            model.status,
            SandboxStatus::Created | SandboxStatus::Stopped | SandboxStatus::Crashed
        ) {
            return Err(crate::MicrosandboxError::Custom(format!(
                "cannot start sandbox '{name}': status is {:?} (expected Created, Stopped, or Crashed)",
                model.status
            )));
        }

        // Storage migration can capture legacy checkpoint aliases. Follow the same lock order
        // as snapshot publication and removal before taking runtime ownership.
        let _lineage_guard =
            crate::snapshot::lineage::lock_source(&self.config().run_dir(), name).await?;

        // Unix transfers this lock into the child. Windows cannot transfer LockFileEx ownership,
        // so the parent proves the prior generation gone and releases its copy immediately before
        // spawn; the child acquires its own runtime-held lock while the transition guard excludes
        // competing namespace mutations.
        #[cfg(unix)]
        let lifecycle_guard = Some(
            crate::runtime::acquire_sandbox_lifecycle_guard(
                &self.config().run_dir(),
                name,
                Duration::from_secs(5),
            )
            .await?,
        );
        #[cfg(windows)]
        let previous_runtime_guard = crate::runtime::acquire_sandbox_lifecycle_guard(
            &self.config().run_dir(),
            name,
            Duration::from_secs(5),
        )
        .await?;
        #[cfg(not(any(unix, windows)))]
        let lifecycle_guard = None;

        // Removal or another start may have won while the initial reconciled
        // snapshot was being loaded. Re-read under ownership and require the
        // same persisted identity before changing state or touching sockets.
        let current = load_sandbox_record(pools.read(), name).await?;
        if current.id != model.id {
            return Err(sandbox_replaced(name, model.id, current.id));
        }
        if expected_config.is_some_and(|expected| current.config != expected) {
            return Err(crate::MicrosandboxError::ControlStateChanged);
        }
        if !matches!(
            current.status,
            SandboxStatus::Created | SandboxStatus::Stopped | SandboxStatus::Crashed
        ) {
            return Err(crate::MicrosandboxError::SandboxStillRunning(format!(
                "cannot start sandbox {name:?}: status changed to {:?}",
                current.status
            )));
        }
        let model = current;

        // Older runtimes did not hold the lifecycle lock and published their
        // terminal DB state just before process exit. Preserve upgrade safety
        // by waiting for that recorded owner before the new runtime acquires
        // and cleans the deterministic socket namespace, without letting a
        // reused unrelated PID override free lifecycle ownership.
        let previous_run = Self::load_latest_run(pools.read(), model.id).await?;
        #[cfg(windows)]
        let previous_owner = previous_run
            .as_ref()
            .map(|run| {
                crate::runtime::ownership::recorded_owner(
                    &self.sandboxes_dir().join(name).join("runtime"),
                    run,
                )
            })
            .transpose()?
            .flatten();
        if let Some(pid) = previous_run.as_ref().and_then(|run| run.pid) {
            #[cfg(unix)]
            let (run_dir, sandboxes_dir) = (self.config().run_dir(), self.sandboxes_dir());
            let start = std::time::Instant::now();
            loop {
                #[cfg(unix)]
                let still_alive = Self::unix_recorded_runtime_is_live(
                    previous_run.as_ref(),
                    &run_dir,
                    &sandboxes_dir,
                    name,
                )
                .await?;
                #[cfg(windows)]
                let still_alive = if let Some(owner) = &previous_owner {
                    owner
                        .process
                        .as_ref()
                        .map(|process| process.alive())
                        .transpose()?
                        .unwrap_or(false)
                } else {
                    !Self::pid_has_exited(pid)
                };
                #[cfg(not(any(unix, windows)))]
                let still_alive = !Self::pid_has_exited(pid);

                if !still_alive {
                    break;
                }
                if start.elapsed() >= Duration::from_secs(5) {
                    return Err(crate::MicrosandboxError::SandboxStillRunning(format!(
                        "cannot start sandbox {name:?}: previous runtime pid {pid} is still alive"
                    )));
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }

        creation::require_complete(write_db, model.id, name).await?;
        let mut config =
            SandboxConfig::from_stored(&model.config, model.caller_config_overrides.as_deref())?;
        // Also cover starts after crashes or a stop performed by an older SDK. Lifecycle
        // ownership alone can become available during Linux's deferred disk/KVM teardown.
        // Observe only this sandbox's owned markers; actual shared-disk conflicts still fail
        // in ordinary attachment admission instead of being retried indiscriminately.
        crate::runtime::owned_volumes::wait_for_disk_release(
            &self.sandboxes_dir().join(name),
            &config.spec.mounts,
            Duration::from_secs(5),
        )
        .await?;

        #[cfg(unix)]
        microsandbox_runtime::maintenance::remove_bootstrap_trampoline(
            &self.sandboxes_dir().join(name),
        )?;

        // A failed or interrupted first restore is not a stopped ordinary VM. In particular,
        // its sealed base may be hard-linked to a snapshot and must never become a boot disk.
        Self::validate_completed_restore(&config)?;
        config.spec.deployment_profile =
            self.resolve_deployment_profile(&config.spec.name, config.spec.deployment_profile);
        self.resolve_tcp_config(&mut config);
        config.apply_runtime_defaults();
        validate_hostname(config.spec.runtime.hostname.as_deref())?;
        self.validate_sandbox_name_for_runtime(&config.spec.name)?;
        Self::validate_rootfs_source(&config.spec.image)?;
        validate_env(&config.spec.env)?;
        validate_labels(&config.spec.labels)?;
        validate_volume_mounts(&mut config.spec.mounts)?;
        self.validate_start_state(&config, &self.sandboxes_dir().join(name))?;
        // Removal checks the catalog under the same name locks. Keep them until
        // Starting is visible. Modify restart already holds its volume locks and
        // may need the transition guard, so an ordinary start can only try-lock here.
        let mut named_volume_locks = Vec::new();
        if expected_config.is_none() {
            let names = named_volume_mount_names(&config)?;
            for volume in names {
                let Some(lock) = try_lock_volume_name(self, volume)? else {
                    return Ok(SandboxStartAttempt::VolumeBusy {
                        sandbox_id: model.id,
                        volume: volume.to_owned(),
                    });
                };
                named_volume_locks.push(lock);
            }
            self.resolve_named_volumes(&config).await?;
        }
        // Claim the start for the configuration we prepared. A stopped edit can save a new
        // configuration while we hold the transition guard, up until this claim succeeds.
        if !Self::compare_and_set_sandbox_status_with_config(
            write_db,
            model.id,
            &[
                SandboxStatus::Created,
                SandboxStatus::Stopped,
                SandboxStatus::Crashed,
            ],
            SandboxStatus::Starting,
            Some(&model.config),
        )
        .await?
        {
            let current = load_sandbox_record(pools.read(), name).await?;
            if current.id != model.id {
                return Err(sandbox_replaced(name, model.id, current.id));
            }
            if current.config != model.config {
                return Err(crate::MicrosandboxError::ControlStateChanged);
            }
            return Err(crate::MicrosandboxError::SandboxStillRunning(format!(
                "cannot start sandbox {name:?}: another lifecycle transition changed status to {:?}",
                current.status
            )));
        }
        drop(named_volume_locks);

        #[cfg(windows)]
        drop(previous_runtime_guard);
        #[cfg(windows)]
        let lifecycle_guard = None;

        let disk_reservations = std::mem::take(&mut options.disk_reservations);
        let started = async {
            let storage = CreationStorage::acquire(self, name)?;
            Box::pin(self.prepare_sandbox_launch(&config, &storage, StoragePreparation::Existing))
                .await?;
            Box::pin(self.create_sandbox_inner(
                config,
                model.id,
                mode,
                lifecycle_guard,
                disk_reservations,
            ))
            .await
        }
        .await;

        match started {
            Ok((local_state, returned_config)) => {
                let mut sandbox =
                    Sandbox::from_local(backend.clone(), local_state, returned_config);
                // Publish Running only after create_sandbox_inner has completed the agent
                // readiness handshake, so concurrent connectors cannot race endpoint creation.
                if !Self::compare_and_set_sandbox_status(
                    write_db,
                    model.id,
                    &[SandboxStatus::Starting],
                    SandboxStatus::Running,
                )
                .await?
                {
                    let error = crate::MicrosandboxError::Runtime(format!(
                        "sandbox {name:?} lost its Starting state before readiness publication"
                    ));
                    return Err(sandbox.creation_failure(error).await);
                }
                if let Err(err) = Self::update_sandbox_active_config(
                    write_db,
                    model.id,
                    &sandbox.prepared_runtime()?.config.clone_for_persistence(),
                )
                .await
                {
                    return Err(sandbox.creation_failure(err).await);
                }
                if matches!(mode, SpawnMode::Detached) {
                    sandbox.finish_detached_creation().await?;
                }
                Ok(SandboxStartAttempt::Started(sandbox))
            }
            Err(err) => {
                let _ = Self::compare_and_set_sandbox_status(
                    write_db,
                    model.id,
                    &[SandboxStatus::Starting],
                    SandboxStatus::Stopped,
                )
                .await;
                Err(err)
            }
        }
    }

    /// Local lifecycle: stop a sandbox by name.
    ///
    /// Tries the configured agent relay socket candidates, connects, sends
    /// `MessageType::Shutdown`, and lets agentd run an in-guest `sync()` +
    /// `reboot(RB_POWER_OFF)` so ext4 unmounts cleanly (no journal replay on
    /// next boot). A failed delivery is an error, never permission to kill.
    ///
    /// No-op when the sandbox isn't Starting, Running, or Draining.
    async fn stop_sandbox(&self, name: &str, expected_id: Option<i32>) -> MicrosandboxResult<()> {
        let _transition =
            Self::acquire_sandbox_transition_guard(&self.config().run_dir(), name).await?;
        let (model, _) = self
            .sandbox_handle_state_owned(name, expected_id, true)
            .await?;
        self.request_stop_owned(name, &model).await
    }

    /// Dispatch while the caller owns the name transition, preserving the selected run.
    async fn request_stop_owned(
        &self,
        name: &str,
        model: &sandbox_entity::Model,
    ) -> MicrosandboxResult<()> {
        if !matches!(
            model.status,
            SandboxStatus::Starting | SandboxStatus::Running | SandboxStatus::Draining
        ) {
            return Ok(());
        }

        if crate::sandbox::pause::projected_status(self, name, model.status).await
            == SandboxStatus::Paused
        {
            return Err(crate::MicrosandboxError::SandboxNotRunning(format!(
                "cannot gracefully stop paused sandbox {name:?}; resume it first or explicitly kill it"
            )));
        }
        self.invalidate_control_session(model.id);
        self.request_agent_shutdown(name, model.id).await?;
        if model.status == SandboxStatus::Running {
            Self::mark_sandbox_draining_if_running(self.db().await?.write(), model.id).await?;
        }
        Ok(())
    }

    /// Local lifecycle: kill a sandbox by name (SIGKILL).
    ///
    /// Destructive by design — no clean-shutdown path. Signals SIGKILL to the
    /// libkrun PID, waits briefly for the process to exit, then marks the DB
    /// row Stopped if all signalled PIDs are confirmed dead.
    async fn kill_sandbox(&self, name: &str, expected_id: Option<i32>) -> MicrosandboxResult<()> {
        let _transition =
            Self::acquire_sandbox_transition_guard(&self.config().run_dir(), name).await?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let (model, run) = {
            let pools = self.db().await?;
            let model = microsandbox_db::catalog::sandbox_query(pools.read())
                .await?
                .filter(sandbox_entity::Column::Name.eq(name))
                .one(pools.read())
                .await?
                .ok_or_else(|| crate::MicrosandboxError::SandboxNotFound(name.into()))?;
            ensure_local_identity(name, expected_id, model.id)?;
            let run = Self::load_active_run(pools.read(), model.id).await?;
            (model, run)
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let (model, run) = self
            .sandbox_handle_run_owned(name, expected_id, true)
            .await?;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let pid = Self::pid_from_run(run.as_ref());
        let run_id = run.as_ref().map(|run| run.id);
        if !matches!(
            model.status,
            SandboxStatus::Starting | SandboxStatus::Running | SandboxStatus::Draining
        ) {
            return Ok(());
        }

        self.invalidate_control_session(model.id);
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let all_dead = {
            let exit_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            if let Some(departing) = self
                .signal_runtime(&model, run.as_ref(), libc::SIGKILL)
                .await?
            {
                tokio::time::timeout_at(exit_deadline, async {
                    while !departing.has_exited()? {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    Ok::<_, std::io::Error>(())
                })
                .await
                .map_err(|_| {
                    crate::MicrosandboxError::Runtime(format!(
                        "sandbox {name:?} runtime has not finished releasing resources after kill"
                    ))
                })??;
            }
            true
        };
        #[cfg(windows)]
        let all_dead = {
            let captured = pid
                .map(crate::runtime::ownership::RuntimeProcess::capture)
                .transpose()?
                .flatten();
            let signaled_pid = captured
                .as_ref()
                .filter(|process| process.alive().unwrap_or(false))
                .map(|process| process.pid());
            if let Some(pid) = signaled_pid {
                if let Err(error) = Self::kill_pid(pid)
                    && captured
                        .as_ref()
                        .is_some_and(|process| process.alive().unwrap_or(true))
                {
                    return Err(error);
                }
                let timeout = Duration::from_secs(5);
                let start = std::time::Instant::now();
                let poll_interval = Duration::from_millis(50);
                while start.elapsed() < timeout {
                    if captured
                        .as_ref()
                        .is_none_or(|process| !process.alive().unwrap_or(true))
                    {
                        break;
                    }
                    tokio::time::sleep(poll_interval).await;
                }
            }
            captured
                .as_ref()
                .is_none_or(|process| !process.alive().unwrap_or(true))
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        let all_dead = {
            let signaled_pid = pid.filter(|p| Self::pid_is_alive(*p));
            if let Some(pid) = signaled_pid {
                Self::kill_pid(pid)?;
                let timeout = Duration::from_secs(5);
                let start = std::time::Instant::now();
                let poll_interval = Duration::from_millis(50);
                while start.elapsed() < timeout {
                    if Self::pid_has_exited(pid) {
                        break;
                    }
                    tokio::time::sleep(poll_interval).await;
                }
            }
            signaled_pid.is_none_or(Self::pid_has_exited)
        };

        if !all_dead {
            return Err(crate::MicrosandboxError::Runtime(format!(
                "sandbox {name:?} runtime did not exit after force-stop"
            )));
        }
        #[cfg(unix)]
        let _ownership = crate::runtime::acquire_sandbox_lifecycle_guard(
            &self.config().run_dir(),
            name,
            Duration::from_secs(5),
        )
        .await?;
        let pools = self.db().await?;
        if let Some(run_id) = run_id
            && !Self::supervisor_owns_sandbox(pools, model.id).await?
        {
            // SIGKILL skips the runtime's exit observer. Preserve last-active provenance
            // under both ownership guards before persist_sandbox_status clears active_config.
            if let Err(error) = microsandbox_runtime::retention::seal_terminal(
                pools.write(),
                &self.sandboxes_dir().join(name),
                model.id,
                run_id,
                None,
                microsandbox_runtime::retention::RetentionTerminalOrigin::ReconciledDeath,
            )
            .await
            {
                tracing::warn!(sandbox = %name, %error, "post-kill configuration provenance unavailable");
            }
            if let Err(error) = crate::runtime::remove_socket_artifacts_at(
                &self.config().run_dir(),
                &self.sandboxes_dir(),
                name,
            ) {
                tracing::warn!(sandbox = %name, %error, "post-kill socket cleanup incomplete");
            }
        }
        #[cfg(unix)]
        {
            #[cfg(target_os = "linux")]
            if crate::supervisor::current_effect_lineage().is_some() {
                // Force-stop must retire the exact host-owned run before its supervisor
                // effect is completed. Runtime death alone does not release reservations.
                microsandbox_runtime::supervised_host::reconcile_host_run_owned(
                    pools.write(),
                    model.id,
                    &_ownership,
                )
                .await
                .map_err(|error| crate::MicrosandboxError::Runtime(error.to_string()))?;
            }
            microsandbox_runtime::maintenance::remove_bootstrap_trampoline(
                &self.sandboxes_dir().join(name),
            )?;
        }
        // SIGKILL cannot run the VM's terminal writer. Keep both ownership guards until
        // the selected run and its sandbox are committed; never reselect a run by name.
        Self::persist_sandbox_status(pools.write(), model.id, SandboxStatus::Stopped, run_id)
            .await?;
        self.reclaim_terminal_managed_secrets(
            model.id,
            &model.config,
            model.active_config.as_deref(),
            model.caller_config_overrides.as_deref(),
        )
        .await;
        // Release sandbox transition ownership before scheduling memory reclamation
        // so force-stop and `msb remove --force` reclaim orphaned branch RAM files.
        drop(_transition);
        self.schedule_stopped_storage_cleanup(name);
        Ok(())
    }

    /// Local lifecycle: drain a running sandbox by name.
    ///
    /// Unix keeps the legacy SIGUSR1 drain path. Windows uses the existing
    /// `core.shutdown` agent message so the guest can sync and power off
    /// without pretending a direct process termination is graceful.
    async fn drain_sandbox(&self, name: &str, expected_id: Option<i32>) -> MicrosandboxResult<()> {
        let _transition =
            Self::acquire_sandbox_transition_guard(&self.config().run_dir(), name).await?;
        let (model, run) = self
            .sandbox_handle_run_owned(name, expected_id, true)
            .await?;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let pid = Self::pid_from_run(run.as_ref());
        if model.status != SandboxStatus::Running && model.status != SandboxStatus::Draining {
            return Ok(());
        }

        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        if model.status == SandboxStatus::Running {
            Self::mark_sandbox_draining_if_running(self.db().await?.write(), model.id).await?;
        }

        #[cfg(windows)]
        {
            if pid.is_some_and(Self::pid_is_alive) {
                match self.request_agent_shutdown(name, model.id).await {
                    Ok(()) => {}
                    Err(error @ crate::MicrosandboxError::SandboxReplaced { .. }) => {
                        return Err(error);
                    }
                    Err(error) => {
                        return Err(crate::MicrosandboxError::Runtime(format!(
                            "windows drain requires the agent shutdown path, but the agent endpoint is unavailable: {error}"
                        )));
                    }
                }
            }
            Ok(())
        }

        #[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
        {
            if let Some(pid) = pid.filter(|p| Self::pid_is_alive(*p)) {
                Self::drain_pid(pid)?;
            }
            Ok(())
        }

        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            if self
                .signal_runtime(&model, run.as_ref(), libc::SIGUSR1)
                .await?
                .is_some()
            {
                Self::mark_sandbox_draining_if_running(self.db().await?.write(), model.id).await?;
            }
            Ok(())
        }
    }

    /// Local lifecycle: remove a stopped sandbox by name.
    ///
    /// The public backend dispatch has already selected direct or supervised ownership. This
    /// terminal direct path must call the exact-identity deletion primitive rather than route
    /// through [`SandboxRecord::remove`], which would re-enter backend dispatch recursively.
    async fn remove_sandbox(
        &self,
        _backend: Arc<dyn Context>,
        name: &str,
        expected_id: Option<i32>,
    ) -> MicrosandboxResult<()> {
        let (model, _) = self.sandbox_handle_state(name, expected_id).await?;
        crate::sandbox::remove_local_persisted_sandbox(self, name, model.id).await
    }

    /// Load the local DB row + active PID for a sandbox handle.
    pub(crate) async fn sandbox_handle_state(
        &self,
        name: &str,
        expected_id: Option<i32>,
    ) -> MicrosandboxResult<(sandbox_entity::Model, Option<i32>)> {
        self.sandbox_handle_state_owned(name, expected_id, false)
            .await
    }

    async fn sandbox_handle_state_owned(
        &self,
        name: &str,
        expected_id: Option<i32>,
        transition_owned: bool,
    ) -> MicrosandboxResult<(sandbox_entity::Model, Option<i32>)> {
        let (model, run) = self
            .sandbox_handle_run_owned(name, expected_id, transition_owned)
            .await?;
        Ok((model, Self::pid_from_run(run.as_ref())))
    }

    async fn sandbox_handle_run_owned(
        &self,
        name: &str,
        expected_id: Option<i32>,
        transition_owned: bool,
    ) -> MicrosandboxResult<(sandbox_entity::Model, Option<run_entity::Model>)> {
        let pools = self.db().await?;
        let model = microsandbox_db::catalog::sandbox_query(pools.read())
            .await?
            .filter(sandbox_entity::Column::Name.eq(name))
            .one(pools.read())
            .await?
            .ok_or_else(|| crate::MicrosandboxError::SandboxNotFound(name.into()))?;
        ensure_local_identity(name, expected_id, model.id)?;
        let model = Self::reconcile_sandbox_runtime_state_owned(
            pools,
            model,
            Some((&self.config().run_dir(), &self.sandboxes_dir())),
            transition_owned,
        )
        .await?;
        let run = Self::load_active_run(pools.read(), model.id).await?;
        Ok((model, run))
    }

    /// Load one filtered page of local DB rows + their active PIDs.
    async fn list_sandbox_handle_state(
        &self,
        query: &SandboxListBuilder,
    ) -> MicrosandboxResult<(Vec<SandboxInventoryRow>, Option<String>)> {
        let pools = self.db().await?;
        let mut select = microsandbox_db::catalog::sandbox_query(pools.read())
            .await?
            .filter(sandbox_entity::Column::Name.not_like(".msb-retained-%"));

        if let Some(cursor) = query.cursor.as_deref() {
            select = select.filter(sandbox_entity::Column::Id.lt(decode_list_cursor(cursor)?));
        }

        if !query.labels.is_empty() {
            let ids = filter_sandbox_ids(pools.read(), &query.labels).await?;
            if ids.is_empty() {
                return Ok((Vec::new(), None));
            }
            select = select.filter(sandbox_entity::Column::Id.is_in(ids));
        }

        let mut sandboxes = select
            .order_by_desc(sandbox_entity::Column::Id)
            .limit(u64::from(query.limit) + 1)
            .all(pools.read())
            .await?;

        let has_more = sandboxes.len() > query.limit as usize;
        if has_more {
            sandboxes.truncate(query.limit as usize);
        }
        let next_cursor = has_more
            .then(|| {
                sandboxes
                    .last()
                    .map(|sandbox| encode_list_cursor(sandbox.id))
            })
            .flatten();

        let mut reconciled = Vec::with_capacity(sandboxes.len());
        for sandbox in sandboxes {
            let row = self.inspect_sandbox_runtime(pools, sandbox).await?;
            if !matches!(
                row.model.status,
                SandboxStatus::Running | SandboxStatus::Draining
            ) {
                self.inner.control_sessions.invalidate_sandbox(row.model.id);
            }
            reconciled.push(row);
        }

        let sandbox_ids: Vec<i32> = reconciled
            .iter()
            .filter_map(|row| {
                matches!(row.runtime, RuntimeInspection::Available { .. }).then_some(row.model.id)
            })
            .collect();
        let active_pids = Self::load_active_pids(pools.read(), &sandbox_ids).await?;
        for row in &mut reconciled {
            match &mut row.runtime {
                RuntimeInspection::Available { pid } => {
                    *pid = active_pids.get(&row.model.id).copied();
                }
                #[cfg(windows)]
                RuntimeInspection::AccessDenied => {}
            }
        }
        Ok((reconciled, next_cursor))
    }

    /// Connect to the named sandbox's agent endpoint and send `core.shutdown`.
    async fn request_agent_shutdown(&self, name: &str, expected_id: i32) -> MicrosandboxResult<()> {
        #[cfg(windows)]
        let owner = Self::load_latest_run(self.db().await?.read(), expected_id)
            .await?
            .map(|run| {
                crate::runtime::ownership::recorded_owner(
                    &self.sandboxes_dir().join(name).join("runtime"),
                    &run,
                )
            })
            .transpose()?
            .flatten();
        #[cfg(windows)]
        let client = if let Some(owner) = &owner {
            let process = owner.process.as_ref().ok_or_else(|| {
                crate::MicrosandboxError::Runtime("runtime exited before shutdown dispatch".into())
            })?;
            let path = self.agent_socket_paths(name).remove(0);
            process
                .connect_agent(&path, AGENT_SHUTDOWN_CONNECT_TIMEOUT)
                .await?
        } else {
            crate::sandbox::fs::agent::connect_agent_with_timeout(
                self,
                name,
                AGENT_SHUTDOWN_CONNECT_TIMEOUT,
            )
            .await?
        };
        #[cfg(not(windows))]
        let client = crate::sandbox::fs::agent::connect_agent_with_timeout(
            self,
            name,
            AGENT_SHUTDOWN_CONNECT_TIMEOUT,
        )
        .await?;

        // The local agent transport is name-addressed. Verify identity after
        // connecting and before sending so a concurrent remove/recreate
        // cannot redirect a stale receiver's shutdown to the replacement.
        self.sandbox_handle_state(name, Some(expected_id)).await?;
        client
            .send(
                0,
                microsandbox_protocol::message::MessageType::Shutdown,
                &(),
            )
            .await?;
        Ok(())
    }

    /// Validate persisted on-disk state before starting a stopped sandbox.
    fn validate_start_state(
        &self,
        config: &SandboxConfig,
        sandbox_dir: &Path,
    ) -> MicrosandboxResult<()> {
        if !sandbox_dir.exists() {
            return Err(crate::MicrosandboxError::Custom(format!(
                "sandbox state missing for '{}': {}",
                config.spec.name,
                sandbox_dir.display()
            )));
        }

        // Flat roots own their disk and never boot through the OCI VMDK.
        // Metadata-only snapshot restores deliberately do not populate it.
        if let RootfsSource::Oci(oci) = &config.spec.image
            && !matches!(
                oci.root_disk.as_ref(),
                Some(crate::sandbox::RootDisk::Flat { .. })
            )
            && let Some(ref digest_str) = config.manifest_digest
        {
            let cache_dir = self.resolve_image_cache_dir(config.image_cache_dir.as_deref())?;
            let cache = GlobalCache::new(&cache_dir).map_err(|error| {
                crate::MicrosandboxError::Custom(format!(
                    "sandbox '{}' cannot start: image cache unavailable at {}: {error}",
                    config.spec.name,
                    cache_dir.display()
                ))
            })?;
            let digest = digest_str.parse::<Digest>().map_err(|error| {
                crate::MicrosandboxError::Custom(format!(
                    "sandbox '{}' cannot start: invalid manifest digest '{digest_str}': {error}",
                    config.spec.name
                ))
            })?;
            let vmdk_path = cache.vmdk_path(&digest);
            if !vmdk_path.exists() {
                return Err(crate::MicrosandboxError::Custom(format!(
                    "sandbox '{}' cannot start: VMDK missing: {}",
                    config.spec.name,
                    vmdk_path.display()
                )));
            }
        }

        Ok(())
    }
}

// Stale-sandbox reaping is no longer owned by the SDK/CLI. Host runtime
// processes (`msb machine`) now perform lifecycle maintenance: stale active
// reconciliation and terminal ephemeral cleanup, on startup under a
// read-gated DB lease (see `microsandbox_runtime::maintenance`). The lazy
// read-time reconciliation in `reconcile_sandbox_runtime_state` below still
// keeps `get`/`list`/`start` honest for the row they touch.

//--------------------------------------------------------------------------------------------------
// Methods: State Reconciliation
//--------------------------------------------------------------------------------------------------

impl LocalContext {
    /// Load a sandbox row by name and reconcile its runtime state.
    async fn load_sandbox_record_reconciled(
        &self,
        pools: &DbPools,
        name: &str,
    ) -> MicrosandboxResult<sandbox_entity::Model> {
        let sandbox = load_sandbox_record(pools.read(), name).await?;
        Self::reconcile_sandbox_runtime_state_owned(
            pools,
            sandbox,
            Some((&self.config().run_dir(), &self.sandboxes_dir())),
            true,
        )
        .await
    }

    /// Reconcile runtime state with optional exact socket roots.
    #[cfg(test)]
    async fn reconcile_sandbox_runtime_state_with_paths(
        pools: &DbPools,
        sandbox: sandbox_entity::Model,
        socket_roots: Option<(&Path, &Path)>,
    ) -> MicrosandboxResult<sandbox_entity::Model> {
        Self::reconcile_sandbox_runtime_state_owned(pools, sandbox, socket_roots, false).await
    }

    /// `transition_owned` is used only by lifecycle callers already holding the name guard.
    async fn reconcile_sandbox_runtime_state_owned(
        pools: &DbPools,
        sandbox: sandbox_entity::Model,
        socket_roots: Option<(&Path, &Path)>,
        transition_owned: bool,
    ) -> MicrosandboxResult<sandbox_entity::Model> {
        Self::reconcile_sandbox_runtime(pools, sandbox, socket_roots, transition_owned)
            .await
            .map_err(|error| match error {
                RuntimeReconciliationError::Other(error) => error,
                #[cfg(windows)]
                RuntimeReconciliationError::AccessDenied(_, error) => error.into(),
            })
    }

    async fn reconcile_sandbox_runtime(
        pools: &DbPools,
        sandbox: sandbox_entity::Model,
        socket_roots: Option<(&Path, &Path)>,
        transition_owned: bool,
    ) -> Result<sandbox_entity::Model, RuntimeReconciliationError> {
        if !matches!(
            sandbox.status,
            SandboxStatus::Starting | SandboxStatus::Running | SandboxStatus::Draining
        ) {
            return Ok(sandbox);
        }
        if Self::supervisor_owns_sandbox(pools, sandbox.id).await? {
            // `get` and `list` may read the shared catalog, but their legacy lazy reaper must not
            // mutate a supervisor-owned lane. The supervisor observes the exact run identity and
            // performs any stale-runtime reconciliation through its durable projection.
            return Ok(sandbox);
        }

        // Old Windows runtimes can publish Terminated before the process releases resources.
        #[cfg(windows)]
        let run = Self::load_latest_run(pools.read(), sandbox.id).await?;
        #[cfg(not(windows))]
        let run = Self::load_active_run(pools.read(), sandbox.id).await?;
        // On Unix with filesystem ownership roots, do not short-circuit on a raw
        // numeric PID before checking lifecycle ownership: PID reuse after a crash
        // or reboot would otherwise skip lock/endpoint verification indefinitely.
        #[cfg(unix)]
        let check_raw_pid_fast_path = socket_roots.is_none();
        #[cfg(not(any(unix, windows)))]
        let check_raw_pid_fast_path = true;
        #[cfg(not(windows))]
        if check_raw_pid_fast_path
            && run
                .as_ref()
                .and_then(|run| run.pid)
                .is_some_and(Self::pid_is_alive)
        {
            return Ok(sandbox);
        }
        #[cfg(windows)]
        if let Some(run) = &run
            && Self::windows_runtime_is_alive(socket_roots, &sandbox, run)?
        {
            return Ok(sandbox);
        }

        // A dead-PID snapshot is not sufficient: another process may already
        // have reconciled and restarted this name. Serialize on the runtime
        // ownership lock, then re-read the exact row/run before unlinking.
        let _transition = if !transition_owned && let Some((run_dir, _)) = socket_roots {
            let Some(guard) =
                microsandbox_runtime::ipc::try_acquire_transition_guard(run_dir, &sandbox.name)?
            else {
                return Ok(sandbox);
            };
            Some(guard)
        } else {
            None
        };
        let _guard = if let Some((run_dir, _)) = socket_roots {
            let Some(guard) =
                microsandbox_runtime::ipc::try_acquire_lifecycle_guard(run_dir, &sandbox.name)?
            else {
                return Ok(sandbox);
            };
            Some(guard)
        } else {
            None
        };
        let Some(sandbox) = microsandbox_db::catalog::sandbox_query(pools.read())
            .await?
            .filter(sandbox_entity::Column::Id.eq(sandbox.id))
            .one(pools.read())
            .await?
        else {
            return Err(MicrosandboxError::SandboxNotFound(sandbox.name).into());
        };
        if !matches!(
            sandbox.status,
            SandboxStatus::Starting | SandboxStatus::Running | SandboxStatus::Draining
        ) {
            return Ok(sandbox);
        }
        // Old Windows runtimes can publish Terminated before the process releases resources.
        #[cfg(windows)]
        let run = Self::load_latest_run(pools.read(), sandbox.id).await?;
        #[cfg(not(windows))]
        let run = Self::load_active_run(pools.read(), sandbox.id).await?;

        // Both guards exclude current launchers and runtimes, including the Windows
        // handoff gap. Old Unix runtimes may own only a socket, so probe before reaping.
        // Without filesystem ownership information, retain the conservative observation.
        let Some(run) = run else {
            #[cfg(unix)]
            if sandbox.status == SandboxStatus::Starting
                && let Some((run_dir, sandboxes_dir)) = socket_roots
            {
                let socket_paths =
                    SandboxSocketPaths::in_sandboxes_dir(run_dir, sandboxes_dir, &sandbox.name);
                if socket_paths.may_be_live().await? {
                    return Ok(sandbox);
                }
            }

            if sandbox.status == SandboxStatus::Draining
                || (sandbox.status == SandboxStatus::Starting && socket_roots.is_some())
            {
                if let Some((run_dir, sandboxes_dir)) = socket_roots {
                    crate::runtime::remove_socket_artifacts_at(
                        run_dir,
                        sandboxes_dir,
                        &sandbox.name,
                    )?;
                }
                return Self::finalize_stale_sandbox_runtime(pools, sandbox, None, socket_roots)
                    .await
                    .map_err(Into::into);
            }

            return Ok(sandbox);
        };

        #[cfg(unix)]
        let _disk_guards = if let Some((run_dir, sandboxes_dir)) = socket_roots {
            if Self::unix_recorded_runtime_is_live(
                Some(&run),
                run_dir,
                sandboxes_dir,
                &sandbox.name,
            )
            .await?
            {
                return Ok(sandbox);
            }
            // Fence deferred disk teardown before retiring an active row whose
            // lifecycle lock and endpoints are already gone.
            if let Ok(config) = serde_json::from_str::<SandboxConfig>(&sandbox.config) {
                let Some(guards) = crate::runtime::owned_volumes::try_acquire_disk_guards(
                    &sandboxes_dir.join(&sandbox.name),
                    &config.spec.mounts,
                )?
                else {
                    return Ok(sandbox);
                };
                Some(guards)
            } else if run.pid.is_some_and(Self::pid_is_alive) {
                return Ok(sandbox);
            } else {
                None
            }
        } else {
            if run.pid.is_some_and(Self::pid_is_alive) {
                return Ok(sandbox);
            }
            None
        };
        #[cfg(windows)]
        if Self::windows_runtime_is_alive(socket_roots, &sandbox, &run)? {
            return Ok(sandbox);
        }
        #[cfg(not(any(unix, windows)))]
        if run.pid.is_some_and(Self::pid_is_alive) {
            return Ok(sandbox);
        }

        if let Some((run_dir, sandboxes_dir)) = socket_roots {
            // Preserve last-active provenance while lifecycle ownership is held, before
            // stale-state cleanup clears active_config. Missing older-runtime evidence is
            // unknown; recording failure must not strand an already dead sandbox.
            if let Err(error) = microsandbox_runtime::retention::seal_terminal(
                pools.write(),
                &sandboxes_dir.join(&sandbox.name),
                sandbox.id,
                run.id,
                None,
                microsandbox_runtime::retention::RetentionTerminalOrigin::ReconciledDeath,
            )
            .await
            {
                tracing::warn!(%error, "reconciled configuration evidence unavailable");
            }
            crate::runtime::remove_socket_artifacts_at(run_dir, sandboxes_dir, &sandbox.name)?;
        }

        Self::finalize_stale_sandbox_runtime(pools, sandbox, Some(run.id), socket_roots)
            .await
            .map_err(Into::into)
    }

    #[cfg(windows)]
    fn windows_runtime_is_alive(
        socket_roots: Option<(&Path, &Path)>,
        sandbox: &sandbox_entity::Model,
        run: &run_entity::Model,
    ) -> Result<bool, RuntimeReconciliationError> {
        let Some((_, sandboxes_dir)) = socket_roots else {
            return Ok(run.pid.is_some_and(Self::pid_is_alive));
        };
        let directory = sandboxes_dir.join(&sandbox.name).join("runtime");

        match observe_recorded_owner(&directory, run)? {
            RecordedOwnerObservation::NoRecord => Ok(run.pid.is_some_and(Self::pid_is_alive)),
            RecordedOwnerObservation::Verified(owner) => {
                let Some(process) = owner.process else {
                    return Ok(false);
                };
                Ok(process.alive()?)
            }
            RecordedOwnerObservation::AccessDenied(error) => Err(
                RuntimeReconciliationError::AccessDenied(Box::new(sandbox.clone()), error),
            ),
        }
    }

    /// Mark a stale sandbox runtime terminal, clean up superseded managed secrets if the
    /// transition succeeded, and reload the updated catalog row.
    async fn finalize_stale_sandbox_runtime(
        pools: &DbPools,
        sandbox: sandbox_entity::Model,
        run_id: Option<i32>,
        socket_roots: Option<(&Path, &Path)>,
    ) -> MicrosandboxResult<sandbox_entity::Model> {
        let superseded_refs = ManagedSecretRefs::superseded_active(
            &sandbox.config,
            sandbox.active_config.as_deref(),
            sandbox.caller_config_overrides.as_deref(),
        );
        let (terminal_status, reason) = Self::stale_runtime_terminal_state(sandbox.status);
        if Self::mark_sandbox_runtime_stale(
            pools.write(),
            sandbox.id,
            run_id,
            terminal_status,
            reason,
        )
        .await?
        {
            let secrets_dir = socket_roots
                .and_then(|(run_dir, _)| run_dir.parent())
                .map(|home| home.join(SECRETS_SUBDIR))
                .unwrap_or_else(|| resolve_home().join(SECRETS_SUBDIR));
            ManagedSecretStore::cleanup_at(secrets_dir, superseded_refs).await;
        }

        microsandbox_db::catalog::sandbox_query(pools.read())
            .await?
            .filter(sandbox_entity::Column::Id.eq(sandbox.id))
            .one(pools.read())
            .await?
            .ok_or_else(|| crate::MicrosandboxError::SandboxNotFound(sandbox.name))
    }

    /// Whether one exact sandbox row belongs to the home supervisor.
    async fn supervisor_owns_sandbox(pools: &DbPools, sandbox_id: i32) -> MicrosandboxResult<bool> {
        Ok(pools
            .read()
            .query_one_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "SELECT 1 AS present FROM sandbox_local_control WHERE sandbox_id = ? AND preferred_control_mode = 'supervised' LIMIT 1",
                [sandbox_id.into()],
            ))
            .await?
            .is_some())
    }

    /// Load the most recent active run record for a sandbox, if any.
    pub(crate) async fn load_active_run(
        db: &DbReadConnection,
        sandbox_id: i32,
    ) -> MicrosandboxResult<Option<run_entity::Model>> {
        run_entity::Entity::find()
            .filter(run_entity::Column::SandboxId.eq(sandbox_id))
            .filter(run_entity::Column::Status.eq(run_entity::RunStatus::Running))
            .order_by_desc(run_entity::Column::StartedAt)
            .one(db)
            .await
            .map_err(Into::into)
    }

    /// Load the most recent run record regardless of lifecycle status.
    pub(crate) async fn load_latest_run(
        db: &DbReadConnection,
        sandbox_id: i32,
    ) -> MicrosandboxResult<Option<run_entity::Model>> {
        run_entity::Entity::find()
            .filter(run_entity::Column::SandboxId.eq(sandbox_id))
            .order_by_desc(run_entity::Column::Id)
            .one(db)
            .await
            .map_err(Into::into)
    }

    /// Load the live PIDs of the most recent active runs for `sandbox_ids`.
    async fn load_active_pids(
        db: &DbReadConnection,
        sandbox_ids: &[i32],
    ) -> MicrosandboxResult<HashMap<i32, i32>> {
        if sandbox_ids.is_empty() {
            return Ok(HashMap::new());
        }

        let runs = run_entity::Entity::find()
            .filter(run_entity::Column::SandboxId.is_in(sandbox_ids.iter().copied()))
            .filter(run_entity::Column::Status.eq(run_entity::RunStatus::Running))
            .order_by_desc(run_entity::Column::StartedAt)
            .all(db)
            .await?;

        let mut pids = HashMap::with_capacity(sandbox_ids.len());
        for run in runs {
            if pids.contains_key(&run.sandbox_id) {
                continue;
            }
            if let Some(pid) = Self::pid_from_run(Some(&run)) {
                pids.insert(run.sandbox_id, pid);
            }
        }

        Ok(pids)
    }

    /// Extract a live PID from a run record, if the process is still alive.
    pub(super) fn pid_from_run(run: Option<&run_entity::Model>) -> Option<i32> {
        run.and_then(|model| model.pid)
            .filter(|pid| Self::pid_is_alive(*pid))
    }

    /// Terminal status + termination reason for a stale Running/Draining row.
    fn stale_runtime_terminal_state(
        status: SandboxStatus,
    ) -> (SandboxStatus, run_entity::TerminationReason) {
        match status {
            // Draining means a stop/drain request was already accepted. If the
            // owning runtime is now gone, the lifecycle reached its requested
            // terminal state even when the original observer could not reap it.
            SandboxStatus::Draining => (
                SandboxStatus::Stopped,
                run_entity::TerminationReason::ShutdownRequested,
            ),
            _ => (
                SandboxStatus::Crashed,
                run_entity::TerminationReason::InternalError,
            ),
        }
    }

    /// Mark a stale sandbox row (and optionally its run) terminal.
    /// Returns `true` when an active sandbox row was transitioned.
    async fn mark_sandbox_runtime_stale(
        db: &DbWriteConnection,
        sandbox_id: i32,
        run_id: Option<i32>,
        terminal_status: SandboxStatus,
        reason: run_entity::TerminationReason,
    ) -> MicrosandboxResult<bool> {
        db.transaction_immediate(|txn| async move {
            let now = chrono::Utc::now().naive_utc();

            if let Some(run_id) = run_id {
                run_entity::Entity::update_many()
                    .col_expr(
                        run_entity::Column::Status,
                        Expr::value(run_entity::RunStatus::Terminated),
                    )
                    .col_expr(run_entity::Column::TerminationReason, Expr::value(reason))
                    .col_expr(run_entity::Column::TerminatedAt, Expr::value(now))
                    .filter(run_entity::Column::Id.eq(run_id))
                    .exec(&txn)
                    .await?;
            }

            // Only reconcile an active row. This prevents a concurrent start()
            // from having its newly-terminal or newly-running status overwritten.
            let result = clear_runtime_fields(&txn, sandbox_entity::Entity::update_many())
                .await?
                .col_expr(sandbox_entity::Column::Status, Expr::value(terminal_status))
                .col_expr(sandbox_entity::Column::UpdatedAt, Expr::value(now))
                .filter(sandbox_entity::Column::Id.eq(sandbox_id))
                .filter(sandbox_entity::Column::Status.is_in([
                    SandboxStatus::Starting,
                    SandboxStatus::Running,
                    SandboxStatus::Draining,
                ]))
                .exec(&txn)
                .await?;

            Ok((txn, result.rows_affected > 0))
        })
        .await
    }

    /// Move a sandbox between lifecycle states only when its current state is expected.
    async fn compare_and_set_sandbox_status(
        db: &DbWriteConnection,
        sandbox_id: i32,
        expected: &[SandboxStatus],
        status: SandboxStatus,
    ) -> MicrosandboxResult<bool> {
        Self::compare_and_set_sandbox_status_with_config(db, sandbox_id, expected, status, None)
            .await
    }

    /// Move between lifecycle states, optionally requiring the saved config to match.
    async fn compare_and_set_sandbox_status_with_config(
        db: &DbWriteConnection,
        sandbox_id: i32,
        expected: &[SandboxStatus],
        status: SandboxStatus,
        config: Option<&str>,
    ) -> MicrosandboxResult<bool> {
        let mut update = sandbox_entity::Entity::update_many()
            .col_expr(sandbox_entity::Column::Status, Expr::value(status))
            .col_expr(
                sandbox_entity::Column::UpdatedAt,
                Expr::value(chrono::Utc::now().naive_utc()),
            )
            .filter(sandbox_entity::Column::Id.eq(sandbox_id))
            .filter(sandbox_entity::Column::Status.is_in(expected.iter().copied()));
        if let Some(config) = config {
            update = update.filter(sandbox_entity::Column::Config.eq(config));
        }

        Ok(update.exec(db).await?.rows_affected == 1)
    }

    /// Update the sandbox status in the database without requiring a source state.
    #[cfg(test)]
    async fn update_sandbox_status(
        db: &DbWriteConnection,
        sandbox_id: i32,
        status: SandboxStatus,
    ) -> MicrosandboxResult<()> {
        Self::persist_sandbox_status(db, sandbox_id, status, None).await
    }

    async fn persist_sandbox_status(
        db: &DbWriteConnection,
        sandbox_id: i32,
        status: SandboxStatus,
        killed_run: Option<i32>,
    ) -> MicrosandboxResult<()> {
        db.transaction_immediate(|txn| async move {
            let now = chrono::Utc::now().naive_utc();
            if let Some(run_id) = killed_run {
                // Preserve a more specific receipt if another terminal writer won the race.
                run_entity::Entity::update_many()
                    .col_expr(
                        run_entity::Column::Status,
                        Expr::value(run_entity::RunStatus::Terminated),
                    )
                    .col_expr(run_entity::Column::TerminatedAt, Expr::value(now))
                    .col_expr(
                        run_entity::Column::TerminationReason,
                        Expr::value(run_entity::TerminationReason::ShutdownRequested),
                    )
                    .filter(run_entity::Column::Id.eq(run_id))
                    .filter(run_entity::Column::SandboxId.eq(sandbox_id))
                    .filter(run_entity::Column::Status.eq(run_entity::RunStatus::Running))
                    .exec(&txn)
                    .await?;
            }
            let mut update = sandbox_entity::Entity::update_many()
                .col_expr(sandbox_entity::Column::Status, Expr::value(status))
                .col_expr(sandbox_entity::Column::UpdatedAt, Expr::value(now));
            if !status.has_active_runtime_state() {
                update = microsandbox_db::catalog::clear_runtime_fields(&txn, update).await?;
            }
            update
                .filter(sandbox_entity::Column::Id.eq(sandbox_id))
                .exec(&txn)
                .await?;
            Ok((txn, ()))
        })
        .await
    }

    /// Persist the config used by the active VM for a running sandbox.
    async fn update_sandbox_active_config(
        db: &DbWriteConnection,
        sandbox_id: i32,
        config: &SandboxConfig,
    ) -> MicrosandboxResult<()> {
        if !microsandbox_db::catalog::has_column(db, "sandbox", "active_config").await? {
            return Ok(());
        }
        let config_json = serde_json::to_string(config)?;
        db.transaction(|tx| {
            let config_json = config_json.clone();
            async move {
                let result = sandbox_entity::Entity::update_many()
                    .col_expr(
                        sandbox_entity::Column::ActiveConfig,
                        Expr::value(Some(config_json.clone())),
                    )
                    .col_expr(
                        sandbox_entity::Column::UpdatedAt,
                        Expr::value(chrono::Utc::now().naive_utc()),
                    )
                    .filter(sandbox_entity::Column::Id.eq(sandbox_id))
                    .exec(&tx)
                    .await?;

                if result.rows_affected == 0 {
                    return Err(crate::MicrosandboxError::Runtime(
                        "sandbox disappeared before recording its active configuration".into(),
                    ));
                }

                microsandbox_db::jailed_bindings::record_for_sandbox(&tx, sandbox_id, &config_json)
                    .await?;

                Ok::<_, crate::MicrosandboxError>((tx, ()))
            }
        })
        .await?;

        Ok(())
    }

    /// Move a Running row to Draining (no-op for any other status).
    async fn mark_sandbox_draining_if_running(
        db: &DbWriteConnection,
        sandbox_id: i32,
    ) -> MicrosandboxResult<()> {
        sandbox_entity::Entity::update_many()
            .col_expr(
                sandbox_entity::Column::Status,
                Expr::value(SandboxStatus::Draining),
            )
            .col_expr(
                sandbox_entity::Column::UpdatedAt,
                Expr::value(chrono::Utc::now().naive_utc()),
            )
            .filter(sandbox_entity::Column::Id.eq(sandbox_id))
            .filter(sandbox_entity::Column::Status.eq(SandboxStatus::Running))
            .exec(db)
            .await?;

        Ok(())
    }

    /// Whether `pid` refers to a live process.
    pub(super) fn pid_is_alive(pid: i32) -> bool {
        microsandbox_utils::process::pid_is_alive(pid)
    }

    /// Whether `pid` has exited without consuming its wait status.
    ///
    /// The runtime's owning `Child` or Tokio task must remain the sole reaper;
    /// probing with `waitpid` here can steal the status and make that waiter
    /// fail with `ECHILD`.
    fn pid_has_exited(pid: i32) -> bool {
        !Self::pid_is_alive(pid)
    }

    /// Whether a recorded Unix runtime is still live while transition and lifecycle
    /// guards are already held.
    ///
    /// Current runtimes hold `lifecycle_guard` until process exit, and on Linux/macOS
    /// a departing runtime can still be identified through its inherited lifecycle
    /// descriptor. Older v0.6.x Unix runtimes predate the lifecycle lock but keep
    /// their deterministic socket listening until right before exit. A raw numeric
    /// PID must not override free ownership plus absent endpoints because unrelated
    /// processes can reuse historical PIDs.
    #[cfg(unix)]
    async fn unix_recorded_runtime_is_live(
        run: Option<&run_entity::Model>,
        run_dir: &Path,
        sandboxes_dir: &Path,
        name: &str,
    ) -> MicrosandboxResult<bool> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let lock = microsandbox_runtime::ipc::lifecycle_lock_path(run_dir, name);
            match signals::capture_run_exit(run, &lock) {
                Ok(Some(observer)) => {
                    if !observer.has_exited()? {
                        return Ok(true);
                    }
                }
                Ok(None) => {}
                // A recycled PID may belong to another user (EACCES/EPERM), or an
                // older Linux kernel may lack pidfd_open (ENOSYS). Fall through to
                // the endpoint probe since transition and lifecycle guards are held.
                Err(error)
                    if error.kind() == std::io::ErrorKind::PermissionDenied
                        || error.raw_os_error() == Some(libc::ENOSYS) => {}
                Err(error) => return Err(error.into()),
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = run;

        let socket_paths = SandboxSocketPaths::in_sandboxes_dir(run_dir, sandboxes_dir, name);
        Ok(socket_paths.may_be_live().await?)
    }

    /// Request graceful termination (SIGTERM).
    #[cfg(unix)]
    fn terminate_pid_gracefully(pid: i32) -> MicrosandboxResult<()> {
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(pid),
            nix::sys::signal::Signal::SIGTERM,
        )?;
        Ok(())
    }

    /// Request termination (Windows has no graceful signal equivalent).
    #[cfg(windows)]
    fn terminate_pid_gracefully(pid: i32) -> MicrosandboxResult<()> {
        Self::terminate_pid(pid)
    }

    /// Force-kill a process (SIGKILL).
    #[cfg(unix)]
    fn kill_pid(pid: i32) -> MicrosandboxResult<()> {
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(pid),
            nix::sys::signal::Signal::SIGKILL,
        )?;
        Ok(())
    }

    /// Force-kill a process.
    #[cfg(windows)]
    fn kill_pid(pid: i32) -> MicrosandboxResult<()> {
        Self::terminate_pid(pid)
    }

    /// Trigger the legacy drain path (SIGUSR1).
    #[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
    fn drain_pid(pid: i32) -> MicrosandboxResult<()> {
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(pid),
            nix::sys::signal::Signal::SIGUSR1,
        )?;
        Ok(())
    }

    /// Terminate a process via the Win32 process API.
    #[cfg(windows)]
    fn terminate_pid(pid: i32) -> MicrosandboxResult<()> {
        let pid = u32::try_from(pid).map_err(|_| {
            crate::MicrosandboxError::Runtime(format!("invalid Windows pid: {pid}"))
        })?;
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if handle.is_null() {
            return Err(std::io::Error::last_os_error().into());
        }

        let result = unsafe { TerminateProcess(handle, 1) };
        let close_result = unsafe { CloseHandle(handle) };
        if result == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if close_result == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl<E: Into<MicrosandboxError>> From<E> for RuntimeReconciliationError {
    fn from(error: E) -> Self {
        Self::Other(error.into())
    }
}

impl SandboxOps for LocalContext {
    fn create<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        config: SandboxConfig,
        _start: bool,
    ) -> BoxFuture<'a, MicrosandboxResult<Sandbox>> {
        Box::pin(async move {
            // Local backend always boots immediately — `start` only differs
            // for cloud where create-without-start is a distinct state.
            self.create_sandbox(backend, config, SpawnMode::Attached, None)
                .await
        })
    }

    fn create_detached<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        config: SandboxConfig,
    ) -> BoxFuture<'a, MicrosandboxResult<Sandbox>> {
        Box::pin(async move {
            self.create_sandbox(backend, config, SpawnMode::Detached, None)
                .await
        })
    }

    fn start<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        name: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Sandbox>> {
        Box::pin(async move {
            if let Some(sandbox) = crate::supervisor::supervised_locator(self, name, None).await? {
                return crate::supervisor::start(
                    backend,
                    self,
                    name,
                    sandbox,
                    None,
                    false,
                    crate::SupervisorStartPolicy::Autostart,
                )
                .await;
            }
            self.start_sandbox(backend, name, None, SpawnMode::Attached)
                .await
        })
    }

    fn start_detached<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        name: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Sandbox>> {
        Box::pin(async move {
            if let Some(sandbox) = crate::supervisor::supervised_locator(self, name, None).await? {
                return crate::supervisor::start(
                    backend,
                    self,
                    name,
                    sandbox,
                    None,
                    true,
                    crate::SupervisorStartPolicy::Autostart,
                )
                .await;
            }
            self.start_sandbox(backend, name, None, SpawnMode::Detached)
                .await
        })
    }

    fn start_identified<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        name: &'a str,
        identity: SandboxIdentity,
    ) -> BoxFuture<'a, MicrosandboxResult<Sandbox>> {
        Box::pin(async move {
            let expected_id = local_identity(identity)?;
            if let Some(sandbox) =
                crate::supervisor::supervised_locator(self, name, Some(expected_id)).await?
            {
                return crate::supervisor::start(
                    backend,
                    self,
                    name,
                    sandbox,
                    None,
                    false,
                    crate::SupervisorStartPolicy::Autostart,
                )
                .await;
            }
            self.start_sandbox(backend, name, Some(expected_id), SpawnMode::Attached)
                .await
        })
    }

    fn start_detached_identified<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        name: &'a str,
        identity: SandboxIdentity,
    ) -> BoxFuture<'a, MicrosandboxResult<Sandbox>> {
        Box::pin(async move {
            let expected_id = local_identity(identity)?;
            if let Some(sandbox) =
                crate::supervisor::supervised_locator(self, name, Some(expected_id)).await?
            {
                return crate::supervisor::start(
                    backend,
                    self,
                    name,
                    sandbox,
                    None,
                    true,
                    crate::SupervisorStartPolicy::Autostart,
                )
                .await;
            }
            self.start_sandbox(backend, name, Some(expected_id), SpawnMode::Detached)
                .await
        })
    }

    fn get<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        name: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<SandboxRecord>> {
        Box::pin(async move {
            self.recover_replacement_for_lookup(name).await?;
            let pools = self.db().await?;
            let model = load_sandbox_record(pools.read(), name).await?;
            let mut row = self.inspect_sandbox_runtime(pools, model).await?;
            match &mut row.runtime {
                RuntimeInspection::Available { pid } => {
                    let run = Self::load_active_run(pools.read(), row.model.id).await?;
                    *pid = Self::pid_from_run(run.as_ref());
                }
                #[cfg(windows)]
                RuntimeInspection::AccessDenied => {}
            }
            Ok(row.into_record(self, backend).await)
        })
    }

    fn list<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        query: SandboxListBuilder,
    ) -> BoxFuture<'a, MicrosandboxResult<SandboxRecordPage>> {
        Box::pin(async move {
            let (rows, next_cursor) = self.list_sandbox_handle_state(&query).await?;
            let sandboxes = stream::iter(rows)
                .map(|row| row.into_record(self, backend.clone()))
                .buffered(16)
                .collect()
                .await;
            Ok(SandboxRecordPage {
                sandboxes,
                next_cursor,
            })
        })
    }

    fn remove<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        name: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        Box::pin(async move {
            if let Some(sandbox) = crate::supervisor::supervised_locator(self, name, None).await? {
                return crate::supervisor::remove(self, name, sandbox).await;
            }
            self.remove_sandbox(backend, name, None).await
        })
    }

    fn remove_identified<'a>(
        &'a self,
        backend: Arc<dyn Context>,
        name: &'a str,
        identity: SandboxIdentity,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        Box::pin(async move {
            let expected_id = local_identity(identity)?;
            if let Some(sandbox) =
                crate::supervisor::supervised_locator(self, name, Some(expected_id)).await?
            {
                return crate::supervisor::remove(self, name, sandbox).await;
            }
            self.remove_sandbox(backend, name, Some(expected_id)).await
        })
    }

    fn stop<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        name: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        Box::pin(async move {
            if let Some(sandbox) = crate::supervisor::supervised_locator(self, name, None).await? {
                return crate::supervisor::stop(self, name, sandbox).await;
            }
            self.stop_sandbox(name, None).await
        })
    }

    fn stop_identified<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        name: &'a str,
        identity: SandboxIdentity,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        Box::pin(async move {
            let expected_id = local_identity(identity)?;
            if let Some(sandbox) =
                crate::supervisor::supervised_locator(self, name, Some(expected_id)).await?
            {
                return crate::supervisor::stop(self, name, sandbox).await;
            }
            self.stop_sandbox(name, Some(expected_id)).await
        })
    }

    fn kill<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        name: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        Box::pin(async move {
            if let Some(sandbox) = crate::supervisor::supervised_locator(self, name, None).await? {
                return crate::supervisor::kill(self, name, sandbox).await;
            }
            self.kill_sandbox(name, None).await
        })
    }

    fn kill_identified<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        name: &'a str,
        identity: SandboxIdentity,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        Box::pin(async move {
            let expected_id = local_identity(identity)?;
            if let Some(sandbox) =
                crate::supervisor::supervised_locator(self, name, Some(expected_id)).await?
            {
                return crate::supervisor::kill(self, name, sandbox).await;
            }
            self.kill_sandbox(name, Some(expected_id)).await
        })
    }

    fn drain<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        name: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        Box::pin(async move {
            if let Some(sandbox) = crate::supervisor::supervised_locator(self, name, None).await? {
                return crate::supervisor::drain(self, name, sandbox).await;
            }
            self.drain_sandbox(name, None).await
        })
    }

    fn drain_identified<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        name: &'a str,
        identity: SandboxIdentity,
    ) -> BoxFuture<'a, MicrosandboxResult<()>> {
        Box::pin(async move {
            let expected_id = local_identity(identity)?;
            if let Some(sandbox) =
                crate::supervisor::supervised_locator(self, name, Some(expected_id)).await?
            {
                return crate::supervisor::drain(self, name, sandbox).await;
            }
            self.drain_sandbox(name, Some(expected_id)).await
        })
    }

    fn boot_error<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        name: &'a str,
    ) -> BoxFuture<'a, MicrosandboxResult<Option<BootError>>> {
        Box::pin(async move {
            crate::sandbox::validate_sandbox_name(name)?;
            let log_dir = crate::logs::log_dir_for_local(self, name);
            Ok(Self::read_boot_error(&log_dir))
        })
    }

    fn logs<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        name: &'a str,
        opts: &'a LogOptions,
    ) -> BoxFuture<'a, MicrosandboxResult<Vec<LogEntry>>> {
        Box::pin(async move { crate::logs::read_logs_local(self, name, opts).await })
    }

    fn log_stream<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        name: &'a str,
        opts: &'a LogStreamOptions,
    ) -> BoxFuture<'a, MicrosandboxResult<LogStream>> {
        Box::pin(async move {
            let stream = crate::logs::log_stream_local(self, name, opts).await?;
            Ok(Box::pin(stream) as LogStream)
        })
    }

    fn follow_logs<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        name: &'a str,
        opts: &'a LogOptions,
    ) -> BoxFuture<'a, MicrosandboxResult<LogStream>> {
        Box::pin(async move {
            let snapshot = crate::logs::read_logs_snapshot_local(self, name, opts).await?;
            let follow_opts = LogStreamOptions {
                sources: opts.sources.clone(),
                start: crate::logs::LogStreamStart::From(snapshot.cursor),
                until: opts.until,
                follow: true,
            };
            let follow = crate::logs::log_stream_local(self, name, &follow_opts).await?;
            let history = stream::iter(snapshot.entries.into_iter().map(Ok));
            Ok(Box::pin(history.chain(follow)) as LogStream)
        })
    }

    fn metrics<'a>(
        &'a self,
        _backend: Arc<dyn Context>,
        name: &'a str,
        config: &'a SandboxConfig,
    ) -> BoxFuture<'a, MicrosandboxResult<SandboxMetrics>> {
        Box::pin(async move { crate::sandbox::metrics::local_metrics(self, name, config).await })
    }

    fn metrics_stream(
        &self,
        backend: Arc<dyn Context>,
        name: String,
        config: SandboxConfig,
        interval: Duration,
    ) -> MetricsStream {
        crate::sandbox::metrics::local_metrics_stream(backend, name, config, interval)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn local_identity(identity: SandboxIdentity) -> MicrosandboxResult<i32> {
    match identity {
        SandboxIdentity::Local(id) => Ok(id),
        SandboxIdentity::Cloud(id) => Err(crate::MicrosandboxError::Runtime(format!(
            "cloud sandbox identity {id:?} was routed to the local backend"
        ))),
    }
}

fn ensure_local_identity(
    name: &str,
    expected_id: Option<i32>,
    actual_id: i32,
) -> MicrosandboxResult<()> {
    match expected_id {
        Some(expected_id) if expected_id != actual_id => {
            Err(sandbox_replaced(name, expected_id, actual_id))
        }
        _ => Ok(()),
    }
}

fn sandbox_replaced(name: &str, expected_id: i32, actual_id: i32) -> crate::MicrosandboxError {
    crate::MicrosandboxError::SandboxReplaced {
        name: name.to_string(),
        expected: format!("local:{expected_id}"),
        actual: format!("local:{actual_id}"),
    }
}

fn encode_list_cursor(id: i32) -> String {
    URL_SAFE_NO_PAD.encode(id.to_string())
}

fn decode_list_cursor(cursor: &str) -> MicrosandboxResult<i32> {
    let bytes = URL_SAFE_NO_PAD.decode(cursor).map_err(|_| {
        crate::MicrosandboxError::InvalidCursor("invalid sandbox list cursor encoding".into())
    })?;
    let raw = std::str::from_utf8(&bytes).map_err(|_| {
        crate::MicrosandboxError::InvalidCursor("invalid sandbox list cursor payload".into())
    })?;
    raw.parse().map_err(|_| {
        crate::MicrosandboxError::InvalidCursor("invalid sandbox list cursor payload".into())
    })
}

async fn filter_sandbox_ids(
    db: &DbReadConnection,
    labels: &BTreeMap<String, String>,
) -> MicrosandboxResult<Vec<i32>> {
    let mut condition = Condition::any();
    for (key, value) in labels {
        condition = condition.add(
            sandbox_label_entity::Column::Key
                .eq(key)
                .and(sandbox_label_entity::Column::Value.eq(value)),
        );
    }

    let rows = sandbox_label_entity::Entity::find()
        .filter(condition)
        .all(db)
        .await?;
    let mut matched: HashMap<i32, HashSet<(String, String)>> = HashMap::new();
    for row in rows {
        matched
            .entry(row.sandbox_id)
            .or_default()
            .insert((row.key, row.value));
    }

    Ok(matched
        .into_iter()
        .filter_map(|(id, found)| (found.len() == labels.len()).then_some(id))
        .collect())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    #[cfg(unix)]
    use std::os::unix::net::UnixListener;
    #[cfg(unix)]
    use std::process::Command;
    use std::sync::Arc;
    use std::time::Duration;

    use futures::StreamExt;
    use microsandbox_db::DbWriteConnection;
    use microsandbox_db::entity::run as run_entity;
    use microsandbox_db::pool::DbPools;
    use microsandbox_migration::{Migrator, MigratorTrait};
    use sea_orm::{
        ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, Set, SqliteTransactionMode,
        TransactionOptions, TransactionTrait,
    };
    use tempfile::tempdir;

    use super::{SpawnMode, sandbox_entity};
    use crate::config::layers::BackendConfig;
    use crate::context::{Context, ContextSelectionSource, LocalContext, SandboxOps};
    use crate::logs::{LogOptions, LogSource};
    use crate::sandbox::{
        DEFAULT_STOP_TIMEOUT, OciRootfsSource, RootfsSource, SandboxConfig, SandboxListBuilder,
        SandboxStatus,
    };
    #[cfg(unix)]
    use microsandbox_runtime::ipc::RuntimeSocketPaths;

    #[test]
    fn local_stop_policy_preserves_existing_escalation() {
        let backend = crate::test_support::local_backend(Default::default());

        assert_eq!(backend.default_stop_timeout(), DEFAULT_STOP_TIMEOUT);
        assert!(backend.should_force_kill_after_stop_timeout());
    }

    /// Open both pools at `db_path` for tests, with migrations applied.
    async fn open_test_pools(db_path: &std::path::Path) -> DbPools {
        // Connect timeout matches the production default (30s). 1s was too
        // tight on cold ci runners and surfaced as `PoolTimedOut` flakes
        // before the test body had a chance to run.
        let pools = DbPools::open(
            db_path,
            1,
            std::time::Duration::from_secs(30),
            std::time::Duration::from_secs(5),
        )
        .await
        .unwrap();
        Migrator::up(pools.write().inner(), None).await.unwrap();
        pools
    }

    fn test_config(name: impl Into<String>) -> SandboxConfig {
        SandboxConfig {
            spec: microsandbox_types::SandboxSpec {
                name: name.into(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn test_config_with_rootfs(name: impl Into<String>, image: RootfsSource) -> SandboxConfig {
        SandboxConfig {
            spec: microsandbox_types::SandboxSpec {
                name: name.into(),
                image,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn dead_pid() -> i32 {
        let mut pid = 900_000;
        while LocalContext::pid_is_alive(pid) {
            pid += 1;
        }
        pid
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn inaccessible_recorded_pid_preserves_list_and_lookup() {
        use std::future::Future;

        use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
        use windows_sys::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION;

        use crate::MicrosandboxResult;
        use crate::runtime::ownership::{
            RuntimeProcess,
            tests::{ChildFixture, UnprivilegedThread, simulate_recycled_pid},
        };
        use crate::sandbox::Sandbox;

        async fn assert_access_denied<T>(operation: impl Future<Output = MicrosandboxResult<T>>) {
            let result = tokio::time::timeout(Duration::from_secs(5), operation)
                .await
                .expect("lifecycle operation kept waiting on an inaccessible runtime");
            assert!(matches!(
                result,
                Err(crate::MicrosandboxError::Io(error))
                    if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
            ));
        }

        let home = tempdir().unwrap();
        let backend = Arc::new(
            crate::test_support::local_backend_builder(home.path())
                .build()
                .unwrap(),
        );
        let pools = backend.db().await.unwrap();
        let name = "inaccessible";
        LocalContext::insert_sandbox_record(pools.write(), &test_config("other"))
            .await
            .unwrap();
        let id = LocalContext::insert_sandbox_record(pools.write(), &test_config(name))
            .await
            .unwrap();
        LocalContext::update_sandbox_status(pools.write(), id, SandboxStatus::Running)
            .await
            .unwrap();
        let child = ChildFixture::start();
        let pid = child.pid();
        run_entity::Entity::insert(run_entity::ActiveModel {
            sandbox_id: Set(id),
            pid: Set(Some(pid)),
            status: Set(run_entity::RunStatus::Running),
            ..Default::default()
        })
        .exec(pools.write())
        .await
        .unwrap();
        let run = LocalContext::load_active_run(pools.read(), id)
            .await
            .unwrap()
            .unwrap();
        let directory = backend.sandboxes_dir().join(name).join("runtime");
        fs::create_dir_all(&directory).unwrap();
        let process = RuntimeProcess::capture(pid).unwrap().unwrap();
        process.publish(&directory, &run, false).unwrap();
        child.restrict_process_access(0);
        let unprivileged = UnprivilegedThread::enter();

        let context: Arc<dyn Context> = backend.clone();
        let page = context
            .sandbox_ops()
            .list(context.clone(), SandboxListBuilder::default())
            .await
            .unwrap();
        let record = context
            .sandbox_ops()
            .get(context.clone(), name)
            .await
            .unwrap();

        assert_eq!(page.sandboxes.len(), 2);
        assert!(page.sandboxes.iter().any(|item| item.name() == "other"));
        let listed = page
            .sandboxes
            .iter()
            .find(|item| item.name() == name)
            .unwrap();
        for item in [listed, &record] {
            assert_eq!(item.status_snapshot(), SandboxStatus::Running);
            assert_eq!(item.local_state().unwrap().pid, None);
        }

        assert_access_denied(backend.stop_sandbox(name, Some(id))).await;

        // An SDK can publish the owner before it finishes moving the row to Running.
        LocalContext::update_sandbox_status(pools.write(), id, SandboxStatus::Starting)
            .await
            .unwrap();
        let record = context
            .sandbox_ops()
            .get(context.clone(), name)
            .await
            .unwrap();
        assert_eq!(record.status_snapshot(), SandboxStatus::Starting);
        assert_eq!(record.local_state().unwrap().pid, None);

        assert_access_denied(record.connect_or_start()).await;
        assert_access_denied(record.connect()).await;
        assert_access_denied(record.remove()).await;
        assert_access_denied(record.wait_for_status(SandboxStatus::Running)).await;
        assert_access_denied(record.wait_until_stopped()).await;
        let sandbox = Sandbox::from_record(record);
        assert_access_denied(sandbox.restart()).await;
        assert_access_denied(sandbox.ensure_running()).await;

        let active_run = LocalContext::load_active_run(pools.read(), id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(active_run.id, run.id);
        assert!(process.alive().unwrap());

        // Once Windows permits querying the creation time, a mismatch can retire the stale row.
        drop(unprivileged);
        child.restrict_process_access(PROCESS_QUERY_LIMITED_INFORMATION);
        simulate_recycled_pid(&directory);
        LocalContext::update_sandbox_status(pools.write(), id, SandboxStatus::Running)
            .await
            .unwrap();
        let _unprivileged = UnprivilegedThread::enter();

        let page = context
            .sandbox_ops()
            .list(context.clone(), SandboxListBuilder::default())
            .await
            .unwrap();
        let listed = page
            .sandboxes
            .iter()
            .find(|item| item.name() == name)
            .unwrap();
        assert_eq!(listed.status_snapshot(), SandboxStatus::Crashed);
        assert_eq!(listed.local_state().unwrap().pid, None);
        assert!(
            LocalContext::load_active_run(pools.read(), id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(process.alive().unwrap());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn control_lookup_skips_observation_but_get_and_list_still_project_pause() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let home = tempfile::tempdir_in("/tmp").unwrap();
        let backend = Arc::new(
            crate::test_support::local_backend_builder(home.path())
                .build()
                .unwrap(),
        );
        let pools = backend.db().await.unwrap();
        let name = "resident";
        let id = LocalContext::insert_sandbox_record(pools.write(), &test_config(name))
            .await
            .unwrap();
        let _lifecycle_guard = microsandbox_runtime::ipc::try_acquire_lifecycle_guard(
            &backend.config().run_dir(),
            name,
        )
        .unwrap()
        .unwrap();
        run_entity::Entity::insert(run_entity::ActiveModel {
            sandbox_id: Set(id),
            pid: Set(Some(std::process::id() as i32)),
            status: Set(run_entity::RunStatus::Running),
            ..Default::default()
        })
        .exec(pools.write())
        .await
        .unwrap();
        let agent = backend.agent_socket_paths(name).remove(0);
        let path = microsandbox_runtime::control::control_socket_path_for(&agent);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let listener = tokio::net::UnixListener::bind(path).unwrap();
        let server = tokio::spawn(async move {
            // Capability discovery is read-only and precedes the mutation. Ordinary
            // observational APIs retain their projection after the selected session is cached.
            for operation in [
                "capabilities",
                "pause",
                "pause_state",
                "pause_state",
                "pause_state",
            ] {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                assert_eq!(line, format!("{{\"op\":\"{operation}\"}}\n"));
                let response = if operation == "capabilities" {
                    b"{\"ok\":true,\"capabilities\":{\"root_disk_grow\":false,\"cpu_resize\":true,\"memory_resize\":true,\"secrets_update\":false}}\n"
                        .as_slice()
                } else {
                    b"{\"ok\":true,\"pause\":{\"paused\":true,\"recovery_required\":false}}\n"
                        .as_slice()
                };
                stream.get_mut().write_all(response).await.unwrap();
            }
        });
        let backend_dyn: Arc<dyn Context> = backend;
        async {
            let destination: std::sync::Arc<dyn crate::Context> = backend_dyn;

            let handle = destination.sandboxes().get_for_control(name).await.unwrap();
            handle.pause().await.unwrap();
            assert_eq!(
                destination
                    .sandbox_ops()
                    .get(destination.clone(), name)
                    .await
                    .unwrap()
                    .status_snapshot(),
                SandboxStatus::Paused
            );
            let page = destination.sandboxes().list().await.unwrap();
            assert_eq!(page.sandboxes.len(), 1);
            assert_eq!(
                page.sandboxes[0].status().await.unwrap(),
                SandboxStatus::Paused
            );
        }
        .await;
        server.await.unwrap();
    }

    #[tokio::test]
    async fn follow_logs_replays_filtered_history_then_streams_from_snapshot_cursor() {
        let temp = tempdir().unwrap();
        let backend = Arc::new(
            LocalContext::builder()
                .config_path(temp.path().join("config.json"))
                .managed_config_path(temp.path().join("managed.json"))
                .home(temp.path())
                .build()
                .unwrap(),
        );
        let log_dir = crate::logs::log_dir_for_local(&backend, "follow-test");
        fs::create_dir_all(&log_dir).unwrap();
        let exec_log = log_dir.join("exec.log");
        fs::write(
            &exec_log,
            concat!(
                "{\"t\":\"2026-08-24T10:00:00.000Z\",\"s\":\"stdout\",\"d\":\"first\",\"id\":1}\n",
                "{\"t\":\"2026-08-24T10:00:01.000Z\",\"s\":\"stdout\",\"d\":\"second\",\"id\":1}\n",
            ),
        )
        .unwrap();

        let backend_dyn: Arc<dyn Context> = backend.clone();
        let opts = LogOptions {
            tail: Some(1),
            sources: vec![LogSource::Stdout],
            ..Default::default()
        };
        let mut stream = backend
            .follow_logs(backend_dyn, "follow-test", &opts)
            .await
            .unwrap();

        let history = stream.next().await.unwrap().unwrap();
        assert_eq!(history.data.as_ref(), b"second");

        let mut file = fs::OpenOptions::new().append(true).open(exec_log).unwrap();
        writeln!(
            file,
            "{{\"t\":\"2026-08-24T10:00:02.000Z\",\"s\":\"stdout\",\"d\":\"third\",\"id\":1}}"
        )
        .unwrap();
        file.flush().unwrap();

        let live = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
            .await
            .expect("follow stream should observe appended entry")
            .unwrap()
            .unwrap();
        assert_eq!(live.data.as_ref(), b"third");
    }

    #[test]
    #[cfg(unix)]
    fn pid_exit_probe_does_not_reap_child() {
        let mut child = Command::new("sh").arg("-c").arg("exit 0").spawn().unwrap();
        let pid = child.id() as i32;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);

        // Wait until the process is a zombie. The exit probe must observe that
        // state without consuming the status owned by `child` below.
        while LocalContext::pid_is_alive(pid) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        assert!(LocalContext::pid_has_exited(pid));
        assert!(child.wait().unwrap().success());
    }

    #[tokio::test]
    async fn list_pages_after_filtering_by_labels() {
        let temp = tempdir().unwrap();
        let backend = LocalContext::builder()
            .config_path(temp.path().join("config.json"))
            .managed_config_path(temp.path().join("managed.json"))
            .home(temp.path())
            .build()
            .unwrap();
        let pools = backend.db().await.unwrap();

        for (name, owner) in [
            ("first", "mine"),
            ("other", "theirs"),
            ("second", "mine"),
            ("third", "mine"),
        ] {
            let mut config = test_config(name);
            config.spec.labels.insert("owner".into(), owner.into());
            LocalContext::insert_sandbox_record(pools.write(), &config)
                .await
                .unwrap();
        }

        let first_query = SandboxListBuilder::default()
            .limit(2)
            .label("owner", "mine");
        let (first, cursor) = backend
            .list_sandbox_handle_state(&first_query)
            .await
            .unwrap();
        assert_eq!(
            first
                .iter()
                .map(|row| row.model.name.as_str())
                .collect::<Vec<_>>(),
            ["third", "second"]
        );

        let second_query = SandboxListBuilder::default()
            .limit(2)
            .label("owner", "mine")
            .cursor(cursor.expect("first page has another matching row"));
        let (second, cursor) = backend
            .list_sandbox_handle_state(&second_query)
            .await
            .unwrap();
        assert_eq!(second[0].model.name, "first");
        assert!(cursor.is_none());
    }

    #[tokio::test]
    async fn identified_lifecycle_operations_reject_a_recreated_name() {
        let temp = tempdir().unwrap();
        let backend = Arc::new(
            LocalContext::builder()
                .config_path(temp.path().join("config.json"))
                .managed_config_path(temp.path().join("managed.json"))
                .home(temp.path())
                .build()
                .unwrap(),
        );
        let pools = backend.db().await.unwrap();
        let current_id = LocalContext::insert_sandbox_record(
            pools.write(),
            &test_config("identity-replacement"),
        )
        .await
        .unwrap();
        let stale_id = current_id + 1;
        let backend_dyn: Arc<dyn Context> = backend.clone();

        let start_error = match backend
            .start_sandbox(
                backend_dyn.clone(),
                "identity-replacement",
                Some(stale_id),
                SpawnMode::Attached,
            )
            .await
        {
            Err(error) => error,
            Ok(_) => panic!("stale identified start unexpectedly succeeded"),
        };
        assert!(matches!(
            start_error,
            crate::MicrosandboxError::SandboxReplaced { .. }
        ));

        for error in [
            backend
                .stop_sandbox("identity-replacement", Some(stale_id))
                .await
                .unwrap_err(),
            backend
                .kill_sandbox("identity-replacement", Some(stale_id))
                .await
                .unwrap_err(),
            backend
                .drain_sandbox("identity-replacement", Some(stale_id))
                .await
                .unwrap_err(),
            backend
                .remove_sandbox(backend_dyn, "identity-replacement", Some(stale_id))
                .await
                .unwrap_err(),
        ] {
            assert!(matches!(
                error,
                crate::MicrosandboxError::SandboxReplaced { .. }
            ));
        }
    }

    #[tokio::test]
    async fn atomic_start_claim_selects_exactly_one_winner() {
        let temp = tempdir().unwrap();
        let pools = open_test_pools(&temp.path().join("test.db")).await;
        let sandbox_id =
            LocalContext::insert_sandbox_record(pools.write(), &test_config("atomic-start"))
                .await
                .unwrap();
        LocalContext::update_sandbox_status(pools.write(), sandbox_id, SandboxStatus::Stopped)
            .await
            .unwrap();

        assert!(
            !LocalContext::compare_and_set_sandbox_status_with_config(
                pools.write(),
                sandbox_id,
                &[SandboxStatus::Stopped],
                SandboxStatus::Starting,
                Some("{}"),
            )
            .await
            .unwrap(),
            "the stale configuration cannot claim a start"
        );

        let claim = || {
            LocalContext::compare_and_set_sandbox_status(
                pools.write(),
                sandbox_id,
                &[SandboxStatus::Stopped, SandboxStatus::Crashed],
                SandboxStatus::Starting,
            )
        };
        let (first, second, third, fourth) = tokio::join!(claim(), claim(), claim(), claim());
        let winners = [first, second, third, fourth]
            .into_iter()
            .map(Result::unwrap)
            .filter(|claimed| *claimed)
            .count();

        assert_eq!(winners, 1, "only one caller may claim a start generation");
        let current = sandbox_entity::Entity::find_by_id(sandbox_id)
            .one(pools.read())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(current.status, SandboxStatus::Starting);

        assert!(
            !LocalContext::compare_and_set_sandbox_status(
                pools.write(),
                sandbox_id,
                &[SandboxStatus::Stopped],
                SandboxStatus::Running,
            )
            .await
            .unwrap(),
            "publication from the wrong source state must be rejected"
        );
        assert!(
            LocalContext::compare_and_set_sandbox_status(
                pools.write(),
                sandbox_id,
                &[SandboxStatus::Starting],
                SandboxStatus::Running,
            )
            .await
            .unwrap(),
            "the start winner must publish readiness from Starting"
        );
    }

    #[tokio::test]
    async fn abandoned_start_recovers_only_after_creator_ownership_ends() {
        #[cfg(unix)]
        let home = tempfile::tempdir_in("/tmp").unwrap();
        #[cfg(not(unix))]
        let home = tempdir().unwrap();
        let backend = crate::test_support::local_backend_builder(home.path())
            .build()
            .unwrap();
        let pools = backend.db().await.unwrap();
        let mut config = test_config("abandoned");
        config.checkpoint_restore = Some(microsandbox_runtime::launch::CheckpointRestoreConfig {
            memory_descriptor: false,
            network_gateway_mac: None,
            external_mount_policy: Default::default(),
            external_mounts: Vec::new(),
            unavailable_disks: Default::default(),
            local_branch: false,
            forked: false,
            closure: home.path().join("checkpoint"),
            checkpoint_root: "pending".into(),
            checkpoint_id: "pending".into(),
        });
        let id = LocalContext::insert_sandbox_record(pools.write(), &config)
            .await
            .unwrap();
        LocalContext::update_sandbox_status(pools.write(), id, SandboxStatus::Starting)
            .await
            .unwrap();
        let transition = LocalContext::acquire_sandbox_transition_guard(
            &backend.config().run_dir(),
            "abandoned",
        )
        .await
        .unwrap();
        // Deliberately no runtime guard: this also models the Windows handoff gap.
        assert_eq!(
            backend
                .sandbox_handle_state("abandoned", Some(id))
                .await
                .unwrap()
                .0
                .status,
            SandboxStatus::Starting
        );
        drop(transition);
        #[cfg(unix)]
        {
            let socket =
                RuntimeSocketPaths::new(&backend.config().run_dir(), "abandoned").legacy_agent;
            std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
            let listener = UnixListener::bind(&socket).unwrap();
            assert_eq!(
                backend
                    .sandbox_handle_state("abandoned", Some(id))
                    .await
                    .unwrap()
                    .0
                    .status,
                SandboxStatus::Starting
            );
            assert!(
                socket.exists(),
                "reconciliation must preserve the live legacy endpoint"
            );
            drop(listener);
            // macOS may defer teardown while a probe connection is queued.
            std::fs::remove_file(&socket).unwrap();
        }

        let other_writer = DbWriteConnection::open(
            &home.path().join("db/msb.db"),
            Duration::from_secs(30),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let writer_lock = other_writer
            .inner()
            .begin_with_options(TransactionOptions {
                sqlite_transaction_mode: Some(SqliteTransactionMode::Immediate),
                ..Default::default()
            })
            .await
            .unwrap();
        let recover = backend.sandbox_handle_state("abandoned", Some(id));
        tokio::pin!(recover);

        // Hold the writer longer than the retry backoff but within SQLite's busy timeout.
        if let Ok(result) = tokio::time::timeout(Duration::from_secs(2), &mut recover).await {
            panic!("recovery completed while the catalog writer was held: {result:?}");
        }
        writer_lock.commit().await.unwrap();

        let (recovered, _) = recover.await.unwrap();
        assert_eq!(recovered.status, SandboxStatus::Crashed);
        let persisted: SandboxConfig = serde_json::from_str(&recovered.config).unwrap();
        assert!(LocalContext::validate_completed_restore(&persisted).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn kill_waits_for_start_publication_and_terminates_the_created_run() {
        use std::os::unix::process::{CommandExt, ExitStatusExt};
        use std::process::Stdio;

        use super::signal_tests::{child_lines, cleanup_child, expect_line};

        let home = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .unwrap();
        let backend = Arc::new(
            crate::test_support::local_backend_builder(home.path())
                .build()
                .unwrap(),
        );
        let pools = backend.db().await.unwrap();
        let id = LocalContext::insert_sandbox_record(pools.write(), &test_config("kill-start"))
            .await
            .unwrap();
        LocalContext::update_sandbox_status(pools.write(), id, SandboxStatus::Starting)
            .await
            .unwrap();
        let transition = LocalContext::acquire_sandbox_transition_guard(
            &backend.config().run_dir(),
            "kill-start",
        )
        .await
        .unwrap();
        let other = backend.clone();
        let mut kill =
            tokio::spawn(async move { other.kill_sandbox("kill-start", Some(id)).await });
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut kill)
                .await
                .is_err()
        );
        let run_id = run_entity::Entity::insert(run_entity::ActiveModel {
            sandbox_id: Set(id),
            pid: Set(None),
            started_at: Set(Some(chrono::Utc::now().naive_utc())),
            status: Set(run_entity::RunStatus::Running),
            ..Default::default()
        })
        .exec(pools.write())
        .await
        .unwrap()
        .last_insert_id;
        LocalContext::update_sandbox_status(pools.write(), id, SandboxStatus::Running)
            .await
            .unwrap();
        let source = test_config("kill-start");
        LocalContext::update_sandbox_active_config(pools.write(), id, &source)
            .await
            .unwrap();
        let owner = microsandbox_runtime::retention::RetentionOwner::for_run(
            pools.write(),
            &home.path().join("db/msb.db"),
            id,
            run_id,
            "killed-runtime".into(),
        )
        .await
        .unwrap();
        let directory = backend.sandboxes_dir().join("kill-start");
        std::fs::create_dir_all(&directory).unwrap();
        let mut journal =
            microsandbox_runtime::retention::RetentionJournal::begin_start(&directory, owner)
                .unwrap();
        journal
            .confirm(Some(serde_json::to_value(&source).unwrap()))
            .unwrap();
        // Publish a child with the runtime's inherited identity descriptor. A plain sleep
        // process is deliberately treated as a recycled PID and must not be signaled.
        let lifecycle = microsandbox_runtime::ipc::acquire_lifecycle_guard(
            &backend.config().run_dir(),
            "kill-start",
        )
        .unwrap();
        let lifecycle_fd = lifecycle.as_raw_fd();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "context::local::sandbox::signal_tests::lifecycle_signal_child",
                "--nocapture",
                "--format",
                "terse",
            ])
            .env("MSB_LIFECYCLE_SIGNAL_CHILD", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        unsafe {
            command.pre_exec(move || {
                // Duplicate first in case the source already uses the fixed FD.
                let copy = libc::fcntl(lifecycle_fd, libc::F_DUPFD_CLOEXEC, 200);
                if copy < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::dup2(copy, microsandbox_runtime::vm::LIFECYCLE_LOCK_FD) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = scopeguard::guard(command.spawn().unwrap(), |mut child| {
            cleanup_child(&mut child);
        });
        expect_line(&child_lines(child.stdout.take().unwrap()), "ready");
        let pid = child.id() as i32;
        let published = run_entity::Entity::update_many()
            .col_expr(
                run_entity::Column::Pid,
                sea_orm::sea_query::Expr::value(Some(pid)),
            )
            .filter(run_entity::Column::Id.eq(run_id))
            .exec(pools.write())
            .await;
        if let Err(error) = published {
            let _ = child.kill();
            let _ = child.wait();
            panic!("publish fixture process: {error}");
        }
        // Startup publishes the run before handing ownership to the child.
        drop(lifecycle);
        drop(transition);
        let result = tokio::time::timeout(Duration::from_secs(6), kill).await;
        let status_before_cleanup = child.try_wait();
        // Ensure assertion failures never leave the helper process behind.
        let _ = child.kill();
        child.wait().unwrap();
        result.unwrap().unwrap().unwrap();
        let run = LocalContext::load_latest_run(pools.read(), id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(run.status, run_entity::RunStatus::Terminated);
        assert_eq!(
            run.termination_reason,
            Some(run_entity::TerminationReason::ShutdownRequested)
        );
        assert!(run.terminated_at.is_some());
        assert_eq!(
            status_before_cleanup
                .unwrap()
                .and_then(|status| status.signal()),
            Some(libc::SIGKILL),
            "kill must terminate the runtime before fixture cleanup"
        );
        assert_eq!(
            backend
                .sandbox_handle_state("kill-start", Some(id))
                .await
                .unwrap()
                .0
                .status,
            SandboxStatus::Stopped
        );
        let run = run_entity::Entity::find_by_id(run_id)
            .one(pools.read())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(run.status, run_entity::RunStatus::Terminated);
        assert!(run.terminated_at.is_some());
        backend.finish_stopped_memory_cleanup().await;
        // A concurrent child can briefly inherit the lock descriptor before exec.
        let guard = crate::runtime::acquire_sandbox_lifecycle_guard(
            &backend.config().run_dir(),
            "kill-start",
            Duration::from_secs(5),
        )
        .await
        .expect("acquire lifecycle lock to read retained configuration after kill");
        let selected = microsandbox_runtime::retention::select_stopped_configuration(
            pools.write(),
            &directory,
            id,
            &guard,
        )
        .await
        .unwrap()
        .expect("kill must seal evidence before clearing active config");
        assert_eq!(selected.source, Some(serde_json::to_value(source).unwrap()));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn kill_stale_run_seals_retained_evidence_before_stopping() {
        let home = tempfile::tempdir_in("/tmp").unwrap();
        let backend = Arc::new(
            crate::test_support::local_backend_builder(home.path())
                .build()
                .unwrap(),
        );
        let pools = backend.db().await.unwrap();
        let source = test_config("kill-stale");
        let id = LocalContext::insert_sandbox_record(pools.write(), &source)
            .await
            .unwrap();
        LocalContext::update_sandbox_status(pools.write(), id, SandboxStatus::Running)
            .await
            .unwrap();
        LocalContext::update_sandbox_active_config(pools.write(), id, &source)
            .await
            .unwrap();
        let run_id = run_entity::Entity::insert(run_entity::ActiveModel {
            sandbox_id: Set(id),
            pid: Set(Some(dead_pid())),
            started_at: Set(Some(chrono::Utc::now().naive_utc())),
            status: Set(run_entity::RunStatus::Running),
            ..Default::default()
        })
        .exec(pools.write())
        .await
        .unwrap()
        .last_insert_id;

        let owner = microsandbox_runtime::retention::RetentionOwner::for_run(
            pools.write(),
            &home.path().join("db/msb.db"),
            id,
            run_id,
            "stale-runtime".into(),
        )
        .await
        .unwrap();
        let directory = backend.sandboxes_dir().join("kill-stale");
        std::fs::create_dir_all(&directory).unwrap();
        let mut journal =
            microsandbox_runtime::retention::RetentionJournal::begin_start(&directory, owner)
                .unwrap();
        journal
            .confirm(Some(serde_json::to_value(&source).unwrap()))
            .unwrap();

        backend.kill_sandbox("kill-stale", Some(id)).await.unwrap();
        assert_eq!(
            backend
                .sandbox_handle_state("kill-stale", Some(id))
                .await
                .unwrap()
                .0
                .status,
            SandboxStatus::Stopped
        );
        let guard = crate::runtime::acquire_sandbox_lifecycle_guard(
            &backend.config().run_dir(),
            "kill-stale",
            Duration::from_secs(5),
        )
        .await
        .expect("acquire lifecycle lock to read retained configuration after stale kill");
        let selected = microsandbox_runtime::retention::select_stopped_configuration(
            pools.write(),
            &directory,
            id,
            &guard,
        )
        .await
        .unwrap()
        .expect("stale kill must seal confirmed evidence before clearing active config");
        assert_eq!(selected.source, Some(serde_json::to_value(source).unwrap()));
    }

    #[tokio::test]
    async fn test_reconcile_sandbox_runtime_state_marks_dead_processes_crashed() {
        #[cfg(unix)]
        let temp = tempfile::Builder::new()
            .prefix("msb-lazy-reap")
            .tempdir_in("/tmp")
            .unwrap();
        #[cfg(not(unix))]
        let temp = tempdir().unwrap();
        let db_path = temp.path().join("test.db");
        let pools = open_test_pools(&db_path).await;

        let config = test_config("stale");
        let sandbox_id = LocalContext::insert_sandbox_record(pools.write(), &config)
            .await
            .unwrap();
        let dead_run_pid = dead_pid();

        let run = run_entity::ActiveModel {
            sandbox_id: Set(sandbox_id),
            pid: Set(Some(dead_run_pid)),
            status: Set(run_entity::RunStatus::Running),
            ..Default::default()
        };
        let run_id = run_entity::Entity::insert(run)
            .exec(pools.write())
            .await
            .unwrap()
            .last_insert_id;

        sandbox_entity::Entity::update_many()
            .col_expr(
                sandbox_entity::Column::NetworkSlot,
                sea_orm::sea_query::Expr::value(Some(7_u16)),
            )
            .filter(sandbox_entity::Column::Id.eq(sandbox_id))
            .exec(pools.write())
            .await
            .unwrap();

        let sandbox = sandbox_entity::Entity::find_by_id(sandbox_id)
            .one(pools.write())
            .await
            .unwrap()
            .unwrap();
        let run_dir = temp.path().join("run");
        let sandboxes_dir = temp.path().join("sandboxes");

        #[cfg(unix)]
        let socket_paths = {
            let paths = RuntimeSocketPaths::new(&run_dir, "stale");
            std::fs::create_dir_all(&paths.canonical_dir).unwrap();
            std::fs::write(&paths.agent, b"stale").unwrap();
            std::fs::write(&paths.control, b"stale").unwrap();
            paths.publish_legacy_agent_link(&paths.agent).unwrap();
            paths.publish_legacy_control_link(&paths.control).unwrap();
            paths
        };

        let reconciled = LocalContext::reconcile_sandbox_runtime_state_with_paths(
            &pools,
            sandbox,
            Some((&run_dir, &sandboxes_dir)),
        )
        .await
        .unwrap();
        assert_eq!(reconciled.status, SandboxStatus::Crashed);
        assert_eq!(reconciled.network_slot, None);
        #[cfg(unix)]
        for path in [
            &socket_paths.agent,
            &socket_paths.control,
            &socket_paths.legacy_agent,
            &socket_paths.legacy_control,
            &socket_paths.canonical_dir,
        ] {
            assert!(std::fs::symlink_metadata(path).is_err());
        }

        let run = run_entity::Entity::find_by_id(run_id)
            .one(pools.write())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(run.status, run_entity::RunStatus::Terminated);
        assert_eq!(
            run.termination_reason,
            Some(run_entity::TerminationReason::InternalError)
        );
        assert!(run.terminated_at.is_some());
    }

    #[tokio::test]
    async fn lazy_read_reconciliation_does_not_mutate_a_supervisor_owned_lane() {
        let temp = tempdir().unwrap();
        let pools = open_test_pools(&temp.path().join("test.db")).await;
        let sandbox_id =
            LocalContext::insert_sandbox_record(pools.write(), &test_config("supervised-stale"))
                .await
                .unwrap();
        LocalContext::update_sandbox_status(pools.write(), sandbox_id, SandboxStatus::Running)
            .await
            .unwrap();
        let run_id = run_entity::Entity::insert(run_entity::ActiveModel {
            sandbox_id: Set(sandbox_id),
            pid: Set(Some(dead_pid())),
            status: Set(run_entity::RunStatus::Running),
            ..Default::default()
        })
        .exec(pools.write())
        .await
        .unwrap()
        .last_insert_id;
        pools
            .write()
            .execute_unprepared(
                "UPDATE sandbox_local_control SET preferred_control_mode = 'supervised', sandbox_lineage_id = X'46464646464646464646464646464646' WHERE sandbox_name = 'supervised-stale'",
            )
            .await
            .unwrap();

        let sandbox = sandbox_entity::Entity::find_by_id(sandbox_id)
            .one(pools.read())
            .await
            .unwrap()
            .unwrap();
        let observed = LocalContext::reconcile_sandbox_runtime_state_with_paths(
            &pools,
            sandbox,
            Some((&temp.path().join("run"), &temp.path().join("sandboxes"))),
        )
        .await
        .unwrap();

        assert_eq!(observed.status, SandboxStatus::Running);
        assert_eq!(
            run_entity::Entity::find_by_id(run_id)
                .one(pools.read())
                .await
                .unwrap()
                .unwrap()
                .status,
            run_entity::RunStatus::Running
        );
    }

    #[tokio::test]
    async fn terminal_status_releases_network_slot() {
        let temp = tempdir().unwrap();
        let db_path = temp.path().join("test.db");
        let pools = open_test_pools(&db_path).await;

        let sandbox_id =
            LocalContext::insert_sandbox_record(pools.write(), &test_config("slot-release"))
                .await
                .unwrap();
        sandbox_entity::Entity::update_many()
            .col_expr(
                sandbox_entity::Column::NetworkSlot,
                sea_orm::sea_query::Expr::value(Some(11_u16)),
            )
            .filter(sandbox_entity::Column::Id.eq(sandbox_id))
            .exec(pools.write())
            .await
            .unwrap();

        LocalContext::update_sandbox_status(pools.write(), sandbox_id, SandboxStatus::Stopped)
            .await
            .unwrap();

        let sandbox = sandbox_entity::Entity::find_by_id(sandbox_id)
            .one(pools.read())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sandbox.network_slot, None);
    }

    #[tokio::test]
    async fn test_reconcile_sandbox_runtime_state_marks_dead_draining_stopped() {
        let temp = tempdir().unwrap();
        let db_path = temp.path().join("test.db");
        let pools = open_test_pools(&db_path).await;

        let config = test_config("draining-stale");
        let sandbox_id = LocalContext::insert_sandbox_record(pools.write(), &config)
            .await
            .unwrap();
        LocalContext::update_sandbox_status(pools.write(), sandbox_id, SandboxStatus::Draining)
            .await
            .unwrap();

        let run = run_entity::ActiveModel {
            sandbox_id: Set(sandbox_id),
            pid: Set(Some(dead_pid())),
            status: Set(run_entity::RunStatus::Running),
            ..Default::default()
        };
        let run_id = run_entity::Entity::insert(run)
            .exec(pools.write())
            .await
            .unwrap()
            .last_insert_id;

        let sandbox = sandbox_entity::Entity::find_by_id(sandbox_id)
            .one(pools.write())
            .await
            .unwrap()
            .unwrap();
        let reconciled =
            LocalContext::reconcile_sandbox_runtime_state_with_paths(&pools, sandbox, None)
                .await
                .unwrap();
        assert_eq!(reconciled.status, SandboxStatus::Stopped);

        let run = run_entity::Entity::find_by_id(run_id)
            .one(pools.write())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(run.status, run_entity::RunStatus::Terminated);
        assert_eq!(
            run.termination_reason,
            Some(run_entity::TerminationReason::ShutdownRequested)
        );
        assert!(run.terminated_at.is_some());
    }

    #[tokio::test]
    async fn test_reconcile_sandbox_runtime_state_marks_draining_without_run_stopped() {
        let temp = tempdir().unwrap();
        let db_path = temp.path().join("test.db");
        let pools = open_test_pools(&db_path).await;

        let config = test_config("draining-no-run");
        let sandbox_id = LocalContext::insert_sandbox_record(pools.write(), &config)
            .await
            .unwrap();
        LocalContext::update_sandbox_status(pools.write(), sandbox_id, SandboxStatus::Draining)
            .await
            .unwrap();

        let sandbox = sandbox_entity::Entity::find_by_id(sandbox_id)
            .one(pools.write())
            .await
            .unwrap()
            .unwrap();
        let reconciled =
            LocalContext::reconcile_sandbox_runtime_state_with_paths(&pools, sandbox, None)
                .await
                .unwrap();

        assert_eq!(reconciled.status, SandboxStatus::Stopped);
    }

    #[test]
    fn test_validate_start_state_requires_existing_sandbox_dir() {
        let temp = tempdir().unwrap();
        let sandbox_dir = temp.path().join("missing");
        let config = test_config("missing");

        let backend = LocalContext::from_backend_config(
            BackendConfig::new(Default::default(), Default::default())
                .prepare_for_local_backend(Default::default())
                .unwrap(),
            ContextSelectionSource::Programmatic,
            None,
        );
        let err = backend
            .validate_start_state(&config, &sandbox_dir)
            .unwrap_err();
        assert!(err.to_string().contains("sandbox state missing"));
    }

    #[test]
    fn test_validate_start_state_accepts_oci_with_manifest_digest() {
        let temp = tempdir().unwrap();
        let sandbox_dir = temp.path().join("persisted");
        fs::create_dir_all(&sandbox_dir).unwrap();

        let mut config = test_config_with_rootfs(
            "persisted",
            RootfsSource::Oci(OciRootfsSource {
                reference: "docker.io/library/alpine".into(),
                root_disk: None,
            }),
        );
        config.manifest_digest = Some("sha256:aaaa".into());

        // validate_start_state checks VMDK existence via GlobalCache,
        // which depends on the global config. In unit tests without a real
        // config, it succeeds because the cache init may fail gracefully.
        // The key thing is it doesn't panic.
        let backend = LocalContext::from_backend_config(
            BackendConfig::new(Default::default(), Default::default())
                .prepare_for_local_backend(Default::default())
                .unwrap(),
            ContextSelectionSource::Programmatic,
            None,
        );
        let _ = backend.validate_start_state(&config, &sandbox_dir);
    }

    #[tokio::test]
    async fn flat_restart_does_not_require_layered_image_artifacts() {
        let temp = tempdir().unwrap();
        let backend = crate::test_support::local_backend_builder(temp.path())
            .build()
            .unwrap();
        let sandbox_dir = temp.path().join("persisted");
        fs::create_dir(&sandbox_dir).unwrap();
        let mut config = test_config_with_rootfs(
            "persisted",
            RootfsSource::Oci(OciRootfsSource {
                reference: "alpine".into(),
                root_disk: Some(crate::sandbox::RootDisk::Flat {
                    size_mib: Some(512),
                    fstype: None,
                    clone: microsandbox_types::FlatClone::Auto,
                }),
            }),
        );
        config.manifest_digest = Some(format!("sha256:{}", "a".repeat(64)));
        backend.validate_start_state(&config, &sandbox_dir).unwrap();
        let RootfsSource::Oci(oci) = &mut config.spec.image else {
            unreachable!()
        };
        oci.root_disk = None;
        assert!(
            backend
                .validate_start_state(&config, &sandbox_dir)
                .unwrap_err()
                .to_string()
                .contains("VMDK missing")
        );
    }

    /// Simulates the reaper sweep: queries all Starting/Running/Draining sandboxes and
    /// reconciles each. Verifies that only stale entries are reaped while
    /// live, stopped, and starting (no run record) sandboxes are left untouched.
    #[tokio::test]
    #[cfg(unix)]
    async fn test_reap_marks_only_dead_active_sandboxes() {
        let temp = tempdir().unwrap();
        let db_path = temp.path().join("test.db");
        let pools = open_test_pools(&db_path).await;

        let dead = dead_pid();

        // --- Sandbox A: Running + dead PID → should become Crashed ---
        let cfg_a = test_config("running-dead");
        let id_a = LocalContext::insert_sandbox_record(pools.write(), &cfg_a)
            .await
            .unwrap();
        run_entity::Entity::insert(run_entity::ActiveModel {
            sandbox_id: Set(id_a),
            pid: Set(Some(dead)),
            status: Set(run_entity::RunStatus::Running),
            ..Default::default()
        })
        .exec(pools.write())
        .await
        .unwrap();

        // --- Sandbox B: Running + live PID → should stay Running ---
        let child = Command::new("sleep").arg("30").spawn().unwrap();
        let live_pid = child.id() as i32;
        let waiter = std::thread::spawn(move || {
            let mut child = child;
            child.wait().unwrap()
        });

        let cfg_b = test_config("running-alive");
        let id_b = LocalContext::insert_sandbox_record(pools.write(), &cfg_b)
            .await
            .unwrap();
        run_entity::Entity::insert(run_entity::ActiveModel {
            sandbox_id: Set(id_b),
            pid: Set(Some(live_pid)),
            status: Set(run_entity::RunStatus::Running),
            ..Default::default()
        })
        .exec(pools.write())
        .await
        .unwrap();

        // --- Sandbox C: Draining + dead PID → should become Stopped ---
        let cfg_c = test_config("draining-dead");
        let id_c = LocalContext::insert_sandbox_record(pools.write(), &cfg_c)
            .await
            .unwrap();
        LocalContext::update_sandbox_status(pools.write(), id_c, SandboxStatus::Draining)
            .await
            .unwrap();
        run_entity::Entity::insert(run_entity::ActiveModel {
            sandbox_id: Set(id_c),
            pid: Set(Some(dead)),
            status: Set(run_entity::RunStatus::Running),
            ..Default::default()
        })
        .exec(pools.write())
        .await
        .unwrap();

        // --- Sandbox C2: Draining + no active run → should become Stopped ---
        let cfg_c2 = test_config("draining-no-run");
        let id_c2 = LocalContext::insert_sandbox_record(pools.write(), &cfg_c2)
            .await
            .unwrap();
        LocalContext::update_sandbox_status(pools.write(), id_c2, SandboxStatus::Draining)
            .await
            .unwrap();

        // --- Sandbox D: Stopped → should stay Stopped ---
        let cfg_d = test_config("stopped");
        let id_d = LocalContext::insert_sandbox_record(pools.write(), &cfg_d)
            .await
            .unwrap();
        LocalContext::update_sandbox_status(pools.write(), id_d, SandboxStatus::Stopped)
            .await
            .unwrap();

        // --- Sandbox E: Starting + no run record → should stay Starting ---
        let cfg_e = test_config("starting");
        let id_e = LocalContext::insert_sandbox_record(pools.write(), &cfg_e)
            .await
            .unwrap();
        LocalContext::update_sandbox_status(pools.write(), id_e, SandboxStatus::Starting)
            .await
            .unwrap();

        // --- Sandbox F: Starting + dead PID → should become Crashed ---
        let cfg_f = test_config("starting-dead");
        let id_f = LocalContext::insert_sandbox_record(pools.write(), &cfg_f)
            .await
            .unwrap();
        LocalContext::update_sandbox_status(pools.write(), id_f, SandboxStatus::Starting)
            .await
            .unwrap();
        run_entity::Entity::insert(run_entity::ActiveModel {
            sandbox_id: Set(id_f),
            pid: Set(Some(dead)),
            status: Set(run_entity::RunStatus::Running),
            ..Default::default()
        })
        .exec(pools.write())
        .await
        .unwrap();

        // --- Reap: query all Starting/Running/Draining, reconcile each ---
        let stale = sandbox_entity::Entity::find()
            .filter(sandbox_entity::Column::Status.is_in([
                SandboxStatus::Starting,
                SandboxStatus::Running,
                SandboxStatus::Draining,
            ]))
            .all(pools.write())
            .await
            .unwrap();

        for sandbox in stale {
            let _ = LocalContext::reconcile_sandbox_runtime_state_with_paths(&pools, sandbox, None)
                .await;
        }

        // --- Assertions ---
        let load = |id| {
            let read_db = pools.read();
            async move {
                sandbox_entity::Entity::find_by_id(id)
                    .one(read_db)
                    .await
                    .unwrap()
                    .unwrap()
            }
        };

        assert_eq!(load(id_a).await.status, SandboxStatus::Crashed);
        assert_eq!(load(id_b).await.status, SandboxStatus::Running);
        assert_eq!(load(id_c).await.status, SandboxStatus::Stopped);
        assert_eq!(load(id_c2).await.status, SandboxStatus::Stopped);
        assert_eq!(load(id_d).await.status, SandboxStatus::Stopped);
        assert_eq!(load(id_e).await.status, SandboxStatus::Starting);
        assert_eq!(load(id_f).await.status, SandboxStatus::Crashed);

        // Cleanup the live process.
        unsafe { libc::kill(live_pid, libc::SIGKILL) };
        waiter.join().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reconcile_sandbox_runtime_state_reaps_reused_pid_when_guard_and_sockets_are_free() {
        let temp = tempfile::Builder::new()
            .prefix("msb-reused-pid")
            .tempdir_in("/tmp")
            .unwrap();
        let db_path = temp.path().join("test.db");
        let pools = open_test_pools(&db_path).await;

        let config = test_config("reused-running");
        let sandbox_id = LocalContext::insert_sandbox_record(pools.write(), &config)
            .await
            .unwrap();
        LocalContext::update_sandbox_status(pools.write(), sandbox_id, SandboxStatus::Running)
            .await
            .unwrap();
        run_entity::Entity::insert(run_entity::ActiveModel {
            sandbox_id: Set(sandbox_id),
            pid: Set(Some(std::process::id() as i32)),
            status: Set(run_entity::RunStatus::Running),
            ..Default::default()
        })
        .exec(pools.write())
        .await
        .unwrap();

        let sandbox = sandbox_entity::Entity::find_by_id(sandbox_id)
            .one(pools.read())
            .await
            .unwrap()
            .unwrap();
        let run_dir = temp.path().join("run");
        let sandboxes_dir = temp.path().join("sandboxes");

        // A live legacy Unix runtime without a lifecycle lock still answers on its endpoint.
        let legacy_socket = microsandbox_runtime::ipc::SandboxSocketPaths::in_sandboxes_dir(
            &run_dir,
            &sandboxes_dir,
            "reused-running",
        )
        .runtime
        .legacy_agent;
        std::fs::create_dir_all(legacy_socket.parent().unwrap()).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&legacy_socket).unwrap();
        let preserved = LocalContext::reconcile_sandbox_runtime_state_with_paths(
            &pools,
            sandbox.clone(),
            Some((&run_dir, &sandboxes_dir)),
        )
        .await
        .unwrap();
        assert_eq!(
            preserved.status,
            SandboxStatus::Running,
            "live legacy runtime socket must preserve Running status"
        );
        drop(listener);
        std::fs::remove_file(&legacy_socket).unwrap();

        // With lifecycle_guard free and no answering endpoint, a reused unrelated PID must
        // not keep a dead Running sandbox wedged.
        let reconciled = LocalContext::reconcile_sandbox_runtime_state_with_paths(
            &pools,
            sandbox,
            Some((&run_dir, &sandboxes_dir)),
        )
        .await
        .unwrap();
        assert_eq!(reconciled.status, SandboxStatus::Crashed);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn start_sandbox_ignores_reused_historical_pid_when_guard_and_sockets_are_free() {
        let temp = tempfile::Builder::new()
            .prefix("msb-start-reused")
            .tempdir_in("/tmp")
            .unwrap();
        let backend = Arc::new(
            LocalContext::builder()
                .config_path(temp.path().join("config.json"))
                .managed_config_path(temp.path().join("managed.json"))
                .home(temp.path())
                .build()
                .unwrap(),
        );
        let pools = backend.db().await.unwrap();

        let config = test_config("stopped-wedged");
        let sandbox_id = LocalContext::insert_sandbox_record(pools.write(), &config)
            .await
            .unwrap();
        LocalContext::update_sandbox_status(pools.write(), sandbox_id, SandboxStatus::Stopped)
            .await
            .unwrap();
        run_entity::Entity::insert(run_entity::ActiveModel {
            sandbox_id: Set(sandbox_id),
            pid: Set(Some(std::process::id() as i32)),
            status: Set(run_entity::RunStatus::Terminated),
            terminated_at: Set(Some(chrono::Utc::now().naive_utc())),
            termination_reason: Set(Some(run_entity::TerminationReason::ShutdownRequested)),
            ..Default::default()
        })
        .exec(pools.write())
        .await
        .unwrap();

        let started = std::time::Instant::now();
        let backend_dyn: Arc<dyn Context> = backend.clone();
        let err = match backend
            .start_sandbox_with_options(
                backend_dyn,
                "stopped-wedged",
                None,
                SpawnMode::Detached,
                super::SandboxStartOptions::default(),
            )
            .await
        {
            Ok(_) => panic!("synthetic test sandbox has no rootfs or runtime binary"),
            Err(err) => err,
        };
        assert!(
            !matches!(err, crate::MicrosandboxError::SandboxStillRunning(_)),
            "reused historical PID must not fail start with SandboxStillRunning: {err}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "start should not spin for 5s waiting on an unrelated reused PID (took {:?})",
            started.elapsed()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn start_waits_for_named_volume_lock_before_claiming_status() {
        use sea_orm::ActiveModelTrait as _;

        let temp = tempfile::Builder::new()
            .prefix("msb-start-volume")
            .tempdir_in("/tmp")
            .unwrap();
        let backend = Arc::new(
            crate::test_support::local_backend_builder(temp.path())
                .build()
                .unwrap(),
        );
        let pools = backend.db().await.unwrap();

        let now = chrono::Utc::now().naive_utc();
        let volume = crate::db::entity::volume::ActiveModel {
            name: Set("data".into()),
            kind: Set("directory".into()),
            created_at: Set(Some(now)),
            updated_at: Set(Some(now)),
            ..Default::default()
        }
        .insert(pools.write())
        .await
        .unwrap();
        let volume_dir = backend.volume_path("data");
        std::fs::create_dir_all(&volume_dir).unwrap();
        std::fs::write(volume_dir.join("keep.txt"), b"keep").unwrap();
        let rootfs = temp.path().join("rootfs");
        std::fs::create_dir_all(&rootfs).unwrap();

        let config = crate::sandbox::SandboxBuilder::new("app")
            .image(rootfs.to_str().unwrap())
            .volume("/data", |mount| mount.named("data"))
            .build()
            .await
            .unwrap();
        let sandbox_id = LocalContext::insert_sandbox_record(pools.write(), &config)
            .await
            .unwrap();
        LocalContext::update_sandbox_status(pools.write(), sandbox_id, SandboxStatus::Stopped)
            .await
            .unwrap();
        std::fs::create_dir_all(backend.sandboxes_dir().join("app")).unwrap();

        let held = crate::volume::lock_volume_name(&backend, "data")
            .await
            .unwrap();
        let backend_dyn: Arc<dyn Context> = backend.clone();
        let mut start = Box::pin(backend.start_sandbox_with_options(
            backend_dyn,
            "app",
            Some(sandbox_id),
            SpawnMode::Detached,
            super::SandboxStartOptions::default(),
        ));
        let while_locked = tokio::time::timeout(Duration::from_millis(250), &mut start).await;
        if let Ok(result) = while_locked {
            let detail = match result {
                Ok(_) => "started successfully".to_string(),
                Err(error) => error.to_string(),
            };
            panic!("start advanced while the named-volume removal lock was held: {detail}");
        }
        assert_eq!(
            crate::sandbox::load_sandbox_record(pools.read(), "app")
                .await
                .unwrap()
                .status,
            SandboxStatus::Stopped
        );

        backend
            .remove_volume_storage(volume.id, volume_dir.clone(), held, None)
            .await
            .unwrap();
        let result = tokio::time::timeout(Duration::from_secs(5), start)
            .await
            .expect("start did not resume after the named-volume lock was released");
        assert!(
            matches!(result, Err(crate::MicrosandboxError::VolumeNotFound(name)) if name == "data"),
            "start should fail because removal deleted the volume"
        );
        assert!(!volume_dir.exists());
        assert_eq!(
            crate::sandbox::load_sandbox_record(pools.read(), "app")
                .await
                .unwrap()
                .status,
            SandboxStatus::Stopped
        );
    }
}
