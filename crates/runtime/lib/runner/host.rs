//! Host-owned catalog, placement, maintenance and endpoint lifecycle for the legacy runner.
//!
//! Keeping this authority in one owner lets the VM engine use a separate prepared-capability
//! implementation without optional database handles or placeholder global paths.

use std::num::NonZero;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use microsandbox_db::DbWriteConnection;
use microsandbox_db::entity::{run as run_entity, sandbox as sandbox_entity};
use microsandbox_metrics::{ActivateSlot, MetricsRegistry, MetricsSlotWriter};
use sea_orm::sea_query::Expr;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, Set};

use crate::console::ConsoleSharedState;
use crate::cpu::{CpuPlacementGuard, PreparedCpuPlacement};
use crate::ipc::RuntimeSocketPaths;
use crate::launch::MetricsSlotHandoff;
use crate::relay::AgentRelay;
use crate::writeback::WritebackPressureGuard;
use crate::{RuntimeError, RuntimeResult};

use super::bootstrap::{ExecutionConfig, HostConfig};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Bounds how long a live runtime can retain an obsolete fair share after membership changes.
const WRITEBACK_PRESSURE_REFRESH_INTERVAL: Duration = Duration::from_millis(250);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Public runtime endpoints held back until a restored guest is activated.
pub(super) struct RestoreEndpointPublication {
    agent_sock_path: PathBuf,
    socket_paths: RuntimeSocketPaths,
    sandbox_name: String,
    control: super::control::ControlContext,
}

/// Ambient host authority for one legacy run, retained in-process until host handoff is wired.
pub(super) struct HostRun {
    config: HostConfig,
    db: DbWriteConnection,
    run_id: i32,
    boot_id: String,
    pid: u32,
    sandbox_id: i32,
    sandbox_name: String,
    agent_sock_path: PathBuf,
    socket_paths: RuntimeSocketPaths,
    runtime_owns_maintenance: bool,
    #[cfg(target_os = "linux")]
    _run_owner: Option<std::fs::File>,
    cpu: Arc<CpuPlacementGuard>,
    writeback: Arc<WritebackPressureGuard>,
    #[cfg(all(unix, feature = "net"))]
    policy_recording: Option<Arc<super::policy_recording::PolicyRecording>>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl RestoreEndpointPublication {
    pub(super) fn publish(self, relay: &mut AgentRelay) -> RuntimeResult<()> {
        relay.bind_public_endpoint()?;

        #[cfg(unix)]
        if let Err(error) = self
            .socket_paths
            .publish_legacy_agent_link(&self.agent_sock_path)
        {
            let _ = self.socket_paths.remove_canonical_artifacts();
            return Err(error.into());
        }

        if let Err(error) = publish_control_endpoint(
            crate::control::control_socket_path_for(&self.agent_sock_path),
            self.control,
            &self.socket_paths,
            &self.sandbox_name,
        ) {
            let _ = self.socket_paths.remove_canonical_artifacts();
            return Err(error);
        }
        Ok(())
    }
}

impl HostRun {
    pub(super) async fn begin_retention(
        &self,
    ) -> RuntimeResult<(crate::retention::RetentionJournal, DbWriteConnection)> {
        let owner = crate::retention::RetentionOwner::for_run(
            &self.db,
            &self.config.sandbox_db_path,
            self.sandbox_id,
            self.run_id,
            self.boot_id.clone(),
        )
        .await?;
        let journal = crate::retention::RetentionJournal::begin_start(
            &self.config.sandboxes_dir.join(&self.sandbox_name),
            owner,
        )?;
        Ok((journal, self.db.clone()))
    }
    pub(super) async fn prepare(
        config: HostConfig,
        execution: &mut ExecutionConfig,
        retention_source: Option<&crate::retention::RetentionSource>,
        boot_id: &str,
        pid: u32,
        shared: Arc<ConsoleSharedState>,
        bulk_shared: Option<Arc<ConsoleSharedState>>,
    ) -> RuntimeResult<(Self, AgentRelay)> {
        let socket_paths = RuntimeSocketPaths::new(&config.run_dir, &execution.sandbox_name);
        #[cfg(unix)]
        socket_paths.prepare_canonical_directory(&execution.agent_sock_path)?;

        // Preserve the released ordering: neither a run nor resource reservations exist until
        // both relay preparation and database connection have succeeded.
        let relay = async {
            if execution.vm.checkpoint_restore.is_some() {
                Ok(AgentRelay::new_deferred(
                    &execution.agent_sock_path,
                    shared,
                    bulk_shared,
                ))
            } else {
                AgentRelay::new_with_bulk(&execution.agent_sock_path, shared, bulk_shared).await
            }
        };
        let db = connect_db(
            &config.sandbox_db_path,
            config.sandbox_db_connect_timeout_secs,
        );
        let (mut relay, db) = tokio::try_join!(relay, db)?;
        let (run_id, bindings, limits) = insert_run(&db, execution.sandbox_id, pid).await?;
        #[cfg(feature = "net")]
        microsandbox_network::POLICY_EVENTS.set_run_id(run_id);
        #[cfg(all(unix, feature = "net"))]
        let policy_recording = if microsandbox_network::POLICY_EVENTS.enabled() {
            match super::policy_recording::install_policy_recording(
                &config,
                execution,
                retention_source,
                &db,
                run_id,
                boot_id,
            )
            .await
            {
                Ok(recording) => Some(recording),
                Err(error) => {
                    tracing::error!(%error, "could not initialize the sandbox policy journal");
                    None
                }
            }
        } else {
            None
        };
        #[cfg(not(all(unix, feature = "net")))]
        let _ = retention_source;
        #[cfg(target_os = "linux")]
        let _run_owner = {
            let lifecycle =
                crate::ipc::lifecycle_lock_path(&config.run_dir, &execution.sandbox_name);
            match crate::ipc::lock_run_owner(&lifecycle, run_id) {
                Ok(file) => Some(file),
                Err(error)
                    if matches!(
                        error.raw_os_error(),
                        Some(libc::EOPNOTSUPP | libc::ENOLCK | libc::EROFS | libc::ENOSYS)
                    ) =>
                {
                    tracing::warn!(%error, "runtime owner record lock unavailable");
                    None
                }
                Err(error) => {
                    let _ = mark_run_failed(&db, run_id).await;
                    return Err(RuntimeError::Custom(format!(
                        "cannot lock runtime ownership: {error}"
                    )));
                }
            }
        };
        if let Some(limits) = limits {
            execution.vm.bootstrap.exec_limits = Some(limits);
            relay.required_exec_limits = Some(limits);
        }
        relay.install_command_bindings(bindings, boot_id);

        let writeback_disk_paths = match super::vm::writeback_limited_disk_paths(&execution.vm) {
            Ok(paths) => paths,
            Err(error) => {
                let _ = mark_run_failed(&db, run_id).await;
                return Err(error);
            }
        };
        let cpu = match crate::cpu::acquire(
            &db,
            run_id,
            &config.cpu_lease_dir,
            crate::cpu::PlacementRequest {
                policy: execution.vm.cpu_placement,
                max_vcpus: execution.vm.max_cpus.max(execution.vm.vcpus),
                boot_memory_mib: execution.vm.memory_mib,
                max_memory_mib: execution.vm.max_memory_mib.max(execution.vm.memory_mib),
                profile: execution.vm.placement_profile,
            },
        )
        .await
        {
            Ok(guard) => Arc::new(guard),
            Err(error) => {
                let _ = mark_run_failed(&db, run_id).await;
                return Err(error);
            }
        };
        let writeback = match crate::writeback::acquire(
            &db,
            run_id,
            &config.writeback_lease_dir,
            config.block_writeback_pool_bytes,
            execution.vm.block_writeback_limit_bytes,
            &writeback_disk_paths,
        )
        .await
        {
            Ok(guard) => Arc::new(guard),
            Err(error) => {
                if let Err(release_error) = cpu.release(&db).await {
                    tracing::warn!(%release_error, "release CPU placement after writeback pressure setup failure");
                }
                let _ = mark_run_failed(&db, run_id).await;
                return Err(error);
            }
        };
        let owner = Self {
            config,
            db,
            run_id,
            boot_id: boot_id.to_owned(),
            pid,
            sandbox_id: execution.sandbox_id,
            sandbox_name: execution.sandbox_name.clone(),
            agent_sock_path: execution.agent_sock_path.clone(),
            socket_paths,
            runtime_owns_maintenance: execution.runtime_supervision.is_none(),
            #[cfg(target_os = "linux")]
            _run_owner,
            cpu,
            writeback,
            #[cfg(all(unix, feature = "net"))]
            policy_recording,
        };
        if owner.writeback.is_managed() {
            tokio::spawn(monitor_writeback_pressure(
                Arc::clone(&owner.writeback),
                owner.db.clone(),
            ));
        }
        #[cfg(unix)]
        if execution.vm.checkpoint_restore.is_none()
            && let Err(error) = owner
                .socket_paths
                .publish_legacy_agent_link(&owner.agent_sock_path)
        {
            owner
                .release_allocations("legacy endpoint publication failure")
                .await;
            let _ = owner.mark_failed().await;
            // A collision may belong to a live older runtime. Remove only our canonical namespace.
            let _ = owner.socket_paths.remove_canonical_artifacts();
            return Err(error.into());
        }
        Ok((owner, relay))
    }

    /// Bind direct control or retain publication until restore's actual activation barrier.
    /// The prepared-capability path must use prebound listeners instead of this path authority.
    pub(super) async fn prepare_control(
        &self,
        context: super::control::ControlContext,
        restored: bool,
    ) -> RuntimeResult<Option<RestoreEndpointPublication>> {
        if restored {
            return Ok(Some(RestoreEndpointPublication {
                agent_sock_path: self.agent_sock_path.clone(),
                socket_paths: self.socket_paths.clone(),
                sandbox_name: self.sandbox_name.clone(),
                control: context,
            }));
        }
        if let Err(error) = publish_control_endpoint(
            crate::control::control_socket_path_for(&self.agent_sock_path),
            context,
            &self.socket_paths,
            &self.sandbox_name,
        ) {
            let _ = self.mark_failed().await;
            // A colliding compatibility entry may belong to a live older runtime.
            let _ = self.socket_paths.remove_canonical_artifacts();
            return Err(error);
        }
        Ok(None)
    }

    pub(super) fn cleanup_endpoints(&self) -> std::io::Result<()> {
        // Attempt both cleanups even when the first fails. Do not publish terminal catalog
        // state until both have succeeded; a later host reaper can retry after process exit.
        let bound = crate::ipc::remove_socket_pair(&self.agent_sock_path);
        let owned = self.socket_paths.remove_artifacts();
        bound.and(owned)
    }

    #[cfg(all(unix, feature = "net"))]
    pub(super) fn policy_recording(&self) -> Option<Arc<super::policy_recording::PolicyRecording>> {
        self.policy_recording.clone()
    }

    pub(super) fn placement(&self) -> PreparedCpuPlacement {
        self.cpu.prepared()
    }

    pub(super) fn writeback_limit(&self) -> Option<msb_krun::WritebackLimit> {
        self.writeback.limit()
    }

    pub(super) async fn reconcile_placement(
        &self,
        report: &msb_krun::PlacementReport,
    ) -> RuntimeResult<()> {
        self.cpu.reconcile(&self.db, report).await
    }

    pub(super) fn metrics_reserved(&self) -> bool {
        self.config.metrics_slot.is_some()
    }

    pub(super) fn activate_metrics(
        &self,
        interval: Option<NonZero<u64>>,
    ) -> Option<MetricsSlotWriter> {
        let writer = activate_metrics_writer(
            self.config.metrics_slot.as_ref(),
            &self.config.run_dir,
            &self.sandbox_name,
            interval,
            self.run_id,
            self.pid,
        );
        if writer.is_none() && self.metrics_reserved() && interval.is_some() {
            self.release_reserved_metrics();
        }
        writer
    }

    pub(super) fn release_reserved_metrics(&self) {
        release_reserved_metrics_slot(
            self.config.metrics_slot.as_ref(),
            &self.config.run_dir,
            &self.sandbox_name,
        );
    }

    pub(super) async fn mark_failed(&self) -> RuntimeResult<()> {
        mark_run_failed(&self.db, self.run_id).await
    }

    pub(super) async fn release_allocations(&self, context: &'static str) {
        if let Err(error) = self.writeback.release(&self.db).await {
            tracing::warn!(%error, context, "release writeback pressure membership");
        }
        if let Err(error) = self.cpu.release(&self.db).await {
            tracing::warn!(%error, context, "release CPU placement");
        }
    }

    pub(super) fn start_maintenance(&self, runtime: &tokio::runtime::Runtime) {
        if !self.runtime_owns_maintenance {
            return;
        }
        let db = self.db.clone();
        let sandboxes_dir = self.config.sandboxes_dir.clone();
        let run_dir = self.config.run_dir.clone();
        runtime.spawn(async move {
            crate::maintenance::run_startup_maintenance(&db, &sandboxes_dir, &run_dir).await;
        });
    }

    pub(super) async fn finish(&self, reason: run_entity::TerminationReason, exit_code: i32) {
        #[cfg(all(unix, feature = "net"))]
        if let Some(recording) = &self.policy_recording {
            recording.finish().await;
        }

        if let Err(error) = crate::retention::seal_terminal(
            &self.db,
            &self.config.sandboxes_dir.join(&self.sandbox_name),
            self.sandbox_id,
            self.run_id,
            Some(&self.boot_id),
            crate::retention::RetentionTerminalOrigin::RuntimeExit,
        )
        .await
        {
            tracing::warn!(%error, "terminal configuration evidence unavailable");
        }
        let now = chrono::Utc::now().naive_utc();

        if let Err(error) = self.writeback.release(&self.db).await {
            tracing::warn!(%error, "release writeback pressure membership at VM exit");
        }
        if let Err(error) = self.cpu.release(&self.db).await {
            tracing::warn!(%error, "release CPU placement at VM exit");
        }

        // Runtime ownership remains live until this observer returns.
        // Remove its deterministic endpoints before publishing a
        // restartable terminal state; on failure, leave the active row
        // for dead-PID maintenance to retry after the process exits.
        if let Err(error) = self.cleanup_endpoints() {
            tracing::warn!(
                sandbox = %self.sandbox_name,
                error = %error,
                "runtime exit socket cleanup failed; leaving lifecycle active for reaping"
            );
            return;
        }

        // Mark run as terminated with exit code and reason.
        let _ = run_entity::Entity::update_many()
            .col_expr(
                run_entity::Column::Status,
                Expr::value(run_entity::RunStatus::Terminated),
            )
            .col_expr(run_entity::Column::TerminationReason, Expr::value(reason))
            .col_expr(run_entity::Column::ExitCode, Expr::value(exit_code))
            .col_expr(run_entity::Column::TerminatedAt, Expr::value(now))
            .filter(run_entity::Column::Id.eq(self.run_id))
            .exec(&self.db)
            .await;

        // Preserve old catalogs while releasing current runtime-owned fields.
        let superseded_managed_refs =
            crate::maintenance::load_superseded_active_managed_refs(&self.db, self.sandbox_id)
                .await;
        match crate::maintenance::terminal_sandbox_update(&self.db).await {
            Ok(update) => {
                if let Ok(result) = update
                    .col_expr(
                        sandbox_entity::Column::Status,
                        Expr::value(sandbox_entity::SandboxStatus::Stopped),
                    )
                    .col_expr(sandbox_entity::Column::UpdatedAt, Expr::value(now))
                    .filter(sandbox_entity::Column::Id.eq(self.sandbox_id))
                    .exec(&self.db)
                    .await
                    && result.rows_affected > 0
                {
                    crate::maintenance::cleanup_managed_secrets(
                        &self.config.run_dir,
                        superseded_managed_refs,
                    )
                    .await;
                }
            }
            Err(error) => tracing::warn!(%error, "terminal sandbox update failed"),
        }

        // Supervised cleanup belongs to the durable supervisor worker. Do not even
        // enter the catalog/path-based helper from that runtime; its ownership check
        // remains defense in depth for direct runtimes and mixed-version callers.
        if self.runtime_owns_maintenance {
            match crate::maintenance::cleanup_terminal_ephemeral_sandbox_owned(
                &self.db,
                &self.config.sandboxes_dir,
                &self.config.run_dir,
                self.sandbox_id,
            )
            .await
            {
                Ok(outcome) => {
                    tracing::debug!(?outcome, "ephemeral exit self-clean")
                }
                Err(err) => {
                    tracing::warn!(error = %err, "ephemeral exit self-clean failed")
                }
            }
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn publish_control_endpoint(
    control_sock_path: PathBuf,
    context: super::control::ControlContext,
    socket_paths: &RuntimeSocketPaths,
    sandbox_name: &str,
) -> RuntimeResult<()> {
    // Windows uses named pipes and has no legacy Unix socket link to publish.
    #[cfg(not(unix))]
    let _ = (socket_paths, sandbox_name);

    // Live control has historically been an optional capability. Keep ordinary
    // launches running when the listener itself is unavailable.
    if let Err(error) = super::control::spawn_control_listener(control_sock_path.clone(), context) {
        tracing::warn!(
            "failed to start runtime control listener at {}: {error}",
            control_sock_path.display()
        );
        return Ok(());
    }

    #[cfg(unix)]
    if let Err(error) = socket_paths.publish_legacy_control_link(&control_sock_path) {
        if error.kind() != std::io::ErrorKind::InvalidInput {
            return Err(error.into());
        }
        tracing::warn!(
            "legacy runtime control endpoint is unavailable for {sandbox_name}: {error}"
        );
    }

    Ok(())
}

async fn monitor_writeback_pressure(
    guard: Arc<crate::writeback::WritebackPressureGuard>,
    db: DbWriteConnection,
) {
    let mut interval = tokio::time::interval(WRITEBACK_PRESSURE_REFRESH_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Acquisition already installed the initial target, so avoid an unnecessary immediate query.
    interval.tick().await;
    let mut coordination_failed = false;

    loop {
        interval.tick().await;
        match guard.refresh(&db).await {
            Ok(()) if coordination_failed => {
                tracing::info!("writeback pressure coordination recovered");
                coordination_failed = false;
            }
            Ok(()) => {}
            Err(error) => {
                // Losing the coordinator must reduce throughput, never silently restore the full
                // per-disk window while the active host membership is unknown.
                guard.fail_closed();
                if !coordination_failed {
                    tracing::warn!(%error, "writeback pressure coordination failed closed");
                    coordination_failed = true;
                }
            }
        }
    }
}

/// Connect to the sandbox database.
///
/// Busy timeout uses [`microsandbox_db::pool::DEFAULT_BUSY_TIMEOUT_SECS`]:
/// the in-VM runtime is not user-configurable, so DB tuning policy lives
/// with the host (which honours `~/.microsandbox/config.json`).
async fn connect_db(
    db_path: &std::path::Path,
    connect_timeout_secs: u64,
) -> RuntimeResult<DbWriteConnection> {
    DbWriteConnection::open(
        db_path,
        Duration::from_secs(connect_timeout_secs),
        Duration::from_secs(microsandbox_db::pool::DEFAULT_BUSY_TIMEOUT_SECS),
    )
    .await
    .map_err(|e| RuntimeError::Custom(format!("database connect: {e}")))
}

/// Insert a run record into the database.
async fn insert_run(
    db: &DbWriteConnection,
    sandbox_id: i32,
    pid: u32,
) -> RuntimeResult<(
    i32,
    Option<microsandbox_protocol::exec_bindings::DeferredCommandBindings>,
    Option<microsandbox_types::ExecLimits>,
)> {
    let now = chrono::Utc::now().naive_utc();
    let record = run_entity::ActiveModel {
        sandbox_id: Set(sandbox_id),
        pid: Set(Some(pid as i32)),
        status: Set(run_entity::RunStatus::Running),
        started_at: Set(Some(now)),
        ..Default::default()
    };
    db.transaction_immediate(|txn| {
        let record = record.clone();
        async move {
            let policy = crate::command_bindings::admit(&txn, sandbox_id).await?;
            let limits = crate::restored_exec_limits::admit(&txn, sandbox_id).await?;
            let result = run_entity::Entity::insert(record).exec(&txn).await?;
            if limits.is_some() {
                crate::restored_exec_limits::set_admitting(&txn, sandbox_id, false).await?;
            }
            if policy.is_some() {
                crate::command_bindings::set_admitting(&txn, sandbox_id, false).await?;
            }
            Ok((txn, (result.last_insert_id, policy, limits)))
        }
    })
    .await
    .map_err(|e: sea_orm::DbErr| RuntimeError::Custom(format!("insert run: {e}")))
}

/// Mark a run record as failed (Terminated + InternalError) on startup error.
async fn mark_run_failed(db: &DbWriteConnection, run_id: i32) -> RuntimeResult<()> {
    let now = chrono::Utc::now().naive_utc();
    run_entity::Entity::update_many()
        .col_expr(
            run_entity::Column::Status,
            Expr::value(run_entity::RunStatus::Terminated),
        )
        .col_expr(
            run_entity::Column::TerminationReason,
            Expr::value(run_entity::TerminationReason::InternalError),
        )
        .col_expr(run_entity::Column::TerminatedAt, Expr::value(now))
        .filter(run_entity::Column::Id.eq(run_id))
        .exec(db)
        .await
        .map_err(|e| RuntimeError::Custom(format!("mark run failed: {e}")))?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn is_private_metrics_handoff(handoff: &MetricsSlotHandoff, sandbox_name: &str) -> bool {
    use sha2::{Digest, Sha256};

    if handoff.slot != 0 {
        return false;
    }
    let digest = hex::encode(Sha256::digest(sandbox_name.as_bytes()));
    handoff.shm_name == format!("/msb-met-{}", &digest[..20])
}

pub(super) fn open_metrics_registry(
    handoff: &MetricsSlotHandoff,
    run_dir: &Path,
    sandbox_name: &str,
) -> microsandbox_metrics::MetricsResult<MetricsRegistry> {
    #[cfg(target_os = "linux")]
    if is_private_metrics_handoff(handoff, sandbox_name) {
        let private_path = run_dir.join("runtime-metrics").join(sandbox_name);
        match MetricsRegistry::open_file(&private_path) {
            Ok(reg) => return Ok(reg),
            Err(microsandbox_metrics::MetricsError::Io(err))
                if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (run_dir, sandbox_name);
    MetricsRegistry::open(&handoff.shm_name)
}

/// Open the shared-memory registry and promote the host-reserved slot to
/// `Active`, returning a writer handle for the sampler.
fn activate_metrics_writer(
    handoff: Option<&MetricsSlotHandoff>,
    run_dir: &Path,
    sandbox_name: &str,
    interval: Option<NonZero<u64>>,
    run_id: i32,
    pid: u32,
) -> Option<microsandbox_metrics::MetricsSlotWriter> {
    interval?;
    let handoff = handoff?;
    let registry = match open_metrics_registry(handoff, run_dir, sandbox_name) {
        Ok(reg) => reg,
        Err(err) => {
            tracing::warn!(error = %err, shm = %handoff.shm_name, "failed to open metrics registry");
            return None;
        }
    };
    let started_at = chrono::Utc::now();
    match registry.activate_writer(ActivateSlot {
        slot: handoff.slot,
        generation: handoff.generation,
        run_id,
        pid: pid as i32,
        started_at,
    }) {
        Ok(writer) => Some(writer),
        Err(err) => {
            tracing::warn!(error = %err, "failed to activate metrics slot");
            None
        }
    }
}

/// Best-effort release of a metrics slot that has not been activated yet.
pub(super) fn release_reserved_metrics_slot(
    handoff: Option<&MetricsSlotHandoff>,
    run_dir: &Path,
    sandbox_name: &str,
) {
    let Some(handoff) = handoff else { return };
    if let Ok(reg) = open_metrics_registry(handoff, run_dir, sandbox_name) {
        let _ = reg.release_reserved(handoff.slot, handoff.generation);
    }
}
