//! Host-runtime-owned sandbox lifecycle maintenance.
//!
//! Each direct-mode `msb machine` process self-cleans its own ephemeral sandbox when the VM reaches
//! a terminal status (see [`cleanup_terminal_ephemeral_sandbox`]), and on startup performs a cheap,
//! bounded, opportunistic sweep of direct-mode leftovers from runtimes that died before they could
//! self-clean ([`run_startup_maintenance`]). Supervised runtimes do neither: their rows and
//! filesystem state remain until the supervisor consumes a durable cleanup obligation.
//! The supervisor does not run the direct-mode sweep on their behalf.
//!
//! Coordination uses a single-row `maintenance_lease` table as a read-gated,
//! non-blocking lease: a runtime first reads the lease row and skips entirely
//! when another runtime holds it or completed a sweep recently, only issuing a
//! write when the lease is genuinely stale. A burst of sandbox starts
//! therefore costs one indexed read each, and at most one runtime per window
//! runs the actual scan, never a blocking lock or one contended write per
//! start.
//!
//! Cleanup removes the sandbox directory before conditionally deleting the DB row. That keeps
//! filesystem failures retryable: if directory removal fails, the row remains for a later
//! direct-mode sweep or supervisor retry.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Instant;

use microsandbox_db::{
    DbWriteConnection,
    catalog::has_column,
    entity::{
        maintenance_lease as lease_entity, run as run_entity,
        sandbox::{self as sandbox_entity, SandboxStatus},
    },
};
use microsandbox_utils::{SECRETS_SUBDIR, resolve_home};
use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DbBackend, DbErr, EntityTrait, FromQueryResult,
    QueryFilter, QueryOrder, QuerySelect, Select, Set, Statement, UpdateMany,
};
use serde_json::Value;
use tokio::task;

use crate::ipc::SandboxSocketPaths;
#[cfg(unix)]
use crate::launch::BOOTSTRAP_ROOTFS_DIR;
use crate::{RuntimeError, RuntimeResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Reserved prefix for SDK-managed secret store references.
const MANAGED_SECRET_PREFIX: &str = "msb-managed/";

/// Optional process-wide hook installed by the SDK/CLI to delete SDK-managed secret entries when
/// the runtime clears `active_config` or deletes an ephemeral sandbox row.
static MANAGED_SECRET_CLEANER: OnceLock<fn(&Path, Vec<String>)> = OnceLock::new();

/// How long an acquired lifecycle-maintenance lease is held before another
/// runtime may reclaim it, even if the holder died mid-sweep.
const LEASE_DURATION_SECS: i64 = 10;

/// Minimum interval between successful sweeps. Read-gates the lease so most
/// startups skip the maintenance write entirely.
const MIN_SWEEP_INTERVAL_SECS: i64 = 30;

/// Default duration for the install-exclusive lease.
///
/// This is deliberately much longer than lifecycle maintenance because it can
/// cover a bundle download, DB backup, rollback, cache removal, and binary
/// install on slow disks or networks. The CLI clears the row on success/failure;
/// expiry is the crash self-heal path.
pub const INSTALL_EXCLUSIVE_LEASE_SECS: i64 = 30 * 60;

/// Wall-clock budget for a single maintenance sweep. The sweep stops early
/// (leaving the rest for the next window) once this elapses.
const MAX_SWEEP_DURATION_MS: u64 = 250;

/// Maximum stale active sandbox rows reconciled in one sweep.
const MAX_STALE_ACTIVE_ROWS: u64 = 250;

/// Maximum terminal ephemeral sandbox rows cleaned in one sweep.
const MAX_TERMINAL_EPHEMERAL_ROWS: u64 = 250;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

// Lifecycle maintenance only needs columns present throughout v0.6.x. Selecting
// the current ORM model would also require later columns such as active_config.
#[derive(FromQueryResult)]
struct LifecycleSandbox {
    id: i32,
    name: String,
    status: SandboxStatus,
    ephemeral: bool,
}

/// Exact authority allowed to remove one terminal ephemeral sandbox.
enum CleanupAuthority {
    /// Ordinary direct-mode maintenance without a live runtime guard.
    Direct,
    /// Direct-mode exit observer that still owns the lifecycle guard.
    #[allow(dead_code)] // Constructed only when the runner feature is enabled.
    RuntimeOwner,
    /// Home supervisor for one exact supervised lineage.
    Supervisor([u8; 16]),
}

/// Outcome of attempting to clean a single terminal ephemeral sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupOutcome {
    /// The directory and row were removed.
    Removed,

    /// Directory removal failed; the row remains so cleanup can retry later.
    DirRemoveFailed,

    /// Runtime socket cleanup failed; the row remains so cleanup can retry.
    ArtifactRemoveFailed,

    /// The sandbox row was already gone (cleaned by another runtime).
    AlreadyGone,

    /// Another runtime won the conditional delete first.
    AlreadyClaimed,

    /// The sandbox is persistent, so it is intentionally left in place.
    SkippedPersistent,

    /// The sandbox is not terminal yet or a source snapshot is still being published.
    SkippedActive,

    /// The sandbox still has a run with a live PID.
    SkippedLivePid,

    /// A direct runtime encountered a supervisor-owned lifecycle lane.
    SkippedSupervised,

    /// A supervisor cleanup claim no longer owns the exact sandbox lineage.
    SkippedNotOwned,
}

/// Bounds applied to a single maintenance sweep.
#[derive(Debug, Clone, Copy)]
pub struct MaintenanceLimits {
    /// Maximum stale active rows to reconcile.
    pub max_stale_active: u64,
    /// Maximum terminal ephemeral rows to clean.
    pub max_terminal_ephemeral: u64,
    /// Wall-clock budget for the whole sweep.
    pub max_duration: std::time::Duration,
}

/// Summary of what one maintenance sweep did. Best-effort counters only.
#[derive(Debug, Default, Clone, Copy)]
pub struct MaintenanceReport {
    /// Stale active sandboxes reconciled to a terminal status.
    pub reconciled: u64,
    /// Terminal ephemeral sandboxes removed.
    pub removed: u64,
    /// Per-row errors that were logged and skipped.
    pub errors: u64,
    /// Whether the sweep stopped early due to the time budget.
    pub timed_out: bool,
}

/// A currently active sandbox that blocks schema rollback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSandbox {
    /// Sandbox name.
    pub name: String,
    /// Live or last-known run PID, when available.
    pub pid: Option<i32>,
}

/// Install-exclusive lease acquired by an install-mutating command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstallExclusiveLease {
    /// PID that acquired the lease.
    pub holder_pid: i32,
    /// When the lease self-expires if the holder crashes.
    pub lease_expires_at: chrono::NaiveDateTime,
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Default for MaintenanceLimits {
    fn default() -> Self {
        Self {
            max_stale_active: MAX_STALE_ACTIVE_ROWS,
            max_terminal_ephemeral: MAX_TERMINAL_EPHEMERAL_ROWS,
            max_duration: std::time::Duration::from_millis(MAX_SWEEP_DURATION_MS),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Run startup lifecycle maintenance under a read-gated lease.
///
/// Best-effort: this must never abort the sandbox boot path, so all errors are
/// logged and swallowed. When the lease is not won, returns immediately after a
/// single indexed read.
pub async fn run_startup_maintenance(db: &DbWriteConnection, sandboxes_dir: &Path, run_dir: &Path) {
    match try_acquire_lease(db).await {
        Ok(true) => {}
        Ok(false) => {
            tracing::debug!("lifecycle maintenance lease not acquired; skipping sweep");
            return;
        }
        Err(err) => {
            tracing::debug!(error = %err, "lifecycle maintenance lease attempt failed");
            return;
        }
    }

    match run_sandbox_lifecycle_maintenance(
        db,
        sandboxes_dir,
        run_dir,
        MaintenanceLimits::default(),
    )
    .await
    {
        Ok(report) => {
            tracing::debug!(
                reconciled = report.reconciled,
                removed = report.removed,
                errors = report.errors,
                timed_out = report.timed_out,
                "sandbox lifecycle maintenance complete"
            );
            // Record completion so the read-gate suppresses redundant sweeps
            // for the next window. On error we deliberately skip this so the
            // lease simply expires and another runtime retries sooner.
            if let Err(err) = record_completion(db).await {
                tracing::debug!(error = %err, "failed to record maintenance completion");
            }
        }
        Err(err) => {
            tracing::warn!(error = %err, "sandbox lifecycle maintenance sweep failed");
        }
    }
}

/// Remove a stopped sandbox's owned bootstrap rootfs, including after a forced exit.
#[cfg(unix)]
pub fn remove_bootstrap_trampoline(sandbox_dir: &Path) -> std::io::Result<()> {
    remove_dir_if_exists(&sandbox_dir.join(BOOTSTRAP_ROOTFS_DIR))
}

/// Run one bounded maintenance sweep: reconcile stale active sandboxes, then
/// clean terminal ephemeral sandboxes. Per-row errors are counted, not
/// propagated, so one bad row cannot abort the rest.
pub async fn run_sandbox_lifecycle_maintenance(
    db: &DbWriteConnection,
    sandboxes_dir: &Path,
    run_dir: &Path,
    limits: MaintenanceLimits,
) -> RuntimeResult<MaintenanceReport> {
    let mut report = MaintenanceReport::default();
    let start = Instant::now();

    // Phase 1: stale active reconciliation. Mark sandboxes whose owning
    // runtime died (dead PID) as terminal.
    let active = direct_maintenance_sandboxes()
        .filter(sandbox_entity::Column::Status.is_in([
            SandboxStatus::Starting,
            SandboxStatus::Running,
            SandboxStatus::Draining,
        ]))
        .order_by_asc(sandbox_entity::Column::Id)
        .limit(limits.max_stale_active)
        .into_model::<LifecycleSandbox>()
        .all(db)
        .await?;

    for sandbox in active {
        if start.elapsed() >= limits.max_duration {
            report.timed_out = true;
            break;
        }
        match reconcile_stale_active(db, sandboxes_dir, run_dir, &sandbox).await {
            Ok(true) => report.reconciled += 1,
            Ok(false) => {}
            Err(err) => {
                report.errors += 1;
                tracing::debug!(sandbox = %sandbox.name, error = %err, "stale reconciliation failed");
            }
        }
    }

    // Phase 2: terminal ephemeral cleanup driven by the (ephemeral, status)
    // index, never a config scan.
    if !report.timed_out {
        let candidates = direct_maintenance_sandboxes()
            .filter(sandbox_entity::Column::Ephemeral.eq(true))
            .filter(
                sandbox_entity::Column::Status
                    .is_in([SandboxStatus::Stopped, SandboxStatus::Crashed]),
            )
            .order_by_asc(sandbox_entity::Column::Id)
            .limit(limits.max_terminal_ephemeral)
            .into_model::<LifecycleSandbox>()
            .all(db)
            .await?;

        for sandbox in candidates {
            if start.elapsed() >= limits.max_duration {
                report.timed_out = true;
                break;
            }
            match cleanup_terminal_ephemeral_sandbox(db, sandboxes_dir, run_dir, sandbox.id).await {
                Ok(CleanupOutcome::Removed) => report.removed += 1,
                Ok(_) => {}
                Err(err) => {
                    report.errors += 1;
                    tracing::debug!(sandbox = %sandbox.name, error = %err, "ephemeral cleanup failed");
                }
            }
        }
    }

    Ok(report)
}

/// Return active sandboxes that must stop before schema rollback.
///
/// Downgrade only needs this when rollback removes columns/tables. The query is
/// intentionally status-based rather than "PID is live" based: a non-terminal
/// row with no PID is still state owned by a runtime transition and should not
/// be mutated out from under it.
pub async fn active_sandboxes_for_schema_rollback<C: ConnectionTrait>(
    db: &C,
) -> RuntimeResult<Vec<ActiveSandbox>> {
    let sandboxes = lifecycle_sandboxes()
        .filter(sandbox_entity::Column::Status.is_in([
            SandboxStatus::Created,
            SandboxStatus::Starting,
            SandboxStatus::Running,
            SandboxStatus::Draining,
            SandboxStatus::Paused,
        ]))
        .order_by_asc(sandbox_entity::Column::Name)
        .into_model::<LifecycleSandbox>()
        .all(db)
        .await?;

    let mut active = Vec::with_capacity(sandboxes.len());
    for sandbox in sandboxes {
        let run = run_entity::Entity::find()
            .filter(run_entity::Column::SandboxId.eq(sandbox.id))
            .filter(run_entity::Column::Status.eq(run_entity::RunStatus::Running))
            .order_by_desc(run_entity::Column::StartedAt)
            .one(db)
            .await?;

        active.push(ActiveSandbox {
            name: sandbox.name,
            pid: run.and_then(|run| run.pid),
        });
    }

    Ok(active)
}

/// Remove a single terminal ephemeral sandbox's persisted state.
///
/// Idempotent and race-safe: the row is claimed with a conditional delete, so
/// concurrent callers produce exactly one [`CleanupOutcome::Removed`] and the
/// rest see [`CleanupOutcome::AlreadyClaimed`] / [`CleanupOutcome::AlreadyGone`].
/// Usable both from a direct runtime exit observer (self-clean) and the direct startup sweep.
pub async fn cleanup_terminal_ephemeral_sandbox(
    db: &DbWriteConnection,
    sandboxes_dir: &Path,
    run_dir: &Path,
    sandbox_id: i32,
) -> RuntimeResult<CleanupOutcome> {
    cleanup_terminal_ephemeral_sandbox_inner(
        db,
        sandboxes_dir,
        run_dir,
        sandbox_id,
        CleanupAuthority::Direct,
    )
    .await
}

/// Remove a terminal ephemeral sandbox while its runtime still owns the
/// lifecycle guard during the synchronous exit observer.
#[cfg(feature = "runner")]
pub(crate) async fn cleanup_terminal_ephemeral_sandbox_owned(
    db: &DbWriteConnection,
    sandboxes_dir: &Path,
    run_dir: &Path,
    sandbox_id: i32,
) -> RuntimeResult<CleanupOutcome> {
    cleanup_terminal_ephemeral_sandbox_inner(
        db,
        sandboxes_dir,
        run_dir,
        sandbox_id,
        CleanupAuthority::RuntimeOwner,
    )
    .await
}

/// Remove one supervisor-owned terminal ephemeral sandbox for an exact lineage.
///
/// The lineage check is repeated under the lifecycle guard immediately before filesystem and
/// catalog deletion, preventing a stale cleanup obligation from crossing a name or row reuse.
pub async fn cleanup_supervised_terminal_ephemeral_sandbox(
    db: &DbWriteConnection,
    sandboxes_dir: &Path,
    run_dir: &Path,
    sandbox_id: i32,
    sandbox_lineage_id: [u8; 16],
) -> RuntimeResult<CleanupOutcome> {
    cleanup_terminal_ephemeral_sandbox_inner(
        db,
        sandboxes_dir,
        run_dir,
        sandbox_id,
        CleanupAuthority::Supervisor(sandbox_lineage_id),
    )
    .await
}

async fn cleanup_terminal_ephemeral_sandbox_inner(
    db: &DbWriteConnection,
    sandboxes_dir: &Path,
    run_dir: &Path,
    sandbox_id: i32,
    authority: CleanupAuthority,
) -> RuntimeResult<CleanupOutcome> {
    let Some(sandbox) = lifecycle_sandboxes()
        .filter(sandbox_entity::Column::Id.eq(sandbox_id))
        .into_model::<LifecycleSandbox>()
        .one(db)
        .await?
    else {
        return Ok(CleanupOutcome::AlreadyGone);
    };

    if !sandbox.ephemeral {
        return Ok(CleanupOutcome::SkippedPersistent);
    }

    if !is_terminal(sandbox.status) {
        return Ok(CleanupOutcome::SkippedActive);
    }

    // Snapshot publication may outlive its runtime. Never remove its source cursor or storage
    // while that capture owns lineage. Exit observers already own lifecycle, so this must be
    // try-only: waiting here would invert the lineage -> lifecycle order used by SDK removal.
    let Some(_lineage) = crate::ipc::try_acquire_snapshot_lineage_guard(run_dir, &sandbox.name)?
    else {
        return Ok(CleanupOutcome::SkippedActive);
    };

    let _guard = if matches!(authority, CleanupAuthority::RuntimeOwner) {
        None
    } else {
        let Some(guard) = crate::ipc::try_acquire_lifecycle_guard(run_dir, &sandbox.name)? else {
            return Ok(CleanupOutcome::SkippedLivePid);
        };
        Some(guard)
    };

    // Status can change while waiting for another lifecycle operation. Re-read
    // under ownership before removing any name-derived filesystem state.
    let Some(sandbox) = lifecycle_sandboxes()
        .filter(sandbox_entity::Column::Id.eq(sandbox_id))
        .into_model::<LifecycleSandbox>()
        .one(db)
        .await?
    else {
        return Ok(CleanupOutcome::AlreadyGone);
    };
    if !sandbox.ephemeral {
        return Ok(CleanupOutcome::SkippedPersistent);
    }
    if !is_terminal(sandbox.status) {
        return Ok(CleanupOutcome::SkippedActive);
    }

    // Ownership is checked only after acquiring lifecycle coordination and re-reading the row.
    // A direct runtime must never consume a supervisor obligation, and a stale supervisor claim
    // must never delete a row that has since been handed off or rebound to another lineage.
    match (sandbox_control_owner(db, sandbox.id).await?, &authority) {
        (Some((mode, _)), CleanupAuthority::Direct | CleanupAuthority::RuntimeOwner)
            if mode == "supervised" =>
        {
            return Ok(CleanupOutcome::SkippedSupervised);
        }
        (Some((mode, lineage)), CleanupAuthority::Supervisor(expected))
            if mode == "supervised" && lineage.as_deref() == Some(expected.as_slice()) => {}
        (_, CleanupAuthority::Supervisor(_)) => return Ok(CleanupOutcome::SkippedNotOwned),
        _ => {}
    }

    if has_live_active_run(db, sandbox.id).await? {
        return Ok(CleanupOutcome::SkippedLivePid);
    }

    let dir = sandboxes_dir.join(&sandbox.name);
    #[cfg(target_os = "linux")]
    if matches!(authority, CleanupAuthority::Supervisor(_)) {
        super::supervised_storage::preserve_detached_history_before_removal(
            db,
            &dir,
            sandbox.id,
            &sandbox.name,
        )
        .await?;
    }
    if let Err(err) = SandboxSocketPaths::new(run_dir, &dir, &sandbox.name).remove_artifacts() {
        tracing::warn!(
            sandbox = %sandbox.name,
            error = %err,
            "ephemeral cleanup failed to remove runtime socket artifacts; keeping row for retry"
        );
        return Ok(CleanupOutcome::ArtifactRemoveFailed);
    }

    // Remove the on-disk state before deleting the DB row. If this fails, the
    // DB row remains and the cleanup remains visible/retryable. Missing
    // directories count as success so a crash between directory removal and
    // row deletion is repaired by the next pass.
    if let Err(err) = remove_dir_if_exists(&dir) {
        tracing::warn!(
            sandbox = %sandbox.name,
            dir = %dir.display(),
            error = %err,
            "ephemeral cleanup failed to remove sandbox directory; keeping row for retry"
        );
        return Ok(CleanupOutcome::DirRemoveFailed);
    }

    let managed_refs = load_all_managed_refs(db, sandbox.id).await;

    // Delete only while still ephemeral + terminal. Deleting the sandbox row
    // cascades to its run rows (FK ON DELETE CASCADE).
    let rows = sandbox_entity::Entity::delete_many()
        .filter(sandbox_entity::Column::Id.eq(sandbox.id))
        .filter(sandbox_entity::Column::Ephemeral.eq(true))
        .filter(
            sandbox_entity::Column::Status.is_in([SandboxStatus::Stopped, SandboxStatus::Crashed]),
        )
        .exec(db)
        .await?
        .rows_affected;

    if rows == 0 {
        return Ok(CleanupOutcome::AlreadyClaimed);
    }

    cleanup_managed_secrets(run_dir, managed_refs).await;

    Ok(CleanupOutcome::Removed)
}

/// Resolve the local-control authority for one exact sandbox row.
async fn sandbox_control_owner(
    db: &DbWriteConnection,
    sandbox_id: i32,
) -> RuntimeResult<Option<(String, Option<Vec<u8>>)>> {
    let row = db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "SELECT preferred_control_mode, sandbox_lineage_id FROM sandbox_local_control WHERE sandbox_id = ?",
            vec![sandbox_id.into()],
        ))
        .await?;
    row.map(|row| {
        Ok((
            row.try_get("", "preferred_control_mode")?,
            row.try_get("", "sandbox_lineage_id")?,
        ))
    })
    .transpose()
}

//--------------------------------------------------------------------------------------------------
// Functions: Lease
//--------------------------------------------------------------------------------------------------

/// Attempt to acquire the lifecycle-maintenance lease without blocking.
///
/// Read-gates first: a cheap SELECT skips the write entirely when the lease is
/// currently held or a sweep completed within the last interval. Only a
/// genuinely stale lease triggers the conditional acquire write.
async fn try_acquire_lease(db: &DbWriteConnection) -> RuntimeResult<bool> {
    let now = chrono::Utc::now().naive_utc();
    let recent_cutoff = now - chrono::Duration::seconds(MIN_SWEEP_INTERVAL_SECS);

    let existing = lease_entity::Entity::find_by_id(lease_entity::SANDBOX_LIFECYCLE_MAINTENANCE)
        .one(db)
        .await?;

    if let Some(lease) = &existing {
        let held = lease.lease_expires_at > now;
        let recently_done = lease
            .last_completed_at
            .is_some_and(|completed| completed > recent_cutoff);
        if held || recently_done {
            return Ok(false);
        }
    } else {
        // Seed a claimable row. INSERT OR IGNORE: if another runtime seeded it
        // first, fall through to the conditional acquire below.
        let seed = lease_entity::ActiveModel {
            name: Set(lease_entity::SANDBOX_LIFECYCLE_MAINTENANCE.to_string()),
            holder_pid: Set(None),
            lease_expires_at: Set(now),
            last_completed_at: Set(None),
        };
        let insert = lease_entity::Entity::insert(seed)
            .on_conflict(
                OnConflict::column(lease_entity::Column::Name)
                    .do_nothing()
                    .to_owned(),
            )
            .exec(db)
            .await;
        match insert {
            Ok(_) => {}
            // No row inserted because of the conflict; expected under a race.
            Err(DbErr::RecordNotInserted) => {}
            Err(err) => return Err(err.into()),
        }
    }

    // Conditional acquire: claim only while expired AND not recently completed.
    let lease_deadline = now + chrono::Duration::seconds(LEASE_DURATION_SECS);
    let result = lease_entity::Entity::update_many()
        .col_expr(
            lease_entity::Column::HolderPid,
            Expr::value(std::process::id() as i32),
        )
        .col_expr(
            lease_entity::Column::LeaseExpiresAt,
            Expr::value(lease_deadline),
        )
        .filter(lease_entity::Column::Name.eq(lease_entity::SANDBOX_LIFECYCLE_MAINTENANCE))
        .filter(lease_entity::Column::LeaseExpiresAt.lte(now))
        .filter(
            Condition::any()
                .add(lease_entity::Column::LastCompletedAt.is_null())
                .add(lease_entity::Column::LastCompletedAt.lte(recent_cutoff)),
        )
        .exec(db)
        .await?;

    Ok(result.rows_affected == 1)
}

/// Record successful sweep completion so the read-gate suppresses redundant
/// sweeps for the next interval.
async fn record_completion(db: &DbWriteConnection) -> RuntimeResult<()> {
    let now = chrono::Utc::now().naive_utc();
    lease_entity::Entity::update_many()
        .col_expr(lease_entity::Column::LastCompletedAt, Expr::value(now))
        .col_expr(lease_entity::Column::HolderPid, Expr::value(None::<i32>))
        .filter(lease_entity::Column::Name.eq(lease_entity::SANDBOX_LIFECYCLE_MAINTENANCE))
        .exec(db)
        .await?;
    Ok(())
}

/// Acquire the install-exclusive lease if it is currently free or expired.
pub async fn acquire_install_exclusive_lease(
    db: &DbWriteConnection,
) -> RuntimeResult<InstallExclusiveLease> {
    let now = chrono::Utc::now().naive_utc();
    let holder_pid = std::process::id() as i32;

    seed_install_exclusive_lease(db, now).await?;

    let lease_deadline = now + chrono::Duration::seconds(INSTALL_EXCLUSIVE_LEASE_SECS);
    let result = lease_entity::Entity::update_many()
        .col_expr(lease_entity::Column::HolderPid, Expr::value(holder_pid))
        .col_expr(
            lease_entity::Column::LeaseExpiresAt,
            Expr::value(lease_deadline),
        )
        .col_expr(
            lease_entity::Column::LastCompletedAt,
            Expr::value(None::<chrono::NaiveDateTime>),
        )
        .filter(lease_entity::Column::Name.eq(lease_entity::INSTALL_EXCLUSIVE))
        .filter(lease_entity::Column::LeaseExpiresAt.lte(now))
        .exec(db)
        .await?;

    if result.rows_affected == 1 {
        return Ok(InstallExclusiveLease {
            holder_pid,
            lease_expires_at: lease_deadline,
        });
    }

    let Some(lease) = lease_entity::Entity::find_by_id(lease_entity::INSTALL_EXCLUSIVE)
        .one(db)
        .await?
    else {
        return Err(RuntimeError::Custom(
            "install-exclusive lease disappeared while acquiring it".into(),
        ));
    };

    Err(RuntimeError::Custom(format!(
        "another microsandbox install operation is in progress until {}",
        lease.lease_expires_at
    )))
}

/// Renew an install-exclusive lease if this process still owns the exact row.
pub async fn renew_install_exclusive_lease(
    db: &DbWriteConnection,
    lease: &mut InstallExclusiveLease,
) -> RuntimeResult<()> {
    let now = chrono::Utc::now().naive_utc();
    let lease_deadline = now + chrono::Duration::seconds(INSTALL_EXCLUSIVE_LEASE_SECS);
    let previous_deadline = lease.lease_expires_at;
    let result = lease_entity::Entity::update_many()
        .col_expr(
            lease_entity::Column::LeaseExpiresAt,
            Expr::value(lease_deadline),
        )
        .col_expr(
            lease_entity::Column::LastCompletedAt,
            Expr::value(None::<chrono::NaiveDateTime>),
        )
        .filter(lease_entity::Column::Name.eq(lease_entity::INSTALL_EXCLUSIVE))
        .filter(lease_entity::Column::HolderPid.eq(lease.holder_pid))
        .filter(lease_entity::Column::LeaseExpiresAt.eq(previous_deadline))
        .exec(db)
        .await?;

    if result.rows_affected != 1 {
        return Err(RuntimeError::Custom(
            "install-exclusive lease is no longer held by this process".into(),
        ));
    }

    lease.lease_expires_at = lease_deadline;
    Ok(())
}

/// Clear the install-exclusive lease after an install-mutating command exits.
pub async fn clear_install_exclusive_lease(
    db: &DbWriteConnection,
    lease: &InstallExclusiveLease,
) -> RuntimeResult<()> {
    let now = chrono::Utc::now().naive_utc();
    let result = lease_entity::Entity::update_many()
        .col_expr(lease_entity::Column::HolderPid, Expr::value(None::<i32>))
        .col_expr(lease_entity::Column::LeaseExpiresAt, Expr::value(now))
        .col_expr(lease_entity::Column::LastCompletedAt, Expr::value(now))
        .filter(lease_entity::Column::Name.eq(lease_entity::INSTALL_EXCLUSIVE))
        .filter(lease_entity::Column::HolderPid.eq(lease.holder_pid))
        .filter(lease_entity::Column::LeaseExpiresAt.eq(lease.lease_expires_at))
        .exec(db)
        .await?;

    if result.rows_affected != 1 {
        return Err(RuntimeError::Custom(
            "install-exclusive lease is no longer held by this process".into(),
        ));
    }

    Ok(())
}

/// Clear an install-exclusive lease, accepting an already released or expired
/// row as success so a crash-restarted installer can repeat its cleanup.
pub async fn clear_install_exclusive_lease_idempotent(
    db: &DbWriteConnection,
    lease: &InstallExclusiveLease,
) -> RuntimeResult<()> {
    match clear_install_exclusive_lease(db, lease).await {
        Ok(()) => Ok(()),
        Err(clear_error) => {
            let current = lease_entity::Entity::find_by_id(lease_entity::INSTALL_EXCLUSIVE)
                .one(db)
                .await?;
            let now = chrono::Utc::now().naive_utc();
            if current
                .as_ref()
                .is_none_or(|row| row.holder_pid.is_none() || row.lease_expires_at <= now)
            {
                return Ok(());
            }
            Err(clear_error)
        }
    }
}

/// Refuse startup/migration when an install-mutating command is active.
///
/// A missing table means the database has not reached the maintenance-lease
/// migration yet. In that case startup continues so normal migrations can
/// create it. Once the table exists, the install-exclusive row becomes a hard
/// refusal while unexpired.
pub async fn refuse_if_install_exclusive_held<C: ConnectionTrait>(db: &C) -> RuntimeResult<()> {
    let now = chrono::Utc::now().naive_utc();
    let lease = match lease_entity::Entity::find_by_id(lease_entity::INSTALL_EXCLUSIVE)
        .one(db)
        .await
    {
        Ok(lease) => lease,
        Err(err) if is_missing_maintenance_lease_table(&err) => return Ok(()),
        Err(err) => return Err(err.into()),
    };

    if let Some(lease) = lease
        && lease.lease_expires_at > now
    {
        return Err(RuntimeError::Custom(format!(
            "microsandbox install operation in progress until {}; retry after it completes",
            lease.lease_expires_at
        )));
    }

    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

async fn seed_install_exclusive_lease(
    db: &DbWriteConnection,
    now: chrono::NaiveDateTime,
) -> RuntimeResult<()> {
    let seed = lease_entity::ActiveModel {
        name: Set(lease_entity::INSTALL_EXCLUSIVE.to_string()),
        holder_pid: Set(None),
        lease_expires_at: Set(now),
        last_completed_at: Set(None),
    };
    let insert = lease_entity::Entity::insert(seed)
        .on_conflict(
            OnConflict::column(lease_entity::Column::Name)
                .do_nothing()
                .to_owned(),
        )
        .exec(db)
        .await;
    match insert {
        Ok(_) => Ok(()),
        Err(DbErr::RecordNotInserted) => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn lifecycle_sandboxes() -> Select<sandbox_entity::Entity> {
    sandbox_entity::Entity::find().select_only().columns([
        sandbox_entity::Column::Id,
        sandbox_entity::Column::Name,
        sandbox_entity::Column::Status,
        sandbox_entity::Column::Ephemeral,
    ])
}

/// Keep opportunistic runtime maintenance out of supervisor-owned lifecycle lanes.
fn direct_maintenance_sandboxes() -> Select<sandbox_entity::Entity> {
    lifecycle_sandboxes().filter(Expr::cust(
        "NOT EXISTS (SELECT 1 FROM sandbox_local_control control WHERE control.sandbox_id = sandbox.id AND control.preferred_control_mode = 'supervised')",
    ))
}

/// Build a terminal-state update without upgrading a historical SDK's database.
/// Clear active_config when the column exists; never retry an arbitrary failed
/// update under a guessed schema or modify migration history.
pub(crate) async fn terminal_sandbox_update(
    db: &DbWriteConnection,
) -> RuntimeResult<UpdateMany<sandbox_entity::Entity>> {
    Ok(
        microsandbox_db::catalog::clear_runtime_fields(db, sandbox_entity::Entity::update_many())
            .await?,
    )
}

/// Reconcile one active sandbox whose owning runtime may have died. Returns
/// `true` when the sandbox was marked terminal.
async fn reconcile_stale_active(
    db: &DbWriteConnection,
    sandboxes_dir: &Path,
    run_dir: &Path,
    sandbox: &LifecycleSandbox,
) -> RuntimeResult<bool> {
    // A creator may have persisted Starting but not spawned its child yet. On Windows it also
    // briefly releases the runtime lock for handoff; transition ownership closes both gaps.
    let Some(_transition) = crate::ipc::try_acquire_transition_guard(run_dir, &sandbox.name)?
    else {
        return Ok(false);
    };
    let Some(_guard) = crate::ipc::try_acquire_lifecycle_guard(run_dir, &sandbox.name)? else {
        return Ok(false);
    };
    let Some(sandbox) = lifecycle_sandboxes()
        .filter(sandbox_entity::Column::Id.eq(sandbox.id))
        .into_model::<LifecycleSandbox>()
        .one(db)
        .await?
    else {
        return Ok(false);
    };
    if !matches!(
        sandbox.status,
        SandboxStatus::Starting | SandboxStatus::Running | SandboxStatus::Draining
    ) {
        return Ok(false);
    }

    let run = run_entity::Entity::find()
        .filter(run_entity::Column::SandboxId.eq(sandbox.id))
        .filter(run_entity::Column::Status.eq(run_entity::RunStatus::Running))
        .order_by_desc(run_entity::Column::StartedAt)
        .one(db)
        .await?;
    let socket_paths = SandboxSocketPaths::in_sandboxes_dir(run_dir, sandboxes_dir, &sandbox.name);

    // Older Unix runtimes can own an endpoint without holding either lock.
    // Preserve the config (including pending restore intent) while publishing its terminal state.
    let Some(run) = run else {
        #[cfg(unix)]
        if sandbox.status == SandboxStatus::Starting && socket_paths.may_be_live().await? {
            return Ok(false);
        }

        if matches!(
            sandbox.status,
            SandboxStatus::Starting | SandboxStatus::Draining
        ) {
            socket_paths.remove_artifacts()?;
            #[cfg(unix)]
            remove_bootstrap_trampoline(&sandboxes_dir.join(&sandbox.name))?;
            let now = chrono::Utc::now().naive_utc();
            let (terminal_status, _) = stale_runtime_terminal_state(sandbox.status);
            let superseded_refs = load_superseded_active_managed_refs(db, sandbox.id).await;
            let result = terminal_sandbox_update(db)
                .await?
                .col_expr(sandbox_entity::Column::Status, Expr::value(terminal_status))
                .col_expr(sandbox_entity::Column::UpdatedAt, Expr::value(now))
                .filter(sandbox_entity::Column::Id.eq(sandbox.id))
                .filter(sandbox_entity::Column::Status.eq(sandbox.status))
                .exec(db)
                .await?;
            if result.rows_affected > 0 {
                cleanup_managed_secrets(run_dir, superseded_refs).await;
            }
            return Ok(result.rows_affected > 0);
        }

        return Ok(false);
    };

    // Both transition and lifecycle guards are held above, so no current runtime
    // can own this sandbox. On Unix, older v0.6.x runtimes predate the lifecycle
    // lock but bind their deterministic socket before inserting the run row, so
    // endpoint liveness fences legacy runtimes without letting a reused numeric
    // PID wedge stale-active reconciliation.
    #[cfg(unix)]
    if socket_paths.may_be_live().await? {
        return Ok(false);
    }
    #[cfg(not(unix))]
    if run.pid.is_some_and(pid_is_alive) {
        return Ok(false);
    }

    // A killed runtime cannot run its exit observer. Preserve matching active evidence before
    // clearing the catalog, under both transition and lifecycle ownership. Missing journals
    // on older runtimes remain unknown and do not change their cleanup behavior.
    if let Err(error) = crate::retention::seal_terminal(
        db,
        &sandboxes_dir.join(&sandbox.name),
        sandbox.id,
        run.id,
        None,
        crate::retention::RetentionTerminalOrigin::ReconciledDeath,
    )
    .await
    {
        tracing::warn!(%error, "reconciled configuration evidence unavailable");
    }

    // Runtime artifacts are part of reaping this specific dead process. Do
    // this before the terminal transition so a failure leaves the row in the
    // active maintenance query and therefore retryable.
    socket_paths.remove_artifacts()?;
    #[cfg(unix)]
    remove_bootstrap_trampoline(&sandboxes_dir.join(&sandbox.name))?;

    let now = chrono::Utc::now().naive_utc();
    let (terminal_status, reason) = stale_runtime_terminal_state(sandbox.status);

    // Mark the dead run Terminated only while still Running.
    run_entity::Entity::update_many()
        .col_expr(
            run_entity::Column::Status,
            Expr::value(run_entity::RunStatus::Terminated),
        )
        .col_expr(run_entity::Column::TerminationReason, Expr::value(reason))
        .col_expr(run_entity::Column::TerminatedAt, Expr::value(now))
        .filter(run_entity::Column::Id.eq(run.id))
        .filter(run_entity::Column::Status.eq(run_entity::RunStatus::Running))
        .exec(db)
        .await?;

    // Reconcile only while still active so a concurrent lifecycle transition
    // is not clobbered.
    let superseded_refs = load_superseded_active_managed_refs(db, sandbox.id).await;
    let result = terminal_sandbox_update(db)
        .await?
        .col_expr(sandbox_entity::Column::Status, Expr::value(terminal_status))
        .col_expr(sandbox_entity::Column::UpdatedAt, Expr::value(now))
        .filter(sandbox_entity::Column::Id.eq(sandbox.id))
        .filter(sandbox_entity::Column::Status.is_in([
            SandboxStatus::Starting,
            SandboxStatus::Running,
            SandboxStatus::Draining,
        ]))
        .exec(db)
        .await?;
    if result.rows_affected > 0 {
        cleanup_managed_secrets(run_dir, superseded_refs).await;
    }

    Ok(result.rows_affected > 0)
}

/// Register the host secret-store cleaner invoked when runtime maintenance clears `active_config`
/// or deletes an ephemeral sandbox row.
pub fn register_managed_secret_cleaner(cleaner: fn(&Path, Vec<String>)) {
    let _ = MANAGED_SECRET_CLEANER.set(cleaner);
}

/// Load `msb-managed/` references present in `active_config` that are no longer referenced by the
/// sandbox's desired `config` or `caller_config_overrides`.
pub(crate) async fn load_superseded_active_managed_refs(
    db: &impl ConnectionTrait,
    sandbox_id: i32,
) -> Vec<String> {
    let Some((config, active_config, overrides)) = load_sandbox_secret_jsons(db, sandbox_id).await
    else {
        return Vec::new();
    };
    let Some(active_json) = active_config.as_deref() else {
        return Vec::new();
    };
    let active_refs = collect_managed_refs_from_json(active_json);
    if active_refs.is_empty() {
        return Vec::new();
    }
    let mut retained = collect_managed_refs_from_json(&config);
    if let Some(overrides_json) = overrides.as_deref() {
        retained.extend(collect_managed_refs_from_json(overrides_json));
    }
    active_refs.difference(&retained).cloned().collect()
}

/// Load every `msb-managed/` reference across `config`, `active_config`, and
/// `caller_config_overrides` for a sandbox about to be deleted.
pub(crate) async fn load_all_managed_refs(
    db: &impl ConnectionTrait,
    sandbox_id: i32,
) -> Vec<String> {
    let Some((config, active_config, overrides)) = load_sandbox_secret_jsons(db, sandbox_id).await
    else {
        return Vec::new();
    };
    let mut refs = collect_managed_refs_from_json(&config);
    if let Some(active_json) = active_config.as_deref() {
        refs.extend(collect_managed_refs_from_json(active_json));
    }
    if let Some(overrides_json) = overrides.as_deref() {
        refs.extend(collect_managed_refs_from_json(overrides_json));
    }
    refs.into_iter().collect()
}

/// Best-effort delete SDK-managed secret references using the registered host cleaner.
pub(crate) async fn cleanup_managed_secrets(run_dir: &Path, refs: Vec<String>) {
    if refs.is_empty() {
        return;
    }
    let Some(&cleaner) = MANAGED_SECRET_CLEANER.get() else {
        return;
    };

    let secrets_dir = run_dir
        .parent()
        .map(|home| home.join(SECRETS_SUBDIR))
        .unwrap_or_else(|| resolve_home().join(SECRETS_SUBDIR));

    let _ = task::spawn_blocking(move || cleaner(&secrets_dir, refs)).await;
}

async fn load_sandbox_secret_jsons(
    db: &impl ConnectionTrait,
    sandbox_id: i32,
) -> Option<(String, Option<String>, Option<String>)> {
    let has_active = has_column(db, "sandbox", "active_config").await.ok()?;
    let has_overrides = has_column(db, "sandbox", "caller_config_overrides")
        .await
        .ok()?;
    let sql = match (has_active, has_overrides) {
        (true, true) => {
            "SELECT config, active_config, caller_config_overrides FROM sandbox WHERE id = ?"
        }
        (true, false) => {
            "SELECT config, active_config, NULL AS caller_config_overrides FROM sandbox WHERE id = ?"
        }
        (false, true) => {
            "SELECT config, NULL AS active_config, caller_config_overrides FROM sandbox WHERE id = ?"
        }
        (false, false) => {
            "SELECT config, NULL AS active_config, NULL AS caller_config_overrides FROM sandbox WHERE id = ?"
        }
    };
    let row = db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            sql,
            [sandbox_id.into()],
        ))
        .await
        .ok()??;
    let config = row.try_get::<String>("", "config").ok()?;
    let active_config = row
        .try_get::<Option<String>>("", "active_config")
        .ok()
        .flatten();
    let overrides = row
        .try_get::<Option<String>>("", "caller_config_overrides")
        .ok()
        .flatten();
    Some((config, active_config, overrides))
}

fn collect_managed_refs_from_json(raw: &str) -> BTreeSet<String> {
    let Ok(value) = serde_json::from_str::<Value>(raw) else {
        return BTreeSet::new();
    };
    let mut refs = BTreeSet::new();
    collect_managed_refs_from_value(&value, &mut refs);
    refs
}

fn collect_managed_refs_from_value(value: &Value, refs: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            if map.get("kind").and_then(Value::as_str) == Some("store")
                && let Some(reference) = map.get("reference").and_then(Value::as_str)
                && reference.starts_with(MANAGED_SECRET_PREFIX)
            {
                refs.insert(reference.to_owned());
            }
            for child in map.values() {
                collect_managed_refs_from_value(child, refs);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_managed_refs_from_value(item, refs);
            }
        }
        _ => {}
    }
}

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

/// Whether the sandbox has any run that is still Running with a live PID.
async fn has_live_active_run(db: &DbWriteConnection, sandbox_id: i32) -> RuntimeResult<bool> {
    let runs = run_entity::Entity::find()
        .filter(run_entity::Column::SandboxId.eq(sandbox_id))
        .filter(run_entity::Column::Status.eq(run_entity::RunStatus::Running))
        .all(db)
        .await?;
    Ok(runs.iter().any(|run| run.pid.is_some_and(pid_is_alive)))
}

/// Whether a sandbox status is terminal (eligible for ephemeral cleanup).
fn is_terminal(status: SandboxStatus) -> bool {
    matches!(status, SandboxStatus::Stopped | SandboxStatus::Crashed)
}

/// Best-effort liveness probe for a PID. Zombies are treated as dead because
/// the runtime has exited even if its parent has not reaped the process yet.
fn pid_is_alive(pid: i32) -> bool {
    microsandbox_utils::process::pid_is_alive(pid)
}

/// Remove a directory tree, treating a missing directory as success.
fn remove_dir_if_exists(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn is_missing_maintenance_lease_table(err: &DbErr) -> bool {
    let message = err.to_string();
    message.contains("no such table") && message.contains("maintenance_lease")
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use microsandbox_migration::{Migrator, MigratorTrait};
    use sea_orm::ActiveModelTrait;
    use tempfile::TempDir;

    use super::*;

    /// A PID that is essentially certain not to map to a live process.
    const DEAD_PID: i32 = 2_000_000_000;

    async fn test_db() -> (TempDir, DbWriteConnection) {
        #[cfg(unix)]
        let dir = tempfile::Builder::new()
            .prefix("msb-maint")
            // Preserve short socket paths unless the test runner explicitly selects
            // another short filesystem (for example, when /tmp has a user quota).
            .tempdir_in(std::env::var_os("MSB_TEST_TMPDIR").unwrap_or_else(|| "/tmp".into()))
            .unwrap();
        #[cfg(not(unix))]
        let dir = tempfile::tempdir().unwrap();
        let db = DbWriteConnection::open(
            &dir.path().join("test.db"),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        Migrator::up(db.inner(), None).await.unwrap();
        (dir, db)
    }

    #[tokio::test]
    async fn lifecycle_works_without_active_config_and_preserves_schema() {
        let (dir, db) = test_db().await;
        let stopped =
            insert_sandbox(&db, "historical-persistent", SandboxStatus::Draining, false).await;
        let ephemeral =
            insert_sandbox(&db, "historical-ephemeral", SandboxStatus::Stopped, true).await;
        let stale = insert_sandbox(&db, "historical-stale", SandboxStatus::Draining, false).await;
        db.execute_raw(Statement::from_string(
            DbBackend::Sqlite,
            "ALTER TABLE sandbox DROP COLUMN active_config".to_owned(),
        ))
        .await
        .unwrap();
        let history = || {
            Statement::from_string(
                DbBackend::Sqlite,
                "SELECT version FROM seaql_migrations ORDER BY version".to_owned(),
            )
        };
        let before = db.query_all_raw(history()).await.unwrap();
        terminal_sandbox_update(&db)
            .await
            .unwrap()
            .col_expr(
                sandbox_entity::Column::Status,
                Expr::value(SandboxStatus::Stopped),
            )
            .filter(sandbox_entity::Column::Id.eq(stopped))
            .exec(&db)
            .await
            .unwrap();
        let sandboxes = dir.path().join("sandboxes");
        let run = dir.path().join("run");
        std::fs::create_dir_all(&sandboxes).unwrap();
        std::fs::create_dir_all(&run).unwrap();
        assert_eq!(
            cleanup_terminal_ephemeral_sandbox(&db, &sandboxes, &run, stopped)
                .await
                .unwrap(),
            CleanupOutcome::SkippedPersistent
        );
        assert_eq!(
            cleanup_terminal_ephemeral_sandbox(&db, &sandboxes, &run, ephemeral)
                .await
                .unwrap(),
            CleanupOutcome::Removed
        );
        let report =
            run_sandbox_lifecycle_maintenance(&db, &sandboxes, &run, MaintenanceLimits::default())
                .await
                .unwrap();
        assert_eq!(report.errors, 0);
        assert_eq!(report.reconciled, 1);
        let row = lifecycle_sandboxes()
            .filter(sandbox_entity::Column::Id.eq(stale))
            .into_model::<LifecycleSandbox>()
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.status, SandboxStatus::Stopped);
        let versions = |rows: Vec<sea_orm::QueryResult>| {
            rows.into_iter()
                .map(|row| row.try_get::<String>("", "version").unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            versions(before),
            versions(db.query_all_raw(history()).await.unwrap())
        );
        assert!(
            db.query_one_raw(Statement::from_string(
                DbBackend::Sqlite,
                "SELECT name FROM pragma_table_info('sandbox') WHERE name = 'active_config'"
                    .to_owned()
            ))
            .await
            .unwrap()
            .is_none()
        );
    }

    async fn insert_sandbox(
        db: &DbWriteConnection,
        name: &str,
        status: SandboxStatus,
        ephemeral: bool,
    ) -> i32 {
        let now = chrono::Utc::now().naive_utc();
        sandbox_entity::ActiveModel {
            name: Set(name.to_string()),
            config: Set("{}".to_string()),
            status: Set(status),
            ephemeral: Set(ephemeral),
            created_at: Set(Some(now)),
            updated_at: Set(Some(now)),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap()
        .id
    }

    async fn insert_run(
        db: &DbWriteConnection,
        sandbox_id: i32,
        pid: Option<i32>,
        status: run_entity::RunStatus,
    ) {
        run_entity::ActiveModel {
            sandbox_id: Set(sandbox_id),
            pid: Set(pid),
            status: Set(status),
            started_at: Set(Some(chrono::Utc::now().naive_utc())),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
    }

    async fn mark_supervised(db: &DbWriteConnection, sandbox_id: i32, name: &str, lineage: u8) {
        db.execute_raw(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "UPDATE sandbox_local_control SET sandbox_lineage_id = ?, preferred_control_mode = 'supervised', desired_lifecycle = 'running', observed_lifecycle = 'running' WHERE sandbox_id = ? AND sandbox_name = ?",
            [vec![lineage; 16].into(), sandbox_id.into(), name.into()],
        ))
        .await
        .unwrap();
    }

    async fn status_of(db: &DbWriteConnection, id: i32) -> Option<SandboxStatus> {
        sandbox_entity::Entity::find_by_id(id)
            .one(db)
            .await
            .unwrap()
            .map(|model| model.status)
    }

    #[cfg(unix)]
    fn seed_socket_artifacts(
        sandboxes_dir: &Path,
        run_dir: &Path,
        name: &str,
    ) -> crate::ipc::RuntimeSocketPaths {
        let paths = crate::ipc::RuntimeSocketPaths::new(run_dir, name);
        std::fs::create_dir_all(&paths.canonical_dir).unwrap();
        let _agent = std::os::unix::net::UnixListener::bind(&paths.agent).unwrap();
        let _control = std::os::unix::net::UnixListener::bind(&paths.control).unwrap();
        paths.publish_legacy_agent_link(&paths.agent).unwrap();
        paths.publish_legacy_control_link(&paths.control).unwrap();

        let fallback = sandboxes_dir.join(name).join("runtime").join("agent.sock");
        std::fs::create_dir_all(fallback.parent().unwrap()).unwrap();
        let _fallback_agent = std::os::unix::net::UnixListener::bind(&fallback).unwrap();
        let fallback_control = crate::ipc::control_socket_path_for(&fallback);
        let _fallback_control = std::os::unix::net::UnixListener::bind(fallback_control).unwrap();

        paths
    }

    #[cfg(unix)]
    fn assert_socket_artifacts_absent(
        sandboxes_dir: &Path,
        paths: &crate::ipc::RuntimeSocketPaths,
        name: &str,
    ) {
        let fallback_agent = sandboxes_dir.join(name).join("runtime").join("agent.sock");
        let fallback_control = crate::ipc::control_socket_path_for(&fallback_agent);
        for path in [
            &paths.agent,
            &paths.control,
            &paths.legacy_agent,
            &paths.legacy_control,
            &fallback_agent,
            &fallback_control,
        ] {
            assert!(
                std::fs::symlink_metadata(path).is_err(),
                "socket artifact remains at {}",
                path.display()
            );
        }
        assert!(!paths.canonical_dir.exists());
    }

    #[tokio::test]
    async fn cleanup_removes_terminal_ephemeral_row_and_dir() {
        let (dir, db) = test_db().await;
        let id = insert_sandbox(&db, "eph", SandboxStatus::Stopped, true).await;
        let sandbox_dir = dir.path().join("eph");
        std::fs::create_dir_all(&sandbox_dir).unwrap();
        let run_dir = dir.path().join("run");
        #[cfg(unix)]
        let socket_paths = seed_socket_artifacts(dir.path(), &run_dir, "eph");

        let outcome = cleanup_terminal_ephemeral_sandbox(&db, dir.path(), &run_dir, id)
            .await
            .unwrap();

        assert_eq!(outcome, CleanupOutcome::Removed);
        assert!(status_of(&db, id).await.is_none(), "row should be deleted");
        assert!(!sandbox_dir.exists(), "directory should be removed");
        #[cfg(unix)]
        assert_socket_artifacts_absent(dir.path(), &socket_paths, "eph");
    }

    #[tokio::test]
    async fn supervised_ephemeral_cleanup_requires_the_exact_lineage_authority() {
        let (dir, db) = test_db().await;
        let id = insert_sandbox(
            &db,
            "supervised-eph",
            sandbox_entity::SandboxStatus::Stopped,
            true,
        )
        .await;
        mark_supervised(&db, id, "supervised-eph", 44).await;
        let sandbox_dir = dir.path().join("supervised-eph");
        let run_dir = dir.path().join("run");
        std::fs::create_dir_all(&sandbox_dir).unwrap();

        assert_eq!(
            cleanup_terminal_ephemeral_sandbox(&db, dir.path(), &run_dir, id)
                .await
                .unwrap(),
            CleanupOutcome::SkippedSupervised
        );
        assert_eq!(
            cleanup_supervised_terminal_ephemeral_sandbox(&db, dir.path(), &run_dir, id, [45; 16],)
                .await
                .unwrap(),
            CleanupOutcome::SkippedNotOwned
        );
        assert!(status_of(&db, id).await.is_some());
        assert!(sandbox_dir.exists());

        assert_eq!(
            cleanup_supervised_terminal_ephemeral_sandbox(&db, dir.path(), &run_dir, id, [44; 16],)
                .await
                .unwrap(),
            CleanupOutcome::Removed
        );
        assert!(status_of(&db, id).await.is_none());
        assert!(!sandbox_dir.exists());
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn cleanup_does_not_cross_a_live_lifecycle_owner() {
        let (dir, db) = test_db().await;
        let id = insert_sandbox(&db, "successor", SandboxStatus::Stopped, true).await;
        let run_dir = dir.path().join("run");
        let paths = seed_socket_artifacts(dir.path(), &run_dir, "successor");
        let _owner = crate::ipc::acquire_lifecycle_guard(&run_dir, "successor").unwrap();

        let outcome = cleanup_terminal_ephemeral_sandbox(&db, dir.path(), &run_dir, id)
            .await
            .unwrap();

        assert_eq!(outcome, CleanupOutcome::SkippedLivePid);
        assert!(status_of(&db, id).await.is_some());
        assert!(paths.agent.exists());
        assert!(paths.control.exists());
        assert!(std::fs::symlink_metadata(paths.legacy_agent).is_ok());
        assert!(std::fs::symlink_metadata(paths.legacy_control).is_ok());
    }

    #[tokio::test]
    async fn cleanup_skips_persistent() {
        let (dir, db) = test_db().await;
        let id = insert_sandbox(&db, "keep", SandboxStatus::Stopped, false).await;

        let outcome =
            cleanup_terminal_ephemeral_sandbox(&db, dir.path(), &dir.path().join("run"), id)
                .await
                .unwrap();

        assert_eq!(outcome, CleanupOutcome::SkippedPersistent);
        assert!(status_of(&db, id).await.is_some(), "row should remain");
    }

    #[tokio::test]
    async fn cleanup_skips_non_terminal() {
        let (dir, db) = test_db().await;
        let id = insert_sandbox(&db, "run", SandboxStatus::Running, true).await;

        let outcome =
            cleanup_terminal_ephemeral_sandbox(&db, dir.path(), &dir.path().join("run"), id)
                .await
                .unwrap();

        assert_eq!(outcome, CleanupOutcome::SkippedActive);
        assert!(status_of(&db, id).await.is_some());
    }

    #[tokio::test]
    async fn cleanup_skips_when_run_pid_is_live() {
        let (dir, db) = test_db().await;
        let id = insert_sandbox(&db, "live", SandboxStatus::Stopped, true).await;
        // The current process is unquestionably alive.
        insert_run(
            &db,
            id,
            Some(std::process::id() as i32),
            run_entity::RunStatus::Running,
        )
        .await;

        let outcome =
            cleanup_terminal_ephemeral_sandbox(&db, dir.path(), &dir.path().join("run"), id)
                .await
                .unwrap();

        assert_eq!(outcome, CleanupOutcome::SkippedLivePid);
        assert!(status_of(&db, id).await.is_some());
    }

    #[tokio::test]
    async fn cleanup_second_call_is_no_op() {
        let (dir, db) = test_db().await;
        let id = insert_sandbox(&db, "eph", SandboxStatus::Stopped, true).await;

        assert_eq!(
            cleanup_terminal_ephemeral_sandbox(&db, dir.path(), &dir.path().join("run"), id)
                .await
                .unwrap(),
            CleanupOutcome::Removed
        );
        assert_eq!(
            cleanup_terminal_ephemeral_sandbox(&db, dir.path(), &dir.path().join("run"), id)
                .await
                .unwrap(),
            CleanupOutcome::AlreadyGone
        );
    }

    #[tokio::test]
    async fn lease_is_read_gated_while_held() {
        let (_dir, db) = test_db().await;
        // First attempt seeds + acquires.
        assert!(try_acquire_lease(&db).await.unwrap());
        // Second attempt is skipped by the read-gate: the lease is still held.
        assert!(!try_acquire_lease(&db).await.unwrap());
    }

    #[tokio::test]
    async fn lease_is_read_gated_after_recent_completion() {
        let (_dir, db) = test_db().await;
        assert!(try_acquire_lease(&db).await.unwrap());
        record_completion(&db).await.unwrap();
        // Even though the holder released, a completion within the interval
        // suppresses the next sweep.
        assert!(!try_acquire_lease(&db).await.unwrap());
    }

    #[tokio::test]
    async fn lease_is_reacquirable_once_stale() {
        let (_dir, db) = test_db().await;
        assert!(try_acquire_lease(&db).await.unwrap());

        // Force the lease stale: expired and with no recent completion.
        let past = chrono::Utc::now().naive_utc() - chrono::Duration::seconds(120);
        lease_entity::Entity::update_many()
            .col_expr(lease_entity::Column::LeaseExpiresAt, Expr::value(past))
            .col_expr(
                lease_entity::Column::LastCompletedAt,
                Expr::value(None::<chrono::NaiveDateTime>),
            )
            .filter(lease_entity::Column::Name.eq(lease_entity::SANDBOX_LIFECYCLE_MAINTENANCE))
            .exec(&db)
            .await
            .unwrap();

        assert!(try_acquire_lease(&db).await.unwrap());
    }

    #[tokio::test]
    async fn install_exclusive_lease_blocks_startup_until_cleared() {
        let (_dir, db) = test_db().await;

        let lease = acquire_install_exclusive_lease(&db).await.unwrap();
        assert_eq!(lease.holder_pid, std::process::id() as i32);

        let err = refuse_if_install_exclusive_held(&db).await.unwrap_err();
        assert!(
            err.to_string()
                .contains("microsandbox install operation in progress")
        );

        clear_install_exclusive_lease(&db, &lease).await.unwrap();
        clear_install_exclusive_lease_idempotent(&db, &lease)
            .await
            .unwrap();
        refuse_if_install_exclusive_held(&db).await.unwrap();
    }

    #[tokio::test]
    async fn install_exclusive_lease_renew_and_clear_require_current_holder() {
        let (_dir, db) = test_db().await;

        let mut lease = acquire_install_exclusive_lease(&db).await.unwrap();
        let original_deadline = lease.lease_expires_at;

        renew_install_exclusive_lease(&db, &mut lease)
            .await
            .unwrap();
        assert!(lease.lease_expires_at >= original_deadline);

        let stale_lease = InstallExclusiveLease {
            holder_pid: lease.holder_pid + 1,
            lease_expires_at: lease.lease_expires_at,
        };

        let err = clear_install_exclusive_lease(&db, &stale_lease)
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("install-exclusive lease is no longer held")
        );
        assert!(refuse_if_install_exclusive_held(&db).await.is_err());
        assert!(
            clear_install_exclusive_lease_idempotent(&db, &stale_lease)
                .await
                .is_err()
        );

        clear_install_exclusive_lease(&db, &lease).await.unwrap();
        clear_install_exclusive_lease_idempotent(&db, &lease)
            .await
            .unwrap();
        refuse_if_install_exclusive_held(&db).await.unwrap();
    }

    #[tokio::test]
    async fn active_sandboxes_include_non_terminal_rows_with_pid() {
        let (_dir, db) = test_db().await;
        let running = insert_sandbox(&db, "run", SandboxStatus::Running, false).await;
        insert_run(&db, running, Some(DEAD_PID), run_entity::RunStatus::Running).await;
        let stopped = insert_sandbox(&db, "stop", SandboxStatus::Stopped, false).await;
        insert_run(
            &db,
            stopped,
            Some(DEAD_PID),
            run_entity::RunStatus::Terminated,
        )
        .await;

        let active = active_sandboxes_for_schema_rollback(&db).await.unwrap();

        assert_eq!(
            active,
            vec![ActiveSandbox {
                name: "run".to_string(),
                pid: Some(DEAD_PID),
            }]
        );
    }

    #[tokio::test]
    async fn sweep_reconciles_dead_active_and_cleans_terminal_ephemeral() {
        let (dir, db) = test_db().await;
        let run_dir = dir.path().join("run");

        // Persistent Running sandbox with a dead PID should become Crashed.
        let dead = insert_sandbox(&db, "dead", SandboxStatus::Running, false).await;
        insert_run(&db, dead, Some(DEAD_PID), run_entity::RunStatus::Running).await;
        #[cfg(unix)]
        let dead_trampoline = dir.path().join("dead").join(BOOTSTRAP_ROOTFS_DIR);
        #[cfg(unix)]
        {
            std::fs::create_dir_all(dead_trampoline.join("rootfs/newroot")).unwrap();
            std::fs::create_dir_all(dir.path().join("dead/runtime/scripts")).unwrap();
        }
        #[cfg(unix)]
        let dead_sockets = seed_socket_artifacts(dir.path(), &run_dir, "dead");

        // An active VM's trampoline must survive the sweep.
        #[cfg(unix)]
        let live = insert_sandbox(&db, "live", SandboxStatus::Running, false).await;
        #[cfg(unix)]
        let _live_guard = crate::ipc::try_acquire_lifecycle_guard(&run_dir, "live")
            .unwrap()
            .expect("live sandbox lifecycle guard should be acquired");
        #[cfg(unix)]
        insert_run(
            &db,
            live,
            Some(std::process::id() as i32),
            run_entity::RunStatus::Running,
        )
        .await;
        #[cfg(unix)]
        let live_trampoline = dir.path().join("live").join(BOOTSTRAP_ROOTFS_DIR);
        #[cfg(unix)]
        std::fs::create_dir_all(live_trampoline.join("rootfs/newroot")).unwrap();

        // A booting sandbox whose runtime died before readiness should also become Crashed.
        let starting = insert_sandbox(&db, "starting", SandboxStatus::Starting, false).await;
        insert_run(
            &db,
            starting,
            Some(DEAD_PID),
            run_entity::RunStatus::Running,
        )
        .await;

        // Persistent Draining sandbox with a dead PID completed a requested stop.
        let draining = insert_sandbox(&db, "draining", SandboxStatus::Draining, false).await;
        insert_run(
            &db,
            draining,
            Some(DEAD_PID),
            run_entity::RunStatus::Running,
        )
        .await;
        #[cfg(unix)]
        let draining_sockets = seed_socket_artifacts(dir.path(), &run_dir, "draining");

        // Draining without an active run should also settle as Stopped.
        let draining_no_run =
            insert_sandbox(&db, "draining-no-run", SandboxStatus::Draining, false).await;
        #[cfg(unix)]
        let draining_no_run_sockets =
            seed_socket_artifacts(dir.path(), &run_dir, "draining-no-run");

        // Ephemeral Stopped sandbox should be removed in phase 2.
        let eph = insert_sandbox(&db, "eph", SandboxStatus::Stopped, true).await;
        std::fs::create_dir_all(dir.path().join("eph")).unwrap();

        // A runtime may opportunistically repair direct rows, but it must never cross into a
        // supervisor-owned lane. The supervisor observes and reconciles these exact identities.
        let supervised_dead = insert_sandbox(
            &db,
            "supervised-dead",
            sandbox_entity::SandboxStatus::Running,
            false,
        )
        .await;
        insert_run(
            &db,
            supervised_dead,
            Some(DEAD_PID),
            run_entity::RunStatus::Running,
        )
        .await;
        mark_supervised(&db, supervised_dead, "supervised-dead", 91).await;
        let supervised_ephemeral = insert_sandbox(
            &db,
            "supervised-ephemeral",
            sandbox_entity::SandboxStatus::Stopped,
            true,
        )
        .await;
        mark_supervised(&db, supervised_ephemeral, "supervised-ephemeral", 92).await;
        std::fs::create_dir_all(dir.path().join("supervised-ephemeral")).unwrap();

        let report = run_sandbox_lifecycle_maintenance(
            &db,
            dir.path(),
            &run_dir,
            MaintenanceLimits::default(),
        )
        .await
        .unwrap();

        assert_eq!(report.reconciled, 4);
        assert_eq!(report.removed, 1);
        assert_eq!(
            status_of(&db, supervised_dead).await,
            Some(sandbox_entity::SandboxStatus::Running)
        );
        assert_eq!(
            status_of(&db, supervised_ephemeral).await,
            Some(sandbox_entity::SandboxStatus::Stopped)
        );
        assert!(dir.path().join("supervised-ephemeral").exists());
        assert_eq!(report.errors, 0);
        assert_eq!(status_of(&db, dead).await, Some(SandboxStatus::Crashed));
        assert_eq!(status_of(&db, starting).await, Some(SandboxStatus::Crashed));
        assert_eq!(status_of(&db, draining).await, Some(SandboxStatus::Stopped));
        assert_eq!(
            status_of(&db, draining_no_run).await,
            Some(SandboxStatus::Stopped)
        );
        assert!(status_of(&db, eph).await.is_none());
        assert!(!dir.path().join("eph").exists());
        #[cfg(unix)]
        {
            assert!(!dead_trampoline.exists());
            assert!(dir.path().join("dead/runtime/scripts").is_dir());
            assert_eq!(status_of(&db, live).await, Some(SandboxStatus::Running));
            assert!(live_trampoline.join("rootfs/newroot").is_dir());
            assert_socket_artifacts_absent(dir.path(), &dead_sockets, "dead");
            assert_socket_artifacts_absent(dir.path(), &draining_sockets, "draining");
            assert_socket_artifacts_absent(dir.path(), &draining_no_run_sockets, "draining-no-run");
        }
    }

    #[tokio::test]
    async fn starting_without_run_is_reaped_only_after_creator_releases_transition() {
        let (dir, db) = test_db().await;
        let run_dir = dir.path().join("run");
        let id = insert_sandbox(&db, "abandoned", SandboxStatus::Starting, false).await;
        #[cfg(unix)]
        let trampoline = dir.path().join("abandoned").join(BOOTSTRAP_ROOTFS_DIR);
        #[cfg(unix)]
        std::fs::create_dir_all(trampoline.join("rootfs/newroot")).unwrap();
        let model = lifecycle_sandboxes()
            .filter(sandbox_entity::Column::Id.eq(id))
            .into_model::<LifecycleSandbox>()
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        let creator = crate::ipc::try_acquire_transition_guard(&run_dir, "abandoned")
            .unwrap()
            .unwrap();
        assert!(
            !reconcile_stale_active(&db, dir.path(), &run_dir, &model)
                .await
                .unwrap()
        );
        assert_eq!(status_of(&db, id).await, Some(SandboxStatus::Starting));
        #[cfg(unix)]
        assert!(trampoline.exists());
        drop(creator);
        #[cfg(unix)]
        {
            // Historical v0.6.0 fixture (efaab0ec): spawn.rs uses the first 32 hex
            // digits of SHA-256(name) under run/agent. vm.rs binds the relay before
            // insert_run, leaving Starting without a run or modern lifecycle locks.
            // Keep this independent of current path helpers so format drift fails.
            let socket = run_dir.join("agent/20e7f550122ee415de2b6d761a474ea5.sock");
            std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
            let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
            assert!(
                !reconcile_stale_active(&db, dir.path(), &run_dir, &model)
                    .await
                    .unwrap()
            );
            assert_eq!(status_of(&db, id).await, Some(SandboxStatus::Starting));
            assert!(trampoline.exists());
            assert!(
                socket.exists(),
                "maintenance must preserve the live legacy endpoint"
            );
            drop(listener);
            // macOS may defer teardown while a probe connection is queued.
            std::fs::remove_file(&socket).unwrap();
        }
        assert!(
            reconcile_stale_active(&db, dir.path(), &run_dir, &model)
                .await
                .unwrap()
        );
        assert_eq!(status_of(&db, id).await, Some(SandboxStatus::Crashed));
        #[cfg(unix)]
        assert!(!trampoline.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn uncertain_endpoint_permissions_preserve_starting_sandbox() {
        use std::os::unix::fs::PermissionsExt;

        // Root bypasses filesystem permission checks; this needs an unprivileged runner.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping permission-denial test as root");
            return;
        }
        for deny_directory in [true, false] {
            let (dir, db) = test_db().await;
            let run_dir = dir.path().join("run");
            let sandbox_dir = dir.path().join("uncertain");
            let paths = SandboxSocketPaths::new(&run_dir, &sandbox_dir, "uncertain");
            std::fs::create_dir_all(&paths.runtime.canonical_dir).unwrap();
            std::fs::write(&paths.runtime.agent, b"preserve me").unwrap();
            let fallback_dir = paths.fallback_agent.parent().unwrap();
            std::fs::create_dir_all(fallback_dir).unwrap();
            let _listener = std::os::unix::net::UnixListener::bind(&paths.fallback_agent).unwrap();
            let id = insert_sandbox(&db, "uncertain", SandboxStatus::Starting, false).await;
            let model = lifecycle_sandboxes()
                .filter(sandbox_entity::Column::Id.eq(id))
                .into_model::<LifecycleSandbox>()
                .one(&db)
                .await
                .unwrap()
                .unwrap();
            let restricted = if deny_directory {
                fallback_dir
            } else {
                &paths.fallback_agent
            };
            let permissions = std::fs::metadata(restricted).unwrap().permissions();
            std::fs::set_permissions(restricted, std::fs::Permissions::from_mode(0o000)).unwrap();

            let result = reconcile_stale_active(&db, dir.path(), &run_dir, &model).await;

            // Restore access before assertions so failures do not prevent temp-dir cleanup.
            if restricted.exists() {
                std::fs::set_permissions(restricted, permissions).unwrap();
            }
            let Err(RuntimeError::Io(error)) = result else {
                panic!("expected endpoint permission error, got {result:?}");
            };
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
            let message = error.to_string();
            // Direct connect reports both parent traversal and socket-access
            // denials; either must preserve the row and every runtime artifact.
            assert!(
                message.contains("connect to runtime endpoint"),
                "missing operation: {message}"
            );
            assert!(
                message.contains(&paths.fallback_agent.display().to_string()),
                "missing endpoint: {message}"
            );
            assert_eq!(status_of(&db, id).await, Some(SandboxStatus::Starting));
            assert_eq!(std::fs::read(&paths.runtime.agent).unwrap(), b"preserve me");
            assert!(paths.fallback_agent.exists());
        }
    }

    #[tokio::test]
    async fn cleanup_defers_for_lineage_publication_then_retries() {
        for owner_holds_guard in [false, true] {
            let (dir, db) = test_db().await;
            let run_dir = dir.path().join("run");
            let name = "publishing";
            let id = insert_sandbox(&db, name, SandboxStatus::Stopped, true).await;
            let sandbox_dir = dir.path().join(name);
            std::fs::create_dir_all(&sandbox_dir).unwrap();
            let marker = sandbox_dir.join("snapshot-cursor");
            std::fs::write(&marker, b"publication in progress").unwrap();
            #[cfg(unix)]
            let agent_socket = {
                let path = crate::ipc::canonical_agent_endpoint(&run_dir, name);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, b"runtime endpoint").unwrap();
                path
            };
            let lineage = crate::ipc::try_acquire_snapshot_lineage_guard(&run_dir, name)
                .unwrap()
                .unwrap();
            // Model the synchronous exit observer, which cannot release lifecycle ownership
            // just to wait for the SDK publisher. The ordinary maintenance path owns no guard.
            let _runtime = owner_holds_guard
                .then(|| crate::ipc::acquire_lifecycle_guard(&run_dir, name).unwrap());
            let outcome = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                cleanup_terminal_ephemeral_sandbox_inner(
                    &db,
                    dir.path(),
                    &run_dir,
                    id,
                    if owner_holds_guard {
                        CleanupAuthority::RuntimeOwner
                    } else {
                        CleanupAuthority::Direct
                    },
                ),
            )
            .await
            .expect("cleanup must not wait for lineage while owning lifecycle")
            .unwrap();
            assert_eq!(outcome, CleanupOutcome::SkippedActive);
            assert_eq!(std::fs::read(&marker).unwrap(), b"publication in progress");
            assert_eq!(status_of(&db, id).await, Some(SandboxStatus::Stopped));
            #[cfg(unix)]
            assert!(agent_socket.exists());

            drop(lineage);
            let outcome = cleanup_terminal_ephemeral_sandbox_inner(
                &db,
                dir.path(),
                &run_dir,
                id,
                if owner_holds_guard {
                    CleanupAuthority::RuntimeOwner
                } else {
                    CleanupAuthority::Direct
                },
            )
            .await
            .unwrap();
            assert_eq!(outcome, CleanupOutcome::Removed);
            assert!(!sandbox_dir.exists());
            assert_eq!(status_of(&db, id).await, None);
            #[cfg(unix)]
            assert!(!agent_socket.exists());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reconcile_stale_active_reaps_reused_pid_when_guard_and_sockets_are_free() {
        let (dir, db) = test_db().await;
        let run_dir = dir.path().join("run");
        let id = insert_sandbox(&db, "reused-pid", SandboxStatus::Running, false).await;
        insert_run(
            &db,
            id,
            Some(std::process::id() as i32),
            run_entity::RunStatus::Running,
        )
        .await;
        let model = lifecycle_sandboxes()
            .filter(sandbox_entity::Column::Id.eq(id))
            .into_model::<LifecycleSandbox>()
            .one(&db)
            .await
            .unwrap()
            .unwrap();

        // A live legacy Unix runtime without a lifecycle guard still answers on its endpoint.
        let legacy_socket =
            SandboxSocketPaths::in_sandboxes_dir(&run_dir, dir.path(), "reused-pid")
                .runtime
                .legacy_agent;
        std::fs::create_dir_all(legacy_socket.parent().unwrap()).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(&legacy_socket).unwrap();
        assert!(
            !reconcile_stale_active(&db, dir.path(), &run_dir, &model)
                .await
                .unwrap(),
            "live legacy runtime endpoint must preserve the Running row"
        );
        assert_eq!(status_of(&db, id).await, Some(SandboxStatus::Running));
        drop(listener);
        std::fs::remove_file(&legacy_socket).unwrap();

        // With both lifecycle_guard free and no answering endpoint, a reused numeric PID
        // belonging to an unrelated process must not block stale-active reconciliation.
        assert!(
            reconcile_stale_active(&db, dir.path(), &run_dir, &model)
                .await
                .unwrap(),
            "reused unrelated PID must not block stale-active reconciliation"
        );
        assert_eq!(status_of(&db, id).await, Some(SandboxStatus::Crashed));
    }
}
