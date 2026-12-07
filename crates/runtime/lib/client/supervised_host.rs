//! Host-owned catalog, reservations, pressure and metrics for Linux supervised launches.
//!
//! The durable host record precedes the activation permit. Neither a lost coordinator nor a
//! runtime's own terminal claim authorizes release. This module does not attest confinement.

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use microsandbox_db::DbWriteConnection;
use microsandbox_db::entity::{run, sandbox};
use microsandbox_db::reservation::{self, ReservationOwner, ResourceKind};
use microsandbox_metrics::{
    ActivateSlot, MetricsRegistry, MetricsSlotWriter, ReleaseMode, ReserveSlot, SampleWrite,
};
use sea_orm::sea_query::Expr;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DbBackend, EntityTrait, QueryFilter, Set, Statement, Value,
};
use serde::{Deserialize, Serialize};

use crate::cpu::{PlacementRequest, PreparedCpuPlacement};
use crate::execution_launch::HostLaunch;
use crate::ipc::{RuntimeSocketPaths, SandboxLifecycleGuard};
use crate::launch::{MetricsSlotHandoff, RuntimeSupervisionConfig};
use crate::runtime_state::{RuntimeJournalBody, scan_runtime_journal};
use crate::writeback_channel::PressurePublisher;
use crate::{RuntimeError, RuntimeResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const RECORD_MAGIC: &[u8; 8] = b"MSBHOST1";
const MAX_RECORD_BYTES: usize = 64 * 1024;
const MAX_HOST_RUNS: usize = 1024;
const SERVICE_INTERVAL: Duration = Duration::from_millis(250);

pub use super::jail_run::JailRunRecord;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProcessIdentity {
    pid: u32,
    host_boot: String,
    start_ticks: u64,
}

/// SQLite-only host authority; none of these global paths/coordinates enters runtime bootstrap.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostRecord {
    run_id: i32,
    sandbox_id: i32,
    sandbox_name: String,
    lineage: [u8; 16],
    boot: [u8; 16],
    launcher: ProcessIdentity,
    process: Option<ProcessIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    broker: Option<ProcessIdentity>,
    run_dir: PathBuf,
    runtime_dir: PathBuf,
    agent_endpoint: PathBuf,
    endpoints: Option<[(u64, u64); 2]>,
    metrics: Option<MetricsSlotHandoff>,
    metrics_generation: Option<u64>,
    writeback_maximum: Option<u64>,
    coordinated_writeback: bool,
    // This was previously a runtime-local optimization for CoW-restored boots only. Do not
    // infer it from saved configuration, which deliberately clears transient restore intent.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    warm_memory_cache: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    jail: Option<JailRunRecord>,
}

/// Host preparation retained until the child has a durable identity and may receive activation.
pub struct PreparedHostRun {
    db: DbWriteConnection,
    command_policy: super::prepared_launch::PreparedCommandPolicy,
    record: HostRecord,
    placement: PreparedCpuPlacement,
    metrics: Option<MetricsRegistry>,
    metrics_file: Option<File>,
    pressure: Option<PressurePublisher>,
    pressure_file: Option<File>,
    registration: Option<Registration>,
    armed: bool,
}

/// An exact live host-owned boot retained while the supervisor completes interrupted creation.
/// This is not a readiness receipt: the SDK must still perform its guest validations.
pub struct HostRunWitness {
    record: HostRecord,
}

/// Exact process and confined subtree selected under the SDK's transition exclusion.
/// Unlike legacy lifecycle-FD probing, this works after the runtime becomes nondumpable.
pub struct HostRunExit {
    process: Option<OwnedFd>,
    broker: Option<OwnedFd>,
    jail: Option<JailRunRecord>,
    previous_host_boot: bool,
}

struct HostServices {
    record: HostRecord,
    metrics: Option<MetricsRegistry>,
    writer: Option<MetricsSlotWriter>,
    pressure: Option<PressurePublisher>,
}

struct Registration([u8; 16]);

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl PreparedHostRun {
    /// Reserve exact boot-bound capacity while the caller holds transition/lifecycle exclusion.
    /// No runtime can activate until commit_process succeeds and the host sends its permit.
    #[allow(clippy::too_many_arguments)]
    pub async fn prepare(
        db: DbWriteConnection,
        sandbox_id: i32,
        sandbox_name: &str,
        identity: RuntimeSupervisionConfig,
        host: &HostLaunch,
        placement: PlacementRequest,
        raw_disk_paths: &[PathBuf],
        maximum_writeback: Option<u64>,
        memory_limit_bytes: u64,
        runtime_dir: &Path,
        agent_endpoint: &Path,
        warm_memory_cache: bool,
    ) -> RuntimeResult<Self> {
        if sandbox_id <= 0
            || identity.sandbox_lineage_id == [0; 16]
            || identity.runtime_boot_id == [0; 16]
        {
            return Err(invalid("invalid supervised host identity"));
        }
        let record = HostRecord {
            run_id: 0,
            sandbox_id,
            sandbox_name: sandbox_name.into(),
            lineage: identity.sandbox_lineage_id,
            boot: identity.runtime_boot_id,
            launcher: ProcessIdentity::capture(std::process::id())?,
            process: None,
            broker: None,
            run_dir: host.run_dir.clone(),
            runtime_dir: runtime_dir.into(),
            agent_endpoint: agent_endpoint.into(),
            endpoints: None,
            metrics: host.metrics.slot.clone(),
            metrics_generation: None,
            writeback_maximum: None,
            coordinated_writeback: false,
            warm_memory_cache,
            jail: None,
        };
        // Own rollback before the first durable await, including cancellation while the
        // single writer is still inserting the run. Lookup by boot recovers the assigned ID.
        let mut prepared = Self {
            db,
            command_policy: Default::default(),
            record,
            placement: PreparedCpuPlacement::default(),
            metrics: None,
            metrics_file: None,
            pressure: None,
            pressure_file: None,
            registration: Some(register(identity.runtime_boot_id)?),
            armed: true,
        };
        let initial = prepared.record.clone();
        let (run_id, command_policy) = prepared.db.transaction(|transaction| { let initial = initial.clone(); async move {
            let owner = transaction.query_one_raw(statement(
                "SELECT c.sandbox_id FROM sandbox_local_control c JOIN sandbox s ON s.name = c.sandbox_name WHERE c.sandbox_lineage_id = ? AND c.preferred_control_mode = 'supervised' AND c.sandbox_name = ? AND s.id = ?",
                vec![initial.lineage.to_vec().into(), initial.sandbox_name.clone().into(), sandbox_id.into()],
            )).await?.ok_or_else(|| invalid("supervised lineage is not admitted"))?;
            let admitted: Option<i32> = owner.try_get("", "sandbox_id")?;
            if admitted.is_some_and(|id| id != sandbox_id) { return Err(invalid("supervised lineage belongs to another sandbox")); }
            transaction.execute_raw(statement(
                "UPDATE sandbox_local_control SET sandbox_id = ? WHERE sandbox_lineage_id = ? AND sandbox_id IS NULL",
                vec![sandbox_id.into(), initial.lineage.to_vec().into()],
            )).await?;
            // Preserve the catalog's guard triggers. Only this transaction can observe an
            // open permit, and the exact admitted policy travels with this boot.
            let bindings = crate::command_bindings::admit(&transaction, sandbox_id).await?;
            let exec_limits = crate::restored_exec_limits::admit(&transaction, sandbox_id).await?;
            let inserted = run::Entity::insert(run::ActiveModel {
                sandbox_id: Set(sandbox_id), pid: Set(None), status: Set(run::RunStatus::Running),
                started_at: Set(None), ..Default::default()
            }).exec(&transaction).await?;
            if bindings.is_some() {
                crate::command_bindings::set_admitting(&transaction, sandbox_id, false).await?;
            }
            if exec_limits.is_some() {
                crate::restored_exec_limits::set_admitting(&transaction, sandbox_id, false).await?;
            }
            let mut initial = initial; initial.run_id = inserted.last_insert_id;
            transaction.execute_raw(statement(
                "INSERT INTO supervisor_run (run_id, sandbox_lineage_id, control_mode, runtime_boot_id, observed_lifecycle, process_identity, agent_endpoint) VALUES (?, ?, 'supervised', ?, 'preparing', ?, ?)",
                vec![initial.run_id.into(), initial.lineage.to_vec().into(), initial.boot.to_vec().into(), encode_record(&initial)?.into(), initial.agent_endpoint.to_string_lossy().into_owned().into()],
            )).await?;
            Ok::<_, RuntimeError>((transaction, (inserted.last_insert_id, super::prepared_launch::PreparedCommandPolicy {
                bindings, exec_limits: exec_limits.map(microsandbox_types::snapshot::saved_config::SavedExecLimits),
            })))
        }}).await?;
        prepared.record.run_id = run_id;
        prepared.command_policy = command_policy;
        // Allocator rows and their owner claims commit atomically; dropping a guard alone never
        // frees capacity while an activation might have happened.
        let owner = prepared.record.owner();
        prepared.placement =
            crate::cpu::reserve_supervised(&prepared.db, owner, &host.cpu_lease_dir, placement)
                .await?
                .prepared();
        let writeback = super::writeback::reserve_supervised_writeback(
            &prepared.db,
            owner,
            &host.writeback_lease_dir,
            host.block_writeback_pool_bytes,
            maximum_writeback,
            raw_disk_paths,
        )
        .await?;
        prepared.record.writeback_maximum = writeback.maximum_bytes();
        prepared.record.coordinated_writeback = writeback.is_managed();
        if writeback.is_managed() {
            let maximum = writeback
                .maximum_bytes()
                .ok_or_else(|| invalid("managed writeback has no maximum"))?;
            let (mut publisher, reader) = PressurePublisher::create(prepared.record.boot, maximum)?;
            publisher.publish(
                writeback
                    .target_bytes()
                    .ok_or_else(|| invalid("managed writeback has no target"))?,
            )?;
            prepared.pressure = Some(publisher);
            prepared.pressure_file = Some(reader);
        }
        if !host.metrics.disabled && host.metrics.sample_interval_ms != 0 {
            let (registry, file) = MetricsRegistry::create_isolated().map_err(metrics_error)?;
            let reserved = registry
                .reserve(ReserveSlot {
                    sandbox_id,
                    name: sandbox_name,
                    memory_limit_bytes,
                })
                .map_err(metrics_error)?;
            prepared.record.metrics_generation = Some(reserved.generation);
            prepared.metrics = Some(registry);
            prepared.metrics_file = Some(file);
        }
        prepared.persist_prepared().await?;
        Ok(prepared)
    }

    /// Boot restrictions selected while reserving the run, before activating the relay.
    pub fn command_policy(&self) -> &super::prepared_launch::PreparedCommandPolicy {
        &self.command_policy
    }

    /// Host-assigned database run identity.
    pub fn run_id(&self) -> i32 {
        self.record.run_id
    }
    /// Resolved per-run geometry without allocator authority.
    pub fn placement(&self) -> PreparedCpuPlacement {
        self.placement.clone()
    }
    /// One-run sample object and its reserved generation.
    pub fn metrics_capability(&self) -> RuntimeResult<Option<(File, u64)>> {
        self.metrics_file
            .as_ref()
            .map(|file| {
                Ok((
                    file.try_clone()?,
                    self.record
                        .metrics_generation
                        .ok_or_else(|| invalid("missing metrics generation"))?,
                ))
            })
            .transpose()
    }
    /// Read-only pressure object; the writable handle remains exclusively host-side.
    pub fn pressure_capability(&self) -> RuntimeResult<Option<File>> {
        Ok(self
            .pressure_file
            .as_ref()
            .map(File::try_clone)
            .transpose()?)
    }
    /// Admitted hard per-disk maximum, absent only when deliberately disabled.
    pub fn writeback_maximum(&self) -> Option<u64> {
        self.record.writeback_maximum
    }
    /// Whether this boot participates in host-global coordination.
    pub fn writeback_managed(&self) -> bool {
        self.record.coordinated_writeback
    }

    /// Persist exact kernel process identity before MSBGO001. An ambiguous write never permits
    /// Drop to infer no process: pending rollback compares the durable committed record again.
    pub async fn commit_process(
        &mut self,
        pid: u32,
        endpoints: [(u64, u64); 2],
    ) -> RuntimeResult<()> {
        self.commit_process_pair(pid, None, endpoints).await
    }

    /// Bind both unreleased children in the same catalog compare-and-swap.
    pub async fn commit_process_pair(
        &mut self,
        pid: u32,
        broker: Option<u32>,
        endpoints: [(u64, u64); 2],
    ) -> RuntimeResult<()> {
        if self
            .record
            .jail
            .as_ref()
            .is_some_and(|j| j.broker_staging.is_some())
            != broker.is_some()
            || broker == Some(pid)
        {
            return Err(invalid("invalid jail process pair"));
        }
        let control = crate::ipc::control_socket_path_for(&self.record.agent_endpoint);
        for (path, expected) in [
            self.record.agent_endpoint.with_extension("new"),
            control.with_extension("new"),
        ]
        .iter()
        .zip(endpoints)
        {
            validate_endpoint_identity(path, expected)?;
        }
        let old = encode_record(&self.record)?;
        let mut next = self.record.clone();
        next.process = Some(ProcessIdentity::capture(pid)?);
        if let Some(jail) = &next.jail {
            jail.verify_process(pid)?;
            if let Some(pid) = broker {
                next.broker = Some(ProcessIdentity::capture(pid)?);
                jail.verify_process(pid)?;
            }
        }
        next.endpoints = Some(endpoints);
        // Preparation predates fork/exec, so it is not the process's start time. Existing
        // catalog/metrics identity checks deliberately reject a PID born after started_at.
        // Publish the timestamp only after observing this exact child, in the same commit as PID.
        let started_at = chrono::Utc::now().naive_utc();
        let encoded = encode_record(&next)?;
        let boot = self.record.boot;
        let run_id = self.record.run_id;
        self.db.transaction(|transaction| { let encoded = encoded.clone(); let old = old.clone(); async move {
            let changed = transaction.execute_raw(statement(
                "UPDATE supervisor_run SET process_identity = ? WHERE run_id = ? AND runtime_boot_id = ? AND process_identity = ? AND terminal_at IS NULL",
                vec![encoded.into(), run_id.into(), boot.to_vec().into(), old.into()],
            )).await?;
            if changed.rows_affected() != 1 { return Err(invalid("prepared run ownership changed before activation")); }
            let changed = transaction.execute_raw(statement("UPDATE run SET pid = ?, started_at = ? WHERE id = ? AND status = 'Running' AND pid IS NULL", vec![(pid as i32).into(), started_at.into(), run_id.into()])).await?;
            if changed.rows_affected() != 1 { return Err(invalid("prepared catalog run changed before activation")); }
            Ok::<_, RuntimeError>((transaction, ()))
        }}).await?;
        self.record = next;
        Ok(())
    }

    /// Bind exact confinement resources before clone/exec. The caller transfers cleanup
    /// before awaiting this write: cancellation can hide a successful SQLite commit. An
    /// error must never permit spawning or removing an ambiguously bound resource.
    pub async fn bind_jail(&mut self, evidence: JailRunRecord) -> RuntimeResult<()> {
        if self.record.process.is_some() || self.record.jail.is_some() {
            return Err(invalid(
                "jail ownership must be bound exactly once before spawning",
            ));
        }
        evidence.validate_prepared()?;
        let old = encode_record(&self.record)?;
        let mut next = self.record.clone();
        next.jail = Some(evidence.clone());
        let encoded = encode_record(&next)?;
        let changed = self.db.execute_raw(statement(
            "UPDATE supervisor_run SET process_identity = ?, jail_plan_digest = ?, runtime_bundle_digest = ? WHERE run_id = ? AND runtime_boot_id = ? AND process_identity = ? AND terminal_at IS NULL AND jail_plan_digest IS NULL",
            vec![encoded.into(), evidence.plan_digest.to_vec().into(), evidence.bundle_digest.to_vec().into(), self.record.run_id.into(), self.record.boot.to_vec().into(), old.into()],
        )).await?;
        if changed.rows_affected() != 1 {
            return Err(invalid("prepared jail ownership changed before binding"));
        }
        self.record = next;
        Ok(())
    }

    /// Prepare a boot-fenced receipt, to be committed only on authenticated readiness.
    pub fn limit_receipt_commit(
        &self,
    ) -> impl std::future::Future<Output = RuntimeResult<()>> + Send + 'static {
        let db = self.db.clone();
        let id = self.record.run_id;
        let boot = self.record.boot;
        let lineage = self.record.lineage;
        let proof = self
            .record
            .jail
            .as_ref()
            .and_then(|j| j.prepared_limits.map(|values| (j.plan_digest, values)));
        // Construct before transferring ownership, but poll only after the authenticated READY.
        async move {
            let Some((plan, limits)) = proof else {
                return Ok(());
            };
            let bytes = microsandbox_protocol::wire::encode(&limits)
                .map_err(|_| invalid("invalid jail limits receipt"))?;
            let row = db.execute_raw(statement(
                "UPDATE supervisor_run SET jail_limits_applied=? WHERE run_id=? AND sandbox_lineage_id=? AND runtime_boot_id=? AND jail_plan_digest=? AND terminal_at IS NULL AND (jail_limits_applied IS NULL OR jail_limits_applied=?)",
                vec![bytes.clone().into(), id.into(), lineage.to_vec().into(), boot.to_vec().into(), plan.to_vec().into(), bytes.into()]
            )).await?;
            if row.rows_affected() != 1 {
                return Err(invalid("jail limits receipt does not match a live boot"));
            }
            Ok(())
        }
    }

    /// Retain host services independently of an SDK operation/handle's lifetime.
    pub fn start(mut self) -> RuntimeResult<()> {
        if self.record.process.is_none() {
            return Err(invalid("host run has no durable process identity"));
        }
        let registration = self
            .registration
            .take()
            .ok_or_else(|| invalid("host preparation lost its registration"))?;
        let services = HostServices {
            record: self.record.clone(),
            metrics: self.metrics.take(),
            pressure: self.pressure.take(),
            writer: None,
        };
        self.armed = false;
        tokio::spawn(service_loop(self.db.clone(), services, registration));
        Ok(())
    }

    /// Roll back uncommitted preparation. Committed children require proven-exit reconciliation.
    pub async fn abort(&mut self) -> RuntimeResult<()> {
        if self.record.process.is_some() {
            return Err(invalid(
                "committed launch requires process-exit reconciliation",
            ));
        }
        abort_pending(&self.db, &self.record).await?;
        self.armed = false;
        Ok(())
    }

    async fn persist_prepared(&self) -> RuntimeResult<()> {
        self.db.execute_raw(statement("UPDATE supervisor_run SET process_identity = ? WHERE run_id = ? AND runtime_boot_id = ? AND terminal_at IS NULL",
            vec![encode_record(&self.record)?.into(), self.record.run_id.into(), self.record.boot.to_vec().into()])).await?;
        Ok(())
    }
}

impl HostRunWitness {
    /// Select the only current host-owned run of this admitted lineage. The caller must hold
    /// the sandbox transition lock until it either publishes creation or abandons recovery.
    pub async fn select(
        db: &DbWriteConnection,
        sandbox_id: i32,
        sandbox_name: &str,
        lineage: [u8; 16],
    ) -> RuntimeResult<Self> {
        let mut found = records(db, Some(sandbox_id))
            .await?
            .into_iter()
            .filter(|record| record.sandbox_name == sandbox_name && record.lineage == lineage);
        let record = found
            .next()
            .ok_or_else(|| invalid("prepared creation has no exact host-owned runtime"))?;
        if found.next().is_some() {
            return Err(invalid(
                "prepared creation has multiple host-owned runtimes",
            ));
        }
        let witness = Self { record };
        witness.verify_catalog(db).await?;
        Ok(witness)
    }

    /// Exact host PID used for peer credentials, not a name-based process lookup.
    pub fn pid(&self) -> u32 {
        self.record
            .process
            .as_ref()
            .expect("selected committed process")
            .pid
    }

    /// The run generation bound to this creation recovery.
    pub fn run_id(&self) -> i32 {
        self.record.run_id
    }

    /// Runtime boot identity that must appear in every authenticated control observation.
    pub fn boot(&self) -> [u8; 16] {
        self.record.boot
    }

    /// Whether this exact boot originally requested CoW restore cache acceleration.
    /// Older private host records conservatively skip optional warming.
    pub fn warms_memory_cache(&self) -> bool {
        self.record.warm_memory_cache
    }

    /// Published agent endpoint. Its inode is checked before the caller opens a connection.
    pub fn agent_endpoint(&self) -> &Path {
        &self.record.agent_endpoint
    }

    /// Authenticate control readiness and recover publication without acquiring a second
    /// transition lock. Runtime liveness alone does not authorize catalog success.
    pub async fn publish_ready(&self, db: &DbWriteConnection) -> RuntimeResult<u64> {
        self.verify_catalog(db).await?;
        let control = crate::ipc::control_socket_path_for(&self.record.agent_endpoint);
        let staged = control.with_extension("new");
        let path = if staged.try_exists()? {
            &staged
        } else {
            &control
        };
        let identities = self
            .record
            .endpoints
            .ok_or_else(|| invalid("committed run has no endpoint identities"))?;
        validate_endpoint_identity(path, identities[1])?;
        let stream = tokio::net::UnixStream::connect(path).await?;
        if stream.peer_cred()?.pid() != Some(self.pid() as i32) {
            return Err(invalid(
                "prepared control peer differs from its admitted process",
            ));
        }
        let client = microsandbox_control_client::ControlClient::connect_stream(stream)
            .await
            .map_err(|error| invalid(error.to_string()))?;
        let state = client
            .request_typed(&microsandbox_control_client::GetRuntimeState)
            .await
            .map_err(|error| invalid(error.to_string()));
        client.close().await;
        let state = state?;
        self.verify_ready_state(&state)?;
        self.verify_catalog(db).await?;
        publish_endpoints(
            &self.record.run_dir,
            &self.record.sandbox_name,
            &self.record.agent_endpoint,
            identities,
        )?;
        Ok(state.revision)
    }

    /// Recheck process birth and durable identity inside the caller's final publication
    /// transaction. A stale or substituted run must never complete somebody else's create.
    pub async fn verify_catalog<C: ConnectionTrait>(&self, db: &C) -> RuntimeResult<()> {
        let process = self
            .record
            .process
            .as_ref()
            .ok_or_else(|| invalid("prepared runtime is not committed"))?;
        if process.exited()? {
            return Err(invalid(
                "prepared runtime exited before creation publication",
            ));
        }
        let row = db.query_one_raw(statement(
            "SELECT 1 AS matched FROM supervisor_run sr JOIN run r ON r.id = sr.run_id JOIN sandbox s ON s.id = r.sandbox_id JOIN sandbox_local_control c ON c.sandbox_id = s.id WHERE sr.run_id = ? AND sr.runtime_boot_id = ? AND sr.sandbox_lineage_id = ? AND sr.process_identity = ? AND sr.terminal_at IS NULL AND r.status = 'Running' AND r.pid = ? AND s.id = ? AND s.name = ? AND c.preferred_control_mode = 'supervised' AND c.sandbox_lineage_id = ? AND NOT EXISTS (SELECT 1 FROM run later WHERE later.sandbox_id = s.id AND later.id > r.id)",
            vec![self.record.run_id.into(), self.record.boot.to_vec().into(), self.record.lineage.to_vec().into(), encode_record(&self.record)?.into(), (process.pid as i32).into(), self.record.sandbox_id.into(), self.record.sandbox_name.clone().into(), self.record.lineage.to_vec().into()],
        )).await?;
        if row.is_none() {
            return Err(invalid("prepared runtime catalog identity changed"));
        }
        Ok(())
    }

    /// Validate the published pathname before checking credentials on its connected stream.
    pub fn verify_agent_endpoint(&self) -> RuntimeResult<()> {
        validate_endpoint_identity(
            &self.record.agent_endpoint,
            self.record
                .endpoints
                .ok_or_else(|| invalid("committed run has no endpoint identities"))?[0],
        )
    }

    fn verify_ready_state(
        &self,
        state: &microsandbox_control_client::RuntimeState,
    ) -> RuntimeResult<()> {
        if state.runtime_boot_id != format!("boot_{}", hex::encode(self.record.boot))
            || state.lifecycle != microsandbox_control_client::RuntimeLifecycleState::Running
        {
            return Err(invalid(
                "prepared runtime boot or running lifecycle differs",
            ));
        }
        Ok(())
    }
}

impl HostRecord {
    fn owner(&self) -> ReservationOwner {
        ReservationOwner {
            run_id: self.run_id,
            sandbox_lineage_id: self.lineage,
            runtime_boot_id: self.boot,
        }
    }

    fn execution_exited(&self) -> RuntimeResult<bool> {
        let process = self
            .process
            .as_ref()
            .ok_or_else(|| invalid("run has no committed process"))?;
        if !process.exited()? {
            return Ok(false);
        }
        if let Some(broker) = &self.broker
            && !broker.exited()?
        {
            return Ok(false);
        }
        if process.host_boot != host_boot()? {
            return Ok(true);
        }
        self.jail
            .as_ref()
            .map_or(Ok(true), |jail| Ok(jail.is_empty_or_removed()?))
    }
}

impl HostRunExit {
    /// Completion includes the whole thread group and recursive cgroup task emptiness.
    /// This does not release the independently accounted branch-memory backing objects.
    pub fn has_exited(&self) -> io::Result<bool> {
        if let Some(process) = &self.process
            && !pidfd_exited(process)?
        {
            return Ok(false);
        }
        if let Some(broker) = &self.broker
            && !pidfd_exited(broker)?
        {
            return Ok(false);
        }
        if self.previous_host_boot {
            return Ok(true);
        }
        self.jail
            .as_ref()
            .map_or(Ok(true), JailRunRecord::is_empty_or_removed)
    }

    /// Kill only the retained process or its recorded cgroup, never a numeric-PID lookup.
    pub fn kill(&self) -> io::Result<()> {
        if self.previous_host_boot {
            return Ok(());
        }
        if let Some(jail) = &self.jail {
            if jail.kill_if_present()? {
                return Ok(());
            }
            // The cgroup subtree was already removed from cgroupfs v2; defensively kill any
            // pinned process/broker pidfd before returning cleanly.
            self.signal_runtime(libc::SIGKILL)?;
            if let Some(broker) = &self.broker {
                pidfd_signal(broker, libc::SIGKILL)?;
            }
            return Ok(());
        }
        self.signal_runtime(libc::SIGKILL).map(|_| ())
    }

    /// Nonfatal lifecycle signals address the VMM pidfd, not its helper processes.
    pub fn signal_runtime(&self, signal: libc::c_int) -> io::Result<bool> {
        if self.previous_host_boot {
            return Ok(false);
        }
        if let Some(process) = &self.process {
            return pidfd_signal(process, signal);
        }
        Ok(false)
    }
}

impl ProcessIdentity {
    fn capture(pid: u32) -> RuntimeResult<Self> {
        if pid == 0 || pid > i32::MAX as u32 {
            return Err(invalid("invalid supervised process ID"));
        }
        let start_ticks = process_start(pid)?
            .ok_or_else(|| invalid("spawned process disappeared before activation"))?;
        let identity = Self {
            pid,
            host_boot: host_boot()?,
            start_ticks,
        };
        if identity.exited()? {
            return Err(invalid("spawned process exited before activation"));
        }
        Ok(identity)
    }

    fn exited(&self) -> RuntimeResult<bool> {
        if self.host_boot != host_boot()? {
            return Ok(true);
        }
        // Pin first, then check birth identity. PID reuse cannot turn a different process
        // object into a liveness witness, and pidfd readiness waits for the whole thread group.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, self.pid as libc::pid_t, 0) };
        if raw < 0 {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(libc::ESRCH) {
                Ok(true)
            } else {
                Err(error.into())
            };
        }
        let process = unsafe { OwnedFd::from_raw_fd(raw as i32) };
        let observed_start = process_start(self.pid)?;
        if observed_start.is_some_and(|start| start != self.start_ticks) {
            return Ok(true);
        }
        let mut wait = libc::pollfd {
            fd: process.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut wait, 1, 0) } < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let exited = wait.revents & (libc::POLLIN | libc::POLLHUP) != 0;
        if !exited && observed_start.is_none() {
            return Err(invalid(
                "process birth identity is unavailable while its kernel object remains live",
            ));
        }
        Ok(exited)
    }
}

impl HostServices {
    async fn refresh(&mut self, db: &DbWriteConnection) -> RuntimeResult<()> {
        let process = self
            .record
            .process
            .as_ref()
            .ok_or_else(|| invalid("host services have no process"))?;
        if (self.record.coordinated_writeback && self.pressure.is_none())
            || (self.record.metrics_generation.is_some() && self.metrics.is_none())
        {
            // Authentication uses bounded blocking socket I/O. Keep it off Tokio's executor
            // and cap concurrent reconnects after a large supervisor restart.
            static RECOVERIES: OnceLock<tokio::sync::Semaphore> = OnceLock::new();
            let _permit = RECOVERIES
                .get_or_init(|| tokio::sync::Semaphore::new(8))
                .acquire()
                .await
                .map_err(|_| invalid("resource recovery stopped"))?;
            let runtime_dir = self.record.runtime_dir.clone();
            let boot = self.record.boot;
            let auxiliary = tokio::task::spawn_blocking(move || {
                crate::handle_recovery::recover_auxiliary(&runtime_dir, &boot)
            })
            .await
            .map_err(|error| invalid(format!("resource recovery worker: {error}")))??;
            if let Some(file) = auxiliary.metrics {
                self.metrics = Some(MetricsRegistry::from_isolated(file).map_err(metrics_error)?);
            }
            if let Some((file, maximum)) = auxiliary.pressure {
                if Some(maximum) != self.record.writeback_maximum {
                    return Err(invalid(
                        "recovered pressure maximum differs from host admission",
                    ));
                }
                self.pressure = Some(PressurePublisher::from_recovered(
                    file,
                    self.record.boot,
                    maximum,
                )?);
            }
            if self.record.coordinated_writeback != self.pressure.is_some()
                || self.record.metrics_generation.is_some() != self.metrics.is_some()
            {
                return Err(invalid("recovered capabilities differ from host admission"));
            }
        }
        if let Some(pressure) = &mut self.pressure {
            let maximum = self
                .record
                .writeback_maximum
                .ok_or_else(|| invalid("pressure maximum missing"))?;
            let target =
                match super::writeback::supervised_target(db, self.record.owner(), maximum).await {
                    Ok(target) => target,
                    Err(error) => {
                        pressure.publish(1)?;
                        return Err(error);
                    }
                };
            pressure.publish(target)?;
        }
        if let (Some(metrics), Some(handoff)) = (&self.metrics, &self.record.metrics) {
            if self.writer.is_none() {
                let registry = MetricsRegistry::open(&handoff.shm_name).map_err(metrics_error)?;
                let spec = ActivateSlot {
                    slot: handoff.slot,
                    generation: handoff.generation,
                    run_id: self.record.run_id,
                    pid: process.pid as i32,
                    started_at: chrono::Utc::now(),
                };
                self.writer = Some(registry.resume_writer(spec).map_err(metrics_error)?);
            }
            if let Some(sample) = metrics.identified_at(0, true) {
                if Some(sample.generation) != self.record.metrics_generation {
                    return Err(invalid("isolated metrics generation changed"));
                }
                // Never trust runtime-written identity fields to select a destination. Only
                // measurement values cross into the host's already-bound global slot.
                let sample = sample.metric;
                self.writer
                    .as_ref()
                    .expect("writer established")
                    .write_sample(SampleWrite {
                        sampled_at: sample.timestamp,
                        cpu_percent: Some(sample.cpu_percent),
                        vcpu_time_ns: Some(sample.vcpu_time_ns),
                        memory_bytes: sample.memory_bytes_reported.then_some(sample.memory_bytes),
                        memory_available_bytes: sample.memory_available_bytes,
                        memory_host_resident_bytes: sample.memory_host_resident_bytes,
                        memory_limit_bytes: sample
                            .memory_limit_live
                            .then_some(sample.memory_limit_bytes),
                        disk_read_bytes: sample.disk_read_bytes,
                        disk_write_bytes: sample.disk_write_bytes,
                        net_rx_bytes: sample.net_rx_bytes,
                        net_tx_bytes: sample.net_tx_bytes,
                        net_inbound_tcp_rejected: sample.net_inbound_tcp_rejected,
                        net_outbound_tcp_rejected: sample.net_outbound_tcp_rejected,
                        net_outbound_udp_evicted: sample.net_outbound_udp_evicted,
                        upper_used_bytes: sample.upper_used_bytes,
                        upper_free_bytes: sample.upper_free_bytes,
                        upper_host_allocated_bytes: sample.upper_host_allocated_bytes,
                    })
                    .map_err(metrics_error)?;
            }
        }
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for PreparedHostRun {
    fn drop(&mut self) {
        if self.armed
            && self.record.process.is_none()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let db = self.db.clone();
            let record = self.record.clone();
            runtime.spawn(async move {
                if let Err(error) = abort_pending(&db, &record).await {
                    tracing::warn!(%error, "retain unfinished supervised preparation for recovery");
                }
            });
        }
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        if let Ok(mut active) = registrations().lock() {
            active.remove(&self.0);
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Recognize host-owned records without interpreting an older runtime's PID blob.
pub fn is_host_owned_identity(bytes: &[u8]) -> bool {
    bytes.starts_with(RECORD_MAGIC)
}

/// Capture host-owned exit authority for exactly the catalog run selected by the caller.
/// A present but invalid host record is an error, never permission to fall back to FD99/PID.
pub async fn capture_host_exit(
    db: &DbWriteConnection,
    sandbox_id: i32,
    sandbox_name: &str,
    run_id: Option<i32>,
    pid: Option<i32>,
) -> RuntimeResult<Option<HostRunExit>> {
    let Some(run_id) = run_id else {
        return Ok(None);
    };
    let row = db.query_one_raw(statement(
        "SELECT sr.process_identity, sr.runtime_boot_id, sr.sandbox_lineage_id, sr.jail_plan_digest, sr.runtime_bundle_digest FROM supervisor_run sr JOIN run r ON r.id = sr.run_id JOIN sandbox s ON s.id = r.sandbox_id JOIN sandbox_local_control c ON c.sandbox_id = s.id AND c.sandbox_lineage_id = sr.sandbox_lineage_id WHERE r.id = ? AND s.id = ? AND s.name = ? AND c.preferred_control_mode = 'supervised' AND sr.control_mode = 'supervised' AND NOT EXISTS (SELECT 1 FROM run later WHERE later.sandbox_id = s.id AND later.id > r.id)",
        vec![run_id.into(), sandbox_id.into(), sandbox_name.into()],
    )).await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let bytes: Option<Vec<u8>> = row.try_get("", "process_identity")?;
    let jail_digest: Option<Vec<u8>> = row.try_get("", "jail_plan_digest")?;
    let Some(bytes) = bytes.filter(|bytes| is_host_owned_identity(bytes)) else {
        if jail_digest.is_some() {
            return Err(invalid("jailed run has no host ownership record"));
        }
        return Ok(None);
    };
    let record = decode_record(&bytes)?;
    let boot: Vec<u8> = row.try_get("", "runtime_boot_id")?;
    let lineage: Vec<u8> = row.try_get("", "sandbox_lineage_id")?;
    if record.run_id != run_id
        || record.sandbox_id != sandbox_id
        || record.sandbox_name != sandbox_name
        || boot != record.boot
        || lineage != record.lineage
        || jail_digest.as_deref() != record.jail.as_ref().map(|jail| jail.plan_digest.as_slice())
        || row
            .try_get::<Option<Vec<u8>>>("", "runtime_bundle_digest")?
            .as_deref()
            != record
                .jail
                .as_ref()
                .map(|jail| jail.bundle_digest.as_slice())
    {
        return Err(invalid(
            "supervised exit identity differs from catalog ownership",
        ));
    }
    let identity = record
        .process
        .as_ref()
        .ok_or_else(|| invalid("supervised process launch has not committed"))?;
    if pid != Some(identity.pid as i32) {
        return Err(invalid(
            "supervised exit PID differs from its durable owner",
        ));
    }
    let previous_host_boot = identity.host_boot != host_boot()?;
    let process = if previous_host_boot {
        None
    } else {
        open_process_fd(identity)?
    };
    let broker = if previous_host_boot {
        None
    } else {
        record
            .broker
            .as_ref()
            .map(open_process_fd)
            .transpose()?
            .flatten()
    };
    Ok(Some(HostRunExit {
        process,
        broker,
        jail: record.jail,
        previous_host_boot,
    }))
}

/// Inspect confinement provenance without implying that a runtime or its cgroup has exited.
/// Live capture publication uses this to choose independent host-owned output. Direct opt-out
/// cannot erase an earlier confined writer, and malformed evidence is never treated as absent.
pub async fn supervised_jail_history(
    db: &DbWriteConnection,
    sandbox_id: i32,
    sandbox_name: &str,
) -> RuntimeResult<bool> {
    let rows = db.query_all_raw(statement(
        "SELECT sr.run_id, sr.runtime_boot_id, sr.sandbox_lineage_id, sr.process_identity, sr.jail_plan_digest, sr.runtime_bundle_digest FROM sandbox s JOIN sandbox_local_control c ON c.sandbox_id = s.id JOIN supervisor_run sr ON sr.sandbox_lineage_id = c.sandbox_lineage_id WHERE s.id = ? AND s.name = ? AND (sr.jail_plan_digest IS NOT NULL OR sr.runtime_bundle_digest IS NOT NULL OR substr(sr.process_identity, 1, 8) = ?) LIMIT 1025",
        vec![sandbox_id.into(), sandbox_name.into(), RECORD_MAGIC.to_vec().into()],
    )).await?;
    if rows.len() > MAX_HOST_RUNS {
        return Err(invalid("jail history inspection exceeds bound"));
    }
    let mut jailed = false;
    for row in rows {
        let bytes: Option<Vec<u8>> = row.try_get("", "process_identity")?;
        let record = decode_record(
            bytes
                .as_deref()
                .ok_or_else(|| invalid("jail history has no host owner"))?,
        )?;
        let boot: Vec<u8> = row.try_get("", "runtime_boot_id")?;
        let lineage: Vec<u8> = row.try_get("", "sandbox_lineage_id")?;
        let digest: Option<Vec<u8>> = row.try_get("", "jail_plan_digest")?;
        let bundle: Option<Vec<u8>> = row.try_get("", "runtime_bundle_digest")?;
        let run_id: Option<i32> = row.try_get("", "run_id")?;
        if record.sandbox_id != sandbox_id
            || record.sandbox_name != sandbox_name
            || record.boot.as_slice() != boot
            || record.lineage.as_slice() != lineage
            || run_id.is_some_and(|id| id != record.run_id)
            || digest.as_deref() != record.jail.as_ref().map(|jail| jail.plan_digest.as_slice())
            || bundle.as_deref()
                != record
                    .jail
                    .as_ref()
                    .map(|jail| jail.bundle_digest.as_slice())
        {
            return Err(invalid("jail history differs from its exact catalog owner"));
        }
        jailed |= record.jail.is_some();
    }
    Ok(jailed)
}

/// Fence reuse of storage that belongs to the exact current catalog lineage's jailed boots.
/// The caller holds transition/lifecycle exclusion. Direct opt-out does not erase previously
/// admitted confinement history. Returns false only when that lineage has no jail history.
pub async fn verify_supervised_jail_quiescence(
    db: &DbWriteConnection,
    sandbox_id: i32,
    sandbox_name: &str,
) -> RuntimeResult<bool> {
    let rows = db.query_all_raw(statement(
        "SELECT sr.run_id, sr.runtime_boot_id, sr.sandbox_lineage_id, sr.process_identity, sr.jail_plan_digest, sr.terminal_at, r.status AS run_status FROM sandbox s JOIN sandbox_local_control c ON c.sandbox_id = s.id JOIN supervisor_run sr ON sr.sandbox_lineage_id = c.sandbox_lineage_id LEFT JOIN run r ON r.id = sr.run_id WHERE s.id = ? AND s.name = ? AND (sr.jail_plan_digest IS NOT NULL OR substr(sr.process_identity, 1, 8) = ?) LIMIT 1025",
        vec![sandbox_id.into(), sandbox_name.into(), RECORD_MAGIC.to_vec().into()],
    )).await?;
    if rows.len() > MAX_HOST_RUNS {
        return Err(invalid("jail history inspection exceeds bound"));
    }
    let mut jailed = false;
    for row in rows {
        let digest: Option<Vec<u8>> = row.try_get("", "jail_plan_digest")?;
        let bytes: Option<Vec<u8>> = row.try_get("", "process_identity")?;
        let record = bytes
            .as_deref()
            .filter(|bytes| is_host_owned_identity(bytes))
            .map(decode_record)
            .transpose()?;
        if digest.is_none() && record.as_ref().is_none_or(|record| record.jail.is_none()) {
            continue;
        }
        jailed = true;
        let bytes = bytes.ok_or_else(|| invalid("jail history has no exact host owner"))?;
        let run_id: Option<i32> = row.try_get("", "run_id")?;
        let terminal = match run_id {
            Some(_) => {
                row.try_get::<Option<String>>("", "run_status")?.as_deref() == Some("Terminated")
            }
            None => row.try_get::<Option<String>>("", "terminal_at")?.is_some(),
        };
        if !terminal {
            return Err(invalid("storage retains an unreconciled jailed runtime"));
        }
        let boot: [u8; 16] = row
            .try_get::<Vec<u8>>("", "runtime_boot_id")?
            .try_into()
            .map_err(|_| invalid("invalid jail history boot"))?;
        let lineage: [u8; 16] = row
            .try_get::<Vec<u8>>("", "sandbox_lineage_id")?
            .try_into()
            .map_err(|_| invalid("invalid jail history lineage"))?;
        let original_run = verify_terminal_history_owner(
            &bytes,
            sandbox_id,
            sandbox_name,
            &lineage,
            &boot,
            digest.as_deref(),
        )?;
        if run_id.is_some_and(|id| id != original_run) {
            return Err(invalid("jail history run identity changed"));
        }
        if db
            .query_one_raw(statement(
                "SELECT 1 AS present FROM supervisor_resource_reservation WHERE run_id = ?",
                vec![original_run.into()],
            ))
            .await?
            .is_some()
        {
            return Err(invalid("jail history retains live reservations"));
        }
    }
    Ok(jailed)
}

async fn reconcile_terminal_jails(db: &DbWriteConnection) -> RuntimeResult<()> {
    let rows = db.query_all_raw(statement(
        "SELECT sr.process_identity, sr.jail_plan_digest, sr.runtime_bundle_digest FROM supervisor_run sr LEFT JOIN run r ON r.id = sr.run_id WHERE sr.jail_plan_digest IS NOT NULL AND (r.status = 'Terminated' OR (sr.run_id IS NULL AND sr.terminal_at IS NOT NULL)) AND substr(sr.process_identity, 1, 8) = ? LIMIT 1025",
        vec![RECORD_MAGIC.to_vec().into()],
    )).await?;
    if rows.len() > MAX_HOST_RUNS {
        return Err(invalid("terminal jail cleanup capacity exceeded"));
    }
    for row in rows {
        let record = decode_record(&row.try_get::<Vec<u8>>("", "process_identity")?)?;
        let Some(jail) = &record.jail else {
            return Err(invalid("terminal jail has no exact ownership evidence"));
        };
        if row
            .try_get::<Option<Vec<u8>>>("", "jail_plan_digest")?
            .as_deref()
            != Some(jail.plan_digest.as_slice())
            || row
                .try_get::<Option<Vec<u8>>>("", "runtime_bundle_digest")?
                .as_deref()
                != Some(jail.bundle_digest.as_slice())
        {
            return Err(invalid("terminal jail digests differ from host ownership"));
        }
        if db
            .query_one_raw(statement(
                "SELECT 1 AS present FROM supervisor_resource_reservation WHERE run_id = ?",
                vec![record.run_id.into()],
            ))
            .await?
            .is_some()
        {
            return Err(invalid(
                "terminal jail cleanup retains unsettled reservations",
            ));
        }
        let owner = record.process.as_ref().unwrap_or(&record.launcher);
        if record.process.is_some() && !owner.exited()? {
            continue;
        }
        // This path is downstream of the transaction that proved process+cgroup death and
        // retired CPU/writeback. Missing leaves are permitted only for idempotent cleanup.
        jail.cleanup_terminal(owner.host_boot != host_boot()?)?;
    }
    Ok(())
}

/// Recover host service tasks and terminal state after supervisor replacement. Live launchers'
/// pending preparations remain untouched; failed identity checks always retain ownership.
pub async fn reconcile_host_runs(db: &DbWriteConnection) -> RuntimeResult<()> {
    reconcile_terminal_jails(db).await?;
    for record in records(db, None).await? {
        if record.process.is_none() {
            if record.launcher.exited()? {
                let Some(_transition) = crate::ipc::try_acquire_transition_guard(
                    &record.run_dir,
                    &record.sandbox_name,
                )?
                else {
                    continue;
                };
                // An orphan may still be waiting at the pre-GO barrier with FD99 inherited.
                // Kill only its exact pending cgroup before waiting for lifecycle release;
                // a committed run must instead survive supervisor replacement.
                if !abort_orphaned_jail(db, &record).await? {
                    continue;
                }
                let Some(_lifecycle) =
                    crate::ipc::try_acquire_lifecycle_guard(&record.run_dir, &record.sandbox_name)?
                else {
                    continue;
                };
                cleanup_pending_endpoints(db, &record).await?;
                abort_pending(db, &record).await?;
            }
            continue;
        }
        if registrations()
            .lock()
            .map_err(|_| invalid("host service registration poisoned"))?
            .contains(&record.boot)
        {
            continue;
        }
        let registration = register(record.boot)?;
        let services = HostServices {
            record,
            metrics: None,
            writer: None,
            pressure: None,
        };
        tokio::spawn(service_loop(db.clone(), services, registration));
    }
    Ok(())
}

async fn abort_orphaned_jail(db: &DbWriteConnection, record: &HostRecord) -> RuntimeResult<bool> {
    if record.process.is_some() || !record.launcher.exited()? {
        return Ok(false);
    }
    let Some(jail) = &record.jail else {
        return Ok(true);
    };
    if record.launcher.host_boot != host_boot()? {
        return Ok(true);
    }
    let current = db.query_one_raw(statement(
        "SELECT 1 AS matched FROM supervisor_run sr JOIN run r ON r.id = sr.run_id WHERE sr.run_id = ? AND sr.runtime_boot_id = ? AND sr.process_identity = ? AND sr.terminal_at IS NULL AND r.status = 'Running' AND r.pid IS NULL",
        vec![record.run_id.into(), record.boot.to_vec().into(), encode_record(record)?.into()],
    )).await?.is_some();
    if !current {
        return Ok(false);
    }
    // The durable PID commit strictly precedes GO. A process in this exact still-pending
    // group cannot have been admitted to execute a VM; termination is startup rollback.
    let _ = jail.kill_if_present()?;
    Ok(jail.is_empty_or_removed()?)
}

/// Complete an exited run while the caller already holds lifecycle exclusion. SDK stop/remove
/// uses this entry point rather than waiting for the background worker to acquire its own lock.
pub async fn reconcile_host_run_owned(
    db: &DbWriteConnection,
    sandbox_id: i32,
    _ownership: &SandboxLifecycleGuard,
) -> RuntimeResult<()> {
    for record in records(db, Some(sandbox_id)).await? {
        if !record.execution_exited()? {
            return Err(invalid("host-owned runtime has not exited"));
        }
        finish(db, &record).await?;
    }
    Ok(())
}

/// Publish already-activated staged endpoints. An existing different endpoint is never replaced.
/// The caller must validate the private activation receipt or recover the exact boot over control.
pub fn publish_endpoints(
    run_dir: &Path,
    sandbox_name: &str,
    agent_endpoint: &Path,
    identities: [(u64, u64); 2],
) -> RuntimeResult<()> {
    let control = crate::ipc::control_socket_path_for(agent_endpoint);
    // Agent discovery is the externally visible readiness boundary. Publish its companion
    // control route first so a control collision cannot advertise a partially usable sandbox.
    publish_endpoint(&control.with_extension("new"), &control, identities[1])?;
    let paths = RuntimeSocketPaths::new(run_dir, sandbox_name);
    paths.publish_legacy_control_link(&control)?;
    publish_endpoint(
        &agent_endpoint.with_extension("new"),
        agent_endpoint,
        identities[0],
    )?;
    paths.publish_legacy_agent_link(agent_endpoint)?;
    Ok(())
}

fn publish_endpoint(staged: &Path, destination: &Path, expected: (u64, u64)) -> RuntimeResult<()> {
    let staged_meta = match std::fs::symlink_metadata(staged) {
        Ok(value) => value,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return validate_endpoint_identity(destination, expected);
        }
        Err(error) => return Err(error.into()),
    };
    if !staged_meta.file_type().is_socket() || (staged_meta.dev(), staged_meta.ino()) != expected {
        return Err(invalid(
            "staged runtime endpoint differs from its admitted inode",
        ));
    }
    match std::fs::symlink_metadata(destination) {
        Ok(current) if current.dev() == staged_meta.dev() && current.ino() == staged_meta.ino() => {
            return Ok(());
        }
        Ok(_) => {
            return Err(invalid(
                "runtime endpoint publication would replace another object",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    // RENAME_NOREPLACE closes the check/rename gap without deleting a competing publisher.
    let from = std::ffi::CString::new(staged.as_os_str().as_encoded_bytes())
        .map_err(|_| invalid("endpoint contains NUL"))?;
    let to = std::ffi::CString::new(destination.as_os_str().as_encoded_bytes())
        .map_err(|_| invalid("endpoint contains NUL"))?;
    if unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    validate_endpoint_identity(destination, expected)
}

fn validate_endpoint_identity(path: &Path, expected: (u64, u64)) -> RuntimeResult<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_socket() || (meta.dev(), meta.ino()) != expected {
        return Err(invalid("runtime endpoint differs from its admitted inode"));
    }
    Ok(())
}

async fn service_loop(
    db: DbWriteConnection,
    mut services: HostServices,
    _registration: Registration,
) {
    let mut interval = tokio::time::interval(SERVICE_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_error = None;
    loop {
        interval.tick().await;
        let result = async {
            if !record_active(&db, &services.record).await? {
                return Ok(true);
            }
            let process = services
                .record
                .process
                .as_ref()
                .ok_or_else(|| invalid("missing committed process"))?;
            if process.exited()? {
                let Some(_transition) = crate::ipc::try_acquire_transition_guard(
                    &services.record.run_dir,
                    &services.record.sandbox_name,
                )?
                else {
                    return Ok(false);
                };
                if let Some(_guard) = crate::ipc::try_acquire_lifecycle_guard(
                    &services.record.run_dir,
                    &services.record.sandbox_name,
                )? {
                    finish(&db, &services.record).await?;
                    return Ok(true);
                }
                return Ok(false);
            }
            services.refresh(&db).await?;
            recover_publication(&db, &services.record).await?;
            Ok::<_, RuntimeError>(false)
        }
        .await;
        match result {
            Ok(true) => return,
            Ok(false) => last_error = None,
            Err(error) => {
                let message = error.to_string();
                if last_error.as_ref() != Some(&message) {
                    tracing::warn!(run_id = services.record.run_id, %error, "supervised host reconciliation retains ownership");
                }
                last_error = Some(message);
            }
        }
    }
}

async fn recover_publication(db: &DbWriteConnection, record: &HostRecord) -> RuntimeResult<()> {
    let staged_agent = record.agent_endpoint.with_extension("new");
    let control = crate::ipc::control_socket_path_for(&record.agent_endpoint);
    let staged_control = control.with_extension("new");
    if !staged_agent.try_exists()? && !staged_control.try_exists()? {
        return Ok(());
    }
    let Some(_transition) =
        crate::ipc::try_acquire_transition_guard(&record.run_dir, &record.sandbox_name)?
    else {
        return Ok(());
    };
    let process = record
        .process
        .as_ref()
        .ok_or_else(|| invalid("publication recovery has no process identity"))?;
    let path = if staged_control.try_exists()? {
        &staged_control
    } else {
        &control
    };
    let proof = tokio::time::timeout(Duration::from_secs(1), async {
        let stream = tokio::net::UnixStream::connect(path).await?;
        if stream.peer_cred()?.pid() != Some(process.pid as i32) {
            return Err(invalid("staged control peer differs from admitted process"));
        }
        let client = microsandbox_control_client::ControlClient::connect_stream(stream)
            .await
            .map_err(|e| invalid(e.to_string()))?;
        let result = client
            .request_typed(&microsandbox_control_client::GetRuntimeState)
            .await
            .map_err(|e| invalid(e.to_string()));
        client.close().await;
        result
    })
    .await
    .map_err(|_| invalid("staged runtime control is not activated"))??;
    if proof.runtime_boot_id != format!("boot_{}", hex::encode(record.boot)) || process.exited()? {
        return Err(invalid("staged runtime activation identity changed"));
    }
    if !record_active(db, record).await? {
        return Err(invalid("run retired before endpoint publication"));
    }
    publish_endpoints(
        &record.run_dir,
        &record.sandbox_name,
        &record.agent_endpoint,
        record
            .endpoints
            .ok_or_else(|| invalid("committed run has no endpoint identities"))?,
    )
}

async fn finish(db: &DbWriteConnection, record: &HostRecord) -> RuntimeResult<()> {
    if !record.execution_exited()? {
        return Err(invalid("runtime still owns its process"));
    }
    retire(db, record, false).await
}

async fn abort_pending(db: &DbWriteConnection, record: &HostRecord) -> RuntimeResult<()> {
    // Queue a writer barrier before looking up a cancelled insert/allocation. An ordinary
    // read alone could race a write that was accepted before its future was cancelled.
    db.transaction(|transaction| async move { Ok::<_, RuntimeError>((transaction, ())) })
        .await?;
    let stored = records(db, Some(record.sandbox_id))
        .await?
        .into_iter()
        .find(|item| item.boot == record.boot);
    let Some(stored) = stored else {
        return Ok(());
    };
    if stored.process.is_some() {
        return Ok(());
    }
    if stored.launcher.pid != std::process::id() && !stored.launcher.exited()? {
        return Err(invalid("pending preparation still has a live launcher"));
    }
    retire(db, &stored, true).await
}

async fn cleanup_pending_endpoints(
    db: &DbWriteConnection,
    record: &HostRecord,
) -> RuntimeResult<()> {
    // Called only under transition+lifecycle exclusion after the launcher died. A replacement
    // lineage or newer run owns its own endpoints even when it reused the same human name.
    let current = db.query_one_raw(statement(
        "SELECT 1 AS current FROM sandbox_local_control c WHERE c.sandbox_id = ? AND c.sandbox_lineage_id = ? AND NOT EXISTS (SELECT 1 FROM run WHERE sandbox_id = ? AND id > ?)",
        vec![record.sandbox_id.into(), record.lineage.to_vec().into(), record.sandbox_id.into(), record.run_id.into()],
    )).await?.is_some();
    if !current {
        return Ok(());
    }
    for path in [
        record.agent_endpoint.with_extension("new"),
        crate::ipc::control_socket_path_for(&record.agent_endpoint).with_extension("new"),
    ] {
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(path)?,
            Ok(_) => {
                return Err(invalid(
                    "pending runtime endpoint was replaced by a non-socket",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

async fn retire(db: &DbWriteConnection, record: &HostRecord, pending: bool) -> RuntimeResult<()> {
    // In particular, a supervisor crash between clone and process-identity commit can leave
    // an unactivated child in a nominally pending run. Empty or kernel-removed cgroup proof
    // is still mandatory.
    if let Some(jail) = &record.jail {
        let owner = record.process.as_ref().unwrap_or(&record.launcher);
        if owner.host_boot == host_boot()? && !jail.is_empty_or_removed()? {
            return Err(invalid("jailed runtime still owns its cgroup"));
        }
    }
    let resources = db.query_all_raw(statement(
        "SELECT resource_kind, allocation_id FROM supervisor_resource_reservation WHERE run_id = ? AND sandbox_lineage_id = ? AND runtime_boot_id = ?",
        vec![record.run_id.into(), record.lineage.to_vec().into(), record.boot.to_vec().into()],
    )).await?;
    let mut reservations = Vec::new();
    for row in resources {
        let kind: String = row.try_get("", "resource_kind")?;
        let kind = match kind.as_str() {
            "cpu" => ResourceKind::Cpu,
            "writeback" => ResourceKind::Writeback,
            _ => return Err(invalid("unknown supervised resource kind")),
        };
        if kind == ResourceKind::Writeback && !pending {
            super::writeback::synchronize_supervised_backing(db, record.owner()).await?;
        }
        reservations.push((kind, row.try_get::<String>("", "allocation_id")?));
    }
    let current_row = db.query_one_raw(statement(
        "SELECT s.status FROM sandbox_local_control c JOIN sandbox s ON s.id = c.sandbox_id WHERE c.sandbox_id = ? AND c.sandbox_lineage_id = ? AND NOT EXISTS (SELECT 1 FROM run WHERE sandbox_id = ? AND id > ?)",
        vec![record.sandbox_id.into(), record.lineage.to_vec().into(), record.sandbox_id.into(), record.run_id.into()],
    )).await?;
    let current = current_row.is_some();
    let previous_status: Option<String> = current_row
        .as_ref()
        .map(|row| row.try_get("", "status"))
        .transpose()?;
    if current && !pending {
        let identities = record
            .endpoints
            .ok_or_else(|| invalid("committed run has no endpoint identities"))?;
        for (endpoint, identity) in [
            &record.agent_endpoint,
            &crate::ipc::control_socket_path_for(&record.agent_endpoint),
        ]
        .into_iter()
        .zip(identities)
        {
            for path in [endpoint.clone(), endpoint.with_extension("new")] {
                match std::fs::symlink_metadata(&path) {
                    Ok(_) => {
                        validate_endpoint_identity(&path, identity)?;
                        std::fs::remove_file(path)?;
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
            }
        }
        RuntimeSocketPaths::new(&record.run_dir, &record.sandbox_name).remove_artifacts()?;
    }
    let (mut reason, exit_code) = if pending {
        ("InternalError".to_owned(), None)
    } else {
        terminal_disposition(record)?
    };
    let terminal_status = if !pending && exit_code.is_none() {
        if previous_status.as_deref() == Some("Draining") {
            reason = "ShutdownRequested".into();
            sandbox::SandboxStatus::Stopped
        } else {
            sandbox::SandboxStatus::Crashed
        }
    } else {
        sandbox::SandboxStatus::Stopped
    };
    if let Some(handoff) = &record.metrics
        && let Ok(registry) = MetricsRegistry::open(&handoff.shm_name)
    {
        if pending {
            let _ = registry.release_reserved(handoff.slot, handoff.generation);
        } else {
            let _ = registry.release(handoff.slot, handoff.generation, ReleaseMode::Stale);
        }
    }
    let record = record.clone();
    let retired = db.transaction(|transaction| { let record = record.clone(); let reservations = reservations.clone(); let reason = reason.clone(); async move {
        let matched = transaction.query_one_raw(statement(
            "SELECT 1 AS found FROM supervisor_run WHERE run_id = ? AND runtime_boot_id = ? AND process_identity = ? AND terminal_at IS NULL",
            vec![record.run_id.into(), record.boot.to_vec().into(), encode_record(&record)?.into()],
        )).await?.is_some();
        if !matched { return Ok((transaction, false)); }
        for (kind, allocation_id) in reservations { reservation::retire_reconciled(&transaction, kind, &allocation_id, record.owner()).await?; }
        transaction.execute_raw(statement(
            "UPDATE run SET status = 'Terminated', terminated_at = CURRENT_TIMESTAMP, termination_reason = ?, exit_code = ? WHERE id = ?",
            vec![reason.into(), exit_code.into(), record.run_id.into()],
        )).await?;
        if pending {
            transaction.execute_raw(statement(
                "UPDATE supervisor_run SET observed_lifecycle = 'terminated', terminal_at = CURRENT_TIMESTAMP, terminal_disposition = 'startup_aborted' WHERE run_id = ? AND runtime_boot_id = ?",
                vec![record.run_id.into(), record.boot.to_vec().into()],
            )).await?;
        }
        // Normal exit leaves supervisor_run nonterminal until Store's atomic event/cleanup
        // projection consumes the terminated run. Do not strand natural ephemeral cleanup.
        if current && !pending {
            microsandbox_db::catalog::clear_runtime_fields(&transaction, sandbox::Entity::update_many()).await?
                .col_expr(sandbox::Column::Status, Expr::value(terminal_status))
                .col_expr(sandbox::Column::UpdatedAt, Expr::value(chrono::Utc::now().naive_utc()))
                .filter(sandbox::Column::Id.eq(record.sandbox_id)).exec(&transaction).await?;
            transaction.execute_raw(statement("UPDATE sandbox_local_control SET observed_lifecycle = 'stopped', updated_at = CURRENT_TIMESTAMP WHERE sandbox_id = ? AND sandbox_lineage_id = ?", vec![record.sandbox_id.into(), record.lineage.to_vec().into()])).await?;
        }
        Ok::<_, RuntimeError>((transaction, true))
    }}).await?;
    if retired && let Some(jail) = &record.jail {
        let owner = record.process.as_ref().unwrap_or(&record.launcher);
        jail.cleanup_terminal(owner.host_boot != host_boot()?)?;
    }
    Ok(())
}

fn terminal_disposition(record: &HostRecord) -> RuntimeResult<(String, Option<i32>)> {
    let directory = crate::runtime_capability::runtime_state_directory(
        &record.runtime_dir,
        &record.boot,
        false,
    )
    .map_err(invalid)?;
    let mut journal = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(directory.join("runtime.journal"))?;
    if !journal.metadata()?.is_file() {
        return Err(invalid("runtime terminal journal is not regular"));
    }
    let scan = scan_runtime_journal(
        &mut journal,
        record.lineage,
        &format!("boot_{}", hex::encode(record.boot)),
    )
    .map_err(|error| invalid(error.to_string()))?;
    for entry in scan.records.iter().rev() {
        if let RuntimeJournalBody::TerminalDisposition {
            disposition,
            exit_code,
        } = &entry.typed_body
            && matches!(
                disposition.as_str(),
                "Completed"
                    | "Failed"
                    | "MaxDurationExceeded"
                    | "IdleTimeout"
                    | "AgentUnresponsive"
                    | "ShutdownRequested"
                    | "DrainRequested"
                    | "Signal"
                    | "InternalError"
            )
        {
            return Ok((disposition.clone(), Some(*exit_code)));
        }
    }
    Ok(("InternalError".into(), None))
}

async fn records(
    db: &DbWriteConnection,
    sandbox_id: Option<i32>,
) -> RuntimeResult<Vec<HostRecord>> {
    let rows = db.query_all_raw(statement(
        "SELECT sr.process_identity FROM supervisor_run sr JOIN run r ON r.id = sr.run_id WHERE sr.terminal_at IS NULL AND r.status = 'Running' AND (? IS NULL OR r.sandbox_id = ?) AND substr(sr.process_identity, 1, 8) = ? LIMIT 1025",
        vec![sandbox_id.into(), sandbox_id.into(), RECORD_MAGIC.to_vec().into()],
    )).await?;
    if rows.len() > MAX_HOST_RUNS {
        return Err(invalid("supervised host run capacity exceeded"));
    }
    rows.into_iter()
        .map(|row| decode_record(&row.try_get::<Vec<u8>>("", "process_identity")?))
        .collect()
}

async fn record_active(db: &DbWriteConnection, record: &HostRecord) -> RuntimeResult<bool> {
    Ok(db.query_one_raw(statement("SELECT 1 AS active FROM supervisor_run sr JOIN run r ON r.id = sr.run_id WHERE sr.run_id = ? AND sr.runtime_boot_id = ? AND sr.terminal_at IS NULL AND r.status = 'Running'", vec![record.run_id.into(), record.boot.to_vec().into()])).await?.is_some())
}

fn encode_record(record: &HostRecord) -> RuntimeResult<Vec<u8>> {
    let mut bytes = RECORD_MAGIC.to_vec();
    bytes.extend(serde_json::to_vec(record).map_err(|error| invalid(error.to_string()))?);
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(invalid("supervised host record exceeds bound"));
    }
    Ok(bytes)
}

fn decode_record(bytes: &[u8]) -> RuntimeResult<HostRecord> {
    if !is_host_owned_identity(bytes) || bytes.len() > MAX_RECORD_BYTES {
        return Err(invalid("invalid supervised host record"));
    }
    let record: HostRecord =
        serde_json::from_slice(&bytes[8..]).map_err(|error| invalid(error.to_string()))?;
    if record.run_id <= 0
        || record.sandbox_id <= 0
        || record.boot == [0; 16]
        || record.lineage == [0; 16]
    {
        return Err(invalid("invalid supervised host record identity"));
    }
    if let Some(jail) = &record.jail {
        jail.validate_shape()?;
    }
    Ok(record)
}

/// Preserve terminal host provenance before the ordinary run-row cascade. This does not
/// retire any file or resource and does not substitute PID exit for a jailed cgroup fence.
pub(crate) fn verify_terminal_history_owner(
    bytes: &[u8],
    sandbox_id: i32,
    sandbox_name: &str,
    lineage: &[u8; 16],
    boot: &[u8; 16],
    jail_plan_digest: Option<&[u8]>,
) -> RuntimeResult<i32> {
    let record = decode_record(bytes)?;
    if record.sandbox_id != sandbox_id
        || record.sandbox_name != sandbox_name
        || record.lineage != *lineage
        || record.boot != *boot
        || jail_plan_digest != record.jail.as_ref().map(|jail| jail.plan_digest.as_slice())
    {
        return Err(invalid(
            "detached history differs from its exact catalog owner",
        ));
    }
    let process = record.process.as_ref().unwrap_or(&record.launcher);
    if record.process.is_some() && !process.exited()? {
        return Err(invalid("detached history still has a live process owner"));
    }
    if let Some(jail) = &record.jail
        && process.host_boot == host_boot()?
        && !jail.terminal_is_empty()?
    {
        return Err(invalid("terminal history retains a populated jail cgroup"));
    }
    Ok(record.run_id)
}

fn registrations() -> &'static Mutex<HashSet<[u8; 16]>> {
    static ACTIVE: OnceLock<Mutex<HashSet<[u8; 16]>>> = OnceLock::new();
    ACTIVE.get_or_init(|| Mutex::new(HashSet::new()))
}
fn register(boot: [u8; 16]) -> RuntimeResult<Registration> {
    let mut active = registrations()
        .lock()
        .map_err(|_| invalid("host service registration poisoned"))?;
    if active.len() >= MAX_HOST_RUNS || !active.insert(boot) {
        return Err(invalid("host service is already registered or at capacity"));
    }
    Ok(Registration(boot))
}

fn open_process_fd(identity: &ProcessIdentity) -> RuntimeResult<Option<OwnedFd>> {
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, identity.pid as libc::pid_t, 0) };
    if raw < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error.into());
        }
        return Ok(None);
    }
    let process = unsafe { OwnedFd::from_raw_fd(raw as i32) };
    match process_start(identity.pid)? {
        Some(birth) if birth == identity.start_ticks => Ok(Some(process)),
        Some(_) => Ok(None), // A recycled PID is not this run and must never be signaled.
        None if identity.exited()? => Ok(None),
        None => Err(invalid("supervised process birth disappeared while live")),
    }
}

fn pidfd_exited(process: &OwnedFd) -> io::Result<bool> {
    let mut wait = libc::pollfd {
        fd: process.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    if unsafe { libc::poll(&mut wait, 1, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if wait.revents & libc::POLLNVAL != 0 {
        return Err(io::Error::other("invalid supervised process handle"));
    }
    Ok(wait.revents & (libc::POLLIN | libc::POLLHUP) != 0)
}

fn pidfd_signal(process: &OwnedFd, signal: libc::c_int) -> io::Result<bool> {
    if unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            process.as_raw_fd(),
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    } < 0
    {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error);
        }
        return Ok(false);
    }
    Ok(true)
}

fn process_start(pid: u32) -> RuntimeResult<Option<u64>> {
    let file = match File::open(format!("/proc/{pid}/stat")) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut text = String::new();
    file.take(4097).read_to_string(&mut text)?;
    if text.len() > 4096 {
        return Err(invalid("process stat exceeds bound"));
    }
    let fields = text
        .rsplit_once(')')
        .ok_or_else(|| invalid("invalid process stat"))?
        .1;
    let start = fields
        .split_whitespace()
        .nth(19)
        .ok_or_else(|| invalid("process stat has no birth identity"))?;
    Ok(Some(
        start
            .parse()
            .map_err(|_| invalid("invalid process birth identity"))?,
    ))
}

fn host_boot() -> RuntimeResult<String> {
    let mut text = String::new();
    File::open("/proc/sys/kernel/random/boot_id")?
        .take(65)
        .read_to_string(&mut text)?;
    if text.len() > 64 || text.trim().len() != 36 {
        return Err(invalid("invalid host boot identity"));
    }
    Ok(text.trim().into())
}
fn statement(sql: &str, values: Vec<Value>) -> Statement {
    Statement::from_sql_and_values(DbBackend::Sqlite, sql, values)
}
fn invalid(message: impl Into<String>) -> RuntimeError {
    RuntimeError::Custom(message.into())
}
fn metrics_error(error: microsandbox_metrics::MetricsError) -> RuntimeError {
    invalid(format!("supervised metrics: {error}"))
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use microsandbox_migration::{Migrator, MigratorTrait};
    use microsandbox_types::CpuPlacement;
    use std::io::{BufRead, Write};

    async fn fixture() -> (tempfile::TempDir, DbWriteConnection, HostLaunch) {
        let directory = tempfile::tempdir().unwrap();
        let db = DbWriteConnection::open(
            &directory.path().join("catalog.db"),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        Migrator::up(db.inner(), None).await.unwrap();
        db.execute_unprepared("INSERT INTO sandbox(id, name, config, status) VALUES (1, 'owned', '{}', 'Starting'); UPDATE sandbox_local_control SET sandbox_id = NULL, preferred_control_mode = 'supervised', sandbox_lineage_id = X'01010101010101010101010101010101' WHERE sandbox_name = 'owned';").await.unwrap();
        let (_, mut host) = crate::launch::LaunchConfig::default().into_execution();
        host.db_path = directory.path().join("catalog.db");
        host.run_dir = directory.path().join("run");
        host.cpu_lease_dir = directory.path().join("cpu");
        host.writeback_lease_dir = directory.path().join("writeback");
        host.block_writeback_pool_bytes = Some(4096);
        host.metrics.disabled = true;
        (directory, db, host)
    }

    fn geometry() -> PlacementRequest {
        PlacementRequest {
            policy: CpuPlacement::Inherit,
            max_vcpus: 1,
            boot_memory_mib: 512,
            max_memory_mib: 512,
            profile: None,
        }
    }

    fn identity() -> RuntimeSupervisionConfig {
        RuntimeSupervisionConfig {
            sandbox_lineage_id: [1; 16],
            runtime_boot_id: rand::random(),
        }
    }

    async fn count(db: &DbWriteConnection, table: &str) -> i64 {
        db.query_one_raw(statement(
            &format!("SELECT COUNT(*) AS count FROM {table}"),
            vec![],
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get("", "count")
        .unwrap()
    }

    #[test]
    #[ignore = "subprocess fixture: invoked by the exact-birth ownership test"]
    fn nondumpable_child() {
        assert_eq!(std::env::var("MSB_HOST_EXIT_CHILD").as_deref(), Ok("1"));
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
        // No global lifecycle descriptor is inherited. Birth+pidfd is the intended witness.
        unsafe { libc::close(99) };
        println!("nondumpable-ready");
        std::io::stdout().flush().unwrap();
        let mut byte = [0];
        std::io::stdin().read_exact(&mut byte).unwrap();
        std::process::exit(0);
    }

    #[test]
    fn process_identity_distinguishes_live_process_reused_pid_and_previous_host_boot() {
        let live = ProcessIdentity::capture(std::process::id()).unwrap();
        assert!(!live.exited().unwrap());
        let mut stale = live.clone();
        stale.start_ticks += 1;
        assert!(stale.exited().unwrap());
        let mut previous_boot = live;
        previous_boot.host_boot = "00000000-0000-0000-0000-000000000000".into();
        assert!(previous_boot.exited().unwrap());
    }

    #[test]
    fn records_reject_legacy_pid_bytes_and_unbounded_payloads() {
        assert!(!is_host_owned_identity(&123u32.to_be_bytes()));
        assert!(decode_record(&123u32.to_be_bytes()).is_err());
        assert!(decode_record(&vec![b'x'; MAX_RECORD_BYTES + 1]).is_err());
    }

    #[tokio::test]
    async fn pending_preparation_binds_create_lineage_and_retains_capacity_until_abort() {
        let (directory, db, host) = fixture().await;
        let disk = directory.path().join("disk.raw");
        File::create(&disk).unwrap();
        let mut prepared = PreparedHostRun::prepare(
            db.clone(),
            1,
            "owned",
            identity(),
            &host,
            geometry(),
            &[disk],
            Some(4096),
            512 << 20,
            &directory.path().join("runtime"),
            &directory.path().join("agent.sock"),
            false,
        )
        .await
        .unwrap();
        assert_eq!(count(&db, "supervisor_resource_reservation").await, 1);
        assert!(prepared.pressure_capability().unwrap().is_some());
        assert!(prepared.metrics_capability().unwrap().is_none());
        assert!(prepared.writeback_managed());
        assert_eq!(prepared.writeback_maximum(), Some(4096));
        // False is omitted so byte-equality catalog checks still accept older MSBHOST1
        // records without this optional field. They must not gain RAM-sized warming work.
        let encoded = encode_record(&prepared.record).unwrap();
        assert!(!String::from_utf8_lossy(&encoded).contains("warm_memory_cache"));
        let decoded = decode_record(&encoded).unwrap();
        assert!(!decoded.warm_memory_cache);
        assert_eq!(encode_record(&decoded).unwrap(), encoded);
        let row = run::Entity::find_by_id(prepared.run_id())
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.pid, None);
        assert_eq!(
            row.started_at, None,
            "preparation must not impersonate process birth"
        );
        // A concurrent sweep cannot infer death from pid=NULL while its host launcher lives.
        reconcile_host_runs(&db).await.unwrap();
        assert_eq!(count(&db, "supervisor_resource_reservation").await, 1);
        prepared.abort().await.unwrap();
        assert_eq!(count(&db, "supervisor_resource_reservation").await, 0);
        assert_eq!(count(&db, "writeback_allocation").await, 0);
        assert_eq!(
            run::Entity::find_by_id(prepared.run_id())
                .one(&db)
                .await
                .unwrap()
                .unwrap()
                .status,
            run::RunStatus::Terminated
        );
    }

    #[tokio::test]
    async fn wrong_name_is_rejected_before_run_or_capacity_publication() {
        let (directory, db, host) = fixture().await;
        assert!(
            PreparedHostRun::prepare(
                db.clone(),
                1,
                "wrong",
                identity(),
                &host,
                geometry(),
                &[],
                None,
                512 << 20,
                &directory.path().join("runtime"),
                &directory.path().join("agent.sock"),
                false,
            )
            .await
            .is_err()
        );
        assert_eq!(count(&db, "run").await, 0);
        assert_eq!(count(&db, "supervisor_resource_reservation").await, 0);
    }

    #[tokio::test]
    async fn cancelled_jail_binding_cannot_abort_using_the_stale_unjailed_record() {
        let (directory, db, host) = fixture().await;
        let disk = directory.path().join("disk.raw");
        File::create(&disk).unwrap().set_len(4096).unwrap();
        let mut prepared = PreparedHostRun::prepare(
            db.clone(),
            1,
            "owned",
            identity(),
            &host,
            geometry(),
            &[disk],
            Some(4096),
            512 << 20,
            &directory.path().join("runtime"),
            &directory.path().join("agent.sock"),
            false,
        )
        .await
        .unwrap();
        let root = directory.path().canonicalize().unwrap();
        let metadata = std::fs::metadata(&root).unwrap();
        let mut durable = prepared.record.clone();
        // Model a completed DB write whose result never reached the caller. This ordinary
        // directory deliberately cannot prove cgroup emptiness; recovery must retain charge.
        durable.jail = Some(JailRunRecord {
            prepared_limits: None,
            plan_digest: [1; 32],
            bundle_digest: [2; 32],
            runtime_policy_digest: [3; 32],
            bootstrap_policy_digest: [4; 32],
            cgroup_path: root.clone(),
            cgroup_dev: metadata.dev(),
            cgroup_ino: metadata.ino(),
            staging_path: root.join("staging"),
            broker_staging: None,
            staging_dev: metadata.dev(),
            staging_ino: metadata.ino() + 1,
        });
        db.execute_raw(statement("UPDATE supervisor_run SET process_identity = ?, jail_plan_digest = ?, runtime_bundle_digest = ? WHERE run_id = ?",
            vec![encode_record(&durable).unwrap().into(), vec![1u8;32].into(), vec![2u8;32].into(), prepared.run_id().into()])).await.unwrap();
        assert!(prepared.record.jail.is_none());
        // Provenance is meaningful while the runtime is live; it is not a quiescence proof.
        assert!(supervised_jail_history(&db, 1, "owned").await.unwrap());
        db.execute_raw(statement(
            "UPDATE supervisor_run SET runtime_bundle_digest = ? WHERE run_id = ?",
            vec![vec![9_u8; 32].into(), prepared.run_id().into()],
        ))
        .await
        .unwrap();
        assert!(supervised_jail_history(&db, 1, "owned").await.is_err());
        db.execute_raw(statement(
            "UPDATE supervisor_run SET runtime_bundle_digest = ? WHERE run_id = ?",
            vec![vec![2_u8; 32].into(), prepared.run_id().into()],
        ))
        .await
        .unwrap();
        assert!(
            !abort_orphaned_jail(&db, &durable).await.unwrap(),
            "live launcher is never killed"
        );
        let mut committed = durable.clone();
        committed.launcher.host_boot = "00000000-0000-0000-0000-000000000000".into();
        committed.process = Some(ProcessIdentity::capture(std::process::id()).unwrap());
        assert!(
            !abort_orphaned_jail(&db, &committed).await.unwrap(),
            "committed runtimes survive launcher loss"
        );
        assert!(prepared.abort().await.is_err());
        assert_eq!(count(&db, "supervisor_resource_reservation").await, 1);
        assert_eq!(
            run::Entity::find_by_id(prepared.run_id())
                .one(&db)
                .await
                .unwrap()
                .unwrap()
                .status,
            run::RunStatus::Running
        );
        assert!(
            verify_supervised_jail_quiescence(&db, 1, "owned")
                .await
                .is_err()
        );
        // No detached async cleanup races the fixture teardown. Production keeps this run
        // registered/recoverable until a later exact cgroup observation can prove completion.
        prepared.armed = false;
    }

    #[tokio::test]
    async fn committed_live_process_cannot_be_retired_then_exact_exit_completes_on_host() {
        let (directory, db, host) = fixture().await;
        let identity = identity();
        let runtime = directory.path().join("runtime");
        crate::checkpoint::layout::initialize_new(&runtime).unwrap();
        let receipts = crate::runtime_capability::runtime_state_directory(
            &runtime,
            &identity.runtime_boot_id,
            true,
        )
        .unwrap();
        File::create(receipts.join("runtime.journal")).unwrap();
        let endpoint = directory.path().join("agent.sock");
        let mut prepared = PreparedHostRun::prepare(
            db.clone(),
            1,
            "owned",
            identity,
            &host,
            geometry(),
            &[],
            None,
            512 << 20,
            &runtime,
            &endpoint,
            true,
        )
        .await
        .unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "client::supervised_host::tests::nondumpable_child",
                "--ignored",
                "--nocapture",
            ])
            .env("MSB_HOST_EXIT_CHILD", "1")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut output = std::io::BufReader::new(child.stdout.take().unwrap());
        loop {
            let mut line = String::new();
            assert_ne!(output.read_line(&mut line).unwrap(), 0);
            if line.trim() == "nondumpable-ready" {
                break;
            }
        }
        let spawned_at = chrono::Utc::now().naive_utc();
        let staged_agent = endpoint.with_extension("new");
        let staged_control = crate::ipc::control_socket_path_for(&endpoint).with_extension("new");
        let _agent = std::os::unix::net::UnixListener::bind(&staged_agent).unwrap();
        let _control = std::os::unix::net::UnixListener::bind(&staged_control).unwrap();
        let endpoints = [&staged_agent, &staged_control].map(|path| {
            let meta = std::fs::symlink_metadata(path).unwrap();
            (meta.dev(), meta.ino())
        });
        prepared
            .commit_process(child.id(), endpoints)
            .await
            .unwrap();
        let exiting = capture_host_exit(
            &db,
            1,
            "owned",
            Some(prepared.run_id()),
            Some(child.id() as i32),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!exiting.has_exited().unwrap());
        assert!(
            capture_host_exit(
                &db,
                1,
                "owned",
                Some(prepared.run_id()),
                Some(std::process::id() as i32)
            )
            .await
            .is_err()
        );
        let witness = HostRunWitness::select(&db, 1, "owned", identity.sandbox_lineage_id)
            .await
            .unwrap();
        assert!(witness.warms_memory_cache());
        assert!(
            HostRunWitness::select(&db, 1, "owned", [99; 16])
                .await
                .is_err()
        );
        let ready = microsandbox_control_client::RuntimeState {
            runtime_boot_id: format!("boot_{}", hex::encode(identity.runtime_boot_id)),
            revision: 0,
            lifecycle: microsandbox_control_client::RuntimeLifecycleState::Running,
        };
        assert!(witness.verify_ready_state(&ready).is_ok());
        assert!(
            witness
                .verify_ready_state(&microsandbox_control_client::RuntimeState {
                    runtime_boot_id: format!("boot_{}", hex::encode([99; 16])),
                    ..ready
                })
                .is_err()
        );
        // These listeners belong to the test process, not the captured sleep child. Even an
        // otherwise matching catalog/inode must not let their peer impersonate that runtime.
        assert!(witness.publish_ready(&db).await.is_err());
        let committed = run::Entity::find_by_id(prepared.run_id())
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        let guard = crate::ipc::acquire_lifecycle_guard(&host.run_dir, "owned").unwrap();
        let live_result = reconcile_host_run_owned(&db, 1, &guard).await;
        exiting.kill().unwrap();
        child.wait().unwrap();
        assert!(exiting.has_exited().unwrap());
        assert_eq!(committed.pid, Some(child.id() as i32));
        assert!(
            committed
                .started_at
                .is_some_and(|started| started >= spawned_at),
            "the catalog start must follow actual process creation so birth-verified metrics remain readable"
        );
        assert!(live_result.is_err());
        reconcile_host_run_owned(&db, 1, &guard).await.unwrap();
        let row = run::Entity::find_by_id(prepared.run_id())
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.status, run::RunStatus::Terminated);
        assert_eq!(
            sandbox::Entity::find_by_id(1)
                .one(&db)
                .await
                .unwrap()
                .unwrap()
                .status,
            sandbox::SandboxStatus::Crashed,
            "a proven process exit without a terminal receipt remains a crash"
        );
        assert!(records(&db, None).await.unwrap().is_empty());
        let terminal: Option<String> = db
            .query_one_raw(statement(
                "SELECT terminal_at FROM supervisor_run WHERE run_id = ?",
                vec![prepared.run_id().into()],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "terminal_at")
            .unwrap();
        assert!(
            terminal.is_none(),
            "Store must still project terminal events and ephemeral cleanup atomically"
        );
    }

    #[test]
    fn endpoint_publication_never_overwrites_an_unrelated_socket() {
        let directory = tempfile::tempdir().unwrap();
        let staged = directory.path().join("staged");
        let published = directory.path().join("published");
        let _first = std::os::unix::net::UnixListener::bind(&staged).unwrap();
        let _other = std::os::unix::net::UnixListener::bind(&published).unwrap();
        let inode = std::fs::metadata(&published).unwrap().ino();
        let expected = std::fs::symlink_metadata(&staged).unwrap();
        let expected = (expected.dev(), expected.ino());
        assert!(publish_endpoint(&staged, &published, expected).is_err());
        assert_eq!(std::fs::metadata(&published).unwrap().ino(), inode);
        assert!(staged.exists());
        std::fs::remove_file(&staged).unwrap();
        assert!(
            publish_endpoint(&staged, &published, expected).is_err(),
            "missing staging must not adopt another public inode"
        );
    }

    #[test]
    fn control_publication_failure_does_not_advertise_agent_readiness() {
        let directory = tempfile::tempdir().unwrap();
        let agent = directory.path().join("agent.sock");
        let control = crate::ipc::control_socket_path_for(&agent);
        let staged = [agent.with_extension("new"), control.with_extension("new")];
        let _agent = std::os::unix::net::UnixListener::bind(&staged[0]).unwrap();
        let _control = std::os::unix::net::UnixListener::bind(&staged[1]).unwrap();
        let identities = staged.each_ref().map(|path| {
            let meta = std::fs::symlink_metadata(path).unwrap();
            (meta.dev(), meta.ino())
        });
        let _unrelated = std::os::unix::net::UnixListener::bind(&control).unwrap();
        assert!(publish_endpoints(directory.path(), "owned", &agent, identities).is_err());
        assert!(!agent.exists());
        assert!(staged[0].exists());
        assert!(staged[1].exists());
    }

    #[tokio::test]
    async fn vanished_cgroup2_leaf_retires_exited_jailed_run_without_wedging() {
        let cgroup_root = Path::new("/sys/fs/cgroup");
        let Ok(root_file) = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(cgroup_root)
        else {
            return;
        };
        let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
        if unsafe { libc::fstatfs(root_file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return;
        }
        #[allow(clippy::unnecessary_cast)]
        let kind = unsafe { stat.assume_init() }.f_type as u64;
        if kind != 0x6367_7270 {
            return;
        }

        let (directory, db, host) = fixture().await;
        let identity = identity();
        let runtime = directory.path().join("runtime");
        crate::checkpoint::layout::initialize_new(&runtime).unwrap();
        let receipts = crate::runtime_capability::runtime_state_directory(
            &runtime,
            &identity.runtime_boot_id,
            true,
        )
        .unwrap();
        File::create(receipts.join("runtime.journal")).unwrap();
        let endpoint = directory.path().join("agent.sock");
        let mut prepared = PreparedHostRun::prepare(
            db.clone(),
            1,
            "owned",
            identity,
            &host,
            geometry(),
            &[],
            None,
            512 << 20,
            &runtime,
            &endpoint,
            false,
        )
        .await
        .unwrap();

        let staging = directory.path().canonicalize().unwrap().join("staging");
        std::fs::create_dir(&staging).unwrap();
        std::fs::set_permissions(
            &staging,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .unwrap();
        let staging_meta = std::fs::metadata(&staging).unwrap();

        let mut dead_process = ProcessIdentity::capture(std::process::id()).unwrap();
        // Advance birth ticks so the process identity is proven exited on the current host boot.
        dead_process.start_ticks = dead_process.start_ticks.wrapping_add(1);

        let mut durable = prepared.record.clone();
        durable.process = Some(dead_process.clone());
        durable.endpoints = Some([(0, 0), (0, 0)]);
        durable.jail = Some(JailRunRecord {
            prepared_limits: None,
            plan_digest: [1; 32],
            bundle_digest: [2; 32],
            runtime_policy_digest: [3; 32],
            bootstrap_policy_digest: [4; 32],
            cgroup_path: cgroup_root.join("msb-vanished-session.scope/msb-run-dead"),
            cgroup_dev: root_file.metadata().unwrap().dev(),
            cgroup_ino: 999_999,
            staging_path: staging.clone(),
            broker_staging: None,
            staging_dev: staging_meta.dev(),
            staging_ino: staging_meta.ino(),
        });

        db.execute_raw(statement(
            "UPDATE supervisor_run SET process_identity = ?, jail_plan_digest = ?, runtime_bundle_digest = ? WHERE run_id = ?",
            vec![
                encode_record(&durable).unwrap().into(),
                vec![1u8; 32].into(),
                vec![2u8; 32].into(),
                prepared.run_id().into(),
            ],
        ))
        .await
        .unwrap();
        db.execute_raw(statement(
            "UPDATE run SET pid = ? WHERE id = ?",
            vec![(dead_process.pid as i32).into(), prepared.run_id().into()],
        ))
        .await
        .unwrap();
        prepared.armed = false;

        let exiting = capture_host_exit(
            &db,
            1,
            "owned",
            Some(prepared.run_id()),
            Some(dead_process.pid as i32),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(exiting.has_exited().unwrap());
        exiting.kill().unwrap();

        let guard = crate::ipc::acquire_lifecycle_guard(&host.run_dir, "owned").unwrap();
        reconcile_host_run_owned(&db, 1, &guard).await.unwrap();
        assert_eq!(
            run::Entity::find_by_id(prepared.run_id())
                .one(&db)
                .await
                .unwrap()
                .unwrap()
                .status,
            run::RunStatus::Terminated
        );
        assert_eq!(
            sandbox::Entity::find_by_id(1)
                .one(&db)
                .await
                .unwrap()
                .unwrap()
                .status,
            sandbox::SandboxStatus::Crashed
        );
        assert!(
            !staging.exists(),
            "terminal cleanup must retire the empty staging inode"
        );
    }
}
